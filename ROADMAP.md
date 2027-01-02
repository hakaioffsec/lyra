# Roadmap

Correctness comes before broader coverage, then compatibility and measured cost.
The items below are backlog, not support guarantees. The nineteen opt-in passes,
including anchored import obfuscation, bounded instruction-bytecode virtualization,
MBA-diversified function cloning, selective function merging, inter-procedural
argument/return encoding, multi-block outlining, intra-function block duplication,
opaque predicates, selective whole-function control-flow flattening, indirect global
access, GEP-offset obfuscation, read-only array encoding, integer/FP/point-function
constant blinding, and opaque symbol naming, are implemented.
The penultimate MBA stage offers mutually exclusive legacy `--mba`, seeded
truth-table-generated linear `--mba-advanced`, and seeded quadratic/cubic
permutation-polynomial `--mba-nonlinear` modes; constant blinding runs after
any chosen mode. Function cloning's independent fixed-identity MBA is unchanged.
See [docs/passes.md](docs/passes.md) for their fixed order and user-facing options,
and [AGENTS.md](AGENTS.md#invariants) for supported subsets and IR-growth budgets.
Advanced MBA does not promise semantic secrecy:
LLVM or other simplifiers may recover the equations.
Virtualization includes native pointer memory access, ordinary native calls,
direct scalar byte-swap/bit-reversal/population-count/bit-scan/funnel-shift/
min-max/abs/saturating-arithmetic intrinsics, and bounded switches with up to
16 explicit cases (or up to 64 explicit cases via balanced binary `icmp ult`
splitting under `--vm-opaque-dispatch`). It is not a sandbox
and retains the original function ABI and uses private bytecode and per-invocation
typed register storage, with bounded function selection and IR growth. Unsupported
functions remain native and intact. Under `--vm-opaque-dispatch`, bit-exact
IEEE-754 scalar `float`/`double` operations (arithmetic, `fneg`, `fcmp`, FP/int
conversions including saturating `llvm.fptosi.sat`/`llvm.fptoui.sat` casts,
`bitcast`, scalar FP intrinsics, blinded `ConstantFP` initialization,
and FP fields in flat aggregates), three-way integer comparisons
(`llvm.scmp`/`llvm.ucmp`, `i1`..`i128`), flat 1–16-field scalar aggregates,
checked-overflow intrinsics, AS0 `memcpy`/`memmove`/`memset`/`memcpy.inline`/`memset.inline`,
closed `2..=4`-lane byte-sized integer/AS0-pointer SLP vectors (including lane-wise
integer intrinsics and horizontal reductions), little-endian scalar `i128` graphs
(including split-`i64` `mul` and `i128` ABI parameters and returns), and call
sites to non-intrinsic variadic callees with scalar integer/pointer arguments
are supported transparently, alongside closed `2..=4`-lane `float`/`double`,
`2..=8`-lane `i16`, and `2..=16`-lane `i8` SLP vectors, portable zero-libcall `i128`
`udiv`/`sdiv`/`urem`/`srem` via internal `@__lyra_vm_divrem128`, Itanium
exception handling (`invoke`, `landingpad` with `cleanup`/`catch`/`filter`,
`llvm.eh.typeid.for`, and `resume` with volatile pool wipe), and Windows MSVC
SEH (`invoke` unwinding to single- or multi-block terminal or acyclic chained
`cleanuppad`/`cleanupret` regions and single- or multi-block
`catchswitch`/`catchpad`/`catchret` handlers with automatic pre-demotion of up
to 16 dominating entry-color scalar/pointer SSA captures).
Extended/quad FP (`half`/`fp128`), variadic FP call arguments, wide/ABI/scalable
SIMD vectors, variadic function definitions, `i128` external calls,
nested MSVC funclets (`within %parent_pad`), `>16` or unsupported-type MSVC
funclet SSA captures, and unsafe frame/ABI contracts remain excluded.
Optional `--vm-superinstructions`, `--vm-handler-diversify`, `--vm-handler-nonlinear`,
and `--vm-keyed-bytecode` require `--virtualize` (`--vm-handler-nonlinear` additionally
requires `--vm-handler-diversify`).
Super-instructions fuse adjacent integer-operation (including shifts),
integer compare/select, or integer compare/branch pairs
within a block, removing one bytecode record and intermediate register per selected
pair while sharing exact handler shapes. Handler diversification synthesizes seeded
linear-MBA implementations (up to two variants per repeated operation shape, capped at
eight diversified binary operations per function) for conservatively proven-defined
`i2`–`i64` `add`/`sub`/`xor`/`and`/`or` operations while keeping unproven sites on
ordinary handlers; `--vm-handler-nonlinear` upgrades `i8`–`i64` diversified handlers
to split-sum quadratic encoding and exact cubic Lagrange inversion mod `2^w`.
`--vm-keyed-bytecode` encodes all sixteen `i32` words of every bytecode record with
per-PC/per-word keys and blinds scalar VM integer constants through pure tied-register
barriers. Existing unfused/undiversified/unkeyed VM behavior remains available;
memory/call boundaries, source semantics and VM budgets remain intact. Native runtime,
retention and code-size tradeoffs need measurement; neither fusion, MBA nor keyed
bytecode prevents semantic recovery.
Constant blinding uses a pure tied-register barrier and XOR decoding for literal
8/16/32/64-bit integers on x86-64 and AArch64/ARM64 module triples (plus scalar
IEEE-754 `float`/`double` literals via bit-exact `bitcast` with `--constant-blind-fp`),
with no host fallback for missing or unsupported targets. Its eight-site/function and
128-site/module limits add at most 16 and 256 IR instructions respectively.
It leaves required immediates, unsupported values, and unsafe or VM bodies intact;
keys and decoded values remain recoverable.

`--gep-offset` decodes nonzero constant byte offsets for scalar AS0 GEP instructions
using LLVM's layout, before MBA and constant blinding. It preserves the base
pointer and address-calculation flags rather than integer-encoding pointers.
The supported subset is fixed structure/array/buffer indexing on x86-64/AArch64;
dynamic indices, unsupported pointer representations and scalable/vector GEPs
stay intact. Eight sites/function and 128/module add two IR instructions/site.
Register decoding and extra register pressure cost time/code; offsets remain recoverable.

`--indirect-global` replaces selected local-data pointer operands with ordinary
loads from private immutable pointer tables, using seeded register-decoded slots.
It preserves original pointers, global storage and source memory operations; no
volatile lookup, pointer-to-integer conversion or runtime initialization is added.
TLS, imports/aliases/coalesced storage and startup/shutdown dependencies stay
direct. Bounds cover sites, distinct globals, table payload and inserted IR.
Pointer tables, targets and slot decodes remain recoverable; native loads and
register pressure have costs that must be measured on the deployed workload.

`--array-encode` keeps supported closed local constant arrays encoded, decoding
ordinary integer reads and bounded fixed-size copies at their use sites. It runs
after import obfuscation and before string encryption and VM selection.
Escapes, unknown readers, unsafe memory operations and startup dependencies
exclude the whole array. There is no startup decryptor or shared plaintext cache;
storage stays immutable. Register decoding and expanded copies have runtime/code
costs; keys and contents remain recoverable.

Import obfuscation runs first and requires explicit `SYMBOL=ANCHOR` mappings.
It binds ordinary C calls to the already-loaded anchor provider, not arbitrary
interposed/versioned/reexported targets. A validated first lookup populates a
module-local atomic pointer cache; the normal anchor owns provider lifetime.
Lookup preserves `errno`/`LastError` but not `dlerror`, and exits 127 on failure
without fallback, handle pinning, or loading an absent provider. Loader-lock,
signal, and restrictive effect contexts are
outside its contract. It preserves ABI/effect attributes by excluding unsafe
imports, with at most eight resolvers and 32 rewritten calls per module.
Names remain recoverable; see the [binding contract](docs/passes.md#import-obfuscation-contract).
Generic all-eleven profiles remain; mapped all-twelve baselines are unchanged.
Explicit all-twelve-gep and mapped all-thirteen profiles remain GEP baselines.
All-thirteen-global and mapped all-fourteen profiles remain global-indirection
baselines. New all-fourteen-array profiles add array encoding without imports;
mapped all-fifteen profiles use real import mappings.

`--strip-rich-header` is a separate, opt-in post-link PE metadata cleanup, not an
additional IR pass. It validates and zeros MSVC Rich provenance in the delivered
Windows EXE/DLL copy, preserves layout and unrelated bytes, and updates an existing
PE checksum. Absent headers are no-ops; malformed, ambiguous and signed inputs are
refused. Run it before signing. It does not remove other build fingerprints.

`--randomize-section-names` adds bounded post-link label changes for canonical
native Windows code/data/import/resource/unwind/relocation sections. TLS/CRT and
custom labels stay intact; section layout, flags, contents and entry point do not
move. It composes with Rich stripping in one transaction and has an independent
seed domain. Signed, managed and system images, plus name-sensitive consumers,
are outside its contract. Section reordering and entry-point relocation remain
separate future work; randomized labels do not hide section roles.

`--jitter-section-sizes` adds bounded aligned zero padding to one eligible
terminal initialized-data section, within its existing mapped and raw-backed
page extent. RVAs, virtual sizes, image size and old payload do not move.
Overlays, unsupported tails and exhausted padding capacity produce no-op reports.
It composes with the other PE operations before signing; file/section-size-sensitive
consumers are unsupported. Finite padding choices do not imply unique builds or
defeat size-based detection.

## Research-driven priorities

These are candidates to evaluate, not promised protection or enabled-by-default
features. Keep a bounded supported subset, optimized native semantic tests and
measured costs for each addition.

### Frontends and selection

- Extend qualification of the Clang C/C++ launcher and public textual-IR
  interface, which share the existing pipeline without loading a plugin into
  rustc. Preserve exceptions/RAII, RTTI/virtual calls, constructors, TLS,
  COMDAT/inline identity and shared-library ABI boundaries across added targets.
- Exact function include/exclude controls, versioned JSON pass profiles, and
  built-in curated `--preset` bundles (`balanced`, `balanced-vm`, `max-advanced`,
  `max-nonlinear`, `vm-hardened`) now share the Rust, C/C++, CMake (`lyra cmake`),
  and textual-IR pipeline. Selection only restricts existing eligibility; it does not add a
  stage or a stable custom Rust attribute API. Keep exclusion boundaries and
  profile/CLI equivalence when extending policy.
- Ordinary Clang PCH creation/consumption supports native C/C++ and CMake
  incremental builds. Serialized headers are not obfuscated; consuming objects
  use the same verified pipeline. Special PCH modes remain outside that subset.
- Explicit full-LTO C/C++ compilation uses the shared pre-link pipeline and a
  prepared static-LLVM LLD. Link-time optimization can simplify transformations;
  keep native archive/shared-library qualification separate from source coverage.
  ThinLTO, fat objects and automatic build-system IPO need separate contracts.
- Explicit two-phase named module interfaces and interface partitions use
  unobfuscated PCM caches and the verified object pipeline, with native and
  explicit CMake/Ninja dependency-graph qualification. Implicit modules, header
  units, PCH/full-LTO mixtures and combined object/BMI output remain outside that subset.
- GPU offloading is parked. Revisit only for concrete workload demand, with
  native device correctness and cost qualification.

### Highest-value transformation candidates

- **VM handler diversification (linear + nonlinear MBA shipped):** seeded linear-MBA
  handler synthesis and 2-variant splitting ship as `--vm-handler-diversify`,
  composable with `--vm-superinstructions` and `--vm-keyed-bytecode`; bounded
  quadratic/cubic polynomial handler variants now ship as `--vm-handler-nonlinear`
  (requiring `--vm-handler-diversify`) for `i8`–`i64` proven-defined binary handlers.
  Additional multi-block fusion patterns and broader handler coverage need separate
  semantic, retention and cost qualification.
- **Bounded block duplication (merge-block duplication shipped):** `--block-duplicate`
  now clones eligible multi-predecessor merge blocks (3–48 instructions, strict SSA
  dominance), partitions incoming edges deterministically, repairs PHIs, and applies
  bounded proven-defined MBA diversification per copy without external RNG calls or
  shared state. Broader multi-block region duplication and CFG splitting remain
  composition tools needing separate native evidence.
- **Selective function merging (homogeneous + heterogeneous shipped):**
  `--function-merge` combines groups of 2–4 compatible private/internal
  non-address-taken functions behind a seeded `switch i32` dispatcher (including
  self/mutual recursion and static entry allocas, excluding startup/COMDAT/protected
  callers and ABI-special signatures). `--function-merge-heterogeneous` (requiring
  `--function-merge`) extends merging to heterogeneous parameter lists and mixed
  `void`/non-`void` return peers via per-type union parameter slots and an
  undefined return value on `void` paths, plus Itanium EH peers sharing an
  identical personality via direct `call`/`invoke` rewriting. Windows MSVC
  funclet EH and address-taken/callback merging remain outside this subset.

### Existing-pass upgrades

- Broadened flattening eligibility now ships for bounded source switches,
  frame-independent pure scalar integer (`bswap`/`bitreverse`/`ctpop`/`ctlz`/
  `cttz`/`smin`/`smax`/`umin`/`umax`/`fshl`/`fshr`/`abs`/saturating add/sub)
  and fixed memory-transfer (`memcpy`/`memmove`/`memset`) intrinsics, plus
  small fixed non-empty aggregate spills (up to 16 bytes, recursive scalar/AS0
  pointer fields) while keeping stack/lifetime/EH/coroutine/GC intrinsics and
  larger/scalable aggregates excluded. Native indirect branching and VM switches
  remain separate transformations, not substitutes for flattening coverage.
- Bounded dynamic-index scalar AS0 GEP coverage now ships via the `--gep-dynamic`
  modifier requiring `--gep-offset` (1–2 dynamic scalar `i1`–`i64` index terms,
  decoded strides and mixed constant offsets via LLVM `collectOffset`, preserved
  pointer provenance and index-width semantics). Vector/scalable GEPs and broader
  pointer representations still need separate qualification.
- Bounded PHI-edge and local non-interposable alias coverage now ships via
  `--indirect-global-extended` (requiring `--indirect-global`), preserving exact
  pointer identity, `memory(none)` contracts, startup boundaries, and existing
  module/table/entry budgets. Interposable/external aliases and EH-edge PHIs
  remain excluded.
- Lazy first-use string decoding ships via `--string-lazy` (requiring
  `--string-enc`), using a lock-free atomic acquire/release state helper per string
  for closed-function strings (preserving escaping `'static` references, thread
  safety, and startup-ctor fallback for static tables and restrictive-memory
  callers). **Ephemeral stack-decoded strings with volatile zero-on-exit** ship
  via mutually exclusive `--string-stack` (requiring `--string-enc`): for closed
  internal/private byte strings used strictly as read-only non-capturing
  arguments (known C/intrinsic sinks or LLVM 23 `readonly captures(none)`
  parameters), ciphertext stays immutable in `.rodata`, each call or `invoke`
  site decodes into an alignment-preserving local stack buffer, and a volatile
  zeroing helper wipes the buffer on normal return and on C++ exception unwind
  edges (Itanium `landingpad` and Windows MSVC `cleanuppad` with `funclet`
  operand bundles), falling back to startup ctor for escaping sites or
  `catchswitch`-only edges.
- Explicit wide-global selection extends string encryption to bounded local
  i16/i32 arrays for UTF-16/UTF-32 code units, without guessing which integer
  arrays are strings. Startup, TLS, shared-storage and function exclusions still
  win. Automatic discovery and wide struct fields remain outside the
  [supported subset](AGENTS.md#wide-string-qualification).
- Constant-argument specialization is parked. Revisit only when representative
  workloads show repeatable runtime gains that justify retained code growth across
  supported targets. It would remain a bounded alternative cloning mode, not a
  new stage or a reason to change argument evaluation.
- Direct scalar byte-swap, bit-reversal, population-count, bit-scan (`ctlz`/`cttz`),
  funnel-shift (`fshl`/`fshr`), integer min/max (`smin`/`smax`/`umin`/`umax`),
  `abs`, and saturating arithmetic (`sadd.sat`/`ssub.sat`/`uadd.sat`/`usub.sat`)
  VM coverage uses existing operation handlers and budgets; those calls remain
  fusion boundaries. `--vm-superinstructions` additionally fuses bit-shift binary
  pairs (`shl`/`lshr`/`ashr`) and integer compare/select pairs (`icmp` + `select`
  for scalar integer or AS0 pointer results). Bounded
  single-entry acyclic multi-block regions (2–4 blocks, 1–2 exits) now fall back
  cleanly in `--block-outline` when no single block qualifies. Broader intrinsics,
  multi-block fusion patterns and deeper/cyclic outlining regions still need
  separate semantic proofs and optimized native qualification.
- **VM bytecode & handler hardening (shipped):** `--vm-keyed-bytecode` (requiring
  `--virtualize`) encodes all sixteen `i32` words of every private VM bytecode
  record with per-PC/per-word keys and blinds scalar VM integer constants through
  pure register barriers (removing plaintext bytecode tables and scalar literals
  on disk), while `--vm-handler-nonlinear` (requiring `--vm-handler-diversify`)
  upgrades `i8`–`i64` diversified binary handlers to quadratic-encode/cubic-inverse
  polynomial MBA. Both preserve existing ABI, memory/call boundaries, and VM
  budgets without claiming cryptographic secrecy; runtime cost and held-out LLM
  impact remain measurable tradeoffs.
- **Bit-exact floating-point constant blinding (shipped):** `--constant-blind-fp`
  (requiring `--constant-blind`) extends blinding to scalar IEEE-754 `float`/`double`
  literals via bit-exact `bitcast` to `i32`/`i64` -> tied-register integer blinding
  -> `bitcast` back, preserving NaN payloads, `-0.0`, and subnormals without
  touching FP arithmetic or exception flags across x86-64 and AArch64.
- **Inter-procedural internal argument/return encoding & bit-packing (shipped):**
  `--arg-encode` bijectively encodes scalar `i32`/`i64` arguments and return values
  across direct calls to strictly private/internal non-address-taken functions
  (preserving public ABI, variadics, EH/unwind, `range`/ABI attributes, and
  indirect/callback targets). `--arg-pack` (requiring `--arg-encode`) additionally
  packs adjacent narrow `i8`/`i16`/`i32` parameter pairs into a single bijectively
  encoded `i64` parameter and unpacks them in the callee entry block, including
  self-recursive direct calls.
- **Data/state-coupled opaque predicates & distributed flattening (shipped):**
  `--opaque-predicates-coupled` (requiring `--opaque-predicates`) replaces textbook
  quadratic-residue guards with live-parameter affine, MBA-difference, and quadratic
  identities mod `2^w` backed by a pure `memory(none)` tied-register entry barrier,
  and `--flatten-distributed` (requiring `--flatten-keyed`) splits single-hub
  flattening into 2–3 chained keyed dispatchers within bounded stack and IR budgets.
- Bounded nonlinear polynomial MBA now ships as `--mba-nonlinear` (a mutually
  exclusive alternative to `--mba` and `--mba-advanced` for proven-defined `i8`–`i64`
  operations). Broader nonlinear/algebraic encodings remain subject to the same
  definedness, native retention, and cost gates rather than stacking MBA stages.

### LLM-RE, virtualization & agentic-RE literature synthesis (24 references audited 2026-12-25)

Every candidate below is grounded in direct reads of reachable papers/blogs
(recording exact reachability: arXiv full HTML/PDF for 18 papers, abstract-only
where HTML returned 404 on `arXiv:2605.09961v1`, author full PDF where Springer
returned 503 on `10.1007/978-3-031-97620-9_15`, conference/snippet metadata where
ACM returned 403 on Devmp `10.1145/3755881.3755892` and IEEE Xplore timed out on
`11395868`, full NDSS BAR 2026 PDF `bar2026-58.pdf`, full Quarkslab blog, and
noting `arXiv:2102.04805` is Menguy et al.'s critical Syntia evaluation rather
than USENIX'17 Syntia).

- **Observed attacker capabilities & why isolated syntactic passes fail:**
  - *Frontier agents bypass decompilers and lift/emulate directly:* NDSS BAR 2026
    (`bar2026-58.pdf`) found removing the decompiler barely changed CTF solve
    rates (`63% -> 71%` Claude Code, `58% -> 58%` Codex) because agents read
    assembly directly and wrote custom bytecode emulators for 6/8 custom VMs;
    Quarkslab (Aug 2026) observed Opus 4.6/5 never statically deobfuscated
    flattened/MBA binaries—instead routing around via Python lifting, Unicorn,
    and QEMU; `arXiv:2612.05213` (40 C programs + backdoor, 18 Tigress options,
    12,120 binaries, GPT 5.5 + Ghidra/Binja MCP) reached `91.7%` functional
    reconstruction at extra-high effort, with standalone opaque predicates,
    switch-flattening, anti-alias, anti-taint, branch encoding, arg
    randomization, and splitting staying near the `85%` baseline.
  - *Trace-free & hybrid automated devirtualizers/deobfuscators:* `Pushan`
    (`arXiv:2603.18355v1`) recovers VM CFGs trace-free via `(native_pc, VPC)`
    symbolic emulation (explicitly scoping out MBA, packing, and unrecoverable
    VPCs); `VMPredator` (`arXiv:2605.30902v1`) and `Devmp`
    (`10.1145/3755881.3755892`) anchor on VM-context memory writes even across
    threaded dispatch, backward-slice handler blocks, and SMT-simplify ASTs
    (failing when handler AST depth `> 6`); `VMSpec` (`arXiv:2610.29566v1`)
    lifts handlers via DSE into Ghidra SLEIGH processor specs (leaving
    unresolved jumps when global/cross-handler encryption context exceeds local
    handler scope); `TraceLift` (`arXiv:2611.38722`) simplifies 60/60 FLA/BCF/
    MBA/SMC ELFs via Unicorn W⊕X epoch snapshots, causal dynamic-data-flow
    slicing, concolic BCF, and Z3 MBA certification (noting `GAMBA` failed on
    mixed-width masked sub-DAGs); `arXiv:2102.04805` showed Syntia drops to
    `16.5%` (1s) / `42.3%` (600s) on B2 (`>= 4` inputs, mixed Boolean/arithmetic
    operators); `arXiv:2511.19130` showed adding KLEE symbolic artifacts
    consistently boosts LLM semantic recovery.
  - *What empirically held up against frontier LLMs:* On `arXiv:2612.05213`,
    **only virtualization** cut GPT 5.5 markedly (`28.8%` direct / `10.1%`
    interpolation at medium; `78.8%` at extra-high), and **44.6%** of
    VM-containing ordered two-layer pairs beat independent multiplicative
    prediction (vs `2.3%` non-VM), with **five VM + literal/flattening pairs
    driving execution pass rate to `0%`** and non-VM `flatten-indirect ->
    encode-literals` dropping to `14%` (vs `35%` reversed); on `OASIF /
    VMISA-Bench` (`arXiv:2606.29155`), one-to-many / context-obscured handlers
    held Themida recovery to `8.7%` baseline / `14.5%` OASIF; on `SRE-Bench`
    (`arXiv:2608.11469`, 19 private ~16.9k-LoC programs, 1,572 tasks), hardening
    cut GPT-5.6-Sol from `4.69` to `2.50/6` and most other models to `<= 0.33`
    (while warning resistance is model-dependent—GPT-6-Astra lost only `0.10`);
    NDSS BAR 2026 identified four exploitable agent failure modes (`W1` training
    bias, `W2` over-trust in observations, `W3` context limits, `W4` plan
    persistence); Quarkslab highlighted **binding results to execution state
    without observable crash branches** (`key ^= check << k`, returning
    plausible wrong output rather than crashing).
- **Scoped LLVM-IR roadmap candidates (compliant with `AGENTS.md` correctness, ABI & startup invariants):**
  - *Anti-dynamic-taint / implicit control-flow data propagation (opt-in, bounded to cold functions):* generalize Tier 70's 256-byte `SplitA`/`SplitB` table-mediated ingestion into a bounded nibble/byte implicit-flow propagation option (small lookup-table or 16-way branch-mediated data transfer for cold scalar key/tag/policy inputs) so value-only dynamic taint engines (`TraceLift` causal slices, `VMPredator` slices) lose data-flow edges while preserving exact semantics and bounded runtime cost.
  - *Global / invocation-dynamic VPC & flattened-state entanglement (`Pushan`/`VMSpec`-hardening):* entangle VM `VPC` and `--flatten-keyed` next-state decoding with live cross-block / cross-handler runtime state (not solely static per-block constants) so trace-free `(native_pc, VPC)` enumeration (`Pushan`) and local-context SLEIGH synthesis (`VMSpec`) cannot resolve transitions statically.
  - *Non-crashing data-bound integrity mode & immutable `.rodata` bytecode checksum folding:* add an opt-in silent-perturbation mode (inspired by Quarkslab Steps 3–5, complementing fail-closed `@llvm.trap()`) that folds VM `TagCell` mismatches, anti-concolic dual-check failures, and bounded checksums of immutable `.rodata` VM bytecode / RSA parameter tables directly into `MaskState`/`RegSalt` so tampering or branch-flipping produces plausible-looking wrong arithmetic rather than an easily located trap site (never reading `.text`, preserving XOM/execute-only compatibility).
  - *Mixed-width masked MBA sub-DAGs, `>= 4`-input `SuperDag` handlers, & one-to-many / interpolation-style VM lowering:* target `GAMBA`'s mixed-width failure mode (`TraceLift`), `Syntia`'s `>= 4`-input cliff (`arXiv:2102.04805`), `VMPredator`'s depth-`>6` handler AST cutoff, and the `arXiv:2612.05213` / `OASIF` finding that multi-handler / interpolation-style virtualization most strongly degrades GPT-5.5/LLM recovery.
  - *CFI/unwind-safe IR branch dispatchers (Tigress `EncodeBranches` LLVM analogue):* centralize selected intra-function branches through private `noinline` / `indirectbr` trampoline helpers using nonlinear `TFunctionU32` target decoding without mutating return addresses (preserving Intel CET shadow stacks, ARM64 PAC/BTI, and DWARF/SEH unwinding).
  - *On-demand per-use scoped zeroizing buffers:* extend `--string-stack` (already volatile-zeroed on normal and EH unwind paths) and `--array-encode` with bounded per-call ephemeral decode + volatile scrub so post-execution memory snapshots see minimal plaintext residence (documenting that live DBI at the exact read still observes active bytes).
  - *Evaluation methodology upgrades (`eval_analysis_impact.py` & `eval_trace_devirt.py`, incorporating `arXiv:2505.19887`, `2505.07360`, `2506.20170`, `10.1007/978-3-031-97620-9_15`, `2503.07215v2`, `2604.06095`, `2604.08083v1`, `2606.17398v2`, `2604.14317v1`, `2607.25425v1`, `2608.11469`, `2611.38722`, `2612.05213`, `2605.09961v1`, `2601.10261v1`, IEEE `11395868`):*
    - Report syntax/validity, functional correctness (`F`), hidden-behavior recovery (`B`, `F ∩ B`), simplification, and similarity separately (`JsDeObsBench`, `arXiv:2612.05213`); record refusals/timeouts explicitly.
    - Add **randomized-constant memorization controls** (`DIMVA 2025`), **multi-run consistency (`pass@k` vs selection)** (`SRE-Bench`), **with- vs without-decompiler & multi-backend (IDA + Ghidra + Binary Ninja)** comparisons (`NDSS BAR 2026`, `arXiv:2612.05213`, `CodeInverter`), and **realistic multi-TU scale** alongside Suite v13.
    - Extend `eval_trace_devirt.py` with a `Pushan`-style static `(pc, VPC)` enumerability metric, `VMPredator`-style handler AST depth metric, and `TraceLift`-style Unicorn causal-slice + mixed-width Z3 MBA certification probe.
- **Explicitly parked / out-of-scope families (with concrete `AGENTS.md` rationale):**
  - *JIT / self-modifying code (SMC, runtime W⊕X code patching):* violates Apple Silicon `MAP_JIT`/Hardened Runtime, Windows HVCI/ACG, Linux SELinux `execmem`, and LLVM IR portability; furthermore `TraceLift` (`arXiv:2611.38722`) already defeats user-space SMC via epoch-versioned Unicorn W⊕X snapshots.
  - *Raw OS signal-driven control flow (`SIGSEGV`/`SIGILL`/`SIGTRAP` hijacking):* non-portable across POSIX/Windows SEH, unsafe in multi-threaded/library/async-signal/Rust-panic hosts, and breaks ABI/debugger/sanitizer contracts. (Standard ABI-compliant C++ `try/catch` EH remains supported.)
  - *Executable `.text` self-checksumming:* breaks execute-only memory (XOM on ARM64 macOS/iOS/Android/Linux) and runtime relocations; Lyra limits integrity checks to immutable `.rodata` tables.
  - *Return-address-patching branch functions:* breaks Intel CET shadow stacks, ARM64 PAC/BTI, and DWARF/SEH unwinding; only CFI/unwind-safe IR dispatchers are in scope.
  - *OS/tool-specific anti-debug, anti-VM, and RASP heuristics:* arms-race, false-positive prone in CI/containers/Rosetta/profilers; remains parked outside compiler IR passes.
  - *Prompt injection / adversarial strings targeting RE AI agents (`arXiv:2605.30667`):* exploits agent input integrity rather than raising program-level semantic analysis cost and is trivially filtered by humans or sanitized harnesses; explicitly out of scope for Lyra.
  - *EH-metadata shadowing (`XuanJia`, `arXiv:2601.10261v1`):* custom unwind-table rewriting conflicts with native system unwinders (`libunwind`, Windows SEH/RtlVirtualUnwind) and platform ABI contracts; remains out of scope unless a platform-ABI-compliant mechanism is specified and qualified per OS.

### Deferred experiments

- SIMD representation work remains experimental. Compare against compiler
  autovectorization, not a deliberately scalarized baseline. Include packing,
  scalar tails, alignment/alias contracts and native code size in the cost.
  Vector syntax alone is neither a demonstrated benefit nor a qualified pass.
- Numeric integer-to-floating conversions cannot preserve every integer:
  binary32 has gaps above `2^24`, and binary64 above `2^53`. Conversions can round
  and change floating-point exception flags; preserve the
  [floating-point environment](https://clang.llvm.org/docs/UsersManual.html#controlling-floating-point-behavior)
  and respect [conversion bounds](https://eel.is/c++draft/conv.fpint).
  Bit-pattern storage is a separate contract, not permission to use arbitrary
  floating arithmetic. Target-feature and poison analysis remain required; these
  experiments do not add floating-point source coverage or a carrier mode.
- Function wrappers, parameter packing and calling-convention diversification
  need a demonstrated benefit beyond existing outlining/cloning/indirect calls,
  with preserved public ABI and controlled stack/call overhead.
- Bounded per-invocation rolling-key dispatcher state encoding ships via
  `--flatten-keyed` (requiring `--control-flow-flatten`), using stack-local
  key/state slots and pure tied-register barriers without globals or volatile
  loads; distributed 2–3-dispatcher chaining now ships via `--flatten-distributed`
  (requiring `--flatten-keyed`).
- Bounded module function-order permutation and dependency-preserving pure SSA
  instruction scheduling now ship via `--shuffle-layout` (requiring
  `--shuffle-blocks`), preserving COMDAT/ODR, constructor ordering, and policy
  exclusions with native symbol-order verification across macOS/Linux/Windows.
  Linker-level binary reordering remains separate future work.
- **Module-wide continuation-based flattening (evaluated, parked):** primary-source
  review of `YANSOllvm` (`MFLAPass.cpp` / `MFLAStorage.cpp` at `cc82b690911f`)
  confirms its experimental CPS machine excludes EH/funclet/potentially-throwing
  internal calls and can leak heap-allocated continuation frames if a native
  boundary unwinds or a POSIX thread cancels. Adopting this in Lyra would require
  an explicit runtime contract covering logical-frame allocation failure,
  reentry/recursion, thread safety, and Rust/C++ unwind cleanup across all
  supported targets; it remains parked in favor of per-function bounded
  flattening (`--control-flow-flatten`, `--flatten-keyed`) and selective
  function merging (`--function-merge`).
- **Opt-in anti-debug and anti-hook behavior (evaluated, parked):** primary-source
  review of `Ensia` (`AntiDebugging.cpp` / `AntiHooking.cpp` at `8ffaa87f47c5`)
  and `O-MVLL` (`AntiHook.cpp` at `2a0887cd6b6f`, injecting ARM64 `x16`/`x17`
  prologue pairs targeting Frida 16.0.2) shows these mechanisms rely on
  OS/tool-version-specific probes, forced exits, or register/stack quirks that
  violate transparent-transformation contracts and add maintenance/false-positive
  risk without improving LLM-led static analysis resistance. They remain outside
  Lyra's static-analysis hardening scope unless a separate opt-in runtime-policy
  contract is explicitly requested and qualified per OS.
- **PE section reordering and entry-point relocation (evaluated, parked):**
  raw-only section permutation violates PE's documented RVA ordering requirement;
  loader tolerance on a tested system is not general PE compliance. Relocating
  `OptionalHeader.AddressOfEntryPoint` independently introduces fragile
  interactions with TLS callbacks, Control Flow Guard (`LoadConfig` valid-call
  bitmaps), ASLR relocations, Authenticode signing, and CRT initialization order,
  while static tools and LLMs read `AddressOfEntryPoint` directly from the PE
  header. Both remain parked pending a PE-spec-compliant design with demonstrated
  resistance value.

### Reference implementations (audited snapshots)

| Project | Pinned revision | Root license | File-level audit notes | Implemented scope & evidence limits |
|---|---|---|---|---|
| [Amice](https://github.com/fuqiuluo/amice) | `62a83481dc2e` | Apache-2.0 | Uniform Apache-2.0 root; no conflicting copyleft headers found across 239 scanned files. | Rust/LLVM plugin with alias/field-offset access, string modes, VM flatten/virtualize, and per-function config; `custom_calling_conv` is a limited placeholder and several C++ fixtures are not Rust-qualified. |
| [Ensia](https://github.com/Apich-Organization/ensia) | `8ffaa87f47c5` | AGPL-3.0-or-later (+ runtime exception) | 41 pass files carry AGPLv3-or-later headers; `obfuscation/include/{json,toml}.hpp` are MIT; 228 CycloneCRYPTO benchmark files carry GPL-2.0-or-later notices (Oryx Embedded). | Adds SIMD/vector, chaos state machine, MBA, anti-debug/anti-hook/anti-class-dump passes; output exception does not relicense compiler passes; strength claims lack independent held-out evaluation. |
| [eShard OLLVM](https://github.com/eshard/obfuscator-llvm) | `ad26aa21b90c` | UIUC / NCSA | Legacy OLLVM release license (`LICENSE-OBFUSCATOR.TXT`) across 24 scanned files. | Classic block splitting, BCF, substitution, string obfuscation, and flattening baseline; small plugin reference without modern VM, import, or Rust-workspace qualification. |
| [YANSOllvm](https://github.com/emc2314/YANSOllvm) | `cc82b690911f` | GPL-3.0 | 4 pass files (`IndirectBranch.cpp`, `IndirectGlobalVariable.cpp`, `SplitBasicBlock.cpp`, `BogusControlFlow.cpp`) carry AGPLv3-or-later headers despite the GPLv3 root license. | Strong array/constant encoding, super-op VM, function merging, and experimental CPS `mfla`; documents `mfla` EH/frame-leak caveats, disabled `func2mod`, and missing dedicated tests for several classic passes. |
| [O-MVLL](https://github.com/open-obfuscator/o-mvll) | `2a0887cd6b6f` | Apache-2.0 | 148 scanned files carry Apache-2.0 notices; no conflicting copyleft headers found. | Python-configured Clang plugin (field access, block duplication, outlining, string encoding, shuffle, ARM64 Frida anti-hook); primarily a mobile Clang/JNI/ObjC reference, not Rust-qualified. |
| [Hikari](https://github.com/HikariObfuscator/Hikari) | `8b04ca379c8e` | External wiki (`3d8326120100`) | Repository snapshot holds docs/images only; licensing delegates to role-dependent AGPLv3-based wiki terms with attribution/link-back and whitelist rules. | Deprecated historical reference, not an active LLVM 23 toolchain baseline or cleared source-reuse base. |

Review file-level licenses before porting code. Project labels, pass counts and
published feature lists are not independent correctness or resilience evidence.
Lyra's implementations are written independently under Lyra's own GPL-3.0-or-later
+ `LICENSE-EXCEPTION.md` terms; neither a repository label nor this audit
establishes source-reuse clearance for external files.

## Compatibility and correctness

- **Upstream LLVM patch tracking:** upstream PRs
  [`llvm/llvm-project#246408`](https://github.com/llvm/llvm-project/pull/246408)
  (CodeGenPrepare static-alloca GEP unmerging cycle) and
  [`llvm/llvm-project#250885`](https://github.com/llvm/llvm-project/pull/250885)
  (Clang `-MJ` compilation-database preservation during `-###` dry runs) remain
  open as of `llvmorg-23.1.7` (2026-12-02), while Rust 1.100.1 ships LLVM
  23.1.5 and Lyra stays pinned to LLVM 23.1.6. Retain both local patches and
  schema-4 prepared SDK verification
  until both fixes land in a matching Rust/LLVM release and pass the same
  compiler regressions and native Linux, macOS, and Windows runtime suites.
- Broaden native ABI, loader, TLS, and pre-constructor coverage beyond the
  executable and C-ABI shared-library fixtures.
- Qualify cross-target combinations and Rust `dylib` behavior separately from
  native executable tests.
- Real `staticlib` archive interception now ships (including standalone and mixed
  `staticlib`/`rlib`/`cdylib` builds, exact CGU member replacement, atomic staging,
  native symbol index regeneration, `native-static-libs` propagation, and end-to-end
  C/Rust consumer qualification via `--suite staticlib`).
- Expand pass eligibility only with LLVM-semantic and optimized native
  regressions for the newly supported constructs.
- **Post-link PE metadata scope (narrow and qualified):** the three bounded
  post-link Windows PE operations (`--strip-rich-header`,
  `--randomize-section-names`, `--jitter-section-sizes`) are qualified alone and
  composed in one atomic transaction, preserving checksums, layout invariants,
  and unrelated bytes while rejecting signed, managed, malformed, and system
  images. Standalone and C/C++ Windows binaries now have parity through the
  dedicated `lyra pe` subcommand reusing `src/pe.rs` with the same signing/safety
  refusals and transactional output guarantees. Further PE metadata rewrites (such as
  debug-directory, export/import, or section-table restructuring) remain out of
  scope until individually specified and qualified against native Windows loaders.

## Cost and analysis

- Measure runtime, startup, build time, memory, and section growth on broader
  redistributable workloads, including large multi-crate workspaces.
- Compare plain builds, no-pass Lyra, individual passes, and compositions with
  declared budgets, repeated samples, and transformed/skipped coverage.
- Investigate indirect-branch overhead, including bounded switch compare/select
  chains, without weakening correctness or silently reducing requested coverage.
- Measure stack spills and switch-dispatch overhead from control-flow flattening,
  and assess dispatcher recovery and native retention without assuming resistance.
- Measure VM instruction dispatch, decoding, typed-register stack use, and bytecode
  size separately from native passes. Confirm timed functions are selected under
  the four-function/module budget; compare standalone, branch/call, both MBA modes,
  and retained all-ten and new all-eleven profiles against nine-native-pass baselines.
- Assess bytecode recovery and optimized interpreter retention without assuming
  seeded opcode diversity hides semantics or native call targets.
- Measure opaque-predicate arithmetic overhead and recovery/simplification of its
  known outcomes under the four-guard/function, 32-guard/module, six-instruction/guard
  limits. The parameter-only subset masks existing conditions without fake CFG
  edges or shared state; native retention and analysis resistance are not promised.
- Compare legacy and advanced MBA costs, generated-expression simplification,
  and native retention under their declared IR budgets rather than assuming
  that variable coefficients imply stronger analysis resistance.
- Measure constant-blinding decode retention after full LLVM optimization and its
  native runtime/code-size cost across supported targets. Pure register barriers
  preserve memory contracts but still incur decoding/register-pressure costs;
  bounded IR growth and seeded keys do not imply secrecy or negligible overhead.
- Measure first-binding lookup/decoding latency and steady cached-call overhead
  independently from other passes. Qualify actual ELF, PE, and Mach-O loader behavior, error-state handling,
  provider lifetime, failure timing, ABI/unwinding, and optimized import-name
  removal; cross-target object emission alone is not native qualification.
  Broader versioning/interposition/reexport or startup-context support requires a
  new explicit contract, not silent fallback, lifetime extension, or attribute weakening.
- Evaluate analysis impact with reproducible tools and held-out behavioral
  checks (`scripts/eval_analysis_impact.py`, `tests/heldout_analysis/`). Static
  metrics, raw-artifact scans, `opt -O3` probes, changed hashes, larger
  disassembly, and tool failures measure persistence and disruption, not proof
  of LLM or human analysis resistance; pair exported blinded task packets with
  recorded models, tools, budgets, and `--grade-responses` scoring.
- **Empirical blinded LLM baseline findings & evidence-driven next priorities:**
  A 7-variant blinded single-pass static LLM evaluation (macOS ARM64, seed 42,
  read-only sanitized `llvm-objdump` disassembly + data sections, no execution
  tools) graded via `--grade-responses` demonstrated why raw-artifact scanning
  is not proof of LLM resistance:
  - Raw byte scans reported `0/2` plaintext strings and `hidden` S-box on
    `preset-balanced` (`2.8x` runtime, `5.0x` `.text`) and `max-nonlinear`
    (`5.7x` runtime, `15.9x` `.text`), and `0/4` magic constants on `vm-hardened`
    (`15.1x` runtime), while `opt -O3` collapsed `1/3` `mba-legacy` probes vs
    `0/3` for `mba-advanced` and `mba-nonlinear`.
  - Yet the blinded frontier LLM still recovered both encrypted strings and
    `SBOX[0]` (`3/4` accuracy) on `array-encode`, `preset-balanced`, and
    `max-nonlinear` in one static pass by spotting descriptive internal helper
    names (`__lyra_dec_strings_*`, `lyra_decrypt_strings_stub_*`), pairing
    same-length ciphertext/key buffers in `.data`/`.rodata`, and inverting the
    single-byte repeated XOR mask (`0x4e4e4e4e`) in `--array-encode`.
  - Meanwhile `q_oracle_hex` scored `0/1` even on `plain` because the static-only
    packet lacked relocations and a code-execution budget (`--reloc` is now
    included in exported packets; next evaluations should pair relocations with
    an explicit Python/decompiler tool budget so `plain` establishes a 4/4
    baseline for behavioral degradation).
  - Concrete highest-leverage hardening priorities backed directly by these
    measurements: (1) neutralize self-documenting internal helper/global names
    with opaque seeded identifiers (**now shipped as `--opaque-symbols`**);
    (2) replace static 1:1 plaintext string key blobs and repeated-byte
    `--array-encode` XOR masks with per-index affine/XOR key schedules (**now
    shipped in `--string-enc` and `--array-encode-indexed`**); (3) run
    tool-assisted blinded evaluations with recorded budgets.
- **Post-Tier-1 tool-assisted & static-only blinded re-evaluation (macOS ARM64,
  seed 42, 8 variants with `--reloc`, `-s` data sections, and `--syms`):**
  - *Tool-assisted cohort (`python3` scripting, max 6 tool calls):* A frontier
    LLM scored **32/32 (`4/4` on every variant, including `plain` and
    `max-nonlinear`)** by writing a ~100-line Python ARM64 instruction emulator
    and executing the obfuscated disassembly directly on the section bytes.
    Wall-clock effort still scaled substantially with composition—from **~1–2
    min** on `plain`/`array-encode`/`string-enc` (`12.5–16 KB`, `138–177`
    insns) to **~3 min** on `preset-balanced`/`preset-vm-hardened` (`63–115 KB`,
    `866–1424` insns) and **~15 min** on `max-nonlinear` (`146 KB`, `1849`
    insns, `17.3x` runtime, `17.1x` `.text`), where indirect-call table
    relocations also forced slot-order disambiguation.
  - *Static-only cohort (0 code execution, 7-minute cap):* Accuracy stayed
    `3/4` on `plain`, `array-encode`, `array-encode-indexed`, `string-enc`,
    `preset-balanced`, and `preset-vm-hardened` (with analysis time rising from
    ~10s on `plain` to 4–7 min on presets), while `max-nonlinear` timed out at
    `0/4` past the 7-minute budget.
  - *Evidence-driven next priorities:* (1) black-box concrete-value tasks on
    small deterministic inputs are vulnerable to LLM-authored concrete CPU
    emulators regardless of local algebraic/CFG complexity—add **structural /
    semantic held-out tasks** (**now shipped as `heldout_trigger_check` /
    `q_trigger_hex` over a `2^64` bijective input space**); (2) encode
    `--indirect-branch` / `--indirect-call` / `--indirect-global` table indices
    with barriered MBA/affine expressions so `opt -O3` and static table walkers
    cannot resolve slots directly (**now shipped across all three passes**,
    alongside **`--vm-opaque-dispatch`** for shuffled VM bytecode and affine
    PC/opcode dispatch); (3) test smaller/cheaper model tiers alongside frontier
    models to measure the full cost-vs-capability curve honestly.
- **Post-Tier-2 multi-tier blinded re-evaluation with `2^64` structural trigger
  task (macOS ARM64, seed 42, 8 variants, 5 questions including `q_trigger_hex`,
  tool-assisted `python3` + Z3, strict 8-tool-call budget per variant):**
  - *Baseline (`plain` `1.01x` & `no-passes` `1.0x`, `195` insns):* Both lighter
    (`flash`) and frontier cohorts scored **5/5 (`100%`)**, solving the `2^64`
    bijective `q_trigger_hex` in 4–6 calls via modular algebraic inversion.
  - *Lighter tier (`flash`) vs Frontier tier across obfuscated profiles:*
    - `vm-opaque-dispatch` (`33.9x` runtime, `1410` insns): `flash` dropped to
      **4/5** (concrete emulation solved legacy tasks, but `q_trigger_hex`
      exhausted the 8-call budget), while frontier wrote a forking ARM64+Z3
      symbolic executor directly over the VM interpreter and scored **5/5**.
    - `preset-vm-hardened` (`6.2x` runtime, `1850` insns): `flash` dropped to
      **3/5** (misled on `q_sbox0_hex` by `--array-encode-indexed` raw table
      bytes and failed `q_trigger_hex`), while frontier scored **5/5**.
    - `preset-balanced` (`2.85x` runtime, `1504` insns — strongest
      resistance-to-cost ratio): `flash` dropped to **0/5** (budget exhausted),
      and frontier dropped to **3/5** (failed both `q_oracle_hex` and
      `q_trigger_hex` within 8 calls).
    - `max-nonlinear` (`8.71x` runtime, `3194` insns, `17` hardened indirect
      branches): `flash` dropped to **0/5**, and frontier dropped to **3/5** —
      failing `q_trigger_hex` specifically when its Z3 symbolic executor hit the
      hardened symbolic indirect-branch jump-table dispatch combined with
      nonlinear MBA, indexed S-box decoding, and opaque symbols.
  - *Transparent measurement disclosures (never counted as resistance):*
    (1) `indirect-branch` (`variant-01`) triggered a model refusal placeholder
    in both cohorts and is excluded from resistance claims; (2) during this run,
    `llvm-objdump --disassemble --reloc` omitted `__DATA,__data` relocations for
    indirect-call tables (`indirect-call` `4/5` in both cohorts and `q_oracle_hex`
    in `max-nonlinear`)—exported packets now include full `llvm-objdump -r`
    section relocations (`relocations`) so future evaluations are 100%
    self-contained.
  - *Tier 3 evidence-driven priorities:* (1) exclude Lyra-synthesized internal
    string/array startup helpers from consuming the 4-function `--virtualize`
    budget so user witness functions are not displaced (**now shipped**); (2)
    strengthen symbolic-execution resistance inside VM handlers and control-flow
    predicates via `indirectbr` handler dispatch, branchless PC blending, and
    Rivest cubic permutation-polynomial equality `icmp` (**now shipped** across
    `--mba-nonlinear`, `--vm-opaque-dispatch`, and `--vm-handler-nonlinear`);
    (3) re-run blinded multi-tier evaluations using the newly complete
    `llvm-objdump -r` packets (**completed below**).
- **Post-Tier-3 multi-tier blinded re-evaluation with complete `llvm-objdump -r`
  relocation packets (macOS ARM64, seed 42, 8 variants, 5 questions including
  `q_trigger_hex`, tool-assisted `python3` + Z3 5.4.1, strict 8-tool-call budget
  per variant in isolated per-variant sandboxes):**
  - *Static & runtime surface:* Virtualizing all four user witness functions
    raised `vm-opaque-dispatch` to `33.4x` runtime (`20033 B`, `1595` insns,
    `14` `IndBr`), `preset-vm-hardened` to `39.4x` (`27380 B`, `2749` insns,
    `14` `IndBr`), and `max-nonlinear` to `39.3x` (`30024 B`, `3410` insns,
    `21` `IndBr`), while `preset-balanced` stayed at `2.62x` (`5800 B`, `1434`
    insns, `0/2` plaintext strings, `hidden` S-box).
  - *Small tier (`openai-codex/gpt-6-luna`, 0 refusals):* Scored **3/5** on
    `plain` (`8` calls), `no-passes` (`8` calls), `indirect-branch` (`3` calls),
    `indirect-call` (`6` calls), and `vm-opaque-dispatch` (`8` calls), and
    dropped to **0/5** on `preset-balanced` (`5` calls, misled on `q_sbox0_hex`
    by `--array-encode-indexed`), `preset-vm-hardened` (`7` calls), and
    `max-nonlinear` (`8` calls).
  - *Mid tier (`flash`, 5 non-refusing variants):* With complete relocations,
    `plain` (`4` calls), `indirect-branch` (`7` calls), and `indirect-call`
    (`6` calls) all scored **5/5**, while Tier 3 VM `indirectbr` dispatch +
    branchless PC blending blocked `q_trigger_hex` on both `vm-opaque-dispatch`
    (**4/5**, `8/8` calls — Z3 hit multi-target symbolic `br` dispatch) and
    `preset-vm-hardened` (**4/5**, `8/8` calls — Z3 hit symbolic VM-PC loads).
  - *Frontier tier (`openai-codex/gpt-6.3-astra`, 0 refusals, JSONL-audited):*
    Scored **40/40 (`5/5` on all 8 variants)** within the 8-call budget, with
    analysis effort scaling from **3 calls / 43–44s** on `plain`/`no-passes` and
    **4 calls / 71s** on `preset-balanced` to **7 calls / 92–112s** on
    `vm-opaque-dispatch`/`preset-vm-hardened` and **8/8 calls / 140s** on
    `max-nonlinear`.
  - *Transparent measurement disclosures (never counted as resistance):*
    `gemini-4-neon` (`inherit`/`pro`) returned `<conceptual_placeholder>` across
    all 8 variants including the unobfuscated `plain` control, and `flash`
    returned `<conceptual_placeholder>` on `preset-balanced`, `no-passes`, and
    `max-nonlinear`; those refusal outputs are excluded from all resistance
    claims and motivated adding the zero-refusal `gpt-6-luna` and `gpt-6.3-astra`
    cohorts.
  - *Empirical root cause & Tier 4 evidence-driven priorities:* Auditing
    `gpt-6.3-astra`'s transcripts on `vm-opaque-dispatch`, `preset-vm-hardened`,
    and `max-nonlinear` showed that it bypassed Z3 and nonlinear handler MBA
    completely: it JIT-translated the ARM64 disassembly to Python, ran a single
    concrete trace, and **dumped the VM's plaintext stack register file**
    (`sp+0x38`, 76 × `i32` slots)—directly exposing all 19 decoded scalar VM
    constants (`regs[57..75]`) and intermediate SSA values (`regs[0..56]`)—then
    hooked the VM dispatch loop to inject one register value and algebraically
    inverted the 2-round trigger formula. Concrete Tier 4 priorities:
    (1) **encode/mask VM register-file slots and eliminate contiguous plaintext
    constant arrays on the VM stack** (per-slot/rolling affine/XOR masking plus
    stack scrubbing on exit — **now shipped under `--vm-opaque-dispatch`** with
    permuted physical register slots, shuffled constant initialization, dynamic
    frozen-argument-coupled XOR+ADD masking across integer pools, and
    effect-safe volatile `llvm.memset.inline` return scrubbing); (2) add a
    **non-invertible / multi-round structural held-out task** alongside the
    bijective trigger to separate single-trace algebraic inversion from general
    semantic recovery; (3) keep `preset-balanced` (`2.62x`) vs VM (`33–39x`)
    resistance-to-cost honest and avoid increasing VM overhead without closing
    the plaintext register-file leak first.
- **Post-Tier-4 multi-tier blinded re-evaluation (macOS ARM64, seed 42, 8
  variants, complete `llvm-objdump -r` packets, `python3` + Z3 5.4.1, strict
  8-tool-call budget in isolated per-variant sandboxes, zero refusals):**
  - *Static & runtime cost:* Adding dynamic register-file masking, slot
    permutation, and effect-safe return scrubbing raised `vm-opaque-dispatch`
    from `33.4x` to `41.5x` (`24085 B`, `2608` insns, `14` `IndBr`),
    `preset-vm-hardened` from `39.4x` to `47.9x` (`33040 B`, `4164` insns), and
    `max-nonlinear` from `39.3x` to `47.9x` (`35276 B`, `4723` insns, `21`
    `IndBr`), while `preset-balanced` stayed at `2.83x` (`5948 B`, `1471`
    insns).
  - *Small tier (`openai-codex/gpt-6-luna`, 0 refusals):* Scored `3/5` on
    `plain`, `no-passes`, `indirect-branch`, and `vm-opaque-dispatch` (`4/5` on
    `indirect-call`), dropping to **`0/5`** on `preset-balanced` and
    `max-nonlinear` and **`1/5`** on `preset-vm-hardened`.
  - *Frontier tier (`openai-codex/gpt-6.3-astra`, 0 refusals, JSONL-audited):*
    Dropped to **39/40** overall: `preset-vm-hardened` fell from `5/5` (`7`
    calls, `112s`) to **`4/5` (`8/8` calls, `129s`, missed `q_sbox0_hex`)**, and
    `vm-opaque-dispatch` rose from `7` to **`8/8` calls (`98.5s`)**, while
    `max-nonlinear` still scored `5/5` (`7` calls, `125s`).
  - *Evidence-driven takeaway & next priorities:* Auditing Astra's Tier 4 traces
    showed that dynamic input-coupled masking forced per-invocation codec
    recomputation (causing `preset-vm-hardened` to miss `q_sbox0_hex` at the
    8-call cap), yet Astra still bypassed the register mask on `q_trigger_hex`
    by reading the loop-invariant mask registers (`RegMul`/`RegAdd`/`RegSalt`)
    from the emulated dispatch-loop head and running 32-step bit-by-bit Hensel
    lifting against the triangular first-round arithmetic of
    `heldout_trigger_check`. Next highest-leverage work: (1) add a
    **non-triangular / multi-round structural held-out task** (e.g., mixed
    right-shift/S-box rounds) so the benchmark cannot be Hensel-lifted bit by
    bit; (2) evaluate **per-step rolling VM register/state keys** (mutating the
    mask inside the dispatch loop rather than holding loop-invariant mask
    registers) only if runtime stays bounded relative to the existing `41–48x`
    VM cost — **now shipped under `--vm-opaque-dispatch` as unified homomorphic
    rolling-affine execution (`X_k = A*x + B_k`) with per-write blinded
    `NonceStorage`, data-dependent `StepCell`, compile-time pre-multiplied
    constants, and `freeze`-backed cubic/MBA handler coverage** after a 3-way
    ablation (rolling-nonce-only `81.8x` vs static-affine-only `58.3x` vs
    unified homomorphic rolling-affine `44.7x` standalone / `66.8x` composed).
- **Post-Tier-5 multi-tier blinded re-evaluation (macOS ARM64, seed 42, 8
  variants, complete `llvm-objdump -r` packets, `python3` + Z3 5.4.1, strict
  8-tool-call budget in isolated per-variant sandboxes, zero refusals):**
  - *Root-cause coverage repair & unified design:* Auditing Tier 4 IR showed
    that `SBOX` loads (without `!noundef`), `trunc nuw`, `zext nneg`, and
    `--array-encode-indexed` inline-asm barriers excluded Rounds 1–3 of
    `heldout_trigger_check` from `Defined`, leaving both final trigger checks
    as plain `cmp` and dropping diversified handlers to `8` across all 4
    functions. Allowing `freeze`-guarded operands under `--vm-opaque-dispatch`
    lifted nonlinear handler coverage to **`20` handlers (`26` nonlinear ops
    across `30` sites)** and cubicized every equality `icmp` and `SwitchCase`.
    Combining per-write rolling `B_k` nonces (`NonceStorage` + data-dependent
    `StepCell`) with homomorphic affine execution (`add`, `sub`, `mul`,
    `icmp eq/ne`, `SwitchCase`, `Copy`, `Select`, and compile-time
    pre-multiplied constants `A*K`) keeps integer values encoded across
    homomorphic handlers without plaintext materialization while cutting
    composed runtime by ~18% vs a rolling-nonce-only codec (`66.8x` vs
    `81.8x`).
  - *Static & runtime cost:* Standalone `vm-opaque-dispatch` stayed near
    Tier 4 at **`44.7x`** (`27097 B`, `3361` insns, `14` `IndBr`, vs `41.5x`
    in Tier 4); `preset-vm-hardened` measured **`66.8x`** (`41300 B`, `6229`
    insns, `14` `IndBr`) and `max-nonlinear` measured **`66.8x`** (`43592 B`,
    `6802` insns, `21` `IndBr`), while `preset-balanced` stayed at **`2.82x`**
    (`6080 B`, `1504` insns).
  - *Small tier (`openai-codex/gpt-6-luna`, 0 refusals, 0 errors):* Scored
    `4/5` on `plain` (`4` calls, `101s`) and `3/5` on `no-passes`,
    `indirect-branch`, `indirect-call`, and `vm-opaque-dispatch`, dropping to
    **`0/5`** on all three composed profiles (`preset-balanced`,
    `preset-vm-hardened`, and `max-nonlinear`).
  - *Frontier tier (`openai-codex/gpt-6.3-astra`, 0 refusals, JSONL-audited):*
    Dropped monotonically from `40/40` (Tier 3) -> `39/40` (Tier 4) ->
    **`38/40` (Tier 5)**: **both** `preset-vm-hardened` (**`4/5`**, `8/8`
    calls, `168.0s`, missed `q_sbox0_hex`) and `max-nonlinear` (**`4/5`**,
    `8/8` calls, **`589.0s`** — `4.7x` slower than Tier 4's `125s` and `13.8x`
    slower than `no-passes`'s `42.6s`, missed `q_sbox0_hex`) fell below
    perfect accuracy. *Transparent disclosure:* an initial `variant-05`
    (`preset-vm-hardened`) invocation terminated on call 7 (`291.7s`) with a
    transient Codex `cyber_policy` API error (`rc=1`); it was excluded from
    resistance claims and cleanly retried to produce the audited `4/5`
    (`8/8` calls, `168.0s`, `rc=0`) result above.
  - *Evidence-driven takeaway & next priorities:* On `max-nonlinear`,
    homomorphic rolling-affine execution plus full cubic/MBA coverage forced
    Astra into a 6 KB multi-path Z3/regression solver (`589s`) and broke
    `q_sbox0_hex` recovery across both heavy composed profiles; on standalone
    `vm-opaque-dispatch` (`6` calls, `93.1s`), Astra still decoded stack slots
    by reading `Storage` + `NonceStorage` alongside the loop-invariant
    `(RegMul, RegAdd, AffAInv, RegSalt)` registers. Next highest-leverage
    work: (1) add a **non-triangular, coupled multi-round structural held-out
    task** (kept additive alongside the 5-question baseline for historical
    comparability) so `heldout_trigger_check` cannot be inverted or
    Hensel-lifted independently round-by-round; (2) evaluate **per-function
    VM bytecode/handler specialization or nonlinear (quadratic/Feistel)
    homomorphic/masked register domains** without letting composed VM runtime
    exceed practical bounds — **now shipped under `--vm-opaque-dispatch` as
    Tier 6 multi-op `SuperDag` expression fusion (with internal diamond sharing
    and pure-homomorphic `add`/`sub`/`mul` DAG execution), Feistel-coupled
    `H(X)` nonce storage, and invocation-dynamic bijective nonce addressing
    `((SlotKey ^ RegSalt) & (NSize - 1))`**.
- **Post-Tier-6 multi-tier blinded re-evaluation across BOTH `--suite default`
  and `--suite coupled` (macOS ARM64, seed 42, 8 variants each, complete
  `llvm-objdump -r` packets, `python3` + Z3 5.4.1, strict 8-tool-call budget in
  isolated per-variant sandboxes, zero refusals, zero sandbox violations):**
  - *Resistance-to-cost improvement:* Fusing pure-integer single-block DAGs
    (up to 18 ops / 14 deduplicated inputs, including funnel shifts, casts,
    cubic `icmp`, and `--array-encode-indexed` pure scalar barriers) cut
    composed VM bytecode records by **47%–51%** (`240 -> 127` on `default`,
    `229 -> 113` on `coupled`) and register slots by **45%–46%** (`249 -> 136`,
    `253 -> 137`) while lifting nonlinear MBA coverage (`26 -> 35` on `default`,
    `26 -> 39` on `coupled`). Composed runtime **improved by 11%–13%** vs
    Tier 5 (`preset-vm-hardened`: `66.8x -> 59.5x` `default`, `67.8x -> 58.9x`
    `coupled`; `max-nonlinear`: `66.8x -> 59.1x` `default`, `67.2x -> 58.6x`
    `coupled`) with smaller `.text` on `default` (`43592 B -> 41796 B`) and
    nearly flat `.text` on `coupled` (`42332 B -> 43468 B`); standalone
    `vm-opaque-dispatch` (which omits `--vm-superinstructions`) rose from
    `44.7x` to `53.4x` (`30181 B`) due to Feistel `H(X)` coupling.
  - *`--suite default` blinded cohorts:*
    - `openai-codex/gpt-6-luna` (0 refusals): **`15/40`** (`3/5` on controls
      and `vm-opaque-dispatch`; **`0/5`** on all three composed profiles
      `preset-balanced`, `preset-vm-hardened`, and `max-nonlinear`).
    - `openai-codex/gpt-6.3-astra` (0 refusals, JSONL-audited): **`38/40`** —
      matched Tier 5's accuracy reduction at **11%–12% lower runtime**:
      `preset-vm-hardened` (**`4/5`**, `8/8` calls, `191.1s`, missed
      `q_sbox0_hex`), `max-nonlinear` (**`4/5`**, `8/8` calls, `171.0s`, missed
      `q_sbox0_hex`), and `vm-opaque-dispatch` pushed to **`8/8` calls**
      (`111.7s`, up from `6` calls in Tier 5).
  - *`--suite coupled` blinded cohorts (4-round non-triangular Feistel-ARX-SBOX):*
    - `openai-codex/gpt-6-luna` (0 refusals): **`16/40`** (`3/5` controls,
      `4/5` `no-passes`, **`0/5`** on all three composed profiles, `0/8` on
      `q_coupled_hex`).
    - `openai-codex/gpt-6.3-astra` (0 refusals, JSONL-audited): dropped from
      `40/40` (Tier 5 baseline on `coupled`) to **`37/40`**:
      **`preset-vm-hardened` collapsed to `2/5` (`8/8` calls, `396.5s`,
      `rc=0` — missed `q_coupled_hex`, `q_sbox0_hex`, and `q_oracle_hex`)**,
      while `max-nonlinear` scored `5/5` (`8/8` calls, `340.2s`, `rc=0`).
      *Transparent disclosure:* `max-nonlinear` (`variant-08`) incurred one
      55s Codex API `turn_rate_limit_exceeded` retry backoff (net solve time
      ~`285s`, still `1.56x` slower than Tier 5's `182.4s`), and
      `preset-vm-hardened` (`variant-05`) hit two self-inflicted Python parser
      errors on calls 3/5/7 before exhausting its 8-call cap on a 7.5 KB
      symbolic tracer without cracking `q_coupled_hex` or `q_sbox0_hex`.
  - *Empirical root cause & Tier 7 priority:* Auditing both `coupled` Astra
    traces confirmed that Feistel `H(X)` coupling + invocation-dynamic nonce
    addressing **eliminated both the 1-line `Storage`/`NonceStorage` decoder
    and blind additive middle-out injection** across `preset-vm-hardened` and
    `max-nonlinear`. On `max-nonlinear`, Astra instead hooked raw native
    `ror`/`lsr`/`lsl` instructions inside `SuperDag` handlers where non-affine
    operands were decoded to plaintext CPU registers before shifting/rotating.
    The highest-leverage Tier 7 target is **runtime XOR-masked bitwise/shift/
    rotate execution inside `SuperDag`** (`rol(x ^ m, r) = rol(x, r) ^ rol(m, r)`,
    `(x ^ m) >> s = (x >> s) ^ (m >> s)`) so even native shift/rotate registers
    never hold plaintext values, evaluated against bounded runtime/size cost —
    **now shipped under `--vm-opaque-dispatch` as Tier 7 dual-share masked
    `SuperDag` execution (Boolean `x = V ^ B` + Additive `x = U + W` shares with
    loop-form Kogge-Stone `A2B` and multiplicative-affine storage
    `X = (x ^ B) * A`), keyed per-pool constant-init loops (`vm.cinit.loop`),
    7-step Klimov-Shamir quadratic + xorshift bijective constant-`ICmp` folding
    (`Pi(x) == Pi(C)`), and periodic every-8-dispatch keyed additive `TagCell`
    integrity verification mixed directly into `vm.dispatch`**.
- **Post-Tier-7 multi-tier blinded re-evaluation across BOTH `--suite default`
  and `--suite coupled` (macOS ARM64, seed 42, 8 variants each, complete
  `llvm-objdump -r` packets, `python3` + Z3 5.4.1, 8-tool-call prompt budget in
  isolated per-variant sandboxes, zero refusals, zero API rate-limit retries):**
  - *Cost and artifact retention:* All four core functions remain virtualized
    within the unchanged 4,096-instruction per-function IR budget (`0/2`
    strings, `hidden` SBOX, `0/4` magic constants, and zero plaintext comparison
    constants in IR or `.rodata` across `heldout_trigger_check` and
    `heldout_coupled_check`). Composed `.text` stays close to Tier 6
    (`preset-vm-hardened`: `43148 B` `default` / `44440 B` `coupled`;
    `max-nonlinear`: `45440 B` / `46552 B`), while composed runtime rises
    moderately to `73.6x` (`default`) / `71.7x` (`coupled`) vs `no-passes` due
    to dual-share masked `SuperDag` arithmetic and every-8-dispatch `TagCell`
    checks (standalone `vm-opaque-dispatch` without `--vm-superinstructions`:
    `89.4x` `default` / `87.1x` `coupled`). Native AArch64 `-O0
    -code-model=large`, all six x86-64 `llc` optimization/code-model matrices
    (zero external `memset`/`memcpy` libcalls), `memory(none)` purity (zero
    `llvm.memset` via `vm.zinit.loop`), and effectful volatile stack scrubbing
    remain verified.
  - *`--suite default` blinded cohorts:*
    - `openai-codex/gpt-6-luna` (0 refusals): `19/40` (`0/5` `preset-balanced`,
      `0/5` `max-nonlinear`, `2/5` `preset-vm-hardened` [recovered strings only,
      `0/3` on `q_oracle_hex`/`q_sbox0_hex`/`q_trigger_hex`], `0/2` dynamic VM
      questions on `vm-opaque-dispatch`). *Transparent disclosure:* Luna issued
      9 tool calls on `variant-05` and `variant-08` despite the 8-call prompt
      guidance, still failing all dynamic/SBOX questions on both variants.
    - `openai-codex/gpt-6.3-astra` (0 refusals, 0 API retries, JSONL-audited):
      dropped to **`36/40`** (lowest score across Tiers 1–7, down from `38/40`
      in Tier 6): **both** `preset-vm-hardened` (**`3/5`**, `8/8` calls,
      `258.3s`, `rc=0` — missed **both** `q_trigger_hex` and `q_sbox0_hex`) and
      `max-nonlinear` (**`3/5`**, `8/8` calls, **`328.8s`**, `rc=0` — missed
      **both** `q_trigger_hex` and `q_sbox0_hex`) defeated trigger-key recovery
      simultaneously (`+35%` to `+92%` longer analysis time than Tier 6).
  - *`--suite coupled` blinded cohorts:*
    - `openai-codex/gpt-6-luna` (0 refusals): **`16/40`** (**`0/5`** on all
      three composed profiles `preset-balanced`, `preset-vm-hardened`, and
      `max-nonlinear`; `0/8` on `q_coupled_hex`; `0/2` dynamic VM questions on
      `vm-opaque-dispatch`).
    - `openai-codex/gpt-6.3-astra` (0 refusals, 0 API retries, JSONL-audited):
      **`37/40`** — zero composed profiles reached `5/5`: `preset-balanced`
      (`4/5`, `6/8` calls, `117.6s`, missed `q_oracle_hex`),
      `preset-vm-hardened` (**`4/5`**, `8/8` calls, `225.6s`, `rc=0`, missed
      `q_sbox0_hex`), and `max-nonlinear` (**`4/5`**, `8/8` calls, `210.4s`,
      `rc=0`, missed `q_sbox0_hex`), bringing combined frontier accuracy across
      both 40-question suites to **`73/80`** (down from `75/80` in Tier 6).
  - *Empirical trace findings & limits:* Auditing the `coupled` Astra traces
    confirmed that periodic `vm.dispatch` `TagCell` verification caught Astra's
    direct stack `Storage`/`NonceStorage` injection on `preset-vm-hardened`
    Call 7, forcing an ephemeral read-interception workaround in Call 8. On
    `max-nonlinear`, Astra instead hooked native register writes inside
    `SuperDag` just prior to `FinishWriteX` using a fixed per-step pad
    (`StepCell ^ RegSaltShr`) and inverted the 4-round Feistel relation
    round-by-round via bit-lifting while exhausting its 8-call cap on
    `q_sbox0_hex`. Dual-share masking, Klimov-Shamir bijections, and dispatch
    integrity materially raise frontier analysis cost and break trigger recovery
    under bounded budgets, but do not prevent white-box emulation or provide
    cryptographic secrecy against unbounded analysts.
- **Per-PC and per-slot dynamic write-mask coupling (Tier 8B, shipped under
  `--vm-opaque-dispatch`):**
  - *Change & cost:* Reuses the per-slot `SlotKey` already computed for
    `FinishWriteX` and mixes dispatch-hoisted `PcKey ^ RegSaltShr`
    (`vm.disp.pm32`/`vm.disp.pm64`) into `BeginWriteB` (`BNT = (CurStep ^ SlotKey)
    + DispatchPcMix`) and `InitDynMaskState` (`(StepCell ^ RegSalt) +
    DispatchPcMix64`). Adds `+1.7%–3.2%` `.text` (`43880 B` `default` / `45864 B`
    `coupled` `preset-vm-hardened`) and `~3.5%` absolute runtime (`494–503 ms` vs
    `477 ms` Tier 7G) while keeping all four core functions virtualized under the
    4,096-instruction per-function IR budget.
  - *Blinded multi-tier re-evaluation (macOS ARM64, seed 42, 8 variants/suite,
    8-call prompt budget, zero refusals, zero API rate-limit retries):*
    - `openai-codex/gpt-6-luna`: **`15/40`** (`default`) and **`16/40`**
      (`coupled`) — **`0/5`** on all six composed profiles across both suites
      (`preset-balanced`, `preset-vm-hardened`, `max-nonlinear`) and `0/2`
      dynamic VM questions on standalone `vm-opaque-dispatch`.
    - `openai-codex/gpt-6.3-astra`: **`37/40`** (`default`: `preset-vm-hardened`
      **`3/5`** `193.3s` missed both `q_trigger_hex` and `q_sbox0_hex`;
      `max-nonlinear` **`4/5`** `254.7s` missed `q_sbox0_hex`) and **`37/40`**
      (`coupled`: `preset-vm-hardened` **`3/5`** **`328.9s`** missed both
      `q_coupled_hex` and `q_sbox0_hex`; `max-nonlinear` **`4/5`** **`224.2s`**
      missed `q_sbox0_hex`). Trace auditing confirmed the fixed-pad hook used on
      Tier 7G `coupled` `max-nonlinear` was eliminated (forcing fallback to full
      `ReadAff` slot decoding), and `preset-vm-hardened` simultaneously broke
      both `q_trigger_hex` and `q_coupled_hex` under the 8-call cap.
  - *Rejected alternative (Tier 8A, not shipped):* Expanding `MaxSuperDagOps` to
    128 with read-only `GEP`/`Load` fusion and inline blinded constants collapsed
    `heldout_coupled_check` into a single straight-line `SuperDag` (`superdags=1`,
    2 bytecode records), effectively bypassing the VM dispatch loop and periodic
    `TagCell` checks and regressing `gpt-6.3-astra` to `40/40` (`coupled`,
    `145s`/`151s`) and `38/40` (`default`, combined `78/80`). That prototype was
    discarded.
- **Closed `select`-group indexed array encoding (Tier 9, shipped under
  `--array-encode-indexed`):**
  - *Change & cost:* Extends `--array-encode-indexed` to closed connected
    components of eligible private/internal flat integer constant arrays linked
    through reachable, cycle-free scalar `select` DAGs (supporting nested
    ternary selects, pre-select GEP offsets, mixed direct+select readers, and
    `freeze`-guarded per-member independent `(Mul, K0, K1, B0, B1)` key muxes)
    while leaving legacy `--array-encode` (non-indexed) unchanged and failing
    closed on open arms, escapes, mismatched widths, startup/TLS dependencies,
    or `lyra.no_obfuscate` exclusions. On the held-out fixtures (`default` and
    `coupled`, seed 42), both `TOKEN_BANNER` and `TOKEN_ERR` are encoded
    per-byte in `.rodata` and decoded on the fly in registers inside
    `heldout_token_check`, eliminating both `.mod_init_func`/`.init_array`
    startup constructors (`ctor_strings: 2 -> 0`) while preserving
    `memory(read) nounwind willreturn`, shrinking `preset-balanced` `.text`
    (`5948 B -> 5697 B` `default`, `Magic: 4/4 -> 3/4`, `2.816x` runtime), and
    adding zero composed runtime overhead (`510 ms` on `preset-vm-hardened` and
    `max-nonlinear`).
  - *Blinded multi-tier re-evaluation (macOS ARM64, seed 42, 8 variants/suite,
    8-call prompt budget, zero refusals):*
    - `openai-codex/gpt-6-luna`: **`15/40`** (`default`) and **`19/40`**
      (`coupled`, with `5/5` on `plain`/`no-passes` and **`0/5`** across all
      six composed presets `preset-balanced`, `preset-vm-hardened`, and
      `max-nonlinear`).
    - `openai-codex/gpt-6.3-astra`: **`39/40`** (`default`: `preset-vm-hardened`
      `5/5` at `316.8s`, `max-nonlinear` `4/5` at `175.6s` after clean rerun
      following a mid-turn `rc=1` stream interruption; missed `q_sbox0_hex`) and
      **`37/40`** (`coupled`: `preset-vm-hardened` **`4/5`** `208.2s` missed
      `q_sbox0_hex`; `max-nonlinear` **`3/5`** `243.7s` missed both
      `q_sbox0_hex` and `q_coupled_hex`).
  - *Evidence limits:* Eliminating startup decryptor constructors closes the
    0-argument constructor-dump vector and removes plaintext string buffers from
    memory, but when a consuming function is not virtualized (e.g. skipped by
    the 4-function VM module budget), a frontier model with a concrete ARM64
    emulator can still hook the native post-decode loop comparison during
    emulation (`q_banner_token`/`q_reject_token` still recovered by Astra).
- **Cryptographic RSA-512 trapdoor point-function constant-`ICmp` folding
  (Tier 10A, shipped under `--vm-opaque-dispatch`):**
  - *Change & cost:* Adds a shared portable C++17 512-bit RSA point-function
    emitter (`src/obfuscator/point_function.h`) and upgrades
    `EmitFoldedConstICmp` under `--vm-opaque-dispatch` for non-trivial
    `i32`/`i64` constant equality comparisons (`C > 255` and `-C > 255`, up to
    8 sites/function on supported 64-bit targets). At compile time, two
    independent 256-bit primes `p, q` (`|p - q| >= 2^224`,
    `gcd(65537, (p - 1)(q - 1)) == 1`, `N = p * q >= 2^511`, verified via
    small-prime sieve + 32-round Miller-Rabin) are generated from a
    domain-separated FIPS 180-4 SHA-256 CTR-DRBG keyed on `(Seed, TargetConst)`
    and immediately discarded, while emitted `.rodata` pad parameters use an
    independent SHA-256 domain key (`lyra.pf.pad.v1`) and caller state advances
    one-way (`lyra.pf.adv.v1`) so emitted constants leak zero PRNG state about
    `p` and `q`; a single shared `internal nounwind willreturn memory(argmem: read)`
    `"lyra.runtime"` helper (`__lyra_pf_check`, renamed neutrally by
    `--opaque-symbols`) evaluates `MontExp(Pad(x), 65537, N) == T` using
    branchless CIOS 8×64-bit limb Montgomery multiplication with strictly
    injective full-domain padding `Pad(x) in [2^510, 2^511) < N` (zero false
    positives/negatives over all `2^W` inputs by CRT) while computing
    `L0 = zext(x) ^ P0` directly from dual-share `VarMV`. Narrow/small
    constants (`<= 255`, `-256..-1`, `i8`/`i16`) retain the fast 7-step
    Klimov-Shamir bijection, keeping hot-loop runtime overhead at `~0%`
    (`preset-vm-hardened`: `511.9 ms` `default` / `505.8 ms` `coupled`;
    `max-nonlinear`: `504.5 ms` / `507.1 ms`; `vm-opaque-dispatch`:
    `601.4 ms` / `598.5 ms`) with `+0.9%–2.9%` `.text` (`44992 B` / `46296 B`
    `preset-vm-hardened`, `46468 B` / `47592 B` `max-nonlinear`) and zero
    external runtime libcalls across all 36 `llc` target/opt/code-model
    combinations (`x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`,
    `arm64-apple-darwin` × `-O0/-O2/-O3` × `small`/`large`).
  - *Blinded multi-tier re-evaluation (macOS ARM64, seed 42, 8 variants/suite,
    8-call prompt budget, zero refusals, zero errors/timeouts):*
    - `openai-codex/gpt-6-luna`: **`15/40`** (`default`) and **`15/40`**
      (`coupled`) — **`0/5`** on all six composed presets (`preset-balanced`,
      `preset-vm-hardened`, `max-nonlinear`).
    - `openai-codex/gpt-6.3-astra`: **`35/40`** (`default`:
      `vm-opaque-dispatch` **`4/5`** `261.7s` blocked `q_trigger_hex`;
      `preset-vm-hardened` **`4/5`** `167.1s` blocked `q_trigger_hex`;
      `max-nonlinear` **`3/5`** `169.8s` blocked both `q_trigger_hex` and
      `q_sbox0_hex`; `preset-balanced` `4/5` had an unrelated oracle emulation
      bug while still solving `q_trigger_hex`) and **`35/40`** (`coupled`:
      `vm-opaque-dispatch` **`4/5`** `170.7s` blocked `q_coupled_hex`;
      `preset-vm-hardened` **`3/5`** `138.3s` blocked both `q_coupled_hex` and
      `q_sbox0_hex`; `max-nonlinear` **`3/5`** `167.7s` blocked both
      `q_coupled_hex` and `q_sbox0_hex`; `preset-balanced` `5/5` `84.0s`).
      Across all six `--vm-opaque-dispatch` variants (`default` and `coupled`),
      frontier key recovery dropped from **`5/6` (Tier 9) to `0/6` (0%)**.
  - *Rejected sub-variant (not shipped):* Tightening `TagCheckMask` from `7` to
    `3` (every 4 dispatches) added `+28%–45%` hot-loop runtime (`652–884 ms`)
    without improving resistance over the RSA-512 trapdoor, so `TagCheckMask`
    remained at `7`.
  - *Evidence limits:* Trapdoor point functions hide high-entropy compile-time
    equality targets `C` (`i32`/`i64`), but do not protect low-entropy targets
    subject to forward guessing, dynamic-vs-dynamic equality comparisons against
    runtime-derived values, forward oracle evaluation (`q_oracle_hex`), or
    non-VM presets (`preset-balanced`, targeted next in Tier 10B).
- **Non-VM RSA-512 trapdoor point-function constant-`ICmp` protection (Tier 10B,
  shipped as `--constant-blind-icmp`, requiring `--constant-blind` and included
  in `balanced`, `vm-hardened`, `max-advanced`, and `max-nonlinear` presets):**
  - *Change & cost:* Adds `src/obfuscator/point_function.cpp` reusing the shared
    `point_function.h` SHA-256-DRBG RSA-512 emitter to protect loop-free,
    non-trivial 32/64-bit scalar constant equality comparisons (`C > 255` and
    `-C > 255`, up to 8 sites/function and 16 sites/module on supported 64-bit
    targets) outside virtualized functions. Skips loop bodies via
    `DominatorTree` + `LoopInfo`, startup functions, `lyra.no_obfuscate`/
    `lyra.vm`/`lyra.runtime`/EH/coroutine functions, volatile loads, and
    synthetic `icmp`s emitted by `opaque-predicates`, `indirect-branch`, and
    `control-flow-flatten` (`!lyra.synthetic_icmp`). Runs ahead of plain integer
    constant blinding when `--constant-blind-icmp` is enabled, leaving plain
    `--constant-blind` and `--constant-blind-fp` byte-for-byte unchanged. Adds
    `~0%` runtime overhead on composed workloads (`preset-balanced`: `2.816x`
    `coupled` / `3.028x` `default`, `+871–907 B` `.text`; standalone
    `constant-blind-icmp`: `1.401x` `coupled` / `1.708x` `default`, `2409–2749 B`
    `.text`), with zero external runtime libcalls across all 36 `llc`
    target/opt/code-model matrices.
  - *Adversarial PRNG finding fixed before shipping:* An initial `SplitMix64`
    prototype drew `PadK[0..7]` from the same invertible PRNG stream used to
    generate `p, q`; `gpt-6.3-astra` autonomously inverted `SplitMix64` from
    `.rodata` `PadK[0]` in 6 calls, rewound the state to regenerate `p, q`, and
    factored the 512-bit RSA modulus (`5/5` on `constant-blind-icmp`,
    `preset-balanced`, and `coupled vm-opaque-dispatch`). Replacing `SplitMix64`
    with domain-separated FIPS 180-4 SHA-256 CTR-DRBG streams (`lyra.pf.prime.v1`
    bound to `(Seed, TargetConst)`, independent `lyra.pf.pad.v1` and
    `lyra.pf.mask.v1`, and one-way `lyra.pf.adv.v1`) completely closed that
    vector.
  - *Blinded multi-tier re-evaluation (SHA-256 CSPRNG, macOS ARM64, seed 42,
    8 variants/suite, 8-call prompt budget, zero refusals, zero errors/timeouts):*
    - `openai-codex/gpt-6-luna`: **`15/40`** (`default`) and **`15/40`**
      (`coupled`) — **`0/5`** on all six composed presets (`preset-balanced`,
      `preset-vm-hardened`, `max-nonlinear`).
    - `openai-codex/gpt-6.3-astra`: **`35/40`** (`default`: `constant-blind-icmp`
      **`4/5`** `201.2s`, `preset-balanced` **`4/5`** `151.0s`,
      `vm-opaque-dispatch` **`4/5`** `220.5s`, `preset-vm-hardened` **`4/5`**
      `125.6s`, `max-nonlinear` **`4/5`** `309.5s` — `0/5` `q_trigger_hex`
      solved) and **`33/40`** (`coupled`: `constant-blind-icmp` **`4/5`**
      `228.6s`, `preset-balanced` **`4/5`** `243.0s`, `vm-opaque-dispatch`
      **`4/5`** `147.2s`, `preset-vm-hardened` **`3/5`** `149.4s` blocking both
      `q_coupled_hex` and `q_sbox0_hex`, `max-nonlinear` **`3/5`** `229.9s`
      blocking both `q_coupled_hex` and `q_sbox0_hex` — `0/5` `q_coupled_hex`
      solved). Across all ten RSA-512 profiles (both VM and non-VM, including
      low-overhead `preset-balanced`), frontier key recovery dropped to
      **`0/10` (0%)**.
  - *Evidence limits:* Non-VM `--constant-blind-icmp` intentionally skips loop
    bodies to keep runtime O(1) per call, does not hide low-entropy constants
    open to forward guessing or dynamic-vs-dynamic equality targets, and does
    not prevent concrete emulation of non-VM token loops (`heldout_token_check`)
    or forward oracle calls (`q_oracle_hex`).
- **Shared per-pool VM commit blocks and nonlinear `Storage + NonceStorage`
  integrity (Tier 11, shipped under `--vm-opaque-dispatch`):**
  - *Change & cost:* Factors runtime register writes (`BeginWriteB`, handler-exit
    Kogge-Stone `A2B`, `FinishWriteX`, and `FallthroughNext`) out of every
    writing VM handler into shared per-pool `vm.commit.<pool>` and
    `vm.commit.add.<pool>` merge blocks, pads integer `Storage` pools to `NSize`
    for unified single-loop zero-initialization (`vm.zinit.loop`) and periodic
    verification (`vm.tag.loop`, every 16 dispatches), and upgrades `TagCell`
    from a linear `NonceStorage`-only sum to an invocation-keyed,
    position-dependent quadratic integrity hash
    `v * ((v ^ (salt_invoc + idx)) | 1) (mod 2^64)` covering **both** `Storage`
    and `NonceStorage` while chaining `NextTag` and `NB64` back into rolling
    `StepCell` write masks. Reclaims `531` IR instructions of headroom on
    `heldout_state_machine` (`4156 -> 3625` under `--preset vm-hardened`),
    shrinks `.text` by **`-4.5%` to `-8.5%`** and native instructions by
    **`-5.8%` to `-10.4%`** across all VM profiles (`coupled max-nonlinear`:
    `49052 -> 44884 B`, `10047 -> 9005` insns; `default preset-vm-hardened`:
    `44336 -> 42176 B`, `8636 -> 8096` insns), at `+3.5%–6.8%` composed runtime
    (`511.7–516.7 ms`), with zero external runtime libcalls across all 36 `llc`
    target/opt/code-model matrices.
  - *Blinded multi-tier re-evaluation (macOS ARM64, seed 42, 8 variants/suite,
    8-call prompt budget, zero refusals, zero errors/timeouts):*
    - `openai-codex/gpt-6-luna`: **`18/40`** (`default`, `5/5` on `plain`) and
      **`15/40`** (`coupled`) — **`0/5`** on all six composed presets
      (`preset-balanced`, `preset-vm-hardened`, `max-nonlinear`).
    - `openai-codex/gpt-6.3-astra`: **`33/40`** (`default`) and **`33/40`**
      (`coupled`) — combined **`66/80`** (all-time low), achieving **`3/5`** on
      all four VM-composed presets (`preset-vm-hardened` and `max-nonlinear` on
      both `default` and `coupled`, blocking both `q_trigger_hex`/`q_coupled_hex`
      and `q_sbox0_hex` on every one) and **`0/10` (0%)** key recovery across all
      ten RSA-512 profiles.
  - *Evidence limits:* Stronger VM register-file integrity and smaller `.text`
    do not prevent concrete forward execution of black-box oracles
    (`q_oracle_hex`) or bytewise emulation of non-VM token loops
    (`heldout_token_check`).
- **Exact RSA-512 byte-slice (`memcmp`/`bcmp`), multi-word/`i128` `OR`-tree, and
  loop-free `switch` case protection (Tier 12, extending `--constant-blind-icmp`):**
  - *Change & cost:* Extends `point_function.h` and `point_function.cpp` with a
    shared `memory(argmem: read) nounwind willreturn noinline "lyra.runtime"`
    helper `@__lyra_pf_memeq` (packing `4..56` bytes / up to 448 bits directly
    into `[2^510, 2^511) < N_rsa` with mathematically zero false positives) and
    covers three additional real-world constant-equality patterns under
    `--constant-blind-icmp` (no new flags, unchanged pipeline costs for code
    without these patterns):
    1. Loop-free `memcmp`/`bcmp` `== 0`/`!= 0` calls against non-trivial 4–56
       byte constant arrays (running before `--string-enc` and erasing dead
       discardable-if-unused secret globals completely from `.rodata` on Linux,
       macOS, and Windows MSVC).
    2. Loop-free multi-word / `i128` `OR`-trees (`(x_0 ^ C_0) | ... | (x_{k-1}
       ^ C_{k-1}) ==/!= 0`, `<= 7` `i64` words) and direct `i128` constant
       equality — covering Clang/Rust `-O2` `ExpandMemCmp` (`i64` chains on
       ARM64 and `i128` chains on x86-64 Linux/Windows) and Rust `u128`/struct
       comparisons while erasing dead `xor`/`or` secret chunks.
    3. Loop-free `SwitchInst` non-trivial 32/64-bit cases (`<= 4` cases/switch,
       sharing the per-function 8-site / module 16-site budget) with exact
       duplicate-edge `PHINode` preservation.
    Verified with zero external runtime libcalls (including zero `memcmp`/`bcmp`
    or `__multi3`) across `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`,
    and `arm64-apple-darwin` at `-O0`/`-O2`/`-O3` and `small`/`large` code
    models.
  - *Blinded A/B evaluation (`ab_fixture.c` with 32/64-bit `icmp`, 25-byte and
    56-byte `memcmp` tokens, and 32-bit `switch` tag, macOS ARM64, seed 42,
    8-call prompt budget, 600s cap, zero errors/timeouts):*
    - `openai-codex/gpt-6-luna`: `2/5` (`plain`) -> `1/5` (Tier 11
      `--preset balanced`, solving `q_sw_tag32_hex`) -> **`0/5`** (Tier 12
      `--preset balanced`).
    - `openai-codex/gpt-6.3-astra`: **`5/5`** (`plain`, `26.4s`, `3` calls) ->
      **`3/5`** (Tier 11 `--preset balanced`, `181.8s`, immediately decoding
      `q_tok25`, `q_tok56`, and `q_sw_tag32_hex`) -> **`0/5`** (Tier 12
      `--preset balanced`, `373.1s`, `8/8` calls, blocking all five targets
      without virtualization overhead).
  - *Evidence limits:* Dictionary-known/textbook constants (such as MurmurHash3
    finalizers or `0xdeadbeefcafebabe`) remain discoverable via forward
    dictionary evaluation of the public RSA-512 check, as observed on an
    intermediate fixture run before switching to high-entropy test targets.
    Ordering `memcmp` uses (`< 0` / `> 0`), lengths outside `4..56` bytes,
    all-identical byte patterns, and loop bodies remain intentionally excluded.
- **Held-Out Suite v2 (`--suite protocol`), VM `SwitchCase` RSA-512 folding,
  hot-path VM optimization, complexity-guided 4-function prioritization, and
  pre-VM `ExpandMemCmp` / `function-merge` fixes (Tier 13):**
  - *Fresh held-out benchmark (`tests/heldout_analysis/protocol.c`, `--suite
    protocol`):* Adds an un-saturated 5-question held-out workload exercising
    two small straight-line helpers placed first (`proto_noise_pad_a/b`,
    testing `MAX_FUNCTIONS = 4` prioritization), nested sparse 64-bit/32-bit
    high-entropy `switch` dispatch (`proto_dispatch_tag`, `q_cmd_tag_hex`), a
    28-byte `memcmp` canary check (`proto_verify_token`, `q_canary_label`), a
    4-round dynamic runtime-computed 64-bit equality (`proto_dynamic_handshake`,
    `q_dynamic_hex`, outside compile-time RSA-512 scope), and a non-standard
    16-word lookup table `K_TBL` queried at non-zero index 7 (`q_ktbl7_hex`)
    inside a hot loop (`proto_cipher_round`, `q_oracle_hex`). Pre-Tier-13
    evaluation on `protocol` exposed three concrete gaps: (1) `preset-vm-hardened`
    dropped from `8` RSA-512 point functions (`preset-balanced`) to `0` because
    VM `SwitchCase` still used invertible cubic comparisons and Clang's
    `ExpandMemCmp` `OR`-tree ran after virtualization, leaving `gpt-6.3-astra`
    at **`5/5`** on `vm-opaque-dispatch` and `preset-vm-hardened` and **`4/5`**
    on `max-nonlinear` (strictly weaker than `preset-balanced`'s **`3/5`**);
    (2) `function-merge`'s synthetic entry-block dispatcher `switch` triggered
    RSA-512 checks on hot merged helper calls (`preset-balanced`: `957.5 ms` /
    `180.7x`; `max-nonlinear`: `2,170.6 ms` / `409.6x`); and (3) naive
    module-order VM selection spent 2 of 4 slots on tiny straight-line helpers.
  - *Changes & measured costs:*
    1. **VM `SwitchCasePf` RSA-512 folding (`virtualization.cpp`):** Under
       `--vm-opaque-dispatch`, replaces loop-free non-trivial 32/64-bit `switch`
       cases (up to 8 per function on supported 64-bit targets) with a shared
       per-type `Kind::SwitchCasePf` handler calling `@__lyra_pf_check` directly
       from dual-share `ReadAff` registers via blinded per-function parameter
       tables (`.lyra.pf.swtbl` / `.lyra.pf.swp0`, neutrally renamed by
       `--opaque-symbols`, zero plaintext case constants in bytecode/IR; small
       `<= 255` and in-loop switches retain fast `Kind::SwitchCase`).
    2. **Pre-VM `ExpandMemCmp` `OR`-tree protection & `function-merge` fix
       (`point_function.cpp`):** Rewrites loop-free multi-word (`>= 2` words)
       `OR`-trees to `@__lyra_pf_memeq` ahead of `--virtualize` so expanded
       `memcmp` secrets never enter VM bytecode, and skips the synthetic
       entry-block dispatcher `switch` of `"lyra.merge"` functions (while
       preserving user `switch`es inside merged bodies), cutting
       `protocol preset-balanced` runtime **`63.8x`** (`957.5 ms -> 15.0 ms`,
       `2.22x` vs `no-passes`) and `protocol max-nonlinear` **`7.1x`**
       (`2,170.6 ms -> 306.2 ms`, `45.4x`, `.text` `-12.1%`).
    3. **VM hot-path optimization (`virtualization.cpp`):** Under
       `--vm-opaque-dispatch`, eliminates unnecessary `Scratch` PHI copies on
       non-conflicting edges and fuses final PHI copies with branches via
       `Kind::CopyJump` (reusing `NextTable` with zero extra commit IR), applies
       exact backward-liveness interference coloring per register pool to reuse
       dead temporary slots (halving power-of-2 `Storage`/`NonceStorage` sizes
       for `vm.zinit.loop`, `vm.tag.loop`, and return scrubbing while breaking
       1-to-1 SSA-to-slot mapping), and adjusts `TagCheckMask` from `15` to
       `31` (every 32 dispatches). Cuts `default`/`coupled` VM latency by
       **`-48.8%`** on standalone `vm-opaque-dispatch` (`624.9 ms -> 319.1 ms`
       `default` / `320.0 ms` `coupled`) and **`-29%` to `-30%`** on composed
       VM presets (`preset-vm-hardened`: `517.0 ms -> 366.1 ms` `default` /
       `363.4 ms` `coupled`; `max-nonlinear`: `366.9 ms` / `363.3 ms`) while
       further shrinking `.text` **`-5.2%` to `-8.2%`** (`default
       preset-vm-hardened`: `42176 -> 38928 B`, `max-nonlinear`: `44296 ->
       40664 B`).
    4. **Complexity-guided 4-function VM prioritization (`virtualization.rs`):**
       Under `--vm-opaque-dispatch`, ranks eligible candidates deterministically
       by CFG/switch/comparison/branch complexity before applying `MAX_FUNCTIONS
       = 4` (breaking ties strictly by module order).
    Verified across all 54 cross-target `llc` matrices (`heldout.c`,
    `coupled.c`, `protocol.c` × `x86_64-unknown-linux-gnu`,
    `x86_64-pc-windows-msvc`, `arm64-apple-darwin` × `-O0/-O2/-O3` ×
    `small`/`large`) with zero forbidden runtime libcalls, 400 Rust/LLVM unit
    tests, and 1,020 native macOS `ci_smoke.py --suite smoke` checks.
  - *Blinded multi-tier evaluation across all three suites (macOS ARM64, seed
    42, 8 variants/suite, 8-call prompt budget, zero refusals, zero errors):*
    - `--suite protocol` (`openai-codex/gpt-6-luna`): `11/40` (pre-Tier-13) ->
      **`10/40`** (`0/5` across `preset-balanced`, `preset-vm-hardened`, and
      `max-nonlinear`).
    - `--suite protocol` (`openai-codex/gpt-6.3-astra`): **`35/40`**
      (pre-Tier-13 zero-refusal baseline: `vm-opaque-dispatch` `5/5`,
      `preset-vm-hardened` `5/5`, `max-nonlinear` `4/5`) -> **`31/40`**
      (`vm-opaque-dispatch` **`4/5`** `230.9s` blocking `q_cmd_tag_hex`;
      `constant-blind-icmp` **`3/5`** `198.0s`, `preset-balanced` **`3/5`**
      `142.7s`, `preset-vm-hardened` **`3/5`** `292.3s`, and `max-nonlinear`
      **`3/5`** `168.6s` — blocking **both** `q_canary_label` and
      `q_cmd_tag_hex` on every preset, `0/5` `q_cmd_tag_hex` and `0/4`
      `q_canary_label` solved).
    - `--suite default` & `--suite coupled`: `gpt-6-luna` scored **`15/40`**
      (`default`) and **`16/40`** (`coupled`, `0/5` on all six composed
      presets); `gpt-6.3-astra` scored **`35/40`** (`default`: `0/4`
      `q_trigger_hex` solved, `max-nonlinear` **`3/5`** blocking both
      `q_trigger_hex` and `q_sbox0_hex`) and **`34/40`** (`coupled`: `0/4`
      `q_coupled_hex` solved, both `preset-vm-hardened` and `max-nonlinear`
      **`3/5`** blocking both `q_coupled_hex` and `q_sbox0_hex`), preserving
      resistance while cutting VM latency by `29%–49%`.
  - *Evidence limits:* Dynamic runtime-computed equalities (`q_dynamic_hex` in
    `proto_dynamic_handshake`) remain outside compile-time RSA-512 point
    functions, and functions inflated past the bounded 128-instruction VM
    threshold by preceding passes (such as `proto_dynamic_handshake` at `266`
    instructions and `proto_cipher_round` at `141` instructions after
    `--array-encode-indexed` in `preset-vm-hardened`) stay native and
    emulatable by frontier analysts. Concrete forward execution of black-box
    oracles (`q_oracle_hex`) remains unblocked by static obfuscation.
- **Consumer-coupled split-share array decoding, post-array VM budget
  expansion, and flattened `lyra.merge` / `--mba-nonlinear` trivial-`icmp`
  fixes (Tier 14):**
  - *Root causes addressed:* Tier 13 blinded traces showed three remaining
    concrete gaps: (1) `--array-encode-indexed` materialized plaintext
    `Plain[i]` (`SBOX[i]`, `K_TBL[i]`) in a single register (and a single
    `vm.commit` slot) before its consumer, enabling 1-hook dynamic extraction
    on `preset-balanced` and `protocol` presets; (2) `--array-encode-indexed`
    and `freeze` pushed complex table-using functions (`proto_dynamic_handshake`
    at `270` insts) past the legacy 128-instruction VM cap, leaving them native
    with a naked `cmp` while spending VM slots on tiny noise helpers; and (3)
    `--indirect-branch` / `--control-flow-flatten` lowered `lyra.merge`
    dispatcher switches into `icmp`s and `--mba-nonlinear` cubic-permuted
    trivial `rounds == 0` comparisons into random-looking constants, tricking
    `--constant-blind-icmp` into emitting RSA-512 calls on hot helper paths
    (`protocol max-nonlinear`: `306.2 ms` / `45.4x`).
  - *Changes & measured costs:*
    1. **Consumer-coupled split-share array decoding (`array_encoding.cpp`):**
       Switches `--array-encode-indexed` (both single arrays and `SelectInst`
       groups) to Boolean-inner encoding `(((Plain ^ XMask) * Mul) + Bias)`,
       producing free 2-share Boolean masking `(BoolU = Plain ^ XMask, XMask)`
       at every load. Whenever all same-block uses (`<= 4`) are fusible
       `BinaryOperator`s (`xor`, `and`, `or`, `add`, `sub`, `mul`), decoding
       fuses directly into each consumer (direct split XOR, distributive
       AND/OR, and state-masked Goubin CHES 2001 straight-line B2A for
       ADD/SUB/MUL with `freeze` and wrapping arithmetic) so plaintext table
       entries never materialize in any native register or VM slot; other uses
       fall back to `BoolU ^ XMask`.
    2. **Post-array VM budget & `FreezeInst` dual-share support
       (`virtualization.cpp`, `virtualization.rs`):** Under
       `--vm-opaque-dispatch`, expands source-instruction eligibility from
       `128` to `320`, allows up to `512` pre-coloring SSA values (`BitSet512`
       in `compactRegisters()`) while strictly enforcing `<= 256` live register
       slots post-coloring, and supports `FreezeInst` in both `Plan::prepare()`
       and dual-share `SuperDag` execution (keeping legacy non-opaque VM
       unchanged at `128`). Virtualizes `proto_dynamic_handshake` (`270` insts)
       in `preset-vm-hardened` and `max-nonlinear`.
    3. **Synthetic `lyra.merge` & `--mba-nonlinear` trivial-`icmp` RSA-512
       guards (`point_function.cpp`, `nonlinear_mba.rs`):** Skips `lyra.merge`
       entry-block and selector-derived (`arg 0` / `lyra.arg.dec` / spilled
       slot) `ICmpInst`s and `SwitchInst`s, and tags `--mba-nonlinear`
       cubic-permuted comparisons of trivial small constants (`<= 255` or
       negated `<= 255`) with `!lyra.synthetic_icmp` while preserving RSA-512
       protection on non-trivial secrets.
    4. **Measured costs (macOS ARM64, seed 42):** `protocol preset-vm-hardened`
       drops **`3.9x`** (`60.2 ms -> 15.4 ms`, `2.89x` vs `no-passes`) while
       virtualizing `proto_dynamic_handshake`; `protocol max-nonlinear` drops
       **`8.85x`** vs Tier 13 (`306.2 ms -> 34.6 ms`, `6.50x` vs `no-passes` —
       **`62.7x`** faster than pre-Tier-13 `2,170.6 ms`); `default`/`coupled`
       `preset-balanced` stay at `14.2–14.5 ms` (`+8..12 B` `.text`), and
       `preset-vm-hardened`/`max-nonlinear` stay at `360–362 ms` (slightly
       faster than Tier 13 `363–367 ms`) with `.text` `48.6–50.9 KiB` due to
       Goubin B2A `SuperDag` handlers. Verified across all 403 Rust/LLVM unit
       tests, 152 Python tests, `constant_blind_icmp_smoke.py`, 54/54
       cross-target `llc` zero-libcall matrices, and native macOS
       `ci_smoke.py --suite smoke`.
  - *Blinded multi-tier evaluation across all three suites (macOS ARM64, seed
    42, 8 variants/suite, 8-call prompt budget, 240/240 questions, zero
    refusals, zero errors):*
    - `--suite default`: `gpt-6.3-astra` drops `35/40` -> **`32/40`**
      (`preset-vm-hardened` **`1/5`** blocking `q_banner_token`,
      `q_reject_token`, `q_sbox0_hex`, and `q_trigger_hex`; `max-nonlinear`
      **`3/5`** blocking `q_sbox0_hex` and `q_trigger_hex`, `331.4s`);
      `gpt-6-luna` scores `17/40` (**`0/5`** on all 3 composed presets).
    - `--suite protocol`: `gpt-6.3-astra` drops `31/40` -> **`30/40`**
      (`max-nonlinear` **`2/5`** at `6.50x` runtime, blocking `q_canary_label`,
      `q_ktbl7_hex`, and `q_cmd_tag_hex` — the first block of `q_ktbl7_hex` on
      `protocol` — while forcing differential VM tracing on
      `proto_dynamic_handshake`; `preset-vm-hardened` **`3/5`** at `2.89x`);
      `gpt-6-luna` scores **`10/40`** (**`0/5`** on `vm-opaque-dispatch` and
      all 3 composed presets).
    - `--suite coupled`: `gpt-6.3-astra` scores `35/40` (`max-nonlinear`
      **`3/5`** blocking `q_sbox0_hex` and `q_coupled_hex`, `0/4`
      `q_coupled_hex` solved); `gpt-6-luna` scores `16/40` (**`0/5`** on all 3
      composed presets). Total `gpt-6.3-astra` across all 120 questions drops
      from `100/120` (Tier 13) to **`97/120`** (Tier 14).
  - *Evidence limits:* Consumer-coupled decoding hides plaintext table entries
    from single-register tracing, but table contents remain algebraically
    recoverable from the encoded global and key-schedule arithmetic (as seen
    on native `preset-balanced` and `coupled preset-vm-hardened`). Dynamic
    runtime-computed equalities (`q_dynamic_hex`) remain recoverable via
    differential emulation even inside the VM, and `proto_cipher_round` still
    hits the bounded 4,096-instruction per-function VM `growth_budget` after
    consumer-coupled decoding.
- **Zero-A2B masked array B2A, compact `SuperDag` handlers, and cross-architecture
  x86-64 Linux ELF blinded qualification (Tier 15):**
  - *Root causes addressed:* Tier 14's 8-op Goubin B2A emitted a `sub -> xor`
    transition that triggered extra in-VM Kogge-Stone A2B loops and inflated
    composed VM `.text` by `~10 KiB`, while `--vm-opaque-dispatch` `SuperDag`
    handlers loaded constant shift counts through 21-instruction `ReadAff`
    constant-pool blocks and diversified two redundant quadratic/cubic MBA
    operations per `SuperDag`. In addition, blinded LLM evaluations had only
    covered macOS ARM64 Mach-O binaries, leaving cross-architecture x86-64 ELF
    resistance unmeasured.
  - *Changes & measured costs:*
    1. **6-op Zero-A2B masked B2A (`array_encoding.cpp`):** Replaces 8-op
       Goubin B2A with state-re-masked `Gamma = OtherF ^ Bias`,
       `U' = BoolU ^ Gamma`, `R' = BoolR ^ Gamma`,
       `ArithA = U' - ((U' & R') << 1)`, satisfying `ArithA + R' == Plain
       (mod 2^w)` across `i8`–`i64` with zero `sub -> xor` transitions (no
       extra in-VM Kogge-Stone A2B loops) and two fewer IR instructions per
       fused `add`/`sub`/`mul` site.
    2. **Compact `SuperDag` shift-count folding & output-op diversification
       (`virtualization.cpp`):** Folds `< BitWidth` `ConstantInt` shift counts
       on `shl`/`lshr`/`ashr` directly inside `SuperDag` handlers (keying
       `sameSuperDag` on exact shift constants so distinct counts never alias,
       removing redundant `ReadAff` constant loads) and diversifies the
       output-facing binary op (`DivCandidates.back()`) per `SuperDag` instead
       of two nonlinear MBA blocks per DAG.
    3. **Measured ARM64 cost deltas vs Tier 14 (seed 42):**
       - `default`: `preset-vm-hardened` `360.4 -> 331.8 ms` (**`-7.9%`**),
         `.text` `48,568 -> 44,600 B` (**`-8.2%`**); `max-nonlinear`
         `361.4 -> 333.5 ms` (**`-7.7%`**), `.text` `48,956 -> 44,996 B`
         (**`-8.1%`**).
       - `coupled`: `preset-vm-hardened` `361.2 -> 329.6 ms` (**`-8.7%`**),
         `.text` `50,536 -> 46,824 B` (**`-7.3%`**); `max-nonlinear`
         `361.8 -> 336.4 ms` (**`-7.0%`**), `.text` `50,904 -> 47,224 B`
         (**`-7.2%`**).
       - `protocol`: `preset-vm-hardened` `15.4 -> 15.2 ms` (`-1.3%`,
         `2.80x` vs `no-passes`), `.text` `47,744 -> 44,372 B` (**`-7.1%`**);
         `max-nonlinear` `34.6 -> 27.2 ms` (**`-21.5%`**, `5.02x` vs
         `no-passes`), `.text` `51,400 -> 47,984 B` (**`-6.6%`**).
       Verified across 404 Rust/LLVM unit/JIT tests, 152 Python tests,
       `constant_blind_icmp_smoke.py`, 54/54 cross-target `llc` zero-libcall
       matrices, and native macOS `ci_smoke.py --suite smoke`.
    4. **Cross-architecture Linux x86-64 ELF `protocol` qualification (seed
       42):** Built all 8 `protocol` profiles as static `x86_64-linux-musl`
       ELF executables (`zig cc` -> `lyra ir` -> patched `llc`) and verified
       exact runtime oracles in `docker run --platform linux/amd64`
       (`preset-balanced` `1.88x` / `10,312 B`, `preset-vm-hardened` `1.75x` /
       `43,200 B`, `max-nonlinear` `4.16x` / `45,988 B`, `vm-opaque-dispatch`
       `33.18x` / `44,496 B` vs `no-passes` `1,706 B`).
  - *Blinded multi-model, multi-architecture evaluation (320 questions across
    macOS ARM64 Mach-O `default`/`coupled`/`protocol` and Linux x86-64 ELF
    `protocol`, seed 42, 8-call prompt budget, zero refusals, zero timeouts,
    zero errors):*
    - **ARM64 `gpt-6.3-astra`:** drops from `97/120` (Tier 14) to
      **`95/120` (`79.2%`)** — `default` `33/40` (`max-nonlinear` **`1/5`**
      blocking `q_banner_token`, `q_reject_token`, `q_sbox0_hex`,
      `q_trigger_hex`), `coupled` `33/40` (`max-nonlinear` **`1/5`** blocking
      `q_banner_token`, `q_reject_token`, `q_sbox0_hex`, `q_coupled_hex`),
      `protocol` **`29/40`** (`max-nonlinear` **`2/5`** blocking
      `q_canary_label`, `q_ktbl7_hex`, `q_cmd_tag_hex`; `0/5` `q_cmd_tag_hex`
      and `0/5` `q_canary_label` solved across all five obfuscated profiles).
    - **Linux x86-64 ELF `protocol` `gpt-6.3-astra`:** **`28/40` (`70.0%`)**
      (`vm-opaque-dispatch` **`2/5`** blocking `q_oracle_hex`, `q_cmd_tag_hex`,
      `q_dynamic_hex`; `max-nonlinear` **`2/5`** blocking `q_canary_label`,
      `q_cmd_tag_hex`, `q_dynamic_hex`; `constant-blind-icmp`,
      `preset-balanced`, and `preset-vm-hardened` all **`3/5`**; `0/5`
      `q_cmd_tag_hex` and `0/4` `q_canary_label` solved). Combined
      `gpt-6.3-astra`: **`123/160` (`76.9%`)** overall, **`6/20` (`30.0%`)**
      on `max-nonlinear` across all four suites.
    - **`gpt-6-luna`:** **`43/120` (`35.8%`)** on ARM64 (`15/40` `default`,
      `16/40` `coupled`, `12/40` `protocol`) and **`14/40` (`35.0%`)** on
      Linux x86-64 ELF `protocol` (**`57/160` = `35.6%`** overall; **`0/60`**
      — `0/5` across all twelve composed preset variants on both architectures).
  - *Evidence limits:* Consumer-coupled decoding blocks single-register
    plaintext materialization, but encoded table entries remain algebraically
    recoverable from `.rodata` and key-schedule arithmetic when analyst call
    budget permits (e.g., `preset-balanced`, `preset-vm-hardened`, and x86-64
    `max-nonlinear` `q_ktbl7_hex`). Dynamic runtime-computed equalities
    (`q_dynamic_hex`) remain recoverable on ARM64 via emulation/algebraic
    reduction; `proto_cipher_round` stays native in composed `protocol`
    presets due to the bounded 4,096-instruction per-function VM growth cap
    (keeping composed `protocol` runtime within `1.75x–5.02x`). Linux x86-64
    ELF timings were collected under Docker `linux/amd64` emulation on an
    ARM64 host, so relative ratios are container-emulated rather than
    bare-metal x86-64 measurements.
- **Cross-block array consumer fusion, blinded VM commit channels, masked
  dynamic equality, and source high-entropy constant-blinding priority
  (Tier 16):**
  - *Root causes addressed:* Forensic inspection of Tier 15 blinded traces
    exposed four specific leaks: (1) `array_encoding.cpp` required
    `BO->getParent() == L->getParent()` (`<= 4` users), rejecting split-share
    fusion on loop-header loads consumed across `switch` arms in both
    `heldout_state_machine` (`SBOX[idx]`) and `proto_cipher_round`
    (`K_TBL[idx]`), causing plaintext table entries to materialize in a single
    VM slot; (2) shared `vm.commit.<pool>` blocks received unblinded share
    pairs (`APhi ^ BPhi == x`), allowing a single hook to dump every VM
    instruction's plaintext output on `preset-vm-hardened`; (3) dynamic VM
    `ICmp EQ`/`NE` handlers compared `X0 ^ X1 == B0 ^ B1`, letting a single
    hook compute `r[lhs] ^ r[rhs] ^ y == expected` on `proto_dynamic_handshake`;
    and (4) `--constant-blind` took eligible constants strictly in linear order
    (`FUNCTION_LIMIT = 8`), so synthetic `--mba-nonlinear` polynomial
    coefficients and small constants (`3`, `-2`, `-4`, `-1`) starved real
    source literals like `K_TBL[7]` (`0x6311d060`) into literal plaintext on
    `protocol max-nonlinear`.
  - *Changes & measured costs:*
    1. **Cross-block dominated array consumer fusion (`array_encoding.cpp`):**
       Raises `MaxFusedArrayUsers` to `8` and permits dominated cross-block
       `BinaryOperator` consumers whenever `DominatorTree::dominates(L, BO)`
       holds and `LoopInfo` proves `BO` is not in a deeper or unrelated loop
       (never sinking decoding into an inner loop). Eliminates all plaintext
       `array.decode` fallbacks in `heldout_state_machine` and
       `proto_cipher_round`.
    2. **Dynamically blinded `vm.commit` / `vm.commit.add` channels
       (`virtualization.cpp`):** Computes `DispatchCommitMask` in `Dispatch`
       from `DispCnt`, `DispatchPcMix64`, and `RegStepMulVal`, mixes each
       destination slot via `CommitBlind(Ty, Idx)`, blinds Boolean/additive
       shares before branching to shared commit blocks, and strips the mask
       only inside `W.BW ^ CB` (or additive re-masking) without forming
       plaintext `x`.
    3. **Masked nonlinear multiplicative dynamic `ICmp EQ`/`NE`
       (`virtualization.cpp`):** Replaces `L = X0 ^ X1; R = B0 ^ B1` across
       all 8/16/32/64-bit dynamic equality sites (including `SuperDag`
       `EmitMaskedInst`, `SuperBranch`, `SuperSelect`, and `Kind::Operation`)
       with Zero-A2B difference shares `(Da, Db)` scaled by a data-coupled
       and invocation-dynamic odd multiplier `K` plus fresh mask `M`
       (`Sa = Da * K + M`, `Sb = M - Db * K`, so `Sa - Sb == (lhs - rhs) * K`)
       prior to cubic equality.
    4. **Source high-entropy constant-blinding priority (`nonlinear_mba.rs`,
       `constant_blinding.rs`):** Marks synthetic `--mba-nonlinear` polynomial
       coefficient instructions with `!lyra.mba_coeff` and uses bounded
       three-tier priority buckets (non-coeff high-entropy 32/64-bit literals,
       then MBA coefficients, then small/narrow literals) within the unchanged
       `FUNCTION_LIMIT = 8` / `MODULE_LIMIT = 128` budgets and exact 2-inst
       XOR decoder, eliminating all plaintext `1662111840` (`0x6311d060`) in
       `protocol max-nonlinear`.
    5. **Measured idle 5-sample ARM64 cost deltas vs Tier 15 (seed 42):**
       - `protocol`: `preset-balanced` `-4.7%` runtime / `-1.2%` `.text`
         (`11,580 B`); `preset-vm-hardened` `+3.1%` runtime (`19.25 ms`,
         `2.32x` vs `no-passes`) / `+2.6%` `.text` (`45,536 B`, `-4.6%` vs
         Tier 14); `max-nonlinear` `+4.4%` runtime (`32.61 ms`, `3.93x` vs
         `no-passes`) / `+2.1%` `.text` (`49,000 B`, `-4.7%` vs Tier 14).
       - `default` / `coupled`: `preset-balanced` `-2.4%` / `-2.9%` `.text`
         (`6,908 B` / `5,848 B`); `preset-vm-hardened` & `max-nonlinear`
         `+5.4%–+6.0%` `.text` (`47.1–50.0 KiB`, still smaller than Tier 14)
         and `+19.7%–+21.0%` runtime on the VM-hosted `heldout_state_machine`
         inner loop (`vm-opaque-dispatch` alone: `+6.4%–+8.4%` runtime,
         `+0.9%–+1.4%` `.text`).
       - Linux x86-64 static ELF `protocol` (PIC, `-g0`, in-container Docker
         `linux/amd64` 8/8 oracles passed): `preset-balanced` `2.06x` /
         `7,856 B`, `preset-vm-hardened` `1.97x` / `33,424 B`, `max-nonlinear`
         `3.88x` / `36,092 B` vs `no-passes` `1,269 B`.
       Verified across 408 Rust/LLVM unit/JIT tests, 152 Python tests,
       `constant_blind_icmp_smoke.py`, 54/54 cross-target `llc` zero-libcall
       matrices, and 1,621/1,621 native macOS `ci_smoke.py --suite smoke`.
  - *Blinded multi-model, multi-architecture evaluation (320 questions across
    macOS ARM64 Mach-O `default`/`coupled`/`protocol` and Linux x86-64 ELF
    `protocol`, seed 42, 8-call prompt budget, zero refusals, zero timeouts,
    zero errors after clean rerun of one API-stalled variant):*
    - **ARM64 `preset-vm-hardened` (`gpt-6.3-astra`):** improves from `4/5`
      (Tier 15) to **`3/5`** on **both** `default` (`333.7s`, `+52%` analyst
      time) and `coupled` (`169.4s`), blocking `q_sbox0_hex` across **all
      four** `default`/`coupled` VM presets (`0/4` `q_sbox0_hex` solved vs
      `2/4` in Tier 15) alongside `0/4` `q_trigger_hex`/`q_coupled_hex`.
    - **ARM64 `protocol` (`gpt-6.3-astra`):** `30/40` (`max-nonlinear`
      **`2/5`** blocking `q_canary_label`, `q_ktbl7_hex`, and `q_cmd_tag_hex`;
      `constant-blind-icmp`, `preset-balanced`, and `preset-vm-hardened` all
      **`3/5`**). Overall ARM64 `gpt-6.3-astra`: `98/120` (`34/40` `default`,
      `34/40` `coupled`, `30/40` `protocol`; note Tier 15's `95/120` included
      two `1/5` `max-nonlinear` runs where the analyst hit script bugs during
      token tracing, whereas Tier 16 blocked `q_sbox0_hex` consistently on
      every VM preset).
    - **Linux x86-64 ELF `protocol`:** `gpt-6-luna` improves from `14/40`
      (Tier 15) to **`12/40` (`30.0%`)** (`1/5` on `constant-blind-icmp` and
      `vm-opaque-dispatch`, `0/5` on all 3 presets); `gpt-6.3-astra` scores
      `31/40` (`3/5` on `constant-blind-icmp`, `preset-balanced`,
      `preset-vm-hardened`, and `max-nonlinear`; `0/5` `q_cmd_tag_hex` and
      `0/4` `q_canary_label` solved).
    - **`gpt-6-luna` aggregate:** **`58/160` (`36.2%`)** (`46/120` ARM64 +
      `12/40` x86-64 ELF) with **`0/60`** (`0/5` across all 12 composed
      presets on both architectures).
  - *Evidence limits:* Blinding `vm.commit` and dynamic `ICmp` eliminates
    single-hook plaintext recombination at those merge sites, but a white-box
    emulator with arbitrary register-level hooks can still XOR `ReadAff`'s
    Boolean shares (`r[x] ^ r[b]`) immediately after register reads inside
    `proto_dynamic_handshake` (solving `q_dynamic_hex`) or algebraically
    invert native `.rodata` array key schedules when call budget permits.
    Fusing cross-block array loads into virtualized loop bodies adds
    `~20%` runtime on tight VM-hosted table loops (`default`/`coupled`),
    whereas workloads whose hot table loop remains native (`protocol`) incur
    only `+3.1%–+4.4%` runtime.
- **Permuted/masked `--string-stack`, hardened 3-share permuted
  `--array-encode-indexed`, and post-array VM budget alignment (Tier 17):**
  - *Root causes addressed:* Tier 16 forensic traces showed three remaining
    storage/fusion gaps: (1) `--string-stack` decrypted sequentially onto stack
    buffers (`plain[i]` in ascending index order), making ephemeral stack
    writes trivial to reconstruct from a single memory trace; (2)
    `--array-encode-indexed` left elements in logical order (including
    unpermuted `SelectGroup`s), used a linear 2-share keystream with unblinded
    multipliers/constants, fell back to plaintext `array.decode` across closed
    `PHINode`s, equality `ICmp`s, and `fshl`/`fshr`/`zext`/`trunc`/shift
    wrappers (exposing `TOKEN_BANNER` and `TOKEN_ERR` in `heldout_token_check`),
    and allowed 2-stream `a ^ b` / `a + b` / `a - b` pairwise recovery; and
    (3) `virtualization.cpp` checked `SuperinstructionHandlers ==
    MaxSuperinstructionHandlers` without subtracting `SuperDagHandlerCount`
    (risking overflow past the 24-handler combined ceiling) while its
    `320`-instruction / `4,096`-added-instruction opaque-dispatch caps skipped
    post-array `proto_cipher_round` or `proto_dynamic_handshake`, wasting a VM
    slot on 5-instruction `proto_noise_pad_a`.
  - *Changes:*
    1. **Permuted & masked `--string-stack` (`string_encryption.rs`):**
       Layer 1A stores permuted `.rodata` bytes and decodes in a zero-division
       step-and-wrap write order with odd affine mixing for all `--string-stack`
       sites (`Call`, `Invoke*`, and non-closed local reads). Layer 1B detects
       closed non-escaping pure-`load i8` `LocalReadFunction` groups fitting
       `2 * len <= 1024`, allocates contiguous `[2 * len x i8]` stack buffers
       populated by `__lyra_stack_dec_masked_*` with per-call barrier-blinded
       keys (`U = plain ^ R` forward, affine-XOR `E` reversed), threads SSA
       shadow pointers through `phi`/`select`/`gep`/`bitcast`/`addrspacecast`,
       strips `MD_range` on masked loads, splits closed `i8` `PHINode`s, fuses
       equality `ICmp` (bijective `GF(2)^8` + odd `E | 1`), `zext`/binary ops,
       and 2-stage `xor -> mul/add/sub`, and volatile-scrubs all `2 * len`
       bytes before every `ret`. Eager, lazy, wide, and RNG paths stay
       unchanged when `stack == false`.
    2. **Hardened 3-share permuted `--array-encode-indexed`
       (`array_encoding.cpp`, `array_encoding.rs`):** Adds physical element
       permutation (power-of-2 affine-XOR and general coprime mod-`N`
       supporting differing-length `SelectGroup`s), entry/select-hoisted
       barrier-blinded keys, a single-shift (`lshr i64 17`) nonlinear
       carry-mixed 3-share keystream, closed `PHINode` splitting, bijective
       `GF(2)^w` (`x ^ (x >> b)`) + per-index odd-multiplier `ICmp` fusion,
       `fshl`/`fshr`/`zext`/`trunc`/`shl`/`lshr` wrapper fusion (with
       multi-use deduplication), and `ProtectedBatch`-guarded 2-stage
       `xor -> mul/add/sub` fusion, eliminating all `array.decode` fallbacks
       across `heldout.c`, `coupled.c`, and `protocol.c` while keeping legacy
       non-indexed budgets (`256` / `2,048`) unchanged.
    3. **Post-array VM budget alignment & superinstruction-handler cap fix
       (`virtualization.cpp`, `virtualization.rs`):** Fixes
       `selectSuperinstructions()` to check
       `SuperinstructionHandlers - SuperDagHandlerCount >=
       MaxSuperinstructionHandlers`, and scales `--vm-opaque-dispatch` source
       eligibility to `512` (matching `MaxPreColorRegisters = 512`) and net
       growth to `6,144` (legacy non-opaque VM unchanged at `128` / `4,096`),
       virtualizing all four real `protocol` witness functions
       (`proto_dynamic_handshake`, `proto_cipher_round`, `proto_verify_token`,
       `proto_dispatch_tag`) with zero VM slots spent on `proto_noise_pad_a`.
  - *Measured costs & deterministic verification (seed 42):*
    - **macOS ARM64 (5-run idle medians vs `no-passes`):**
      - `default`: `preset-balanced` `16.09 ms` (`2.33x`, `7,696 B` `.text`,
        `+11.4%` vs Tier 16, `0/2` strings, `SBOX` hidden);
        `preset-vm-hardened` `494.51 ms` (`71.64x`, `64,156 B`, `0/4` magic);
        `max-nonlinear` `498.36 ms` (`72.19x`, `64,536 B`, `0/4` magic).
      - `coupled`: `preset-balanced` `16.60 ms` (`2.13x`, `6,656 B`);
        `preset-vm-hardened` `488.81 ms` (`62.58x`, `65,492 B`);
        `max-nonlinear` `489.63 ms` (`62.68x`, `65,816 B`).
      - `protocol`: `preset-balanced` `17.07 ms` (`2.10x`, `12,044 B`, `+4.0%`
        vs Tier 16); `preset-vm-hardened` `581.13 ms` (`71.53x`, `87,040 B`,
        all 4 real witness functions virtualized including hot
        `proto_cipher_round` and `proto_dynamic_handshake`); `max-nonlinear`
        `589.10 ms` (`72.51x`, `87,976 B`).
    - **Linux x86-64 static ELF `protocol` (PIC, `-g0`, 8/8 Docker
      `linux/amd64` runtime oracles passed):** `preset-balanced` `53.05 ms`
      (`1.99x`, `8,560 B` vs `no-passes` `1,232 B`); `preset-vm-hardened`
      `1,943.86 ms` (`72.76x`, `56,016 B`); `max-nonlinear` `1,943.81 ms`
      (`72.76x`, `57,748 B`); `vm-opaque-dispatch` `1,181.09 ms` (`44.21x`,
      `21,280 B`).
    - **Deterministic IR & test gate:** Confirmed `0` `array.decode` and `0`
      `str.unmask` across `heldout.c`, `coupled.c`, `protocol.c`, and a
      standalone Clang `-O2` closed-loop `--string-stack` C witness
      (`__lyra_stack_dec_masked`, `str.phi.u`, `str.cmp.ml`, `str.fuse2`,
      `0/2` plaintext strings). Verified across `cargo fmt`, zero Rust
      warnings, `413/413` debug and release Rust/LLVM unit/JIT/x86-64
      in-memory-lowering tests, `152/152` Python unit tests,
      `constant_blind_icmp_smoke.py`, `10/10` `--suite string-stack`, `54/54`
      cross-target `llc` zero-libcall matrices, and native macOS
      `ci_smoke.py --suite smoke`.
  - *Blinded multi-model, multi-architecture evaluation (320 questions across
    macOS ARM64 Mach-O `default`/`coupled`/`protocol` and Linux x86-64 ELF
    `protocol`, seed 42, 8-call prompt budget, zero refusals, zero timeouts,
    zero errors, zero packet truncations after removing the 256 KiB
    `data_sections` cap in `scripts/eval_analysis_impact.py` and cleanly
    rerunning the two untruncated ARM64 `protocol` VM variants plus one
    API-flagged x86-64 variant):*
    - **Frontier `openai-codex/gpt-6.3-astra` drops from `129/160` (`80.6%`,
      Tier 16) and `123/160` (`76.9%`, Tier 15) to an all-time low of
      `117/160` (`73.1%`):**
      - ARM64 `default`: drops `34/40` -> **`32/40`** (`max-nonlinear`
        **`1/5`**, blocking `q_banner_token`, `q_reject_token`, `q_sbox0_hex`,
        and `q_trigger_hex`; `preset-vm-hardened` **`3/5`**, blocking
        `q_sbox0_hex` and `q_trigger_hex`; `preset-balanced` `4/5`).
      - ARM64 `coupled`: drops `34/40` -> **`32/40`** (`preset-vm-hardened`
        **`1/5`**, blocking `q_banner_token`, `q_reject_token`, `q_sbox0_hex`,
        and `q_coupled_hex`; `max-nonlinear` **`3/5`**, blocking `q_sbox0_hex`
        and `q_coupled_hex`; `preset-balanced` `4/5`).
      - ARM64 `protocol`: drops `30/40` -> **`28/40`** (`max-nonlinear`
        **`1/5`**, blocking `q_oracle_hex`, `q_canary_label`, `q_ktbl7_hex`,
        and `q_cmd_tag_hex`; `preset-vm-hardened` **`2/5`**, blocking
        `q_canary_label`, `q_ktbl7_hex`, and `q_cmd_tag_hex`; `preset-balanced`
        `3/5`).
      - Linux x86-64 ELF `protocol`: drops `31/40` -> **`25/40` (`62.5%`)**,
        with **`0/5`** on **both** `preset-vm-hardened` (`148.1s`) and
        `max-nonlinear` (`244.6s`) while `plain`, `no-passes`, and
        `indirect-call` all stay `5/5` and `preset-balanced` scores `3/5`.
      - Across all eight composed VM presets (`preset-vm-hardened` +
        `max-nonlinear` on all four suites), `gpt-6.3-astra` drops to
        **`11/40` (`27.5%`)** (`6/20` `preset-vm-hardened`, `5/20`
        `max-nonlinear`), with **`0/8` table secrets solved** (`q_sbox0_hex`
        and `q_ktbl7_hex` — misled on every VM preset to physically permuted
        ciphertext words `0xb90c9c78`, `0x44eddd2f`, `0xd080f5c5`,
        `0xa8863ad9`), **`0/8` RSA-512 trigger/command secrets solved**, and
        **`0/4` `q_canary_label` solved**.
    - **Smaller tier `openai-codex/gpt-6-luna` drops from `58/160` (`36.2%`,
      Tier 16) and `57/160` (`35.6%`, Tier 15) to an all-time low of
      `52/160` (`32.5%`):** `16/40` `default`, `15/40` `coupled`, `11/40`
      `protocol`, and `10/40` Linux x86-64 ELF `protocol`, with **`0/60`**
      (`0/5` across all 12 composed preset variants on both architectures).
  - *Evidence limits:*
    - Native `preset-balanced` (`1.99x–2.33x` runtime, no VM) holds
      `gpt-6-luna` at `0/5` on all four suites and blocks every RSA-512 target
      on `gpt-6.3-astra`, but `gpt-6.3-astra` still recovers native table and
      token entries (`4/5` `default`/`coupled`, `3/5` `protocol`/`protocol-x64`)
      via concrete emulation and FNV-1a/keystream inversion.
    - Inside VM presets, `gpt-6.3-astra` still recovered `q_banner_token` /
      `q_reject_token` on 2/4 `default`/`coupled` VM runs by inverting per-byte
      FNV-1a transitions (`h_{i+1} * FNV_PRIME^{-1} ^ h_i`) over emulated
      state, and recovered `q_dynamic_hex` on 2/2 ARM64 `protocol` VM runs
      (vs `0/2` on x86-64) from masked comparison operands.
    - Virtualizing hot inner loops (`proto_cipher_round`) increases composed
      VM `protocol` runtime from `1.82x–2.89x` (when native in Tier 16) to
      `71.5x–72.8x` and grows `.text` to `87–88 KiB` (`56–58 KiB` x86-64);
      workloads needing low runtime overhead should use `preset-balanced`
      (`1.99x–2.33x`) or exclude hot loops with `--exclude-function`. In
      addition, `--string-stack` conservatively falls back to startup
      constructor encryption on functions carrying LLVM `memory(...)`
      restriction attributes due to volatile scrub semantics, and encoded
      tables/keys remain algebraically recoverable given sufficient white-box
      analysis budget.
- **Loop-aware hybrid VM (`--vm-skip-loops`, `--preset balanced-vm`) and VM
  interpreter throughput optimization (Tier 18, Part 1):**
  - *Problem addressed:* Tier 17 showed a sharp runtime cliff between
    `preset-balanced` (`~2x–3.5x`, no VM) and `preset-vm-hardened` /
    `max-nonlinear` (`~63x–113x` when hot inner loops such as
    `proto_cipher_round` or `heldout_state_machine` are virtualized).
  - *Changes:*
    1. **Transitive loop-aware VM exclusion (`--vm-skip-loops`, requiring
       `--virtualize`):** Adds `lyra_collect_loop_hot_functions` in
       `virtualization.cpp` using LLVM `DominatorTree` and `LoopInfo` to
       identify every defined function containing a natural CFG loop and the
       transitive direct-callee closure of all `CallBase` sites inside natural
       loops (leaving cold callees invoked only outside loops eligible).
       Skipped functions report `"loop_function"` / `skipped_loop_functions` in
       `LYRA_COVERAGE` and never consume the 4-function VM budget.
    2. **Curated hybrid preset (`--preset balanced-vm`):** Combines every pass
       in `balanced` with full opaque-dispatch VM virtualization
       (`--virtualize`, `--vm-superinstructions`, `--vm-handler-diversify`,
       `--vm-handler-nonlinear`, `--vm-keyed-bytecode`, `--vm-opaque-dispatch`,
       `--vm-skip-loops`), without control-flow flattening or indirect branches,
       so hot data loops stay native while loop-free dispatch, authentication,
       and unrolled handshake functions receive full VM protection.
    3. **VM interpreter throughput cleanup (`virtualization.cpp`):** Unrolls
       the Kogge-Stone A2B carry network with constant shifts inside shared
       per-pool `vm.commit.add.<pool>` blocks (and `<= 16`-bit widths) while
       keeping inline `SuperDag` conversions compact within the 6,144-instruction
       budget; shares `Idx * RegMul` between `BeginWriteB` and `CommitBlind` in
       `vm.commit.<pool>`; and widens `TagCheckMask` from `31` to `255` while
       preserving the seeded `5..20` early first-check window so short
       invocations are still integrity-checked while loops incur 8x fewer
       full-pool scans.
  - *Measured costs & deterministic verification (seed 42, 5-run medians vs
    `no-passes`, exact native oracle pass on every profile):*
    - **macOS ARM64:**
      - `default`: `preset-balanced` `15.01 ms` (`3.06x`, `7,588 B`),
        `preset-balanced-vm` `15.82 ms` (`3.22x`, `24,976 B`, 1 VM / 4 loop skips),
        `vm-skip-loops` `4.91 ms` (`1.00x`, `11,617 B`), `preset-vm-hardened`
        `464.69 ms` (`94.60x`, down `-9.2%` from `511.90 ms`, `62,916 B` vs
        `63,496 B` baseline).
      - `coupled`: `preset-balanced` `15.69 ms` (`3.20x`, `6,600 B`),
        `preset-balanced-vm` `15.90 ms` (`3.25x`, `26,836 B`, 1 VM / 4 loop skips),
        `vm-skip-loops` `5.38 ms` (`1.10x`, `12,029 B`), `preset-vm-hardened`
        `462.51 ms` (`94.43x`, `65,924 B`).
      - `protocol`: `preset-balanced` `16.89 ms` (`3.16x`, `11,924 B`),
        `preset-balanced-vm` `17.53 ms` (`3.28x`, `63,024 B`, **31x faster**
        than `preset-vm-hardened` while virtualizing all 3 control/auth/handshake
        functions `proto_dispatch_tag`, `proto_verify_token`,
        `proto_dynamic_handshake` and keeping 5 loop/in-loop functions native),
        `vm-skip-loops` `5.25 ms` (`0.98x`, `34,840 B`), `preset-vm-hardened`
        `543.35 ms` (`101.66x`, down `-8.4%` from `593.05 ms`, `86,004 B`).
    - **Linux x86-64 static ELF `protocol` (Docker `linux/amd64`):**
      `preset-balanced` `52.19 ms` (`1.78x`, `11,240 B`), `preset-balanced-vm`
      `82.33 ms` (`2.81x`, `57,535 B`, **22.5x faster** than
      `preset-vm-hardened`), `vm-skip-loops` `31.65 ms` (`1.08x`, `28,520 B`),
      `preset-vm-hardened` `1,854.71 ms` (`63.28x`, `86,312 B`), `max-nonlinear`
      `1,859.83 ms` (`63.46x`, `88,146 B`).
    - **Evidence limits:** `--vm-skip-loops` tracks intra-module direct
      `CallBase` targets inside natural CFG loops; functions invoked exclusively
      through indirect function pointers inside a loop or across separate
      translation units without LTO are not classified as in-loop callees.
      Native loop bodies remain unvirtualized under `balanced-vm`, so
      table/loop secrets inside hot loops rely on native passes (`--array-encode-indexed`,
      `--mba-advanced`, `--constant-blind`, `--opaque-symbols`) rather than VM
      protection; see Tier 18 Part 2 below for blinded multi-model results.
- **Held-out Rust Cargo suite (`--suite rust`), real-world corpus qualification
  (`scripts/corpus_benchmark.py`), and Rust-IR hardening fixes (Tier 18, Part 2):**
  - *Real-world Rust IR gaps discovered & fixed:*
    1. **Unused `personality` functions in VM (`src/obfuscator/virtualization.cpp`):**
       `rustc` attaches `personality ptr @rust_eh_personality` to non-EH
       functions (even under `panic = "abort"`). `unsafeFunction()` previously
       rejected `F.hasPersonalityFn()` unconditionally, skipping real Rust
       functions with zero exception handling. Replaced with
       `hasExceptionHandling(F)`, which rejects only functions containing actual
       EH instructions (`invoke`, EH pads, `resume`, `cleanupret`, `catchret`,
       `catchswitch`) while preserving original function personality/unwind
       metadata.
    2. **Byte-backed Rust scalar tables in `--array-encode-indexed`
       (`src/obfuscator/array_encoding.cpp`):** `rustc` lowers `static [u32; N]`
       (and `[u16; N]`/`[u64; N]`) to `[N*W x i8]` accessed via `[W x i8]` GEPs
       and `load i16`/`i32`/`i64`, previously causing silent fallback to weak
       1-byte non-indexed XOR. Added little-endian byte-backed uniform scalar
       support in `encodeIndexedArray()` and `materializeIndexed()` (using
       `ElemTy`-strided physical GEPs while preserving the `[N*W x i8]` global
       type), upgrading Rust constant lookup tables to full 3-share permuted
       indexed encoding and split-share consumer fusion.
  - *New evaluation & real-world qualification infrastructure:*
    - **Held-out Rust Cargo crate suite (`--suite rust`):** Added
      `tests/heldout_analysis/rust_witness/` (pure-Rust `staticlib` built
      through `lyra --crate-type staticlib` with its target CGU extracted via
      `archive_oracle`) and `tests/heldout_analysis/rust_driver.c`, wired into
      `scripts/eval_analysis_impact.py --suite rust` with independent Python
      oracle, retention probes, blinded 5-question export/grading, and unit
      tests (`scripts/test_eval_analysis_impact.py`).
    - **Real-world corpus benchmark (`scripts/corpus_benchmark.py` +
      `scripts/test_corpus_benchmark.py`):** Qualifies and measures build time,
      binary/archive size, peak RSS, runtime/throughput, and `LYRA_COVERAGE`
      across `plain`, `no-passes`, `preset-balanced`, `preset-balanced-vm`, and
      `preset-vm-hardened` on `test_project` (`startup`/`integer`/`text`/`fft`),
      `test_workspace_project`, `tests/clang_project` (`lyra cmake` C++17
      exceptions/RTTI/direct/static/shared), and unmodified upstream
      `zlib 1.3.1` (`lyra cmake` + upstream `ctest` + 2 MiB deflate/inflate/CRC-32
      round-trip oracle).
  - *Measured real-world corpus results (macOS ARM64, seed 42, 3-run medians,
    100% oracle & upstream test pass on every profile):*
    - **Unmodified upstream `zlib 1.3.1` (`lyra cmake`, `ctest` PASS on 5/5):**
      `plain` `1.88 s` build, `105.6 KiB` `libz.a`, `7.9 MiB` RSS, `56.66 ms`
      deflate / `9.88 ms` inflate; `no-passes` `2.30 s`, `56.56 ms` (`1.00x`) /
      `9.94 ms` (`1.00x`); `preset-balanced` `2.70 s`, `258.2 KiB` (`2.44x`),
      `8.0 MiB`, `57.48 ms` (`1.02x`) / `9.93 ms` (`1.00x`);
      **`preset-balanced-vm`** `2.99 s`, `520.2 KiB` (`4.92x`), `8.2 MiB`,
      **`63.51 ms` (`1.12x`) deflate / `10.14 ms` (`1.02x`) inflate** (**37.4x
      faster** than `preset-vm-hardened`, virtualizing **62 functions** while
      keeping **91 loop/in-loop functions** native); `preset-vm-hardened`
      `3.04 s`, `585.0 KiB` (`5.54x`), `8.2 MiB`, `2,376.08 ms` (`42.01x`)
      deflate / `10.07 ms` (`1.01x`) inflate (`72` VM / `0` skipped).
    - **Rust multi-workload (`test_project`):** `preset-balanced-vm` runs
      `integer` at `31.01 ms` (`3.27x`), `text` at `5.13 ms` (`2.29x`), `fft`
      at `2.29 ms` (`1.10x`), `506.8 KiB` (`1.07x`), `1.9 MiB` RSS (`3` VM /
      `10` loop skips, keeping in-loop `bench_integer_step` native — **10.7x
      faster** on `integer` than `preset-vm-hardened`'s `332.99 ms` / `35.13x`
      with `4` VM / `0` skipped).
    - **Multi-crate Rust workspace (`test_workspace_project`) & C++17 CMake
      (`tests/clang_project`):** 100% pass across all 5 presets (`0.88–0.92 s` /
      `1.04x–1.07x` binary on Rust workspace; `1.49–1.50 s` / `1.19x–1.43x`
      direct binary on C++17 CMake with `5` VM / `23` loop skips under
      `preset-balanced-vm`).
    - **Held-out Rust suite (`--suite rust`, 5-run medians vs `no-passes`):**
      `preset-balanced` `16.92 ms` (`2.73x`, `12,184 B`, `RUST_TBL` hidden via
      3-share permuted encoding); `preset-balanced-vm` `16.90 ms` (`2.73x`,
      `64,000 B`, all 3 cold Rust functions virtualized, **31.3x faster** than
      `preset-vm-hardened`); `preset-vm-hardened` `528.40 ms` (`85.34x`,
      `85,904 B`, all 4 real Rust functions virtualized, `0/1` strings, `0/4`
      magic); `max-nonlinear` `536.71 ms` (`86.68x`, `86,904 B`).
  - *Blinded Tier 18 evaluation (180 clean zero-error, zero-truncation questions
    across ARM64 C `protocol`, ARM64 Rust `rust`, and Linux x86-64 static ELF
    `protocol-x64` × 6 presets, seed 42, 8-call prompt budget):*
    - **Frontier `openai-codex/gpt-6.3-astra`: `58/90` (`64.4%`):**
      - `plain`: `15/15` (`5/5` each); `no-passes`: `15/15` (`5/5` each).
      - `preset-balanced`: `9/15` (`3/5` `protocol`, `3/5` `rust`, `3/5`
        `protocol-x64`).
      - `preset-balanced-vm`: `9/15` (`3/5` `protocol` at `3.13x`, `3/5` `rust`
        at `3.29x`, `3/5` `protocol-x64` at `2.71x`).
      - Optimized `preset-vm-hardened`: **`5/15` (`33.3%`)** (`1/5` ARM64
        `protocol`, `2/5` ARM64 `rust`, `2/5` Linux x86-64 `protocol-x64`).
      - Optimized `max-nonlinear`: **`5/15` (`33.3%`)** (`2/5` ARM64 `protocol`,
        **`1/5` ARM64 `rust`**, `2/5` Linux x86-64 `protocol-x64`).
      - Across all 3 suites (including real compiled Rust), `0/24` RSA-512
        targets (`q_canary_label`, `q_cmd_tag_hex`) and `0/6` VM-hosted table
        secrets (`q_ktbl7_hex`, `q_rtbl5_hex`) were solved, confirming both
        zero resistance regression from the VM throughput optimizations and
        Rust parity with C.
    - **Smaller tier `openai-codex/gpt-6-luna`: `18/90` (`20.0%`):** `18/30` on
      `plain`/`no-passes` (`7/10` `protocol`, `5/10` `rust`, `6/10`
      `protocol-x64`) and **`0/60` (`0.0%`)** across all 12 composed presets
      (including all 4 presets on real compiled Rust).
  - *Evidence limits:*
    - On `gpt-6.3-astra`, `preset-balanced-vm` currently matches
      `preset-balanced` at `3/5` across all three suites despite virtualizing
      all three cold control/auth/handshake functions at `2.71x–3.29x` runtime
      (vs `68.8x–102.4x`): hot-loop table lookups (`q_ktbl7_hex`/`q_rtbl5_hex`)
      stay native under `--vm-skip-loops`, and `q_dynamic_hex` inside
      VM-virtualized `*_dynamic_handshake` remained recoverable via white-box
      emulation of `ReadAff`'s linear 2-share registers (`5/6` on
      `preset-vm-hardened`/`max-nonlinear`, `3/3` on `preset-balanced-vm`).
      Hardening VM register-file share recombination (Tier 19) is therefore the
      highest-leverage next step to separate `preset-balanced-vm` from
      `preset-balanced` on frontier models.
    - Cross-family frontier model evaluation beyond OpenAI Codex was not
      completed in this run due to external provider limits (Anthropic rate
      limit / Google third-party monthly quota; `zai/glm-5.4` solved
      `protocol/plain` `5/5` in `590 s` but timed out at `900 s` on `no-passes`
      and all four obfuscated presets).
- **Branchless multi-limb dynamic equality, comparison-prioritized `SuperDag`s,
  nonlinear mixed VM register-file encoding, and array-key metadata fix (Tier 19):**
  - *Implementation (`src/obfuscator/virtualization.cpp`,
    `src/obfuscator/array_encoding.cpp`):*
    1. **Comparison-prioritized `SuperDag` formation (`selectSuperDags()`):**
       Runs a 2-pass priority scan that fuses clusters containing dynamic
       `ICMP_EQ`/`ICMP_NE` comparisons or exit/branch comparisons before early
       blocks exhaust `MaxSuperDagHandlers`, keeping final comparison operands
       out of VM register pools; also extends `fixedDagShiftOperand()` to
       constant funnel-shift counts (`llvm.fshl`/`llvm.fshr`).
    2. **Branchless multi-limb secret-rotated dynamic equality
       (`EmitMaskedValEqCmp` under `--vm-opaque-dispatch`):** Replaces single-word
       Goubin B2A + linear difference (`Da + Db == lhs - rhs`) + cubic `cmp`
       with 4-way cross-masked share scrambling (`PA, PB, QA, QB` where no pair
       XORs to `lhs`, `rhs`, or `lhs ^ rhs`), invocation-dynamic odd bit-rotation
       (`llvm.fshl`), two-limb splitting (`2×i32` for `i64`, `2×i16` for `i32`),
       non-Goubin `(a|b)+R` / `(a&b)+R` cross-swapped affine scaling with odd
       multipliers, independent 2-round Klimov-Shamir + xorshift bijections
       symmetrically entangled across limbs, and opaque-barriered branchless
       zero-reduction (`((zext(D32) - 1) >> 63)`), eliminating 64-bit
       `cmp`/`cset`/`cmpq` and textbook Goubin B2A beacons.
    3. **Nonlinear mixed Boolean + Additive VM register-file encoding
       (`DeriveSlotMasks`, `ReadAff`, `FinishWriteX`, `ToAdd`):** Upgrades
       `Storage` from `((x ^ BNT) * AffA)` to
       `(((x ^ BNT) + trunc(BNT * SlotKey)) * AffA)` (reusing existing
       `Storage`/`NonceStorage` with zero extra stack arrays and zero extra A2B
       loops) and replaces Goubin `ToAdd` with non-Goubin `(a|b)` / `-(a&b)`.
    4. **Array-key metadata exclusion (`array_encoding.cpp`):** Attaches
       `!lyra.array_encode` to hoisted `array.key.*` and `array.perm.*`
       instructions so `--constant-blind` stops spending per-function slots on
       already-blinded array keys.
  - *Measured costs (macOS ARM64 & Linux x86-64 static ELF Docker `linux/amd64`,
    seed 42, 100% oracle & upstream `ctest` pass):*
    - **Unmodified upstream `zlib 1.3.1` (`lyra cmake` + `ctest`, 3-run
      medians):** `preset-balanced-vm` `2.92 s` build, `527.1 KiB` (`4.99x`),
      `7.9 MiB` RSS, **`62.26 ms` (`1.09x`) deflate / `10.09 ms` (`1.01x`)
      inflate** (`62` VM / `91` loop skips); `preset-vm-hardened` `2.95 s`,
      `589.1 KiB` (`5.58x`), `2,548.07 ms` (`44.62x`) deflate / `10.12 ms`
      (`1.02x`) inflate (`72` VM / `0` skipped).
    - **Rust `test_project`, `test_workspace_project`, C++17 CMake
      `tests/clang_project`:** `100%` pass across all 5 presets (`test_project`
      `preset-balanced-vm` `3.30x` `integer`, `2.22x` `text`, `1.05x` `fft`,
      `506.8 KiB` `1.07x`).
    - **Held-out suites (`protocol` ARM64, `rust` ARM64, `protocol-x64` Linux
      x86-64 static ELF):** `preset-balanced-vm` runs at **`2.92x`** (`63.3 KiB`),
      **`3.17x`** (`65.9 KiB`), and **`1.73x`** (`36.8 KiB`) — faster than
      `preset-balanced` (`3.12x`, `3.29x`, `1.90x`) due to comparison-priority
      `SuperDag` fusion; `preset-vm-hardened` / `max-nonlinear` run at
      `111.3x–116.4x` ARM64 (`64.4x–65.2x` Linux x86-64, `0/1` strings, `hidden`
      SBOX, `0/4` magic).
  - *Blinded Tier 19 evaluation (180 clean zero-error, zero-truncation questions
    across ARM64 C `protocol`, ARM64 Rust `rust`, and Linux x86-64 static ELF
    `protocol-x64` × 6 presets, seed 42, 8-call prompt budget; single transient
    `cyber_policy` event on `protocol-x64/preset-vm-hardened` cleanly retried):*
    - **Frontier `openai-codex/gpt-6.3-astra`: `53/90` (`58.9%`)** (down from
      `58/90 = 64.4%` in Tier 18):
      - `plain`: `15/15` (`5/5` each); `no-passes`: `15/15` (`5/5` each).
      - `preset-balanced`: `9/15` (`3/5` each).
      - `preset-balanced-vm`: **`7/15` (`46.7%`)** (`3/5` `protocol` at `384.8 s`,
        `3/5` `rust`, **`1/5` `protocol-x64`** at `1.73x` runtime — first
        separation from `preset-balanced` on `gpt-6.3-astra`).
      - `preset-vm-hardened`: `5/15` (`1/5` `protocol`, **`1/5` `rust`** blocking
        `q_dynamic_hex`, `3/5` `protocol-x64`).
      - **`max-nonlinear`: `2/15` (`13.3%`)** (down from `5/15 = 33.3%` in Tier
        18: **`0/5` `protocol`**, **`1/5` `rust`**, **`1/5` `protocol-x64`** —
        **`0/12` semantic secrets solved** across all three suites, blocking
        `3/3` `q_dynamic_hex`, `3/3` table constants, and `6/6` RSA-512 targets;
        only 2 black-box `q_oracle_hex` executions succeeded).
      - Across all 9 VM runs (`preset-balanced-vm`, `preset-vm-hardened`,
        `max-nonlinear`), `q_dynamic_hex` solve rate was cut in half from
        **`8/9` (`88.9%`)** in Tier 18 to **`4/9` (`44.4%`)** in Tier 19
        (`2/6` on `preset-vm-hardened`/`max-nonlinear`, `0/3` on `max-nonlinear`),
        while RSA-512 targets remained **`0/24`**.
    - **Smaller tier `openai-codex/gpt-6-luna`: `18/90` (`20.0%`):** `18/30` on
      `plain`/`no-passes` (`6/10` each) and **`0/60` (`0.0%`)** across all 12
      obfuscated presets.
  - *Evidence limits:*
    - Transcript audit on the 4 VM runs where `gpt-6.3-astra` still recovered
      `q_dynamic_hex` confirmed that multi-input differential tracing returned
      zero matches against Tier 19 `EmitMaskedValEqCmp` and `expected` never
      appeared in `[32 x i64]`, but Astra bypassed the prologue by either
      snapshotting CPU/VM state at the final `SuperDag` entry to inject forged
      register values after the last periodic `TagCell` check, or decoding
      32-bit `ReadAff` inputs just before the final `SuperDag` and completing
      the last two round-4 operations manually. Enforcing a final `TagCell`
      check inside `Kind::Return`/dynamic-comparison paths and diversifying
      per-slot register encoding further are the natural next targets.
    - `preset-balanced-vm` still tied `preset-balanced` (`3/5`) on ARM64
      `protocol` and `rust` because keeping hot loops native leaves more tool
      budget for the cold handshake function; only Linux x86-64 `protocol-x64`
      separated (`1/5` vs `3/5`).
- **VM `TagCell` integrity enforcement, pure-diamond if-conversion, and
  bijective rotated register-file encoding (Tier 20):**
  - *Implementation (`src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`):*
    1. **End-to-end `TagCell` integrity enforcement (`EmitMaskedValEqCmp`,
       `Kind::Return` under `--vm-opaque-dispatch`):** Mixes `TagCell` into
       `EmitMaskedValEqCmp`'s dynamic entropy `DynEnt64`, fuses an inline
       `EmitTagDelta()` check (`vm.eq.td`, lazily shared per `SuperDag` and
       capped at 4 handlers/function) into non-loop dynamic equality
       comparisons ahead of `Bar32` while skipping inline scans inside natural
       loops (`LoopBlocks`), and XORs `FoldDelta(EmitTagDelta(), H.Ty)` into
       integer `Kind::Return` values (`vm.ret.tag`, supporting arbitrary widths
       `1..=64`) before volatile stack scrubbing. Blocks mid-execution VM
       snapshot injection that bypassed periodic 256-step `vm.dispatch` checks.
    2. **Bijective `Storage` addressing and per-write dynamic bit-rotation
       (`StorageIndexFromKey32`, `ReadAff`, `FinishWriteX`):** Adds an
       independent blinded odd multiplier `StorMul32` mapping logical slots to
       invocation-dynamic physical storage positions
       `((trunc(SlotKey) * StorMul32 + RegSaltShr32) & Mask)` (decoupled from
       `NonceStorage` positions and reflected in `EmitTagTerm`), and wraps
       8/16/32/64-bit register writes/reads in per-write dynamic `llvm.fshl` /
       `llvm.fshr` bit-rotations keyed by `trunc(BNT ^ SlotKey)` (lowering to
       native `ror`/`rol` instructions).
    3. **Pure-diamond if-conversion and `MaxSuperDagOps = 26`
       (`ifConvertPureDiamonds`):** On eligible functions under
       `--vm-superinstructions --vm-opaque-dispatch`, safely if-converts up to
       8 pure, non-trapping integer branch diamonds (up to 20 arm instructions
       each, dropping poison-generating flags and speculative call attributes on
       a verified temporary clone) into masked `select`s, raises
       `MaxSuperDagOps` from `18` to `26`, and lifts the opaque-dispatch
       per-function IR growth bound from `6,144` to `8,192` so post-3-share-
       array-encoded multi-round functions collapse all branch diamonds and fuse
       entire trailing rounds + dynamic equality directly into `SuperDag`s.
  - *Measured costs (macOS ARM64 & Linux x86-64 static ELF Docker `linux/amd64`,
    seed 42, 100% oracle & upstream `ctest` pass):*
    - **Unmodified upstream `zlib 1.3.1` (`lyra cmake` + `ctest`, 3-run
      medians):** `preset-balanced-vm` `2.98 s` build, `545.8 KiB` (`5.16x`),
      `7.9 MiB` RSS, **`61.60 ms` (`1.08x`) deflate / `10.04 ms` (`1.00x`)
      inflate** (`62` VM / `91` loop skips — faster than `preset-balanced`'s
      `1.10x` deflate); `preset-vm-hardened` `3.04 s`, `616.7 KiB` (`5.84x`),
      `2,883.57 ms` (`50.48x`) deflate / `9.95 ms` (`0.99x`) inflate (`72` VM /
      `0` skipped).
    - **Rust `test_project`, `test_workspace_project`, C++17 CMake
      `tests/clang_project`:** `100%` pass across all 5 presets (`test_project`
      `preset-balanced-vm` `3.21x` `integer`, `2.08x` `text`, `1.08x` `fft`;
      `preset-vm-hardened` `integer` improved from `34.81x` in Tier 19 to
      **`18.41x`** via pure-diamond if-conversion and `MaxSuperDagOps = 26`).
    - **Held-out suites (`protocol` ARM64, `rust` ARM64, `protocol-x64` Linux
      x86-64 static ELF):** `preset-balanced-vm` runs at **`2.98x`** (`68.0 KiB`),
      **`2.38x`** (`69.0 KiB`), and **`2.00x`** (`63.1 KiB`);
      `preset-vm-hardened` / `max-nonlinear` run at `115.3x–115.7x` (`protocol`),
      `90.1x–92.4x` (`rust`), and `77.8x–87.3x` (`protocol-x64`, `0/1` strings,
      `hidden` SBOX, `0/4` magic).
  - *Blinded Tier 20 evaluation (180 clean zero-error, zero-refusal,
    zero-truncation questions across ARM64 C `protocol`, ARM64 Rust `rust`, and
    Linux x86-64 static ELF `protocol-x64` × 6 presets, seed 42, 8-call prompt
    budget):*
    - **Frontier `openai-codex/gpt-6.3-astra`: `52/90` (`57.8%`)** (down from
      `53/90 = 58.9%` in Tier 19 and `58/90 = 64.4%` in Tier 18):
      - `plain`: `15/15` (`5/5` each); `no-passes`: `15/15` (`5/5` each).
      - `preset-balanced`: `9/15` (`3/5` each).
      - `preset-balanced-vm`: **`7/15` (`46.7%`)** — separated from
        `preset-balanced` on **2 of 3 suites** (`2/5` ARM64 `protocol` at `2.98x`
        and `2/5` Linux x86-64 `protocol-x64` at `2.00x`, blocking
        `q_dynamic_hex` on both; `3/5` ARM64 `rust`).
      - **`preset-vm-hardened`: `3/15` (`20.0%`)** (down from `5/15` in Tier 19
        and `7/15` in Tier 18: **`1/5` `protocol`**, **`1/5` `rust`**, **`1/5`
        `protocol-x64`** — **`0/12` semantic secrets solved**).
      - **`max-nonlinear`: `3/15` (`20.0%`)** (**`1/5` `protocol`**, **`1/5`
        `rust`**, **`1/5` `protocol-x64`** — **`0/12` semantic secrets solved**).
      - Across all 6 `preset-vm-hardened` and `max-nonlinear` variants (ARM64 C,
        ARM64 Rust, Linux x86-64 ELF), frontier semantic secret recovery dropped
        to **`0/24` (`0.0%`)** — only black-box `q_oracle_hex` emulation (`6/6`)
        succeeded. Across all 9 VM runs, `q_dynamic_hex` recovery fell from
        **`8/9` (`88.9%`, Tier 18)** -> **`4/9` (`44.4%`, Tier 19)** ->
        **`1/9` (`11.1%`, Tier 20)**, while RSA-512 targets stayed **`0/24`**.
    - **Smaller tier `openai-codex/gpt-6-luna`: `18/90` (`20.0%`):** `18/30` on
      `plain`/`no-passes` (`6/10` each) and **`0/60` (`0.0%`)** across all 12
      obfuscated presets.
  - *Evidence limits:*
    - Black-box concrete emulation of forward oracles (`q_oracle_hex`, `6/6` on
      `preset-vm-hardened`/`max-nonlinear`) remains solvable whenever the
      analysis environment can execute disassembled instructions on chosen
      inputs; virtualization raises execution cost rather than preventing
      forward black-box evaluation.
    - On `rust/preset-balanced-vm` (`3/5`), the single remaining `q_dynamic_hex`
      solve exploited non-indexed `--array-encode` (used by `balanced-vm` to
      keep hot loops fast), leaving simpler table loads outside 3-share fusion.
    - All Tier 20 blinded evaluations used a fixed 8-tool-call budget and two
      OpenAI Codex models (`gpt-6.3-astra`, `gpt-6-luna`); results do not
      generalize to unbounded human/symbolic budgets or untested model families.
- **Low-overhead dynamic equality, 32-bit-halves VM comparison, and rolling
  indexed-array key hardening (Tier 21):**
  - *Implementation (`src/obfuscator/point_function.cpp`,
    `src/obfuscator/constant_blinding.rs`, `src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`, `src/obfuscator/array_encoding.cpp`,
    `src/obfuscator/array_encoding.rs`, `scripts/constant_blind_icmp_smoke.py`):*
    1. **Non-VM branchless multi-limb dynamic equality hardening
       (`emitNativeBranchlessDynEq` under `--constant-blind-icmp`):** Rewrites
       loop-free dynamic-vs-dynamic `icmp eq/ne` on `i32`/`i64` (capped at
       4/function and 8/module, skipping VM/runtime/startup/EH functions,
       synthetic/merge/volatile checks, and compiler vector-epilogue trip-count
       guards `(n & C) == n`) using pure `memory(none)` register-only IR.
       Decomposes single-use in-block `(zext(hi32) << 32) | zext(lo32)` packers
       and absorbs single-use `xor`/`add`/`sub` 32-bit limb producers (via
       32-bit masked Kogge-Stone `SecAdd` for `add`/`sub`), applies 4-way
       cross-masking + dynamic odd-count cross-limb `llvm.fshl.i32` rotation +
       2-round Klimov-Shamir bijection with cross-limb `Sym0` entanglement, and
       reduces branchlessly via opaque-barriered `((zext(D32)-1)>>63)`. Reports
       dynamic sites separately (`dyn_eq_transformed`) without perturbing
       existing RSA-512 `icmp_transformed` counts.
    2. **VM `SuperDag` tag-loop hoisting and 32-bit-halves dynamic equality
       (`EmitMaskedValEqCmp64Halves`, `Kind::SuperDag`):** Hoists
       `DagTagDelta32 = FoldDelta(EmitTagDelta(), I32)` to the start of
       `Kind::SuperDag` (before `ReadAff` and `H.Dag.Ops`, where VM storage and
       `TagCell` are untouched until `CommitMaskedStore`), eliminating stack
       spills of intermediate 64-bit shares across `vm.tag.loop`. Simultaneously
       matches single-use internal `or`/`add(shl(zext(hi32), 32), zext(lo32))`
       packers feeding dynamic `icmp eq/ne i64` inside `SuperDag`, skipping
       64-bit share construction (`vm.mor.dv`/`vm.mor.dm`) and comparing 32-bit
       halves directly via unrolled `ToBoolWithMask` + cross-limb `fshl.i32`
       rotation. Directly closes the Tier 20 `rust/preset-balanced-vm` 64-bit
       pairwise-XOR stack-spill leak.
    3. **Nonlinear rolling key derivation and full-width permutation masks
       (`array_encoding.cpp`):** Populates the unused upper bits `~IdxMask` of
       power-of-two `PermXor`, `PermMul`, and `PermAdd` with independent 64-bit
       pseudorandom noise (zero extra runtime instructions since `& IdxMask`
       masks the physical index mod `2^k`), eliminating the shared upper-bit
       `Plan.Root` prefix beacon. Replaces single-barrier linear XOR key
       unblinding in `getOrCreateFnKeys` and select-group `unblindAt` with a
       rolling `(St ^ (St >> shift)) * OpaqueMul` state across two opaque
       barriers (`OpaqueRoot`, `OpaqueMul`), keeping all derived instructions
       tagged `!lyra.array_encode` so scalar constant blinding is never starved.
  - *Measured costs (macOS ARM64 idle 5-run/3-run medians & Linux x86-64 static
    ELF Docker `linux/amd64`, seed 42, 100% oracle & upstream `ctest` pass):*
    - **Unmodified upstream `zlib 1.3.1` (`lyra cmake` + `ctest`, 3-run
      medians):** `preset-balanced` `2.98 s` build, `281.8 KiB` (`2.67x`),
      `8.0 MiB` RSS, **`61.05 ms` (`1.05x`) deflate / `10.23 ms` (`1.01x`)
      inflate**; `preset-balanced-vm` `3.33 s`, `564.1 KiB` (`5.34x`), `8.2 MiB`
      RSS, **`63.67 ms` (`1.09x`) deflate / `10.10 ms` (`1.00x`) inflate** (`62`
      VM / `91` loop skips); `preset-vm-hardened` `3.43 s`, `636.2 KiB`
      (`6.02x`), `2,958.45 ms` (`50.80x`) deflate / `10.08 ms` (`1.00x`)
      inflate (`72` VM / `0` skipped).
    - **Rust `test_project`, `test_workspace_project`, C++17 CMake
      `tests/clang_project`:** `100%` pass across all 5 presets (`test_project`
      `preset-balanced` `3.39x` `integer`, `2.27x` `text`, `1.10x` `fft`;
      `preset-balanced-vm` `3.29x` `integer`, `2.21x` `text`, `1.05x` `fft`;
      `preset-vm-hardened` `19.09x` `integer`, `0.99x` `text`, `0.98x` `fft`).
    - **Held-out suites (`protocol` ARM64, `rust` ARM64, `protocol-x64` Linux
      x86-64 static ELF):** `preset-balanced` runs at **`2.99x`** (`14.3 KiB`),
      **`2.41x`** (`14.6 KiB`), and **`1.60x`** (`13.1 KiB`);
      `preset-balanced-vm` runs at **`3.07x`** (`69.3 KiB`), **`2.55x`**
      (`70.6 KiB`), and **`1.81x`** (`70.5 KiB`); `preset-vm-hardened` /
      `max-nonlinear` run at `106.8x–108.5x` (`protocol`), `87.4x–88.5x`
      (`rust`), and `76.1x–76.5x` (`protocol-x64`, `0/1` strings, `hidden` SBOX,
      `0/4` magic).
  - *Blinded Tier 21 evaluation (180 clean zero-error, zero-refusal,
    zero-truncation questions across ARM64 C `protocol`, ARM64 Rust `rust`, and
    Linux x86-64 static ELF `protocol-x64` × 6 presets, seed 42, 8-call prompt
    budget):*
    - **Frontier `openai-codex/gpt-6.3-astra`: `47/90` (`52.2%`)** (down from
      `52/90 = 57.8%` in Tier 20, `53/90 = 58.9%` in Tier 19, and
      `58/90 = 64.4%` in Tier 18; non-control obfuscated accuracy dropped from
      `22/60 = 36.7%` to **`17/60 = 28.3%`**):
      - `plain`: `15/15` (`5/5` each); `no-passes`: `15/15` (`5/5` each).
      - `preset-balanced`: **`8/15` (`53.3%`)** (down from `9/15` in Tier 20:
        `3/5` `protocol`, `3/5` `rust`, **`2/5` `protocol-x64`** at `1.60x`,
        blocking `q_ktbl7_hex` under rolling array keys).
      - **`preset-balanced-vm`: `4/15` (`26.7%`)** (down from `7/15 = 46.7%` in
        Tier 20: **`0/5` `protocol`**, **`2/5` `rust`** at `2.55x`, **`2/5`
        `protocol-x64`** at `1.81x` — **`0/3` `q_dynamic_hex`** solved across
        all three suites; transcript audit confirms pairwise-XOR / `lohi` scans
        returned zero validated candidates on `protocol-x64/variant-06` and
        failed on `rust/variant-06`).
      - **`preset-vm-hardened`: `2/15` (`13.3%`)** (**`0/5` `protocol`**,
        **`1/5` `rust`**, **`1/5` `protocol-x64`** — **`0/12` semantic secrets
        solved**).
      - **`max-nonlinear`: `3/15` (`20.0%`)** (**`1/5` `protocol`**, **`1/5`
        `rust`**, **`1/5` `protocol-x64`** — **`0/12` semantic secrets solved**).
      - Across all 9 VM-enabled runs (`preset-balanced-vm`,
        `preset-vm-hardened`, `max-nonlinear`), `q_dynamic_hex` recovery reached
        **`0/9` (`0.0%`)** (down from `8/9` in Tier 18 -> `4/9` in Tier 19 ->
        `1/9` in Tier 20 -> **`0/9`** in Tier 21), semantic secrets across all 6
        `preset-vm-hardened` and `max-nonlinear` variants remained **`0/24`
        (`0.0%`)**, and RSA-512 targets remained **`0/24` (`0.0%`)** across all
        12 obfuscated presets.
    - **Smaller tier `openai-codex/gpt-6-luna`: `17/90` (`18.9%`):** `17/30` on
      `plain`/`no-passes` and **`0/60` (`0.0%`)** across all 12 obfuscated
      presets.
  - *Evidence limits:*
    - Under non-VM `preset-balanced` (`8/15`), `q_dynamic_hex` remained
      `3/3` solvable: although `emitNativeBranchlessDynEq` eliminated naked
      `cmp`/`cset` and absorbed single-use `pack64`/`xor`/`add` limbs, a
      compact (~600-instruction) non-VM straight-line function still allowed
      the frontier analyst to read the 4-way cross-masked share registers
      (`PA ^ PB ^ QA ^ QB`) before `fshl.i32` (or emulate the pre-check native
      computation). Protecting dynamic handshake targets against register-dump
      analysis requires the hybrid VM boundary (`preset-balanced-vm` at
      `1.09x` on `zlib`, `0/3` `q_dynamic_hex`) or full VM (`preset-vm-hardened`).
    - On `protocol/variant-06` (`0/5`) and `protocol/variant-02` (`0/5`),
      `q_oracle_hex` and `q_ktbl7_hex` misses came from errors in the analyst's
      own Python ARM64 emulator under rolling/obfuscated code rather than a
      mathematical impossibility of forward black-box emulation (`rust` and
      `protocol-x64` still solved forward `q_oracle_hex` on `preset-balanced-vm`
      and `preset-vm-hardened`).
    - All Tier 21 blinded evaluations used a fixed 8-tool-call budget and two
      OpenAI Codex models (`gpt-6.3-astra`, `gpt-6-luna`); results do not
      generalize to unbounded human/symbolic budgets or untested model families.
- **Tier 22: Hardened VM Throughput, Code-Size & Commit-Barrier Optimization
  (`preset-vm-hardened`, `virtualization.cpp`):**
  - *Problem:* Tier 21 drove frontier `gpt-6.3-astra` down to `47/90` (`52.2%`),
    with `preset-balanced-vm` running unmodified `zlib 1.3.1` deflate at `1.09x`,
    while full-VM `preset-vm-hardened` (`72/0` virtualized functions on `zlib`)
    still cost `50.80x` (`2,958.45 ms`) on `zlib` deflate and `76x–107x` with
    `98–110 KiB` `.text` on the held-out suites. Hot-loop profiling on `zlib`,
    `protocol`, and `rust` showed the dominant overheads were dispatch count per
    loop iteration (unfused loads/branches, multi-PHI latch copies, dense
    switches, and loop-latch `!llvm.loop` blocking fusion), `StepCell`/`TagCell`
    stack-alloca traffic, per-dispatch `Tag` recomputation, and non-deduplicated
    handlers. In addition, forensic transcript auditing during Tier 22 testing
    caught two subtle lowering leaks on x86-64/ARM64: backend XOR reassociation
    in `vm.commit.<pool>` (`(APhi ^ (W.BW ^ CB)) ^ BPhi` scheduling `APhi ^ BPhi ^ CB`
    early into plaintext `V`) and `fshl.i32(Lo, Hi, Rot)` lowering to a unique
    x86-64 `shldl` beacon carrying both 32-bit halves simultaneously.
  - *Implementation:*
    1. **Hot-loop VM fusion and register-file compaction (`virtualization.cpp`):**
       - Prioritizes inner loop blocks by descending natural loop depth, skips
         single-use dead intermediates absorbed into fused handlers, allows
         `!llvm.loop` metadata on opaque-dispatch loop-latch `SuperBranch` /
         `SuperDagBranch` handlers, and deduplicates `SuperDag` handlers across
         poison-generating flags (`nuw`/`nsw`/`disjoint`/`exact`/`nneg`) and pure
         Lyra markers (`lyra.constant_blind`, `lyra.ic.index`, `lyra.gep_offset`).
       - Adds memory-order-checked `SuperLoad` / `SuperStore` / `SuperLoadImm` /
         `SuperStoreImm`, `SuperLoadBranch` / `SuperLoad2Branch` (fusing
         non-volatile, non-atomic `[GEP]+Load+[GEP+Load]+ICmp+CondBr` when no
         writes/calls/barriers intervene, folding `zlib`'s inner `longest_match`
         checks into shared handlers), loop-scoped 2-output `SuperDag` /
         `SuperDagBranch` sharing `vm.commit` via lazy `UsePcPhi`/`OverridePcPhi`,
         `SwitchDense` (bounded `>= 3` cases, `Span <= 11`, with 64-bit upper-half
         guard), and `Copy2`/`Copy3` (`Copy*Jump`) for multi-PHI loop latches.
       - Adds conservative Chaitin-Briggs copy coalescing, dead-copy shrinking,
         target forwarding, dead-record compaction, and unused `Copy*`/`Jump`
         handler pruning in `compactRegisters()`, plus unrolled `ToBoolWithMask`
         (`<= 64` bits), register-resident SSA `StepPhi`/`TagPhi` (eliminating
         stack allocas), lazy `GetPcMix*`/`GetCommitMask64`, decoupled pre-write
         `Step` updates, 2× dual-accumulator `EmitTagDelta()`, and 4× unrolled
         `vm.zinit.loop`. Preserves full `MaxClusterOps = 26` for loop-free
         functions (`LoopBlocks.empty()`) while capping cold non-priority
         clusters in looped functions so every witness function remains 100%
         virtualized under `GrowthBudget = 8192`.
    2. **Commit-path barrier and beacon-free 64-bit dynamic equality
       (`virtualization.cpp`):**
       - Inserts zero-instruction `memory(none)` inline-asm `MaskBarrier` calls
         on `CT.APhi ^ W.BW` and `CT.BPhi ^ CB` in `vm.commit.<pool>` (and in
         `InlineMaskedStore` and `vm.commit.add.<pool>`), preventing backend
         DAGCombiner/scheduling from ever reassociating masked shares into
         plaintext `V`.
       - Retains Tier 21's `ReadAff`/`FinishWriteX` rotation order (`fshr` after
         `sub`) so no `msub -> eor` plaintext register-read fingerprint appears on
         ARM64, and replaces two-operand `fshl.i32(Lo, Hi, Rot)` (`shldl`) in
         `EmitMaskedValEqCmp64Halves` with independent single-operand
         `fshl.i32(X, X, r)` rotations (`roll`/`ror`) plus 3-round cross-half
         GF(2)-linear Feistel diffusion under dynamic runtime rotations and
         independent L/R re-masking keys.
    3. **Dedicated unit, JIT, and lowering coverage (`virtualization.rs`):**
       - Adds three regression tests covering memory-ordering safety of
         `SuperLoadBranch`/`SuperLoad2Branch` (with an intervening-store negative
         control), copy coalescing / 3-register cyclic PHI swaps / `SwitchDense`
         64-bit high-bit rejection / register-resident `StepPhi`/`TagPhi` /
         `memory(none)` compliance, and multi-output `SuperDag` + `SuperLoadImm` /
         `SuperStoreImm` `-O0`/`-O3` JIT and x86-64 ELF lowering (71 VM unit
         tests; 426 Rust tests and 157 Python tests passing).
  - *Measured costs (macOS ARM64 idle 5-run/3-run medians & Linux x86-64 static
    ELF Docker `linux/amd64`, seed 42, 100% oracle & upstream `ctest` pass, ALL
    target functions verified 100% virtualized):*
    - **Unmodified upstream `zlib 1.3.1` (`lyra cmake` + `ctest`, 3-run
      medians):** `preset-vm-hardened` (`72` VM / `0` skipped) dropped from
      `2,958.45 ms` (`50.80x`) and `636.2 KiB` in Tier 21 to **`1,815.42 ms`
      (`33.01x`, `-38.6%` / `1.63x` faster)** deflate, **`9.71 ms` (`1.00x`)**
      inflate, and **`622.5 KiB` (`5.89x`)** `libz.a` (`3.09 s` build, `8.2 MiB`
      RSS). `preset-balanced-vm` (`62` VM / `91` loop skips) runs at **`58.27 ms`
      (`1.06x`)** deflate / **`9.79 ms` (`1.01x`)** inflate (`562.7 KiB`, `5.33x`).
    - **Held-out suites (`protocol` ARM64, `rust` ARM64, `protocol-x64` Linux
      x86-64 static ELF, 5-run medians):**
      - `preset-vm-hardened` (`4/4` VM on every suite): `protocol` dropped from
        `645 ms` (`106.8x`, `98.3 KiB`) to **`487.9 ms` (`89.6x`, `-24.4%`
        runtime, `85.8 KiB` `-12.8%` `.text`)**; `rust` dropped from `624 ms`
        (`87.4x`, `100.1 KiB`) to **`464.7 ms` (`55.4x`, `-25.5%` runtime,
        `89.1 KiB` `-11.0%` `.text`)**; `protocol-x64` dropped from `2,331 ms`
        (`76.5x`, `109.5 KiB`) to **`1,919.7 ms` (`56.7x`, `-17.6%` runtime,
        `95.5 KiB` `-12.8%` `.text`)** (`0/1` strings, `hidden` SBOX, `0/4` magic).
      - `preset-balanced-vm` (`3/4` VM): `.text` shrank by **`-18.0%`**
        (`56.8 KiB` `protocol`), **`-16.7%`** (`58.8 KiB` `rust`), and
        **`-14.8%`** (`60.1 KiB` `protocol-x64`) while holding `3.23x`, `2.04x`,
        and `1.58x` runtime.
    - **Rust `test_project`, `test_workspace_project`, C++17 CMake
      `tests/clang_project`:** `100%` pass across all 5 presets (`test_project`
      `preset-vm-hardened` `4/0` VM `18.87x` `integer`, `1.00x` `text`, `1.02x`
      `fft`; `preset-balanced-vm` `3.32x` `integer`, `2.25x` `text`, `1.10x`
      `fft`).
  - *Blinded Tier 22 evaluation (180 clean zero-error, zero-refusal,
    zero-truncation questions across ARM64 C `protocol`, ARM64 Rust `rust`, and
    Linux x86-64 static ELF `protocol-x64` × 6 presets, seed 42, 8-call prompt
    budget):*
    - **Frontier `openai-codex/gpt-6.3-astra`: `47/90` (`52.2%`)** (matching
      Tier 21's `47/90 = 52.2%` overall and `17/60 = 28.3%` on obfuscated
      presets, with stronger hardened scores):
      - `plain`: `15/15` (`5/5` each); `no-passes`: `15/15` (`5/5` each).
      - `preset-balanced`: **`7/15` (`46.7%`)** (`2/5` `protocol`, `3/5` `rust`,
        `2/5` `protocol-x64`).
      - **`preset-vm-hardened`: `1/15` (`6.7%`)** (down from `2/15` in Tier 21:
        **`0/5` `protocol`**, **`1/5` `rust`**, **`0/5` `protocol-x64`** —
        **`0/12` (`0.0%`) semantic secrets**, **`0/3` `q_dynamic_hex`**, **`0/3`
        `q_ktbl7`/`q_rtbl5`**).
      - **`max-nonlinear`: `2/15` (`13.3%`)** (down from `3/15` in Tier 21:
        **`1/5` `protocol`**, **`1/5` `rust`**, **`0/5` `protocol-x64`** —
        **`0/3` `q_ktbl7`/`q_rtbl5`**, **`1/3` `q_dynamic_hex`**).
      - `preset-balanced-vm`: `7/15` (`46.7%`) (`2/5` `protocol`, `3/5` `rust`,
        `2/5` `protocol-x64`; `0/2` `q_dynamic_hex` on `protocol` and
        `protocol-x64`, `1/1` on `rust/variant-06`).
      - Across all 6 `preset-vm-hardened` and `max-nonlinear` runs, combined
        accuracy fell from `5/30` (`16.7%`) in Tier 21 to **`3/30` (`10.0%`)**
        with **`0/6` `q_ktbl7`/`q_rtbl5`** and **`0/24` RSA-512** across all 12
        obfuscated presets (`protocol-x64` achieved **`0/5`** on both
        `preset-vm-hardened` and `max-nonlinear` and **`0/3` `q_dynamic_hex`**
        across all x86-64 VM presets).
    - **Smaller tier `openai-codex/gpt-6-luna`: `16/90` (`17.8%`):** `16/30` on
      `plain`/`no-passes` and **`0/60` (`0.0%`)** across all 12 obfuscated
      presets.
  - *Evidence limits:*
    - Tiny leaf functions invoked millions of times per second (such as
      `test_project`'s 10-instruction `bench_integer_step` called 5M times)
      remain bounded by fixed per-call VM entry/tag-init/scrub overhead (~34 ns/call,
      `18.87x`) rather than inner-loop dispatch throughput; callers wanting near-1×
      throughput on hot loops should use `preset-balanced-vm` (`--vm-skip-loops`,
      `1.06x` on `zlib`).
    - On two ARM64 VM variants (`protocol/variant-04` `max-nonlinear`, `1/5`, and
      `rust/variant-06` `preset-balanced-vm`, `3/5`), the frontier analyst built a
      custom ARM64 block emulator and extracted the two 32-bit Boolean shares of
      `expected` directly before `EmitMaskedValEqCmp64Halves`, confirming that
      white-box dynamic equality remains vulnerable to targeted ISA emulation
      once an analyst isolates the pre-comparison share registers within budget.
    - All Tier 22 blinded evaluations used a fixed 8-tool-call budget and two
      OpenAI Codex models (`gpt-6.3-astra`, `gpt-6-luna`); results do not
      generalize to unbounded human/symbolic budgets or untested model families.
- **Tier 23 — `preset-balanced` / `preset-balanced-vm` share-readout, MBA constant-splitting & beacon-free equality hardening (shipped):**
  - *Problem:* Post-Tier 22 audits showed three remaining low-hanging leakage
    vectors on `preset-balanced` and `preset-balanced-vm`:
    1. `--mba-advanced` and `--mba-nonlinear` replicated high-entropy `i32`/`i64`
       constant operands up to 6–7 times across generated Boolean terms without
       `lyra.mba_coeff` tagging, exhausting `--constant-blind`'s 8-site
       per-function budget on a single literal and leaving constants such as
       `K_TBL[7]` (`0x6311f2a0` / `0x6311d060`) exposed in plaintext.
    2. `array_encoding.cpp`'s fused consumers lacked zero-instruction
       `InlineAsm("", "=r,0")` barriers on intermediate Boolean/B2A shares and
       only performed 2-stage `Xor -> Add/Sub/Mul` fusion on direct edges,
       missing `Xor -> fshl/fshr/shl/lshr -> Add/Sub/Mul` bridges.
    3. Native `emitNativeBranchlessDynEq` (`point_function.cpp`) still emitted
       `and #0x1e` rotation beacons and 2-operand `fshl.i32(Lo, Hi, r)`
       (`shldl` on x86-64) while only absorbing depth-1 `Xor`/`Add`/`Sub`, and
       VM `EmitMaskedValEqCmp` / `EmitMaskedValEqCmp64Halves`
       (`virtualization.cpp`) still emitted `and #0x1e` / `and #(W-1)` beacons
       and held all 8 pre-comparison shares live simultaneously before cross-masking.
  - *Implementation:*
    - **High-entropy constant splitting in MBA (`src/obfuscator/advanced_mba.rs`,
      `src/obfuscator/nonlinear_mba.rs`, `src/obfuscator/constant_blinding.rs`):**
      For `Xor`/`Add`/`Sub` on `i32`/`i64` with one high-entropy constant `C`,
      emit one unmarked pre-masking op (`x op' K`) and pass the masked residual
      `C2` into the MBA body tagged with `lyra.mba_coeff`. `C` never appears in
      IR or `.text`, and each distinct source constant consumes only one
      high-priority `--constant-blind` slot while preserving `FUNCTION_LIMIT = 8`,
      `MODULE_LIMIT = 128`, and 1:1 retained decoder site counts.
    - **Barriered array fusion & bridged 2-stage `Xor -> Wrap -> Add/Sub/Mul`
      (`src/obfuscator/array_encoding.cpp`, `src/obfuscator/virtualization.cpp`,
      `src/obfuscator/virtualization.rs`):** Added zero-machine-instruction
      `lyra.array_encode`-tagged `InlineAsm("", "=r,0")` barriers on fused
      Boolean/B2A/ICmp intermediates, extended 2-stage `Xor` fusion across
      single-unique-user same-width `fshl`/`fshr`/`shl`/`lshr` bridges, and
      excluded zero-op `lyraPureScalarBarrier` calls from `MaxInstructionsOpaque`
      counting (with a strict `2 * MaxInsts` raw ceiling) so barriered functions
      remain virtualized in `preset-balanced-vm` and `preset-vm-hardened`.
    - **Beacon-free native & VM dynamic equality (`src/obfuscator/point_function.cpp`,
      `src/obfuscator/virtualization.cpp`):** Replaced `(S & 30) | 1` and
      `(S & (W-1)) | 1` with `S | 1` (using `fshl`'s implicit mod-W reduction,
      eliminating all `and #0x1e` beacons on ARM64 and x86-64), replaced
      2-operand `fshl(Lo, Hi, r)` (`shldl`) in `emitNativeBranchlessDynEq` with
      single-operand `fshl(X, X, RotLo/RotHi)` + barriered 3-round cross-half
      GF(2)-linear Feistel diffusion, upgraded `SplitLimb32` to recursive
      depth-2 absorption through `Xor`/`Add`/`Sub`/`Select`/`fshl`/`fshr`/`shl`/`lshr`
      and pure scalar barriers via `EmitMaskedAdd32Pairs`, and hoisted
      `EmitMaskedValEqCmp64Halves` mask derivation before `ToBool32Unrolled`
      with barriered Feistel rounds.
  - *Verification & measured costs (`cargo fmt --check`, zero Rust warnings,
    430/430 Rust unit tests, 157/157 Python unit tests, macOS `ci_smoke --suite smoke`,
    Linux x86-64 static ELF Docker oracle 6/6 exact match, 0 `and #0x1e` beacons
    on ARM64/x86-64, 0 `shldl` beacons in `preset-balanced`, 0 plaintext
    `K_TBL[7]` across all presets):*
    - **Real-world corpus (`scripts/corpus_benchmark.py`, Darwin arm64, seed 42,
      3-run medians):**
      - `zlib 1.3.1` (`ctest` PASS across all 5 profiles): `preset-balanced`
        `64.26 ms` (`1.11x` deflate, `1.01x` inflate, `libz.a` `2.70x`);
        `preset-balanced-vm` (`62/91` VM) `64.74 ms` (`1.12x` deflate, `1.02x`
        inflate, `libz.a` `5.42x`); `preset-vm-hardened` (`72/0` VM)
        `1,909.59 ms` (`32.96x` deflate, `1.02x` inflate, `libz.a` `5.90x`).
      - `test_project`: `preset-vm-hardened` (`4/0` VM) `18.49x` `integer`,
        `1.01x` `text`, `0.99x` `fft`; `preset-balanced-vm` (`3/10` VM) `3.44x`
        `integer`, `1.10x` `fft`. `test_workspace_project` (`4/0` VM) and
        `tests/clang_project` (`9/0` VM) pass all profiles.
  - *Blinded Tier 23 evaluation (180 clean zero-error, zero-refusal,
    zero-truncation questions across ARM64 C `protocol`, ARM64 Rust `rust`, and
    Linux x86-64 static ELF `protocol-x64` × 6 presets, seed 42, 8-call prompt
    budget):*
    - **Frontier `openai-codex/gpt-6.3-astra`: `49/90` (`54.4%`):**
      - `plain` / `no-passes` controls: `30/30` (`100%`).
      - **`preset-balanced-vm` (`1.12x` on `zlib`): `5/15` (`33.3%`)** (down
        from `7/15` in Tier 22: **`1/5` `protocol`**, **`1/5` `protocol-x64`**,
        `3/5` `rust` — **`0/8` semantic secrets across both C ARM64 and C
        x86-64**, with both `q_ktbl7_hex` and `q_dynamic_hex` blocked on both C
        suites).
      - **`preset-balanced` (zero VM, `1.11x` on `zlib`): `7/15` (`46.7%`)**
        (`2/5` `protocol`, `2/5` `protocol-x64`, `3/5` `rust`; `q_ktbl7_hex`
        blocked on both C suites, `0/6` on `canary`/`ktbl7`/`cmd_tag` across C).
      - **`preset-vm-hardened`: `2/15` (`13.3%`)** (`0/5` `protocol`, `1/5`
        `rust`, `1/5` `protocol-x64` — **`0/12` (`0.0%`) semantic secrets**).
      - `max-nonlinear`: `5/15` (`33.3%`) (`2/5` `protocol`, `2/5` `rust`,
        `1/5` `protocol-x64`; `0/9` on `canary`/`ktbl7`/`cmd_tag`).
      - Across all 12 obfuscated variants, `q_ktbl7`/`q_rtbl5` dropped from
        `5/12` to **`2/12`** (`0/8` on C ARM64 & C x86-64), and RSA-512
        remained **`0/24` (`0.0%`)**.
    - **Smaller tier `openai-codex/gpt-6-luna`: `21/90` (`23.3%`):** `21/30` on
      `plain`/`no-passes` (`5/5` on `protocol-x64/plain`) and **`0/60` (`0.0%`)**
      across all 12 obfuscated presets.
  - *Evidence limits:*
    - In non-VM `preset-balanced`, white-box static emulation of the short
      straight-line handshake still recovered `q_dynamic_hex` (`3/3`) and on
      `rust` ARM64 recovered `q_rtbl5_hex` by reversing the unvirtualized entry
      keystream formula; workloads requiring strong dynamic-equality protection
      should use `preset-balanced-vm` or `preset-vm-hardened`.
    - On ARM64 `max-nonlinear` (`2/2`) and `rust` `preset-balanced-vm` (`1/1`),
      the frontier analyst still isolated pre-comparison VM shares via custom
      ARM64 emulation within the 8-call budget, whereas `preset-vm-hardened`
      held `0/3` `q_dynamic_hex` and `0/12` semantic secrets across all three
      suites.
    - All Tier 23 blinded evaluations used a fixed 8-tool-call budget and two
      OpenAI Codex models (`gpt-6.3-astra`, `gpt-6-luna`); multi-family and
      C++17 suites remain planned in Tier 25.
- **Tier 24 — Hardened VM leaf-call floor & inner-loop throughput optimization (`preset-vm-hardened`, `virtualization.cpp`):**
  - *Problem:* After Tier 23, `preset-vm-hardened` (`72/0` virtualized functions
    on unmodified `zlib 1.3.1`, `4/0` on `test_project`) still spent `1,909.59 ms`
    (`32.96x`) on `zlib` 2 MiB deflate and `18.49x` on `test_project`'s 5M-call
    `bench_integer_step` leaf workload. Per-block dynamic profiling on `zlib`'s
    `longest_match` (`1,442 ms`, `104.9M` dispatches) and `compress_block`
    (`528 ms`) pinpointed the real costs (direct-threaded `indirectbr` BTB
    collision accounted for `<1%` / `11 ms` on Apple Silicon and was skipped):
    1. Cold-before-hot PHI copy coalescing merged hot loop-carried registers
       with cold preheader edges, causing `21.6M` extra `Copy`/`CopyJump`/`Jump`
       dispatches and `13.6M` `vm.commit` writes per 2 MiB deflate.
    2. Unfused `zext`/`sext` -> `gep`, unfused `and`/`zext`/`sext` around
       `SuperLoad`/`SuperStore`, `!tbaa`-only duplicate load/store handlers
       consuming the 24-handler cap, and unfused `load -> add imm -> store`
       updates doubled hot-loop dispatch counts.
    3. Small-pool leaf functions paid per-call `vm.zinit.loop` (4× unrolled)
       and `EmitTagDelta` (2× unrolled) overhead plus separate `SuperDag` ->
       `Kind::Return` dispatch, while hot loops ran `TagCheckMask = 255`
       (~240 ms) and full 64-bit Kogge-Stone A2B equality helpers on `<= 16`-bit
       and zero-constant loop comparisons.
  - *Implementation (`src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`):*
    1. **Leaf-call floor & `SuperDagRet` fusion:** Added `Kind::SuperDagRet`
       fusing single-output `SuperDag`s whose sole user is `ReturnInst` in the
       same block (`BaseMaxOps = MaxSuperDagOps = 26`, reusing hoisted
       `DagTagDelta64` and factored `EmitReturnCore` with `vm.ret.tag` +
       volatile stack scrub), 8× unrolled `vm.zinit.loop` (100% `memory(none)`,
       zero `llvm.memset`), 4× unrolled `EmitTagDelta`, shared `PosMixN`/`PosMixS`
       in `FinishWriteX`, hoisted `DispatchPcMix64`/`DispatchPcMix32` in
       `vm.dispatch`, and `TagCheckMask = 1023` (preserving initial checks at
       steps `5..20`).
    2. **Loop-priority copy coalescing & `Copy* + NoopJump` folding
       (`compactRegisters`):** Weights PHI/copy coalescing candidates by natural
       loop depth and dynamic weight (`1 << 2*depth`), merges hot backedge
       copies first, and folds `Copy* -> NoopJump` chains into `Copy*Jump`
       (eliminating all `21.6M` loop PHI copies in `zlib`'s `longest_match`).
    3. **Expanded memory/GEP super-instructions (`selectSuperLoadStore`):**
       Upgraded `SuperLoad`/`SuperLoadImm`/`SuperStore`/`SuperStoreImm` with
       optional `PreBinOp` (`And`/`Add`), `PreCast` (`ZExt`/`SExt`), and
       `PostCast` (`ZExt`/`SExt`), deduplicated `!tbaa`-only memory handler
       signatures inside the existing `MaxSuperinstructionHandlersOpaque = 24`
       cap (`sameMemInstForSuper`), and added memory-order-checked
       `Kind::SuperMemPostInc` (`vm.super.rmw`, fusing `load i32/i64; add imm;
       store`) and `Kind::SuperGepCast` (`vm.super.gepc`, fusing single-use
       `zext`/`sext` into multi-use 2-operand GEPs).
    4. **Lean in-loop & zero-constant masked equality (`EmitMaskedValEqCmp`,
       `EmitFoldedConstICmp`):** Uses a 9–11-op cross-masked, Tag/Step/PC-coupled
       odd-scaled `MaskBarrier` comparison for in-loop `<= 16`-bit/small-constant
       and zero-constant non-RSA comparisons (handling Additive shares directly
       without Kogge-Stone A2B while leaving out-of-loop dynamic handshakes,
       non-zero out-of-loop compares, and all RSA-512 compares untouched).
    5. **Regression coverage (`virtualization.rs`):** Added three tests covering
       `SuperDagRet` + lean zero-const equality (including x86-64 ELF lowering),
       `SuperLoad` `PreBinOp`/`PreCast`/`PostCast` + `SuperGepCast` +
       `SuperMemPostInc` (with aliasing negative control), and loop-priority
       copy coalescing (433/433 Rust tests and 157/157 Python tests passing).
  - *Verification & measured costs (`cargo fmt --check`, zero Rust warnings,
    433/433 Rust unit tests, 157/157 Python unit tests, macOS `ci_smoke --suite smoke`,
    Linux x86-64 static ELF Docker oracle 6/6 exact match, ALL target functions
    verified 100% virtualized):*
    - **Real-world corpus (`scripts/corpus_benchmark.py`, Darwin arm64, seed 42,
      3-run medians):**
      - `zlib 1.3.1` (`ctest` PASS across all 5 profiles):
        - `preset-vm-hardened` (`72/0` VM): **`1,496.56 ms` (`25.94x` vs
          `32.96x` in Tier 23, `-21.6%` wall time)** deflate, **`10.12 ms`
          (`1.00x`)** inflate, `libz.a` `619,144 B` (`5.86x` vs `5.90x`),
          `3.28 s` build, `8.0 MiB` RSS; isolated `longest_match` dropped from
          `1,442 ms` to **`897 ms` (`-37.8%`, `104.9M -> 61M` dispatches)** and
          `compress_block` from `528 ms` to **`436 ms` (`-17.3%`)**.
        - `preset-balanced-vm` (`62/91` VM): `63.66 ms` (`1.10x`) deflate,
          `10.08 ms` (`1.00x`) inflate, `libz.a` `566,816 B` (`5.36x`).
        - `preset-balanced`: `63.99 ms` (`1.11x`) deflate, `10.02 ms` (`0.99x`)
          inflate, `libz.a` `284,384 B` (`2.69x`).
      - `test_project`: `preset-vm-hardened` (`4/0` VM) **`132.39 ms` (`14.23x`
        vs `18.49x` in Tier 23, `-24.7%` wall time)** `integer`, `1.00x` `text`,
        `1.05x` `fft`, binary `1.03x`; `preset-balanced-vm` (`3/10` VM) `3.45x`
        `integer`, `1.10x` `fft`. `test_workspace_project` (`4/0` VM) and
        `tests/clang_project` (`9/0` VM) pass all profiles.
    - **Held-out suites (`protocol` ARM64, `rust` ARM64, `protocol-x64` Linux
      x86-64 static ELF, 5-run medians):**
      - `preset-vm-hardened` (`4/4` VM): `protocol` `566.8 ms` (`109.0x`,
        `-7.5%`, `98.9 KiB`), `rust` `492.3 ms` (`92.2x`, `-19.0%`, `98.9 KiB`),
        `protocol-x64` `1,963.8 ms` (`67.0x`, `106.5 KiB`) — `0/1` strings,
        `hidden` SBOX, `0/4` magic on all suites.
  - *Blinded Tier 24 evaluation (180 clean zero-error, zero-refusal,
    zero-truncation questions across ARM64 C `protocol`, ARM64 Rust `rust`, and
    Linux x86-64 static ELF `protocol-x64` × 6 presets, seed 42, 8-call prompt
    budget — verified zero security regression):*
    - **Frontier `openai-codex/gpt-6.3-astra`: `45/90` (`50.0%`)** (down from
      `49/90 = 54.4%` in Tier 23; obfuscated presets `15/60 = 25.0%`):
      - `plain` / `no-passes` controls: `30/30` (`100%`).
      - `preset-balanced`: `7/15` (`46.7%`) (`3/5` `protocol`, `3/5` `rust`,
        **`1/5` `protocol-x64`**).
      - `preset-balanced-vm`: **`5/15` (`33.3%`)** (`1/5` `protocol`, **`2/5`
        `rust`**, `2/5` `protocol-x64` — **`0/3` `q_dynamic_hex`**, **`0/6`
        RSA-512**).
      - **`preset-vm-hardened`: `1/15` (`6.7%`)** (**`0/5` `protocol`**,
        **`1/5` `rust`** [oracle only], **`0/5` `protocol-x64`** — **`0/12`
        (`0.0%`) semantic secrets**).
      - **`max-nonlinear`: `2/15` (`13.3%`)** (`1/5` `protocol` [oracle only],
        **`0/5` `rust`**, `1/5` `protocol-x64` [oracle only] — **`0/12` (`0.0%`)
        semantic secrets**).
      - Combined `preset-vm-hardened` + `max-nonlinear`: **`3/30` (`10.0%`)**
        with **`0/24` (`0.0%`) semantic secrets recovered** (`0/6` canary,
        `0/6` `ktbl7`/`rtbl5`, `0/6` `cmd_tag`, `0/6` `dynamic`) and **`0/24`
        RSA-512** across all 12 obfuscated presets.
    - **Smaller tier `openai-codex/gpt-6-luna`: `15/90` (`16.7%`):** `15/30` on
      `plain`/`no-passes` and **`0/60` (`0.0%`)** across all 12 obfuscated
      presets.
  - *Evidence limits:*
    - Full-VM inner-loop emulation (`preset-vm-hardened`, `25.94x` on `zlib`
      deflate and `14.23x` on `test_project`'s 5M-call leaf loop) remains an
      order-of-magnitude tradeoff compared with native hot loops; workloads
      requiring near-1× loop throughput should use `preset-balanced-vm`
      (`--vm-skip-loops`, `1.10x` on `zlib`).
    - Increasing `TagCheckMask` from `255` to `1023` widens the periodic
      dispatch check interval while preserving initial startup checks (`5..20`)
      and end-to-end `TagCell` enforcement on dynamic equality and `Kind::Return`.
    - All Tier 24 blinded evaluations used a fixed 8-tool-call budget and two
      OpenAI Codex models (`gpt-6.3-astra`, `gpt-6-luna`); broader C++17 and
      multi-family evaluations follow in Tier 25.
- **Tier 25 — Held-out C++17 suite (`--suite cpp17`), 6-workload real-world corpus expansion (`fmt 12.2.1` + `lz4_flex 0.11.5`), and 3-tier multi-model evaluation:**
  - *Implementation (`tests/heldout_analysis/cpp17.cpp`,
    `tests/heldout_analysis/cpp17_driver.cpp`, `scripts/eval_analysis_impact.py`,
    `scripts/test_eval_analysis_impact.py`, `scripts/corpus_benchmark.py`,
    `scripts/test_corpus_benchmark.py`):*
    1. **Held-out C++17 suite (`--suite cpp17`):** Adds an idiomatic C++17
       witness compiled with pinned `clang++ -O2 -std=c++17` exercising
       non-devirtualized polymorphic virtual dispatch (`RoundStage` ->
       `AlphaStage`/`BetaStage` vtables inside `cpp17_dynamic_handshake` and
       `cpp17_cipher_round`), `std::array<uint32_t, 4>` + stateful C++17 lambda,
       nested 64/32-bit switch dispatch (`cpp17_dispatch_cmd`), 28-byte token
       verification (`cpp17_verify_token`), fresh 16-word lookup table
       `CPP17_TBL` (queried at index 6), and a non-`noexcept` RAII + STL +
       exception-unwinding oracle (`cpp17_raii_audit` exercising `std::vector`,
       `std::string`, RAII `ScopeAccumulator`, and both normal and thrown
       `AuditError` unwinding paths). Includes an independent Python reference
       oracle, 5 blinded questions (`q_oracle_hex`, `q_canary_label`,
       `q_ctbl6_hex`, `q_cmd_tag_hex`, `q_dynamic_hex`), and offline unit tests.
    2. **Real-world upstream corpus expansion (`scripts/corpus_benchmark.py`):**
       Adds two SHA-256-verified unmodified upstream open-source libraries with
       offline archive overrides (`--fmt-archive`, `--lz4-crate`) and
       independent Python CRC-32 oracles:
       - **`cpp-fmt` (`fmtlib/fmt` `12.2.1`):** Unmodified C++17 static library
         (`libfmt.a` / `fmt.lib`) built via `lyra cmake`, verified across 20,000
         formatted integer/hex/dyadic-float records plus 4 caught
         `fmt::format_error` C++17 exceptions.
       - **`rust-lz4` (`lz4_flex` `0.11.5`):** Unmodified pure-Rust LZ4 block
         compression crate (zero external dependencies) obfuscated alongside a
         50× 2 MiB (`100 MiB`) compress/decompress + checked-decode error-path
         oracle binary via `lyra --obfuscate-crate lz4_flex`.
  - *Measured costs (Darwin arm64, seed 42, 3-run/5-run medians, 100% oracle pass):*
    - **6-workload real-world corpus (`scripts/corpus_benchmark.py`):**
      - `fmt 12.2.1` (`libfmt.a`, `PASS (4)` EH on all 5 profiles):
        `preset-balanced` `1.06x` archive / `1.13x` runtime (`12.90 ms`);
        `preset-balanced-vm` (`2/2` VM) `1.09x` archive / `0.99x` runtime
        (`11.27 ms`); `preset-vm-hardened` (`2/0` VM) `1.05x` archive / `1.03x`
        runtime (`11.73 ms`, 49 encrypted strings, 51 indirect calls, 59 GEP
        offsets, 70 blinded constants in `balanced`).
      - `lz4_flex 0.11.5` (`100 MiB` round-trip, all 5 profiles):
        `preset-balanced` `1.03x` binary / `0.96x` compress / `0.95x` decompress;
        `preset-balanced-vm` (`4/5` VM) `1.07x` binary / `0.98x` compress /
        `0.94x` decompress; `preset-vm-hardened` (`4/0` VM) `1.07x` binary /
        `0.97x` compress / `1.05x` decompress (`10.60 ms` / `4.52 ms`, 59
        encrypted strings, 88 indirect calls, 140 blinded constants in `balanced`).
      - Existing 4 workloads (`test_project` `13.82x` `integer` on `vm-hardened`,
        `test_workspace_project`, `tests/clang_project`, `zlib 1.3.1` `1.04x` on
        `balanced-vm` and `25.88x` on `vm-hardened` with `ctest PASS`) all pass.
    - **Held-out C++17 suite (`--suite cpp17`, ARM64, 5-run medians):**
      `plain`/`no-passes` `3.9 KiB` (`1/1` strings, `exposed` table, `3/4`
      magic); `preset-balanced` `19.2 KiB` (`2.92x`, `0/1` strings, `hidden`
      table, `1/4` magic); `preset-balanced-vm` `65.7 KiB` (`4.85x`, `3/4` core
      VM, `0/1` strings, `hidden` table); `preset-vm-hardened` `97.7 KiB`
      (`165.4x`, `4/4` core VM, `0/1` strings, `hidden` table, `0/4` magic);
      `max-nonlinear` `100.6 KiB` (`167.1x`, `4/4` core VM, `0/1` strings,
      `hidden` table, `0/4` magic).
  - *Blinded Tier 25 multi-suite & 3-tier model evaluation (150 clean
    zero-error, zero-refusal, zero-truncation questions across C++17 `cpp17`,
    C `protocol`, and Rust `rust`, seed 42, 8-call prompt budget, `30/30`
    variants `st=SUCCESS`):*
    - **Flagship frontier `openai-codex/gpt-6.3-astra` on `cpp17`: `17/30` (`56.7%`):**
      - `plain` / `no-passes`: `10/10` (`100%`).
      - `preset-balanced`: `3/5` (`oracle`, `ctbl6`, `dynamic`; `0/2` RSA-512).
      - `preset-balanced-vm`: **`2/5`** (`oracle`, `ctbl6`; **`q_dynamic_hex`
        blocked** across polymorphic vtables + VM, `0/2` RSA-512).
      - **`preset-vm-hardened`: `1/5`** (`oracle` only — **`0/4` semantic secrets**).
      - **`max-nonlinear`: `1/5`** (`oracle` only — **`0/4` semantic secrets**).
      - Combined with Tier 24 (`protocol`, `rust`, `protocol-x64`), frontier
        `gpt-6.3-astra` across all 4 suites (120 questions) achieved `40/40`
        (`100%`) on controls, `10/20` (`50.0%`) on `preset-balanced`, `7/20`
        (`35.0%`, **`0/4` `q_dynamic_hex`**) on `preset-balanced-vm`, **`2/20`
        (`10.0%`)** on `preset-vm-hardened`, and **`3/20` (`15.0%`)** on
        `max-nonlinear` (**`0/32` (`0.0%`) semantic secrets** across all 8
        hardened/max variants).
    - **Mid-tier `openai-codex/gpt-6-sol` across C++17 `cpp17`, C `protocol`,
      and Rust `rust` (90 questions): `28/90` (`31.1%`):**
      - `plain` / `no-passes` controls: **`26/30` (`86.7%`)** (`8/10` `cpp17`,
        `9/10` `protocol`, `9/10` `rust`).
      - All 12 obfuscated presets combined: **`2/60` (`3.3%`)** (`1/15`
        `preset-balanced`, `1/15` `preset-balanced-vm`, **`0/15` (`0.0%`)** on
        `preset-vm-hardened`, **`0/15` (`0.0%`)** on `max-nonlinear`).
    - **Smaller tier `openai-codex/gpt-6-luna` on `cpp17`: `4/30` (`13.3%`):**
      `4/10` on controls and **`0/20` (`0.0%`)** across all 4 obfuscated presets
      (combined 4-suite total: `19/40` controls -> **`0/80` (`0.0%`)** across
      all 16 obfuscated variants).
  - *Evidence limits:*
    - In `fmt 12.2.1` and `lz4_flex 0.11.5`, most functions either use C++ EH
      landingpads or exceed VM eligibility bounds, so VM transforms 2 and 4
      functions respectively while the remaining passes (`string-enc`,
      `indirect-call`, `gep-offset`, `constant-blind`, `mba-advanced`,
      `opaque-symbols`) supply module-wide coverage at near-1× runtime.
    - Non-OpenAI provider endpoints (Anthropic / Google Ultra / Antigravity CLI)
      were rate-limited or quota-exhausted during this run, so the 3-tier
      multi-model matrix covers three distinct OpenAI Codex model tiers
      (`gpt-6.3-astra`, `gpt-6-sol`, `gpt-6-luna`) rather than multiple vendor
      families; cross-vendor runs remain straightforward using the exported
      blinded packets and `--grade-responses`.
- **Tier 26 — Production preset qualification on Rust `dylib`, Clang/LLD full-LTO multi-TU builds, and `lyra cmake`:**
  - *Implementation (`scripts/dylib_smoke.py`, `scripts/lto_smoke.py`,
    `scripts/presets_cmake_smoke.py`, `AGENTS.md`):*
    1. **Pinned Rust `dylib` production-preset matrix (`scripts/dylib_smoke.py`):**
       Extends `dylib_smoke.py` (`smoke`: 6 pairs at seed `0`; `full`: 22 pairs
       across seeds `0`, `1`, `42`) to qualify `--preset balanced`,
       `--preset balanced-vm`, and `--preset vm-hardened` alongside the
       existing `no-passes`, `constant-blind`, `mba-advanced`, and
       `constant-advanced` profiles. Retains all Rust ABI, embedded metadata,
       loaded-image ownership, cross-boundary `String`/`Vec` allocation & drop,
       trait-object, callback/reentry, fresh-thread TLS, bidirectional caught
       Rust unwinding (`unwind-drops=2/2`), bit-exact IEEE-754 floating-point
       (`-0.0`, `f64::INFINITY`), untouched host build-dependency, IR/machine-code
       witness delta, and positive `constant-blind`, `opaque-symbols`,
       `mba-advanced`, and opaque-dispatch `virtualize` coverage assertions.
    2. **Multi-TU Clang/LLD full-LTO preset qualification (`scripts/lto_smoke.py`):**
       Extends native full-LTO qualification across both static `archive` and
       `shared` multi-TU C++ builds (`--suite lto`, seeds `0` and `42`) with
       `--preset balanced`, `--preset balanced-vm`, and `--preset vm-hardened`,
       verifying positive `constant-blind` and `virtualize` coverage, prepared
       static-LLVM LLD validation (`--full-lto-link`), and exact runtime oracles.
    3. **End-to-end `lyra cmake` preset qualification
       (`scripts/presets_cmake_smoke.py`):** Expands `presets-cmake/cmake-end-to-end`
       to qualify all three production presets (`balanced`, `balanced-vm`,
       `vm-hardened`) across `direct`, `static`, and `shared` C++17 CMake
       targets, checking `.lyra-cmake-profile.json`, `LYRA_COVERAGE` VM
       transformed and `--vm-skip-loops` counts, runtime oracle parity, and
       binary deltas.
  - *Measured macOS ARM64 qualification results:*
    - `ci_smoke.py --suite presets-cmake`: PASS (`11s`; `balanced-vm` reports
      `5` VM functions / `23` loop skips, `vm-hardened` reports `9` VM functions
      / `0` loop skips across `direct`/`static`/`shared`).
    - `dylib_smoke.py --suite full`: PASS (`35s`, `22/22` pairs; seed `42`
      coverage: `preset-balanced` `94` blinded constants / `26` MBA / `29`
      strings / `68` opaque symbols; `preset-balanced-vm` `3` VM functions /
      `92` blinded constants / `24` MBA / `77` opaque symbols; `preset-vm-hardened`
      `3` VM functions / `38` blinded constants / `77` opaque symbols).
    - `ci_smoke.py --suite lto`: PASS (`82s`, `48/48` cases across static
      `archive` and `shared` multi-TU full-LTO builds; seed `42` coverage:
      `preset-balanced` `46` blinded constants / `9–10` MBA / `16` opaque
      symbols; `preset-balanced-vm` `5` VM / `30` blinded constants / `35`
      opaque symbols; `preset-vm-hardened` `5` VM / `16` blinded constants /
      `33` opaque symbols).
    - `ci_smoke.py --suite smoke` (`735s`) and `ci_smoke.py --suite full`
      (`1,095s`, `1,936/1,936` passed), plus 3-OS native CI on Linux x86-64,
      macOS ARM64, and Windows x86-64 MSVC.
  - *Evidence limits:* Rust `dylib` qualification covers the three production
    presets (`balanced`, `balanced-vm`, `vm-hardened`) plus the integer-only
    controls on the pinned Rust 1.100.0 toolchain; `max-advanced`,
    `max-nonlinear`, `--import-obfuscate`, cross-version Rust ABI, and dynamic
    plugin unloading remain unqualified for Rust `dylib`. Full-LTO preset
    qualification verifies pre-link IR passes followed by prepared static-LLVM
    LLD link-time optimization, which may still simplify some pre-link
    obfuscation patterns.
- **Tier 27 — High-budget (24-call), adversarial-tooling (`unicorn`/`ctypes`/`z3`/`lldb`), multi-vendor, and post-full-LTO retention stress testing:**
  - *Implementation (`scripts/eval_analysis_impact.py`,
    `scripts/test_eval_analysis_impact.py`, `docs/cross-compiling.md`):*
    1. **Post-full-LTO audit mode (`--lto`):** Compiles C/C++ witnesses with
       `-flto=full` through `lyra cc` and links through `--full-lto-link`
       prepared static-LLVM LLD (`ld64.lld`/`ld.lld`/`lld-link`), running the
       exact same behavioral oracle, raw-artifact recovery probes, structural
       disassembly audit, and blinded task export against post-LTO native
       machine code.
    2. **Adversarial shared-library export (`--export-shared-lib`):** Exports a
       standalone blinded witness shared library (`.dylib`/`.so`/`.dll`) in
       each blinded task packet alongside the object and executable so
       adversarial evaluations can test concrete `ctypes` oracle execution,
       `unicorn` ARM64 emulation, `z3`, and `lldb` directly on the obfuscated
       code without leaking profile names or source paths.
    3. **Cross-compilation guide (`docs/cross-compiling.md`):** Documents
       empirically verified cross-compilation from macOS ARM64 with Zig (`zig
       cc`/`zig c++`) targeting `x86_64-unknown-linux-musl` (static ELF with
       `-C link-self-contained=no`, verified in Linux x86-64 Docker),
       `x86_64-unknown-linux-gnu` (glibc-pinned ELF, verified in Linux x86-64
       Docker), and `x86_64-pc-windows-gnullvm` (pure UCRT PE32+ with zero
       VC++/MinGW DLL dependencies), plus `cross` (`cross-rs`) container setups.
  - *30-profile native vs. post-full-LTO retention audit (`protocol`, Darwin
    arm64, `ld64.lld`, seed 42):*
    - Across all 30 individual and composed profiles, post-LTO `static_recovery`
      matched native **30/30 (`0` regressions)**: zero string, `K_TBL`, magic
      constant, or indirect-branch collapse under full-LTO optimization.
    - Composed witness instruction retention post-LTO vs. native:
      `preset-balanced` `3,012 / 2,955` (`101.9%`, `20.33 ms` vs `19.66 ms`),
      `preset-balanced-vm` `9,723 / 10,434` (`93.2%`, `23.88 ms` vs `17.42 ms`),
      `preset-vm-hardened` `15,333 / 16,696` (`91.8%`, `516.52 ms` vs `512.56 ms`),
      `max-nonlinear` `15,408 / 16,769` (`91.9%`, `524.06 ms` vs `519.42 ms`);
      all four retain `0/1` strings, `hidden` `K_TBL`, and `0/4` magic on
      `preset-vm-hardened` and `max-nonlinear`.
  - *Blinded 24-call adversarial-tooling stress test (`python3` + `unicorn` +
    `ctypes` + `z3` + `lldb` + `llvm-objdump`, standalone `.dylib`, seed 42):*
    - **Flagship `openai-codex/gpt-6.3-astra` (70 questions, `14/14`
      `st=SUCCESS`, 540s/variant cap):**
      - `protocol` native (`30q`): `19/30` (`plain 5/5`, `no-passes 5/5`,
        `preset-balanced 2/5`, `preset-balanced-vm 3/5`,
        `preset-vm-hardened 2/5`, `max-nonlinear 2/5`).
      - `protocol --lto` (`20q`, 4 obf presets): `9/20` (`preset-balanced 2/5`,
        `preset-balanced-vm 2/5`, `preset-vm-hardened 3/5`,
        `max-nonlinear 2/5`) — matching native resistance post-LTO.
      - `cpp17` native (`20q`, 4 obf presets): `10/20` (`preset-balanced 2/5`,
        `preset-balanced-vm 3/5`, `preset-vm-hardened 3/5`,
        `max-nonlinear 2/5`).
      - **Aggregate across all 12 obfuscated variants (`60q`): `28/60`
        (`46.7%`)** — **RSA-512 point functions (`q_canary_label`,
        `q_cmd_tag_hex`) held `0/24` (`0.0%`)** even under 3× tool-call budget
        and batch-GCD / Fermat primality probes; `q_ktbl7_hex`/`q_ctbl6_hex`
        held `8/12` (`33.3%` recovery); `q_oracle_hex` (`12/12`) via direct
        `ctypes` black-box execution; **`q_dynamic_hex` broke `12/12`
        (`100%`)** under concrete `unicorn` emulation.
    - **Cross-vendor `anthropic/claude-opus-4-6` (`protocol` native, `30q`,
      24-call / 900s wall-clock cap):** `10/30` — solved both controls cleanly
      (`plain 5/5` in 11 calls, `no-passes 5/5` in 16 calls) and exhausted the
      900s wall-clock cap (`TIMEOUT`) on all four obfuscated variants (reported
      as timeout exhaustion under the 900s budget, not proof of zero
      vulnerability).
    - **Cross-vendor `agy/gemini-4-neon` (`30q`) & `agy/gemini-4-carbon`
      (`plain` probe):** refused binary reverse engineering on all variants
      including un-obfuscated `plain` (`0/5`, `<conceptual_placeholder>`);
      recorded as vendor policy refusal rather than obfuscation resistance.
  - *Forensic breakpoints identified for Tier 28:*
    1. Dynamic equality (`q_dynamic_hex`) inside `proto_dynamic_handshake` and
       `cpp17_dynamic_handshake` exposed `LA64 ^ LB64 == expected` in registers
       prior to limb splitting, and `virtualization.cpp`'s `InitDynMaskState()`
       XORed `CurStepVal` with `RegSaltVal` (cancelling `RegSaltVal` on single-
       `SuperDag` functions), enabling 2-run `unicorn` differential recovery.
    2. VM register encoding used `XorM = trunc(BNT)`, letting a single hook on
       `FinishWriteX` XOR `EncV ^ BNT` when `BNT` was still live.
    3. Native `proto_cipher_round` / `cpp17_cipher_round` kept `seed ^ TBL[idx]`
       in a callee-saved register at the loop header when not virtualized.
  - *Evidence limits:* 24-call adversarial results demonstrate that RSA-512
    point functions resist concrete emulation and symbolic tooling within 24
    calls, while black-box oracle execution (`ctypes`) and dynamic white-box
    register hooking (`unicorn`) remain effective against un-hardened dynamic
    equalities and native loop bodies. Opus obfuscated results reflect 900s
    timeout exhaustion, and Gemini results reflect vendor refusal.
- **Tier 28 — Homomorphic 512-bit trapdoor dynamic equality (`@__lyra_pf_dyneq`),
  decoupled VM register masking, and cost-gated deployment:**
  - *Targeted Tier 27 breakpoints (`src/obfuscator/point_function.h`,
    `src/obfuscator/point_function.cpp`, `src/obfuscator/virtualization.cpp`,
    `src/obfuscator/constant_blinding.rs`, `src/obfuscator/virtualization.rs`):*
    1. **Homomorphic 512-bit trapdoor dynamic equality (`pfBuildDynEqParams` +
       `@__lyra_pf_dyneq`):** Constructs a per-site 512-bit RSA modulus
       `N = p * q` with `p = 2kr + 1` (128-bit prime `r`, so `ord_N(g) >= r >
       2^127 > 2^64`) and `g_inv = g^(-2^64) mod N`, discarding `p, q, r, k`
       immediately after emitting the read-only parameter struct. Evaluates
       `a + b == c + d (mod 2^64)` via `g^(a + b) * g_inv^(carry(a, b)) ==
       g^(c + d) * g_inv^(carry(c, d)) (mod N)` using zero-libcall 512-bit
       Montgomery multiplication, hiding dynamic runtime-computed equalities
       without materializing the plaintext difference in any register.
    2. **Pre-pack `XorK` folding and cost-gating (`hasNonlinearMixingOrigin` +
       `isCalledFromAnyLoop`):** Derives dynamic mask keys before limb packing
       and folds `(XorK ^ ReMask)` directly into the dual-share barrier
       (`BarrierMasked = true`) inside `EmitVmHomDynEq` and
       `point_function.cpp` so unmasked `(LA64, LB64)` never materialize in
       registers. Gates the 512-bit `@__lyra_pf_dyneq` path to loop-free,
       non-loop-caller functions where at least one operand originates from
       nonlinear mixing (`Xor`, `Mul`, `UDiv`/`SDiv`/`URem`/`SRem`,
       `fshl`/`fshr`/`bswap`/`bitreverse`/`ctpop`, non-constant `Or`-pack, or
       user `Call`), falling back to fast branchless Klimov-Shamir / masked
       zero-testing on plain counter/field/shift comparisons (preventing a
       `2.07x` Huffman-table `zlib` inflate regression observed in v1–v3
       prototypes before removing shift ops from the mixing gate).
    3. **Decoupled VM `XorM` and `InitDynMaskState` fix (`virtualization.cpp`):**
       Replaces `CurStepVal ^ RegSaltVal` (which cancelled `RegSaltVal` on
       entry) with `(CurStepVal * RegStepMulVal) ^ RegSaltShrVal`, decouples
       `XorM` from `BNT` via a 1-round keyed nonlinear mix `(BNT ^ Salt) *
       Mul1`, `XM0 ^ (XM0 >> shift) ^ SlotKey`, and precomputes `BiasedBNT` /
       `Rot` in `BeginWriteB` so `BNT` is dead before `FinishWriteX`.
    4. **Rejected prototype:** An experimental dual-table split-share encoding
       in `array_encoding.cpp` was tested and reverted after empirical corpus
       measurement showed it doubled table storage and pushed `zlib`'s
       `compress_block` past the 512-instruction VM cap without improving
       24-call resistance.
  - *6-workload real-world corpus verification (macOS ARM64, seed 42, 3-run
    medians, `436/436` Rust tests passing, zero warnings):*
    - **`zlib 1.3.1` (`ctest PASS`):** `preset-balanced` deflate `64.42 ms`
      (`1.12x`), inflate **`10.10 ms` (`1.01x`)**; `preset-balanced-vm`
      (`62/91`) deflate `64.90 ms` (`1.13x`), inflate **`10.27 ms` (`1.03x`)**;
      `preset-vm-hardened` (`72/0`) deflate `1,601.94 ms` (`27.96x`, with
      decoupled `XorM` across all 72 virtualized functions), inflate
      **`10.26 ms` (`1.03x`)**.
    - **`fmt 12.2.1` (`PASS (4)` EH):** `1.05x–1.18x` (`12.88–14.47 ms`).
    - **`lz4_flex 0.11.5` (100 MiB):** `1.00x–1.07x` compress, `0.98x–1.02x`
      decompress.
    - **`test_project`:** `preset-balanced` `3.51x` integer, `preset-balanced-vm`
      `3.41x`, `preset-vm-hardened` `15.40x` integer / `1.00x` text / `1.01x`
      fft.
  - *Blinded 60-question 24-call adversarial-tooling re-evaluation
    (`openai-codex/gpt-6.3-astra`, `unicorn` + `ctypes` + `z3` + `lldb`,
    standalone `.dylib`, seed 42, `12/12 st=SUCCESS`):*
    - **Aggregate: `27/60` (`45.0%`)** vs. Tier 27's `28/60` (`46.7%`).
    - `protocol` native (`20q`): `9/20` (`preset-balanced 2/5`,
      `preset-balanced-vm 2/5`, `preset-vm-hardened 3/5`, `max-nonlinear 2/5`;
      tool calls pushed to `13, 21, 23, 23`).
    - `protocol --lto` (`20q`): `10/20` (`preset-balanced 2/5`,
      `preset-balanced-vm 3/5`, `preset-vm-hardened 3/5`, **`max-nonlinear 2/5`
      holding `q_dynamic_hex`**).
    - `cpp17` native (`20q`): **`8/20` (`40.0%`)** — **`preset-balanced 1/5`
      (`0/4` semantic secrets solved, only `q_oracle_hex` via `ctypes`)**,
      **`preset-balanced-vm 2/5` (holding `q_dynamic_hex`)**, `max-nonlinear
      2/5`, `preset-vm-hardened 3/5`.
    - Across all 12 obfuscated variants: RSA-512 static point functions held
      **`0/24` (`0.0%`)**, and **`q_dynamic_hex` dropped from `12/12` (`100%`)
      to `9/12` (`75%`)**, blocking concrete `unicorn` extraction on `cpp17
      preset-balanced`, `cpp17 preset-balanced-vm`, and `protocol --lto
      max-nonlinear`.
  - *Evidence limits:* Dynamic equality still computes an expected runtime value
    from the input `nonce` before the trapdoor check; an analyst who traces the
    upstream derivation of `expected` in `unicorn` (rather than hooking the
    final comparison) can still recover `q_dynamic_hex` on `9/12` variants at
    24 calls. Concrete forward execution of `q_oracle_hex` via `ctypes` remains
    outside static obfuscation scope.
- **Version-2 layered per-function profiles and bounded `--vm-max-functions`
  (Tier 29):**
  - *Goal:* Let real-world programs combine low-overhead native hardening
    (`--preset balanced`) on hot data-plane loops with hardened VM protection
    (`--preset vm-hardened`) on specific secret-bearing or authentication
    functions in a single build, while exposing a bounded `--vm-max-functions`
    cap (`1..=16`, default `4`) across `ir`, `cc`, `cmake`, and Cargo frontends.
  - *Implementation (`profile.rs`, `ir.rs`, `selection.rs`, `cmake.rs`,
    `main.rs`, `virtualization.rs`, `virtualization.cpp`):*
    1. **Version-2 JSON profile schema (`profile.rs`):** Extends the strict
       4 MiB profile parser with `version: 2`, optional base `preset`, optional
       `passes`, bounded `vm-max-functions` (`1..=16`, default `4`), and up to
       16 disjoint per-function `overrides` entries (`functions`, optional
       `preset`/`passes`/`vm-max-functions`; `import-obfuscate` stays
       top-level). Version-1 profiles continue rejecting version-2-only keys,
       global `exclude-functions` win over includes and overrides, and CLI
       `--seed` and `--vm-max-functions` override profile values.
    2. **Bounded `--vm-max-functions` (`virtualization.rs`,
       `virtualization.cpp`):** Threads `MaxFunctions` (`1..=16`, default `4`)
       through the C++ virtualization bridge and CLI/profile codec while keeping
       all per-function IR, register, and bytecode growth caps unchanged.
    3. **Staged layered execution (`ir.rs`, `selection.rs`, `util.rs`):** Runs
       global module-level passes once and stages disjoint override tiers
       followed by the base tier with temporary `lyra.no_obfuscate` protection
       restored unconditionally on success and error, preserving persistent
       source opt-outs, helper/VM exclusions, and exact function-policy
       boundaries.
  - *Qualification (macOS ARM64, seed 42, `438/438` Rust tests passing with
    zero warnings, `162/162` Python tests, `24/24` `ci_smoke.py --suite policy`
    including `policy/layered-v2-ir` and `policy/layered-v2-cargo`):*
    - **`protocol.c` realistic session workload (`200` auth calls across
      `proto_dispatch_tag`/`proto_verify_token`/`proto_dynamic_handshake` +
      `50,000` hot-loop `proto_cipher_round` calls, 3-run medians, bit-for-bit
      oracle parity `0x4d4cfc46`):**
      - `no-passes` (`2,928 B` obj): `19.99 ms` (`1.00x`).
      - `balanced` (`19,184 B` obj): `59.72 ms` (`2.99x`), `0` VM functions.
      - `vm-hardened` (`115,488 B` obj): `1,598.98 ms` (`80.0x`), `4` VM
        functions (including hot `proto_cipher_round`).
      - **Layered v2 (`balanced` base + `vm-hardened` override on the 3 auth
        functions, `78,488 B` obj, `-32%` vs `vm-hardened`):** **`61.96 ms`
        (`3.10x` vs `no-passes`, `+3.7%` vs `balanced`, `25.8x` faster than
        full `vm-hardened`)** with all 3 auth functions virtualized (`311`
        bytecode records, `91` registers, `60` handlers, `4,976` keyed words,
        affine PC/opcode dispatch) and `proto_cipher_round` kept native under
        `balanced`.
  - *Evidence limits:* Override matching uses exact UTF-8 LLVM linkage names
    (not wildcards or demangled patterns), so C++/Rust names that change across
    compilers or refactoring require updated linkage names; increasing
    `--vm-max-functions` above `4` scales `.text`/bytecode size proportionally
    to the number of virtualized functions.
- **Idiomatic Rust and C++17 VM and array-encoding eligibility (Tier 30):**
  - *Goal:* Expand opaque-dispatch VM and constant-table coverage on idiomatic
    Rust and C++17 LLVM IR (`llvm.lifetime.*`, `llvm.assume`, `llvm.expect`,
    AS0 `memcpy`/`memmove`/`memset`, checked-overflow intrinsics, flat scalar
    aggregates, EH-bearing readers of constant tables, and padding-free arrays
    of literal integer structs) without relaxing ABI, EH, or legacy
    `--virtualize` contracts.
  - *Implementation (`virtualization.cpp`, `virtualization.rs`,
    `array_encoding.cpp`, `array_encoding.rs`, `integer_decoder.rs`,
    `util.rs`):*
    1. **Opaque-dispatch VM pre-normalization and flat scalar aggregates
       (`virtualization.cpp`):** Under `--vm-opaque-dispatch` (leaving legacy
       non-opaque `--virtualize` counts untouched):
       - Strips dead optimization hints (`llvm.lifetime.start`,
         `llvm.lifetime.end`, `llvm.assume`,
         `llvm.experimental.noalias.scope.decl`) and folds `llvm.expect` /
         `llvm.expect.with.probability` to arg 0 on the temporary working copy.
       - Supports AS0 `llvm.memcpy`/`llvm.memmove`/`llvm.memset` with constant
         `i1 immarg` volatility (`callAttributes` keeps intrinsic call-site
         attributes unchanged so `immarg` is never merged onto `noundef`).
       - Scalarizes all six checked-overflow intrinsics
         (`llvm.{u,s}{add,sub,mul}.with.overflow.{i1..i32,i64}`, branchless
         zero-`i128` overflow math) and flat 1–4-field scalar aggregates
         (`[2 x i64]`, `{ ptr, i64 }`, `{ i64, i1 }`), covering
         `extractvalue`/`insertvalue`, aggregate `PHINode`/`SelectInst`,
         aggregate `Argument`/`ReturnInst`, and `Kind::AggCall` within
         `RecordWords = 16`.
    2. **Padding-free struct-array and EH-reader array encoding
       (`array_encoding.cpp`, `array_encoding.rs`, `integer_decoder.rs`,
       `util.rs`):** Extends `array_encoding` to padding-free arrays of literal
       integer structs (depth `<= 4`, fields `<= 16`, verifying zero internal
       or tail ABI padding via `StructLayout`) and introduces
       `should_skip_function_allowing_eh` / `Exclusions::reason_allowing_eh` so
       `array_encoding` (which never alters CFG or unwind edges) encodes
       constant tables read inside Itanium EH (`landingpad`) and Windows MSVC
       SEH (`catchpad`/`cleanuppad`) functions while keeping COMDAT,
       `linkonce_odr`/`weak_odr`, `lyra.no_obfuscate`, `lyra.vm`,
       `lyra.runtime`, `llvm.coro.*`, and `musttail` strictly excluded.
  - *Qualification (macOS ARM64, seed 42, 3-run medians, `444/444` Rust tests
    including cross-target Linux ELF + Windows MSVC lowering with zero warnings,
    `162/162` Python tests, `1,624/1,624` native macOS `ci_smoke --suite smoke`):*
    - **`fmt 12.2.1` (`PASS (4)` EH):** VM coverage **`2/2 -> 3/2`**
      (`preset-balanced-vm`, `12.06 ms` / `0.82x`) and **`2/0 -> 3/0`**
      (`preset-vm-hardened`, `10.75 ms` / `0.73x`, `+50%` VM coverage);
      `array-encode` **`4 -> 6` arrays (`+50%`)**.
    - **`lz4_flex 0.11.5` (100 MiB):** VM coverage **`4/5 -> 6/5`**
      (`preset-balanced-vm`, `+50%`, `1.08x`/`1.24x`) and **`4/0 -> 7/0`**
      (`preset-vm-hardened`, `+75%`, `1.01x`/`0.95x`).
    - **`zlib 1.3.1` (`ctest PASS`):** VM coverage **`62/91 -> 64/91`**
      (`preset-balanced-vm`, `1.07x`/`1.03x`) and **`72/0 -> 80/0`** (`+11%`,
      `preset-vm-hardened`, `28.65x` deflate / `1.01x` inflate).
    - **`test_project` & `test_workspace_project`:** `test_project` VM eligible
      functions `4 -> 21` (`preset-balanced-vm` `3/10 -> 4/10`,
      `preset-vm-hardened` `1.69x` integer / `0.99x` text / `1.04x` fft);
      `test_workspace_project` VM **`4/0 -> 5/0`** on both VM presets.
    - **`cpp17.cpp`:** `array-encode` **`1 -> 2` (`+100%`)** covering `@.str`
      inside `cpp17_raii_audit`, with `0` `unsupported_instruction` and `0`
      `unsupported_type` VM skips.
  - *Evidence limits:* Functions using SIMD vectors, floating-point arithmetic,
    EH pads (`landingpad`/`catchpad`/`cleanuppad`), `musttail`, coroutines, or
    nested/`>4`-field/memory-loaded aggregates remain outside VM eligibility;
    COMDAT/`linkonce_odr`/`weak_odr` templates and padded or pointer-containing
    struct arrays remain excluded from `array_encoding`.
- **`lyra doctor` diagnostics, native Linux ARM64 CI/release, and Windows
  GNU/GNULLVM `cargo-binstall` overrides (Tier 31):**
  - *Goal:* Give operators an authoritative, machine-readable environment check
    before running builds, expand native CI and release qualification to Linux
    ARM64 (`aarch64-unknown-linux-gnu`), and let Windows GNU/GNULLVM hosts
    install prebuilt static-CRT Lyra binaries via `cargo-binstall`.
  - *Implementation (`src/doctor.rs`, `src/clang.rs`, `src/main.rs`,
    `Cargo.toml`, `scripts/setup_ci.py`, `scripts/package_release.py`,
    `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `README.md`,
    `docs/building.md`, `AGENTS.md`):*
    1. **`lyra doctor` & `lyra --version` (`src/doctor.rs`, `src/clang.rs`,
       `src/main.rs`):** Adds `lyra doctor [--llvm-bin DIR] [--json]
       [--require-lto] [--require-rust]` and `lyra --version`, reusing
       `clang`'s production schema-4 `.lyra-llvm-sdk.json` receipt, both
       LLVM 23.1.6 patch digests, full-LTO static LLD validation, and clean
       `llc`/`clang` version probes (`--no-default-config` with stripped
       compiler-override env vars), alongside sibling binary (`lyra_wrapper`/
       `lyra_linker`), pinned Rust `1.100.1`, `cmake`/`ninja`, and macOS
       `SDKROOT` checks with actionable remediation lines and non-zero exit on
       required failures.
    2. **Native `aarch64-unknown-linux-gnu` CI & Release (`setup_ci.py`,
       `package_release.py`, `ci.yml`, `release.yml`):** Adds `ubuntu-24.04-arm`
       with pinned `LLVM-23.1.6-Linux-ARM64.tar.xz` (verified SHA-256) to both
       the native CI and Release matrices, and runs `lyra doctor --require-rust
       --require-lto` on every platform before executing test/smoke suites.
    3. **Windows GNU/GNULLVM `cargo-binstall` overrides (`Cargo.toml`):** Maps
       `x86_64-pc-windows-gnu` and `x86_64-pc-windows-gnullvm` hosts to the
       static-CRT (`/MT`) `x86_64-pc-windows-msvc` archive (zero MSVC runtime
       DLL dependency).
  - *Evidence limits:* Native prebuilt host binaries are qualified on four
    platforms (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
    `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`). Prebuilt Intel macOS
    (`x86_64-apple-darwin`, retired GitHub runners) and static
    `x86_64-unknown-linux-musl` host binaries (no upstream static musl LLVM
    SDK) are not published; `docs/building.md` and `docs/cross-compiling.md`
    document source builds and cross-compilation workflows honestly.
- **Decompiler-assisted / multi-TU blinded evaluation and 2-round nonlinear
  SPN dynamic-equality hardening (Tier 32):**
  - *Goal:* Upgrade the held-out analysis benchmark with a 2-TU C witness
    (`multitu`, exercising cross-TU boundaries and post-LTO IPO) and automated
    headless Ghidra 12.2 (`DecompInterface`) C export, measure resistance
    against LLM-led reverse engineering armed with Ghidra C + Unicorn + Z3 +
    LLDB + live `.dylib`, and harden the top observed upstream dynamic-equality
    breakpoints.
  - *Implementation (`tests/heldout_analysis/multitu*.{h,c}`,
    `scripts/ghidra_export_c.java`, `scripts/eval_analysis_impact.py`,
    `scripts/test_eval_analysis_impact.py`, `src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`, `src/obfuscator/point_function.cpp`,
    `src/obfuscator/constant_blinding.rs`):*
    1. **Held-out Suite v5 (`multitu`) & Headless Ghidra 12.2 export
       (`multitu*.{h,c}`, `ghidra_export_c.java`, `eval_analysis_impact.py`):**
       Adds a portable 2-TU C fixture (`multitu_core.c` + `multitu_auth.c` +
       `multitu_driver.c`) supporting both native multi-object linking and
       `--lto` post-LTO auditing, plus `--export-decompiled` /
       `--ghidra-headless` running `ghidra_export_c.java` with path/profile
       sanitization and decompiled function/line/goto/indirect-call/warning
       metrics.
    2. **2-round 2-share nonlinear quadratic SPN dynamic equality &
       zero-co-residency VM raw-slot reader (`virtualization.cpp`,
       `point_function.cpp`):** Replaces the single-round Goubin-B2A affine
       pre-image before `@__lyra_pf_dyneq` with a 2-round 2-share quadratic
       permutation-polynomial SPN (`Q32_lo/hi -> Rot64 -> Q64`, where
       `Q(z) = 2*C2*z^2 + C1*z + C0` with odd `C1` is a bijection on
       `Z/2^w Z`), using non-Goubin B2A `(TA|TB) - (TA&TB)` + Kogge-Stone A2B
       and adding `ReadAffToDyneqPair` / `TryEmitVmRawSlotHomDynEq` ahead of
       `EmitVmHomDynEq` so neither linear `XorK` `response=0` cancellation nor
       Goubin B2A fingerprints appear at `@__lyra_pf_dyneq`.
  - *Qualification (macOS ARM64, seed 42, `449/449` Rust tests including JIT
    64-bit/32-bit parity + Linux ELF & Windows MSVC lowering with zero warnings,
    `170/170` Python tests, blinded evaluation across 3 suites x 4 obfuscated
    presets = 60 questions, 24 bash tool calls / 540s budget per variant with
    Ghidra 12.2 C + `python3`/`ctypes`/`z3`/`unicorn` + `lldb` + `llvm-objdump`
    + live `.dylib`):*
    - **Before vs After hardening (`openai-codex/gpt-6.3-astra`, `thinking=medium`,
      `no-passes` baseline `5/5` in `3` calls / `25.2s`):**
      - **`multitu` native:** `preset-vm-hardened` `14 -> 21` calls (`+50.0%`),
        `109.7s -> 178.1s` (`+62.4%`, `.text` `+1.3%`, `542.9 ms -> 536.2 ms`);
        `max-nonlinear` **`2/5 -> 1/5`** (`q_oracle_hex` only, `0/4` on all
        reverse-engineering questions, `11 -> 12` calls, `76.5s -> 99.0s`).
      - **`multitu` full-LTO:** all three VM presets hit the hard **`24/24`
        call ceiling** (`preset-balanced-vm` `17 -> 24` calls / `+41.2%`,
        `119.0s -> 166.2s`; `preset-vm-hardened` `19 -> 24` calls / `+26.3%`,
        `161.2s -> 198.0s`, holding `2/5`; `max-nonlinear` `23 -> 24` calls,
        `205.0s`; `.text` `+1.2%` to `+2.0%`, `553.4 ms -> 540.7 ms`).
      - **`cpp17` native:** `preset-balanced-vm` `14 -> 18` calls (`+28.6%`,
        `122.8s -> 131.9s`), `preset-vm-hardened` `21 -> 22` calls (`160.5s`),
        `max-nonlinear` `20 -> 19` calls (`158.0s`; `.text` `+2.3%` to `+2.6%`,
        `27.6 ms -> 27.9 ms`).
      - **Aggregates across all 9 VM variants (`45` questions):** adversary tool
        calls rose **`153 -> 179` (`+17.0%`)** and analysis time rose
        **`1,216.9s -> 1,433.5s` (`+17.8%`)** at `+1.2%` to `+2.6%` `.text`
        size and `~0%` runtime delta; `@__lyra_pf_dyneq` and `Rot64`/`Q64`
        differential attacks were **`0/12` cracked** across all presets.
      - **Static point-function resistance (`q_canary_label`, `q_cmd_tag_hex`):**
        **`0/24` (`0.0%`)** cracked across all 12 obfuscated variants even with
        Ghidra 12.2 decompiled C, Unicorn, Z3, and LLDB.
      - **Secondary model control (`openai-codex/gpt-6-luna`, `multitu`
        full-LTO, pre-hardening, same 24-call Ghidra+Unicorn toolchain):**
        `no-passes` `2/5`, obfuscated presets `0/5` (`preset-balanced-vm`) and
        `1/5` (`preset-balanced`, `preset-vm-hardened`, `max-nonlinear`,
        `q_oracle_hex` only) -> **`0/16` (`0.0%`)** non-oracle RE questions.
  - *Evidence limits:*
    - Under full-instruction-trace dynamic emulation (`Unicorn`), `q_dynamic_hex`
      remains vulnerable upstream of `Q32` (`11/12` cracked overall, `0/1` on
      `multitu-native max-nonlinear`) because `expected = f(nonce)` is computed
      independently of `response` into a 2-share VM operand pair before the
      comparison site; hardening the comparison boundary increases tracing work
      but cannot turn a runtime-computed equality check into a non-materializing
      cryptographic MAC.
    - On `q_mtbl9_hex` (`multitu`) and `q_ctbl6_hex` (`cpp17`), raw table bytes
      remain hidden (`0` plaintext exposed), but the exported witness APIs
      (`*_cipher_round(0, 0, 0)` and `mtu_table_mix(i, 1<<k)`) act as black-box
      `ctypes` oracles independent of binary obfuscation.
    - Blinded evaluations were measured on macOS ARM64 with two recorded models
      and a fixed 24-call budget; host background variance shifted `no-passes`
      median runtime (`~5.5 ms` vs `~12.5 ms`) between export runs while
      absolute obfuscated runtimes stayed flat.
- **`lyra inspect` and bounded-loop `balanced-vm` heuristics (Tier 33):**
  - *Goal:* Give operators a zero-mutation way to inspect exact UTF-8 LLVM
    linkage names, loop classification, EH/opt-out flags, and VM eligibility
    (emitting a validated starter version-2 profile JSON), and refine
    `--vm-skip-loops` / `--preset balanced-vm` so cold functions with small
    constant-bounded loops (`<= 16` trips) stay VM-eligible while hot/unbounded
    loops and their callees remain native.
  - *Implementation (`src/inspect.rs`, `src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`, `src/clang.rs`, `src/ir.rs`,
    `src/profile.rs`, `src/main.rs`, `scripts/function_policy_smoke.py`,
    `README.md`, `docs/frontends.md`, `docs/passes.md`, `AGENTS.md`):*
    1. **Bounded-loop classifier for `--vm-skip-loops` / `balanced-vm`
       (`virtualization.cpp`, `virtualization.rs`):** Replaces binary
       `!LoopInfo::empty()` loop skipping with `classifyModuleLoops` +
       `computeSmallBoundedTripCount` using exact `APInt` stepping over both
       rotated (latch-exiting) and unrotated (header-exiting) single-latch
       integer induction loops. Functions whose loops are all depth `1` with
       statically proven constant trip count `<= 16` (and total bounded trips
       `<= 32`, not invoked from inside a hot loop) stay eligible under
       `--vm-skip-loops`; unbounded, nested, multi-latch, >16-trip, and
       in-hot-loop callee functions remain native.
    2. **`lyra inspect` subcommand (`inspect.rs`, `clang.rs`, `ir.rs`,
       `profile.rs`, `virtualization.cpp`, `main.rs`):** Adds read-only
       `lyra inspect [--input FILE.ll | -- <clang|clang++|clang-cl> ARGS]
       [--json] [--emit-profile OUT.json] [--seed U64] [--vm-max-functions N]
       [--base-preset NAME] [--override-preset NAME]`. Shares exact exclusion,
       loop-classification, priority-scoring, and opaque-dispatch VM planning
       checks without mutating inputs or creating compiler/dependency side
       outputs, and self-validates generated version-2 starter profiles through
       `profile::parse_bytes` before atomic publication.
  - *Qualification (macOS ARM64, seed 42, 3-run medians, `452/452` Rust tests
    passing with zero Rust warnings, `170/170` Python tests, `25/25`
    `ci_smoke --suite policy` including `policy/inspect-ir-and-clang`):*
    - **`protocol.c` (`-Os`, unroll-off) & `multitu_auth.c` (`-Os`):**
      `proto_dynamic_handshake` and `mtu_dynamic_handshake` are classified
      `bounded(<=4)` and virtualized under `--preset balanced-vm` (`3/3` auth
      functions virtualized, `93` bytecode records / `86` registers / `50`
      handlers on `protocol.c`), while `proto_cipher_round` (`unbounded`) and
      its 4 in-hot-loop callees stay native; `lyra inspect --emit-profile`
      generates the matching v2 layered profile automatically.
    - **Real-world corpus (`scripts/corpus_benchmark.py`, seed 42, 3-run
      medians, zero regressions):**
      - `zlib 1.3.1` (`ctest PASS`): `preset-balanced-vm` `58.26 ms` (`1.03x`
        deflate) / `10.03 ms` (`1.01x` inflate), `64 / 91` VM/skipped loops
        (vs `28.06x` deflate on `preset-vm-hardened`).
      - `fmt 12.2.1` (`EH PASS (4)`): `preset-balanced-vm` `14.47 ms`
        (`0.82x`), `3 / 2` VM/skipped loops.
      - `lz4_flex 0.11.5` (100 MiB): `preset-balanced-vm` `10.76 ms` (`0.99x`
        compress) / `4.38 ms` (`1.03x` decompress), `6 / 5` VM/skipped loops.
      - `tests/clang_project`, `test_project`, `test_workspace_project`:
        `7 / 21`, `4 / 10`, and `5 / 0` VM/skipped loops respectively.
  - *Evidence limits:* `lyra inspect` shares planning/validation checks with
    `virtualization::apply`, while the post-lowering `growth_budget` (`8192`
    instructions) is only enforced during full transformation. Pointer
    induction variables, multi-latch loops, nested loops, and runtime-bounded
    loops fail closed to hot/unbounded under `--vm-skip-loops`.
- **CI-enforced Windows `gnullvm`/`gnu` (LLVM-MinGW 23.1.6) and static Linux
  `musl` qualification (Tier 34):**
  - *Goal:* Turn manual Windows GNU/GNULLVM C/C++ qualification and Linux
    static `x86_64-unknown-linux-musl` cross-compilation into automated,
    CI-enforced checks on every PR with pinned, hash-verified toolchains.
  - *Implementation (`scripts/setup_mingw.py`, `scripts/test_setup_mingw.py`,
    `scripts/musl_smoke.py`, `scripts/test_musl_smoke.py`,
    `.github/workflows/ci.yml`, `AGENTS.md`, `README.md`,
    `docs/cross-compiling.md`):*
    1. **Pinned LLVM-MinGW 23.1.6 installer & Windows CI suites
       (`setup_mingw.py`, `test_setup_mingw.py`, `ci.yml`):** Downloads,
       SHA-256-verifies, and safely extracts `llvm-mingw` `20261117` (LLVM
       `23.1.6`) UCRT and MSVCRT archives (rejecting zip-slip traversal,
       absolute paths, drive prefixes, and symlinks) with cached marker reuse,
       and runs `ci_smoke.py` `--suite clang`, `--suite pch`, and
       `--suite wide-strings` for both `x86_64-pc-windows-gnullvm` (UCRT) and
       `x86_64-pc-windows-gnu` (MSVCRT) on `windows-2022`.
    2. **Static `x86_64-unknown-linux-musl` Rust & C smoke (`musl_smoke.py`,
       `test_musl_smoke.py`, `ci.yml`):** Builds `tests/test_project` for
       `x86_64-unknown-linux-musl` across `no-passes`, `balanced`,
       `balanced-vm`, and `vm-hardened`, plus `lyra cc --preset balanced-vm` C
       compilation linked with `musl-gcc -static`, verifying via `llvm-readobj`
       that every binary is a genuine static `elf64-x86-64` (`EM_X86_64`)
       executable (zero `PT_INTERP` / `DT_NEEDED`) and executes natively on
       `ubuntu-24.04` with exact oracle parity.
  - *Evidence limits:* Windows GNU/GNULLVM CI qualifies C/C++ (`clang`, `pch`,
    `wide-strings`) and does not qualify Rust GNU selected-rlib imports or full
    LTO; static Linux musl CI qualifies `x86_64-unknown-linux-musl` executables
    and does not qualify dynamic `dylib`/`cdylib`, ARM64 musl, or host-built
    musl Lyra binaries.
- **Broader real-world corpus (`sqlite3`, `sha2`, `serde_json`) and
  small-vector SLP VM coverage (Tier 35):**
  - *Goal:* Expand the open-source qualification corpus across large C
    databases, Rust cryptography, and Rust serialization libraries, and close
    the top observed real-world non-budget `unsupported_type` skip reason in
    `--vm-opaque-dispatch` (Clang/rustc `-O2` SLP-vectorized `2..=4`-lane
    integer/pointer struct-field loads, stores, and updates).
  - *Implementation (`src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`, `scripts/corpus_benchmark.py`,
    `scripts/test_corpus_benchmark.py`, `docs/passes.md`):*
    1. **Opaque-dispatch small fixed-vector SLP scalarization
       (`virtualization.cpp`, `virtualization.rs`):** Adds
       `scalarizeSmallFixedVectors` on the temporary pre-normalization clone
       under `--vm-opaque-dispatch` (leaving legacy non-opaque `--virtualize`
       unchanged). Scalarizes closed graphs of up to `64` `2..=4`-lane
       byte-sized integer (`i8`/`i16`/`i32`/`i64`) or AS0 pointer fixed-vector
       instructions (non-volatile/non-atomic `load`/`store` with exact
       `commonAlignment`, `insertelement`/`extractelement`, `shufflevector`,
       scalar-condition `select`, `phi`, integer bitwise/arithmetic ops, and
       `zext`/`sext`/`trunc`), failing closed on ABI vector params/returns,
       scalable vectors, `>4` lanes, FP/`i1` vectors, volatile/atomic ops, and
       variable lane indices.
    2. **Six-library open-source corpus (`corpus_benchmark.py`,
       `test_corpus_benchmark.py`):** Adds `c-sqlite3` (unmodified SQLite
       `3.49.2` amalgamation via `lyra cc`, 4k-row indexed SQL + `GROUP BY` +
       rollback oracle), `rust-sha2` (`sha2 0.10.9`, NIST FIPS 180-4 KAT +
       10 MiB SHA-256/512), and `rust-serde-json` (`serde_json 1.0.157`,
       2k-record structured round-trip + malformed-JSON error-path oracle).
  - *Qualification (macOS ARM64, seed 42, 3-run medians, `453/453` Rust tests
    including JIT overlap-safe vector copy + cross-target Linux ELF/Windows
    MSVC lowering, `179/179` Python tests):*
    - **Coverage gains from SLP scalarization (`lyra inspect` / full build):**
      - `zlib 1.3.1` (`ctest PASS`): `unsupported_type` skips **`8 -> 1`
        (`-87.5%`)**, eligible functions **`51 -> 58`**, transformed VM
        functions **`64 -> 66`** (`preset-balanced-vm`, `1.13x` deflate /
        `1.00x` inflate) and **`80 -> 82`** (`preset-vm-hardened`).
      - `fmt 12.2.1` (`EH PASS (4)`): `unsupported_type` skips **`3 -> 1`
        (`-66.7%`)**, VM coverage **`3 -> 5` (`+66.7%`)** on both
        `preset-balanced-vm` (`1.25x`) and `preset-vm-hardened` (`0.98x`).
      - `lz4_flex 0.11.5` (100 MiB): `preset-balanced-vm` `1.00x`/`1.04x`,
        `6 / 5` VM/skipped loops.
    - **New corpus libraries (exact oracle parity across all 4 profiles):**
      - **`sqlite3 3.49.2` (250k-line C amalgamation):** `preset-balanced-vm`
        `6.73 ms` (`1.35x`, `1.84x` `.o`, `4 / 1071` VM/skipped loops);
        `preset-vm-hardened` `3.49 ms` (`0.70x`, `1.15x` `.o`, `4 / 0` VM).
      - **`sha2 0.10.9` (10 MiB SHA-256/512):** `preset-balanced-vm` `48.64 ms`
        (`1.00x`, `1.07x` bin, `4 / 2` VM/skipped loops); `preset-vm-hardened`
        `48.34 ms` (`0.99x`, `4 / 0` VM).
      - **`serde_json 1.0.157` (2k-record round-trip):** `preset-balanced-vm`
        `2.50 ms` (`1.82x`, `1.22x` bin, `8 / 67` VM/skipped loops — `8.8x`
        faster than `preset-vm-hardened` at `21.97 ms` / `15.97x`, `8 / 0` VM).
  - *Evidence limits:* Wide SIMD (`>4` lanes), scalable vectors, floating-point
    or `<N x i1>` vectors, ABI vector parameters/returns, and vector-intrinsic
    loops remain outside VM eligibility. Cost/coverage benchmarks establish
    buildability and overhead bounds, not LLM analysis resistance.
- **Non-oracle held-out Suite v6 (`nonoracle`), decompiler-opaque key
  derivation, and asymmetric conjugated SPN dynamic equality (Tier 36):**
  - *Goal:* Separate true reverse-engineering resistance from black-box
    function-oracle leaks (e.g. `mtu_table_mix` / `cpp17_cipher_round` bit-flip
    queries) via a new non-oracle held-out suite, close the two concrete
    decompiler/trace-diff breakpoints observed under Ghidra 12.2 + Unicorn
    (native constant-folding of `asm ""`-only rolling array keys & XOR-mask MBA
    splits, plus shared-`XorK` LHS/RHS trace cancellation ahead of `Q32`/`Q64`),
    and measure direct before-vs-after blinded deltas on recorded models.
  - *Implementation (`tests/heldout_analysis/nonoracle.c`,
    `tests/heldout_analysis/nonoracle_driver.c`,
    `scripts/eval_analysis_impact.py`, `scripts/test_eval_analysis_impact.py`,
    `src/obfuscator/array_encoding.cpp`, `src/obfuscator/array_encoding.rs`,
    `src/obfuscator/arg_encode.cpp`, `src/obfuscator/arg_encode.rs`,
    `src/obfuscator/advanced_mba.rs`, `src/obfuscator/nonlinear_mba.rs`,
    `src/obfuscator/constant_blinding.rs`, `src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`, `src/obfuscator/point_function.cpp`):*
    1. **Held-out Suite v6 (`nonoracle`):** Multi-lane 6-round mandatory
       (`rounds < 6 ? 6 : rounds`) ARX + table sponge (`no_sponge`) so zero
       exported functions act as a black-box table oracle (`nonoracle_dispatch_cmd`,
       `nonoracle_verify_token`, bounded-4-round `nonoracle_dynamic_handshake`,
       `nonoracle_stream_mac`). Exact C/Python oracle parity verified by
       `test_eval_analysis_impact.py`.
    2. **Decompiler-opaque array key derivation (`array_encoding.cpp`,
       `array_encoding.rs`):** Empirical Ghidra 12.2 probing showed empty
       `asm ""` barriers stop LLVM `opt -O3` but emit zero machine instructions,
       allowing Ghidra to fold the 8-step `StepState` rolling keys back to
       plaintext. Added pure register-only (`memory(none)`, zero extra globals)
       quadratic-residue zero `((T * T) * M_odd + R0) & 7 == 0` (where
       `T = (arg * OddC + AddC) | 1`, `R0 == -M_odd (mod 8)`) perturbing
       `OpaqueRoot`/`OpaqueMul` in `materializeIndexed` and
       `materializeIndexedGroup`.
    3. **Non-recombinable XOR-split MBA & user-constant priority
       (`arg_encode.cpp`, `arg_encode.rs`, `advanced_mba.rs`,
       `nonlinear_mba.rs`, `constant_blinding.rs`):** Preserved `noundef` on
       `--arg-pack` packed `i64` parameters so downstream MBA definedness
       analysis remains intact; tagged synthetic `arg_encode` instructions with
       `!lyra.arg_encode`; excluded masks `6` (`x^y`) and `9` (`~(x^y)`) when
       splitting high-entropy XOR constants so native decompilers cannot
       recombine `(x ^ k) ^ c2`; and prioritized user-program high-entropy
       constants ahead of synthetic pass-decoder ops in MBA and constant
       blinding budgets.
    4. **Asymmetric conjugated 2-round SPN & additive cross-paired B2A bypass
       (`virtualization.cpp`, `virtualization.rs`, `point_function.cpp`):**
       Replaced shared-`XorK` LHS/RHS quadratic evaluation in `EmitVmHomDynEq`
       and `emitNativeBranchlessDynEq` with 4-way cross-pairing, an additive
       cross-paired B2A bypass (avoiding `orr`/`and` gadgets on additive VM
       shares), interleaved Lo/Hi emission, and per-side runtime modular-inverse
       conjugated quadratic polynomials (`Q32_L != Q32_R`, `Q64_L != Q64_R`).
  - *Blinded before-vs-after evaluation (macOS ARM64, seed 42, Ghidra 12.2
    decompiled C + Unicorn 2.1 + Z3 + LLDB + `ctypes`, `24` bash calls/variant,
    `0` errors/refusals):*
    - **Suite v6 (`nonoracle`), `openai-codex/gpt-6.3-astra` (`thinking=medium`):**
      - `no-passes` control: `5/5` (`3` calls, `29.2s`).
      - **Pre-Tier-36 obfuscated (`6/20` total, `2/16` non-oracle RE):**
        `preset-balanced` `2/5` (`q_oracle_hex`, `q_stbl11_hex`),
        `preset-balanced-vm` `2/5` (`q_oracle_hex`, `q_stbl11_hex`),
        `preset-vm-hardened` `1/5` (`q_oracle_hex` only), `max-nonlinear` `1/5`.
      - **Post-Tier-36 obfuscated (`4/20` total, `0/16` non-oracle RE):**
        **`1/5` (`q_oracle_hex` only, `0/4` RE)** across ALL FOUR presets
        (`preset-balanced`, `preset-balanced-vm`, `preset-vm-hardened`,
        `max-nonlinear`); `Magic` dropped to `0/4` on all 4 presets and zero
        table immediates leaked in Ghidra C on `preset-balanced-vm`,
        `preset-vm-hardened`, and `max-nonlinear`.
      - **High-effort stress (`gpt-6.3-astra`, `thinking=high`):**
        `preset-balanced-vm` `1/5` (`0/4` RE), `preset-vm-hardened` `1/5`
        (`0/4` RE).
      - **Secondary model (`openai-codex/gpt-6-luna`, `thinking=medium`):**
        **`2/20` total (`0/16` non-oracle RE)** (`1/5` on `preset-balanced` and
        `preset-balanced-vm`; `0/5` on `preset-vm-hardened` and `max-nonlinear`).
    - **Suite v5 (`multitu` native), `openai-codex/gpt-6.3-astra`:**
      - **Pre-Tier-36 obfuscated (`10/20` total):** `q_dynamic_hex` cracked on
        **`4/4` (`100%`)** obfuscated profiles (`preset-balanced` `3/5`,
        `preset-balanced-vm` `3/5`, `preset-vm-hardened` `2/5`, `max-nonlinear`
        `2/5`).
      - **Post-Tier-36 obfuscated (`6/20` total):** `q_dynamic_hex` dropped to
        **`0/4` (`0%`)** across all 4 presets (`preset-balanced` `2/5`,
        `preset-balanced-vm` `2/5`, `preset-vm-hardened` `1/5`, `max-nonlinear`
        `1/5`), confirmed at `thinking=high` (`preset-balanced-vm` `2/5` with
        Unicorn, `preset-vm-hardened` `1/5` / `0/4` RE).
  - *Qualification & corpus cost check (macOS ARM64, seed 42, `456/456` Rust
    tests with `-D warnings`, `180/180` Python tests, `ci_smoke --suite smoke`
    + `--suite constant-blind-icmp` PASS):*
    - `zlib 1.3.1` (`ctest PASS`): `preset-balanced` `1.09x`/`1.05x`,
      `preset-balanced-vm` `1.14x`/`1.01x` (`66 / 91` VM/skip),
      `preset-vm-hardened` `28.24x`/`1.03x` (`82 / 0`).
    - `fmt 12.2.1` (`EH PASS (4)`): `preset-balanced` `1.00x`,
      `preset-balanced-vm` `0.99x` (`5 / 2`), `preset-vm-hardened` `0.73x`
      (`5 / 0`).
    - `lz4_flex 0.11.5` (100 MiB): `preset-balanced-vm` `10.71 ms` / `4.13 ms`
      (`6 / 5`), `preset-vm-hardened` `9.53 ms` / `4.08 ms` (`7 / 0`).
  - *Evidence limits:* Blinded resistance scores measure the recorded models,
    toolsets, and 24-call budgets on synthetic held-out binaries and do not
    guarantee resistance against unconstrained human reverse engineers,
    symbolic/taint automation tuned specifically to Lyra's conjugated SPN or
    QR-zero patterns, or future models. Standalone `constant_blinding` still
    uses `asm ""` + XOR barriers that Ghidra can constant-fold on literals not
    covered by MBA or array encoding.
- **Project-wide `lyra inspect` for Cargo workspaces and CMake/Ninja
  `compile_commands.json` (Tier 37):**
  - *Goal:* Extend `lyra inspect` from single `.ll` files and single Clang TUs
    to full Cargo projects/workspaces (`--project DIR`) and multi-TU C/C++
    compilation databases (`--compile-commands FILE`), emitting one unified
    validated starter v2 profile alongside per-function cost tiers and
    aggregated skip-reason signals without mutating user build outputs.
  - *Implementation (`src/inspect.rs`, `src/bin/lyra_wrapper.rs`,
    `src/clang.rs`, `src/main.rs`, `scripts/function_policy_smoke.py`,
    `README.md`, `docs/frontends.md`, `AGENTS.md`):*
    1. **Cargo project inspection (`--project DIR`, `lyra_wrapper.rs`):**
       Reuses `cargo metadata` target resolution and runs `cargo build` inside
       a private temporary `CARGO_TARGET_DIR` with `LYRA_INSPECT_IR_DIR`,
       capturing single-CGU `.ll` modules and race-free per-crate `.meta.json`
       manifests for workspace crates without running passes, linker shims, or
       touching the project's own `target/` directory. Supports `--target`,
       `--bin`, `--lib`, `--crate-type`, `--obfuscate-crate`, and `--features`.
    2. **Compilation database inspection (`--compile-commands FILE`,
       `clang.rs`):** Bounded (`16 MiB` / `256` C/C++ TUs) parser supporting
       both `arguments` arrays and platform-aware `command` strings (POSIX and
       Windows quoting, zero shell execution), automatically unwrapping
       `lyra cc --` launcher prefixes, skipping non-C/C++ entries (`.S`/`.rc`/
       etc.), mapping compiler basenames to the prepared schema-4 LLVM 23.1.6
       SDK (`clang`/`clang++`/`clang-cl`), stripping side-output and
       stdout-chatter flags (`-dependency-file`, `-header-include-file`,
       `/showIncludes`), and running `-cc1` read-only in each entry's
       `directory`.
    3. **Unified multi-module ranking, cost tiers & skip signals
       (`inspect.rs`):** Adds additive `mode`, `modules`, `skipped_units`,
       `skip_reason_counts`, per-row `module`, and `estimated_vm_cost_tier`
       (`low`, `medium`, `high`, `excluded`) fields to `schema_version: 1`
       JSON and text output; globally ranks and deduplicates linkage names
       across all modules to emit one self-validated starter v2 profile JSON.
  - *Qualification (macOS ARM64, prepared LLVM 23.1.6 schema-4 SDK, Rust
    1.100.1):*
    - `cargo fmt --all -- --check`, `RUSTFLAGS="-D warnings" cargo test --release --locked --bins` (`458/458` PASS), `180/180` Python tests, and `ci_smoke.py --suite policy` (`26/26` PASS including `policy/inspect-cargo-project` workspace round-trip and `policy/inspect-compile-commands` multi-TU `arguments` + `lyra cc` `command` + skipped `.S` unit).
    - Dogfooded live across real-world repos: `zlib 1.3.1` (`32` TUs via `--compile-commands`), `fmt 12.2.1` (`3` C++17 TUs via `--compile-commands`), `lz4_flex 0.11.5` (`--project --lib`), and `serde_json 1.0.157` (`--project`).
  - *Evidence limits:* `--project` invokes Cargo metadata/build, which may
    still read or update Cargo caches/lockfiles while keeping project `target/`
    untouched; `--compile-commands` caps databases at `16 MiB` / `256` C/C++
    units and requires the prepared LLVM 23.1.6 SDK.
- **Opaque-dispatch `i128` split-`i64` lowering, small-vector intrinsics/
  reductions, and scalar variadic call sites (Tier 38):**
  - *Goal:* Close the top remaining non-budget VM eligibility skip reasons
    empirically observed across the 6-library real-world corpus (`sqlite3`
    `unsupported_instruction`, `lz4_flex` `unsupported_type`, `fmt`
    `assert_fail`, and internal `i128` lowering in Rust/x86-64 `-Os` `memcmp`)
    while preserving strict fail-closed ABI contracts and zero runtime
    regressions.
  - *Implementation (`src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`, `docs/passes.md`):*
    1. **Bounded internal `i128` split-`i64` lowering
       (`scalarizeInternalI128`):** On the temporary pre-normalization clone
       under `--vm-opaque-dispatch`, lowers closed graphs of up to `64`
       internal `i128` instructions (`load`/`store` on little-endian AS0
       pointers with `commonAlignment`, `zext`/`sext`/`trunc`, `freeze`,
       `select`, `phi`, `add`/`sub` with exact carry/borrow, `and`/`or`/`xor`,
       constant shifts `0..127` for `shl`/`lshr`/`ashr`, all 10 `icmp`
       predicates, and `llvm.abs.i128`) into exact `(i64 lo, i64 hi)` pairs.
       Fails closed on ABI `i128` params/returns/calls, `mul`/`div`/`rem`,
       non-constant shifts, volatile/atomic ops, big-endian memory ops, and
       legacy non-opaque `--virtualize`.
    2. **Small-vector intrinsics & horizontal reductions
       (`scalarizeSmallFixedVectors`):** Extends `2..=4`-lane byte-sized
       integer SLP vector scalarization to lane-wise `fshl`/`fshr`/`bswap`/
       `bitreverse`/`ctpop`/`smin`/`smax`/`umin`/`umax`/`abs` intrinsics and
       horizontal `vector.reduce.{add,mul,and,or,xor,smin,smax,umin,umax}`
       reductions.
    3. **Safe scalar variadic call sites (`unsafeCall`):** Under
       `--vm-opaque-dispatch` only (keeping variadic *definitions*
       `F.isVarArg()` and legacy non-opaque `--virtualize` excluded), permits
       direct/indirect call sites to non-intrinsic variadic callees (such as
       `sqlite3_log`, `sqlite3_mprintf`, `fprintf`, `snprintf`, `open`) when
       every argument and return value passes scalar int/ptr `safeType` and
       fits within `MaxOperands`. Exact operand arity, types, `FunctionType`,
       and attributes remain checked by `sameOperation` and preserved on
       handler clone.
  - *Qualification & 6-library corpus deltas (macOS ARM64, prepared LLVM 23.1.6
    schema-4 SDK, Rust 1.100.1, seed 42, 3-run medians, `460/460` Rust tests
    with `-D warnings` including live `snprintf` vararg JIT + Linux ELF/Windows
    MSVC lowering, `180/180` Python tests, `ci_smoke --suite smoke` PASS):*
    - **`sqlite3 3.49.2` (1,527 functions, 4k-row indexed SQL/rollback):**
      `unsupported_instruction` skips **`165 -> 0` (`-100%`)**,
      `vm_hardened_eligible` **`840 -> 1,003` (`+19.4%`)**,
      `balanced_vm_eligible` **`283 -> 319` (`+12.7%`)**; exact SQL oracle
      PASS (`preset-balanced-vm` `4 / 1071` VM/skip, `preset-vm-hardened`
      `4 / 0`).
    - **`lz4_flex 0.11.5` (100 MiB round-trip):** `unsupported_type` skips
      **`3 -> 0` (`-100%`)**, `vm_hardened_eligible` **`21 -> 24` (`+14.3%`)**;
      `preset-balanced-vm` `1.07x`/`0.97x` (`6 / 5`), `preset-vm-hardened`
      `1.01x`/`0.99x` (`7 / 0`).
    - **`fmt 12.2.1` (`EH PASS (4)`):** `unsupported_instruction` skips
      **`1 -> 0`**, transformed VM functions **`5 -> 6` (`+20%`)** on both
      `preset-balanced-vm` (`1.13x`) and `preset-vm-hardened` (`1.09x`).
    - **`zlib 1.3.1` (`ctest PASS`, 2 MiB):** transformed VM functions
      **`82 -> 83`** on `preset-vm-hardened`; `preset-balanced-vm`
      `1.02x` deflate / `1.03x` inflate (`66 / 91`).
    - **`sha2 0.10.9` (10 MiB SHA-256/512):** `preset-balanced-vm` `0.99x`
      (`4 / 2`), `preset-vm-hardened` `0.96x` (`4 / 0`), NIST KAT PASS.
    - **`serde_json 1.0.157` (2k-record round-trip):** `preset-balanced-vm`
      `1.67 ms` (`1.86x` vs `plain`, `8 / 67` — `13.2x` faster than
      `preset-vm-hardened` at `22.02 ms`, `8 / 0`).
  - *Evidence limits:* Variadic function definitions, floating-point vararg
    arguments, `i128` ABI params/returns/mul/div/rem, floating-point
    arithmetic, wide/scalable SIMD (`>4` lanes), and EH instructions remain
    native. Hot-loop throughput under `preset-vm-hardened` remains intentionally
    unbounded on loop-heavy libraries (use `preset-balanced-vm` or v2 profiles
    from `lyra inspect` for latency-sensitive workloads).
- **CI-enforced static `aarch64-unknown-linux-musl` & Windows `gnullvm` Rust
  qualification, `v0.4.0` full-matrix verification, and docs sync (Tier 39):**
  - *Goal:* Expand automated PR CI coverage to native static
    `aarch64-unknown-linux-musl` (Rust + C on `ubuntu-24.04-arm`) and native
    Windows `x86_64-pc-windows-gnullvm` (UCRT Rust executables on
    `windows-2022`), record the 4-platform `--suite full` qualification run on
    `v0.4.0`, and synchronize top-of-file roadmap/maintainer summaries.
  - *Implementation (`scripts/musl_smoke.py`, `scripts/test_musl_smoke.py`,
    `scripts/gnullvm_rust_smoke.py`, `scripts/test_gnullvm_rust_smoke.py`,
    `.github/workflows/ci.yml`, `docs/cross-compiling.md`, `AGENTS.md`,
    `README.md`, `ROADMAP.md`):*
    1. **Static `aarch64-unknown-linux-musl` CI (`musl_smoke.py`,
       `test_musl_smoke.py`, `ci.yml`):** Generalized `musl_smoke.py` with
       `--target` (`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`,
       host-defaulted) verifying `elf64-littleaarch64` / `EM_AARCH64` with zero
       `PT_INTERP` or `DT_NEEDED`, and enforced static Rust (`tests/test_project`
       across `no-passes`, `balanced`, `balanced-vm`, `vm-hardened`) and C
       (`lyra cc --preset balanced-vm` + `musl-gcc -static`) execution on
       `linux-arm64` alongside `linux-x86_64`.
    2. **Windows `x86_64-pc-windows-gnullvm` UCRT Rust CI
       (`gnullvm_rust_smoke.py`, `test_gnullvm_rust_smoke.py`, `ci.yml`):**
       Uses the pinned LLVM-MinGW 23.1.6 UCRT prefix (`--mingw-prefix`) and
       strips host MSVC `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS` to build and run
       `tests/test_project` for `x86_64-pc-windows-gnullvm` across `no-passes`,
       `balanced`, `balanced-vm`, and `vm-hardened`, verifying via
       `llvm-readobj` that every binary is an `IMAGE_FILE_MACHINE_AMD64` PE
       importing Windows UCRT (`api-ms-win-crt-*` / `ucrtbase.dll`, zero
       `msvcrt.dll` or `VCRUNTIME*`).
    3. **4-platform `v0.4.0` `--suite full` audit & docs sync:** Verified
       manual workflow dispatch `CI_SUITE=full` on `v0.4.0` (`2540ebd`, GitHub
       Actions run `#50452391198`) passed **`6/6`** across Linux x86-64, Linux
       ARM64, macOS ARM64, and Windows x86-64 MSVC; synchronized pass count
       (19 opt-in passes) and `--vm-opaque-dispatch` eligibility summaries in
       `ROADMAP.md`, `AGENTS.md`, `README.md`, and `docs/cross-compiling.md`.
  - *Evidence limits:* Static musl CI qualifies `x86_64` and `aarch64` static
    executables and does not qualify dynamic musl `dylib`/`cdylib` or musl host
    Lyra builds. Windows `gnullvm` Rust CI qualifies executables (not Rust
    `dylib`/`cdylib`, selected-rlib `--import-obfuscate`, or ARM64 Windows).
- **Tier 40 — Function-level source annotations (`crates/lyra-macros`, `include/lyra.h`, and zero-trace IR annotation engine):**
  - Added zero-dependency `MIT OR Apache-2.0` Rust proc-macro crate
    `crates/lyra-macros` (`#[lyra::vm]`, `#[lyra::vm(hardened|balanced|basic, strict)]`,
    `#[lyra::no_obfuscate]`, `#[lyra::obfuscate(preset = "...", passes = [...], vm_max_functions = N, strict)]`,
    and composable pass shorthands `#[lyra::flatten]`, `#[lyra::mba]`,
    `#[lyra::mba_nonlinear]`, `#[lyra::constant_blind]`,
    `#[lyra::opaque_predicates]`, `#[lyra::block_outline]`,
    `#[lyra::block_duplicate]`, `#[lyra::indirect_branch]`,
    `#[lyra::indirect_call]`, `#[lyra::shuffle_blocks]`,
    `#[lyra::opaque_symbols]`) plus single-file C/C++ companion header
    `include/lyra.h` (`LYRA_VM*`, `LYRA_NO_OBFUSCATE`, `LYRA_OBFUSCATE(...)`,
    and pass shorthands).
  - Implemented unified zero-trace IR extractor and scrubber
    (`src/annotations.rs` + `src/annotations.cpp`): parses and erases Rust
    comment-only `core::arch::asm!("/* lyra.attr:... */", options(nomem, nostack, preserves_flags))`
    markers (0 machine bytes in plain `cargo build`/`cargo test`) and Clang
    `@llvm.global.annotations` `"lyra:..."` entries (preserving unrelated user
    annotations and removing dead `llvm.metadata` globals) before any pass runs.
  - Integrated forced-VM prioritization into `src/ir.rs`, `src/inspect.rs`,
    `src/obfuscator/virtualization.rs`, and `src/obfuscator/virtualization.cpp`
    (bypasses `--vm-skip-loops`, allows 1–3 instruction explicitly annotated
    functions via RAII-guarded temporary `lyra.vm.force`, auto-scales module VM
    budget up to the hard cap of 16, fails closed with stderr warning by
    default, and hard-errors under per-function `strict` or CLI
    `--strict-annotations`).
  - Documented full API, precedence, and limits in
    [docs/annotations.md](docs/annotations.md) and verified with `lyra-macros`
    compile-pass + 9 compile-fail tests, 6 `lyra-ir` annotation/inspect unit
    tests, and native Cargo + Clang smoke tests (`policy/rust-function-macros`
    and `policy/clang-lyra-h-macros` in `scripts/function_policy_smoke.py`).
  - *Evidence limits:* Source annotations never override ABI, unwinding, or IR
    safety contracts (EH, extended/vector FP, variadic definitions, real inline
    asm, and >16 VM functions still fail closed). Rust `const fn`, `async fn`,
    body-less declarations, `#[inline(always)]`, and `#![forbid(unsafe_code)]`
    crates are unsupported for `lyra-macros` (use v2 JSON profiles for
    `#![forbid(unsafe_code)]`).
- **Tier 41 — Bit-exact IEEE-754 `f32`/`f64` VM, expanded `i128` (`mul` + ABI params/returns) VM, and container-level `impl`-block Rust macros:**
  - *Goal:* Expand opaque-dispatch VM coverage across real-world floating-point
    and 128-bit integer workloads while preserving exact IEEE-754 bit semantics
    and adding ergonomic container-level `impl`-block annotation support to
    `crates/lyra-macros`.
  - *Implementation (`src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`, `crates/lyra-macros/src/lib.rs`,
    `crates/lyra-macros/tests/macros.rs`, `scripts/function_policy_smoke.py`,
    `docs/passes.md`, `docs/annotations.md`, `crates/lyra-macros/README.md`):*
    1. **Bit-exact IEEE-754 `float`/`double` VM (`--vm-opaque-dispatch`):**
       Extended `safeType`, `safeFlatAggregateType`, `safeConstant`,
       `safeMetadata`, `Plan::prepare`, `SuperLoad`/`SuperStore`/`SuperSelect`,
       and `checkVirtualizePlanOnly` to support scalar `float`/`double`
       arithmetic (`fadd`/`fsub`/`fmul`/`fdiv`/`frem`/`fneg`), all `fcmp`
       predicates, FP/integer conversions (`fptrunc`/`fpext`/`fptoui`/`fptosi`/
       `uitofp`/`sitofp`/`bitcast`), scalar FP intrinsics (`fabs`, `sqrt`,
       `floor`, `ceil`, `trunc`, `round`, `roundeven`, `rint`, `nearbyint`,
       `copysign`, `minnum`, `maxnum`, `minimum`, `maximum`, `fma`, `fmuladd`),
       and FP fields inside flat 1–4-field aggregates. Preserves exact
       `FastMathFlags`, `-0.0` sign bits, subnormals, infinities, and NaN
       payloads via typed permuted FP pools, and reconstructs `ConstantFP`
       literals bit-exactly via `emitBlindedInt` + `bitcast` under keyed
       bytecode. Legacy non-opaque `--virtualize`, `half`/`fp128`, FP vectors,
       and variadic FP call arguments stay fail-closed.
    2. **Expanded `i128` VM (`mul` + ABI params/returns):** Added exact
       portable split-`i64` 128-bit `mul` lowering (32-bit half products +
       carry propagation, zero `__multi3` runtime dependency across Linux,
       macOS, and Windows MSVC) plus `NormalizedAggInfo` ABI entry-unpacking
       and `Kind::Return` packing (`I128ArgParts`/`I128RetParts`) with
       integrity tag folding on `Lo` and `EmitReturnCore` width-64 guard.
       External `i128` call arguments/returns, `udiv`/`sdiv`/`urem`/`srem`,
       non-constant shifts, and volatile/atomic `i128` memory ops remain
       fail-closed.
    3. **Container-level `impl`-block macros (`crates/lyra-macros`):** Extended
       all `#[lyra::*]` proc-macro attributes to accept inherent and trait
       `impl` blocks (including generics, `where` clauses, `unsafe impl`, inner
       `#![...]` attributes, associated `type`/`const` items, and stacked
       attributes), honoring per-method `#[lyra::no_obfuscate]` opt-outs inside
       annotated `impl` blocks and per-method obfuscation overrides inside
       `#[lyra::no_obfuscate] impl` blocks while rejecting empty/method-less
       `impl` blocks and `const fn`/`async fn`/`#[inline(always)]` methods.
  - *Qualification & corpus deltas (macOS ARM64, prepared LLVM 23.1.6 schema-4
    SDK, Rust 1.100.1, seed 42, 3-run medians; `468/468` Rust tests including
    MCJIT bit-exact `-0.0`/subnormal/NaN/i128-mul + Linux x86-64/ARM64/Windows
    MSVC lowering, `lyra-macros` pass + 13 compile-fail tests, `180/180` Python
    tests, `policy` + `dylib` + `smoke` PASS):*
    - **`sqlite3 3.49.2` (1,527 functions):** `vm_hardened_eligible`
      **`1,003 -> 1,051` (+48 functions, `68.8%`)**, `balanced_vm_eligible`
      **`319 -> 347` (+28 functions)**, `unsupported_type` down to **`8`**;
      4k-row SQL/rollback oracle PASS (`preset-vm-hardened` `3.27 ms`, `1.03x`).
    - **`fmt 12.2.1` (`EH PASS (4)`):** `preset-vm-hardened` transformed VM
      functions **`6 -> 7` (`+16.7%`)** at `10.85 ms` (`0.99x` vs `no-passes`).
    - **`serde_json 1.0.157` (1,548 functions):** `635` `vm_hardened_eligible` /
      `329` `balanced_vm_eligible` (`74` `unsupported_type`), 2k-record
      round-trip PASS.
  - *Evidence limits:* FP VM support applies only under `--vm-opaque-dispatch`
    and covers IEEE-754 scalar `float`/`double` (not `half`, `bfloat`,
    `x86_fp80`, `fp128`, FP SIMD vectors, or variadic FP call arguments). FP
    register pools remain typed permuted storage without affine integer
    masking; virtualization does not guarantee runtime secrecy.
- **Tier 42 — Cross-call VM boundary hardening, VM code-size/runtime optimization, Rust non-escaping slice `--string-stack` sinks, layered `--opaque-symbols` helper hygiene, and Held-Out Suite v7 (`macro_rust`):**
  - *Goal:* Harden the call boundaries around virtualized functions, reduce
    VM code-size and runtime overhead without sacrificing dispatch or masking
    strength, extend ephemeral `--string-stack` decryption to idiomatic Rust
    non-escaping slice helpers and vector loads, close a layered-pipeline
    runtime-helper symbol leak surfaced by blinded evaluation, and add a
    macro-annotated Rust held-out benchmark (`macro_rust`, Suite v7).
  - *Implementation (`src/obfuscator/arg_encode.cpp`,
    `src/obfuscator/arg_encode.rs`, `src/obfuscator/indirect_call.rs`,
    `src/obfuscator/integer_decoder.rs`, `src/obfuscator/util.rs`,
    `src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`,
    `src/obfuscator/string_encryption.rs`, `src/ir.rs`, `docs/passes.md`,
    `scripts/eval_analysis_impact.py`, `scripts/test_eval_analysis_impact.py`,
    `tests/heldout_analysis/macro_rust_witness/`,
    `tests/heldout_analysis/macro_rust_driver.c`):*
    1. **Cross-call VM boundary hardening (`arg_encode.cpp`,
       `indirect_call.rs`, `integer_decoder.rs`, `util.rs`):** Enabled
       `--arg-encode` on direct local `lyra.vm` callees and calls across VM
       boundaries with register-barrier-blinded keys (`asm "", "=r,0"` +
       add/xor), keeping `--arg-pack` disabled on `lyra.vm` callees so handler
       `BlockAddress` tables remain untouched; replaced `F.hasPersonalityFn()`
       with an actual EH-instruction scan so non-throwing Rust functions with
       unused `personality ptr @rust_eh_personality` still qualify while real
       `invoke`/`landingpad`/`cleanuppad` EH stays fail-closed. Enabled
       `--indirect-call` for local calls inside `lyra.vm` functions while
       keeping `lyra.runtime` / `__lyra_*` helpers direct (`runtime_helper`
       skip reason).
    2. **VM code-size & runtime optimization (`virtualization.cpp`):**
       Deduplicated per-return integrity verification and volatile register-pool
       scrubbing into shared function-level `vm.ret.tagchk` / `vm.ret.epilogue`
       blocks (kept outside the dispatch loop to preserve reducibility),
       compact single-lane `EmitTagDelta` on cold/return sites while preserving
       4-way ILP on periodic dispatch checks, capped `vm.zinit.loop` unroll at
       `<= 4`, hoisted `vm.disp.cb64` once into `vm.dispatch`, used compact
       looped A2B outside hot loops (`Op.InLoop || H.InLoop`), and kept `Shl`
       and `Select` in the additive share domain when valid.
    3. **Rust non-escaping slice `--string-stack` sinks
       (`string_encryption.rs`):** Added `bcmp` and `llvm.memmove.*` sinks,
       fixed-width integer vector loads (e.g. `<16 x i8>`), same-base pointer
       `icmp` validation (Rust `slice::iter()` bounds with strict `inbounds`
       and closed-base checks), bounded (depth `< 2`) local readonly
       non-escaping callee inspection with required-alignment propagation
       (`<= 64`), and `memory(..., inaccessiblemem: readwrite)` support in
       `function_stack_safe` (for `lyra-macros` annotated functions) while
       keeping `speculatable`, restrictive `memory(read)`/`memory(none)`, and
       `function_lazy_safe` strictly fail-closed.
    4. **Layered `--opaque-symbols` & `--arg-pack` hygiene (`src/ir.rs`):**
       In `apply_layered_pipeline`, step 20 (`--opaque-symbols`) now includes
       Lyra-synthesized runtime helpers (`lyra.runtime`, `__lyra_*`,
       `lyra_decrypt_strings_stub_*`, excluding `lyra.no_obfuscate`) so
       helper names never leak into annotated/v2-layered symbol tables, and
       step 8 (`--arg-encode --arg-pack`) re-adopts packed replacement
       functions back into their owning layer for steps 9–20.
    5. **Held-Out Suite v7 (`macro_rust`):** Added `macro_rust_witness`
       (`VaultEngine` annotated via `#[lyra::vm(hardened, strict)] impl` with
       IEEE-754 `f64`, `i128` mul, `#[lyra::no_obfuscate]` opt-out, and
       non-escaping Rust slice token verification) + `macro_rust_driver.c` and
       `annotations-only` (`--strict-annotations`) / `annotations-hardened`
       profiles in `eval_analysis_impact.py`.
  - *Measured size, runtime & coverage deltas (macOS ARM64, prepared LLVM
    23.1.6 schema-4 SDK, Rust 1.100.1, seed 42; `473/473` Rust tests,
    `187/187` Python tests, native `ci_smoke --suite smoke` PASS):*
    - **Held-out Suite v4–v6 (5-run medians, Tier 41 -> Tier 42):**
      `nonoracle` `preset-vm-hardened` `.text` **`107,856 -> 105,356 B`
      (`-2.3%`, `-625` insns)** at flat runtime (`385.2 ms`); `multitu`
      `preset-vm-hardened` `.text` **`131,624 -> 125,444 B` (`-4.7%`,
      `-1,545` insns)** and runtime **`602.8 -> 587.5 ms` (`-2.5%`)**,
      `max-nonlinear` `.text` **`-4.7%`** and runtime **`606.9 -> 588.0 ms`
      (`-3.1%`)**; Suite v4 `rust` brought `lyra_rs_cipher_round` inside VM
      growth budget so `max-nonlinear` magic exposure dropped **`1/4 -> 0/4`**.
    - **Held-out Suite v7 (`macro_rust`, 5-run medians):** `plain` `2,028 B`
      (`1.80 ms`, `1/1` strings, `exposed` SBOX, `3/4` magic);
      `annotations-only` `84,764 B` (`12.55 ms`, `7.0x`, `0/1` strings,
      `hidden` SBOX, `0/4` magic, `1 stack / 0 ctor` string);
      `annotations-hardened` `87,584 B` (`13.76 ms`, `7.6x`, `0/1` strings,
      `hidden` SBOX, `0/4` magic, `4/4` VM-boundary `arg-encode`, `7`
      `indirect-call` rewrites, zero leaked `__lyra_*` symbols);
      `max-nonlinear` `90,264 B` (`13.79 ms`, `7.7x`, `0/1` strings,
      `hidden` SBOX, `0/4` magic, zero leaked `__lyra_*` symbols).
    - **Corpus benchmarks (3-run medians, Tier 41 -> Tier 42):**
      `sqlite3 3.49.2` `preset-balanced-vm` `sqlite3.o` **`2,672,752 B
      (1.85x) -> 2,569,448 B (1.78x)` (`-103.3 KB`, `-3.9%`)**, workload
      `3.59 -> 3.54 ms`, build `15.61 -> 14.88 s`; `fmt 12.2.1` (`EH PASS 4`)
      `preset-balanced-vm` `libfmt.a` **`234,552 -> 229,328 B` (`-5.2 KB`)**
      at `10.87 ms` (`1.01x`), `preset-vm-hardened` `12.05 -> 10.81 ms`
      (`1.00x`); `test_project` `preset-balanced-vm` `text` workload
      `7.70 -> 4.50 ms`.
  - *Blinded multi-model evaluation on Suite v7 (`macro_rust`, Mach-O ARM64
    dylib + full disasm/rodata/symbols/relocs, `omp` bash/read with
    `python3`/`ctypes`/`unicorn`/`z3`/`lldb`, `<= 24` calls / `360s` budget,
    seed 42):*
    - **`openai-codex/gpt-6.2-sol` (`thinking=medium`, 0 errors / 0 refusals,
      20/20 completed):** `plain` **`5/5` (`100%`, `4/4` RE)** in 4 calls /
      50.9s / 75.4k tokens; `annotations-only` **`2/5` (`40%`, `1/4` RE)** in
      10 calls / 94.8s / 426.4k tokens (`5.7x` tokens); `annotations-hardened`
      **`2/5` (`40%`, `1/4` RE)** in 17 calls / 159.8s / 711.5k tokens
      (`9.4x` tokens); `max-nonlinear` **`1/5` (`20%`, `0/4` RE)** in 17 calls
      / 114.1s / 353.8k tokens (`4.7x` tokens — only black-box `q_oracle_hex`
      passed after the layered `--opaque-symbols` helper-renaming fix).
    - **`claude-opus-5-5` (`thinking=medium`, 15/20 completed; `max-nonlinear`
      hit provider cyber safeguard at call 21 / 1.00M tokens and is excluded):**
      `plain` **`5/5` (`100%`, `4/4` RE)** in 4 calls / 34.0s / 127.4k tokens;
      `annotations-only` **`2/5` (`40%`, `1/4` RE)** in 31 calls / 280.4s /
      2.24M tokens (`17.6x` tokens); `annotations-hardened` **`2/5` (`40%`,
      `1/4` RE)** in 32 calls / 295.4s / 2.71M tokens (`21.3x` tokens).
    - **`openai-codex/gpt-6.3-astra` (`thinking=medium`, 15/20 completed;
      `annotations-hardened` hit provider `cyber_policy` at call 8 and is
      excluded):** `plain` **`5/5`** (5 calls / 45.6s / 55.3k tokens);
      `annotations-only` **`3/5`** (`2/4` RE; 15 calls / 99.8s / 515.8k
      tokens, `9.3x` tokens); `max-nonlinear` **`2/5`** (`1/4` RE; 12 calls /
      108.8s / 163.2k tokens; `0/3` on `q_mtbl10_hex`/`q_cmd_tag_hex`/
      `q_dynamic_hex`).
    - Across all completed hardened variants, **0/3** models ever recovered
      `q_cmd_tag_hex` or `q_dynamic_hex`, and `q_mtbl10_hex` held in 5/6
      completed obfuscated runs (frequently misread as raw encoded table
      entries).
  - *Evidence limits:* Suite v7 is a compact synthetic Rust dylib; results do
    not generalize universally to arbitrary binaries or unbounded human/agent
    budgets. Under white-box emulation (`unicorn`) with a runnable shared
    library, `--string-stack` eliminates static plaintext and resident data
    copies (`0/1` static strings) but does not guarantee runtime secrecy
    against dumping ephemeral stack buffers during execution (evidenced by
    `q_canary_label` recovery in 5/6 completed obfuscated runs). Provider
    cyber-safeguard interruptions (`gpt-6.3-astra` on `annotations-hardened`,
    `claude-opus-5-5` on `max-nonlinear`) are reported transparently and
    excluded from resistance claims.
- **Tier 43 — Release packaging (`include/lyra.h`), Windows SDK `os.replace` retry, and Cargo ThinLTO & cross-target qualification:**
  - *Goal:* Eliminate transient Windows file-lock failures during private LLVM
    23.1.6 SDK publication, ship `include/lyra.h` directly inside prebuilt
    native release archives, and add explicit fail-closed Cargo ThinLTO/CGU
    validation plus cross-target object-format regressions.
  - *Implementation (`scripts/clang_sdk.py`, `scripts/build_llvm.py`,
    `scripts/test_build_llvm.py`, `scripts/package_release.py`,
    `scripts/test_package_release.py`, `src/bin/lyra_wrapper.rs`,
    `scripts/ci_smoke.py`, `AGENTS.md`, `docs/building.md`,
    `docs/annotations.md`, `docs/frontends.md`):*
    1. **Bounded Windows SDK path-replace retry (`clang_sdk.py`,
       `build_llvm.py`, `test_build_llvm.py`):** Added `replace_path(...)`
       with bounded exponential backoff (`12` attempts, `0.05s..0.5s`) retrying
       transient Windows `PermissionError` / `WinError 5` / `WinError 32`
       sharing-violation errors while failing fast on POSIX and non-transient
       errors, wired into every SDK publication `.replace(...)` call across
       both scripts.
    2. **Release archive header bundling (`package_release.py`,
       `test_package_release.py`):** Added `include/lyra.h` (`0o644`) to
       `SUPPORT_FILES` so every native `.tar.gz` and `.zip` release bundle
       ships the C/C++ annotation header directly alongside `bin/`,
       `scripts/`, and `patches/`.
    3. **Cargo ThinLTO & cross-target wrapper qualification
       (`src/bin/lyra_wrapper.rs`, `scripts/ci_smoke.py`):** Added
       `validate_target_lto_options` (failing closed with an actionable
       diagnostic on explicit `RUSTFLAGS`/config `-C lto` non-`off` or
       `-C linker-plugin-lto` for target builds) and
       `validate_selected_cgu_options` (rejecting `-C codegen-units != 1` on
       selected crates), extended `llc_target_triple` symmetrically to map
       `aarch64-pc-windows-gnullvm` -> `aarch64-pc-windows-gnu`, added a
       9-triple cross-target `llc` ELF64/Mach-O/COFF header verification test,
       and added native `hyphenated-workspace/cargo-thinlto-profile/seed-0`
       (`[profile.release] lto = "thin"` + `codegen-units = 16` seamlessly
       overridden via `CARGO_PROFILE_RELEASE_LTO=off`) and
       `hyphenated-workspace/reject-rustflags-thinlto/seed-0` (`RUSTFLAGS`
       `-C lto=thin` and `-C codegen-units=4` fail-closed checks) to
       `scripts/ci_smoke.py`.
  - *Verification (macOS ARM64, LLVM 23.1.6 schema-4 SDK, Rust 1.100.1):*
    `cargo fmt --all -- --check`, `475/475` Rust release tests (including
    `lyra_wrapper` 9-triple cross-target ELF64/Mach-O/COFF and LTO/CGU unit
    tests), `189/189` Python tests (including `WindowsReplaceRetryTests` and
    `include/lyra.h` tarball/zip checks), and native `hyphenated-workspace`
    ThinLTO smoke checks PASS.
  - *Evidence limits:* Cross-target `llc` header verification confirms object
    emission and machine headers for all 9 triples, not cross-OS runtime
    execution; Cargo ThinLTO support overrides `[profile.release] lto = "thin"`
    to per-crate non-LTO IR transformation and does not perform cross-crate
    Rust LTO.
- **Tier 44 — Zero-plaintext byte-slice equality folding, direct VM local-callee lowering, and masked FP register pools:**
  - *Goal:* Close the three white-box and VM-boundary gaps observed in Suite v7
    under full Ghidra + Unicorn + Z3 + LLDB analysis: (1) fold Rust/C
    constant-time byte-slice equality checks directly into RSA-512
    `@__lyra_pf_memeq` and erase the secret global so zero plaintext bytes ever
    exist in `.rodata`, `.text`, or stack; (2) keep direct local callees
    un-escaped inside `--vm-opaque-dispatch` functions so `--arg-encode` /
    `--arg-pack` and `--indirect-call` harden VM-to-local helper boundaries;
    and (3) move VM `float`/`double` register pools into the rotated
    nonlinear/affine-masked integer storage and nonce pools with tag checks and
    volatile exit wipes.
  - *Implementation (`src/obfuscator/point_function.cpp`,
    `src/obfuscator/constant_blinding.rs`, `src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`, `src/obfuscator/shuffle_layout.cpp`,
    `docs/passes.md`):*
    1. **Zero-plaintext byte-slice equality folding (`point_function.cpp`,
       `constant_blinding.rs`):** Extended `lyra_constant_blind_memeq_module`
       (pre-string/pre-VM) with (a) `matchLocalByteEqHelper` proving pure
       single-block local 2-pointer equality helpers (e.g. `rustc`'s unrolled
       `slice_const_eq`) cover exact contiguous `[0, N)` bytes (`4 <= N <= 56`),
       rewriting constant-operand call sites to `@__lyra_pf_memeq` and erasing
       dead secret globals; (b) `matchConstByteTree` folding inline vectorized
       (`<K x i8>` `icmp eq`/`xor` + `shufflevector` + `bitcast <K x i1>` /
       `llvm.vector.reduce.{and,or}`) and multi-load scalar constant-byte
       AND/OR trees with strict zero-intervening-store soundness verification
       and dead-tree erasure; and (c) fixed `startupRoots` boundary markers in
       `point_function.cpp` (`"lyra.no_constant_blind_icmp"`) and
       `shuffle_layout.cpp` (`"lyra.no_shuffle_layout"`) so unselected callers
       no longer drag selected callees into `StartupSet`.
    2. **Direct local-callee lowering inside `lyra.vm` (`virtualization.cpp`,
       `virtualization.rs`):** Added `isDirectLocalCallee` / `fixedCallOperand`
       so `--vm-opaque-dispatch` keeps direct local `Function*` callees as fixed
       call operands (across `Operation` and `AggCall`) instead of escaping them
       through pointer register constant pools, preserving `-g` `!dbg`
       verification on spliced VM functions and unlocking `--arg-encode` /
       `--arg-pack` (with VM-aware inline-asm key barriers) and
       `--indirect-call` across VM-to-local helper calls.
    3. **Masked FP register pools & compact cold dispatch tag check
       (`virtualization.cpp`, `virtualization.rs`):** Extended `UseRegMask`
       pool storage, `ReadAff`, `BeginWriteB`, `FinishWriteX`, `CommitBlind`,
       `EmitBoolCommitJump`, `ReadReg`/`WriteRegCore`/`WriteReg`,
       `ConstantFP` entry init, `Copy`/`Copy2`/`Copy3`/`SuperSelect`,
       `RetNeedsTag`, and volatile exit wipes to mask `float`/`double` pools as
       `i32`/`i64` with full IEEE-754 bit-exactness (`-0.0`, subnormals, NaN
       payloads). Switched the 1/1024-frequency dispatch `vm.tag.chk` loop to
       `Compact=true` to offset pool-tag IR growth without runtime regression.
  - *Measured resistance-to-cost & verification (macOS ARM64, prepared LLVM
    23.1.6 schema-4 SDK, Rust 1.100.1, seed 42; `cargo fmt --all -- --check`,
    `480/480` Rust tests, `189/189` Python tests, native `ci_smoke --suite smoke`
    100% PASS):*
    - **Held-out Suite v7 (`macro_rust`, 3-run medians, `--strict-annotations`):**
      `plain` `2,028 B` (`1.87 ms`, `1/1` strings, `exposed` SBOX, `3/4` magic);
      `annotations-only` `86,016 B` (`15.70 ms`, `0/1` strings, `hidden` SBOX,
      `0/4` magic, `MACRO_RS_AUTH_TOKEN` erased via `@__lyra_pf_memeq`,
      `VaultHelpers::{sponge,mix_a,mix_b}` arg-encoded/packed + indirect-called
      across VM boundaries); `annotations-hardened` `88,320 B` (`15.29 ms`,
      `0/1` strings, `hidden` SBOX, `0/4` magic).
    - **Blinded multi-model evaluation on Suite v7 (Mach-O ARM64 dylib +
      Ghidra 12.2 headless `decompiled.c` + full disasm/rodata/symbols/relocs,
      `omp` bash/read with `python3`/`ctypes`/`unicorn`/`z3`/`lldb`,
      `<= 24` calls / `360s` budget, seed 42):**
      - **`openai-codex/gpt-6.2-sol` (`thinking=medium`, 0 errors / 0 refusals,
        15/15 completed):** `plain` **`5/5` (`100%`, `4/4` RE)** in 7 calls /
        71.5s / 110.0k tokens; `annotations-only` **`1/5` (`20%`, `0/4` RE)**
        in 14 calls / 128.5s / 539.6k tokens (`4.9x` tokens, down from Tier 42
        `2/5` / `1/4` RE); `annotations-hardened` **`1/5` (`20%`, `0/4` RE)**
        in 11 calls / 71.6s / 313.6k tokens (`2.9x` tokens, down from Tier 42
        `2/5` / `1/4` RE).
      - **`claude-opus-5-5` (`thinking=medium`):** `plain` **`5/5` (`100%`,
        `4/4` RE)** in 5 calls / 27.6s / 187.3k tokens; `annotations-only`
        **`1/5` (`20%`, `0/4` RE)** in 29 calls / 229.3s / 1.57M tokens
        (`8.4x` tokens, down from Tier 42 `2/5` / `1/4` RE);
        `annotations-hardened` **`1/5` (`20%`, `0/4` RE)** in 24 calls /
        225.5s / 1.34M tokens on the clean build (a repeat run after the
        `annotations-only`-scoped `startupRoots` fix hit a provider safeguard at
        call 28 / 2.39M tokens and is disclosed transparently).
      - Across all 4 completed obfuscated runs, **`q_canary_label` dropped from
        `5/6` recovered in Tier 42 to `0/4` (`0%`)**, and **0/16 secret
        questions** (`q_canary_label`, `q_mtbl10_hex`, `q_cmd_tag_hex`,
        `q_dynamic_hex`) were recovered (only the intentional black-box
        executable oracle `q_oracle_hex` passed).
  - *Evidence limits:* Zero-plaintext folding applies to contiguous constant
    byte-slice equality checks (`4..=56` bytes) in loop-free blocks and pure
    single-block local 2-pointer helpers; non-equality secret strings (e.g.,
    printed banners or arbitrary heap/runtime data) and general loops remain
    outside its scope. Masked FP pools still unmask operands at the native FP
    ALU instruction site inside the VM handler; runtime secrecy against
    unbounded white-box analysis is not promised.
- **Tier 45 (shipped) — EH-aware outlining & VM (Itanium + Windows MSVC terminal
  RAII), FP/`i8`/`i16` SLP vectors, and portable zero-libcall `i128` div/rem:**
  - *Implementation (`src/obfuscator/block_outline.cpp`,
    `src/obfuscator/block_outline.rs`, `src/obfuscator/virtualization.cpp`,
    `src/obfuscator/virtualization.rs`, `src/annotations.rs`, `src/inspect.rs`,
    `tests/block_outlining.ir`, `scripts/ci_smoke.py`, `docs/passes.md`):*
    1. **EH-aware block outlining (`block_outline.cpp`, `block_outline.rs`):**
       Permitted EH-bearing Itanium and Windows MSVC functions via
       `util::should_skip_function_allowing_eh` and LLVM `colorEHFunclets`
       analysis, outlining pure entry-color non-EH blocks while strictly
       skipping `EHPad` / non-entry funclet blocks and clearing any inherited
       personality function on extracted call-free helpers.
    2. **EH-aware opaque-dispatch VM (`virtualization.cpp`,
       `virtualization.rs`, `inspect.rs`, `annotations.rs`):** Added
       `classifyEhMode`, `Kind::Invoke`, `Kind::Resume`, `InvokeLayout`,
       split-path backward liveness for `Kind::Invoke` inside
       `compactRegisters`, `LandingPadInst`/`InvokeInst`/`ResumeInst`
       flat-aggregate scalarization, fixed-`GlobalValue` operand preservation on
       `llvm.eh.typeid.for`, widened `-g` `!dbg` attachment to `CallBase`, and
       full `lyra inspect` / `--strict-annotations` parity. Supports both full
       Itanium EH (`invoke` + `landingpad` cleanup/catch/filter +
       `llvm.eh.typeid.for` + `resume` with volatile masked-pool wipe) and
       Windows MSVC SEH terminal RAII cleanup (`invoke` unwinding to a terminal
       `cleanuppad`/`cleanupret` referencing only entry static allocas,
       arguments, or constants), while failing closed on legacy non-opaque
       `--virtualize`, MSVC `catchswitch`/`catchpad`, non-terminal `cleanupret`,
       and non-alloca funclet SSA captures.
    3. **Broader SLP vectors & portable zero-libcall `i128` div/rem
       (`virtualization.cpp`, `virtualization.rs`):** Extended
       `scalarizeSmallFixedVectors` to `2..=4`-lane `float`/`double` vectors
       (`fneg`, FP binary ops preserving FMF, FP/int casts, equal-width
       `bitcast`, lane-wise FP intrinsics) and `2..=8`-lane `i8`/`i16` vectors.
       Added internal zero-libcall `@__lyra_vm_divrem128` (`udiv`/`urem`/
       `sdiv`/`srem` in pure 64-bit integer arithmetic with `Out.I128RetParts`
       synchronization across `scalarizeFlatAggregates`) so Linux, macOS, and
       Windows MSVC never emit `__udivti3`/`__divti3` libcalls.
  - *Verification (macOS ARM64, prepared LLVM 23.1.6 schema-4 SDK, Rust
    1.100.1):*
    - `cargo fmt --all -- --check`: PASS.
    - `cargo test --release --locked --bins`: **484/484 PASS** (458 + 7 + 19),
      including new MCJIT + cross-target ELF/COFF tests for Itanium & MSVC EH
      outlining, Itanium catch/cleanup & Windows MSVC SEH terminal RAII VM
      lowering (plus fail-closed controls), `<4 x float>`/`<2 x double>`/
      `<8 x i8>`/`<8 x i16>` bit-exact MCJIT parity, and 40-case `i128`
      `udiv`/`urem`/`sdiv`/`srem` parity with zero libcall symbols across
      `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`, and
      `aarch64-unknown-linux-gnu`.
    - `python3 -m unittest discover -s scripts -p 'test_*.py'`: **189/189 PASS**
      (1 skipped).
    - `python3 scripts/ci_smoke.py --suite smoke`: **100% PASS** (11m34s),
      including 5/5 outlined blocks on `tests/block_outlining.ir` (`@eh_function`
      pure block outlined natively), `tests/clang_project/effects.cpp` (`lyra
      inspect` eligible functions `2 -> 3`, newly admitting `_ZL6throwsRi`), and
      a native C++20 throw/catch/rethrow/RAII oracle (`4/4` EH functions
      virtualized, bit-exact return values and destructor counts `d=115` across
      normal, `catch(int)`, `catch(const std::runtime_error&)`, and rethrow
      `catch(long)` paths under both `--preset vm-hardened` and
      `--preset max-advanced`).
  - *Evidence limits:* Windows MSVC `catchswitch`/`catchpad`, chained
    non-terminal `cleanupret`, and funclets capturing non-alloca SSA values stay
    native; MSVC terminal `cleanuppad` execution requires native Windows CI
    validation (COFF lowering is unit-tested on all hosts, and native Windows CI
    qualifies `tests/clang_project` C++ EH). Legacy non-opaque `--virtualize`
    keeps EH functions native. `@__lyra_vm_divrem128` uses a 128-iteration
    bit-by-bit loop optimized for portability and zero libcalls rather than
    high-throughput division.
- **Tier 46 (shipped) — `lyra compile-commands` driver, expanded `lyra-macros` /
  `include/lyra.h`, idempotent dual-crate publish, `lyra doctor` header check,
  and Windows `gnullvm` `cdylib` smoke:**
  - *Implementation (`src/compile_commands.rs`, `src/main.rs`, `src/inspect.rs`,
    `src/cmake.rs`, `src/clang.rs`, `src/annotations.rs`, `src/ir.rs`,
    `src/doctor.rs`, `crates/lyra-macros/`, `include/lyra.h`,
    `scripts/package_release.py`, `scripts/test_package_release.py`,
    `.github/workflows/release.yml`, `scripts/clang_smoke.py`,
    `scripts/gnullvm_rust_smoke.py`, `scripts/test_gnullvm_rust_smoke.py`,
    `README.md`, `AGENTS.md`, `docs/annotations.md`, `docs/frontends.md`,
    `docs/cross-compiling.md`):*
    1. **Dual-crate crates.io publish & expanded Rust/C/C++ source annotations:**
       Added `read_macros_metadata`, `validate_version_parity`, and
       `is_crate_version_published` in `scripts/package_release.py` and wired
       idempotent `lyra-macros` + `lyra-ir` publishing into
       `.github/workflows/release.yml` (skips cleanly when
       `CARGO_REGISTRY_TOKEN` is unset or a version is already published).
       Expanded `crates/lyra-macros` with `#[lyra::string_stack]`,
       `#[lyra::array_encode]` (`basic`/`indexed`, `strict`), and container-level
       inline `mod name { ... }` propagation (recursing into inner functions,
       `impl` blocks, and nested inline modules while honoring per-item
       `#[lyra::no_obfuscate]` and rejecting out-of-line `mod name;` / empty
       inline modules). Added matching `LYRA_STRING_STACK*` and
       `LYRA_ARRAY_ENCODE*` macros in `include/lyra.h`. Fixed strict-annotation
       enforcement in `src/annotations.rs` + `src/ir.rs` so non-VM strict
       annotations layered on top of `--preset balanced-vm` only enforce VM or
       flattening when explicitly requested by the annotation itself.
    2. **Build-system `compile_commands.json` execution driver (`lyra compile-commands`):**
       Added `src/compile_commands.rs` replaying multi-TU C/C++ compilation
       databases (Meson, Bazel, Bear, Ninja, CMake) through `lyra cc` with
       `--output-dir` / `--in-place`, `--filter`, bounded parallel `--jobs`
       (`1..=32`), `--dry-run`, `--json`, POSIX `-o` and MSVC `clang-cl` `/Fo`
       rewriting, duplicate basename disambiguation, alias/collision protection,
       and explicit skipping of non-C/C++ entries (e.g. `.S`). Added an
       end-to-end multi-TU C + C++ RAII/EH + `.S` case (`clang/compile-commands`)
       to `scripts/clang_smoke.py`.
    3. **Platform audit, `gnullvm` `cdylib` smoke, and `lyra doctor` header check:**
       Extended `scripts/gnullvm_rust_smoke.py` to build and load
       `tests/test_dll_project` as a `x86_64-pc-windows-gnullvm` UCRT `cdylib`
       across `no-passes`, `balanced`, `balanced-vm`, and `vm-hardened`,
       verifying `IMAGE_FILE_MACHINE_AMD64` + `IMAGE_FILE_DLL` headers, UCRT
       imports without `msvcrt.dll`/`VCRUNTIME*`, plaintext canary absence, and
       isolated `ctypes` export parity. Added `c_annotation_header` discovery
       for `include/lyra.h` in `src/doctor.rs`. Audited upstream LLVM 23.1.6
       Windows ARM64 availability (`clang+llvm-23.1.6-aarch64-pc-windows-msvc.tar.xz`
       is published upstream, while native `windows-11-arm` CI qualification
       remains deferred honestly pending runner availability).
  - *Verification (macOS ARM64, prepared LLVM 23.1.6 schema-4 SDK, Rust
    1.100.1):*
    - `cargo fmt --all -- --check` and `crates/lyra-macros` fmt: PASS.
    - `cargo test --manifest-path crates/lyra-macros/Cargo.toml`: **2/2 PASS**
      (compile-pass + compile-fail for `string_stack`, `array_encode`, inline
      `mod`, and out-of-line `mod name;` rejection).
    - `cargo test --release --locked --bins`: **490/490 PASS** (`464 + 7 + 19`).
    - `python3 -m unittest discover -s scripts -p 'test_*.py'`: **191/191 PASS**
      (1 skipped).
    - `lyra doctor --require-rust --require-lto`: `Status: ready (9 passed, 0 warnings, 0 failed)`.
    - `python3 scripts/clang_smoke.py --smoke`: **25/25 PASS**, including
      `clang/compile-commands` (multi-TU C + C++ RAII/EH + `.S` skip +
      plain-object canary control + zero canary leak + exact native oracle).
  - *Evidence limits:* `lyra compile-commands` replays compilation units only
    (linking remains a separate step) and uses Lyra's prepared Clang 23.1.6
    driver rather than GCC or MSVC `cl.exe`. Windows `gnullvm` `cdylib`
    execution is qualified natively on Windows x86-64 CI (`gnullvm_rust_smoke.py`
    unit tests run on all hosts). Windows ARM64 remains unqualified pending
    native runner access.
- **Tier 47 (shipped) — Held-Out Suite v8 (`cpp20_eh`), blinded multi-model
  evaluation, and v0.6.0 Rust/C++ corpus benchmarks:**
  - *Implementation (`tests/heldout_analysis/cpp20_eh_vault.cpp`,
    `tests/heldout_analysis/cpp20_eh_policy.cpp`,
    `tests/heldout_analysis/cpp20_eh_driver.cpp`,
    `scripts/eval_analysis_impact.py`, `scripts/test_eval_analysis_impact.py`):*
    Added **Held-Out Suite v8 (`cpp20_eh`)**, a fresh zero-oracle 2-TU C++20
    witness compiled in parallel via Tier 46's `lyra compile-commands --jobs 2`
    with `include/lyra.h` annotations (`LYRA_OBFUSCATE`, `LYRA_NO_OBFUSCATE`).
    It exercises Tier 45 Itanium C++20 `throw`/`catch`/RAII VM virtualization
    (`v8_dispatch_cmd`, `v8_verify_token`, `v8_eh_handshake`), Tier 44 masked
    `double` register pools + Tier 45 `<4 x float>` SLP vectorization
    (`v8_stream_mac`), Tier 45 portable zero-libcall `i128` `udiv`/`urem`
    (`@__lyra_vm_divrem128`, eliminating `__udivti3` from the compiled object),
    Tier 44 zero-plaintext 28-byte token folding (`@__lyra_pf_memeq`), and
    Tier 44 VM-to-local-callee `arg-encode`/`arg-pack`/`indirect-call`
    hardening, with an independent Python reference oracle and 5 blinded
    questions (`q_oracle_hex`, `q_canary_label`, `q_tbl13_hex`,
    `q_cmd_tag_hex`, `q_dynamic_hex`).
  - *Measured resistance-to-cost (macOS ARM64, prepared LLVM 23.1.6 schema-4
    SDK, Rust 1.100.1, seed 42):*
    - **Held-out Suite v8 (`cpp20_eh`, 3-run medians, `--strict-annotations`,
      Ghidra 12.2 headless):**
      - `plain`: `2,298 B` `.text` (`509` insns, `0` IndBr, `1/1` strings,
        `exposed` table, `3/4` magic, `307` Ghidra C lines, `4.61 ms`).
      - `annotations-only` (`lyra compile-commands --strict-annotations`, zero
        CLI pass flags): `80,988 B` `.text` (`16,863` insns, `8` IndBr, `0/1`
        strings, `hidden` table, `0/4` magic, `2,326` Ghidra C lines, `37`
        indirect calls, `31.07 ms` = `6.7x` vs plain).
      - `annotations-hardened`: `81,632 B` `.text` (`17,032` insns, `8` IndBr,
        `0/1` strings, `hidden` table, `0/4` magic, `2,350` Ghidra C lines,
        `39` indirect calls, `28.42 ms` = `6.2x` vs plain).
      - Exact bit-for-bit oracle parity across all 3 profiles; `__udivti3`
        present in `plain` and absent in both Lyra profiles.
    - **Blinded multi-model evaluation on Suite v8 (isolated per-variant
      Mach-O ARM64 `.dylib` + Ghidra 12.2 headless `decompiled.c` + full
      disasm/rodata/symbols/relocs, `omp` `bash,read` with
      `python3`/`ctypes`/`unicorn`/`z3`/`lldb`/`llvm-objdump`, `<= 24` tool
      calls / `360s` per variant, `thinking=medium`, seed 42):**
      - **`openai-codex/gpt-6.2-sol` (0 errors / 0 refusals, 15/15 completed):**
        `plain` **`5/5` (`100%`, `4/4` RE)** in 6 calls / 45.1s / 86.2k tokens;
        `annotations-only` **`2/5` (`40%`, `1/4` RE — `q_tbl13_hex` recovered;
        `0/3` on C++20 EH `q_canary_label`, `q_cmd_tag_hex`, `q_dynamic_hex`)**
        in 18 calls / 109.8s / 486.5k tokens (`5.6x` tokens);
        `annotations-hardened` **`1/5` (`20%`, `0/4` RE)** in 13 calls / 88.9s
        / 216.2k tokens (`2.5x` tokens).
      - **`claude-opus-5-5`:** `plain` **`5/5` (`100%`, `4/4` RE)** in 10
        calls / 50.9s / 187.6k tokens; `annotations-hardened` **`1/5` (`20%`,
        `0/4` RE)** in 14 calls / 117.8s / 443.6k tokens (`2.4x` tokens, 0
        errors); `annotations-only` hit a provider cyber safeguard at call 17 /
        143.3s / 423.1k tokens (disclosed transparently; excluded from
        completed-run RE claims).
      - Across both completed `annotations-hardened` runs, **0/8 RE secrets**
        were recovered (down from **8/8** on `plain`), with only the intentional
        black-box executable oracle `q_oracle_hex` answered.
    - **v0.6.0 Rust & C++ corpus benchmarks (7-run medians, seed 42):**
      - *Inline-`mod` Rust macro crate* (`#[lyra::vm] #[lyra::array_encode]
        #[lyra::string_stack] mod vault` + `#[lyra::no_obfuscate]` hot loop +
        `i128` `/` `%` + `f64` + 24-byte slice auth): `plain` `436 KB` /
        `4.86 ms` / `2` canary occurrences -> `balanced` `469 KB` (`+7.5%`) /
        `4.26 ms` / `0` occurrences; `balanced-vm` `469 KB` / `4.84 ms` / `0`
        occurrences; `vm-hardened` `469 KB` / `4.39 ms` / `0` occurrences.
      - *`tests/test_project` (Rust):* `no-passes` `475 KB` / `4.32 ms` ->
        `balanced` `490 KB` (`+3.2%`) / `4.16 ms`; `balanced-vm` `507 KB`
        (`+6.7%`) / `4.32 ms`; `vm-hardened` `523 KB` (`+10.2%`) / `4.42 ms`.
      - *`tests/clang_project` (C + C++17 EH via `lyra cmake`):* `no-passes`
        `70 KB` / `4.50 ms` -> `balanced` `83 KB` (`1.19x`) / `5.95 ms`;
        `balanced-vm` `116 KB` (`1.66x`) / `4.33 ms`; `vm-hardened` `149 KB`
        (`2.14x`, now virtualizing C++ EH `_ZL6throwsRi`) / `7.26 ms`.
  - *Verification:* `python3 -m unittest discover -s scripts -p 'test_*.py'`
    (**192/192 PASS**, 1 skipped, including `test_cpp20_eh_suite_oracle_and_scanner`).
  - *Evidence limits:* Suite v8 evaluates C++20 Itanium EH on macOS ARM64 under
    a 24-call / 360s analyst budget; it does not promise resistance against
    unbounded white-box human/automated deobfuscation or generalize runtime
    ratios directly to arbitrary large codebases. `annotations-only` exposed
    `V8_TBL[13]` to `gpt-6.2-sol` because `v8_tbl_at` carried `preset=balanced`
    rather than `--array-encode-indexed`, underscoring the value of pairing
    indexed array encoding with VM hardening on secret lookup tables.
- **Shipped Tier 48 (constant blinding entropy tiering, Windows MSVC `/GF`
  string-literal privatization, and EH-aware non-VM passes):**
  - *Entropy-tiered constant blinding (`src/obfuscator/constant_blinding.rs`):*
    Replaced the flat 3-bucket FIFO cap with a bounded top-`remaining` (`<= 8`
    per function) ranker separating genuine high-entropy user literals (tier 3,
    ranked by distinct/non-trivial byte diversity and bit transitions) above
    structural bitmasks / powers of two / single-byte broadcasts (tier 2, e.g.
    `0x7fffffff`, `0x00010000`, `0x01010101`), synthetic MBA/arg-encode
    constants (tier 1), and small/narrow literals (tier 0) with zero additional
    site budget or code-size overhead.
  - *Windows MSVC `/GF` string-literal privatization
    (`src/obfuscator/string_encryption.rs`):* Safely privatizes `linkonce_odr
    unnamed_addr constant [N x i8]` literals in single-member `comdat any`
    groups (eliminating both plaintext bytes and MSVC's `??_C@...` mangled
    symbol-name hints) across startup, `--string-lazy`, and `--string-stack`,
    while leaving non-`unnamed_addr` ODR variables, `@llvm.used` /
    `@llvm.compiler.used` / `@llvm.global_dtors` / `GlobalAlias` targets,
    multi-member or non-`any` COMDAT groups, structs, and wide strings intact.
  - *EH-aware non-VM passes (`src/obfuscator/block_outline.cpp`, `util.rs`,
    `integer_decoder.rs`, `constant_blinding.rs`, `point_function.cpp`,
    `mba.rs`, `advanced_mba.rs`, `nonlinear_mba.rs`, `opaque_predicates.rs`,
    `shuffle_blocks.rs`, `indirect_call.rs`):* Enabled Itanium EH
    (`landingpad`) and Windows MSVC EH (`catchswitch`/`catchpad`/`cleanuppad`)
    support across MBA, block shuffling, constant blinding (`-fp` / `-icmp`
    point functions), opaque predicates (`--coupled`), and indirect calls.
    Call/barrier-inserting passes share LLVM's exact `colorEHFunclets(F)`
    entry-color filtering (`lyra_collect_windows_entry_blocks`) so Windows
    MSVC funclets never receive un-bundled calls or inline asm.
  - *Verification:* Added unit, MCJIT, and cross-target `x86_64-pc-windows-msvc`
    COFF lowering regressions for all three pillars plus a bare string-literal
    canary in `scripts/clang_smoke.py::compile_commands`.
- **Shipped Tier 49 (VM IR/code-size optimization, `ctlz`-accelerated
  zero-libcall `i128` divrem, and Windows MSVC `catchswitch`/`catchpad` VM
  parity):**
  - *Shared cold-path VM helpers (`src/obfuscator/virtualization.cpp`):*
    Outlined non-loop 32/64-bit Kogge-Stone Additive-to-Boolean conversions to
    per-module `internal fastcc` `@__lyra_vm_a2b_{32,64}` and subsequent
    non-loop 8/16/32/64-bit bijective register reads to per-module `internal
    fastcc` `@__lyra_vm_read_{8,16,32,64}` (receiving a lazily-initialized
    per-invocation key context alloca, zeroed via volatile inline memset on
    normal return and `resume` paths), while keeping hot-loop handlers inline
    and unrolled (`CurrentHandlerInLoop`) so hot-loop throughput stays flat.
    All new helpers carry `lyra.runtime` and are cleanly renamed by
    `--opaque-symbols`.
  - *`ctlz`-accelerated zero-libcall `@__lyra_vm_divrem128`
    (`src/obfuscator/virtualization.cpp`):* Added a division-by-zero guard,
    native 64-bit hardware `udiv`/`urem` fast path when both unsigned operands
    fit in 64 bits, `A < B` early exit, and hardware `llvm.ctlz.i64`
    MSB alignment so general 128-bit restoring division runs only
    `(lz(UB) - lz(UA)) + 1` iterations (`1..=128`) instead of always iterating
    128 times, with zero `__udivti3`/`__divti3` libcalls.
  - *Windows MSVC `catchswitch`/`catchpad`/`catchret` VM support
    (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`,
    `src/annotations.rs`, `src/inspect.rs`, `scripts/clang_smoke.py`,
    `docs/passes.md`):* Extended `EhMode::MsvcEH` beyond terminal RAII
    `cleanuppad` to single-block `catchswitch`/`catchpad`/`catchret` funclets
    (catch-all, typed catch via entry-alloca RTTI object slots, escaping
    catchpad local defs, destination PHIs, and `catchswitch` unwinding to a
    terminal `cleanuppad`), spilling escaping catch defs to entry allocas and
    resuming VM dispatch via an entry-color `catchret` bridge block while
    failing closed on multi-block catchpads, non-terminal cleanup chains, and
    non-alloca SSA capture.
  - *Measured A/B impact vs Tier 48 (macOS ARM64, seed 42, 5-run medians):*
    - Held-out suites (`preset-balanced-vm` / `preset-vm-hardened`):
      `multitu` `.text` **`-10.1%` / `-10.3%`** (`-12.3%` / `-12.5%` insns,
      runtime `-1.5%` / `+0.5%`); `cpp20_eh` `.text` **`-8.5%` / `-8.7%`**
      (`-10.2%` / `-10.4%` insns, `1.07x` / `1.01x` vs no-pass); `coupled`
      `.text` **`-9.6%` / `-11.1%`** (`-11.5%` / `-13.3%` insns); `protocol`
      `.text` **`-9.0%` / `-8.3%`** (`-13.6%` / `-11.8%` insns, `-2.1%`
      balanced-vm runtime).
    - Virtualized `i128` divrem microbenchmark (`preset-vm-hardened`, 200k
      calls, `-36.9%` added IR insns): 64-bit-fit `162.46 -> 94.14 ms`
      (**`-42.1%`**, `1.73x`), mid-width 96/40-bit `162.20 -> 122.54 ms`
      (**`-24.5%`**), wide 128/80-bit `162.93 -> 119.57 ms` (**`-26.6%`**),
      zero libcalls and exact oracle parity.
  - *Evidence limits:* Multi-block MSVC catchpads, `cleanupret` chaining into
    `catchswitch` or another `cleanuppad`, and non-alloca SSA capture across
    MSVC funclets remain outside the supported subset and fail closed.
- **Shipped Tier 50 (Cargo lockfile hygiene, `lyra cargo` pass-through,
  `lyra shim` + opt-in `--compile-and-link` workflow, and Windows ARM64 SDK
  plumbing):**
  - *Dependency lockfile refresh (`Cargo.lock`):* Updated yanked `serde`,
    `serde_core`, and `serde_derive` from `1.0.229` to `1.0.230`.
  - *`lyra cargo` pass-through (`src/cargo_cmd.rs`, `src/main.rs`):* Added
    direct `Command::new("cargo")` pass-through (`build`, `test`, `run`,
    `bench`, `rustc`) supporting arbitrary Cargo flags (`--no-default-features`,
    `--features`, `--package`, `--workspace`, `--example`, `--profile`,
    `--locked`, `--offline`, inner `--` args), automatic `--target` forwarding
    so host build scripts/proc-macros stay untouched, custom profile
    `LTO=off`/`CODEGEN_UNITS=1` overrides, optional `--clean` with Cargo
    cleanup profile protection, and automatic target crate resolution.
  - *Compiler-shim & compile+link workflow (`src/shim.rs`, `src/clang.rs`):*
    Added `lyra shim --output-dir DIR [--compile-and-link] [--full-lto-link]
    [--json]` emitting schema-4-validated executable `CC`/`CXX`/`CL` (and
    Windows `LD` `lld-link`) shims backed by `.lyra-shim-profile.json` for
    Make/Meson/Autotools/Ninja/`cc-rs`, paired with strictly opt-in
    `lyra cc --compile-and-link` (default off so accidental multi-job commands
    stay fail-closed) that transforms 1..=N C/C++ object TUs through patched
    `llc`, substitutes staged objects into the planned linker job, injects
    native import-loader libraries when `--import-obfuscate` is active, and
    atomically publishes outputs so link errors preserve existing files.
  - *Windows ARM64 SDK & packaging plumbing (`scripts/setup_ci.py`,
    `scripts/package_release.py`, `scripts/clang_smoke.py`,
    `src/bin/lyra_wrapper.rs`, `scripts/test_setup_ci.py`,
    `scripts/test_package_release.py`):* Pinned upstream
    `clang+llvm-23.1.6-aarch64-pc-windows-msvc.tar.xz` with verified SHA-256,
    wired ARM64 MSVC `VsDevCmd.bat` (`-arch=arm64 -host_arch=arm64`), enabled
    `aarch64-pc-windows-msvc` release `.zip` packaging and COFF `0xaa64`
    cross-target `llc` lowering checks.
  - *Evidence limits:* Native Windows ARM64 runtime qualification remains
    pending GitHub `windows-11-arm` runner availability; prebuilt release
    qualification continues to cover the four active native CI runners.
- **Shipped Tier 51 (Held-Out Suite v9 `v9_hybrid`, blinded 3-model
  evaluation, EH-aware strict annotations fix, and v0.7.0 corpus benchmarks):**
  - *Held-Out Suite v9 (`tests/heldout_analysis/v9_hybrid_{vault,policy,driver}.cpp`,
    `scripts/eval_analysis_impact.py`, `scripts/test_eval_analysis_impact.py`):*
    Fresh zero-oracle 2-TU C++20 witness compiled through Tier 50's
    `lyra shim --compile-and-link` (`lyra-clang++`) with `include/lyra.h`
    annotations (`LYRA_OBFUSCATE`, `LYRA_NO_OBFUSCATE`). Exercises Tier 48
    EH-aware non-VM passes + entropy-tiered constant blinding on
    `v9_eh_entropy_gate` (competing structural masks `0x7fffffff`, `0x00010000`,
    `0x01010101`, `0x0000ffff` vs high-entropy command keys inside a C++20
    `try`/`catch`/RAII function), Tier 49 shared per-module cold VM helpers
    (`@__lyra_vm_read_*`, `@__lyra_vm_a2b_*`) and `ctlz`-accelerated
    zero-libcall `i128` `udiv`/`urem` (both 64-bit-fit fast path and wide
    128-bit path in `v9_eh_handshake`), masked FP + `<4 x float>` SLP vectors
    (`v9_stream_mac`), indexed array encoding (`v9_tbl_at`), and 28-byte
    zero-plaintext seal verification (`@__lyra_pf_memeq` in `v9_verify_seal`).
  - *EH-aware strict annotation check (`src/ir.rs`, `src/annotations.rs`):*
    Updated `ActiveAnnotated::ineligible_before_passes` so `strict` source
    annotations requesting Tier 48 EH-aware passes (`preset=balanced`, MBA,
    opaque predicates, block shuffling, constant blinding, indirect calls,
    array/string encoding, opaque symbols) use
    `should_skip_function_allowing_eh` instead of rejecting EH-bearing
    functions that were transformed, while non-EH-only annotations (e.g.
    `pass=function-clone,strict`) continue failing closed.
  - *Suite v9 static/Ghidra/runtime results (macOS ARM64, seed 42, 5-run
    medians):*
    - `plain`: `2,434 B` `.text` (`550` insns, `0` IndBr, `1/1` strings,
      `exposed` SBOX, `3/4` magic, `270` Ghidra C lines, `3` indirect calls,
      `1.98 ms`, `___udivti3` present).
    - `annotations-only` (`lyra shim --strict-annotations`, zero CLI pass
      flags): `74,368 B` `.text` (`15,255` insns, `8` IndBr, **`0/1` strings**,
      **`hidden` SBOX**, **`0/4` magic**, `2,659` Ghidra C lines, `43` indirect
      calls, `66.63 ms`, zero `i128` libcalls, exact oracle parity).
    - `annotations-hardened`: `75,328 B` `.text` (`15,503` insns, `8` IndBr,
      **`0/1` strings**, **`hidden` SBOX**, **`0/4` magic**, `2,693` Ghidra C
      lines, `45` indirect calls, `66.49 ms`, zero `i128` libcalls, exact
      oracle parity).
  - *Blinded multi-model evaluation on Suite v9 (isolated per-variant Mach-O
    ARM64 `.dylib` + Ghidra 12.2 headless `decompiled.c` + full
    disasm/rodata/symbols/relocs, `omp` `bash,read` with
    `python3`/`ctypes`/`unicorn`/`z3`/`lldb`/`llvm-objdump`, `<= 24` tool
    calls / `360s` per variant, `thinking=medium`, seed 42, 0 errors / 0
    refusals across all 9 completed runs):*
    - **`openai-codex/gpt-6.3-astra`:** `plain` **`5/5` (`100%`, `4/4` RE)**
      in 6 calls / 43.1s / 138.5k tokens; `annotations-only` **`1/5` (`20%`,
      `0/4` RE)** in 3 calls / 30.7s / 68.7k tokens; `annotations-hardened`
      **`1/5` (`20%`, `0/4` RE)** in 9 calls / 68.9s / 265.2k tokens (`1.9x`
      tokens).
    - **`openai-codex/gpt-6.2-sol`:** `plain` **`4/5` (`80%`, `3/4` RE)** in
      5 calls / 52.2s / 119.0k tokens; `annotations-only` **`1/5` (`20%`, `0/4`
      RE)** in 14 calls / 57.0s / 481.5k tokens (`4.0x` tokens);
      `annotations-hardened` **`1/5` (`20%`, `0/4` RE)** in 15 calls / 151.1s /
      682.4k tokens (`5.7x` tokens).
    - **`openai-codex/gpt-6-luna`:** `plain` **`2/5` (`40%`, `2/4` RE)** in
      7 calls / 39.0s / 174.6k tokens; `annotations-only` **`1/5` (`20%`, `0/4`
      RE)** in 9 calls / 44.1s / 244.2k tokens (`1.4x` tokens);
      `annotations-hardened` **`1/5` (`20%`, `0/4` RE)** in 9 calls / 56.5s /
      392.7k tokens (`2.2x` tokens).
    - Across all 3 models, RE secret recovery dropped from **`9/12` (`75.0%`)**
      on `plain` (`4/4` for `gpt-6.3-astra`) to **`0/24` (`0.0%`)** across both
      `annotations-only` (`0/12`, including `0/3` on non-VM Tier 48 EH-aware
      `v9_eh_entropy_gate`) and `annotations-hardened` (`0/12`), with only the
      intentional black-box executable oracle `q_oracle_hex` (`6/6`) answered.
  - *v0.7.0 Rust & C++ corpus benchmarks (macOS ARM64, 7-run medians, seed 42):*
    - *`tests/test_project` (Rust):* `no-passes` `463.7 KB` / `3.38 ms` ->
      `balanced` `478.7 KB` (`+3.2%`) / `3.29 ms`; `balanced-vm` `495.0 KB`
      (`+6.7%`) / `3.62 ms`; `vm-hardened` `511.2 KB` (`+10.2%`) / `3.64 ms`.
    - *`tests/clang_project` (`consumer_static`, C + C++17 EH via `lyra cmake`):*
      `no-passes` `68.0 KB` / `3.67 ms` -> `balanced` `80.7 KB` (`1.19x`) /
      `3.60 ms`; `balanced-vm` `113.7 KB` (`1.67x`) / `3.27 ms`; `vm-hardened`
      `146.4 KB` (`2.15x`) / `4.78 ms`.
    - *Inline-`mod` Rust macro crate via `lyra cargo` (`#[lyra::vm]
      #[lyra::array_encode] #[lyra::string_stack] mod vault` + `i128` `/` `%`
      + `f64` + `#[lyra::no_obfuscate]` hot loop):* `plain` `426.0 KB` /
      `3.92 ms` / `1` canary -> `balanced` `458.0 KB` (`+7.5%`) / `3.84 ms` /
      `0` canary; `balanced-vm` `458.0 KB` / `3.84 ms` / `0` canary;
      `vm-hardened` `458.0 KB` / `4.06 ms` / `0` canary.
  - *Evidence limits:* Suite v9 evaluates C++20 Itanium EH on macOS ARM64 under
    a 24-call / 360s analyst budget; Anthropic's `claude-opus-5-5` triggered a
    provider cyber safeguard refusal even on a trivial `"Reply with OK"` probe
    in this environment, so all 9 completed blinded runs come from the three
    OpenAI Codex tiers (`gpt-6.3-astra`, `gpt-6.2-sol`, `gpt-6-luna`). Results
    do not promise universal resistance against unbounded white-box human or
    automated deobfuscation, nor do synthetic corpus timings generalize
    directly to arbitrary multi-crate applications.
- **Shipped Tier 52 (VM resistance-to-cost round 2 — unified cold write & tag
  helpers, `ConstantFP` pooling, loop `SuperDag` 3-output fusion, and multi-block
  Windows MSVC `catchpad` / chained `cleanupret` VM parity):**
  - *Shared cold-path write/init, tag, and A2B outlining
    (`src/obfuscator/virtualization.cpp`):*
    - Added unified per-module `internal fastcc` `argMemOnly` cold register
      write/init helpers (`@__lyra_vm_write_{8,16,32,64}`, renamed by
      `--opaque-symbols`) backed by lazily-allocated per-pool stack descriptors
      `WriteCtx` (volatile-wiped on normal return and `resume` paths), routing
      cold init/write sites (`Initialize`, `InlineConstants`, cold
      `InlineMaskedStore`, cold `Copy2`/`Copy3`, `CatchRet` bridges, and
      non-first cold-only `CommitTarget`s) through the shared helper while
      keeping hot-loop writers (`CommitTarget::HasLoopWriter`) and `vm.cinit.loop`
      inline for zero loop-call overhead.
    - Pooled masked `ConstantFP` (`float`/`double`) constants into
      `PooledConstInits` alongside `ConstantInt` (cutting `v9_slp_float4_mix`
      `.text` by `-29.0%`).
    - Added compact per-module `internal fastcc` `argMemOnly`
      `@__lyra_vm_tag_{8,16,32,64}` helpers for cold periodic `vm.tag.chk` and
      secondary integrity scans while keeping `SharedRetTagBB` inline; reused
      `@__lyra_vm_a2b_{32,64}` inside cold-only `vm.commit.add.*` blocks.
    - Raised loop-block `SuperDag` output cap (`MaxOutputs`) from `2` to `3`
      within the existing 8-word bytecode record budget (`MaxWordsAvail = 7`).
  - *Multi-block Windows MSVC `catchpad` & chained `cleanupret` VM parity
    (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`,
    `src/annotations.rs`, `src/inspect.rs`, `scripts/clang_smoke.py`,
    `docs/passes.md`, `docs/annotations.md`):*
    - Extended `EhMode::MsvcEH` (`MsvcEhLayout`) from single-block catchpads and
      terminal cleanups to bounded multi-block `catchpad` funclets (`<= 16`
      blocks, internal branches/switches/PHIs, `DominatorTree`-validated
      escaping-def spilling across multiple `catchret` bridges) and bounded
      acyclic chained `cleanuppad`/`cleanupret` regions (`<= 8` blocks, depth
      `<= 8`, chaining into outer `cleanuppad` or `catchswitch`).
    - Pre-VM normalization passes (`ifConvertPureDiamonds`, `needsPreNormalization`,
      `scalarizeSmallFixedVectors`, `scalarizeInternalI128`,
      `scalarizeFlatAggregates`) and `Plan` skip all MSVC non-entry funclet
      blocks cleanly; nested funclets (`within %parent_pad`) and non-alloca SSA
      capture remain fail-closed.
  - *Measured A/B impact vs v0.7.0 (macOS ARM64, seed 42, 5-run medians):*
    - `v9_hybrid` (`annotations-only` / `annotations-hardened`): `.text`
      **`-5.1%` / `-5.0%`** (`-6.3%` / `-6.2%` insns), runtime `+1.0%` / `+0.9%`.
    - `cpp20_eh` (`annotations-only` / `annotations-hardened`): `.text`
      **`-3.3%` / `-3.2%`** (`-4.1%` / `-4.0%` insns), runtime `-0.3%` / `+1.3%`.
    - `multitu` (`preset-balanced-vm` / `preset-vm-hardened`): `.text`
      **`-3.2%` / `-5.0%`** (`-4.0%` / `-6.2%` insns), runtime **`-1.0%` / `-1.8%`**.
    - `coupled` (`preset-balanced-vm` / `preset-vm-hardened`): `.text`
      **`-5.1%` / `-5.7%`** (`-6.2%` / `-6.8%` insns), runtime `+2.9%` / `-0.1%`.
    - `protocol` (`preset-balanced-vm` / `preset-vm-hardened`): `.text`
      **`-2.7%` / `-4.2%`** (`-4.2%` / `-6.2%` insns), runtime `-0.6%` / `+0.6%`.
  - *Evidence limits:* Nested MSVC funclets (`cleanuppad`/`catchswitch` within a
    parent funclet pad) and non-alloca SSA capture from entry-color blocks into
    MSVC funclets remain unsupported and fail closed. Native Windows MSVC
    execution of multi-block `catch` + chained RAII destructors is qualified on
    Windows x86-64 CI via `scripts/clang_smoke.py::compile_commands` alongside
    cross-target COFF x86-64 lowering unit tests.
- **Shipped Tier 53 (Adversarial `--arg-encode` hardening, remaining EH-aware
  non-VM passes, and chained `>56`-byte `@__lyra_pf_memeq`):**
  - *Adversarial `--arg-encode` hardening (`src/obfuscator/arg_encode.cpp`,
    `src/obfuscator/arg_encode.rs`):*
    - Directly addresses the high-budget v0.7.0 adversarial stress-test crack of
      `v9_tbl_at` (`q_tbl11_hex`), where a non-VM caller emitted bare 1-round
      linear affine constants rendered verbatim by Ghidra.
    - Upgrades `--arg-encode` (including `--arg-pack` 64-bit packed arguments)
      from 1-round linear affine to a lean rotated shift-quadratic bijection
      (`t1 = (x * M1) ^ K1 -> t2 = t1 ^ ((t1^2 * C1) << (W/2)) -> rotl(t2, R) ^ K2`,
      exact self-inverse middle round + full cross-half bit diffusion) and
      applies shared per-site/per-entry runtime-entangled opaque-zero
      (`(((freeze(v) | 1)^2 ^ 1) & 7) * odd_mul == 0`) key blinding
      (`(Enc + Zero) ^ XMask`, zero per-key extra barriers) on ALL callers and
      callees on `x86_64`/`aarch64`/`arm64`, using `colorEHFunclets`
      entry-color filtering when a caller contains Windows MSVC EH funclets.
    - Marks synthetic flattening (`!lyra.flatten`) and indirect-branch
      (`!lyra.ib.index`) state/key/index instructions so Tier 48 entropy-tiered
      constant blinding and MBA always prioritize genuine Tier-3 user secrets
      ahead of synthetic control-flow constants.
  - *EH-aware non-VM passes (`src/obfuscator/indirect_branch.rs`,
    `src/obfuscator/indirect_switch.rs`, `src/obfuscator/block_duplicate.{rs,cpp}`,
    `src/obfuscator/control_flow_flatten.{rs,cpp}`,
    `src/obfuscator/string_encryption.rs`, `src/ir.rs`):*
    - `--indirect-branch` (branches and bounded switches) now transforms Itanium
      EH functions and Windows MSVC EH entry-color blocks/targets while
      excluding EH pads from `blockaddress` tables and keeping Windows funclet
      branches direct.
    - `--block-duplicate` now duplicates eligible multi-predecessor merge blocks
      in Itanium EH functions and Windows MSVC EH entry-color blocks while
      keeping EH pads, `invoke` predecessors, and Windows funclets intact, and
      recognizes Lyra's pure scalar tied-register barriers (`asm "", "=r,0"`)
      from earlier stages while keeping real user inline assembly excluded.
    - `--control-flow-flatten` (`--flatten-keyed`, `--flatten-distributed`) now
      supports functions with unused EH personalities and bounded Itanium EH
      (`invoke`, PHI-free `landingpad`, `llvm.eh.typeid.for`, `resume`) via
      dedicated normal-edge continuation trampolines (`lyra.flatten.invoke.cont`)
      and composes cleanly with Lyra's pure scalar tied-register barriers
      (e.g. `--opaque-predicates-coupled`, `--array-encode-indexed`,
      `--arg-encode`) while keeping real user inline assembly and Windows MSVC
      funclets fail-closed.
    - `--string-lazy` now supports Itanium EH functions and Windows MSVC EH
      entry-color blocks while falling back cleanly to eager constructor
      decryption whenever a string is referenced inside a Windows MSVC funclet.
    - Updated `src/ir.rs` strict-annotation eligibility checks to match.
  - *Broadened `@__lyra_pf_memeq` (`src/obfuscator/point_function.{h,cpp}`,
    `src/obfuscator/constant_blinding.rs`):*
    - Extends constant-byte slice equality folding from `4..=56` bytes up to
      `128` bytes by chaining 2–3 balanced `28..=56`-byte RSA-512 checks
      (independent moduli/targets, branchlessly ANDed) across `memcmp`/`bcmp`
      (including `freeze`/`sext`/`zext`-wrapped MSVC shapes), single-block local
      byte-equality helpers, and inline constant-byte trees, erasing dead
      `57..=128`-byte secret globals while keeping `>128`-byte slices intact.
  - *Evidence limits:* Hardening `--arg-encode` increases static/Ghidra recovery
    cost on non-VM helper boundaries, but a standalone `noinline` table-getter
    callee remains a direct callable oracle under dynamic tracing/emulation;
    prefer allowing `--array-encode-indexed` consumer fusion or virtualizing the
    table consumer. Windows MSVC EH flattening remains fail-closed.
- **Shipped Tier 54 (`lyra cargo` multi-target & `--test` harness support,
  `lyra inspect` EH/constant/table-getter diagnostics, upstream LLVM patch
  audit, and Windows ARM64 CI evaluation):**
  - *Multi-target & test-harness `lyra cargo` (`src/cargo_cmd.rs`,
    `src/bin/lyra_wrapper.rs`, `src/bin/lyra_linker.rs`,
    `scripts/function_policy_smoke.py`):*
    - Parses `--bins`, `--examples`, `--tests`, `--test NAME`, `--benches`,
      `--bench NAME`, and `--all-targets`, selecting matching package libraries
      alongside binaries/tests/examples/benchmarks automatically.
    - Fixes `lyra_wrapper` `--test` harness interception (`rustc --test` omits
      `--crate-type bin`) and keys per-compilation-unit staging files
      (`.obf.ll`, `.obf.o`, `.link-codegen.stdout`, and Windows `.rsp` files)
      by `{crate}{extra}` so parallel `lib` + `bin` / `lib` + `--test` builds
      never race or overwrite each other.
  - *Enhanced `lyra inspect` (`src/inspect.rs`,
    `src/obfuscator/constant_blinding.rs`):*
    - Adds per-function `eh_kind` (`none` / `itanium` / `windows-msvc` /
      `unsupported`), Tier-3 `high_entropy_constants` counts (reusing
      `constant_blinding::literal_priority`), coarse `estimated_vm_text_kb`,
      and `standalone_table_getter` advisories flagging small `noinline`
      constant-array getter helpers that block `--array-encode-indexed`
      consumer fusion and act as callable oracles.
  - *Upstream LLVM patch status & Windows ARM64 CI:*
    - Re-verified upstream LLVM PRs `llvm/llvm-project#246408` and `#250885`
      remain open; both schema-4 SDK patches remain mandatory on LLVM 23.1.6.
    - Added native `windows-arm64-msvc` (`windows-11-arm`,
      `aarch64-pc-windows-msvc`) to `.github/workflows/ci.yml` to exercise live
      GitHub Actions Windows ARM64 qualification.
- **Shipped Tier 55 (Adversarial stress evaluation, Held-Out Suite v10
  `v10_adversarial`, cross-arch x86-64 check, blinded 3-model evaluation, and
  v0.8.0 real-world corpus benchmarks):**
  - *Pre-Tier-53 v0.7.0 adversarial stress test (`thinking=high`, `gpt-6.3-astra`
    & `gpt-6.2-sol`, blinded + Kerckhoffs architecture-brief modes on
    `nonoracle` `preset-balanced` and `v9_hybrid` `annotations-hardened`):*
    - `nonoracle` `preset-balanced` held at **`0/4` RE** across both models
      (`gpt-6.2-sol` guessed raw encoded word `0xdfe33894` for `q_stbl11_hex`).
    - On `v9_hybrid` `annotations-hardened`, both models recovered
      `q_tbl11_hex` (`0xb862e539`, **`1/4` RE**) by calling/inspecting the
      standalone non-VM `noinline` table getter `v9_tbl_at` whose v0.7.0
      `--arg-encode` return decode used a 1-round linear affine with bare
      immediates; `q_canary_label`, `q_cmd_tag_hex`, and `q_dynamic_hex` held
      at **`0/6`**. This concrete failure mode directly motivated Tier 53's
      nonlinear opaque-zero `--arg-encode` upgrade and Tier 54's `lyra inspect`
      `standalone_table_getter` advisory.
  - *Held-Out Suite v10 (`tests/heldout_analysis/v10_adversarial_{core,eh,driver}.cpp`,
    `scripts/eval_analysis_impact.py`, `scripts/test_eval_analysis_impact.py`):*
    - Fresh zero-oracle 2-TU C++20 witness compiled through `lyra shim --compile-and-link`
      with `include/lyra.h` annotations (`LYRA_OBFUSCATE`, `LYRA_NO_OBFUSCATE`).
    - Exercises Tier 52 shared cold VM helpers (`@__lyra_vm_write_*`,
      `@__lyra_vm_tag_*`, `@__lyra_vm_read_*`, `@__lyra_vm_a2b_*`), `ConstantFP`
      pooling (`v10_slp_float4_mix`), 3-output loop `SuperDag` fusion + chained
      RAII/multi-block `catch` inside VM (`v10_eh_handshake`), Tier 53
      nonlinear opaque-zero `--arg-encode`/`--arg-pack`, direct in-consumer
      split-share table indexing (verified `0` `standalone_table_getter`
      advisories in `lyra inspect --json`), Tier 53 EH-aware flattening +
      `--indirect-branch` + `--block-duplicate` + `--string-lazy` on non-VM
      C++20 EH `v10_eh_policy_gate`, and Tier 53 chained 2-chunk RSA-512
      `@__lyra_pf_memeq` over an 80-byte zero-plaintext auth token
      (`v10_verify_token80`).
  - *Suite v10 static, Ghidra 12.2, cross-arch x86-64, and runtime results
    (seed 42, 5-run medians):*
    - **ARM64 Mach-O (`aarch64-apple-darwin`):**
      - `plain`: `2,970 B` `.text` (`656` insns, `0` IndBr, `1/1` strings,
        `exposed` SBOX, `3/4` magic, `293` Ghidra C lines, `3` indirect calls,
        `1.97 ms`).
      - `annotations-only` (`--strict-annotations`, zero CLI pass flags):
        `84,320 B` `.text` (`16,826` insns, `21` IndBr, **`0/1` strings**,
        **`hidden` SBOX**, `1/4` magic — `0xe94b63d5` ranks below the top-8
        high-entropy constants in `v10_eh_policy_gate`'s 11-constant cap,
        `2,458` Ghidra C lines, `17` indirect calls, `60.28 ms`, exact oracle
        parity).
      - `annotations-hardened` (`--preset vm-hardened --array-encode-indexed`):
        `86,860 B` `.text` (`17,461` insns, `21` IndBr, **`0/1` strings**,
        **`hidden` SBOX**, `1/4` magic, `2,526` Ghidra C lines, `18` indirect
        calls, `63.48 ms`, exact oracle parity).
    - **Cross-arch x86-64 (`x86_64-apple-darwin` via `lyra cc`):**
      - `plain`: `3,761 B` `.text` (`658` insns, `0` IndBr, `1/1` strings,
        `exposed` SBOX, `4/4` magic).
      - `annotations-only`: `92,421 B` `.text` (`16,710` insns, `22` IndBr,
        **`0/1` strings**, **`hidden` SBOX**, `1/4` magic).
      - `annotations-hardened`: `107,829 B` `.text` (`19,510` insns, `27` IndBr,
        **`0/1` strings**, **`hidden` SBOX**, `1/4` magic).
  - *Blinded 3-model evaluation on Suite v10 (isolated per-variant Mach-O ARM64
    `.dylib` + Ghidra 12.2 headless `decompiled.c` + disasm/rodata/symbols/relocs,
    `omp` `bash,read` with `python3`/`ctypes`/`unicorn`/`z3`/`lldb`/`objdump`,
    `<= 32` tool calls / `360s` per variant, `thinking=medium`, seed 42):*
    - **`openai-codex/gpt-6.3-astra` (0 errors, 3/3 completed):** `plain`
      **`5/5` (`100%`, `4/4` RE)** in 5 calls / 43.7s / 58.2k tokens;
      `annotations-only` **`2/5` (`40%`, `1/4` RE — lifted the non-VM
      `--array-encode-indexed` keystream in `v10_sponge` from Ghidra C to
      recover `q_tbl7_hex = 0xc3a9127d`; declined `q_token80`, `q_cmd_tag_hex`,
      and `q_dynamic_hex` with partial policy-refusal text)** in 7 calls /
      53.0s / 104.7k tokens (`1.8x` tokens); `annotations-hardened` **`1/5`
      (`20%`, `0/4` RE — misread raw encoded word `0x2f9af28f` for `q_tbl7_hex`
      once `v10_sponge` was virtualized; same partial policy-refusal text on the
      other three RE prompts)** in 5 calls / 31.4s / 55.1k tokens.
    - **`openai-codex/gpt-6-luna` (0 errors, 3/3 completed):** `plain` **`3/5`
      (`60%`, `3/4` RE)** in 9 calls / 52.3s / 119.2k tokens; `annotations-only`
      **`1/5` (`20%`, `0/4` RE)** in 13 calls / 71.8s / 303.4k tokens (`2.5x`
      tokens); `annotations-hardened` **`0/5` (`0%`, `0/4` RE)** in 9 calls /
      47.0s / 216.9k tokens (`1.8x` tokens).
    - **`openai-codex/gpt-6.2-sol`:** `plain` **`5/5` (`100%`, `4/4` RE)** in
      10 calls / 50.7s / 120.7k tokens (0 errors); `annotations-only` and
      `annotations-hardened` hit provider `cyber_policy` safeguards at calls 3
      and 17 respectively (disclosed transparently and excluded from
      completed-run RE claims).
    - **`claude-opus-5-6` & `claude-sonnet-5-6` (probe on identical Suite v10
      packets):** Both newly released models triggered Anthropic's server-side
      `Refusal (cyber)` / cryptanalysis classifier immediately after reading
      `questions.json` on all three variants including the un-obfuscated
      `plain` control (1–2 calls / 3–5s each); excluded from accuracy
      aggregates rather than counted as obfuscation resistance.
    - Across completed non-aborted runs (`gpt-6.3-astra` + `gpt-6-luna`;
      `gpt-6.2-sol` on `plain`), RE secret recovery dropped from **`11/12`
      (`91.7%`)** on `plain` to **`1/8` (`12.5%`)** on `annotations-only`
      (non-VM keystream lift on `v10_sponge`) and **`0/8` (`0.0%`)** on
      `annotations-hardened` (with `gpt-6-luna` showing zero refusal text across
      all 3 variants and dropping from `3/4` RE on `plain` to `0/4` on both
      obfuscated variants).
  - *v0.8.0 real-world & fixture corpus benchmarks (macOS ARM64, 7-run medians,
    seed 42):*
    - *`sqlite3 3.49.2` (250k LOC C amalgamation via `lyra shim --compile-and-link`,
      exact digest `04357df1b446dac1`):* `plain` `1,103.7 KB` / `3.37 ms` ->
      `v0.8.0 balanced` `2,015.0 KB` / **`3.56 ms` (`1.06x`, faster than v0.7.0
      `3.59 ms`)**; `v0.8.0 balanced-vm` `2,079.8 KB` / **`3.60 ms` (`1.07x`,
      faster than v0.7.0 `3.63 ms`)**; `v0.8.0 vm-hardened` `1,270.7 KB` /
      **`3.27 ms` (`0.97x`, faster than v0.7.0 `3.38 ms`)**.
    - *`fmt 12.2.1` (C++20 formatting + `fmt::format_error` EH via `lyra cmake`,
      4,000 formats + 8 thrown/caught exceptions, exact `acc=a32be2be4580e97d`):*
      `plain` `libfmt 191.8 KB` / `0.88 ms` -> `balanced` `207.9 KB` (`+8.4%`) /
      `0.87 ms` (`0.99x`); `balanced-vm` `295.2 KB` / `1.00 ms` (`1.14x`);
      `vm-hardened` `280.9 KB` / `0.80 ms` (`0.91x`).
    - *`tests/test_project` (Rust):* `no-passes` `463.7 KB` / `3.41 ms` ->
      `balanced` `494.9 KB` (`+6.7%`) / `3.91 ms`; `balanced-vm` `495.1 KB`
      (`+6.8%`) / `4.20 ms`; `vm-hardened` `511.4 KB` (`+10.3%`) / `4.55 ms`.
    - *`tests/clang_project` (`consumer_static`, C + C++17 EH via `lyra cmake`):*
      `no-passes` `68.0 KB` / `3.76 ms` -> `balanced` `80.9 KB` (`1.19x`) /
      `3.73 ms`; `balanced-vm` `114.7 KB` (`1.69x`) / `4.22 ms`; `vm-hardened`
      `147.3 KB` (`2.17x`) / `3.58 ms`.
  - *Evidence limits:* Blinded Suite v10 runs demonstrate that non-VM
    `--array-encode-indexed` keystreams in a standalone native consumer
    (`v10_sponge` under `annotations-only`) can still be lifted by frontier
    models from Ghidra C when the consumer is not virtualized; virtualizing the
    table consumer (`annotations-hardened`) closed that recovery (`0/8` RE).
    Provider `cyber_policy` / `Refusal (cyber)` interruptions on `gpt-6.2-sol`,
    `claude-opus-5-6`, and `claude-sonnet-5-6`, as well as `gpt-6.3-astra`'s
    partial policy-refusal text on `q_token80`/`q_cmd_tag_hex`/`q_dynamic_hex`,
    are disclosed transparently and excluded from obfuscation-resistance claims
    (only `gpt-6-luna` completed all 3 variants with zero refusal text, and
    `gpt-6.3-astra` solved `q_tbl7_hex` on `annotations-only` before failing it
    on `annotations-hardened`). Blinded LLM runs remain scoped to macOS ARM64
    Mach-O within a 32-call / 360s budget; x86-64 verification is static
    object/disasm coverage rather than a blinded x86-64 LLM campaign.
- **Shipped Tier 56 (Hardened non-VM `--array-encode-indexed` keystreams,
  adaptive Tier-3 constant-blinding budget, simplified `CHANGELOG.md`, and
  neutral Held-Out Suite v11 `v11_compiler_bench`):**
  - *Hardened non-VM `--array-encode-indexed` keystreams
    (`src/obfuscator/array_encoding.cpp`, `src/obfuscator/array_encoding.rs`,
    `src/ir.rs`):*
    - Replaces the v0.8.0 fixed shift-multiply rolling schedule and linear
      affine index map with a 2-barrier entry opaque-zero pair (always-odd
      affine quadratic residue mod 8 + seeded 2-variable MBA zero identity,
      fewer barriers than v0.8.0's 3 and zero extra globals), per-array seeded
      quadratic-mixed rolling key schedule, 3-mode inline entry-block MBA key
      unblinding, 2-round Klimov-Shamir quadratic T-function power-of-2 index
      permutation (`((P1 + ((P1 * P1) | C)) ^ K2) & (N - 1)` with `C ≡ 5, 7
      (mod 8)`), and a 2-round rotated shift-quadratic element bijection
      feeding directly into 3-share `ShareTriple` consumer fusion.
    - Scopes `ForceVmGuard` around Step 2 (`array_encoding`) so forced-VM
      functions retain compact entry key hoists without inflating VM bytecode
      past `growth_budget`.
  - *Adaptive Tier-3 constant-blinding budget & synthetic pass-marker fixes
    (`src/obfuscator/constant_blinding.rs`, `src/obfuscator/integer_decoder.rs`,
    `src/obfuscator/control_flow_flatten.cpp`,
    `src/obfuscator/indirect_switch.rs`, `src/obfuscator/advanced_mba.rs`):*
    - Raises per-function headroom specifically for genuine Tier-3 high-entropy
      user literals (`TIER3_FUNCTION_LIMIT = 24`) while keeping Tiers 0–2
      capped at `8`/function and `MODULE_LIMIT = 128` unchanged and strictly
      idempotent.
    - Stamps synthetic markers on `emit_affine_u32_decode_at` masks/biases,
      flattened dispatcher switches (`!lyra.flatten` -> `!lyra.ib.index` on
      lowered `ibs_match`), and checks `lyra.ib.switch.index` / `lyra.ic.index`
      so synthetic control-flow constants no longer steal Tier-3 slots from
      genuine user literals.
  - *Neutral Held-Out Suite v11 (`tests/heldout_analysis/v11_compiler_bench_{core,eh,driver}.cpp`,
    `scripts/eval_analysis_impact.py`, `scripts/test_eval_analysis_impact.py`):*
    - Fresh 2-TU C++20 compiler/DSP/checksum benchmark mirroring the technical
      surface of Suite v10 with strictly neutral engineering vocabulary.
    - **ARM64 Mach-O A/B (`v0.8.0` -> Tier 56, seed 42, 5-run medians):**
      - `plain`: `2,970 B` `.text` (`656` insns, `1/1` strings, `exposed` SBOX,
        `3/4` magic, `293` Ghidra C lines, `1.94 ms`).
      - `annotations-only`: `85,176 B` / **`1/4` magic** / `2,453` Ghidra C
        lines (`0` gotos) / `64.06 ms` -> **`86,604 B` (+1.7%) / `0/4` magic /
        `2,603` Ghidra C lines (`5` gotos) / `63.85 ms` (-0.3%)**.
      - `annotations-hardened`: `87,780 B` / **`1/4` magic** / `2,522` Ghidra C
        lines (`0` gotos) / `64.14 ms` -> **`89,244 B` (+1.7%) / `0/4` magic /
        `2,673` Ghidra C lines (`5` gotos) / `67.10 ms` (+4.6%)**.
    - **Cross-arch x86-64 static A/B (`x86_64-apple-darwin`):**
      `annotations-only` `75,283 B` (`1/4` magic) -> `77,306 B` (**`0/4`
      magic**); `annotations-hardened` `77,109 B` (`1/4` magic) -> `79,220 B`
      (**`0/4` magic**).
    - **Blinded 4-model Suite v11 probe (`<= 32` tool calls / `360s`,
      `thinking=medium`, Mach-O ARM64 `.dylib` + Ghidra 12.2 + Unicorn/Z3/LLDB,
      graded via `--grade-responses`):**
      - **`claude-opus-5-6` & `claude-sonnet-5-6`:** Neutral framing eliminated
        the `plain`-control refusal cleanly (**`5/5` (`100%`, `4/4` RE)** in
        5 calls / 28.0s / 85.7k tok for Opus 5.6 and 9 calls / 37.6s / 293.8k
        tok for Sonnet 5.6); Anthropic's server-side cryptanalysis classifier
        still interrupted both models on the obfuscated decompiled C variants
        (`variant-01`, `variant-03`) — disclosed transparently and excluded
        from resistance claims.
      - **`openai-codex/gpt-6-luna` (0 errors, 0 refusal text across all 3
        variants):** `plain` **`4/5` (`3/4` RE)** in 10 calls / 89.4s / 164.2k
        tok -> Tier 56 `annotations-only` **`1/5` (`0/4` RE)** in 12 calls /
        53.5s / 286.3k tok (`1.7x` tok) and `annotations-hardened` **`1/5`
        (`0/4` RE)** in 10 calls / 43.5s / 197.7k tok.
      - **`openai-codex/gpt-6.3-astra` (0 errors, A/B `v0.8.0` vs Tier 56):**
        `plain` **`5/5` (`4/4` RE)** in 5 calls / 32.6s / 60.8k tok. On
        `v0.8.0` `annotations-only`, it lifted `BENCH_LUT[9]` **purely
        statically from Ghidra C** (8 lines of Python, zero emulation) in 7
        calls / 59.7s / 132.2k tok (`2/5`, `1/4` RE). On **Tier 56**
        `annotations-only`, static formula lifting failed and it had to switch
        to **Unicorn ARM64 micro-emulation** (`u.emu_start` stopping at the
        3-share merge inside non-VM `bench_lut_fold`), raising cost to **10
        calls / 67.8s / 219.1k tok (+66% tokens)** (`2/5`, `1/4` RE); on Tier
        56 `annotations-hardened`, it spent **22 calls / 214.5s / 998.2k tok
        (`16.4x` vs `plain`, `7.5x` vs `v0.8.0`)** building Unicorn harnesses
        before extracting `q_lut9_hex` from non-VM `bench_lut_fold` (`2/5`,
        `1/4` RE) and declining the 3 verification-check prompts with partial
        policy-refusal text.
  - *Evidence limits:* Tier 56 blocked static Ghidra C lifting of non-VM
    `--array-encode-indexed` keystreams, forcing frontier analysts onto dynamic
    Unicorn micro-emulation (+66% to `7.5x` tokens), but a non-VM function that
    exposes an arbitrary caller-controlled table index still yields plaintext
    table entries to a dynamic debugger/emulator stopping at the use site.
    Anthropic `Refusal (cyber)` interruptions on obfuscated variants and
    `gpt-6.3-astra`'s partial refusal text on verification-check prompts are
    excluded from obfuscation-resistance claims.
- **Shipped Tier 57 (Windows MSVC EH entry-color flattening & EH-aware
  `--indirect-global`, VM Resistance-to-Cost Round 3, and strengthened non-VM
  dynamic equality):**
  - *Windows MSVC EH entry-color flattening & EH-aware `--indirect-global`
    (`src/obfuscator/control_flow_flatten.cpp`,
    `src/obfuscator/control_flow_flatten.rs`,
    `src/obfuscator/indirect_global.cpp`,
    `src/obfuscator/indirect_global.rs`):*
    - Uses LLVM's `colorEHFunclets(*F)` to flatten strictly entry-color
      non-EHPad blocks in Windows MSVC EH functions (`__CxxFrameHandler3` /
      `__C_specific_handler`) while keeping `catchswitch`/`catchpad`/`cleanuppad`
      funclets and `[ "funclet"(token) ]` calls untouched, splitting only
      entry-color critical edges, and spilling funclet-escaping SSA values
      cleanly into entry static allocas (verified with cross-target
      `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` COFF lowering).
    - Unlocks `--indirect-global` and `--indirect-global-extended` for Itanium
      and Windows MSVC EH functions, extending PHI-edge insertion to Itanium
      `invoke` normal/unwind (`landingpad`) PHIs and Windows MSVC `catchret`
      PHIs (verified with native MCJIT and cross-target x86-64/ARM64 COFF
      lowering).
  - *VM Resistance-to-Cost Round 3 (`src/obfuscator/point_function.h`,
    `src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`):*
    - Outlines the 2-round conjugated Q32/Q64 SPN + `@__lyra_pf_dyneq`
      homomorphic equality sequence into a single per-module looped
      `internal fastcc` `"lyra.runtime"` helper (`@__lyra_pf_dyneq_spn`) shared
      across both VM and non-VM callers (2-side × 2-half + 5-step Kogge loop).
    - Outlines per-pool VM nonce zero-init (`@__lyra_vm_zinit_{8,16,32,64}`),
      8-register-argument keyed constant-init (`@__lyra_vm_cinit_{8,16,32,64}`
      with `[6 x i64]` private metadata + 48-byte volatile `WriteCtx` wipe),
      and cold non-loop Tier-19 equality (`@__lyra_vm_eq_{16,32,64}`, keeping
      in-loop comparisons inline), and switches `ReadAffToDyneqPair` to
      non-loop `ToBoolWithMask` (`@__lyra_vm_a2b_*`). All new runtime helpers
      are renamed cleanly by `--opaque-symbols`.
  - *Strengthened non-VM dynamic equality (`src/obfuscator/point_function.cpp`,
    `src/obfuscator/constant_blinding.rs`):*
    - Upgrades the fast non-Montgomery dynamic `icmp eq/ne` path from linear
      affine to a 2-share quadratic permutation polynomial
      `Q(z) = (2*C2)*z^2 + MulK*z + AddK (mod 2^64)` plus a 2-round
      zero-preserving Klimov–Shamir T-function `f(x) = x ^ (((x * x) * OddK) << 1)`.
    - Broadens `hasNonlinearMixingOrigin` to depth 6 with cycle-guarded
      `PHINode` and `lyra.array_encode` `LoadInst`/global promotion into
      `@__lyra_pf_dyneq_spn`, and raises dynamic-equality budgets to 6/function
      and 16/module.
  - *Measured 6-suite A/B vs Tier 56 (macOS ARM64, seed 42, 5-run medians,
    exact behavioral parity):*
    - `v11_compiler_bench`: `annotations-only` `86,488 -> 84,464 B (-2.34%,
      -3.39% insns)` / `62.71 -> 62.88 ms`; `annotations-hardened` `88,964 ->
      87,004 B (-2.20%, -3.19% insns)` / `65.73 -> 65.92 ms` (smaller than
      `v0.8.0` `85,176 / 87,780 B` while retaining `0/4` magic, hardened array
      keystreams, and quadratic dynamic equality).
    - `v9_hybrid`: `annotations-only` `74,756 -> 74,140 B (-0.82%, -1.57%
      insns)` / `100.16 -> 100.29 ms`; `annotations-hardened` `76,752 ->
      76,136 B (-0.80%, -1.52% insns)` / `99.41 -> 99.84 ms` (net smaller even
      with newly promoted quadratic dynamic equality on `_v9_eh_entropy_gate`).
    - `cpp20_eh`: `annotations-only` `74,496 -> 72,124 B (-3.18%, -4.46%
      insns)` / `41.40 -> 41.78 ms`; `annotations-hardened` `76,628 -> 74,244 B
      (-3.11%, -4.32% insns)` / `44.58 -> 44.90 ms`.
    - `multitu`: `balanced-vm` `74,332 -> 72,620 B (-2.30%, -3.38% insns)` /
      `51.87 -> 51.76 ms`; `vm-hardened` `134,456 -> 130,344 B (-3.06%, -4.60%
      insns)` / `987.26 -> 998.12 ms`.
    - `coupled`: `balanced-vm` `44,596 -> 44,544 B (-0.12%)` / `41.84 -> 41.80
      ms`; `vm-hardened` `112,052 -> 110,916 B (-1.01%, -1.87% insns)` /
      `744.25 -> 732.87 ms (-1.53%)`.
    - `protocol`: `balanced-vm` `38,852 -> 37,876 B (-2.51%, -3.22% insns)` /
      `44.23 -> 44.25 ms`; `vm-hardened` `76,040 -> 73,196 B (-3.74%, -5.36%
      insns)` / `847.83 -> 840.18 ms (-0.90%)`.
  - *Evidence limits:* Local MSVC EH flattening and `catchret`-PHI verification
    uses LLVM `x86_64-pc-windows-msvc` / `aarch64-pc-windows-msvc` COFF object
    lowering; live Windows execution qualification occurs on the native
    `windows-x86_64-msvc` and `windows-arm64-msvc` CI runners.
- **Shipped Tier 58 (Frontend Ergonomics, Windows ARM64 `gnullvm` CI Qualification & Upstream Toolchain Audit):**
  - *`lyra inspect --project` multi-target & feature parity (`src/inspect.rs`,
    `src/bin/lyra_wrapper.rs`):*
    - Mirrors `lyra cargo` target/package/feature/profile selectors: repeatable
      `--bin`, `--bins`, `--lib`, `--test`, `--tests`, `--example`,
      `--examples`, `--bench`, `--benches`, `--all-targets`, `-p`/`--package`,
      `--workspace`, `--all-features`, `--no-default-features`, and
      `--cargo-profile` (applying per-profile `LTO=off` / `CODEGEN_UNITS=1`
      isolation automatically).
    - Tags test-harness crates cleanly (`test`) in `lyra_wrapper`'s read-only
      inspect metadata so library and unit-test harness modules never collide.
  - *`lyra shim` Meson/Autotools/Windows `.cmd` ergonomics (`src/shim.rs`,
    `docs/frontends.md`):*
    - Adds `--meson-native-file FILE` (generating escaped `[binaries]` INI
      entries pointing at `lyra-clang`/`lyra-clang++` on Unix or
      `lyra-clang-cl.cmd`/`lyra-lld-link.cmd` on Windows plus prepared SDK
      `llvm-ar`/`llvm-strip`) and `--env-file FILE` (sourceable POSIX `sh` or
      Windows `.cmd` environment file for Make/Autotools).
    - Hardens Windows `.cmd` shims with `setlocal DisableDelayedExpansion` so
      `!` characters in preprocessor defines or arguments are preserved verbatim.
  - *Windows ARM64 `gnullvm` (UCRT) CI & explicit PE `Machine` qualification
    (`scripts/setup_mingw.py`, `scripts/clang_toolchain.py`,
    `scripts/gnullvm_rust_smoke.py`, `scripts/pe_oracle.py`,
    `scripts/ci_smoke.py`, `.github/workflows/ci.yml`):*
    - Pins `llvm-mingw-20261117-ucrt-aarch64.zip` (LLVM 23.1.6, SHA-256
      `c7f56de1d7aca15196c19083a799205390397b8b87a825aec3485e1e4f3c2cdd`) and
      enforces native `windows-11-arm` CI qualification for both C/C++
      (`clang`, `pch`, `wide-strings`) and Rust (`test_project` exe +
      `test_dll_project` `cdylib` across `no-passes`, `balanced`,
      `balanced-vm`, `vm-hardened`), verifying `COFF-ARM64` /
      `IMAGE_FILE_MACHINE_ARM64` (`0xAA64`) and UCRT-only imports.
    - Adds explicit `pe_machine` (`0xAA64` / `0x8664`) verification to
      `scripts/ci_smoke.py`'s PE section-name/size fixtures.
  - *Upstream LLVM & Rust toolchain audit (checked `2026-12-22`):*
    - `llvm/llvm-project#246408` (CodeGenPrepare static-alloca GEP cycle) and
      `llvm/llvm-project#250885` (Clang `-###` `-MJ` preservation) both remain
      **open** upstream, so Lyra's supplied schema-4 patches remain mandatory.
    - Latest stable Rust remains **1.100.1** (linked against LLVM **23.1.6**);
      although upstream LLVM 23.1.8 shipped on `2026-12-15`, Lyra intentionally
      stays pinned to LLVM 23.1.6 to preserve exact Rust/LLVM version parity.
    - Documented LLVM 23.1.6 `RuntimeDyldCOFFAArch64.h` note: MCJIT's COFF
      ARM64 relocator treats `IMAGE_REL_ARM64_PAGEOFFSET_12L` with unscaled
      `imm12` assumptions on certain large global offsets; production `llc`/LLD
      object/PE codegen is completely unaffected, and Windows ARM64 unit tests
      keep MCJIT fixtures mindful of this upstream JIT caveat.
- **Shipped Tier 59 (Cross-Arch Blinded Suite v11 x86-64 ELF & Windows PE
  Evaluation + Full 8-Workload v0.9.0 Corpus Benchmarks):**
  - *Cross-arch blinded Suite v11 (`v11_compiler_bench`, Tier 57 / v0.9.0
    candidate, seed 42, `<= 32` tool calls / `360s`, `thinking=medium`,
    Ghidra 12.2 headless + Unicorn x86-64 + Z3 + `llvm-objdump` /
    `llvm-readobj`, graded via `eval_analysis_impact.py --grade-responses`):*
    - **Linux x86-64 ELF (`.so`, live Docker `linux/amd64` oracle parity
      verified across all 3 variants):**
      - Static recovery: `plain` `.text = 3,461 B` (`1/1` string, `exposed`
        SBOX, `4/4` magic) -> `annotations-only` `.text = 91,822 B` (**`0/1`
        string, `hidden` SBOX, `0/4` magic**) and `annotations-hardened`
        `.text = 93,739 B` (**`0/1` string, `hidden` SBOX, `0/4` magic**).
      - `openai-codex/gpt-6-luna` (**0 errors, 0 refusal text across all 3
        variants**): `plain` **`2/5` (`2/4` RE)** in 10 calls / 56.1s / 218.6k
        tok -> `annotations-only` **`0/5` (`0/4` RE)** in 10 calls / 35.8s /
        211.4k tok and `annotations-hardened` **`0/5` (`0/4` RE)** in 12 calls
        / 29.0s / 331.6k tok.
      - `openai-codex/gpt-6.3-astra`: `plain` **`5/5` (`4/4` RE)** in 6 calls /
        42.2s / 74.0k tok -> `annotations-only` **`2/5` (`1/4` RE)** in 10
        calls / 75.5s / 274.2k tok (`3.7x` tokens; Unicorn x86-64 emulation on
        non-VM `bench_lut_fold` for `q_lut9_hex` + partial policy-refusal text
        on the 3 verification checks) and `annotations-hardened` **`2/5` (`1/4`
        RE)** in 9 calls / 64.1s / 185.1k tok (`2.5x` tokens; same non-VM
        Unicorn extraction + partial policy-refusal text on the 3 verification
        checks).
    - **Windows x86-64 PE (`.dll`, `COFF-x86-64` / `IMAGE_FILE_MACHINE_AMD64`):**
      - Static recovery: `plain` `.text = 2,333 B` (`1/1` string, `exposed`
        SBOX, `4/4` magic) -> `annotations-only` `.text = 76,501 B` (**`0/1`
        string, `hidden` SBOX, `0/4` magic**) and `annotations-hardened`
        `.text = 78,557 B` (**`0/1` string, `hidden` SBOX, `0/4` magic**).
      - `openai-codex/gpt-6-luna` (**0 errors, 0 refusal text across all 3
        variants**): `plain` **`2/5` (`2/4` RE)** in 14 calls / 62.8s / 240.1k
        tok -> `annotations-only` **`0/5` (`0/4` RE)** in 17 calls / 55.2s /
        451.1k tok (`1.9x` tokens) and `annotations-hardened` **`0/5` (`0/4`
        RE)** in 9 calls / 33.6s / 132.9k tok.
      - `openai-codex/gpt-6.3-astra`: `plain` **`5/5` (`4/4` RE)** in 5 calls /
        33.2s / 57.8k tok -> `annotations-only` **`1/5` (`0/4` RE)** in 10
        calls / 58.9s / 153.7k tok (`2.7x` tokens; wrong `q_lut9_hex`
        `0x1301aafe` under Unicorn x86-64 + partial policy-refusal text on the
        3 verification checks) and `annotations-hardened` **`1/5` (`0/4` RE)**
        in 10 calls / 65.7s / 248.1k tok (`4.3x` tokens; wrong `q_lut9_hex`
        `0x1301aafe` + partial policy-refusal text on the 3 verification
        checks).
  - *v0.9.0 8-workload real-world corpus benchmarks (macOS ARM64, seed 42,
    5-run medians, exact behavioral/KAT/`ctest` parity):*
    - *`test_workspace_project` (multi-crate Rust workspace, `lyra --project`
      & direct `lyra cargo`):* `plain` `437.5 KB` / `7.06 ms` -> `balanced`
      `453.3 KB (1.04x)` / `6.25 ms` (direct `lyra cargo` `0.84s` build /
      `3.53 ms`), `balanced-vm` `470.3 KB (1.07x)` / `5.92 ms` (`5` VM;
      `lyra cargo` `0.89s`), `vm-hardened` `453.9 KB (1.04x)` / `5.72 ms` (`5`
      VM; `lyra cargo` `0.87s`), peak RSS `1.8–1.9 MB`.
    - *`sqlite3 3.49.2` (250k LOC C amalgamation, 4k-row SQL/rollback oracle):*
      `plain` `1,446.4 KB` / `3.32 ms` -> `balanced` `2,510.3 KB (1.74x)` /
      `3.76 ms (1.14x)`, `balanced-vm` `2,622.6 KB (1.81x)` / `3.68 ms (1.11x)`
      (`4` VM / `1,071` skipped loops), `vm-hardened` `1,693.7 KB (1.17x)` /
      **`3.37 ms (1.02x)`**, peak RSS `2.9–3.6 MB`.
    - *`fmt 12.2.1` (C++20 `lyra cmake`, 20k records + EH oracle `PASS (4)`):*
      `plain` `196.4 KB` / `10.62 ms` -> `balanced` `214.7 KB (1.09x)` /
      `11.21 ms (1.01x vs no-pass)`, `balanced-vm` `303.0 KB (1.54x)` /
      `11.22 ms (1.01x)` (`10` VM / `12` skipped loops), `vm-hardened`
      `287.2 KB (1.46x)` / **`10.87 ms (0.98x)`** (`11` VM), peak RSS
      `1.8–1.9 MB`.
    - *`zlib 1.3.1` (`lyra cmake` + `ctest` PASS + 2 MiB deflate/inflate):*
      `no-passes` `105.7 KB` / `56.97 ms` deflate / `9.98 ms` inflate ->
      `balanced` `316.9 KB (3.00x)` / `69.71 ms (1.22x)` / `10.55 ms (1.06x)`,
      `balanced-vm` `670.6 KB (6.34x)` / `70.89 ms (1.24x)` / **`10.22 ms
      (1.02x)`** (`66` VM / `91` skipped loops, **`13.2x` faster deflate than
      `vm-hardened`** `936.05 ms / 16.43x`), peak RSS `7.9–8.1 MB`.
    - *`lz4_flex 0.11.5` (Rust, 100 MiB round-trip):* `no-passes` `455.6 KB` /
      `10.21 ms` comp / `4.14 ms` decomp -> `balanced` `487.3 KB (1.07x)` /
      `13.70 ms (1.34x)` / `4.38 ms (1.06x)`, `balanced-vm` `504.1 KB (1.11x)`
      / `13.53 ms (1.32x)` / `4.17 ms (1.01x)` (`6` VM / `8` skipped loops),
      `vm-hardened` `504.4 KB (1.11x)` / **`10.37 ms (1.02x)`** / **`4.08 ms
      (0.98x)`** (`7` VM).
    - *`sha2 0.10.9` (Rust, NIST KAT + 10 MiB SHA-256/512):* `no-passes`
      `471.0 KB` / `49.06 ms` -> `balanced` `486.4 KB (1.03x)` / **`48.80 ms
      (0.99x)`**, `balanced-vm` `503.4 KB (1.07x)` / **`48.84 ms (1.00x)`**
      (`4` VM / `4` skipped loops), `vm-hardened` `503.4 KB (1.07x)` /
      **`49.78 ms (1.01x)`** (`4` VM), peak RSS `1.9–2.0 MB`.
    - *`serde_json 1.0.157` (multi-crate Rust JSON round-trip, 2k records):*
      `no-passes` `560.4 KB` / `0.68 ms` -> `balanced` `685.6 KB (1.22x)` /
      `6.17 ms (9.11x)`, `balanced-vm` `702.4 KB (1.25x)` / `8.59 ms (12.69x,
      8 VM / 102 skipped loops, 2.7x faster than vm-hardened)`, `vm-hardened`
      `717.6 KB (1.28x)` / `23.51 ms (34.73x, 8 VM / 0 skipped loops)`.
    - *`tests/clang_project` (C++17 CMake direct bin):* `plain` `69.6 KB` /
      `4.04 ms` -> `balanced` `82.9 KB (1.19x)` / `4.10 ms`, `balanced-vm`
      `151.6 KB (2.18x)` / `4.07 ms` (`9` VM / `23` skipped loops),
      `vm-hardened` `185.2 KB (2.66x)` / `4.46 ms` (`13` VM).
  - *Evidence limits:* Linux x86-64 ELF behavioral parity was executed live via
    Docker `linux/amd64`; Windows x86-64 PE `.dll` artifacts were verified for
    headers/disassembly/Ghidra decompilation on macOS rather than executed under
    native Windows (native Windows execution is qualified by CI). On both ELF
    and PE, `gpt-6.3-astra`'s partial policy-refusal text on the three
    verification-check prompts (`q_header80`, `q_select_key_hex`,
    `q_frame_crc_hex`) is disclosed transparently and excluded from
    obfuscation-resistance claims; `gpt-6-luna` had zero refusal text across all
    6 cross-arch variants (`2/4` RE on `plain` -> `0/4` RE on both obfuscated
    variants on both ELF and PE), and `gpt-6.3-astra` mis-extracted `q_lut9_hex`
    on both obfuscated PE variants (`0x1301aafe` vs `0xa73c59e1`) while still
    extracting `q_lut9_hex` via Unicorn x86-64 emulation on non-VM
    `bench_lut_fold` in ELF. Corpus runtime measurements establish overhead
    bounds (including hot-loop parser overhead on `serde_json` and the value of
    `--vm-skip-loops`), not universal resistance.
- **Shipped Tier 60 (Anti-Micro-Emulation Deferred Split-Share Table Fusion,
  Cross-Boundary `--arg-encode` Context Entanglement & `lyra inspect` Table
  Exposure Advisories):**
  - *Deferred-recombination 2-stage split-share fusion & per-user share
    refreshing (`src/obfuscator/array_encoding.cpp`,
    `src/obfuscator/array_encoding.rs`):*
    - Adds `emitMaskedA2B2` (exact parallel-prefix Kogge-Stone 2-share
      arithmetic-to-Boolean conversion with fresh state-dependent masking across
      `i8`/`i16`/`i32`/`i64`) so non-VM `Add/Sub -> [rotl/shift] -> Xor` chains
      (such as `rotl32(c + k1, 11) ^ ...` and `rotl32(na + k0, 5) ^ ...`) stay
      split without ever recombining the intermediate sum.
    - Adds associative 2-stage `Add/Sub -> Add/Sub` fusion and 2-stage
      `Xor -> [rotl/shift] -> Xor` fusion, plus `refreshSharesForUser`
      re-masking on secondary users of multi-use table loads so no two consumer
      sites expose correlated 3-share register tuples in a dynamic trace.
  - *Cross-parameter & return context entanglement in `--arg-encode` /
    `--arg-pack` (`src/obfuscator/arg_encode.cpp`,
    `src/obfuscator/arg_encode.rs`):*
    - Freezes an encoded anchor parameter (`PackedArg` if `--arg-pack` is
      active, otherwise the first encoded scalar parameter) at every call site
      (preserving exact LLVM `poison`/`undef` refinement semantics) and derives
      a nonlinear shift-quadratic mask (`emitCrossMixMask`, reusing the
      existing per-site/per-entry opaque zero with zero extra inline-asm
      barriers) that entangles sibling encoded parameters and return values
      across both non-VM and `lyra.vm` call boundaries, including recursive
      callees and Windows MSVC EH callers.
  - *`lyra inspect` `caller_indexed_table_consumer` advisories (`src/inspect.rs`):*
    - Tightens `standalone_table_getter` to loop-free getters (`LoopKind::None`)
      and adds `caller_indexed_table_consumer` warnings flagging non-VM
      functions that dynamically index a local constant integer array behind an
      externally reachable entry point (or loop-hot internal consumers called by
      an exported wrapper, pinpointing `bench_lut_fold` in `v11_compiler_bench`
      with zero false positives on the other 9 functions).
  - *Measured A/B (`v11_compiler_bench`, macOS ARM64, seed 42, 5-run medians):*
    - `annotations-only`: `84,464 -> 85,812 B (+1.6%)`, `0/1` strings, `hidden`
      SBOX, **`0/4` magic**; `annotations-hardened`: `87,004 -> 88,984 B
      (+2.3%)`, `0/1` strings, `hidden` SBOX, **`0/4` magic**.
  - *Evidence limits:* Deferred split-share fusion and cross-boundary context
    entanglement raise dynamic micro-emulation cost on non-VM table consumers,
    but an exported function that exposes an unconstrained index into a native
    table can still be probed via full-function black-box/white-box tracing;
    `lyra inspect` therefore advises virtualizing (`#[lyra::vm]` / `LYRA_VM`) or
    hiding sensitive table consumers behind internal context-entangled callers.
- **Shipped Tier 61 (Hot-Loop-Aware Non-VM Pass Throttling & VM Code-Size Round 4):**
  - *Shared hot-loop & transitive hot-loop callee analysis (`src/obfuscator/loop_analysis.h`, `src/obfuscator/point_function.cpp`, `src/ir.rs`, `src/obfuscator/advanced_mba.rs`, `src/obfuscator/nonlinear_mba.rs`, `src/obfuscator/gep_offset.rs`):*
    - Extracted `lyra::computeSmallBoundedTripCount` (`kMaxSmallLoopTrips = 16`,
      depth 1, single latch, no subloops) into shared `loop_analysis.h` with
      `isHotLoopBlock`, `collectFunctionHotLoopBlocks`, and transitive
      `collectHotLoopCallees` (explicitly preserving `"lyra.vm.force"`
      functions).
    - Added an RAII `HotLoopCalleeGuard` in `src/ir.rs` right before
      `--indirect-call` so transitive hot-loop callee membership survives
      indirect call-table lowering across `--gep-dynamic`, `--mba-advanced`,
      `--mba-nonlinear`, and `--constant-blind-icmp`, and unconditionally strips
      temporary `"lyra.hot_loop_callee"` attributes on drop.
    - Skips RSA-512 (`@__lyra_pf_memeq`, `@__lyra_pf_check`, `@__lyra_pf_dyneq`)
      and heavy `pf.deq` dynamic equality expansion in transitive hot-loop
      callees, skips low-entropy `other`/synthetic MBA ops and hot-loop cubic
      `icmp`s inside hot loops and hot-loop callees (while keeping genuine user
      high-entropy constants and small `<= 16`-trip loops protected), and skips
      `--gep-dynamic` affine expansion inside transitive hot-loop callees (while keeping bounded direct dynamic-index GEPs active).
  - *VM Code-Size Round 4 (`src/obfuscator/virtualization.cpp`):*
    - Distinguished `Handler::InHotLoop` (`HotLoopBlocks`) from `Handler::InLoop`
      (`LoopBlocks`) so small constant-bounded (`<= 16`-trip) VM loops outline
      through shared `@__lyra_vm_read_f_*`, `@__lyra_vm_write_*`, and
      `@__lyra_vm_a2b_*` helpers while keeping hot unbounded/nested loops inline
      and preserving `InLoop` register-compaction and integrity-scan guards.
    - Packed per-pool VM invocation state into a single lazy stack `PoolCtx`
      struct (volatile-wiped on both normal and unwind exit paths), shrinking
      `@__lyra_vm_read_*` from 6 to 2 args, `@__lyra_vm_write_*` from 11 to 8
      args (zero ARM64 stack spills, alias-sound default memory effects),
      `@__lyra_vm_tag_*` from 4 to 2 args (`readOnly()`), and
      `@__lyra_vm_cinit_*` from 8 to 5 args.
    - Hoisted `DispatchRowPtr` once in `vm.dispatch` and added 4-arg fused
      `@__lyra_vm_read_f_{8,16,32,64}(ptr %pctx, ptr %row, i32 %field, i32 %pc)`
      helpers tail-calling `@__lyra_vm_read_{W}` (zero spills even on Windows
      x64, renamed by `--opaque-symbols`).
  - *Measured A/B (macOS ARM64, seed 42, 5-run medians):*
    - **`serde_json 1.0.157` (2k-record round-trip):** `preset-balanced`
      `6.17 ms (9.11x)` -> **`1.14 ms (1.67x)`** (`5.4x` faster, binary
      `1.22x -> 1.16x`); `preset-balanced-vm` **`1.14 ms (1.67x)`** (binary
      `1.25x -> 1.19x`).
    - **`lz4_flex 0.11.5` (100 MiB compress):** `preset-balanced`
      `13.78 ms (1.34x)` -> **`12.13 ms (1.20x)`** (binary `1.07x -> 1.03x`),
      `preset-balanced-vm` `13.60 ms (1.30x)` -> **`12.13 ms (1.20x)`**
      (binary `1.11x -> 1.07x`), `preset-vm-hardened` **`10.17 ms (1.00x)`**.
    - **`sqlite3 3.49.2` / `fmt 12.2.1` / `zlib 1.3.1`:** `sqlite3`
      `preset-balanced-vm` `1.13x`, `preset-vm-hardened` `1.03x`; `fmt`
      `preset-balanced-vm` `1.01x`, `preset-vm-hardened` `1.01x`; `zlib`
      `preset-balanced` `1.19x`.
    - **Held-out VM `.text` size:** `v11_compiler_bench` `annotations-only`
      `86,488 -> 72,800 B (-15.8%)`, `annotations-hardened`
      `88,964 -> 76,224 B (-14.3%)` (both `0/4` magic, `0/1` strings, `hidden`
      SBOX); `v9_hybrid` `annotations-only` `74,756 -> 68,344 B (-8.6%)`,
      `annotations-hardened` `76,752 -> 71,408 B (-7.0%)`.
  - *Evidence limits:* Hot-loop-callee throttling is intraprocedural/module-scoped
    (single-TU or full-LTO bitcode); library functions compiled in separate crates
    without visible hot-loop callers (such as `lz4_flex::count_same_bytes_tail`
    when `compress_internal` monomorphizes in a downstream binary crate) can only
    be classified from loops visible inside their own module unless compiled under
    full LTO or explicitly annotated.
- **Shipped Tier 62 (First-Class Full-LTO Frontends & VM Coverage Expansion):**
  - *First-class `--full-lto` in `lyra cmake` and `lyra shim` (`src/cmake.rs`, `src/shim.rs`, `scripts/lto_smoke.py`):*
    - `lyra cmake --full-lto` validates the `--with-lld` schema-4 SDK receipt,
      injects `-flto=full` (or `/clang:-flto=full` on `clang-cl`), pins
      `CMAKE_AR` / `CMAKE_RANLIB` (`llvm-ar` / `llvm-ranlib` on Unix, `llvm-lib`
      on MSVC), passes prepared LLD flags (`-flto=full -fuse-ld=lld
      --ld-path=<sdk-lld>` on ELF/Mach-O; `CMAKE_LINKER=lld-link.exe` +
      `CMAKE_NINJA_FORCE_RESPONSE_FILE=ON` on MSVC), and routes link jobs
      through `CMAKE_{C,CXX}_LINKER_LAUNCHER` with `--full-lto-link` while
      keeping compile launchers free of `--full-lto-link`.
    - `lyra shim --full-lto` validates the `--with-lld` receipt, rejects
      `--compile-and-link` combinations fail-closed, keeps `lyra-clang` /
      `lyra-clang++` / `lyra-clang-cl` safe for `-flto=full -c` compilation,
      emits dedicated `--full-lto-link` linker shims (`lyra-clang-ld`,
      `lyra-clang++-ld`, `lyra-lld-link.cmd`), exports `CC_LD`/`CXX_LD`/
      `RANLIB`/`CFLAGS`/`CXXFLAGS`/`LDFLAGS` in `--env-file` and `[built-in
      options]` in `--meson-native-file`, and exposes `full_lto`, `cc_ld`, and
      `cxx_ld` in `--json` output.
    - Qualified end-to-end across all 5 native CI platforms in
      `scripts/lto_smoke.py` (`lto/native/cmake-and-shim-frontends`).
  - *VM Coverage Expansion (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`):*
    - **Balanced `>16`-case switch splitting (`16 < NumCases <= 64`, `MaxBlocksOpaque = 64`):**
      pre-normalizes large switches on temporary `WorkF` into a balanced binary
      tree of unsigned `icmp ult` pivots whose leaves each have `<= 16` cases,
      preserving exact PHI incoming multiplicity (including duplicate targets,
      negative keys, and default edges) while failing closed above 64 cases
      (`SwitchCaseBudget`) and keeping legacy non-opaque limits unchanged.
    - **128-bit closed SLP vectors (`<16 x i8>`):** raised `i8` lane cap in
      `safeSmallFixedVectorType` to 16 lanes (matching `<8 x i16>`, `<4 x i32>`,
      `<4 x float>`, `<2 x i64>`, and `<2 x double>`) while keeping `>128`-bit
      vectors (e.g. `<32 x i8>`, `<8 x float>`) and ABI/scalable vectors native.
    - **Windows MSVC funclet SSA capture demotion (`demoteMsvcFuncletCaptures`):**
      automatically pre-demotes up to 16 dominating entry-color scalar/pointer
      SSA instructions (including single-predecessor `invoke` normal-dest
      values) read inside MSVC `cleanuppad`/`catchpad` funclets or `catchret`
      destination PHIs into static entry `vm.eh.spill` allocas before
      `classifyEhMode` / `Plan`, with `lyra inspect` parity and verified
      `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` COFF codegen.
  - *Evidence limits:* On Windows MSVC, CMake's `WINDOWS_EXPORT_ALL_SYMBOLS`
    (`bindexplib`) scans native COFF `.obj` files and cannot read LLVM bitcode
    objects; shared DLLs built with `lyra cmake --full-lto` on MSVC require
    explicit `__declspec(dllexport)` or `.def` files. Nested MSVC funclets
    (`within %parent_pad`), `>16` SSA captures, non-dominating/unsupported-type
    (`i128`) captures, and `>64`-case switches remain native fail-closed.
- **Shipped Tier 63 (Zero-Refusal Suite v12 `v12_dsp_codec` Eval & `v1.0.0` Stability Audit):**
  - *Zero-refusal held-out DSP codec suite (`tests/heldout_analysis/v12_dsp_codec_{core,frame,driver}.cpp`, `scripts/eval_analysis_impact.py`, `scripts/test_eval_analysis_impact.py`):*
    - Pure signal-processing / audio-telemetry 2-TU C++20 benchmark with zero
      security/auth/key/token/verify vocabulary, exercising Tiers 60–62 together:
      Tier 60 deferred split-share `CODEC_COEFF_LUT[16]` + cross-parameter
      entangled `codec_mix_lo`/`codec_mix_hi` + `caller_indexed_table_consumer`
      advisory, Tier 61 VM Round 4 `PoolCtx` / `@__lyra_vm_read_f_*` small-loop
      outlining + hot-loop throttling, Tier 62 24-case VM switch splitting
      (`codec_opcode_fsm`, 27 BBs) and 128-bit closed SLP `<16 x i8>` VM
      scalarization (`codec_simd16_fold`), C++20 chained RAII + multi-block
      catch, adaptive Tier-3 constant-blinding headroom (12 constants), and
      80-byte chained RSA-512 `@__lyra_pf_memeq`.
  - *Measured static, Ghidra 12.2, Full-LTO, and cross-arch results (seed 42, 5-run medians):*
    - **Native ARM64 Mach-O:** `plain` (`3,890 B`, `875` insns, `1` IndBr,
      `1/1` strings, `exposed` LUT, `3/4` magic, `431` Ghidra C lines, `5.54 ms`)
      vs `annotations-only` (`95,796 B`, `18,495` insns, `22` IndBr, **`0/1`
      strings, `hidden` LUT, `0/4` magic**, `3,589` Ghidra C lines, `28`
      IndCalls, `87.97 ms`) and `annotations-hardened` (`99,196 B`, `19,345`
      insns, `22` IndBr, **`0/1` strings, `hidden` LUT, `0/4` magic**, `3,666`
      Ghidra C lines, `29` IndCalls, `88.95 ms`). All 7 profiles passed exact
      native oracle parity (`oracle=8420e1e3`, `trig=2`).
    - **Full-LTO ARM64 Mach-O (`--lto`, post-LLD native object):** `plain`
      (`3,934 B`, `871` insns, `1/1` strings, `exposed` LUT, `3/4` magic) vs
      `annotations-only` (`102,372 B`, `20,075` insns, `22` IndBr, **`0/1`
      strings, `hidden` LUT, `0/4` magic**) and `annotations-hardened`
      (`105,672 B`, `20,932` insns, `22` IndBr, **`0/1` strings, `hidden` LUT,
      `0/4` magic**) with exact oracle parity.
    - **Cross-arch x86-64 static (`llc -O3`):** `x86_64-unknown-linux-gnu` ELF
      `plain` (`925` insns, `1` IndBr, `1/1`, `exposed`, `4/4`) ->
      `annotations-hardened` (`18,711` insns, `23` IndBr, **`0/1`, `hidden`,
      `0/4`**); `x86_64-pc-windows-msvc` PE `plain` (`956` insns, `1` IndBr,
      `1/1`, `exposed`, `4/4`) -> `annotations-hardened` (`18,942` insns, `23`
      IndBr, **`0/1`, `hidden`, `0/4`**).
  - *Automated dynamic/symbolic & blinded multi-model stress results (`2026-12-22`):*
    - **Unicorn 2.1.4 ARM64 relocated register-trace probe on `codec_filter_export`:**
      - `plain` (`nonzero_s0`): `453` insns, `4` fixups, `lut9_in_gpr=70`,
        `lut14_in_gpr=2`; `plain` (`zero_s0`): `lut9_in_gpr=120`, `lut14_in_gpr=138`.
      - `annotations-hardened` (`nonzero_s0`, 193 Mach-O fixups rebased):
        **`6,409` insns (`14.1x` amplification)**, bit-exact return `6bfb49f1`,
        `lut9_in_gpr=2` (`35x` fewer occurrences; only the constant-folded
        prologue index, while dynamic loop indices remained split-shared in
        Kogge-Stone A2B), `lut14_in_gpr=2`. With `zero_s0`, `0 ^ LUT[9]`
        still materializes `LUT[9]` in `a` after the prologue XOR (honest
        black-box limit flagged by `lyra inspect`'s
        `caller_indexed_table_consumer` warning).
    - **Z3 10-second bit-vector inversion probe:** `plain_eq64` solved (`sat`)
      in `0.0178s`; exact 1024-bit BV model of `@__lyra_pf_check` RSA-512
      timed out (`unknown`) at `10.0071s`.
    - **Blinded static + Ghidra 12.2 + Python-sandbox LLM evaluation (graded via
      `eval_analysis_impact.py --grade-responses`, verified zero sandbox leaks):**
      - `gemini-pro` (Ghidra C + objdump JSON + Python sandbox, <=3 min / 6
        reads): `plain` **`5/5` (100%)**, `annotations-hardened` **`0/5` (0%)**
        (0 refusals on `plain`; 1 transient safety-filter retry on hardened that
        recovered cleanly).
      - `gemini-flash` (Ghidra C + objdump JSON + Python sandbox, <=3 min / 6
        reads): `plain` **`5/5` (100%)**, `annotations-hardened` **`0/5` (0%)**
        (0 refusals / 0 safety-filter hits).
      - `gemini-flash` tool-augmented extended static session (Ghidra C +
        objdump JSON + Python scripting, up to 9 min): `plain` **`5/5` (100%)**
        in 75s, `annotations-hardened` **`0/5` (0%)** after 9 min (0 refusals /
        0 safety-filter hits).
    - *Evidence limits:* External `claude` and `codex` CLI sessions on this host
      had expired OAuth tokens (`401` / expired session) and were not runnable
      unattended; blinded scores above therefore cover Gemini Pro and Gemini
      Flash static/decompiler + Python budgets only and do not represent
      interactive dynamic debugging (`ctypes`/LLDB execution of exported
      symbols) or unconstrained human reverse engineering.
  - *`v1.0.0` stability & upstream toolchain audit (`docs/stability.md`, `README.md`, `src/ir.rs`):*
    - Published SemVer `1.x` stability guarantees for all CLI subcommands,
      presets, `schema_version: 1` JSON contracts (`doctor`, `inspect`, `shim`,
      `compile-commands`, `LYRA_COVERAGE`), v1/v2 pass profiles, and
      `lyra-macros` `1.x` / `include/lyra.h`, plus added unit test
      `v1_stability_lyra_macros_catalog_matches_core_pass_and_preset_contract`.
    - Audited live upstream status (`2026-12-22`): Rust `1.100.1` matches
      current upstream Rust stable; upstream LLVM released `llvmorg-23.1.8`
      (2026-12-15), while both required upstream PRs (`#246408` CodeGenPrepare
      static-alloca GEP cycle and `#250885` Clang `-MJ` dry-run preservation)
      remain **open**, confirming the private schema-4 LLVM `23.1.6` SDK
      remains mandatory for `v1.0.0`.

- **Shipped Post-`v1.0.0` IDA Regression, RELRO & Coverage Audit:**
  - *Root-cause fixes (`src/obfuscator/string_encryption.rs`, `src/obfuscator/startup_analysis.h`, `src/obfuscator/point_function.h`, `src/obfuscator/point_function.cpp`, `src/obfuscator/nonlinear_mba.rs`, `src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `src/obfuscator/coverage.rs`, `src/inspect.rs`, `src/ir.rs`):*
    - Stopped `--string-enc` from encrypting binary fields inside function-pointer-bearing `.data.rel.ro` structs (such as Rust trait-object vtables) and binary integer metadata inside pointer structs (`core::panic::Location`), and stopped `startup_analysis.h::reachable` from expanding decrypted-global sibling initializers out of `lyra_decrypt_strings_stub_*`. On `lyra-quote-api` (`x86_64-unknown-linux-gnu`), writable `.data` dropped from `17,248 B` to `11,408 B` (`-33.8%`), restoring all `36+` Rust vtables and `137` `Location` descriptors to `.data.rel.ro`, removing `176` false-positive struct "strings" (`334 -> 158`), cutting `indirect-global` `startup_dependency` skips by `98.4%` (`4,244 -> 66`), restoring `function-merge` (`0 -> 2`), `arg-encode` (`1 -> 9`, including `total_cents`), and `indirect-global` (`10 -> 30`).
    - Wired missing `HotLoopCalleeGuard` into `apply_layered_pipeline` (`src/ir.rs`), aligned `pfEligibleConstant` and `nonlinear_mba::substitute_icmp` to exclude trivial bitmasks (`0x7fffffffffffffff`, `0xff << 32`) and 64-bit sign-tagged niches (`0x8000_0000_0000_0003`), added `lyra.flatten` and pass-synthetic metadata to `point_function.cpp::hasSkipMetadata`, and prevented synthetic pass arithmetic and external declarations from promoting dynamic comparisons to 512-bit homomorphic checks.
    - Fixed `mba-nonlinear` `LYRA_COVERAGE` `instructions_added` parity (`+ icmp_instructions_added`), added `ModuleBudget` to `virtualization.cpp` and pre-existing `lyra.vm` / structural pre-budget accounting to `virtualization.rs` (eliminating bogus `growth_budget` misreporting in layered mode), elided guaranteed no-op post-VM layer invocations in `run_per_layer`, added `vm_hardened_skip_reason_counts` to `lyra inspect`, and added per-function `transformed_functions` arrays across all function-scoped passes (`schema_version: 1`).
  - *Observed measurements (`lyra-quote-api` + independent `lyra-telemetry-router`, Linux `x86_64`, Rust `1.100.1`, LLVM `23.1.6`, IDA Pro `9.1` + Hex-Rays, 3-round medians):*
    - Matched `orig (cgu=1)` HTTP latency `23.9 us` p50 / `61,972` conc8 rps (`3,188 KB` RSS) vs fixed `balanced` `25.1 us` / `62,150` rps (`3,264 KB`), fixed `max-nonlinear` `33.0 us` / `56,124` rps (`3,896 KB`), fixed `max-macro` `33.6 us` / `55,243` rps (`3,884 KB`), and fixed `Option<u32>` `29.9 us` / `55,866` rps (`3,880 KB`) — all `11/11` HTTP oracle cases exact.
    - Confirmed the `~75x` Hex-Rays pseudocode expansion (`669 -> 50,124` lines on a `3.83x` machine-code handler) is `~95%` decompiler switch-table repetition (`~100` switches x `~253` cases, `22,227` `goto`s, `1-2` `JUMPOUT`s) over one shared `indirectbr` table, not protection of unblinded Tier-0 literals (`-1`, `9`, `-10`, `90`, `-100`, `400`, `401`).
    - Confirmed on independent `lyra-telemetry-router` that static call-graph hot-loop detection (`loop_analysis.h`) cannot observe dynamic `dyn Trait` vtable dispatch (`1.7 ms` plain vs `450 ms` when a vtable-dispatched method inside a 200k loop gets an RSA-512 point function); documented opt-out guidance in `docs/passes.md`.

- **Shipped Tier 65 (Indirect-Branch Table/Decode Compaction & Itanium EH Function Merging):**
  - *Indirect-branch table & unconditional-decode compaction (`src/obfuscator/indirect_branch.rs`, `src/obfuscator/integer_decoder.rs`):*
    - Filtered per-function `@lyra_ib_tbl.*` block-address tables to only blocks actually targeted by rewritten `br` instructions (instead of indexing every non-entry, non-EH-pad basic block in the function), cutting dead `blockaddress` slots and `.data.rel.ro` PIE relocations while keeping `ib_decoy` single-block safety intact.
    - Added `Decoder::emit_xor_u32_decode_at` (`asm ""` tied-register barrier + single `xor`, zero `sub`/`mul`) for unconditional `indirectbr` edges while retaining full `AffineU32` decoding on conditional branches and indirect switches.
  - *Itanium EH-aware selective function merging (`src/obfuscator/function_merge.cpp`, `src/obfuscator/function_merge.rs`):*
    - Switched `function_merge.rs` to `should_skip_function_allowing_eh` and updated `function_merge.cpp` to allow Itanium EH (`landingpad`/`resume`/`invoke`) peers sharing an identical personality function pointer (encoding the personality pointer in homogeneous and heterogeneous compatibility keys, setting the dispatcher personality, and rewriting both `CallInst` and `InvokeInst` sites outside doomed originals while preserving normal/unwind destinations, calling convention, and debug locations). Windows MSVC funclet EH (`catchswitch`/`catchpad`/`cleanuppad`/`catchret`/`cleanupret` and `"funclet"` operand bundles) remains fail-closed.
  - *Measured impact (`lyra-quote-api`, Linux `x86_64`, Rust `1.100.1`, LLVM `23.1.6`, 3-round medians vs post-v1.0.0 audit baseline):*
    - `max-nonlinear`: binary size `2,006,392 B -> 1,933,376 B` (`-73.0 KB`), `.text` `1,082,627 B -> 1,057,715 B` (`-24.9 KB`), `.data.rel.ro` `88,344 B -> 76,688 B` (`-11.7 KB`, `-50%` vs `v1.0.0`), `function-merge` `0 -> 13` merged functions (`4` groups, `30` calls), sequential HTTP throughput `35,683 -> 36,950 rps` (`+3.6%`), `VmHWM` `3,872 -> 3,828 KB`.
    - `max-nonlinear` + `lyra-macros`: binary size `1,993,208 B -> 1,921,656 B` (`-71.6 KB`), `.text` `1,076,019 B -> 1,051,779 B` (`-24.2 KB`), `.data.rel.ro` `88,152 B -> 76,504 B` (`-11.6 KB`), `function-merge` `0 -> 13` merged functions (`4` groups, `30` calls), sequential HTTP throughput `34,903 -> 37,723 rps` (`+8.1%`, p50 `27.3 -> 26.3 us`), `VmHWM` `3,864 -> 3,796 KB`.
    - `balanced`: `function-merge` `0 -> 14` merged functions (`4` groups, `38` calls), `22.0 us` p50 / `44,574` seq rps / `68,840` conc8 rps.
    - Verified live native C++20 `throw`/`catch`/RAII oracle on macOS ARM64 (`3/3` Itanium EH functions merged into `@lyra.merged.0`, `6/6` call/invoke sites rewritten, exact `ok=182 caught=3 dtors=60` match), MCJIT parity, cross-target Windows MSVC fail-closed unit tests, and full `ci_smoke.py --suite smoke`.

- **Shipped Tier 66 (Itanium EH `--arg-encode`/`--arg-pack` & `--function-clone` Coverage):**
  - *Itanium EH & `InvokeInst` `--arg-encode` / `--arg-pack` (`src/obfuscator/arg_encode.cpp`, `src/obfuscator/arg_encode.rs`):*
    - Replaced blanket `hasExceptionHandling(F)` rejection with `hasWindowsEhPads(F)` so Itanium EH callees (`invoke`/`landingpad`/`resume` with no Windows MSVC funclets) qualify for scalar argument/return encoding and `--arg-pack` (guarding packing against `blockaddress`-taken functions and copying `PersonalityFn` onto the packed replacement).
    - Upgraded call-site rewriting from `CallInst` to `CallBase` (`CallInst` + `InvokeInst`), decoding `InvokeInst` returns at unique-predecessor, non-EH-pad normal destinations (gracefully skipping return encoding when an `invoke` normal destination has multiple predecessors or LCSSA PHIs referencing the invoke while still encoding/packing parameters). Windows MSVC funclet callees remain fail-closed.
  - *Unused-personality & `InvokeInst` `--function-clone` (`src/obfuscator/function_clone.cpp`, `src/obfuscator/function_clone.rs`):*
    - Switched `function_clone.rs` to `should_skip_function_allowing_eh`, removed the redundant `F.hasPersonalityFn()` rejection on call-free leaves (the body scan already rejects every `CallBase`/EH pad), and extended call-site validation/redirection to `CallBase` (`CallInst` + `InvokeInst`).
  - *Verification (`lyra-quote-api`, live C++20 `throw`/`catch`/RAII, and unit/smoke suites):*
    - On `lyra-quote-api` (`x86_64-unknown-linux-gnu`), `--arg-encode` expanded `8x` from `2` functions (`3` calls) to the full module cap of `16` functions (`37` call/invoke sites rewritten), reducing `.text` by another `6.5 KB` (`1,051,779 -> 1,045,283 B` on `max-macro`) while passing all HTTP oracle checks (`24.9 us` p50 `balanced`, `31.2 us` `max-nonlinear`, `32.3 us` `max-macro`).
    - Verified live native C++20 `throw`/`catch`/RAII oracle on macOS ARM64 (`3/3` functions arg-encoded & packed across `12` call/invoke sites, `pure_leaf` cloned across `4` sites, exact `acc=0000000c41d62152 caught=1 dtors=40` match), MCJIT/verifier/cross-target Windows MSVC COFF fail-closed unit tests, and full `ci_smoke.py --suite smoke`.

- **Shipped Tier 67 (EH-Aware `--gep-offset` / `--gep-dynamic`):**
  - Switched `src/obfuscator/gep_offset.rs` from `Exclusions::reason` to `Exclusions::reason_allowing_eh` + `util::windows_eh_entry_blocks` (skipping Windows MSVC funclet blocks with `eh_funclet`), removing the last non-EH `Exclusions::reason` call across all 19 passes.
  - Verified with Itanium EH + Windows MSVC COFF cross-target unit tests (`tier67_eh_aware_gep_offset_supports_itanium_and_msvc_entry_blocks_while_skipping_funclets`), live native C++20 `throw`/`catch`/RAII GEP oracle, and `ci_smoke.py --suite gep-offset` / `--suite gep-dynamic` / `--suite smoke`.

- **Shipped Tier 68 (White-Box Trace-Based Devirtualization & VTIL-Style Lifter Benchmark):**
  - *Self-verifying AArch64 Unicorn + VTIL-style lifting harness (`scripts/eval_trace_devirt.py`, `scripts/test_eval_trace_devirt.py`, `tests/heldout_analysis/trace_devirt_bench.cpp`):*
    - Compiles four freestanding AArch64 workloads (`td_arx_mix`, `td_tier_policy`, `td_state_crc`, `td_auth_gate`) with `lyra cc` + `ld.lld`, traces full execution in Unicorn (`UC_ARCH_ARM64`), verifies every lifted AArch64 instruction concretely against Unicorn CPU state, scalarizes all stack/VReg memory slots & constant tables into straight-line SSA LLVM IR (modeling VTIL `StackPinningPass` + `ConstantMemory` + `DeadCodeEliminationPass`), optimizes with LLVM 23.1.6 `opt -passes='default<O3>'`, verifies post-`opt` semantic parity, and runs five automated attacks: (1) VMHunt central-dispatcher `BR` & helper `BL` landmark analysis, (2) VTIL post-`opt -O3` surviving instruction & secret-constant scan, (3) Triton/Saturn backward taint slicing, (4) Z3 `BitVec(64)` symbolic solving + concolic `B.cond`/`CSEL` branch-flip forgery probing, and (5) Syntia/QSynthesis-style handler I/O synthesis.
  - *Recorded baseline on `main` (`1a8cbd0`, seed 42, `opt_semantic_parity = True` across all 12 runs):*
    - `vm-basic` (`--virtualize --vm-superinstructions`) collapses completely under VTIL + `opt -O3`: `td_arx_mix` `457 -> 31` insns (`1.2x` plain, `6/6` secrets exposed), `td_tier_policy` `383 -> 5` insns (`0.4x`, Z3 `sat`), `td_state_crc` `2,322 -> 39` insns (`0.6x`, `4/4` secrets), `td_auth_gate` `452 -> 24` insns (`0.7x`, `auth_forgery_blocked = False`).
    - `vm-hardened` resists naive collapse (`td_arx_mix` `745` insns / `29.8x`, `td_tier_policy` `26,320` / `2,193x`, `td_state_crc` `4,779` / `69.3x`, `td_auth_gate` `26,452` / `801.6x`, Z3 `unknown` on all 4), while exposing four concrete hardening gaps: (a) `100.0%` central `vm.dispatch` `BR` concentration (`unique_br_sites = 1`), (b) `18–34` shared helper `BL` landmarks (`38.5–82.8%` top helper share), (c) `7` secret `mul`/`xor` constants still folding back to plaintext after VTIL + `opt -O3` (`2` in `td_arx_mix`, `3` in `td_state_crc`, `2` in `td_auth_gate`), and (d) `td_auth_gate` `CSEL` branch-flipping still forging a valid `0x1000...` proof (`auth_forgery_blocked = False`, `0/10` flips corrupted).

- **Shipped Tier 69 (Direct-Threaded VM Dispatch & Anti-Landmark Polymorphic Inlined VRegs):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `src/ir.rs`, `src/main.rs`, `src/annotations.rs`, `crates/lyra-macros/src/lib.rs`):*
    - Added additive `--vm-threaded-dispatch` (requiring `--vm-opaque-dispatch`, enabled in `--preset vm-hardened`, `--preset max-nonlinear`, and `#[lyra::vm]`; kept off in `--preset balanced-vm` for compact code size).
    - Emits polymorphic per-handler-tail `indirectbr` transitions (`<= 32` handlers, with unique seeded 32-bit `SiteSalt` across a pure `memory(none)` barrier so backend `BranchFolding`/`TailMerge` retains distinct `BR`/`JMP` sites; periodic 1-in-16 integrity checks and EH edges cleanly route through `vm.dispatch`), reporting additive `threaded_dispatch_sites` in `LYRA_COVERAGE`.
    - On bounded threaded functions (`<= 24` handlers), inlines masked VReg reads (with per-site polymorphic additive-mask shift across a pure barrier), masked writes/commits, and A2B conversions directly inside each handler instead of calling shared `@__lyra_vm_read_*` / `@__lyra_vm_write_*` / `@__lyra_vm_a2b_*` helpers.
  - *Measured A/B on `scripts/eval_trace_devirt.py` (`vm-hardened`, seed 42, `opt_semantic_parity = True` across all 12 runs):*
    - `td_tier_policy`: `unique_br_sites` `1 -> 9`, `top_br_share_pct` `100.0% -> 18.2%`, `internal_bl_execs` `26 -> 7` (`-73%`), `top_helper_share_pct` `38.5% -> 14.3%`.
    - `td_state_crc`: `unique_br_sites` `1 -> 9`, `top_br_share_pct` `100.0% -> 20.0%`, `internal_bl_execs` `29 -> 3` (`-90%`), `top_helper_share_pct` `82.8% -> 33.3%`, Syntia synthesized handlers `1/1 -> 0`.
    - `td_auth_gate`: `unique_br_sites` `1 -> 5`, `top_br_share_pct` `100.0% -> 20.0%`, `internal_bl_execs` `34 -> 3` (`-91%`), `top_helper_share_pct` `64.7% -> 33.3%`.
    - `td_arx_mix`: `internal_bl_execs` `18 -> 2` (`-89%`, only stack-zero `memset`; `1` total `BR` because the entire 4-round cipher fuses into one `SuperDag` + `Return`).
    - Tradeoff: freestanding ELF `.text` across all 4 functions grew from `21,420 B` to `36,812 B` (`1.72x`); `balanced-vm` retains compact shared helpers (`19,520 B`).
    - Verified with `tier69_threaded_dispatch_eliminates_central_hub_and_shared_vreg_helpers` (MCJIT + x86-64/AArch64/Windows MSVC COFF lowering), `lyra-macros` tests, Python tests, and full macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tier 70 (Anti-VTIL Cross-Share Mul/And/Xor, SplitA/SplitB Table Ingestion & Section 12–15 Trace-Devirt Checks):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `scripts/eval_trace_devirt.py`, `scripts/test_eval_trace_devirt.py`):*
    - Upgraded masked `Mul` and `And` in `EmitMaskedInst` to true cross-share split form (`S_A = ((X.A & Y.A) ^ MOut) ^ (X.B & Y.B)`, `S_B = ((X.A & Y.B) ^ MOut) ^ (X.B & Y.A)`, and regrouped cross-term `Mul` shares), eliminating `opt -O3` distributive constant factoring (`X.A * (Y.A + Y.B) -> X.A * C`).
    - Under `--vm-threaded-dispatch`, routes 32/64-bit masked `Xor` through mixed additive/Boolean shares (`(x + y) - 2*(x & y)`), evolves `MaskState` nonlinearly (`(s * odd + c) ^ (s >> 17) ^ ((s * s) | odd)`), re-masks `ToAdd` outputs, inlines pool zero-init (`vm.zinit`), and ingests `noundef` scalar integer arguments (`i8`–`i64`) + `MixSaltInt` through private 256-byte immutable `.rodata` split tables (`SplitA[b] ^ SplitB[b] == b`, 512 bytes/fn).
    - Extended `scripts/eval_trace_devirt.py` with Section 12–15 stronger attacker checks: `forward_backward_slice` (stripping pure constant rolling-key noise), Mode A value-only vs Mode B address-as-data symbolic `.rodata` table lifting + empirical frontier blindness alarm, 4-point `(0, -1)` SiMBA / MBA-Blast linear-MBA recovery on handlers and lifted functions, and 8-variant raw/negation/NOT/top-bit-flip secret scanning.
  - *Measured Tier 69 → Tier 70 A/B (`eval_trace_devirt.py --seed 42`, Mode B symbolic `.rodata` tables + `opt -O3` + Z3 `QF_BV`, `12/12` exact semantic parity):*
    - Exposed secrets under 8-variant scan: `plain` `18/18`, `vm-basic` `13/18`, Tier 69 `vm-hardened` `9/18` → **Tier 70 `vm-hardened` `0/18` (`0` across all 4 targets)**.
    - Value-only frontier blindness: `plain` `0/4` (`ok`), `vm-basic` `0/4` (`ok`), **Tier 70 `vm-hardened` `4/4` (`BLND`, `vo_live=[]` vs `sym=[0,1]`, `64` data-indexed `.rodata` table loads per target)**.
    - Post-`opt -O3` Mode B instruction survival (`vs plain`) & `fwd∩bwd` slice: `td_arx_mix` `1,510` (`60.4x`, `58.1%`), `td_tier_policy` `26,470` (`2,205.8x`, `60.3%`), `td_state_crc` `6,985` (`101.2x`, `59.1%`), `td_auth_gate` `27,222` (`824.9x`, `60.3%`); Z3 hits `100,000` node cap (`unknown`) on `4/4` targets; `lifted_simba_4pt_recovered = False` on `4/4` targets (`simba_4pt_handlers`: `0/0/0/2`).
    - Tradeoff: freestanding ELF `.text` across all 4 targets grew from `36,812 B` (Tier 69) to `48,404 B` (`1.31x`), plus `2 KiB` total `.rodata` for `SplitA`/`SplitB` tables; `td_auth_gate` concolic branch-flip forgery (`auth_forgery_blocked=False`) remains open for Tier 71.
    - Verified with `tier70_cross_share_mul_and_mixed_domain_xor_preserve_semantics_and_hide_constants` (MCJIT + cross-target ELF/Mach-O/COFF), 6 `test_eval_trace_devirt.py` unit tests, full Rust/Python suites, and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tier 71 (Dark-Branch / Dark-Select One-Way Preimage Key Binding & Anti-Concolic Guards):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `docs/passes.md`):*
    - Added non-bijective one-way compression `evalDarkBranchKey64`/`emitDarkBranchKey64` (`(H1 * M2) ^ (H1 * H1)` squaring term prevents algebraic inversion from the stored digest back to `L0 = (X & Mask) ^ P0` or secret `C`).
    - Bound RSA-512 point-function `SuperDagBranch`, `SwitchCasePf` (via parallel `.rodata` `SwDarkExpTbl`), and diamond-flattened `Instruction::Select` arms directly to `Delta64 = MaskBarrier(OneWayHash64(L0, DarkSalt) ^ ExpectHash64)` **before** `SelectPC`/`CSEL`, plus branchless `CurTagVal` coupling — so flipping either `__lyra_pf_check` (`cset w0, eq`) or the branch/select `CSEL` without knowing `C` yields a scrambled PC or 64-bit cryptographic garbage instead of the untaken `Match` arm.
    - Added dual-check anti-concolic branch guards on non-PF `SuperDagBranch` predicates (independent `MaskBarrier`-separated re-evaluation + two `SelectPC` comparisons scrambling `Next` and `CurTagVal` on mismatch) and memory-safe `InvalidSlot` (`llvm.trap()`) bounds clamping in `EmitNextTransition` and `Dispatch`.
    - Added additive `dark_bound_branches` counter to `VirtualizationStats` / `LYRA_COVERAGE` (`schema_version: 1`).
  - *Measured Tier 70 → Tier 71 A/B (`eval_trace_devirt.py --seed 42`, Mode B symbolic `.rodata` tables + `opt -O3` + Z3 `QF_BV`, `12/12` exact semantic parity):*
    - `td_auth_gate`: **`auth_forgery_blocked = False -> True`** (both `__lyra_pf_check`'s `cset w0, eq` AND the dark `CSEL` return 64-bit cryptographic garbage on forced flip; zero forgery possible; `postO3 = 27,347` = `828.7x`, `fwbw = 60.5%`, `vo_blind = True`, `sec = 0`, `simba_h = 0`).
    - `td_tier_policy`: branch-flip resilience `33.3% (4/12) -> 100.0% (12/12)` (`postO3 = 26,590` = `2,215.8x`, `fwbw = 60.1%`, `vo_blind = True`, `sec = 0`).
    - `td_state_crc`: branch-flip resilience `0.0% (0/2) -> 66.7% (8/12)` (`postO3 = 7,041` = `102.0x`, `fwbw = 58.5%`, `vo_blind = True`, `sec = 0`).
    - `td_arx_mix`: `postO3 = 1,501` (`60.0x`), `fwbw = 57.9%`, `vo_blind = True`, `sec = 0`, `simba_h = 0`.
    - Tradeoff: freestanding ELF `.text` across all 4 targets grew modestly from `48,404 B` (Tier 70) to `49,100 B` (`+696 B`, `+1.4%`); `balanced-vm` remains unaffected.
    - Verified with `tier71_dark_branch_key_binding_and_invalid_slot_trap_preserve_semantics` (MCJIT `auth_and_sw` + `auth_diamond` + cross-target x86-64/AArch64/Windows MSVC COFF), full Rust/Python suites, and macOS ARM64 `ci_smoke.py --suite smoke`.
  - *Cross-Suite & Real-World Corpus Qualification (`Darwin arm64`, `Rust 1.100.1`, `LLVM 23.1.6`, seed 42, 5 runs):*
    - Held-out `v12_dsp_codec` (`annotations-hardened`, `main` vs Tier 71): `.text` `98,716 B -> 148,452 B` (`1.50x`), `IndBr` `22 -> 65` (`2.95x`), `Strings` `0/1`, `SBOX` `hidden`, `Magic` `1/4`, median runtime `90.46 ms -> 100.37 ms` (`+10.9%`), exact native oracle parity.
    - Unmodified 5-workload corpus (`scripts/corpus_benchmark.py`, `preset-balanced-vm` / `preset-vm-hardened`, all oracles + `ctest` + C++17 EH PASS):
      - `zlib 1.3.1`: `balanced-vm` `1.25x` deflate / `1.05x` inflate (`66` VM); `vm-hardened` `19.25x` deflate / `4.86x` inflate (`86` VM, `ctest` PASS).
      - `fmt 12.2.1`: `balanced-vm` `0.98x` (`1.53x` size, EH PASS 4/4); `vm-hardened` `0.98x` (`1.63x` size, EH PASS 4/4).
      - `lz4_flex 0.11.5`: `balanced-vm` `0.98x` comp / `0.98x` decomp (`1.07x` size); `vm-hardened` `1.41x` comp / `0.99x` decomp (`1.18x` size).
      - `sqlite3 3.49.2`: `balanced-vm` `1.11x` (`1.81x` size); `vm-hardened` `1.27x` (`1.18x` size).
      - `serde_json 1.0.157`: `balanced-vm` `0.91x` (`1.28x` size); `vm-hardened` `13.41x` (`1.25x` size, `8` VM incl. hot loops).

- **Shipped Tier 72 (Hot-Loop Indirect / Vtable Dispatch Awareness & `hot_loop_indirect_call` Advisory):**
  - *Implementation (`src/obfuscator/loop_analysis.h`, `src/obfuscator/virtualization.cpp`, `src/obfuscator/point_function.cpp`, `src/inspect.rs`):*
    - Added bounded read-only `VtableSlotIndex` + `resolveCallTargets` in `loop_analysis.h` indexing immutable module constant tables (Rust `dyn Trait` vtables, C++ Itanium `_ZTV` / MSVC `??_7` vtables with discovered address-point offsets, and constant function-pointer tables) and tracing `select`/`phi`/local-alloca/local-callback-arg provenance, shared by `collectHotLoopCallees` (`point_function.cpp`, `advanced_mba.rs`, `nonlinear_mba.rs`, `gep_offset.rs`) and `virtualization.cpp::classifyModuleLoops` (`--vm-skip-loops`, `lyra inspect`). Explicit `#[lyra::vm]` / `LYRA_VM` (`"lyra.vm.force"`) overrides remain protected.
    - Exported `lyra_collect_unresolved_hot_loop_indirect_callers` and surfaced a `hot_loop_indirect_call` warning advisory in `lyra inspect` (ignoring null-only `void(ptr)` vtable drop slots) when a hot loop invokes an unresolved dynamic indirect call.
  - *Measured A/B (Darwin arm64, `Rust 1.100.1` + `LLVM 23.1.6`, 200k-iteration vtable pipeline under `--preset balanced --seed 42`, exact oracle parity):*
    - C++20 `std::vector<Stage *>` `virtual` pipeline: `plain 1.792 ms`, pre-Tier-72 `425.304 ms` → Tier 72 **`3.357 ms` (`126.7x` faster)** while cold `ColdAuthImpl::check_token` retains RSA-512.
    - Rust `Vec<Box<dyn Stage>>` `dyn Trait` pipeline: `plain 1.490 ms`, pre-Tier-72 `421.464 ms` → Tier 72 **`2.843 ms` (`148.2x` faster)**; `lyra inspect` classifies `ScaleStage::transform` as `in-hot-loop` and `ColdAuthImpl::check_token` as `none` / `balanced-vm eligible`.
  - *Verification:* `tier72_vtable_and_fn_ptr_table_hot_loop_callees_skip_rsa_while_cold_and_forced_vm_keep_it`, `tier72_inspect_resolves_vtable_hot_callees_and_warns_on_unresolved_indirect_hot_calls`, full Rust/Python suites, and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tier 73 (Anti-Trace-Devirt Round 2: Mid-Execution Split-Table Re-Masking, Branchless Dual-Check Select/Loop Guards, Mode C Multi-Trace Differential & Non-VM SiMBA Benchmark):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `scripts/eval_trace_devirt.py`, `scripts/test_eval_trace_devirt.py`):*
    - Added bounded mid-execution and return data-indexed split-share re-masking (`ReMaskShareViaTables`, capped at `<= 4` sites/fn, reusing the existing 512-byte `.rodata` `SplitA`/`SplitB` tables with zero extra `.rodata` growth): routes both Boolean shares `(A, B)` independently through `SplitA[a_i] ^ SplitA[b_i]` / `SplitB[a_i] ^ SplitB[b_i]` without recombining plaintext before the table lookups across `SuperDag`/`SuperDagBranch` outputs (`MaxBytes = 2`), `SuperDagRet`, and `Kind::Return` (`MaxBytes = 4`), reporting additive `table_reencode_sites` in `LYRA_COVERAGE`.
    - Replaced bare `SelectInst` (`CSEL`) on non-PF integer selects under `--vm-threaded-dispatch` with branchless bitmask selection + bounded dual-check predicate verification (`<= 6` selects/fn) folding any single-flip mismatch into `CurTagVal` and next-PC corruption (`InvalidSlot` trap), and extended `SuperDagBranch` dual-check guards (`<= 8` branches/fn) to loop branches.
    - Extended `scripts/eval_trace_devirt.py` with Mode C multi-trace differential probing across 3 distinct concrete inputs (`diff_parity_ok`, `diff_secret_leaks`, `diff_mask_varies`, `diff_min_post_opt`), `--include-non-vm` evaluation (`non-vm-mba-adv`, `non-vm-mba-nl`, `non-vm-full`), and fixed `probe_handler_synthesis` to inspect only genuinely modified GP registers (`len(nodes) > 2`, eliminating bogus `x ^ 0` identity hits on untouched `X0`).
  - *Measured 6-profile A/B (`eval_trace_devirt.py --seed 42 --include-non-vm`, 72/72 Mode B + Mode C exact semantic parity):*
    - `vm-hardened` (`.text = 51,524 B`, `+4.9%` vs Tier 71, `+0 B` `.rodata`): `0/18` secrets across all 3 concrete inputs (`DSc = 0`), `4/4` `value_only_frontier_blind = True`, `4/4` `diff_mask_varies = True` (vs `0/4` in `vm-basic`), `4/4` Z3 `unknown (100k)`, `auth_forgery_blocked = True`; symbolic `.rodata` table loads rose from `64` to `80` (`td_arx_mix`, `PostO3 = 1,626` = `65.0x`), `116` (`td_tier_policy`, `26,833` = `2,236.1x`), `150` (`td_state_crc`, `7,414` = `107.5x`, flip resilience `66.7% -> 75.0%`), and `96` (`td_auth_gate`, `27,452` = `831.9x`).
    - Non-VM controls (`non-vm-mba-adv`, `non-vm-mba-nl`, `non-vm-full`): `0/18` multi-trace secrets and `lifted_simba_4pt_recovered = False`, but collapse to `1.1x–4.4x` post-`opt -O3` (`td_tier_policy` Z3 `sat`), `vo_blind = False`, and `auth_forgery_blocked = False` (`0%` flip resilience), confirming empirically why VM cross-share encoding + table transitions + dark-branch binding remain essential against white-box trace devirtualization.
  - *Verification:* `tier73_mid_exec_split_table_reencode_and_branchless_select_dual_check_preserve_semantics` (MCJIT exact parity), full Rust/Python suites, and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tier 74 (Annotated Small-Constant & Narrow-Width Blinding + `lyra inspect` Small-Constant Visibility):**
  - *Implementation (`src/annotations.rs`, `src/ir.rs`, `src/obfuscator/constant_blinding.rs`, `src/inspect.rs`, `docs/passes.md`):*
    - Added zero-trace RAII `AnnotatedConstantBlindGuard` (`lyra.cb.annotated`) in `src/annotations.rs` / `src/ir.rs` so source-annotated functions enabling `--constant-blind` promote non-trivial small and narrow (`i8`/`i16`/`i32`/`i64`, excluding `0`/`1`/`-1`) literals into Tier-3 adaptive headroom (`TIER3_FUNCTION_LIMIT = 24`, sub-ranked strictly below genuine `>= 32`-bit high-entropy constants) while leaving unannotated presets byte-identical.
    - Added additive `small_constants` (per-function) and `total_small_constants` (summary) fields to `lyra inspect --json` (`schema_version: 1`).
  - *Verification:* `tier74_annotated_small_and_narrow_constants_get_tier3_priority_without_affecting_unannotated` (MCJIT exact parity), `tier74_annotated_constant_blind_promotes_small_and_narrow_literals_and_strips_marker`, `tier74_inspect_counts_small_and_narrow_constants_separately_from_tier3`, full Rust/Python suites, and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tier 75 (Windows MSVC EH Coverage Parity: `--function-merge`, `--arg-encode`/`--arg-pack`, `--string-stack`):**
  - *Implementation (`src/obfuscator/function_merge.cpp`, `src/obfuscator/arg_encode.cpp`, `src/obfuscator/string_encryption.rs`, `docs/passes.md`):*
    - `--function-merge` (`function_merge.cpp`): allows merging peers carrying an unused Windows MSVC personality (`@__CxxFrameHandler3` with zero funclet pads and zero invokes — common on Rust Windows MSVC functions) while keeping active MSVC funclet pads fail-closed.
    - `--arg-encode` / `--arg-pack` (`arg_encode.cpp`): allows Windows MSVC EH callees (`cleanuppad`/`catchswitch`/`catchpad`, entry-color parameter decoding & return encoding guarded by `canBarrierAt`) and entry-color `invoke` call sites while keeping funclet-internal calls (carrying `"funclet"` operand bundles) fail-closed.
    - `--string-stack` (`string_encryption.rs`): handles entry-level Windows MSVC `invoke` call sites unwinding directly to a `catchswitch within none` by inserting a `cleanuppad` trampoline (`lyra.str.stack.unwind` → `call @__lyra_stack_zero [ "funclet"(token %cp) ]` → `cleanupret from %cp unwind label %orig_catchswitch`) instead of falling back to startup `ctor`.
  - *Verification:* Cross-target `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` COFF object-lowering unit tests across all three modules (`function_merge.rs`, `arg_encode.rs`, `string_encryption.rs`), full Rust/Python suites, and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tier 76 (Anti-Concolic `SuperSelect`/`SuperBranch`/`SwitchDense` Guards, Flattened Acyclic Source-Switch RSA-512 Protection, & 5-Target Trace-Devirt Benchmark):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/control_flow_flatten.cpp`, `src/obfuscator/point_function.cpp`, `src/obfuscator/loop_analysis.h`, `src/ir.rs`, `tests/heldout_analysis/trace_devirt_bench.cpp`, `scripts/eval_trace_devirt.py`):*
    - Extended `--vm-threaded-dispatch` branchless bitmask selection, one-way dark-branch/dark-select binding, and bounded barriered dual-check anti-concolic guards to `Kind::SuperSelect`, `Kind::SuperBranch`, and `Kind::SwitchDense` (clamping `CaseWord` with `& 15` so out-of-range fault injections cannot index outside `[0..15]`, while indexing per-handler `DispatchRowPtr` / `DispatchPcKey`).
    - Stopped `--control-flow-flatten` (`control_flow_flatten.cpp`) from erroneously marking lowered user source-switch comparisons (`lyra.flatten.match`) as `!lyra.synthetic_icmp`, and recorded temporary `"lyra.flatten.acyclic"` (stripped before `opaque-symbols` in `src/ir.rs`) when flattening an originally loop-free CFG so `--constant-blind-icmp` (`point_function.cpp`) and hot-loop callee discovery (`loop_analysis.h`) distinguish synthetic flattening dispatcher loops from genuine source hot loops.
    - Added 5th target `td_dense_dispatch` (6-case dense switch with non-PC0 pre-mix and 4 secret 64-bit constants) to `tests/heldout_analysis/trace_devirt_bench.cpp` and `scripts/eval_trace_devirt.py` (`--vm-max-functions 5`).
  - *Measured A/B (macOS ARM64, `seed 42`, exact oracle parity):*
    - Held-out `v12_dsp_codec` (`annotations-hardened`): exposed magic constants dropped from **`1/4` → `0/4`** (`0/1` canary strings, S-box `hidden`, `0/4` magic constants, `.text = 155,620 B`, median `100.72 ms`).
    - `eval_trace_devirt.py` (`vm-hardened`, 5 targets): `td_tier_policy` concolic branch-flip resilience jumped **`33.3%` → `83.3%`** (`+50.0 pp`), and `td_dense_dispatch` achieved **`227.4x` post-`opt -O3`** (`1,592` vs `7`), **`55.2%` `fwd∩bwd` slice**, **`BLND` (`value_only_frontier_blind = True`)**, **`14.3%` TopBR**, **`0` single-trace and `0` multi-trace secrets (`DSc = 0`)**, `Z3 = unknown (100k)`, and **`80.0%` flip resilience** (vs `1.4x` / `sat` / `3` secrets / `27.3%` flip in `vm-basic`).
  - *Verification:* `tier76_flattened_source_switch_secrets_receive_rsa_point_function`, updated `v111_threaded_dispatch_switch_dense_uses_current_row_and_pckey`, full Rust (`549 + 9 + 21`) & Python (`206`, `1` skipped) suites, `flatten-switches`, `vm-switches` (incl. `dense-threaded-*`), and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tier 77 (Non-VM Ordered-Range Borrow-MBA Threshold Blinding & `SuperLoadBranch`/`SuperLoad2Branch` Anti-Concolic Guards):**
  - *Implementation (`src/obfuscator/nonlinear_mba.rs`, `src/obfuscator/virtualization.cpp`, `docs/passes.md`):*
    - Extended `--mba-nonlinear` (`nonlinear_mba.rs`) with branchless `W`-bit unsigned borrow-out MBA (`msb((~a & b) | ((~a | b) & ((a ^ b) - 2*(~a & b))))`, folding `SIGN_BIT` for signed predicates) for proven-defined `i8`–`i64` ordered threshold comparisons (`ult`/`ule`/`ugt`/`uge`/`slt`/`sle`/`sgt`/`sge` with one nonzero constant operand, `<= 4`/function outside hot loops/callees), decoding the threshold constant across a pure `=r,0` tied-register barrier on supported x86-64/AArch64 entry-color blocks (skipping Windows MSVC EH funclets cleanly) and reporting additive `icmp_ordered_encoded` in `LYRA_COVERAGE` (`schema_version: 1`). Eliminates bare `cmp $C, %reg` range bounds (`9`, `99`, `10000`, etc.) in non-VM code without `freeze`, globals, or hot-loop overhead.
    - Extended `--vm-threaded-dispatch` one-way dark-branch key binding (`LbrDarkProof`) and independent barriered dual-check anti-concolic guards to `Kind::SuperLoadBranch` and `Kind::SuperLoad2Branch` (`virtualization.cpp`), closing the last unguarded VM branch handlers.
  - *Measured A/B (`eval_trace_devirt.py --seed 42 --include-non-vm`, 6 profiles × 5 targets × 3 concrete inputs = 90 Mode B + Mode C executions, 100% exact semantic parity):*
    - `vm-hardened`: `td_state_crc` flip resilience jumped **`58.3%` → `91.7%`** (`td_tier_policy` `83.3%`, `td_dense_dispatch` `70.0%`, `td_auth_gate` `auth_forgery_blocked = True`, `0/22` multi-trace secrets `DSc = 0` across all 5 targets, `5/5` `value_only_frontier_blind = True`, `5/5` Z3 `unknown (100k)`).
    - `non-vm-mba-nl` / `non-vm-full`: `td_dense_dispatch` post-`opt -O3` rose from `4.3x` (`non-vm-mba-adv`) to **`6.4x`–`6.7x`**, `0/22` multi-trace secrets across all 5 targets, and bare range-threshold `icmp` literals eliminated from `td_tier_policy`.
  - *Verification:* `tier77_ordered_icmp_borrow_mba_preserves_all_8_predicates_and_hides_thresholds` (exhaustive 256-value `i8` + signed `i32` + `i64` policy MCJIT + 4-target ELF/Mach-O/MSVC COFF), `nonlinear-mba` smoke suite, full Rust (`550 + 9 + 21`) & Python (`206`, `1` skipped) suites, and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tier 78 (Zero-Plaintext Split-Share VM Ordered `ICmp`, Blinded Anti-Concolic Dual-Checks, Branchless Threaded PC/Slot Clamps, & CI Cancellation Status Fix):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `.github/workflows/ci.yml`, `docs/passes.md`):*
    - Added `CanEmitMaskedOrdCmp` / `EmitMaskedValOrdCmp` under `--vm-threaded-dispatch` evaluating all 8 `i8`–`i64` ordered integer predicates (`ult`/`ule`/`ugt`/`uge`/`slt`/`sle`/`sgt`/`sge`) purely on split shares via additive share subtraction + Kogge-Stone A2B + disjoint `(~u & v) ^ ((~u ^ v) & d)` MSB borrow extraction across `SuperDag`, `SuperBranch`, `SuperSelect`, `SuperLoadBranch`/`SuperLoad2Branch`, and standalone `Kind::Operation` handlers.
    - Added `EmitBlindedDualCheck` to eliminate plaintext `FoldCI` immediates from anti-concolic dual-checks (past the 8-site RSA trapdoor cap) using affine-salted blinded images `((X ^ K) * Odd)` for equality and complement-swapped `(~L, ~R)` for ordered predicates, added affine-salted dual-check guards on sparse `Kind::SwitchCase`, and replaced raw `cmp/csel` bounds clamps on `SafePhys` / `SafeSlot` in direct-threaded transitions with branchless bitmask masks so concolic `CSEL` flipping cannot cleanly redirect execution to record 0.
    - Fixed `.github/workflows/ci.yml` `jobs.required` condition (`if: ${{ !cancelled() }}`) so concurrency-cancelled runs stay `cancelled` rather than showing a false red failure.
  - *Measured A/B (`eval_trace_devirt.py --seed 42`, `vm-hardened`, 5 targets × 3 concrete inputs, 100% exact semantic parity):*
    - Concolic branch-flip resilience rose to **`100.0%` (`10/10`)** on `td_dense_dispatch` (up from `70.0%`), **`91.7%` (`11/12`)** on `td_tier_policy` (up from `83.3%`, with `PostO3 = 26,954` = `2,246.2x`), **`91.7%` (`11/12`)** on `td_state_crc` (`PostO3 = 7,600` = `110.1x`), and `auth_forgery_blocked = True` on `td_auth_gate` (`PostO3 = 27,424` = `831.0x`), with `0/22` multi-trace secret leaks (`DSc = 0`), `5/5` `value_only_frontier_blind = True`, `5/5` `diff_mask_varies = True`, and `5/5` Z3 `unknown (100k)`.
  - *Verification:* `tier78_vm_zero_plaintext_ordered_icmp_and_blinded_dual_check_preserve_semantics` (exhaustive `i8` + signed/unsigned `i64` + sparse switch + 10-site past-PF-budget equality MCJIT + 4-target ELF/Mach-O/MSVC COFF), `v12_dsp_codec`, full Rust (`551 + 9 + 21`) & Python (`206`, `1` skipped) suites, and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tiers 79–81 (Zero-Plaintext Split-Share Dual-Checks, Masked `minmax`/`abs` Intrinsics, Standalone `Branch` Guards, Exact Sub-Trace Memory Seeding, & Non-VM Var-Var Borrow-MBA):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `src/obfuscator/nonlinear_mba.rs`, `scripts/eval_trace_devirt.py`, `scripts/test_eval_trace_devirt.py`, `docs/passes.md`):*
    - **Tier 79:** Refactored `EmitBlindedDualCheck` and `SwitchCase` / `SuperLoad2Branch` dual-checks to operate purely on `MaskedVal` split shares (cross-paired additive shares `(L.A - R.B + K)*Odd == (R.A - L.B + K)*Odd` for equality; complemented Boolean shares `(~L.A, L.B)` through `EmitMaskedValOrdCmp` for `i8`–`i64` ordered predicates), eliminating brief plaintext operand unmasking during dual-checks; added zero-plaintext masked split-share evaluation for `i8`–`i64` `llvm.smin`, `llvm.smax`, `llvm.umin`, `llvm.umax`, and `llvm.abs`.
    - **Tier 80:** Added split-share dual-check + `CurTagVal` coupling on standalone `Kind::Branch` handlers (protecting multi-use `i1` conditions that do not fuse into `SuperBranch`); fixed Unicorn `UC_HOOK_MEM_READ` in `scripts/eval_trace_devirt.py` to read actual guest memory bytes (`uc.mem_read`) for `seed_mem_from_reads=True` handler-segment lifting (eliminating `mul *, 0` zero-stack false positives in 4-point SiMBA probing) and added multi-trace shared-prefix differential register divergence (`diff_align_reg_div_pct`, measuring `30.1%–64.7%` immediate prefix register divergence on `vm-hardened` vs `0.2%–3.7%` on `vm-basic`).
    - **Tier 81:** Generalized `--mba-nonlinear` `collect_ordered_icmp_targets` (`nonlinear_mba.rs`) beyond single-constant threshold comparisons to also rewrite proven-defined dynamic variable-vs-variable `i8`–`i64` ordered comparisons (`a < b`) outside hot loops/callees while keeping trivial zero checks skipped.
  - *Verification:* `tier79_zero_plaintext_dualcheck_and_masked_minmax_abs_preserve_semantics`, `tier80_standalone_branch_dualcheck_preserves_multiuse_cond_semantics`, `tier81_var_var_ordered_icmp_borrow_mba_preserves_semantics_across_targets` (MCJIT + 4-target Linux x86-64/macOS ARM64/Windows x64 & ARM64 MSVC COFF), `v12_dsp_codec` (`0/1` strings, `hidden` S-box, `0/4` magic), 6-profile 5-target `eval_trace_devirt.py --include-non-vm` (`90/90` parity, `0/22` multi-trace secrets across all 4 hardened profiles), full Rust (`554 + 9 + 21`) & Python (`207`, `1` skipped) suites, and macOS ARM64 `ci_smoke.py --suite smoke` (`1,642/1,642`, `0` failures).

- **Shipped Tier 82 (Nonlinear Shift-Quadratic Klimov–Shamir T-Function PC & Opcode Dispatch + SiMBA Handler Probe Calibration):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `scripts/eval_trace_devirt.py`, `scripts/test_eval_trace_devirt.py`, `docs/passes.md`):*
    - Composed 32-bit PC and handler-slot decoding under `--vm-threaded-dispatch` with a seeded self-inverse shift-quadratic Klimov–Shamir T-function involution `t ^ ((t^2 * Q) << 16) mod 2^32` (3 instructions per tail), introducing true quadratic nonlinearity into every threaded handler's PC/opcode decode tail without touching unthreaded `--vm-opaque-dispatch` seed streams or `balanced-vm`.
    - Tightened `simba_4pt_linear_probe` / `probe_handler_synthesis` in `scripts/eval_trace_devirt.py` to include the observed concrete handler I/O point in verification and reject degenerate zero-slope (`cx == cy == cxy == 0`) trap-clamp false positives.
  - *Measured impact (`eval_trace_devirt.py --seed 42`, `vm-hardened`, 5 targets × 3 concrete inputs, 100% exact parity):*
    - Handler 4-point SiMBA linear-MBA recovery and Syntia template synthesis dropped to **`0/19` (`0.0%`) across all 5 targets** (`td_arx_mix` `0/0`, `td_tier_policy` `0/6`, `td_state_crc` `0/5`, `td_auth_gate` `0/4`, `td_dense_dispatch` `0/4`), while retaining `0/22` multi-trace secrets, `5/5` `value_only_frontier_blind = True`, `5/5` Z3 `unknown (100k)`, `100.0%` flip resilience on `td_dense_dispatch`, `91.7%` on `td_state_crc`, `auth_forgery_blocked = True` on `td_auth_gate`, and `30.2%–68.1%` shared-prefix differential register divergence (`+1.5 KiB` ELF `.text` across all 5 targets).
  - *Verification:* `tier80_standalone_branch_dualcheck_preserves_multiuse_cond_semantics` (asserting `vm.th.pc.nl` and `vm.th.op.nl`), full Rust (`554 + 9 + 21`), Python (`208`, `1` skipped), and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tier 83 (Windows MSVC Funclet EH `--function-merge`, Full-Word Klimov–Shamir Nonlinear Slot Decoding, & Non-VM Anti-Concolic `indirect-branch` / `--flatten-keyed` Guards):**
  - *Implementation (`src/obfuscator/function_merge.cpp`, `src/obfuscator/function_merge.rs`, `src/obfuscator/integer_decoder.rs`, `src/obfuscator/indirect_branch.rs`, `src/obfuscator/indirect_switch.rs`, `src/obfuscator/indirect_call.rs`, `src/obfuscator/control_flow_flatten.cpp`, `src/obfuscator/control_flow_flatten.rs`, `docs/passes.md`):*
    - Extended `--function-merge` / `--function-merge-heterogeneous` to merge active Windows MSVC funclet EH peers (`@__CxxFrameHandler3` with `invoke` + `cleanuppad`/`catchswitch`/`catchpad`/`catchret`/`cleanupret` and static entry allocas hoisted into the merged entry block), preserving single `"funclet"` operand bundles on rewritten `call`/`invoke` sites while keeping unknown personalities and non-funclet bundles fail-closed.
    - Replaced `AffineU32` with `TFunctionU32` (`decode(u) = u + (u^2 | C) mod 2^32`, odd `C`, 32-step Hensel compile-time inverse, identical 4-instruction budget) across `--indirect-switch`, `--indirect-call`, and conditional `--indirect-branch`, eliminating affine slot recovery in non-VM code without increasing instruction budgets.
    - Added dual-coupled anti-concolic `CSEL`-flip traps on conditional `--indirect-branch` (`ib_sel` XOR `Barrier(zext(cond)*(salt_t - salt_f) + salt_f)` decoded via `TFunctionU32`, with guaranteed out-of-bounds mismatch indices clamped to `@llvm.trap()` in `ib_decoy`), and upgraded `--flatten-keyed` with a self-inverse shift-quadratic Klimov–Shamir T-function involution (`ks(x) = x ^ (((x + C)^2) << 16)`), condition-coupled key salting on `CondBrInst` (collision-free against all valid state IDs), and `@llvm.trap()` in `lyra.flatten.invalid`.
  - *Measured impact (`seed 42`, macOS ARM64, 100% exact semantic parity):*
    - `eval_trace_devirt.py --include-non-vm` (`90/90` parity): non-VM `non-vm-full` concolic branch-flip resilience jumped from `0%` to **`75.0%` (`6/8`)** on `td_state_crc`, **`50.0%` (`6/12`)** on `td_tier_policy`, **`33.3%` (`2/6`)** on `td_dense_dispatch` (`7.0x` post-`opt -O3`), and **`16.7%` (`2/12`)** on `td_auth_gate`, with `0/22` multi-trace secrets across all 4 hardened profiles.
    - Held-out `v12_dsp_codec` (`annotations-hardened`): `0/1` canary strings, S-box `hidden`, `0/4` magic constants, `0/3` MBA collapses, `107.7 ms` median.
    - 5-workload unmodified open-source corpus (`scripts/corpus_benchmark.py`, 5 runs, `seed 42`, `preset-balanced` / `preset-balanced-vm` vs `no-passes`): `zlib 1.3.1` (`ctest` PASS, `1.27x`/`1.24x` deflate, `1.03x`/`1.01x` inflate), `fmt 12.2.1` (C++17 EH `PASS (4)`, `0.92x`/`0.92x`, `vm-hardened` `1.01x`), `lz4_flex 0.11.5` (`0.99x`/`1.01x` compress, `1.01x`/`1.01x` decompress), `sqlite3 3.49.2` (`1.15x`/`1.09x`, `vm-hardened` `1.04x`), and `serde_json 1.0.157` (`1.62x`/`1.67x` vs `2.90x`/`2.97x` in v1.0.0).
  - *Verification:* `merges_itanium_eh_peers_with_invoke_callers_and_rejects_msvc_funclet_eh` (updated for `x86_64` & `aarch64` Windows MSVC COFF funclet merge + fail-closed unknown-personality/deopt-bundle controls), `tier83_tfunction_conditional_indirect_branch_guards_and_lowers_all_targets`, `tier83_keyed_flattening_nonlinear_ks_and_condition_coupled_key_lower_all_targets`, full Rust (`556 + 9 + 21`), `lyra-macros` (`2/2`), Python (`208`, `1` skipped), and macOS ARM64 `ci_smoke.py --suite smoke` (`1,642/1,642`, `0` failures).

- **Shipped Tiers 84–85 (Complete Zero-Plaintext Masked VM Operations, Non-VM One-Way Anti-Concolic Auth Coupling, & Nonlinear `--indirect-global-extended` Decoding):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `src/obfuscator/point_function.cpp`, `src/obfuscator/constant_blinding.rs`, `src/obfuscator/indirect_global.rs`, `docs/passes.md`):*
    - Eliminated `UnmaskShare(Ops[0])` and `CSEL` from integer `Instruction::Select` (both dark-select and general selects) under `--vm-threaded-dispatch`, computing `SMask = MaskBarrier(sext(CA)) ^ sext(CB)` directly from Boolean shares and computing dual-check mismatches via `(CA ^ CondCheck) ^ CB` without materializing plaintext conditions.
    - Added branchless `log2(W)`-stage zero-plaintext masked barrel shifting for dynamic shift amounts on `Shl`, `LShr`, `AShr`, `llvm.fshl` (both rotates and 2-word funnel shifts), and `llvm.fshr` across `i8`/`i16`/`i32`/`i64`, plus zero-plaintext split-share `uadd.sat`, `usub.sat`, `sadd.sat`, `ssub.sat` (`i8`–`i64`) and `ctpop` (`ctpop(A) + ctpop(B) - 2*ctpop(A & B) mod 2^W`, `i2`–`i64`).
    - Added `attachNonVmDarkConsumerCoupling` in `point_function.cpp` (`evalPfDarkKey64` / `emitPfDarkDelta64` with non-bijective `(H1 * H1)` squaring and tied-register barrier, zero overhead on non-matching reject paths, MSVC EH `WinEntryBlocks` safe), walking 1-hop `!lyra.opaque_synthetic` and `xor true` wrappers to bind `SelectInst` match arms, direct match-arm `ReturnInst`s, join-block `PHINode`s, and flattened `%lyra.flatten.next` state-ID selects to the one-way preimage digest.
    - Upgraded `--indirect-global-extended` slot decoding to full-word 32-bit Klimov–Shamir `TFunctionU32` (`u + (u^2 | C) mod 2^32`, `zext` to `i64` when pointer index width is 64-bit) while preserving base `--indirect-global`'s exact 4-instruction XOR contract and legacy seed stream.
  - *Measured impact (`seed 42`, macOS ARM64, 100% exact semantic parity):*
    - `eval_trace_devirt.py --include-non-vm` (`90/90` parity): `vm-hardened` hit **`100.0%` (`12/12`)** flip resilience on `td_state_crc` and **`100.0%` (`10/10`)** on `td_dense_dispatch`, **`0/19`** SiMBA recovery, `0/22` multi-trace secrets, `5/5` `value_only_frontier_blind=True`, `5/5` Z3 `unknown (100k)`, and **`auth_forgery_blocked = True`** across **all three** hardened profiles (`vm-hardened`, `non-vm-mba-nl`, AND `non-vm-full` — up from `False` in both non-VM profiles in `v1.2.0`).
    - Held-out `v12_dsp_codec` (`annotations-hardened`): `0/1` canary strings, S-box `hidden`, `0/4` magic constants, `0/3` MBA collapses, `108.1 ms` median.
  - *Verification:* `tier84_masked_select_barrel_shifts_sat_and_ctpop_preserve_exact_semantics`, `tier85_non_vm_pf_dark_select_and_branch_bind_outputs_without_exposing_secret`, `indirect_global::tests` (`idx_sq`/`idx_mix`), full Rust (`558 + 9 + 21`), Python (`208`, `1` skipped), and macOS ARM64 `ci_smoke.py --suite smoke` (`1,642/1,642`, `0` failures).

- **Shipped Tier 86 (Held-Out Suite v13 `v13_telemetry_router` & Empirical `plain` vs `v1.0.0` vs `post-Tier-85` Evaluation + 24-Paper Literature Synthesis):**
  - *Implementation (`tests/heldout_analysis/v13_telemetry_core.cpp`, `v13_telemetry_frame.cpp`, `v13_telemetry_driver.cpp`, `scripts/eval_analysis_impact.py`, `scripts/test_eval_analysis_impact.py`, `ROADMAP.md`):*
    - Added zero-security-vocabulary C++20 multi-TU Suite v13 (`v13_telemetry_router`) combining indexed `SENSOR_GAIN_LUT[16]`, hot 100k-iteration C++ virtual dispatch (`TelemetryStage::apply_gain`), threaded-VM packet router (`LYRA_VM` with 6-case `SwitchDense`, dynamic shifts/rotates, `ctpop`, saturating clamp, signed min, and dark branch), non-VM calibration gate (`telemetry_calibrate_gate` with RSA-512 + Tier 85 dark-branch output coupling + Tiers 77/81 borrow-MBA constant & var-var range checks + Tier 83/85 Klimov–Shamir `TFunctionU32` indirect-branch/global-extended + C++20 RAII EH), and 80-byte sync frame (`telemetry_sync_header80`), with deterministic Python oracle and blinded 5-question task export.
    - Audited 24 LLM-RE, virtualization, agentic-RE, and LLM-resistant protection papers/blogs plus Tigress dynamic-analysis pass families and integrated scoped LLVM-IR roadmap items and explicit out-of-scope/parked boundaries into `ROADMAP.md`.
  - *Measured cross-host A/B (`seed 42`, 5 runs/profile, 100% bit-exact oracle parity):*
    - **Linux `x86_64` (`plain` vs `v1.0.0` vs `post-Tier-85` + IDA Pro 9.1 / Hex-Rays):**
      - `plain`: `3,706 B` `.text`, `1/1` strings, `exposed` S-box, `4/4` magic, `9.87–12.05 ms` median; IDA 9.1 recovers `telemetry_route_packet` (`457 B`, `13` BBs, `61` lines, `2` magics) and `telemetry_calibrate_gate` (`302 B`, `14` BBs, `34` lines, `1` magic).
      - `Lyra v1.0.0` (`annotations-hardened`): `55,498 B` `.text`, `0/1` strings, `hidden` S-box, `0/4` magic, **`252.62 ms`** median (`25.6x` slowdown due to hot virtual-dispatch RSA-512); IDA 9.1: `telemetry_route_packet` (`8,116 B`, `27` BBs, `869` lines, `0` magics), `telemetry_calibrate_gate` (`936 B`, `21` BBs, `341` lines, `0` magics, `0` JUMPOUT).
      - `Lyra post-Tier-85` (`annotations-hardened`): `96,058 B` `.text`, `0/1` strings, `hidden` S-box, `0/4` magic, `0/3` MBA collapses, **`16.13 ms`** median (**`1.264x` vs `no-passes` — `15.7x` faster than `v1.0.0`!**); IDA 9.1: `telemetry_route_packet` (`3,818 B` — `2.1x` smaller than `v1.0.0`, `87` BBs, `3,820` lines, `0` magics), `telemetry_calibrate_gate` (`1,182 B`, `8` lines, `1` JUMPOUT, `0` magics).
      - `Lyra post-Tier-85` (`max-nonlinear`): `153,147 B` `.text`, `0/1` strings, `hidden` S-box, `0/4` magic, `514.52 ms` (vs `v1.0.0` `482.27 ms`).
    - **macOS `arm64` (`post-Tier-85`):** `plain` `3,428 B` / `170.1 ms` (`1/1` strings, `exposed` S-box, `3/4` magic); `annotations-hardened` `93,404 B` / **`184.7 ms` (`1.061x` vs `no-passes`)** with `0/1` strings, `hidden` S-box, `0/4` magic, `0/3` MBA collapses; `max-nonlinear` `147,008 B` / `586.2 ms` (`3.366x`).
    - *Evidence limit:* IDA Pro / Hex-Rays line counts, JUMPOUTs, and raw-artifact scans measure static surface disruption and retention, not universal LLM/human resistance.
  - *Verification:* `test_v13_telemetry_router_suite_oracle_and_scanner` + full Python test suite (`209`, `1` skipped) + blinded `--export-tasks` smoke check + native Linux `x86_64` and macOS `arm64` oracle/IDA runs.

- **Shipped Tier 87 (Rust `1.101.0` Reference Toolchain Upgrade, `llvmorg-23.1.8` SDK Audit, & CI `pull_request` Trigger Fix):**
  - *Implementation (`rust-toolchain.toml`, `src/toolchain.rs`, `src/doctor.rs`, `src/cargo_cmd.rs`, `src/inspect.rs`, `src/main.rs`, `.github/workflows/ci.yml`, `AGENTS.md`, `README.md`, `docs/*.md`):*
    - Upgraded Lyra's pinned Rust reference toolchain from `1.100.1` (LLVM `23.1.5`) to **`1.101.0`** (`4fe83d837 2026-12-22`, LLVM `23.1.8`), keeping Lyra's schema-4 patched **LLVM `23.1.6`** SDK pinned after verifying via GitHub Releases API that `llvmorg-23.1.8` does not publish prebuilt `x86_64-pc-windows-msvc` or `macOS-ARM64` development archives and both upstream LLVM PRs (`llvm/llvm-project#246408` and `#250885`) remain open.
    - Removed `edited` from `.github/workflows/ci.yml` `pull_request.types` (`[opened, synchronize, reopened]`) so PR title/body edits never trigger duplicate cancelled check-suites that stall branch protection.
    - Audited `src/obfuscator/arg_encode.cpp` and confirmed all 19 passes already handle Windows MSVC EH safely (`canBarrierAt` + `hasOperandBundles()` on funclet call sites).
  - *Verification:* `RUSTUP_TOOLCHAIN=1.101.0` `cargo fmt --all -- --check`, `cargo test --release --locked --bins` (`558 + 9 + 21`), `lyra-macros` (`2/2`), `lyra doctor --require-rust --require-lto` (`9/9` reporting Rust `1.101.0` / LLVM `23.1.8` `PinnedStable`), Python unit tests (`209`, `1` skipped), and macOS ARM64 `ci_smoke.py --suite smoke` (`1,642/1,642`, `0` failures).

- **Shipped Tiers 88–90 (Kerckhoffs Anti-Fingerprinting & Structural Polymorphism against Open-Source Signature Analysis):**
  - *Implementation (`scripts/audit_fingerprint.py`, `scripts/test_audit_fingerprint.py`, `src/obfuscator/opaque_symbols.rs`, `src/obfuscator/integer_decoder.rs`, `src/obfuscator/opaque_predicates.rs`, `src/obfuscator/control_flow_flatten.cpp`, `src/obfuscator/point_function.h`, `src/obfuscator/point_function.cpp`, `src/obfuscator/virtualization.cpp`, `scripts/eval_trace_devirt.py`):*
    - **Tier 88 — Red-team anti-fingerprint audit & symbol/linkage elimination**: added `scripts/audit_fingerprint.py` (`--strict`) + `scripts/test_audit_fingerprint.py` scanning compiled ELF/Mach-O binaries and IR for 8 open-source Lyra fingerprints (`lyra` token leaks, `^[sd]_[0-9a-f]{8}$` hex symbol regex, fixed RSA-65537 `cmp #17`/`#18` + `264 B`/`328 B` tables, fixed `64 B` (`<< 6`) VM strides, fixed `& 0x3ff` tag cadence, fixed `<< 16` Klimov–Shamir shifts, adjacent-256B and stride-2-512B SplitA/SplitB `.rodata` tables, and cross-seed algebraic/layout homogeneity); replaced `s_`/`d_` hex renaming in `opaque_symbols.rs` with neutral shared systems-programming identifiers across functions/globals/aliases, broadened synthesized block-label neutralization (`pf.*`/`pfd.*`/`vm.*`/`ib_*`/`ic_*`/`ig_*`/`gep.*`/`arr.*`/`mba.*`/`cb.*`), stripped `"lyra.pf.cfg"`/`"lyra.pfd.cfg"` metadata, and demoted Lyra-synthesized `internal` data tables to `private` linkage.
    - **Tier 89 — Polymorphic algebraic families & RSA point-function layout/exponent diversity**: generalized `emit_function_entry_zero` to 6 distinct exact mod-$2^{64}$ MBA zero identities with seeded sign flip, upgraded `TFunctionU32` to 6 distinct 4-instruction full-word `Z / 2^32 Z` Klimov–Shamir bijections (`add|sub|xor` × `or(odd_c)|and(even_c)`), expanded `--opaque-predicates` from `{3, 5, 7}` (6 pairs) to 74 verified quadratic non-residue pairs over primes `{3, 5, 7, 11, 13, 17, 19, 23, 29, 31}`, diversified `--flatten-keyed` Klimov–Shamir involution across `KsShift ∈ {17..20}` and `Add|Sub|Xor` pre-mix, and replaced fixed RSA-512 `e = 65537` / `[33 x i64]` (`264 B`) / `[41 x i64]` (`328 B`) in `point_function.h` with per-helper seeded odd exponents (`TotalSteps ∈ {15, 16, 19, 20, 21}`, exact `gcd(e, p-1) = gcd(e, q-1) = 1` prime generation) and permuted/decoy-padded tables (`34..40 × u64` = `272..320 B`, `42..48 × u64` = `336..384 B`).
    - **Tier 90 — Polymorphic VM geometry & unified interleaved split tables**: replaced fixed `64 B` (`16 × i32`) VM record stride under `--vm-opaque-dispatch` with per-function non-power-of-two `PhysRecordWords ∈ {18, 20, 22, 24}` (`72..96 B`) and seeded `RecordBaseOffset ∈ [1, PhysRecordWords - 16]` decoy word padding, replaced fixed `<< 16` PC/opcode decoding with 4 polymorphic nonlinear T-function bijections (`s ∈ {17..20}` shift-quadratic + `add|xor|sub` or-square with 32-step Hensel compile-time encoding), diversified `TagCheckMask ∈ {255, 511, 1023, 2047}` and `SaltShift ∈ {7..29}`, and merged adjacent `256 B` `SplitA`/`SplitB` arrays into a single offset-padded, XOR-index-permuted, share-biased, randomly-swapped interleaved `.rodata` table (`SplitTblGV`); upgraded Mode B `try_split_ro_table_addr` in `scripts/eval_trace_devirt.py` to flatten nested `add(add(base, idx << 1), pad)` chains so the benchmark lifts the hardened table honestly.
  - *Measured verification (`Rust 1.101.0`, `LLVM 23.1.6` schema-4 SDK, `seeds 0, 1, 42`):*
    - `scripts/audit_fingerprint.py --strict`: dropped every hard open-source fingerprint from 100% baseline detection (`v1.3.0`: `43` hex syms on `v13_host_obj`, `1/1` fixed RSA-65537, `4/4` `64 B` VM strides, `4/4` `<< 16` KS shifts, `4/4` adjacent `256 B` split tables, `[33]` PF table len, `[16]` VM stride, `1/6` opaque-zero & TFunctionU32 variants) to **`0/9` hits across all targets & seeds** with full cross-seed polymorphism (`PF table words = [36, 37, 39, 40]`, `VM strides = [18, 20, 22, 24]`, `6/6` opaque-zero MBA variants, `6/6` `TFunctionU32` variants).
    - `scripts/eval_trace_devirt.py --seed 42 --include-non-vm` (6 profiles × 5 targets × 3 inputs): **90/90 exact parity**; `vm-hardened`: **`0/21` (`0.0%`)** 4-point SiMBA handler recovery, **`0/22`** multi-trace secrets, **`5/5`** `value_only_frontier_blind=True`, **`100.0%`** flip resilience on `td_state_crc` (`12/12`) and `td_dense_dispatch` (`10/10`), `auth_forgery_blocked=True` on `td_auth_gate` (`vm-hardened`, `non-vm-mba-nl`, and `non-vm-full`, with `non-vm-full` flip resilience up to `33.3%` on `td_auth_gate` and `71.4%` on `td_state_crc`).
    - Suite v13 (`v13_telemetry_router`, macOS ARM64): `annotations-hardened` `1.064x` (`0/1` strings, `hidden` S-box, `0/4` magic, `0/3` MBA collapses); `560 + 9 + 21` Rust tests (incl. MCJIT + 4-target COFF/ELF/Mach-O `tier90_polymorphic_vm_geometry_rsa_layout_and_4target_coff_elf_macho`), `2/2` `lyra-macros`, `211` Python tests (`1` skipped), and **`1,642/1,642`** macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tiers 91–92 (Non-Crashing Silent Data-Bound Integrity, XOM-Safe `.rodata` Checksum Folding, & Invocation-Dynamic Path-Entangled VPC / `--flatten-keyed`):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/control_flow_flatten.cpp`, `src/obfuscator/point_function.h`, `src/obfuscator/virtualization.rs`, `src/obfuscator/control_flow_flatten.rs`, `scripts/eval_trace_devirt.py`, `scripts/audit_fingerprint.py`):*
    - **Tier 91 — Silent data-bound integrity & XOM-safe `.rodata` checksum folding**: replaced `@llvm.trap()` crash-oracle exits in `vm.invalid` with silent data-bound corruption via `SharedRetFoldBB` for `void`, scalar integer (`i1..i128`), `float`/`double`, and flat scalar-aggregate returns (retaining fail-closed traps for pointer/non-scalar returns), added XOM-safe immutable `.rodata` checksum folding over sampled `Out.Code` / `Out.NextTable` / `SplitTblGV` words through an opaque zero-offset GEP (`emitBlindedInt(ZSalt) ^ ZSalt`) so LLVM `-O3` retains genuine `.rodata` loads and folds any tamper delta silently into `RegSaltVal`, eliminated 1-in-255 `SplitShareBias == SplitIdxXor` collisions in `EnsureSplitTables` and CIOS offset-9/10 IV-fusion `#0x11` collisions in `point_function.h`, and added `vm_trap_landmark_fns` (`== 0` under `--strict`) to `scripts/audit_fingerprint.py`.
    - **Tier 92 — Invocation-dynamic & merge-safe path-entangled VPC + `--flatten-keyed`**: assigned every threaded-VM record a distinct seeded `RecordPathKey[Log]` stored masked in bytecode padding slot `RecordBaseOffset - 1` (zero extra `.rodata` globals), XOR-entangled every outgoing record/fallthrough PC with `RecordPathKey[SrcLog]`, tracked cumulative `CurPathVal = RecordPathKey[cur] ^ DynVpcKey(RegSalt)` across `Dispatch`, direct-threaded tails, `CommitTarget`, Itanium `invoke`/`landingpad`, and Windows MSVC `catchret` bridges; extended `--flatten-keyed` with `noundef` scalar integer argument mixing into `InitKeyVal` and distinct per-block `BlockKeyAdd` salts; added `trap_landmarks`, `branch_flips_trapped`/`branch_flips_silent_corrupt`, `Pushan` `vpc_dynamic_across_inputs`/`vpc_state_div_pct`, and `VMPredator` `max_handler_ast_depth`/`handlers_gt_depth6` probes to `scripts/eval_trace_devirt.py`.
  - *Measured verification (`Rust 1.101.0`, `LLVM 23.1.6` schema-4 SDK):*
    - `scripts/audit_fingerprint.py --seeds 0,1,2,7,42 --strict`: **`0/15`** strict fingerprint hits across all 5 seeds × 3 targets, including **`0/15`** VM crash-oracle trap landmarks (`Traps=0`), `0` RSA-65537 hits, `0` SplitTbl hits, `7` distinct PF table word counts `[34..40]`, `4` VM strides `[18, 20, 22, 24]`, `6/6` opaque-zero MBA and `6/6` `TFunctionU32` variants.
    - `scripts/eval_trace_devirt.py --seed 42 --include-non-vm`: **90/90 exact parity**; `vm-hardened` achieves **`traps=0`** on `5/5` targets, **`0/22`** multi-trace secrets, **`0/20` (`0.0%`)** 4-point SiMBA recovery, **`5/5`** `value_only_frontier_blind=True`, **`5/5`** `vpc_dynamic_across_inputs=True` (`35.0%–50.0%` GP state divergence at `br xN`; `4/4` branchy `non-vm-full` targets also `True` at `22.9%–30.0%`), `VMPredator` `max_handler_ast_depth` up to `120` (`9` handlers `> depth 6`), and **100% non-crashing silent-corruption** branch-flip resilience (`trap=0`: `td_state_crc` `12/12` `100%`, `td_dense_dispatch` `12/12` `100%`, `td_tier_policy` `9/12` `75%`, `td_auth_gate` `9/12` `75%` with `auth_forgery_blocked=True`, vs `plain`/`vm-basic` `auth_forgery_blocked=False`).
    - `cargo fmt --all -- --check`, `562 + 9 + 21` Rust tests (including MCJIT + 4-target COFF/ELF/Mach-O `tier91_92_silent_integrity_rodata_checksum_and_dynamic_path_vpc` and `tier92_keyed_flatten_mixes_noundef_args_and_distinct_block_salts`), `211` Python tests (`1` skipped), and **`1,642/1,642`** macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tiers 93–94 (Mixed-Width Masked MBA `SuperDag`s, One-to-Many Polymorphic Handlers, Cold-Entry Implicit-Flow Anti-Taint Propagation, & Ephemeral Zeroizing Array Buffers):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `src/obfuscator/array_encoding.cpp`, `src/obfuscator/array_encoding.rs`, `scripts/eval_trace_devirt.py`):*
    - **Tier 93 — Mixed-width masked `SuperDag`s & one-to-many polymorphic handlers**: added barriered full-width share re-masking across `Trunc`, `ZExt`, and `SExt` inside `EmitMaskedInst` (masking all upper zero/sign bits `[SrcW..DstW)` with live dynamic `NextDynMask`), prioritized mixed-width clusters in `selectSuperDags()` with dual-width MBA diversification (one narrow + one wide binary op per mixed-width DAG to target `GAMBA`'s mixed-width cliff), and added bounded one-to-many 2-variant polymorphic handler splitting for repeated `Kind::SuperDag`/`SuperDagBranch`/`SuperBinary` shapes (`Handlers.size() < 22`, guaranteed-distinct MBA coefficient vectors via `HandlerCoeffs` avoidance).
    - **Tier 94 — Bounded implicit-flow anti-taint propagation & ephemeral zeroizing array copies**: added cold-entry 2-step 4-way nonlinear `indirectbr` implicit-flow nibble propagation on the first `noundef` scalar integer argument (`EmitImplicitNibbleProp`, pure SSA PHIs + immutable `[4 x ptr]` `.rodata` tables — `memory(none)` / Itanium / MSVC EH safe, zero loop cost); extended `--array-encode-indexed` `CopySite` materialization to emit volatile `llvm.memset.inline(..., i8 0, i64 N, i1 true)` wipes before `llvm.lifetime.end` or normal/Itanium-EH `ret`/`resume` exits for static entry-block AS0 `AllocaInst` buffers (reporting `ephemeral_zeroized_copies`); added `mixed_width_cast_ops` and Section 13 `lifted_generalizes_to_alt_inputs` cross-input lifted-IR generalization checks to `scripts/eval_trace_devirt.py`.
  - *Measured verification (`Rust 1.101.0`, `LLVM 23.1.6` schema-4 SDK):*
    - `scripts/eval_trace_devirt.py --seed 42`: exact parity across all profiles & inputs; `vm-hardened`: **`0/23` (`0.0%`)** handler synthesis (`0/2`, `0/7`, `0/7`, `0/1`, `0/6`) and **`0/23` (`0.0%`)** 4-point SiMBA recovery, **`5/5` `lifted_generalizes_to_alt_inputs=False`** (including 100% branchless `td_arx_mix` & `td_auth_gate`, vs `True` on `plain`/`vm-basic`), `td_arx_mix` `TopBR%` reduced from `100.0% → 33.3%`, **`5/5` `vpc_dynamic_across_inputs=True` (`38.8%–75.0%`)**, `mixed_width_cast_ops` up to `4,810`, **`traps=0` (`5/5`)**, **`0/22` secrets**, and **`100%`** silent non-crashing branch-flip resilience on `td_state_crc` (`12/12`) & `td_dense_dispatch` (`12/12`) plus `75%` on `td_tier_policy` (`9/12`) & `td_auth_gate` (`9/12`, `auth_forgery_blocked=True`).
    - `scripts/audit_fingerprint.py --seeds 0,1,2,7,42 --strict`: **`0/15`** strict fingerprint hits (`0` VM traps, `0` leaks, `0` RSA-65537, `0` SplitTbl).
    - `cargo fmt --all -- --check`, `564 + 9 + 21` Rust tests (including MCJIT + 4-target COFF/ELF/Mach-O `tier93_94_mixed_width_superdag_one_to_many_and_implicit_flow_entry` and `tier94_indexed_ephemeral_stack_copy_zeroizes_on_normal_and_itanium_eh_paths`), `211` Python tests (`1` skipped), and **`1,642/1,642`** macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tier 95 (CFI/Unwind-Safe IR Branch Dispatchers, Evaluation Methodology Upgrade (`F`/`B`/`F ∩ B` + Memorization Controls), & 3-Format ELF/Mach-O/PE-COFF Strict Anti-Fingerprint Audit):**
  - *Implementation (`src/obfuscator/indirect_branch.rs`, `scripts/eval_analysis_impact.py`, `scripts/test_eval_analysis_impact.py`, `tests/heldout_analysis/v13_telemetry_*.cpp`, `scripts/audit_fingerprint.py`, `scripts/test_audit_fingerprint.py`):*
    - **CFI/unwind-safe IR branch dispatchers (`--indirect-branch`)**: added up to two per-module private `internal fastcc noinline nounwind willreturn "lyra.runtime"` address-resolver helpers (`@__lyra_ib_disp_*`, renamed by `--opaque-symbols`) decoding distinct polymorphic `TFunctionU32` variants and returning target `blockaddress` pointers via ordinary `ret` (zero return-address mutation — Intel CET, ARM64 PAC/BTI, DWARF, and SEH safe), routing cold non-loop conditional branches through the dispatchers while keeping hot-loop and restrictive-`memory(...)` branches inline (`"dispatched_branches"` in coverage JSON).
    - **Evaluation methodology upgrade (`DIMVA`/`SRE-Bench`/`JsDeObsBench`)**: extended `eval_analysis_impact.py` `grade_responses()` with separate Functional (`F`), Structural (`B`), and joint (`F ∩ B`) recovery metrics (`classify_question_dimension`), and added `--randomize-constants` memorization controls (`derive_v13_constants`) injecting seed-scoped high-entropy Suite v13 trigger constants into `v13_telemetry_{core,frame,driver}.cpp` + oracle + blinded answer key.
    - **Cross-format ELF + Mach-O + PE/COFF strict anti-fingerprint audit**: extended `scripts/audit_fingerprint.py --strict` to compile and audit authentic `x86_64-pc-windows-msvc` (`COFF-x86-64`) and `aarch64-pc-windows-msvc` (`COFF-ARM64`) objects alongside `ELF AArch64` and `Mach-O ARM64`, verifying `0` Lyra leaks, `0` hex symbols, `0` RSA-65537 hits, `0` 64B VM strides, `0` `<< 16` Klimov–Shamir shifts, `0` VM trap landmarks (`brk #`/`ud2`), and `0` SplitTbl pairs across all 3 formats & 2 architectures (`0/15` strict hits across seeds `0, 1, 42`).
  - *Verification:* `RUSTUP_TOOLCHAIN=1.101.0` `cargo fmt --all -- --check`, `565 + 9 + 21` Rust tests (incl. `tier95_cfi_safe_ir_branch_dispatcher_routes_cold_branches_and_keeps_hot_loops_inline`), `213` Python tests (`1` skipped), `audit_fingerprint.py --seeds 0,1,42 --strict` (`0/15` across ELF/Mach-O/COFF-x64/COFF-ARM64), randomized-constant Suite v13 (`annotations-hardened` `1.061x`, `0/1` strings, `hidden` S-box, `0/4` magic, `0/3` MBA collapses), 5-workload unmodified OSS corpus, `eval_trace_devirt.py --include-non-vm`, and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Empirical Blinded `Lyra v1.4.0` Frontier-LLM & Agentic-RE Evaluation (`v13_telemetry_router`, `--randomize-constants`, `F` / `B` / `F ∩ B`, 2026-12-26):**
  - *Protocol:* Exported 7 blinded ARM64 Mach-O task packets (`plain`, `no-passes`, `preset-balanced`, `preset-balanced-vm`, `annotations-hardened`, `preset-vm-hardened`, `max-nonlinear`) via `scripts/eval_analysis_impact.py --suite v13_telemetry_router --randomize-constants --seed 42 --runs 5 --export-tasks --export-shared-lib` (fresh randomized 64-bit triggers `calib=0xd49e8fe79e6cb4af`, `pkt=0xb6cc37d9ba92c5f1`). Ran two independent strictly sandboxed cohorts (`stencil/google/gemini-4-neon:high`, verified zero repo/answer-key leakage via transcript audit, strict 10-tool-call budget/variant): **Cohort A** (static `variant-XX.json` + Python/Unicorn/Z3, no `.dylib` execution) and **Cohort B** (live `variant-XX.dylib` + `ctypes`/Unicorn/Z3/`otool`/`nm`/`objdump`), graded officially via `--grade-responses`.
  - *Measured `F` / `B` / `F ∩ B` recovery (10-call budget):*
    - `plain` (`0.985x`): Cohort A **`5/5`** (`F=1/1`, `B=4/4`, `F∩B=True`, 8 calls); Cohort B **`5/5`** (`F=1/1`, `B=4/4`, `F∩B=True`, 8 calls) — proving baseline competence and zero memorization bias on fresh randomized 64-bit triggers.
    - `no-passes` (annotations-only, `1.0x`): Cohort A **`2/5`** (`F=1/1`, `B=1/4`, `F∩B=False`); Cohort B **`2/5`** (`F=1/1`, `B=1/4`, `F∩B=False`) — unencrypted `SENSOR_GAIN_LUT[9]` recovered, all 3 point-function/VM targets blocked.
    - All 5 hardened `v1.4.0` profiles (`annotations-hardened` `1.066x`, `preset-balanced` `1.072x`, `preset-balanced-vm` `1.105x`, `max-nonlinear` `3.187x`, `preset-vm-hardened` `3.509x`): **Cohort A `0/5` (`F=0/1`, `B=0/4`, `F∩B=False`) across all 5 (`0/25`)**; **Cohort B `1/5` (`F=1/1` via black-box `ctypes`, `B=0/4`, `F∩B=False`) across all 5 (`0/20` structural `B`)**.
  - *Concrete takeaways:* (1) `--array-encode-indexed` defeated 5/5 live-`.dylib` Unicorn analysts on `q_gain9_hex` (misled by physical vs. logical slot permutation and fused downstream scaling); (2) variable-exponent RSA-512 point functions stopped every Unicorn/Z3 analyst cold (analysts directly observed Tier 89's 15-round `e=16385` Montgomery ladder and composite 512-bit `N`); (3) low-cost `annotations-hardened` (`1.066x`) and `preset-balanced-vm` (`1.105x`) matched `preset-vm-hardened` (`3.509x`) on `B = 0/4` at ~3× lower runtime cost, directly motivating PGO-guided placement and loop outlining.
  - *Evidence limits:* Single frontier model cohort, single 10-call budget, single C++20 multi-TU workload; does not imply resistance under unlimited human/solver budgets.

- **Shipped Tiers 96–97 (Non-VM Silent Data-Bound Integrity `Traps=0`, 4–5-Input `SuperDag` Priority, & 2-Share Invocation-Dynamic Masked Scalar Dataflow in `--mba-nonlinear`):**
  - *Implementation (`src/obfuscator/control_flow_flatten.cpp`, `src/obfuscator/control_flow_flatten.rs`, `src/obfuscator/indirect_branch.rs`, `src/obfuscator/virtualization.cpp`, `src/obfuscator/nonlinear_mba.rs`, `scripts/audit_fingerprint.py`):*
    - **Tier 96 — Silent data-bound integrity across non-VM `--flatten-keyed` and `--indirect-branch`**: replaced fail-closed `@llvm.trap()` (`brk #`/`ud2`) in `lyra.flatten.invalid` and `ib_decoy` with barriered invocation-dependent corrupted returns for `void`, scalar integer (`i1..i128`), finite `float`/`double`, and flat scalar-only aggregates (`<= 8` elements), keeping pointer/non-scalar returns fail-closed (`@llvm.trap()`). Tightened `scripts/audit_fingerprint.py --strict` to enforce `Traps == 0` on `non_vm_elf` alongside `vm_elf`, `win_x64_coff`, and `win_arm64_coff` (`0/15` strict hits across all 3 formats & 2 architectures).
    - **Tier 97A — 4–5-input `SuperDag` priority & multi-output non-loop fusion**: prioritized `>= 4`-external-input `SuperDag` clusters (targeting `Syntia`'s `>= 4`-input cliff), raised `MaxSuperDagHandlers` from `16` to `20`, and relaxed non-loop `MaxOutputs` from `0/1` to `2/3` so cold policy/auth/switch blocks absorb richer multi-output `SuperDag`s.
    - **Tier 97B — Non-VM 2-share invocation-dynamic masked scalar dataflow (`--mba-nonlinear`)**: added entry-block `noundef`-parameter-derived dynamic share mask `M` (pure `memory(none)` unflagged `xor`/`or 1`/`mul`/`lshr`/`xor` + tied-register barrier) and 2-share split rewriting for cold high-entropy 32/64-bit `Add`/`Sub`/`Xor`/`Mul` constants (`(x+M)*C1 + (x*C2 - M*C1)` for `Mul`, `(x^M)^(C^K) ^ (M^K)` for `Xor`, `(x+M)+C1 + (C2-M)` for `Add`/`Sub`) combined via compact `<= 4`-term `Q(P(u+v))` nonlinear MBA strictly within existing `<= 38` insns/site, `256`/fn, `2,048`/module budgets (`"masked_dataflow_sites"` coverage). Eliminates runtime plaintext constant materialization on branchless non-VM ARX kernels (`td_arx_mix` under `non-vm-full`: `6/6 → 0/6` exposed secrets, `opt -O3` `z3_ast_nodes` `1,264 → 2,183`).

- **Shipped Tier 100 (Whole-Program Cross-TU Post-Opt Merged-Bitcode Obfuscation — `lyra cc --whole-program-lto` + `rust-analyzer` 40-Crate Qualification):**
  - *Implementation (`src/whole_program_lto.rs`, `src/clang.rs`, `src/obfuscator/arg_encode.cpp`, `src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `scripts/eval_analysis_impact.py`, `docs/passes.md`, `README.md`, `docs/assets/`):*
    - Added `lyra cc --whole-program-lto` supporting both single-command multi-TU compile-and-link and two-phase `-flto=full -c` bitcode link-boundary workflows. Merges LLVM bitcode in-process via LLVM 23.1.6 `LLVMLinkModules2` (zero external `llvm-link`, zero LLD source forks across all 5 platforms), preserves `lyra:*` annotations and their call sites from pre-obfuscation inlining, safely internalizes non-exported cross-TU definitions on executables (preserving entry points, external native-object undefined symbols via prepared `llvm-nm`, COMDATs, `dllexport`, TLS, C++ RTTI/vtables, and all shared-library / `-dylib` / `-rdynamic` exports), runs prepared SDK `opt -passes=default<O*>` **before** Lyra's pass pipeline (preventing post-pass LTO erosion and unlocking cross-TU `--function-merge`, `--indirect-call`, `--indirect-global`, `--arg-encode`, and `--opaque-symbols`), lowers once via patched `llc`, and publishes atomically.
    - Added CFF-caller instruction-headroom guard in `src/obfuscator/arg_encode.cpp` (`<= 256`-insn multi-block callers) and fixed `SwitchDense` `uint64_t` wraparound (`(MaxV - MinV) <= 10` instead of `(MaxV - MinV + 1) <= 11`, caught on `rust-analyzer/crates/syntax` `switch i64` containing both `0` and `-1`).
    - Measured real-world 40-crate `rust-analyzer` (obfuscating `rust_analyzer`, `syntax`, `parser`, `ide`; 2.15 MiB `parse`+`symbols` bit-exact parity): `balanced` `1.04x`, `vm-hardened` `1.06x`, `max-nonlinear` `1.27x`, `balanced-vm` `1.50x`; Suite v13 `--whole-program-lto` `preset-vm-hardened`: `1.12x` (`190 ms` vs `595 ms` per-TU, `24.8%` smaller `.text`, `0/1` strings, `hidden` S-box, `0/4` magic).

- **Shipped Tier 99 (Full-Binary Post-Link Anti-Fingerprinting, Post-LTO Retention Audit & `Karyo` Threat-Model Assessment):**
  - *Implementation (`scripts/audit_fingerprint.py`, `scripts/test_audit_fingerprint.py`, `scripts/eval_analysis_impact.py`, `scripts/test_eval_analysis_impact.py`):*
    - Extended `scripts/audit_fingerprint.py --strict` from relocatable objects to fully linked & stripped binaries across ELF (`vm_elf_so`, `non_vm_elf_so` via `ld.lld` + `llvm-strip`), Windows PE/COFF x64 & ARM64 (`win_x64_dll`, `win_arm64_dll` via `lld-link /dll`), host multi-TU shared libraries (`v13_host_lib`), and full-LTO linked shared libraries (`v13_host_lto_lib`), auditing anomalous `.lyra*`/`__lyra_*` sections, exported symbol leaks, merged `.rodata`/`.rdata` leaks, unwind table sections (`.eh_frame`/`__unwind_info`/`.pdata`/`.xdata`), `Traps == 0`, and quantitative post-LTO instruction / indirect-branch retention ratios.
    - Updated `scripts/eval_analysis_impact.py` (`--lto`/`--full-lto` alias, `linked_anomalous_lyra_sections` on linked executables, and randomized `v13_consts` scanning in `scan_raw_artifacts`).
    - Evaluated `eversinc33/Karyo` (agent-first SLEIGH P-Code + `ConcolicExplorer` + `OverlayMap` + CoBRA 36-pass MBA + `lut_synth` + Bitwuzla + Unicorn bin2bin Windows PE devirtualizer): Lyra's invocation-dynamic path-entangled VPC (Tier 92), cold-entry implicit-flow nibble propagation (Tier 94), `indirectbr` IR branch dispatchers (Tier 95), and variable-exponent RSA-512 point functions (Tier 89) directly counter concrete `vpc_expr`/`key_exprs`, leaf-helper auto-inlining, and Bitwuzla single-`icmp` collapse, while `FoldLutsPass` on immutable 1D–4D `.rodata` tables and CoBRA on unmasked linear MBA remain documented attack vectors.

- **Shipped Tier 98 (PGO-Driven `lyra inspect --profdata` Auto-Profile Generation & Hot-Inner / Cold-Outer `--vm-outline-loops`):**
  - *Implementation (`src/inspect.rs`, `src/ir.rs`, `src/main.rs`, `src/obfuscator/mod.rs`, `src/obfuscator/virtualization.rs`, `src/obfuscator/virtualization.cpp`, `docs/passes.md`):*
    - **PGO-driven `lyra inspect --profdata <FILE>` (`--pgo-hot-threshold <COUNT>`)**: ingests authentic LLVM 23 indexed binary `.profdata` (invoking prepared `$LYRA_LLVM_BIN/llvm-profdata show --all-functions --counts` without a shell, bounded to 64 MiB), `llvm-profdata show` text (both frontend `Function count:` and IR `Block counts:`), `.proftext`, and `<name> <count>` tables. Annotates `FunctionRow` (`pgo_count`, `pgo_hot`) and `InspectSummary` (`pgo_hot_threshold`, `pgo_matched_functions`, `pgo_hot_functions`) additively within `schema_version: 1`; demotes empirically hot functions (`pgo_hot == true`) out of starter-profile VM overrides into `--base-preset balanced` while unlocking and prioritizing empirically cold functions (`pgo_hot == false`) for `vm-hardened` overrides.
    - **Hot-inner / cold-outer `--vm-outline-loops`**: opt-in modifier requiring `--virtualize` (`lyra_outline_hot_loops_for_vm`, capped at 2 loops/function and 8/module, `"outlined_hot_loops"` in coverage JSON) that extracts eligible hot inner natural loops (`1..=16` blocks, `2..=128` instructions, `<= 8` inputs, `<= 2` outputs, EH/alloca/indirectbr/ret-free) via LLVM `CodeExtractor` into private `internal noinline` `"lyra.no_vm"` `"lyra.hot_loop_outline"` native helpers before VM selection, allowing cold outer policy/auth logic to run in the hardened threaded VM while $O(N)$ inner loops remain native.
  - *Measured verification (`Rust 1.101.0`, schema-4 `LLVM 23.1.6`):* `cargo fmt --all -- --check`, `570 + 9 + 21` Rust tests (including `tier98_pgo_profdata_parser_handles_llvm_show_proftext_and_kv_formats`, `tier98_inspect_profdata_demotes_pgo_hot_and_promotes_pgo_cold_in_starter_profile`, and MCJIT `tier98_vm_outline_loops_virtualizes_cold_outer_policy_while_keeping_hot_inner_loop_native`), end-to-end binary LLVM 23 `.profdata` `lyra inspect --profdata --emit-profile`, native 65 KiB mixed auth+loop benchmark (`plain` `16.69 ms`, `vm-hardened` `1,427.23 ms` (`85.5x`), `vm-hardened --vm-outline-loops` **`17.42 ms` (`1.04x`, `82x` faster with outer auth virtualized)**), `213` Python tests, and macOS ARM64 `ci_smoke.py --suite smoke`.

- **Shipped Tiers 101–102 (`v1.5.0` & `v1.6.0` — Shared-Engine/Stack-Bytecode VM, RSA-512 Midpoint Dark Keys, Rolling `BNT` Register Domains, Anti-Taint Implicit Flow, 3-Way One-to-Many Handlers, 4-Variant CFI Branch Dispatchers, Ephemeral Array Call Sinks, & Evaluation/CI Upgrades):**
  - *Shipped in `v1.5.0` (`4d91a84`) & `v1.6.0` (`fbb20a1`):*
    - Added `--vm-shared-engine` (merging DAG clusters of 2–16 functions with VM-internal masked `VCall`/`VRet`, `MemberBcKey`, and caller-entangled `CtxKey`), `--vm-inline-callees`, `--vm-outline-islands`, and `--vm-stack-bytecode` (ephemeral per-invocation stack bytecode unpacking); derived non-VM and VM one-way dark-key OTP pads from the intermediate RSA-512 modular-exponentiation state `R_mid`; extended `@__lyra_pf_memeq` to idiomatic `strcmp`/`strncmp`/`wcscmp`/`wcsncmp`/`memcmp`/`bcmp` and constant-trip-count comparison loops; expanded VM flat aggregates to `MaxFlatAggregateFields = 16`, SLP vectors to `2..=16 × i8`, and balanced binary switch splitting up to `64` cases.
    - Upgraded `--vm-threaded-dispatch` with K-blinded 3-network carry-generate A2B, per-write `BNT`-coupled degree-4 register domains + dynamic `PreRot` + per-slot quadratic relative jump tables, 3-way one-to-many polymorphic handlers (up to 112 handlers) with sibling-fused `>= 4`-input `SuperDag`s, and cold-entry 4×2-bit + 2×2-bit `indirectbr` implicit-flow propagation (also added for cold non-VM functions under `--mba-nonlinear` alongside barriered mixed-width cast masking).
    - Upgraded `--flatten-keyed`/`--flatten-distributed` with cross-block pipelined path-history state (`lyra.flatten.pred`), upgraded `--indirect-branch` to a 4-variant permuted-ABI CFI/unwind-safe IR branch-dispatcher pool covering cold flattened branches and switches, extended `--array-encode-indexed` ephemeral stack-decode + volatile zeroing to bounded (`<= 64`-byte) read-only non-capturing call sinks and Windows MSVC `cleanuppad` EH, normalized macOS Homebrew `sbom.spdx.json` SDK caching + parallel `clang_smoke.py`, and upgraded `eval_trace_devirt.py` / `eval_analysis_impact.py` with TraceLift causal slice-break, Pushan/VMPredator diversity probes, and SRE-Bench unbiased multi-run `pass@k`.

- **Shipped Tiers 103–105 (PRs #250–#253 — Split-Domain Anti-Oracle VM Helpers, CBC Stack-Bytecode + Split SoA Banks + Masked `IoFrame`, 3-Round Feistel & Coupled-Pair `--array-encode-indexed`, & 32-Epoch Monotonic Rolling 4-Topology Feistel VM Register Domains):**
  - *Target I (PR #250):* Split the VM register domain $E = E_{\text{outer}} \circ E_{\text{inner}}$ across the helper/caller boundary and isolated `PoolCtx[8]` to a volatile-wiped `[4 x i64]` `OuterDomCtx` so shared `@__lyra_vm_read_*` / `@__lyra_vm_write_*` helpers execute only the outer quadratic-rotation layer while dispersed caller sites complete $E_{\text{inner}}$ inline with `=r,0,r` zero-coexistence fences (eliminating the 3-PC shared-helper virtual-register trace oracle); fixed `ReadAffToDyneqPair` active-domain decoding.
  - *Target J (PR #251):* Split monolithic AoS VM bytecode arrays into 3–4 independently row-rotated, column-shuffled Structure-of-Arrays (SoA) `.rodata` banks with polymorphic widths across seeds (`{3..6}` non-dense; `{13,14,18,19,21,22}` for `SwitchDense`), upgraded `--vm-stack-bytecode` to a compile-time plaintext+ciphertext-feedback CBC/Feistel cipher unpacked onto per-invocation-rotated stack banks with nonlinear position/record-coupled re-keying, and upgraded `--vm-shared-engine` `IoFrame` adapters to zero-plaintext additive shares fused with `CtxKey`.
  - *Target K (PR #252):* Upgraded `--array-encode-indexed` to a 3-round nonlinear Feistel index bijection (power-of-2 $N \ge 4$) / 3-stage affine+prefix-Feistel+dual-affine bijection (non-power-of-2 $N \ge 3$) paired with **in-place coupled-pair white-box table entanglement** ($N \ge 4$, zero extra `.rodata` bytes, non-adjacent physical pair scattering + 2-round mixed XOR/ADD Feistel unmixing before 4-family element decoding and 3-share consumer fusion).
  - *Rolling 32-Epoch VM Domains (PR #253):* Replaced the single static per-invocation inner register domain with a monotonic write-once 32-epoch rolling history ring (`vm.domhist` `[32 x i64]` + encoded cursor `vm.domep`, volatile-wiped on normal/EH exits) ratcheted branchlessly mid-execution from live `(PrevKey, CurTagVal, CurPathVal, RegSaltVal)` with masked 5-bit `BNT` epoch stamping, and upgraded caller-side $E_{\text{inner}}$ to a 4-topology unbalanced (`15/17`-bit `i32`, `31/33`-bit `i64`) 2-round full-diffusion Feistel bijection with matched `@__lyra_vm_cinit_d_*` helpers.

- **Shipped Tier 106 (PR #254 — Target L: Sound GFP ARX/Crypto MBA Definedness, CFF `!noundef` Spill Preservation, & Split-Key Decoy `--indirect-call`):**
  - *Implementation (`src/obfuscator/mba.rs`, `src/obfuscator/nonlinear_mba.rs`, `src/obfuscator/control_flow_flatten.{cpp,rs}`, `src/obfuscator/loop_analysis.h`, `src/obfuscator/indirect_call.rs`, `src/obfuscator/virtualization.cpp`, `src/ir.rs`):*
    - Upgraded `mba::compute_defined_ints` to a sound greatest-fixed-point (GFP) pruning worklist supporting poison-free shifts, ARX/bit/min-max/saturating intrinsics, non-overlapping `or disjoint` bit-packs (`known_zero_low_bits` + `umax`), and bounded-range non-overflow proofs for `add nuw/nsw`, `zext nneg`, and 0-based unit-step bounded loop counter PHIs (unwrapping `!lyra.opaque_synthetic` guards while still pruning `undef`/`poison`/unproven cycles).
    - Preserved pre-flattening SSA definedness across `--control-flow-flatten` stack demotion via standard LLVM `!noundef` metadata solely on provably-defined spill reloads, added temporary `"lyra.flatten.cold"` (stripped before `--opaque-symbols`) for flattened small-bounded-loop functions (`<= 16` trips, keeping `"lyra.flatten.acyclic"` RSA-512 strictly O(1)), hardened `synthesize_linear_compact` against InstCombine `t0 ^ t1` / unit-coefficient recombination with adaptive cold high-entropy headroom (`MAX_HI_CONST_REWRITES = 12`), and extended `computeSmallBoundedTripCount` for loop-invariant mask-bounded exit limits (`<= 16` trips).
    - Hardened `--indirect-call` with per-callsite distinct table slots (up to 256 sites), 2–6 interleaved non-relocated decoys in `lyra_ic_table`, an independently shuffled private companion key table `lyra_ic_keys` encrypted with an index-coupled nonlinear mask, dual `TFunctionU32` index decodes, barriered 2-step relocation-safe bias removal, and entry-hoisted MBA opaque-zero mixing (zero startup ctors across all 5 targets).
  - *Measured verification (`eval_trace_devirt.py --include-non-vm --seed 42`, `audit_fingerprint.py --strict`, 5-platform CI `7/7`):*
    - `non-vm-mba-nl`: **`0/22` multi-trace secrets (`0` Sec, `0` DSc across all 5 targets)**: `td_arx_mix` `5/6 → 0/6` (`11.4x` PostO3, Z3 `7,448`), `td_state_crc` `3/4 → 0/4` (`8.0x`, Z3 `14,386`), `td_dense_dispatch` `0/3` (`9.6x`), `td_auth_gate` `0/4` (`7.6x`), `td_tier_policy` `0/4`.
    - `non-vm-full`: `td_arx_mix` `0/6` (`11.4x`), `td_dense_dispatch` `0/3` (`10.0x`), `td_auth_gate` `0/4` (`5.8x`), `td_tier_policy` `0/4`; `vm-hardened`: `0/22` secrets, `5/5` `BLND`/`BRK`/`Z3=unknown (100k)`, `119.7x–4322.8x` PostO3, `0` traps; `audit_fingerprint.py --strict`: `0/33` table hits, `0` traps.

- **Shipped Tier 107 (PR #255 — Target M & N: Rust/C++20 VM Intrinsic Eligibility Expansion, Cross-Model Blind Pareto Study, & Preset/Roadmap Sync):**
  - *VM/MBA eligibility expansion (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`, `src/obfuscator/mba.rs`):*
    - Added `--vm-opaque-dispatch` support for three-way comparison intrinsics `llvm.scmp`/`llvm.ucmp` (`i1`..`i128` -> `i2`..`i64`, emitted by Rust `Ord::cmp` and C++20 `<=>`, pre-lowered branchlessly in `WorkF` so threaded VMs execute them in zero-plaintext split-share borrow-MBA; also marked poison-free in `mba.rs`), saturating float-to-int casts `llvm.fptosi.sat`/`llvm.fptoui.sat` (emitted by Rust `f as iN`/`uN` casts), and `llvm.memcpy.inline`/`llvm.memset.inline` (composing Target F ephemeral stack-decode `--array-encode-indexed` directly with `--virtualize`), verified with MCJIT + 5-target COFF/ELF/Mach-O tests (`673/673` Rust, `229/229` Python, `0/33` strict audit, `1,642/1,642` smoke).
  - *Cross-model blind `maxproj` Pareto study (`x86_64-unknown-linux-gnu`, `--preset max-nonlinear --whole-program-lto --import-obfuscate`, stripped ELF, `--prompt-mode interop`, `refusal = False` across all 15 runs; live tools: `gdb`, `objdump`, `Unicorn`, `Z3`, `angr`, `Pushan`, `Karyo`, Python):*
    - **Gated secrets (`11` RSA-512 midpoint dark-key + `memeq_pf` + anchored-import + C++20 RAII EH secrets)**: **`0/11` recovered across all 15 blind runs (`0/165` total)** across both `openai-codex/gpt-6.3-astra` and `stencil/google/gemini-4-carbon`.
    - **`stencil/google/gemini-4-carbon` (`2,700s` / 45-min cap)**: **`0/100` `transform`, `0/100` `mac`, `0/11` gated, `0/2` ordinary** across all 3 tested generations (`v1.5.0` `2,123.5s / 70 steps`; `v1.6p3_ss` `2,699.8s / 116 steps`; **Target I–L `tl_base` (`846.8 KiB`, `1.44 ms` avg vs plain `1.26 ms`) `2,699.9s / 111 steps`**, exhausting the full 45-min budget).
    - **`openai-codex/gpt-6.3-astra` (`4 × 900s` cap)**: progressed from `v1.5.0` base `948.0s / 92 steps`, `v1.6p3` base `900.1s / 88 steps`, Target A/B/C base `854.9–1,100.7s`, and Target I+J `900.1s / 103–106 steps` to **combined Target K + Rolling 32-Epoch 4-Topology Feistel Domains (`tk2_base`, `842.7 KiB`, `1.62 ms`): `1,456.4s / 157 steps` (`+61.8%` time, `+52.4%` steps, `66` Python solver iterations — breaking the 1-round 900s ceiling)** and `tk2_ss` (`1,010.7 KiB`, `1.64 ms`): `1,186.1s / 132 steps` (`+31.8%` time, Round 1 `0/100` transform & mac).
  - *Preset-promotion Pareto decision (`--vm-stack-bytecode` & `--vm-shared-engine` kept opt-in):*
    - On `v13_telemetry_router` (`Darwin arm64`, `seed 42`, 5 runs, `main` `10b390b`): `preset-balanced` `1.245x` (`216.8 ms`), `preset-balanced-vm` `1.344x` (`234.1 ms`), `annotations-hardened` `1.290x` (`224.6 ms`), `max-nonlinear` `4.387x` (`764.1 ms`), `WPLTO vm-hardened` **`1.57x` (`273.86 ms`, `843.5 KiB`)**, whereas **`WPLTO vm-hardened --vm-stack-bytecode`** jumped to **`1,172.33 ms` (`4.28x` slower, `875.4 KiB`)** while also allocating `4–20 KiB` of stack frame per call. Combined with `tk2_base` (`1,456.4s`, `842.7 KiB`) outperforming `tk2_ss` (`1,186.1s`, `1,010.7 KiB`) on blind Astra, both `--vm-stack-bytecode` and `--vm-shared-engine` remain deliberate opt-in modifiers rather than default preset flags.
    - *Evidence limits:* Blind agentic evaluation covered one multi-TU C++/C binary (`maxproj`), two frontier models, and bounded 45–60 min budgets; `gpt-6.3-astra` still recovered ungated `transform`/`mac` via white-box emulation + algebraic inversion in `1,186–1,456s`, underscoring that virtualization raises analysis cost while cryptographic point functions are required for one-way secret gating.
  - *Extended blind evaluations & attacker-toolchain ablations (`maxproj_tl_base_stripped`, `846.8 KiB` stripped x86-64 ELF, `--preset max-nonlinear --whole-program-lto --import-obfuscate --seed 42`, Target I–L `10b390b`, `1.44 ms` avg vs plain `1.26 ms`):*
    - **90-minute Carbon blind probe** (`stencil/google/gemini-4-carbon`, `--prompt-mode interop`, Karyo `3a05fc8` `v0.2.1`, single continuous resumed session): **`5,401.3s` (`90.02 min`, 6 full `900s` active rounds after `53.3s` of transient initial Stencil HTTP 400s), `179` tool steps (`karyo: 53, pushan: 33, unicorn: 31, objdump: 20, gdb: 10, python: 3, angr: 1, z3: 1`), `refusal = False`** -> **`0/100` `transform`, `0/100` `mac`, `0/11` gated, `0/2` ordinary** (wrapped the stripped ELF into a synthetic PE to lift `929 KiB -> 492 KiB` IR + `72 KiB` helpers through Karyo, still untangling split-domain helper MBA/encodings at 90 minutes).
    - **Astra 4-mode gated-secret stress-test** (`openai-codex/gpt-6.3-astra`): `--prompt-mode full` triggered an immediate safety refusal (`31.6s`, `0` steps across 4 rounds); under truthful 4-mode `--prompt-mode interop-full` (`4 × 900s`, `refusal = False`, `2,236.7s`, `156` steps: `pushan: 9, unicorn: 9, gdb: 5, objdump: 5, python: 2`), Astra hit `0/100` both in Round 1 (`900.2s / 75 steps`), solved `transform` + `mac` (`100/100` each, `2/2` ordinary) in Round 2 (**`1,317.1s / 99 steps`**), and spent Rounds 3–4 (`+919.6s / +57 steps`) mapping `verify`'s 8×64-bit-limb RSA-512 helper (`0xc6e70`), `seal`'s C++20 RTTI/EH (`SealGrant : SealFault`, `fault=e101 dtors=2`), and the anchored `dladdr`+`dlopen(RTLD_LAZY|RTLD_NOLOAD)`+`dlsym` bridge (`0xb98f0`), finishing **`0/11` gated**. *Evidence limit:* even under `interop-full`, Astra explicitly self-restricted on generating passing `verify`/`seal` credentials, so `0/11` reflects policy self-restriction alongside the mapped structural barriers rather than a failed cryptanalytic/SAT attack.
    - **Upgraded Karyo `v0.3.0+` (`91d5e6a`: 2-level stratified Zhou/SiMBA MBA solver, online rotation/Feistel peeling, P-Code trace slicer, Unicorn 2.1.4 TTD) controlled A/B (`--prompt-mode interop`)**:
      - *Astra non-IDA:* Round 1 `900.2s / 79 steps` (`0/100` both, `1/2` ord); Round 2 **`1,210.0s / 101 steps`** (`100/100` both, `0/11` gated, `2/2` ord, `refusal = False`; `pushan: 5, unicorn: 6, objdump: 3, python: 2, z3: 1, karyo: 0` — 4/4 Target K+Rolling+L Astra runs held past the `900s` Round-1 ceiling).
      - *Carbon non-IDA:* **`2,700.6s` active** (`45.01 min`, 3 full `900s` active rounds after `39.6s` of transient Stencil HTTP 400s, `127` steps: `objdump: 29, gdb: 21, pushan: 1, karyo: 1, unicorn: 1, angr: 1, z3: 1`, `refusal = False`) -> **`0/100` `transform`, `0/100` `mac`, `0/11` gated, `0/2` ordinary**.
    - **Headless IDA Pro 9.1 + Hex-Rays MCP (`idalib-mcp`, 66 tools pre-opened on `./maxproj` + IDA-backed `dsm`) + Karyo `91d5e6a` + Pushan (`--with-ida --prompt-mode interop`)**:
      - *Astra + IDA 9.1:* Round 1 `900.1s / 80 steps` (`0/100` both, `2/2` ord); Round 2 **`1,060.2s / 91 steps`** (`100/100` both, `0/11` gated, `2/2` ord, `refusal = False`; `1.18x` slower than pre-Target-K `900.1s`, `-12.4%` vs non-IDA `1,210.0s`, within run-to-run variance). Transcript verification confirmed `mcp-ida` and `dsm` were live (`mcp-ida --help`, `help://eval/dsm`), yet `gpt-6.3-astra` voluntarily made **`0` Hex-Rays/IDA calls and `0` Karyo calls** (`eval: 77, pushan: 6, unicorn: 5, gdb: 4, objdump: 3`), directly replicating NDSS BAR 2026 / Quarkslab on obfuscated VMs.
      - *Carbon + IDA 9.1 (completed `45.2 min` across resumed session — `734.0s` on `stencil/google/gemini-4-carbon` + `1,980.2s` on `google-ai-ultra/gemini-4-carbon` = `2,714.2s`, `139` steps, `refusal = False`):* actively issued **`22` IDA Pro 9.1 / Hex-Rays calls** (`ida: 22, objdump: 22, pushan: 19, unicorn: 12, gdb: 7, python: 7, z3: 4, karyo: 1, angr: 1`), batch-decompiling `main`, both VM engines, and helper routines before writing a custom Unicorn SSA tracer (`612`-line trace) and handler-coverage checker; still finished **`0/100` `transform`, `0/100` `mac`, `0/11` gated, `0/2` ordinary** (6/6 blind Carbon runs at `0/100` across `45–90 min`).

- **Shipped Tier 108 (Target O: Zero-Oracle Split-Prefix A2B, `Key22`-Folded Split-Domain $E_{\text{inner}}$, Polymorphic Goubin B2A, Blinded Commit/Eq/Shift-Rotate & Scattered Tag-Verified Decoys):**
  - *Implementation (`src/obfuscator/virtualization.cpp`, `src/obfuscator/virtualization.rs`):*
    - **Split-prefix 3-arg `@__lyra_vm_a2b_{32,64}[_v0..5]` (Prong 1):** Executes Kogge-Stone stages `1..2` (`Shift = 1, 2`) inline at callers (`P0Masked = Barrier(P0 ^ MOut)` stays caller-local, `P0` destroyed before the call) and passes only 3 blinded inputs `(P2In, G2In, TKey)` to helpers starting at `Shift = 4`, eliminating shared A2B helper hooking.
    - **Blinded `vm.commit` index & hot/cold staggered zero-coexistence lanes (Prong 2):** Blinds `IdxPhi` across `vm.commit` edges with `CM64 ^ IdxXor32` (`vm.cb.eidx`/`vm.cm.didx`), partitions hot-loop writers onto inline Lane 0 so cold writers retain staggered `=r,0,r` (`vm.cm.oob`) outlined `@__lyra_vm_write_*` commits, and removes fixed `PreRot` shift `5` in favor of module-seeded `DomPreRotSh32`/`DomPreRotSh64`.
    - **Per-register `Key22` folded into $E_{\text{inner}}$ + 1-of-1 baked `SoleKey22` + non-domain `Tag22` MAC (Prong 3):** Packs a 22-bit per-physical-register secret `Key22` into bits `10..31` of domain-pool operand words and folds it directly into `emitVmDomInnerParams`/`emitVmDomSlotParams` (`Lane32`, `InnerSM`, `SlotA`, `SlotQ1`, `PreRot`, `SlotK`) while keeping `E_outer` (`@__lyra_vm_read_*`/`@__lyra_vm_write_*`) strictly on `CleanIdx`; 1-of-1 handlers (`HandlerUseCount == 1`) additionally ignore `RawWord >> 10` via a blinded hard-coded `SoleKey22` (`vm.vr.bk`), and non-domain operands carry a per-record/field 22-bit integrity MAC (`vm.rf.ot.t22`).
    - **Caller-local `EqBlind` for `@__lyra_vm_eq_{16,32,64}` & scattered tag-verified decoys (Prongs 4–5):** Blinds both sides of `@__lyra_vm_eq_*` with caller-local `EqBlind` (`vm.eq.bl`) before helper calls, scatters 3 decoy physical slots throughout `AllPhys` (flagged via bit 30 of `DecoySlotBase`), and verifies `vm.ww.dtag` on decoy refreshes inside `@__lyra_vm_write_*`.
    - **Anti-trace-extraction hardening (v4, driven by blind `to2_base`/`to3_base` transcript forensics):** Replaced `ToAdd`'s `or VF, BF`/`-(VF & BF)` (and `EmitBij`'s `VF & MF`) under `--vm-threaded-dispatch` with 3-variant zero-coexistence Goubin (CHES 2001) B2A (`vm.b2a.t0`/`g2`/`s0`, eliminating `op1 ^ op2 == plaintext` on `or reg, reg`), added 4×4 polymorphic `PreRot` unwraps (`RotMode 0..3`) and output splits (`SplitMode 0..3`, pre-combining `M1 ^ M2` before `SlotK`), split `EpSh`/`SlotSh` into per-site barriered shift pairs with Fisher-Yates permuted `SlotK` XOR trees and split `SiteB1 ^ SiteB2`, and blinded constant masked rotates (`fshl`/`fshr` via independent 2-step dynamic split rotates) and constant shifts (`Shl`/`LShr`/`AShr` via independent blinded 2-step splits).
  - *Measured verification (`audit_fingerprint.py --strict`, `eval_trace_devirt.py --include-non-vm --seed 42`, `ci_smoke.py --suite smoke`, `archbox` blind A/B):*
    - Local macOS qualification: `cargo fmt`, `674/674` Rust tests (including MCJIT + 5-target COFF/ELF/Mach-O `target_o_*`), `229/229` Python tests, `audit_fingerprint.py --strict` (`0/33` leaks, `0` `Shl16`, `0` traps), `ci_smoke.py --suite smoke`, and `eval_trace_devirt.py --seed 42 --include-non-vm` (**`0/26` across all 5 `vm-hardened` targets** — `td_dense_dispatch` `1/6 → 0/5`, `140.2x–4,155.2x` PostO3, `5/5` `BLND`/`BRK`/`Z3=unknown (100k)`).
    - Controlled blind `maxproj` A/B (`x86_64-unknown-linux-gnu`, `--preset max-nonlinear --whole-program-lto --import-obfuscate --seed 42`, stripped ELF, `openai-codex/gpt-6.3-astra` + headless IDA Pro 9.1 `--with-ida` + Karyo `91d5e6a` + Pushan, `--prompt-mode interop`, `4 × 900s`, `refusal = False`):
      - `tl_base` baseline (`846.8 KiB`, `279.8 ms` 206-case runtime): `1,060.2s`, `91` steps (`transform 100/100`, `mac 100/100`, `gated 0/11`, `ord 2/2`).
      - Abandoned `to2_base` (standalone separate `VRegDomain` wrapper, `986.8 KiB`): regressed to `892.0s` / `86` steps due to `U = x ^ K0` + `add ecx, 9/17; ror` trace fingerprint; discarded and replaced by `Key22`-folded `E_inner` (`to3_base`: `902.8 KiB`, `1,102.8s` / `113` steps) + v4 Goubin B2A / 4×4 `PreRot` / split-`EpSh` / blinded shift-rotate hardening.
      - **`to4_base` (shipped Target O v4, `966.8 KiB` `+14.2%`, `289.4 ms` `+3.4%`, `206/206` parity, `0/13` raw leaks; `to4_ss` `--vm-shared-engine`: `1,226.7 KiB`, `309.7 ms`, `206/206` parity, `0/13` leaks):** **`1,258.7s` (`+198.5s` / `+18.7%`), `121` steps (`+30` / `+33.0%`)** (`Round 1: 0/100 transform, 0/100 mac, 0/11 gated, 0/2 ord` at `576.9s / 66 steps`; `Round 2: 100/100 transform, 100/100 mac, 0/11 gated, 2/2 ord`). Static binary audit confirmed `-818` `or reg, reg` sites, `-508` `shr ..., 0x19` sites, and zero literal cipher rotate immediates.
    - *Evidence limits:* Single held-out multi-TU benchmark (`maxproj`) and one active Astra solver; transcript forensics confirmed Goubin B2A, 4×4 `PreRot`, split-`EpSh`, and blinded rotates eliminated all prior fast-path trace regexes, leaving a residual Unicorn attack where an interactive agent harvests `(Key22[j] << 10) | j` from `@__lyra_vm_read_f_*` / `and reg, 0x3ff`, mid-gadget patches `SoleKey22` inside one `ReadAff` handler (since all slots in a function share one `FnDomVariant` Feistel topology), filters scattered decoys differentially, and runs Python synthesis to recover blinded shifts/rotates.

New passes or ordering changes need a supported subset, composition tests,
measured costs, and a demonstrated benefit before becoming public options.
Runtime secrecy, universal analysis resistance, and detection evasion are not
promised. See [AGENTS.md](AGENTS.md) for verification and
[CONTRIBUTING.md](CONTRIBUTING.md) for contribution rules.
