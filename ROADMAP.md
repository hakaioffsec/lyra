# Roadmap

Correctness comes before broader coverage, then compatibility and measured cost.
The items below are backlog, not support guarantees. The fifteen opt-in passes,
including anchored import obfuscation, bounded instruction-bytecode virtualization,
MBA-diversified function cloning, quadratic-residue opaque predicates, selective
whole-function control-flow flattening, indirect global access, GEP-offset obfuscation,
read-only array encoding, and integer constant blinding, are implemented.
The penultimate MBA stage offers mutually exclusive legacy `--mba`, seeded
truth-table-generated linear `--mba-advanced`, and seeded quadratic/cubic
permutation-polynomial `--mba-nonlinear` modes; constant blinding runs after
any chosen mode. Function cloning's independent fixed-identity MBA is unchanged.
See [README.md](README.md#passes) for their fixed order and user-facing options,
and [AGENTS.md](AGENTS.md#invariants) for supported subsets and IR-growth budgets.
Advanced MBA does not promise semantic secrecy:
LLVM or other simplifiers may recover the equations.
Virtualization includes native pointer memory access, ordinary native calls,
direct scalar byte-swap/bit-reversal/population-count/funnel-shift/min-max/abs
intrinsics, and bounded switches with up to 16 explicit cases. It is not a sandbox
and retains the original function ABI and uses private bytecode and per-invocation
typed register storage, with bounded function selection and IR growth. Unsupported
functions remain native and intact;
floating/vector/aggregate operations and unsafe frame/ABI contracts are excluded.
Optional `--vm-superinstructions` and `--vm-handler-diversify` require `--virtualize`.
Super-instructions fuse adjacent integer-operation or integer compare/branch pairs
within a block, removing one bytecode record and intermediate register per selected
pair while sharing exact handler shapes. Handler diversification synthesizes seeded
linear-MBA implementations (up to two variants per repeated operation shape, capped at
eight diversified binary operations per function) for conservatively proven-defined
`i2`–`i64` `add`/`sub`/`xor`/`and`/`or` operations while keeping unproven sites on
ordinary handlers. Existing unfused/undiversified VM behavior remains available;
memory/call boundaries, source semantics and VM budgets remain intact. Native runtime,
retention and code-size tradeoffs need measurement; neither fusion nor linear MBA
prevents semantic recovery.
Constant blinding uses a pure tied-register barrier and XOR decoding for literal
8/16/32/64-bit integers on x86-64 and AArch64/ARM64 module triples, with no host
fallback for missing or unsupported targets. Its eight-site/function and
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
Names remain recoverable; see the [binding contract](README.md#import-obfuscation-contract).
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
- Exact function include/exclude controls and versioned JSON pass profiles now
  share the Rust, C/C++ and textual-IR pipeline. Selection only restricts existing
  eligibility; it does not add a stage or a stable custom Rust attribute API.
  Keep exclusion boundaries and profile/CLI equivalence when extending policy.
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

- **VM handler diversification (bounded linear MBA shipped):** seeded linear-MBA
  handler synthesis and 2-variant splitting now ship as `--vm-handler-diversify`,
  composable with `--vm-superinstructions`. Broader nonlinear handler forms and
  additional fusion patterns need separate semantic, retention and cost qualification.
- **Bounded block duplication (merge-block duplication shipped):** `--block-duplicate`
  now clones eligible multi-predecessor merge blocks (3–48 instructions, strict SSA
  dominance), partitions incoming edges deterministically, repairs PHIs, and applies
  bounded proven-defined MBA diversification per copy without external RNG calls or
  shared state. Broader multi-block region duplication and CFG splitting remain
  composition tools needing separate native evidence.
- **Selective function merging (bounded local merging shipped):** `--function-merge`
  now combines groups of 2–4 compatible private/internal non-address-taken functions
  behind a seeded `switch i32` dispatcher (including self/mutual recursion and static
  entry allocas, excluding startup/COMDAT/protected callers and ABI-special signatures).
  Broader heterogeneous signature packing and EH/callback merging require separate qualification.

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
- Lazy first-use string decoding now ships via `--string-lazy` (requiring
  `--string-enc`), using a lock-free atomic acquire/release state helper per string
  for closed-function strings (preserving escaping `'static` references, thread
  safety, and startup-ctor fallback for static tables and restrictive-memory
  callers). Plaintext stays resident after first decode; scoped stack re-zeroing
  remains separate future work.
- Explicit wide-global selection extends string encryption to bounded local
  i16/i32 arrays for UTF-16/UTF-32 code units, without guessing which integer
  arrays are strings. Startup, TLS, shared-storage and function exclusions still
  win. Automatic discovery and wide struct fields remain outside the
  [supported subset](AGENTS.md#wide-string-qualification).
- Constant-argument specialization is parked. Revisit only when representative
  workloads show repeatable runtime gains that justify retained code growth across
  supported targets. It would remain a bounded alternative cloning mode, not a
  new stage or a reason to change argument evaluation.
- Direct scalar byte-swap, bit-reversal, population-count, funnel-shift (`fshl`/`fshr`),
  integer min/max (`smin`/`smax`/`umin`/`umax`), and `abs` VM coverage uses existing
  operation handlers and budgets; those calls remain fusion boundaries. Bounded
  single-entry acyclic multi-block regions (2–4 blocks, 1–2 exits) now fall back
  cleanly in `--block-outline` when no single block qualifies. Broader intrinsics,
  fusion patterns and deeper/cyclic outlining regions still need separate semantic
  proofs and optimized native qualification.
- Bounded nonlinear polynomial MBA now ships as `--mba-nonlinear` (a mutually
  exclusive alternative to `--mba` and `--mba-advanced` for proven-defined `i8`–`i64`
  operations). Broader nonlinear/algebraic encodings remain subject to the same
  definedness, native retention, and cost gates rather than stacking MBA stages.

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
- Bounded per-invocation rolling-key dispatcher state encoding now ships via
  `--flatten-keyed` (requiring `--control-flow-flatten`), using stack-local
  key/state slots and pure tied-register barriers without globals or volatile
  loads. Distributed multi-dispatcher layouts remain future work.
- Bounded module function-order permutation and dependency-preserving pure SSA
  instruction scheduling now ship via `--shuffle-layout` (requiring
  `--shuffle-blocks`), preserving COMDAT/ODR, constructor ordering, and policy
  exclusions with native symbol-order verification across macOS/Linux/Windows.
  Linker-level binary reordering remains separate future work.
- Module-wide continuation-based flattening is high risk: logical frames,
  allocation failure, recursion, reentry, thread safety and unwind cleanup need
  their own runtime contract.
- Anti-debug/anti-hook behavior remains lower priority than correctness and
  coverage. Platform-specific probes, forced exits and stack-confusion tricks
  must not be presented as transparent or portable transformations.
- PE section reordering remains deferred pending a conforming design. Raw-only
  permutation violates the documented RVA ordering requirement; loader tolerance
  on a tested system is not general PE compliance. Entry-point relocation is separate.

### Reference implementations

- [Amice](https://github.com/fuqiuluo/amice): alias/field-offset access, string
  modes, VM profiles and function-level selection. Check its language support
  matrix: custom calling conventions are a placeholder, and several C++ features
  are not Rust-qualified.
- [Ensia](https://github.com/Apich-Organization/ensia): SIMD representations,
  wrappers and constant/MBA variations. Treat strength claims as hypotheses.
- [eShard OLLVM](https://github.com/eshard/obfuscator-llvm): Rust/Clang plugin
  integration and classic splitting/BCF/substitution baselines.
- [YANSOllvm](https://github.com/emc2314/YANSOllvm): array encoding, super-operations,
  function merging and experimental module-wide flattening; its documented
  concurrency/EH gaps are part of the comparison.
- [O-MVLL](https://github.com/open-obfuscator/o-mvll): field access, block
  duplication and fine-grained policy; primarily a mobile Clang reference.
- [Hikari](https://github.com/HikariObfuscator/Hikari): deprecated historical
  reference, not a current toolchain compatibility baseline.

Review file-level licenses before porting code. Project labels, pass counts and
published feature lists are not independent correctness or resilience evidence.

- YANSOllvm revision `cc82b690911f` has a GPLv3 root license, but its
  [indirect-branch source](https://github.com/emc2314/YANSOllvm/blob/cc82b690911f37d3f8eca10e05b0a2963a133da5/lib/Transforms/Obfuscate/IndirectBranch.cpp)
  and several other files carry AGPLv3-or-later notices. Do not assume a uniform
  source license from the repository label.
- [Ensia's output exception](https://github.com/Apich-Organization/ensia/blob/8ffaa87f47c53c4c8501acf73b552f03e5577dbb/LICENSE-EXCEPTION)
  does not relicense Ensia-derived compiler/pass components.
  Its benchmark corpus also includes
  [CycloneCRYPTO sources](https://github.com/Apich-Organization/ensia/blob/8ffaa87f47c53c4c8501acf73b552f03e5577dbb/benchmark/hash/sha256.c)
  with GPL-2.0-or-later notices and Oryx Embedded attribution; review those
  separately before reusing benchmark code.
- Hikari revision `8b04ca379c8e` delegates licensing to
  [separate wiki terms at revision `3d8326120100`](https://github.com/HikariObfuscator/Hikari/wiki/License/3d8326120100bd17de01740512ebbb601198a03e).
  That text describes role-dependent AGPLv3-based conditions, attribution and
  link-back for compiler/security professionals, and written whitelist exceptions.
  Its output exception does not cover files representing Hikari source.
  Track the external license revision separately from the compiler snapshot;
  neither a repository label nor this summary establishes source-reuse clearance.

Source ports remain gated on file-level rights and attribution review.
These notices are not implementation, compatibility or analysis-resistance evidence.

## Compatibility and correctness

- Track the upstream CodeGenPrepare fix and remove the local patch only after
  a pinned replacement SDK passes the same compiler and runtime regressions.
- Broaden native ABI, loader, TLS, and pre-constructor coverage beyond the
  executable and C-ABI shared-library fixtures.
- Qualify cross-target combinations and Rust `dylib` behavior separately from
  native executable tests.
- Add real `staticlib` archive interception with end-to-end runtime tests;
  it currently passes through without archive obfuscation.
- Expand pass eligibility only with LLVM-semantic and optimized native
  regressions for the newly supported constructs.
- Keep post-link PE cleanup narrow: qualify native EXE/DLL loading, checksum
  handling and exact byte preservation before broadening supported metadata.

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

New passes or ordering changes need a supported subset, composition tests,
measured costs, and a demonstrated benefit before becoming public options.
Runtime secrecy, universal analysis resistance, and detection evasion are not
promised. See [AGENTS.md](AGENTS.md) for verification and
[CONTRIBUTING.md](CONTRIBUTING.md) for contribution rules.
