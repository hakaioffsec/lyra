# Lyra

Lyra applies opt-in LLVM IR obfuscation to selected Rust crates through Cargo,
without changing their source. It transforms compiler output, lowers it to
objects, and replaces the selected linker inputs or library archive members.
Optional post-link steps strip Rich build metadata, randomize standard section labels and add bounded terminal-data padding in Windows PE outputs.
Obfuscation changes representation; it does not guarantee resistance to analysis
or keep runtime plaintext secret.

## Passes

All twelve passes default to off and run in this order. The penultimate MBA stage
has two mutually exclusive modes, not two stacked passes; constant blinding runs last:

| Flag | Transformation |
|---|---|
| `--import-obfuscate` + repeated `--import-map SYMBOL=ANCHOR` | Remove eligible selected import names and resolve each call in the already-loaded provider containing the unhidden anchor. |
| `--string-enc` | Encrypt eligible byte-array globals; decrypt them at startup. TLS and marked pre-initialization dependencies remain plaintext. |
| `--virtualize` | Interpret selected bounded functions as seeded instruction bytecode with native pointer memory access and native calls. |
| `--function-clone` | Split direct calls between an original local leaf function and one MBA-diversified clone, independently of either MBA mode. |
| `--block-outline` | Move at most one eligible acyclic block per function into an internal helper. |
| `--opaque-predicates` | Mask existing conditional branches with bounded, always-true/false quadratic-residue predicates; do not add fake CFG edges. |
| `--control-flow-flatten` | Replace selected bounded whole-function CFGs with a per-invocation stack-state switch dispatcher. |
| `--shuffle-blocks` | Shuffle non-entry blocks; final layout depends on code generation. |
| `--indirect-branch` | Replace eligible direct branches and bounded integer switches with block-address dispatch. |
| `--indirect-call` | Route eligible private/internal calls through encoded pointer entries, preserving their ABI. |
| `--mba` or `--mba-advanced` | Rewrite proven-defined scalar integer expressions using the legacy identity catalog or generated linear MBA, respectively; leave floating-point arithmetic unchanged. |
| `--constant-blind` | Reconstruct selected scalar integer literals with seeded XOR encoding and pure tied-register compiler barriers. |

Unsupported constructs remain unchanged. `--seed <u64>` makes transformation
choices repeatable for fixed module inputs, not necessarily final artifact bytes.

### Import obfuscation contract

Opt in with `--import-obfuscate --import-map selected_export=provider_anchor`;
repeat `--import-map` for additional symbols. Both names must be ordinary ASCII
C identifiers of 1–128 bytes. At most 64 mappings are accepted; target names
must be unique, must differ from their anchor, and cannot themselves be anchors.
The flag and mappings require each other. Invalid configuration fails before IR
loading or output mutation. A mapping absent from a selected crate is an accounted
skip, so the same configuration can cover several selected crates.

The anchor must already be a separate, nonweak ordinary imported function in
that module. It remains a normal, visible import that retains the provider
dependency and lifetime. Lyra uses its actual address to identify the already-loaded
image and resolves the selected name **only in that image**, verifying that the
result belongs to it. It never guesses a library path, loads an absent provider,
falls back to another provider, or pins a library. POSIX
`RTLD_NOLOAD` handles are balanced on every path; Windows lookup leaves reference
counts unchanged. No initializer is registered. The supported ordinary-export
contract excludes indirect resolvers and cross-image forwarding; violating it
can trigger loader work before a mismatched result is rejected.

This is explicit provider binding, **not transparent platform-loader emulation**.
ELF interposition and original default-version selection, explicit symbol
versions, IFUNCs, weak/ordinal/delay-load imports, and Mach-O reexports are outside
the contract. Use ordinary exports with the exact expected C ABI and default
version. A Windows forwarded anchor identifies its implementation image; a
selected export forwarded outside that image fails. Missing exports, wrong-image
results, and other resolver failures terminate with exit status **127**, rather
than returning null or recovering through an alternate binding. This changes
failure timing from link/load time to first affected execution. There is no
in-process recovery; disable the mapping or fix the provider and rebuild.

The first successful lookup decodes the name on the stack and caches the verified
function pointer in a private, module-local atomic slot. Subsequent calls use an
acquire load; a release store publishes only a validated result after handle cleanup
and error restoration. Concurrent cold callers may resolve independently, each
balancing its temporary references. No lock, spin-wait, cached module handle, or
initializer is introduced. The normal anchor dependency owns provider lifetime;
unloading the consumer also discards its cache. Measure first-binding latency and
cached-call cost separately. Signatures,
calling conventions, argument evaluation, return/parameter ABI attributes, and
ordinary target unwinding are preserved without copying user arguments. The
resolver saves and restores thread `errno` or Windows `LastError` **before**
the target executes, leaving the target's own error result untouched. POSIX
loader diagnostic state (`dlerror`) may change and is not preserved.

Do not use mapped calls under the loader lock, in async-signal handlers,
lock-order-sensitive code, custom loader entry paths, or across restrictive
memory/synchronization effect promises. Known startup/shutdown dependencies and
in-module restrictive callers are excluded, not made eligible by stripping ABI
or effect attributes. Hidden external callers cannot be inferred: annotate
cross-module early/signal entry definitions with the preinitialization section
described in [AGENTS.md](AGENTS.md#invariants), or use the LLVM function attribute
`lyra.no_imports`, preserving the boundary against inlining.

Eligibility is all-or-nothing per import: ordinary direct, nonvariadic C calls
only; unsupported uses, address-taking, aliases, data/TLS, unsafe ABI/effect
contracts, or startup reachability leave the whole import unchanged.
Active CFI/CFG/KCFI, pointer-authentication and return-signing contracts are
excluded rather than silently introducing unchecked calls or unsigned helpers.
Supported targets are 64-bit x86-64 Windows MSVC/GNU/gnullvm, x86-64/AArch64 GNU/Linux, and
x86-64/AArch64 macOS with integral AS0 pointers. POSIX requires PIC IR and object
lowering; explicit non-PIC relocation and visible Windows delay-load options are
rejected before transformation, not silently overridden. Selected rustc invocations
record the target loader library (`dl`, `System`, or `kernel32`), including rlib
native-dependency metadata; host build dependencies remain untouched.

At most eight resolvers and 32 rewritten calls are allowed per module, with at
most 1,024 instructions per resolver and 8,224 added instructions per module.
Each resolver adds one eight-byte pointer slot (at most 64 payload bytes/module).
Limits are cumulative on retained marked IR. Names and cached targets remain
recoverable; anchors, providers, and loader APIs remain discoverable.
Only successfully transformed imports lose their names in the selected module;
other objects may still import them. Inspect optimized native imports and bytes,
not just IR. No generic secrecy or backend-retention guarantee is implied.

### Indirect branch switches

`--indirect-branch` also handles integer switches with 1–64-bit selectors and
up to 16 explicit cases. A seeded compare/select chain chooses an entry in a
private immutable block-address table. Sparse and high-bit values do not expand
into a table covering their numeric range. The selector is computed once.
Default destinations, duplicate edges, PHIs, loops, debug locations and supported
branch weights are preserved. Unsupported widths, attached debug records, other
metadata and unsafe functions remain unchanged.

Switch rewriting is limited to eight sites/function and 32/module, cumulatively
on retained marked IR. Each site adds at most 35 net instructions and 17 table
entries: at most 280 instructions/136 entries per function and 1,120/544 per
module. It adds no blocks, calls, writable state, constructors or `freeze`.
The existing direct-branch algorithm and seed stream are unchanged.

This is part of the existing pass, not a thirteenth stage. Coverage uses unit
`branch_terminators`, with separate switch, case, instruction and table-entry
counters. Compare/select work and table dispatch have runtime/data costs;
optimizers and analysis tools may recover the original switch.

### Other passes

Virtualization is a per-function instruction VM, not block dispatch renamed as a
VM. A private immutable bytecode stream uses seeded opcodes and register-index
operands; typed per-invocation registers and an interpreter loop live inside the
original function. Its symbol, signature, linkage, calling convention, and ABI
attributes are preserved, without an extra wrapper call or external runtime.
Successful transformations become `noinline` and are excluded from subsequent
passes and repeated virtualization. Other eligible functions still receive the
remaining requested passes; twelve enabled passes do not mean twelve rewrites per function.

The bounded subset includes scalar integers of 1–64 bits, ordinary address-space-zero
pointers, void returns, integer arithmetic/comparisons/casts, scalar selects,
GEP, loads/stores, ordinary direct and indirect native calls, branches, PHIs,
loops, returns, and entry static allocas. Pointer registers remain pointers:
the VM does not encode their provenance as integers or reconstruct GEP through
integer arithmetic. Source pointer/integer casts require integral pointers.
Memory accesses retain alignment, volatility, atomic ordering, and synchronization
scope. Calls retain their native types, calling conventions, and ABI attributes,
including supported `byval`/`sret` contracts without extra invocation copies.
Calls may unwind normally; recursion and callback reentry use separate VM state.
Operations execute only on their original paths, and PHI edges use parallel
copies rather than sequential overwrites.

Unsupported functions stay intact, including floating-point, vector, and aggregate
operations; varargs; `invoke`/EH; LLVM intrinsics; coroutine, GC, or frame-sensitive
contracts; inline assembly; operand bundles; block addresses; `musttail`;
dynamic or non-entry allocas; mismatched native call prototypes; special stack
ABI attributes; unsafe calling conventions; and `naked`, `returns_twice`,
`convergent`, `noduplicate`, `presplitcoroutine`, or `optnone` functions.
TLS-dependent and `undef`/poison
constant operands are excluded. The pass does not add `freeze`, shared mutable
state, or volatile VM storage to broaden eligibility. It is not a sandbox:
native pointers and calls retain the original program's authority and effects.

At most four functions per module are virtualized, each with 4–128 original
instructions and at most 32 reachable source blocks. Each function is limited
to 256 total typed register slots (including constants and PHI scratch), 512
bytecode records of 16 `i32` words (32 KiB; 128 KiB per module), and 4,096 net
added IR instructions (16,384 per module). Records allow up to 12 ordinary
instruction operands. Unsupported or over-budget candidates remain unchanged.
Dispatch, decoding, and register storage add runtime, stack, code, and data cost;
these caps are not overhead guarantees. Bytecode and native call targets remain
recoverable, and optimizers may simplify the interpreter. Seed diversity does
not guarantee native retention, semantic secrecy, or resistance to analysis.

`--mba` retains its existing two-round identity-catalog substitutions.
`--mba-advanced` instead generates seeded, variable-coefficient linear combinations
of Boolean functions, solving residuals over the four rows of a two-input truth
table. The resulting equations are equivalent modulo `2^width`.
Both modes support scalar integer `add`/`sub`/`xor`/`and`/`or` wider than one bit.
Advanced mode reuses the existing poison/`undef` defined-operand proof; uncertain
operands and floating-point arithmetic remain untouched. It adds no `freeze`,
volatile operations, or shared global state.

Advanced mode visits one snapshot of original candidates per function in seeded
order, never recursively expanding generated instructions. It allows at most
eight replacements per function, 128 net added IR instructions per function, and
1,024 per module. Before each replacement it conservatively reserves 31 net
instructions (at most 32 new instructions replacing one); this can stop work
before the nominal caps. These are IR-growth budgets, not runtime-overhead or
security guarantees. LLVM or other simplifiers may recover the original equations;
generated diversity does not promise semantic secrecy or analysis resistance.

`--constant-blind` supports literal `i8`, `i16`, `i32`, and `i64` operands on
module triples naming x86-64 or AArch64/ARM64. A missing or unsupported triple
leaves the module unchanged; standalone IR never silently inherits the host target.
For each selected constant `C`, a seeded key `K` is neither zero nor `C`. The
encoded value `C XOR K` passes through an empty inline-assembly expression with
tied output/input constraints `=r,0`, then a native XOR reconstructs `C`.
The initialized register is unchanged by that expression, but LLVM cannot fold
through it as an ordinary identity. This is a pure register compiler barrier,
not a volatile memory access: it adds no globals, memory operations, constructors,
helpers, native call frames, or CFG edges, and preserves memory and ABI contracts.

Eligible sites are integer arithmetic/bitwise/shift operands, integer comparisons,
select values, integer casts, stored values, and returned values. Zero, one,
all-ones, and signed extrema are supported without changing the original operation's
flags or metadata. Conditions of width one, PHIs, GEP indices, allocation sizes,
switch cases, call/intrinsic/assembly operands, required immediates, pointer,
floating-point, vector, aggregate, `undef`, and poison constants stay unchanged.
Common unsafe-function exclusions apply, including VM-marked bodies, `naked`,
`returns_twice`, `convergent`, `noduplicate`, `presplitcoroutine`, `optnone`,
thunks, and functions containing `musttail`.

Blinding replaces at most eight literal operand sites per function and 128 per
module, with two new IR instructions per site (16/function, 256/module).
Retained annotated decoders count toward those limits on repeated application;
newly emitted decoder constants are not recursively selected. These bounds do
not predict final code size or runtime cost. Keys and values remain recoverable
from the program; the pass does not provide encryption secrecy. Measure optimized
native decode retention and workload cost on each deployment target rather than
assuming an IR change guarantees either resistance to analysis or low overhead.

Function cloning requires private/internal, non-address-taken, call-free leaf
functions with at least two safe ordinary direct call sites and an eligible
proven-defined integer expression. Its small fixed-identity MBA diversification
is unchanged by either MBA mode. It keeps two live IR variants (the original
plus one copy), marks both `noinline`, and preserves their signature and ABI
attributes. Calls are split deterministically with seeded parity. The pass
clones at most four original functions per module, each with at most 128 IR
instructions, within a conservative 512-added-instruction module budget that
includes up to five instructions of rewrite growth per clone. Unsupported
constructs are skipped; a clone without positive diversification growth is
discarded. Neither backend retention of both variants nor analysis resistance
is guaranteed.

Opaque predicates use only dominating `noundef` scalar integer function parameters
of width 8, 16, 32, or 64, never inferred-defined unknown loads. Constant, `undef`,
and poison branch conditions stay unchanged. For a seeded salt, let
`z = (x XOR salt) & ((1 << (width / 2)) - 1)`. Its square fits the operand width
without unsigned overflow. Thus `r = (z * z) urem p`, for nonzero prime
`p` in `{3, 5, 7}`, cannot equal a quadratic nonresidue `k`: choose `{2}` for 3,
`{2, 3}` for 5, or `{3, 5, 6}` for 7. The guard is always true (`r != k`) or
always false (`r == k`); the original condition is used once as `condition AND
true_guard` or `condition OR false_guard`, with unflagged arithmetic.

This masks the original conditional expression, not the CFG: the existing branch,
its metadata, successors, and PHIs remain intact. No blocks, fake edges, memory
operations, globals, volatile operations, calls, traps, or `freeze` are added.
Common function exclusions still apply, as do `naked`, `returns_twice`,
`convergent`, `presplitcoroutine`, and `optnone`. The pass adds at most four guards
per function and 32 per module, each with at most six new IR instructions
(24 per function, 192 per module). Either MBA mode may further transform
the arithmetic. These are upper bounds on IR growth, not runtime overhead:
guards add arithmetic cost, their outcomes are recoverable, and optimizers may
simplify them. This does not resurrect shared-global bogus control flow or
guarantee backend retention or analysis resistance.

Control-flow flattening selects at most four functions per module, each with
4–32 reachable blocks, at most 256 instructions, at least one conditional branch
and a non-entry branch, and only `br`/`ret`/`unreachable` terminators. Loops and
PHIs are handled through LLVM register demotion, not arbitrary fragment extraction.
After critical-edge splitting, each function is limited to 64 dispatcher cases,
32 spill slots plus one `i32` state slot, and 512 added IR instructions
(2,048 per module). State is local to each invocation, never a shared global.
The pass preserves source memory effects and ABI, adds no volatile operations or
`freeze`, and skips unsafe, EH, frame, coroutine, GC, address-taken, and other
unsupported constructs intact. Dispatch and spills add runtime and memory overhead.
The switch dispatcher is recognizable and recoverable; neither native retention
nor resistance to analysis is guaranteed. Composition tests cover flattening
alone, with indirect branches, with indirect calls and MBA, and with all passes.

## Rich Header stripping

`--strip-rich-header` removes the optional MSVC Rich Header from the **final
Windows EXE or DLL copy**, after linking. It is separate from the twelve LLVM IR
passes and works with or without them:

```sh
lyra --project ./app --output ./app-clean.exe \
  --target x86_64-pc-windows-msvc --strip-rich-header
```

The Rich Header records linker/compiler product IDs, build versions and object
counts. This option zeroes only its validated encoded `DanS` record through the
`Rich` marker and key. It does not move the DOS stub, PE headers or sections,
change code/data, remove imports or alter the entry point. Rich stripping itself
preserves file size and overlays; separately selected size jitter may append padding.
An existing nonzero PE checksum is recomputed; a zero checksum stays zero.

With Rich stripping alone, valid unsigned images without a Rich Header are copied
unchanged and reported as absent, not transformed. Malformed or ambiguous Rich structures are errors, with
bounded parsing: the PE signature must lie within the first 1 MiB, with at most
64 marker/candidate attempts, 1–96 sections, and a file size at most 4 GiB−1.
Signed images
(a nonempty certificate-table directory) are refused: **strip before signing**,
since changing these bytes would invalidate Authenticode. Externally managed
catalog signatures must also be created only after stripping.

Only Windows linked outputs are accepted; non-Windows targets and `staticlib`
archives are rejected before building. Cargo's original artifact is retained;
the delivered file is staged and replaced only after validation and successful
copying. The output must not resolve to the original Cargo artifact. Import
libraries are copied as before and are not stripped.

This removes one source of build provenance. Rich absence is itself observable;
timestamps, PDB paths, imports and other fingerprints remain. It is neither
anonymization nor a guarantee against identification or detection.

## PE section-name randomization

`--randomize-section-names` changes **labels only**, after linking, in the final
native Windows EXE/DLL copy. It is not an LLVM pass or section reordering. Combine
it with Rich Header stripping in one validated, staged output transaction:

```sh
lyra --project ./app --output ./app-clean.exe \
  --target x86_64-pc-windows-msvc \
  --randomize-section-names --strip-rich-header --seed 42
```

Only exact canonical, NUL-padded `.text`, `.rdata`, `.data`, `.bss`, `.pdata`,
`.xdata`, `.rsrc`, `.reloc`, `.idata` and `.edata` labels qualify. Every eligible
eight-byte `Name` field becomes a dot plus seven lowercase ASCII letters/digits,
distinct from all original names and other generated names. TLS/CRT, custom,
unknown, case-variant, unusually padded and COFF string-table names stay intact.
No eligible sections means an explicitly reported no-op.

Section naming itself preserves count/order, RVAs, file offsets, sizes, permissions,
entry point, directories, code/data and overlays. This does not hide section
meaning: permissions and directory addresses still identify their roles. Programs
or tools that inspect their own section labels are **outside the contract**, even
if they depend on a conventional name such as `.text`.

`--seed` uses a separate `pe_section_names` domain and the **original section
table**, not output paths, linker timestamps, Rich bytes or the PE checksum.
The same seed/table gives the same names, with Rich stripping on or off.
Without a seed, choices use OS entropy; no uniqueness across builds is promised.
Already randomized names are not in the allowlist and normally remain unchanged.

The existing PE bounds, signature refusal, checksum policy and atomic publication
rules apply. Section naming additionally requires native user-mode GUI/CUI
images; system, driver and managed/CLR images are refused. Use before embedded
or catalog signing. A names-only operation neither parses nor modifies Rich
metadata. Absent Rich metadata does not prevent another selected PE operation.
Each operation reports its own results, with one checksum repair if needed.
The Cargo source and DLL import libraries are preserved.

## Bounded PE section-size jitter

`--jitter-section-sizes` appends aligned **zero padding** to at most one eligible
terminal initialized-data section in the delivered native Windows EXE/DLL.
It is post-link processing, not another LLVM pass, arbitrary insertion, section
reordering or entry-point relocation:

```sh
lyra --project ./app --output ./app-padded.exe \
  --target x86_64-pc-windows-msvc --jitter-section-sizes --seed 42
```

The section must be last both on disk and in virtual allocation order, with
its raw bytes ending exactly at EOF. Only canonical `.rdata`, `.data`, `.pdata`,
`.xdata`, `.rsrc`, `.reloc`, `.idata` and `.edata` labels qualify. Executable,
code, uninitialized, TLS/CRT and custom sections are excluded; virtual zero-fill
data is not materialized. Overlays are never moved or consumed.

Padding is a positive multiple of `FileAlignment`, limited by the existing
mapped extent, the current raw-backed **4 KiB page boundary**, and a stable cap
of `align_up(VirtualSize, FileAlignment) + 4096` raw bytes. Repeated processing
cannot exceed that cap. Normal paged image alignment is required; malformed,
overlapping or overflowing section layouts are rejected. If no eligible tail
exists, an overlay is present, or no full aligned unit fits, the result is an
explicit no-op rather than a fallback to another section.

Only the selected `SizeOfRawData`, aggregate `SizeOfInitializedData`, appended
zeros and an existing nonzero PE checksum change. Original payload bytes and
positions, section count/order/flags, RVAs, `VirtualSize`, `SizeOfImage`,
directories and entry point remain intact. No additional program instructions
are emitted. File/section-size-sensitive consumers are outside this contract.

`--seed` uses the independent `pe_section_size_jitter` domain and original section
table; the chosen amount also depends on alignment and available padding space.
The same seed/input layout repeats; without a seed, choices use OS entropy.
The small finite amount range means different seeds or builds can have the same
size. This does not guarantee defeat of size-based rules or semantic matching.

Combine with `--randomize-section-names` and `--strip-rich-header`: all plans use
the original image and share one staged publication and checksum repair. A jitter
no-op does not prevent those other operations. Signed, managed and system images
are refused; static archives and non-Windows targets are rejected before building.
Apply before embedded or catalog signing. Cargo originals and import libraries
remain untouched.

## Build and install

Use **Rust 1.100.0** and patched **LLVM/Clang 23.1.6**. Stock LLVM needs the
CodeGenPrepare fix in `patches/` to avoid a rewrite cycle with static allocas
and indirect branches. Do not disable optimization passes to work around it.

Install rustup, Python 3.12+, Git, CMake, Ninja, and a native C++ compiler and
platform SDK. Prefer an exact stock LLVM/Clang 23.1.6 optimized SDK with static
libraries and development headers; see the
[SDK prerequisites](AGENTS.md#toolchain-and-compiler-patch). Replace the prefixes
below with separate absolute directories. On macOS, first set
`export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"`.

```sh
rustup toolchain install 1.100.0 --profile minimal --component rustfmt
export RUSTUP_TOOLCHAIN=1.100.0
export LLVM_SYS_231_PREFIX="<private-prefix>"
python3 scripts/build_llvm.py --base-prefix "<stock-prefix>" --prefix "$LLVM_SYS_231_PREFIX"
export LYRA_LLVM_BIN="$LLVM_SYS_231_PREFIX/bin"
cargo build --release --locked --bins
```

On Unix, keep the stock SDK installed: unchanged files are linked.

This reuses the stock SDK and rebuilds affected code generation in `llc` and
the private static LLVM library, not the stock `clang` or `opt` executables.
Omit `--base-prefix` for a full-source build; use `--jobs N` to limit parallelism.
Use the same private prefix for LLVM libraries, headers, and tools. Keep `lyra`,
`lyra_wrapper`, and `lyra_linker` from the same build together. Install all three
with `cargo install --path . --locked`.

On Windows, use an x64 Visual Studio developer shell with the Windows SDK.
LLVM, Rust, and the C++ shim must use the static CRT; Rust also needs explicit
SDK library search paths. See [AGENTS.md](AGENTS.md#windows-build-environment)
for PowerShell setup and the CI setup tool.

On the disposable macOS CI runner, `scripts/setup_ci.py` installs LLVM and LLD
from a commit-pinned Homebrew/core snapshot, with formula API lookup and subsequent
automatic updates disabled. New Homebrew patch releases do not change the required
23.1.6 SDK. This CI setup is not a general-purpose local Homebrew installer.

## Use

```sh
target/release/lyra --project ./test_project --output ./test_obf \
  --string-enc --virtualize --function-clone --block-outline --opaque-predicates \
  --control-flow-flatten --shuffle-blocks --indirect-branch --indirect-call --mba --constant-blind --seed 42
```

To choose generated linear MBA instead, replace `--mba` with `--mba-advanced`.
Both the public CLI and internal IR entry point reject supplying both flags;
the generic all-eleven configuration keeps import obfuscation off. All-twelve
configurations additionally require explicit, fixture-specific import mappings;
never add an empty import stage to a generic profile. Import resolution runs
first, before string encryption, and constant blinding remains last.

Use `--bin <name>` for a multi-binary project, `--crate-type cdylib` for a C-ABI
shared library, and repeat `--obfuscate-crate <name>` to select dependency crates.
Explicit crate selection replaces the default selection; hyphens normalize to
underscores. `--keep-temps` retains intermediates; `--help` lists all options.

Linked `bin`, `cdylib`, and `dylib` outputs and selected `rlib` dependencies have
interception paths. `staticlib` is accepted but its archive is **not obfuscated**.
The runtime fixtures focus on executables, C-ABI shared libraries, and mixed
`cdylib`/`rlib` workspaces, not every artifact type.

`--target` defaults to the host. Target handling covers `x86_64-pc-windows-msvc`,
`x86_64-pc-windows-gnu`, `x86_64-pc-windows-gnullvm`, `x86_64-apple-darwin`,
`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, and `aarch64-unknown-linux-gnu`.
Cross-compilation needs the target's Rust standard library, linker, and SDK.
Target handling is not evidence of native runtime qualification.

## Verify

With the build environment above, choose a new absolute output directory
outside the checkout for each smoke run:

```sh
cargo test --release --locked --bins
python3 scripts/ci_smoke.py --suite full --lyra "$PWD/target/release/lyra" \
  --output "<new-absolute-output-directory>"
```

Checks compare real execution with plain references and explicit expected
results. Validate artifacts in their intended runtime before distributing them.
Native regressions retain nine-pass `all-native`/`all-native-advanced` and ten-pass
`all-ten`/`all-ten-advanced` baselines alongside `all-eleven`/`all-eleven-advanced`.
VM fixtures exercise standalone, branch/call, both MBA modes, constant blinding,
and both ten- and eleven-stage compositions at seeds 0, 1, and 42. Constant
fixtures cover standalone blinding, both MBA modes, VM, and both eleven-stage
compositions at the same seeds. A selected-library-only regression checks archive
replacement without transforming its host build dependency. The optional
`scripts/measure_passes.py` exposes these profiles for cost and coverage measurements.
Import fixtures use explicit maps for import-only, import-plus-constant-blinding,
and legacy/advanced all-twelve compositions at seeds 0, 1, and 42. They require
native loader execution, import/name inspection, error-state and ABI oracles,
failure-127 subprocesses, and provider lifetime checks. Cross-target lowering
alone is not native loader qualification. Normal Lyra use needs no Python runtime.
Rich Header checks have a focused `--suite rich-header` entrypoint. Native Windows
cases inspect genuine MSVC headers, compare every byte outside the allowed patch
locations, and execute EXE/DLL reference and stripped outputs. Other native hosts
check early CLI rejection; portable Rust tests cover PE parsing and publication.
`--suite pe-section-names` adds fixed-seed/repeat/unseeded and composed PE profiles.
The native Windows fixture checks resources, thread-local isolation, caught
unwinding, static pointers and DLL relocation away from its preferred image base.
An independent oracle permits changes only in eligible name fields, an explicitly
selected Rich record and an existing nonzero checksum. Other hosts exercise
early CLI refusal rather than claiming Windows loader qualification.
`--suite pe-section-sizes` reuses the native resource/TLS/unwind/relocation fixture
for seeded, repeated, unseeded and composed padding profiles. Its independent
oracle checks positive bounded growth, appended zeros, unchanged mapped spans and
old payload, plus exact permitted header/checksum edits. No-op padding is not
counted as native transformed coverage.
`--suite switches` checks sparse/narrow/wide selectors, default and duplicate
edges, PHIs, loops, volatile memory and selector evaluation counts after full
LLVM O2 optimization. It includes both MBA modes, constant blinding, all-eleven
compositions and flattening-generated dispatchers at seeds 0, 1 and 42.
Optional `--switch-cost-runs 3` records repeated CPU-time samples for a bounded
sixteen-case call loop, plus executable sizes; these are workload-specific costs.
Check that timed functions and literal sites were actually selected; module-level
coverage alone cannot establish the overhead on a workload.
See [AGENTS.md](AGENTS.md) for startup checks and maintenance,
[CONTRIBUTING.md](CONTRIBUTING.md) for contribution rules, and
[ROADMAP.md](ROADMAP.md) for remaining work.

## License

[GPL-3.0-or-later](LICENSE), with a [generated-output exception](LICENSE-EXCEPTION.md)
allowing independent processed programs, including inserted runtime support, to
retain their own licenses. The exception does not exempt Lyra or its modifications.
