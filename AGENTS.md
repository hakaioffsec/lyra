# Maintainer guide

## Project goal

Lyra aims to provide state-of-the-art obfuscation passes that significantly harden
programs against LLM-led analysis while preserving practical performance.

- Prioritize demonstrated resistance-to-cost improvements, not pass count,
  novelty, changed hashes or larger disassembly.
- Evaluate resistance on representative, held-out analysis tasks with recorded
  models, tools and analysis budgets. Do not infer resistance from IR complexity,
  native retention or a single model/tool failure.
- Measure runtime, startup, build time, memory and code/data size against plain
  and no-pass controls, for individual passes and compositions. Keep costs bounded
  and justify them with demonstrated benefits on the intended workloads.
- Correctness, ABI, lifetime and startup-safety contracts remain non-negotiable.
  State unsupported cases and evidence limits; do not promise universal resistance,
  secrecy or negligible overhead.

## Project map

- `src/main.rs`: public mode dispatch and Cargo orchestration.
- `src/doctor.rs`: `lyra doctor` environment, sibling-binary, schema-4 SDK receipt, full-LTO LLD, `include/lyra.h` discovery, and Rust toolchain diagnostics.
- `src/inspect.rs`: `lyra inspect` IR, single-TU Clang, project-wide Cargo (`--project`), and `compile_commands.json` (`--compile-commands`) linkage-name, loop/EH/VM eligibility, cost/skip-reason inspection, and unified validated starter v2 profile generation.
- `src/compile_commands.rs`: `lyra compile-commands` bounded parallel multi-TU `compile_commands.json` replay driver (`--output-dir` / `--in-place`, `--filter`, `--jobs`, `--dry-run`, `--json`) routing C/C++ entries through `lyra cc`.
- `src/ir.rs`: shared pass options/pipeline and verified public textual-IR processing.
- `src/annotations.rs`, `src/annotations.cpp`, `crates/lyra-macros/`, `include/lyra.h`: zero-trace source-level function, `impl`-block, and inline-`mod` annotation extraction/scrubbing, zero-dependency `MIT OR Apache-2.0` Rust proc-macro crate (`#[lyra::vm]`, `#[lyra::obfuscate(...)]`, `#[lyra::no_obfuscate]`, `#[lyra::string_stack]`, `#[lyra::array_encode]`, pass shorthands), C/C++ `lyra.h` macros, forced VM prioritization, and `--strict-annotations`.
- `src/profile.rs`, `src/selection.rs`, `src/argument_codec.rs`: bounded pass profiles, temporary function/data exclusions and lossless internal option transport.
- `src/clang.rs`: pinned Clang compiler/linker launcher and backend-option translation.
- `src/workdir.rs`: private, owned staging directories for IR and compiler outputs.
- `src/bin/lyra_wrapper.rs`: target-crate interception, fail-closed LTO/CGU validation, cross-target `llc` lowering, and archive replacement.
- `src/bin/lyra_linker.rs`: transformation at the real linker boundary.
- `src/obfuscator/`: nineteen opt-in passes (three alternative penultimate MBA modes), eligibility helpers, seeds, and native unit tests.
- `src/obfuscator/block_outline.cpp`, `src/obfuscator/function_clone.cpp`, `src/obfuscator/function_merge.cpp`, `src/obfuscator/virtualization.cpp`, `src/obfuscator/import_obfuscation.cpp`, `src/obfuscator/array_encoding.cpp`, `src/obfuscator/gep_offset.cpp`, `src/obfuscator/indirect_global.cpp`, `build.rs`: LLVM C++ bridges; `startup_analysis.h` shares startup reachability.
- `src/import_link_options.rs`: shared visible delay-load option detection, without response-file I/O.
- `src/pe.rs`: shared bounded PE validation, Rich cleanup, section naming/size jitter and transactional output.
- `scripts/build_llvm.py`, `scripts/clang_sdk.py`, `scripts/clang_driver_regress.py`, `scripts/package_release.py`, `patches/`, `tests/llvm23_*`: private SDK preparation (with bounded Windows file-lock replace retry), compiler regressions, and release packaging (bundling `include/lyra.h`).
- `scripts/setup_ci.py`, `scripts/setup_mingw.py`, `scripts/musl_smoke.py`, `scripts/gnullvm_rust_smoke.py`, `.github/workflows/ci.yml`: native CI environments, pinned LLVM-MinGW 23.1.6 UCRT/MSVCRT providers, static Linux musl (`x86_64` and `aarch64`) and Windows `gnullvm` Rust smoke checks, and jobs.
- `scripts/ci_smoke.py`: executable, shared-library, workspace, and ABI regressions.
- `scripts/clang_smoke.py`, `tests/clang_project/`: Clang/CMake C/C++ semantic and build-system regressions.
- `scripts/dylib_smoke.py`, `tests/rust_dylib_project/`: pinned Rust-dylib producer/consumer ABI and lifetime qualification.
- `scripts/function_policy_smoke.py`, `tests/function_policy*`: native IR, Clang and Cargo selection/profile contracts.
- `scripts/check_startup_policy.py`, `tests/string_tls.c`, `tests/string_preinit.c`: startup safety.
- `tests/test_project/`, `tests/test_dll_project/`, `tests/test_workspace_project/`, `tests/test_import_project/`, `tests/test_pe_project/`: portable Cargo fixtures.
- `scripts/measure_passes.py`: optional cost/coverage measurements, not a correctness substitute.
- `scripts/eval_analysis_impact.py`, `tests/heldout_analysis/`: reproducible held-out behavioral oracle, raw-artifact/disassembly/`opt -O3` retention probes, blinded task export, and provenance-checked response grading.

## Toolchain and compiler patch

Use Rust **1.100.1**, Python **3.12+**, and the prepared LLVM **23.1.6** SDK.
Mixed LLVM versions are unsupported. `LLVM_SYS_231_PREFIX` selects
libraries and headers; `LYRA_LLVM_BIN` must be that same prefix's `bin` directory.
The outlining, VM, and import bridges must use those C++ headers and an ABI-compatible compiler.
Keep all three Lyra executables together and from the same build.

Stock LLVM 23.1.6 can cycle in CodeGenPrepare while unmerging static-alloca GEPs
across `indirectbr`. The supplied patch rejects that unprofitable case, retaining
non-static-base unmerging. Keep the reduced witness and non-static control in
`tests/llvm23_*`. Do not bypass a failure by disabling CodeGenPrepare, lowering
optimization, removing a pass, or substituting an unqualified stock toolchain.
SDK changes require compiler regressions and native Linux, macOS, and Windows
runtime checks; IR verification or a successful Rust build alone is insufficient.

Clang 23.1.6 also removes an existing `-MJ` database during `-###` planning.
The driver patch makes previews preserve existing database bytes and leave absent
outputs absent, while retaining normal replacement and multi-job append behavior.
Keep real driver checks for direct arguments, response/configuration files and
clang-cl forwarding, plus optimized native compilation controls. Version probes
must ignore user compiler settings; actual compilation retains them.

Prefer `--base-prefix` with an exact stock LLVM/Clang 23.1.6 SDK.
Use an optimized build with matching generated headers, static LLVM and Clang
archives, Clang/LLVM CMake metadata, `llvm-config`, `llvm-ar`, and `llvm-readobj`.
Install the native development dependencies required by `llvm-config` and the
exported CMake targets, including static archives where those targets require
them. User-local packages may use CMake's include/library search paths; never
substitute a shared file for a required static target. Use an ABI-compatible
native C++ compiler, CMake and Ninja.
Preparation preserves assertions, RTTI/EH and CRT configuration. Targeted builds
replace the affected static LLVMCodeGen and clangDriver objects, relink `llc` and
the genuine Clang executable, and publish its genuine aliases privately.
No compiler alias may continue pointing at the unpatched stock driver; similarly
named wrappers or different compilers are not aliases and must remain untouched.

Consumers of the CodeGenPrepare patch must link statically; Lyra does so.
Reused shared LLVM libraries remain stock, so rebuilding the Clang driver does
not establish patched Clang/opt code generation. Lower transformed IR through
the prepared `llc` or qualified static-LLVM LLD. The builder checks that patched
`llc` has no shared LLVM dependency and that Windows compiler outputs retain the
static MSVC CRT.

SDK receipt schema 4 requires both patch identities and successful
`static_alloca`, `nonstatic_control` and `clang_driver_outputs` regressions.
Hash the new preparation inputs and published compiler aliases/archive; cached
preparation rechecks hashes and reruns the native driver controls. Older receipts
must fail before compiler planning, including the full-LTO path.

Omit `--base-prefix` for a full-source build. Use `--source-archive` for a local
source archive; the builder verifies it.
Never patch a shared stock installation in place.

## Build and checks

Install rustup, Python 3.12+, Git, CMake, Ninja, and native C++/platform SDK tools.
Replace the placeholders with absolute SDK prefixes and a new absolute output
directory outside the checkout. On macOS, first set
`export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"`. From the repository root:

```sh
rustup toolchain install 1.100.1 --profile minimal --component rustfmt
export RUSTUP_TOOLCHAIN=1.100.1
export LLVM_SYS_231_PREFIX="<private-prefix>"
python3 scripts/build_llvm.py --base-prefix "<stock-prefix>" \
  --prefix "$LLVM_SYS_231_PREFIX" --jobs 4
export LYRA_LLVM_BIN="$LLVM_SYS_231_PREFIX/bin"
cargo fmt --all -- --check
python3 -m unittest discover -s scripts -p 'test_*.py'
cargo build --release --locked --bins
cargo test --release --locked --bins
python3 scripts/ci_smoke.py --suite smoke --lyra "$PWD/target/release/lyra" \
  --output "<new-absolute-output-directory>"
```

For release qualification, use `--suite full` in a fresh output directory.
Smoke covers no-pass and combined profiles; full adds individual passes and
seeds 0, 1, and 42. Run native jobs for Linux x86-64, Linux ARM64, macOS ARM64,
and Windows x86-64 MSVC. A result on one host does not qualify another target or artifact type.
Retain nine-native-pass `all-native`/`all-native-advanced` and explicit ten-pass
`all-ten`/`all-ten-advanced` baselines alongside eleven-pass Cargo and VM profiles.
The VM fixture checks four transformed functions in standalone, branch/call,
basic MBA, advanced MBA, constant-blinding, and both ten- and eleven-pass
compositions at seeds 0, 1, and 42. Constant fixtures exercise standalone, both
MBA modes, VM, and both eleven-pass compositions at those seeds. Preserve exact
transformed-site assertions and selected-library-only archive coverage while
keeping host build dependencies untransformed.
Keep generic all-eleven profiles unchanged. Import-only, import-plus-constant,
and legacy/advanced all-twelve profiles require explicit fixture mappings.
Native import checks must inspect imports and bytes, exercise ABI/unwinding,
thread error state, concurrent calls, and shared-consumer unload/provider lifetime,
and run missing-export/wrong-provider exit-127 cases in subprocesses. Preserve
the selected-rlib/unselected-executable case with target loader-library metadata
and an untouched host build dependency. Qualification needs real native Windows,
Linux, and macOS loader APIs; lowering alone is insufficient.
Preserve `report.json`, `junit.xml`, logs, and failing intermediates for diagnosis;
review retained artifacts before publishing them for paths or private inputs.

### Windows GNU C/C++ and `gnullvm` Rust qualification

On native x86-64 Windows, install pinned LLVM-MinGW 23.1.6 (`20261117`) via
`python scripts/setup_mingw.py --crt both --root "<mingw-root>"` and run
`--suite clang`, `--suite pch` and `--suite wide-strings` with
`--clang-target x86_64-pc-windows-gnu` and `--mingw-prefix "<absolute-msvcrt-prefix>"`.
Repeat with `x86_64-pc-windows-gnullvm` and a matching UCRT prefix. On native
ARM64 Windows (`windows-11-arm`), install pinned LLVM-MinGW 23.1.6 ARM64 UCRT via
`python scripts/setup_mingw.py --arch aarch64 --crt ucrt --root "<mingw-root>"`
and run those same three C/C++ suites with `--clang-target aarch64-pc-windows-gnullvm`
plus `gnullvm_rust_smoke.py --target aarch64-pc-windows-gnullvm` (verifying
`COFF-ARM64` / `IMAGE_FILE_MACHINE_ARM64` `0xAA64`, `IMAGE_FILE_DLL` on `cdylib`,
and UCRT-only imports). Both providers
must be genuine LLVM-MinGW 23.1.6 installations; the prepared Lyra SDK still
supplies Clang and patched code generation. Native Windows CI enforces all six
x86-64 C/C++ suites, three ARM64 UCRT C/C++ suites, plus Rust `x86_64-pc-windows-gnullvm`
and `aarch64-pc-windows-gnullvm` UCRT executable and `cdylib` smoke
(`python scripts/gnullvm_rust_smoke.py --lyra <lyra.exe> --mingw-prefix <ucrt-prefix> --output <new-dir>`,
verifying `COFF-x86-64` / `IMAGE_FILE_MACHINE_AMD64` or `COFF-ARM64` / `IMAGE_FILE_MACHINE_ARM64` PE headers, `IMAGE_FILE_DLL`
on `cdylib`, UCRT imports without `msvcrt.dll`/`VCRUNTIME*`, and native oracle
and `ctypes` export parity across `no-passes`, `balanced`, `balanced-vm`, and
`vm-hardened`) on every PR. Use a new absolute
output directory for each invocation. `scripts/clang_smoke.py` accepts the same
paired options.

### Linux static musl qualification

On native x86-64 or ARM64 Linux, install the host-matching musl Rust target
(`rustup target add x86_64-unknown-linux-musl` or
`rustup target add aarch64-unknown-linux-musl`) and `musl-tools`, then run:

```sh
python3 scripts/musl_smoke.py --lyra "$PWD/target/release/lyra" \
  --output "<new-absolute-musl-directory>" --require-c-musl
```

This verifies Rust (`tests/test_project` across `no-passes`, `balanced`,
`balanced-vm`, and `vm-hardened`) and C (`lyra cc --preset balanced-vm` +
`musl-gcc -static`), checking via `llvm-readobj` that every binary is an
`elf64-x86-64` (`EM_X86_64`) or `elf64-littleaarch64` (`EM_AARCH64`) static
executable with zero `PT_INTERP` or `DT_NEEDED` dependencies and executes with
identical oracle output natively. Native Linux x86-64 and Linux ARM64 CI both
enforce this suite on every PR. Static musl does not qualify dynamic Rust
`dylib`/`cdylib` or `musl` host Lyra builds.

The preflight executes a CRT parsing/sorting/formatting oracle and verifies its
AMD64 PE header and actual MSVCRT/UCRT imports. Preserve the requested target
label separately from LLVM's shared Windows GNU spelling. Run the unchanged
native and CMake PCH cases, including dependency/incremental and machine-code
assertions. GNU driver tests use GNU response quoting and delay-load syntax;
MSVC direct-linker and nested UTF-16 response cases remain MSVC-specific checks.
These options do not qualify Rust GNU selected-rlib imports, full LTO, or any
other suite. Do not use host/platform spoofing or copied test-method adapters.

### Function policy qualification

Cargo, public IR and Clang modes share exact, case-sensitive UTF-8 LLVM linkage
name selection. Empty includes mean all otherwise-eligible definitions; excludes
win. Names missing from a module are no-matches, not errors or transformations.
These are not wildcards, demangled names or a custom stable Rust attribute API.
Bound each selector list to 256 entries and names to 1–4096 UTF-8 bytes without
NUL. Preserve whitespace, quotes, Unicode, leading hyphens and long common prefixes.

Version-1 JSON profiles require `version`, `seed` and `passes`; optional arrays
are `import-map`, `include-functions`, `exclude-functions` and
`wide-string-globals`. Version-2 profiles additionally allow optional base
`preset`, optional `passes`, bounded `vm-max-functions` (`1..=16`, default `4`),
and up to 16 disjoint per-function `overrides` entries (`functions`, optional
`preset`/`passes`/`vm-max-functions`; `import-obfuscate` stays top-level).
Version-1 profiles must continue rejecting version-2-only keys. Pass names omit
the leading `--`. Limit profiles to 4 MiB and reject duplicate/unknown object
keys, pass names and invalid types.
CLI-enabled passes, selectors and mappings are additive; explicit CLI seeds and
`--vm-max-functions` win, and global exclusions win over includes and overrides.
Validate the effective configuration, including MBA/import/VM and wide-string
dependencies, before input mutation. Resolve profiles once and forward effective
arguments with the shared quoting codec,
never shell execution or whitespace splitting. Protect profile/output aliases
and profiles in Cargo cleanup directories.
Cargo cleanup-directory discovery uses authoritative Cargo metadata; that query
retains Cargo's potential lockfile/cache effects. Reject unsafe profile locations
before cleanup/build, rather than promising the query has no Cargo side effects.

Function selection only restricts eligibility; it never changes pass order, existing
budgets, ABI/effect contracts or source names. Source-authored function attributes
`lyra.no_obfuscate` remain persistent opt-outs. Policy-added attributes and
protected-global metadata of that name are temporary and must be restored on
success and failure. Protect data reached through excluded functions' constant
operands, aliases and global initializers, but do not traverse a selected callee
merely because an excluded caller invokes it.
Cloning must not redirect excluded callers, and imports with excluded callers
remain wholly unchanged. Protected constructor tables cannot be extended by
string decryption. Preserve existing source metadata and helper/VM exclusions.
This is IR selection, not a promise of unchanged final addresses or native layout.

Run `python3 scripts/ci_smoke.py --suite policy --lyra <lyra> --output <new-directory>`
with the usual prepared SDK environment. The regular smoke/full suites include
these checks. Controls must demonstrate actual unfiltered changes before claiming
that selection preserves a body or storage; selected neighbors must still change.
Keep native results, quoted-name Cargo/Clang forwarding, profile/CLI equivalence,
seed and exclusion precedence, invalid-profile sentinels, and source opt-outs.

### Wide-string qualification

`--wide-string-global NAME` and the version-1 profile's `wide-string-globals`
list explicitly identify intended wide-string storage. They require effective
`--string-enc` after profile/CLI merging. Reuse exact UTF-8 name limits: at most
256 entries, 1–4096 bytes each without NUL, with lossless quoting/forwarding.
Missing names are no-matches, not errors or transformations. Compiler-global
names may be mangled or change between builds; these are not source-name patterns.
LLVM can represent literals and ordinary integer arrays identically, so do not
infer author intent from width, terminators, contents or `.str` names.

Only explicitly selected, defined, constant, private/internal, non-COMDAT bare
`i16`/`i32` ConstantDataArray globals qualify. Require an explicit x86_64,
aarch64 or arm64 module target, little-endian DataLayout, AS0 64-bit pointers,
contiguous two/four-byte element allocation and matching array allocation.
Missing, big-endian, padded or unsupported layouts remain unchanged. Existing
function/data opt-outs, TLS, pre-constructor dependencies, protected constructor
tables and already-array-encoded globals remain excluded. Selection never
overrides those contracts or converts unsupported storage into eligible storage.

Preserve the array type, alignment, linkage, address identity and exact code-unit
bits, including embedded zeros and surrogate units. Reuse the bytewise startup
decoder with the correct byte length; never call i8-only string accessors on
wide values. This is not Unicode validation or transcoding. Bound retained wide
work cumulatively to eight globals/module, 1–256 code units/global and 4096
bytes/module; repeated application must not re-encode or evade those budgets.
Report actual successful `encrypted_wide16_arrays`, `encrypted_wide32_arrays`
and `encrypted_wide_bytes`, not names matched or unsupported skips.

The list only extends the existing string stage: legacy i8/byte-struct handling
and its empty-list seed stream stay unchanged. Wide struct fields remain outside
this subset. Rust may lower wide source data as byte aggregates already handled
by the legacy path; do not count those as newly qualified typed-wide coverage.
No additional pass or runtime secrecy guarantee is introduced.

Run `python3 scripts/ci_smoke.py --suite wide-strings --lyra <lyra> --output <new-directory>`
with the prepared SDK environment. Native checks must preserve expected code
units, pointer identity, startup/TLS behavior, unselected controls and profile/
CLI equivalence. Check optimized target-object bytes separately from reference
data embedded in the test driver. Retain standalone and composed fixed-seed
coverage without changing existing generic profiles or using dummy import maps.

### Rust dylib qualification

`dylib` carries Rust metadata and Rust ABI exports; it is not the C-ABI `cdylib`
tested by the Python shared-library probe. Use the same Rust 1.100.1 installation
for producer, consumer and dynamic standard library. The focused native oracle is:

```sh
python3 scripts/dylib_smoke.py --suite full \
  --lyra "$PWD/target/release/lyra" --output "<new-absolute-output-directory>"
```

`--llvm-bin` selects the prepared SDK; otherwise the usual LLVM environment
variables apply. `ci_smoke.py --suite dylib` runs this full focused matrix.
MSVC 17.9 can reject long paths to Rust-generated import libraries; use a short,
owned output root while retaining the fixture's paths with spaces.
The regular `smoke` and `full` suites include the corresponding dylib matrix:
smoke runs one plain build, no-pass seed 0, advanced-MBA/constant-blinding
seed 0, and `--preset balanced`, `balanced-vm`, and `vm-hardened` at seed 0
(six producer/consumer pairs); full runs one plain build plus no-pass,
constant-blinding, advanced MBA, their composition, and those three production
presets at seeds 0, 1 and 42 (twenty-two pairs). The seed-independent plain
result is shared within the run. Presets outside this matrix (for example,
`max-advanced`, `max-nonlinear`, or `--import-obfuscate`) remain unqualified
for Rust dylibs.

The consumer uses only the delivered dylib's embedded metadata and native import
library where required, never an rlib or C-ABI substitute. It checks the owning
loaded image against the delivered path, Rust enum/struct/trait and generic
metadata use, cross-boundary String/Vec allocation and drop, borrowed references,
producer-returned function-pointer calls and static identity, callbacks/reentry,
fresh-thread TLS initialization and destruction, and caught Rust panics in both
directions with destructor counts.
All three intended native targets require unwinding; abort is not a substitute.
On Windows, a consumer-side function address may name a local import stub.
Loaded-image checks therefore use the producer-returned pointer and execute both
the direct import and that pointer; they do not require thunk-address equality.
Integer-only profiles leave a floating-point witness unchanged. Target-only
interception is checked with an explicitly selected host build dependency whose
executed witness must retain exactly the plain build's machine instructions.
Reported pass counts are retained, constant-blinding counts must equal retained
decoder sites, and the executed witness must change in both IR and delivered
machine code relative to the matched no-pass build.

Consumers use process-local `LD_LIBRARY_PATH` on Linux, `DYLD_LIBRARY_PATH` on
macOS, and a local `PATH` prefix on Windows, plus explicit POSIX rpaths.
Compiler tools retain their SDK dependency paths; loader-injection variables
are removed. No global runtime installation or loader fallback is performed.
Keep reports, command logs, search-path records, disassembly and compiler
intermediates on failure. Qualification is native Linux x86-64, macOS ARM64 and
Windows x86-64 MSVC independently; one host's result is not evidence for another,
cross-version Rust ABI, arbitrary plugins/unload, or mixed compiler builds.

### Startup qualification

Startup-policy checks additionally require Zig and Docker with Linux containers:

```sh
python3 scripts/check_startup_policy.py --lyra "$PWD/target/release/lyra" \
  --output "<new-absolute-startup-directory>"
```

These are Linux fresh-thread and pre-constructor probes, including all nine native
passes with legacy MBA (`all-nine`) and advanced MBA (`all-nine-advanced`), plus
`all-ten` and `all-ten-advanced` with virtualization, and `all-eleven` and
`all-eleven-advanced` with constant blinding, not native Windows or macOS loader
qualification. To verify retained textual IR:

```sh
"$LYRA_LLVM_BIN/opt" --non-global-value-max-name-size=-1 \
  -passes=verify -disable-output input.ll
```

## Windows build environment

Use the [LLVM 23.1.6 development archive](https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.6/clang%2Bllvm-23.1.6-x86_64-pc-windows-msvc.tar.xz),
not the compiler-only installer. Preparation builds the missing static dependencies
and repairs `llvm-config` metadata without a full LLVM build.

Use an x64 Visual Studio developer PowerShell with native build tools and the
Windows SDK; `LIB` must contain its real library directories. Prepare the SDK with
`python scripts/build_llvm.py --base-prefix "<stock-prefix>" --prefix "<private-prefix>"`.
Before Cargo commands:

```powershell
$env:RUSTUP_TOOLCHAIN = "1.100.1"
$env:LLVM_SYS_231_PREFIX = "<private-prefix>"
$env:LYRA_LLVM_BIN = "$env:LLVM_SYS_231_PREFIX\bin"
$flags = @("-C", "target-feature=+crt-static", "-Lnative=$env:LLVM_SYS_231_PREFIX\lib")
$flags += ($env:LIB -split ";" | Where-Object { $_ } | ForEach-Object { "-Lnative=$_" })
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f
```

LLVM, Rust, and the outlining shim must agree on the static MSVC CRT (`/MT`).
Explicit native search paths let llvm-sys find SDK import libraries; encoded
flags preserve spaces. Use `python`, `.exe` paths, and PowerShell path syntax for
the checks above. `scripts/setup_ci.py` configures the corresponding GitHub runner
environment; it is not a general local installer.

## Invariants

- Public `ir` and `cc` modes share the same pass-option validation and fixed
  pipeline as Cargo. Reject invalid mappings/MBA conflicts before input mutation;
  verify IR before and after transformation. New frontends preserve debug metadata
  unless `--strip-debug`; Cargo's internal path retains its existing stripping.
  Use private owned staging, reject source/output aliases and preserve outputs on
  failure. Never execute compiler arguments through a shell.
- The Clang launcher requires the prepared LLVM 23.1.6 SDK and uses its resolved
  `-###` job plan. Transform only supported single-TU C/C++ object compilation:
  original frontend flags to textual IR, shared passes, patched llc to an object.
  Preserve target/CPU/features, relocation/code model, optimization, ABI, debug,
  section options, dependency output targets and original linker/runtime selection.
  Never substitute stock Clang code generation for the patched backend.
  Queries/preprocessing/link-only actions do not claim transformed coverage.
  Reject unsupported multi-source/compile-and-link, ThinLTO, fat/embedded-bitcode,
  offload, implicit modules, header units and PCH/full-LTO module mixtures rather
  than ignore their semantics.
- Explicit C/C++ full LTO serializes verified pre-link IR through the unchanged
  pipeline, without eager native code generation or another optimization pass.
  Preserve debug, target/ABI contracts and dependency targets. Native object and
  public textual-IR behavior remain unchanged; Cargo overrides `[profile.release]`
  `lto` (`thin`/`fat`) and `codegen-units` via `CARGO_PROFILE_RELEASE_LTO=off` /
  `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1` and fails closed inside `lyra_wrapper`
  on explicit `RUSTFLAGS` `-C lto` (non-`off`), `-C linker-plugin-lto`, or
  `-C codegen-units != 1`.
- Full-LTO SDKs require `scripts/build_llvm.py --with-lld` in fresh owned paths.
  Build genuine LLD from the same pinned source and patched static LLVMCodeGen,
  preserve assertions/RTTI/native compiler ABI and static MSVC CRT, and verify no
  shared LLVM dependency. Stock-symlinked CMake metadata can resolve the stock
  prefix through REALPATH and override static-link flags: make owned metadata
  private before changing it, never write through an SDK symlink.
  Retain archive/link-map/dependency evidence, receipt output hashes, existing
  compiler regressions and the independent two-TU native LTO prerequisite.
- Windows source-built bases with zlib/zstd/libxml2 all disabled retain their
  existing native llvm-config and system-library set; do not force those features
  on through the stock dependency repair. Reject inconsistent or mixed dependency
  configurations before claiming an output directory. Extract only targeted
  compiler/LLD inputs when no configure-only dependency repair is required.
- `--full-lto-link` is a link-only validation guard, not a request to enable LTO.
  Require the selected real SDK-owned LLD flavor and matching receipt/digest;
  never substitute the original linker. GNU-style MinGW uses `ld.lld.exe`, not
  MSVC argument syntax. Require explicit Windows linker paths. Reject unresolved
  linker response indirection; preserve compiler responses and expand direct
  MSVC responses once. Bitcode magic does not identify ThinLTO, and hidden
  archives/scripts or future external links cannot be certified by inspection.
  Qualified archive/manual workflows use the explicit guard and full-LTO inputs.
  Select the LLD driver flavor explicitly with `-fuse-ld=lld`; MSVC Clang does
  not treat `--ld-path` alone as LTO flavor selection. Its absolute planned
  `lld-link` name may omit `.exe`: resolve only that same explicit executable,
  reject ambiguous suffix-free files, and never guess through PATH.
- x86 macOS full-LTO executables exchanging C++ types/exceptions across dylibs
  use an explicitly requested `-Wl,-export_dynamic` link workflow. Without it,
  RTTI internalization can break exception matching even in plain references.
  This exports additional globals: never insert the flag in Lyra automatically.
  Keep the original failure evidence separate from the qualified explicit recipe.
  `ci_smoke.py --suite lto --lto-export-dynamic` requests that recipe in the native
  harness and records it; it is restricted to Mach-O and changes only executable
  link commands. Plain and transformed references must use the same recipe.
- Run `scripts/ci_smoke.py --suite lto` with the LLD-enabled SDK separately from
  ordinary smoke/full qualification. Preserve plain/no-pass references, seeds
  0/1/42, actual archive and shared-library calls, C++ ABI/RTTI/unwinding,
  constructor/TLS behavior, cross-TU identity, reached effects, PCH consumption,
  compiler response/option precedence and output-preservation failures.
  Record positive source sites and native disassembly separately: later LTO can
  recover or remove transformations, so neither a successful link nor pre-link
  coverage establishes native retention or analysis resistance.
- Ordinary single-job C/C++ header PCH creation uses the original pinned cc1
  `-emit-pch` action and a private staged primary output, not LLVM passes or stock
  object code generation. PCH contents remain unobfuscated compiler AST data.
  Consuming one regular-file `-include-pch` input preserves the original frontend
  arguments and follows the verified IR/pass/patched-llc object pipeline.
  Keep compiler target/language/ABI/debug/include/macro settings authoritative;
  let Clang validate the PCH rather than bypassing stale or incompatible inputs.
  Reject chained generation, multiple resolved PCH inputs, PTH, mixed PCH/module
  jobs, PCH codegen/debug sidecars, through-header/hdrstop modes and disabled
  cache validation. Do not claim support by dropping their flags.
- Protect primary source, explicit PCH input and profile against primary,
  dependency and diagnostic output aliases; reject colliding side outputs too.
  Retain original dependency targets and debug/source identities. Preserve inputs
  and existing primary outputs on failure; compiler diagnostics/dependencies keep
  their original frontend behavior. PCH generation is not transformed coverage.
  Qualify actual C/C++ consuming code, cross-TU identity, constructors, TLS,
  exceptions/RAII, spaced paths, unchanged builds and header-triggered PCH/consumer
  rebuilds with `scripts/ci_smoke.py --suite pch`. The dedicated native and CMake
  fixtures in `tests/pch_native/` and `tests/pch_cmake_project/` also run in smoke/full.
- Explicit two-phase C++20 named interfaces and interface partitions use the
  original single-job `-emit-module-interface` action with a staged primary PCM.
  These caches remain unobfuscated AST data. Validated PCM object inputs and
  C++ consumers with named `-fmodule-file=NAME=PCM` bindings follow the same
  verified IR/pass/patched-llc pipeline; do not add a module-specific pass order.
  Validate cache kind/name through the prepared compiler, including explicit
  dependency bindings and a successful query exit, not extensions or guessed
  magic. Match the complete known filename header before interpreting metadata;
  filenames must not inject a fake primary-module record. Primary indices vary.
  Preserve effective binding precedence. Protect explicit PCM inputs and profiles
  against primary/dependency/diagnostic output aliases. Keep Clang's cache
  compatibility checks authoritative. Reject implicit/prebuilt-directory discovery,
  header units, implementation-partition caches, non-raw containers, PCH mixtures
  and combined object/BMI output rather than silently narrowing them.
  Qualify actual initialization order, cross-TU identity, ABI/EH/RAII/RTTI, TLS,
  native transformations and failure preservation with `--suite modules`.
  On MSVC targets, Clang 23.1.6 emits ordinary `.CRT$XCU` entries without
  cross-module initializer calls, so module interface objects remain linked in
  dependency order there while Itanium ABI targets verify consumer-first order.
  Its native and explicit two-phase CMake/Ninja fixtures also run in smoke/full;
  unchanged builds must do no work and changed interfaces must rebuild dependents.
  This does not qualify CMake automatic scanning or `FILE_SET` workflows.
- Clang's driver can open serialized diagnostics even during `-###`. Keep that
  planning output private, restore requested cc1 diagnostic destinations before
  alias checks, and preserve actual frontend diagnostic serialization. Use the
  pinned LLVM response tokenizer and Clang static option table (`clangOptions`),
  not a guessed option parser. Preserve GNU/Windows response grammar, clang-cl
  EOL markers, initial driver mode and CL/_CL_ ordering; do not parse configuration
  files speculatively. Reject `CCC_OVERRIDE_OPTIONS` and CL/_CL_ tokens beginning
  `@`, whose late injection cannot be faithfully re-expanded by private response
  transport. Serialized diagnostics require a file, not stdout. Native alias
  regressions must include response/config inputs and prove source/profile/PCH
  files survive planning, not only failures after the compiler is launched.
- C/C++ import obfuscation requires PIC on POSIX and the original anchored-binding
  contract. The link launcher adds only the selected target's loader library and
  rejects visible delay-load options. Compiler-only use cannot infer a future
  external link: manual consumers must supply required libraries and obey the
  unsupported-linkage contract. CMake import users configure both compile and link
  launchers. PE post-link options remain outside compiler/IR argument forwarding.
- Preserve coalesced definitions and cross-TU identity. Common function passes
  skip COMDAT, weak/linkonce and available-externally bodies; cloning/import
  processing must not mutate those bodies indirectly through call sites.
  String encryption accepts only private/internal non-COMDAT storage. Never
  internalize or clear COMDAT on exported/coalesced strings to gain eligibility.
  Qualify C++ exception/RAII, RTTI, virtual/member calls, constructors, fresh-thread
  TLS, inline-variable/template identity, shared-library ABI and CMake depfile/
  incremental rebuild behavior with real native code.
- Pass order is import obfuscation, array encoding, string encryption, virtualization,
  function cloning, selective function merging, outlining, opaque predicates,
  control-flow flattening, block shuffle, indirect branch, indirect global access,
  indirect call, GEP-offset obfuscation, MBA, then constant blinding. All sixteen are opt-in.
  `--mba`, `--mba-advanced`, and `--mba-nonlinear` are mutually exclusive modes of one
  penultimate stage. Validate import mappings and flag dependencies, and reject
  MBA conflicts, before loading or mutating IR. Ordering changes need composition tests.
- Array encoding runs before string encryption and VM selection. Accept only
  private/internal, constant, non-TLS AS0 arrays of defined i8/i16/i32/i64 values,
  nested at most four levels, or a single-array-field wrapper without padding.
  Require explicit x86_64/aarch64/arm64 triples and DataLayout with 32/64-bit
  pointer storage/index widths. Reject sectioned/coalesced/imported/externally
  initialized storage, relocations, undef/poison, padding and runtime globals.
- Plan each array's entire pointer-use graph before mutation. Follow ordinary
  scalar GEP/bitcast derivations; accept ordinary scalar integer loads and
  supported memcpy sources only. Escapes, aliases, pointer PHIs/selects, unknown
  readers, volatile/atomic/vector loads and value-dependent load metadata such
  as range exclude the whole array. Preserve alignment, valid memory metadata,
  debug information, original address computations and their flags.
  Exclude startup/shutdown/loader dependencies and `lyra.no_arrays` boundaries;
  cross-module early definitions need preserved boundaries. Nonempty module or
  instruction assembly rejects encoding because hidden symbol uses cannot be
  enumerated. Empty assembly with an escaping array pointer is still unsupported.
- XOR every stored byte with one seeded nonzero byte key per array; scalar
  ciphertext loads feed the shared pure tied-register barrier, then XOR with
  the repeated-byte mask. Keep storage immutable, without startup decryption,
  plaintext caches, extra buffers, helpers, constructors, CFG changes or freeze.
  The barrier retains the existing memory(none), nounwind, willreturn contract.
  Scalar decoding adds two net instructions/read. Keys/data remain recoverable.
- Support nonvolatile `llvm.memcpy`/`llvm.memcpy.inline` with constant lengths
  at most 64 bytes, proven in-bounds constant source subranges and defined AS0
  destinations. Decode source chunks of 8/4/2/1 bytes and store directly to the
  original destination; never read the destination or add another copy/buffer.
  Preserve alignment/effects; reject unsupported metadata and operand bundles.
  Zero-length copies add no accesses and do not alone qualify an array.
- Bound work cumulatively to eight arrays/module, 4096 bytes/array and 16384
  bytes/module, 32 scalar loads/four copies per array and 128 loads/16 copies per
  module. Charge at most six instructions/copy chunk minus the removed call,
  with 256 net added instructions/function and 2048/module; a 63-byte copy needs
  ten chunks. Versioned metadata retains conservative charges through reparsing.
  Mark encoded globals/operations `lyra.array_encode`, skip repeat encoding, and
  keep string encryption and constant blinding from reselecting encoded storage
  or decoder literals. These globals are internal encoded IR, not a new API for
  adding raw plaintext-pointer uses after transformation.
- Use seed domain `array_encoding`, coverage pass `array-encode`, unit `globals`;
  count only successful whole-array changes and actual scalar loads/copies.
  Preserve existing profiles and add array-specific Cargo features so historical
  selected-library counts and host-build-dependency exclusions remain unchanged.
  Qualify optimized native scalar/copy decoding, concurrent readers, ABI and
  actual encoded payloads at seeds 0/1/42. Retain mapped all-fourteen baselines;
  add explicit non-import all-fourteen-array and mapped all-fifteen compositions.
  Array readers containing decoder assembly remain outside the VM subset;
  qualify coexistence with separate VM witnesses. Measure runtime/code/data
  costs separately; encoded IR alone does not establish native retention.
- Import obfuscation requires `--import-obfuscate` plus repeated
  `--import-map SYMBOL=ANCHOR`, with shared public/internal validation of at most
  64 mappings, ASCII C identifiers of 1–128 bytes, unique targets, no self anchors,
  and no selected target used as an anchor. Internal flags accept both value
  syntaxes; whitespace-safe forwarding must retain every mapping. Missing imports
  in a module are accounted skips, not errors or transformations.
- Import resolution binds each ordinary C call to the already-loaded image
  containing its separate, unhidden normal imported anchor. Never load an absent
  provider, guess DLL paths, fallback, or pin handles. Balance POSIX
  `RTLD_NOLOAD` handles and leave Windows reference counts unchanged. Verify the
  resolved pointer belongs to that image. Restrict to ordinary default-version
  exports; interposition, symbol versions, IFUNCs, weak/ordinal/delay-load imports,
  and cross-image forwarding/reexports are unsupported. Failure exits 127 with
  no in-process recovery, deliberately changing binding/failure timing.
  Cache only the successfully verified function pointer in a private, aligned
  atomic slot owned by the consumer module: acquire reads, release publication
  after handle cleanup/error restoration. Concurrent cold lookups may resolve
  independently; each must balance its own handles. No lock, spin-wait, cached
  module handle or constructor. The static anchor owns provider lifetime, and
  unloading the consumer discards the cache. Bound cache payload to 64 bytes/module.
- Preserve original call/return/parameter ABI, evaluation order, metadata, and
  ordinary unwinding. Save/restore `errno` or `LastError` before calling the real
  target; `dlerror` state may change. Exclude entire imports with unsupported uses
  or restrictive effect contracts in callers and their reachable in-module
  ancestors; never strip ABI/effect attributes to gain eligibility. Unknown
  external callers must satisfy the same runtime-effects contract.
- Exclude transitive startup/shutdown dependencies, loader entries, marked early
  sections, and `lyra.no_imports` functions. Cross-module early/signal entries
  need preserved exclusion boundaries; loader-lock, async-signal, custom-loader,
  and lock-order-sensitive contexts are unsupported. POSIX import code requires
  PIC IR and actual PIC lowering. Reject explicit non-PIC selected target options
  and visible Windows delay-load switches before transformation. Expand linker
  response files once, then validate before the codegen callback; do not override
  explicit flags or parse hidden configuration speculatively.
- Bound import work cumulatively to eight resolvers and 32 rewritten calls per
  module, 1,024 instructions per resolver and 8,224 added instructions/module.
  Generated helpers use `lyra.runtime` and stay out of subsequent passes, without
  excluding ordinary consumer functions. Count only whole-import successful
  rewrites; skip unsupported imports intact. First-binding loader work is costly;
  measure cached-call overhead separately. Names and cached targets remain
  recoverable, with anchors/APIs discoverable.
  Verify optimized native name removal and measure cost rather than inferring
  either from IR. Add `dl`/`System`/`kernel32` only to selected target rustc
  invocations, including rlib native-library metadata; never host build dependencies.
- Virtualization emits instruction bytecode with seeded opcodes and register
  indices, not one native handler per source block. Keep an interpreter loop in
  the original function, preserving symbol/signature/linkage/calling convention
  and ABI attributes without a wrapper call. Use private immutable bytecode and
  typed per-invocation registers, including native AS0 pointer slots; never
  integer-encode pointer provenance. Preserve GEP semantics, memory alignment,
  source volatility and atomic ordering/sync scope, and ordinary direct/indirect
  native call types and ABI attributes. Preserve supported `byval`/`sret` without
  extra invocation copies and normal unwinding, recursion, and callback reentry.
  Execute source operations only on reached paths; use parallel PHI edge copies.
- VM eligibility is bounded scalar integers of 1–64 bits, ordinary AS0 pointers,
  void returns, integer operations/casts/selects, GEP/load/store, ordinary calls,
  the scalar bit intrinsics below, branches/bounded switches/PHIs/returns, and
  entry static allocas. Reject floating/vector/aggregate operations, varargs,
  EH/invoke, all other LLVM intrinsics, frame/coroutine/GC contracts,
  blockaddress, inline asm, operand bundles, musttail, TLS-dependent or undef/poison
  constants, dynamic/non-entry allocas, unsafe calling conventions and special
  stack ABI attributes. Keep unsafe function attributes excluded. Do not add
  freeze, shared mutable state, volatile VM storage, or an external runtime.
- VM scalar integer intrinsics are direct scalar `llvm.bswap` (i16/i32/i48/i64),
  `llvm.bitreverse`, `llvm.ctpop`, `llvm.fshl`, `llvm.fshr`, `llvm.smin`,
  `llvm.smax`, `llvm.umin`, `llvm.umax` and `llvm.abs` (i1–i64) calls only.
  `llvm.abs` additionally requires an immediate `i1` `is_int_min_poison` constant
  as operand 1, kept fixed in the handler contract alongside the direct callee so
  `i1 false` and `i1 true` never share a handler or waste VM register slots.
  Preserve exact input/result widths and ordinary source poison/defined behavior.
  Keep all value-operand, metadata, calling-convention and unsafe-call checks;
  vectors, other intrinsics and unsupported calls reject the whole function.
  Retain the intrinsic callee as a fixed direct operand in a shared exact
  operation/type handler, never a VM pointer register or indirect intrinsic call.
  Do not relax constant safety generally or alter legacy GEP register allocation.
  These calls remain fusion boundaries; existing arithmetic/compare pairs may
  still fuse around them. Keep record/register/growth budgets and legacy seed
  streams unchanged when the new intrinsics are absent.
  Coverage reports `bswap_calls`, `bitreverse_calls`, `ctpop_calls`,
  `funnel_shift_calls`, `minmax_calls` and `abs_calls` for successful original
  call sites only, not generated handlers or rejected plans. Qualify both
  `--suite vm-bit-intrinsics` and `--suite vm-scalar-intrinsics` with independent
  optimized native oracles, odd-width wrappers, reached-only effects, seeds 0/1/42,
  super-instructions and handler diversification. Measure native cost separately;
  broader source coverage is not evidence of greater analysis resistance.
- VM switches accept 1–64-bit integer selectors and at most 16 explicit cases.
  Emit comparison/transition bytecode records with one shared handler per exact
  selector type, never a native handler per case or source block. Store case bits
  in bounded record immediates, not a dense range table or extra constant registers.
  Preserve default/case selection, duplicate edges, single source evaluation and
  reached-only parallel PHI copies, including integer/pointer cycles. Default-only
  switches use an ordinary jump. Keep all existing register/record/growth budgets;
  the ordinary 12-operand bound is not a switch-case bound. Over-limit switches
  reject the whole function with `switch_case_budget`, without temporary artifacts.
  Coverage adds actual successful-source `switches` and `switch_cases` counts.
  Keep dedicated optimized native switch fixtures at seeds 0/1/42 alongside the
  unchanged original VM fixture. Preserve all-ten/all-eleven profiles and later
  indirect-branch exclusions for newly VM-marked source functions.
- `--vm-superinstructions` is an optional modifier requiring `--virtualize`, not
  another stage. Reject the dependency violation before input access/mutation.
  Keep ordinary VM output and seed consumption unchanged with the modifier off.
  Fuse only immediately adjacent, nonoverlapping source pairs in one block:
  same-width i1–i64 add/sub/mul/and/or/xor chains, or integer icmp followed by
  its conditional branch. The producer has exactly one use in the consumer.
  Support either binary operand position; do not fuse shifts/division, casts,
  pointer comparisons, memory/calls, PHIs, nonadjacent or cross-block operations.
- Clone both source operations without algebraic rewriting, preserving flags,
  predicates and supported metadata, including conditional branch metadata.
  Branch fusion accepts only debug locations, well-formed branch weights and
  unpredictable hints; CFG-specific or unknown branch metadata stays unfused.
  Keep the intermediate as a handler-local SSA value, without a VM register
  store/reload. No speculation, extra source evaluation, freeze, pointer encoding
  or shared state. Emit one record per pair; rebuild block PCs and edge targets
  while retaining reached-only parallel PHI copies and duplicate switch edges.
  Validate every original instruction even when its record is fused away.
- Select in deterministic source order, at most 16 fused records and eight shared
  fused handler shapes/function (64/32 per module under the existing four-function
  bound). Sharing requires exact types, operations, flags, metadata and forwarding
  position. Never emit a native handler per source site. Leave remaining operations
  as ordinary records at the fusion caps; keep all register/record/growth budgets
  and transactional rejection. Do not allocate eliminated intermediate registers.
- Coverage remains `virtualize`/`functions`, with successful `superinstructions`,
  `superinstruction_handlers`, and `unfused_bytecode_records`. The last is conceptual:
  actual records plus selected pairs, not dynamic dispatch counts or an extra
  allocation. Bound actual bytecode, not this hypothetical unfused size. Keep
  historical profiles unchanged; add explicit modifier profiles at seeds 0/1/42.
  Compare plain, unfused VM and fused VM on the same executed timed function,
  checking optimized interpreter/handler retention, runtime and code/data size.
  Preserve ABI, recursion/reentry, ordinary unwinding, volatile/atomic effects,
  untaken-path safety and integer/pointer PHI cycles. Record reduction alone
  does not establish speedup, low overhead or improved analysis resistance.
- `--vm-handler-diversify` is an optional modifier requiring `--virtualize`, not
  another stage. Reject the dependency violation before input access/mutation.
  Keep ordinary VM output and seed consumption unchanged with the modifier off.
  Synthesize seeded two-variable linear MBA expressions (matching advanced MBA's
  truth-table residual method, modular modulo `2^width`) for eligible `add`/`sub`/
  `xor`/`and`/`or` handlers of width i2–i64 whose source operands are conservatively
  proven defined via the same `noundef` SSA worklist as MBA. Exclude `i1`,
  non-debug metadata and unproven operands; never allow unproven sites to share a
  diversified handler, and add no `freeze`, volatile operations, globals, or wrap
  flags on synthesized intermediates.
- Split repeated eligible `Kind::Operation` shapes across at most two distinct
  diversified handler variants (distinct opcodes and distinct normalized coefficient
  vectors), balancing sites across them. Compose with `--vm-superinstructions` on
  proven-defined `SuperBinary` steps while preserving forwarding order and budget
  caps. Cap diversification at eight diversified binary operations per function
  (at most 32 per module under the four-function cap), falling back to ordinary
  undiversified handlers beyond the cap and keeping all existing VM register,
  bytecode, and 4,096/16,384 instruction-growth budgets and transactional rejection.
  Coverage remains `virtualize`/`functions`, adding `diversified_handlers`,
  `diversified_variants`, and `diversified_sites`. Qualify `--suite vm-handler-diversify`
  with independent optimized native IR and C producer oracles at seeds 0/1/42 and
  measure runtime/code-size tradeoffs and actual optimized retention separately;
  linear MBA handlers remain recoverable by algebraic simplifiers.
- Virtualize at most four functions/module, each with 4–128 original instructions
  and at most 32 reachable blocks, 256 typed register slots including constants
  and scratch, 512 records of 16 i32 words (32 KiB/function, 128 KiB/module), and
  4,096 net new IR instructions (16,384/module). Allow at most 12 ordinary operands
  per record. Plan and verify transactionally: rejected or over-budget functions
  stay intact and temporary artifacts are removed. Mark successful functions
  `lyra.vm` and `noinline`, remove conflicting `alwaysinline`, and skip them in
  later passes and repeated virtualization. Use seed domain `virtualization`,
  coverage pass `virtualize`, and unit `functions`; count only actual changes.
  Dispatch, decoding, and register storage have runtime/stack/code/data costs.
  Bytecode is recoverable; native retention and analysis resistance are not
  guaranteed. Native memory and calls retain authority: this is not a sandbox.
- Selective function merging (`--function-merge`) runs after function cloning and
  before outlining. It combines groups of 2–4 private/internal, non-address-taken
  functions sharing an exact calling convention and supported scalar/AS0-pointer
  signature (`i32`, `i64`, `float`, `double`, AS0 `ptr`, `void` return, <=6 params,
  no ABI-modifying parameter/return attributes) behind an internal `noinline`
  dispatcher taking a seeded non-sequential `i32` selector (`switch i32`).
  Exclude startup/shutdown reachability (`startup_analysis.h`), `lyra.no_merge`,
  `.lyra_clone`, `lyra.merge`, VM/runtime bodies, COMDAT/weak/external callers,
  policy-excluded callers, EH/varargs/inline-asm/musttail/frame-intrinsics/dynamic
  allocas. Hoist static entry allocas into the merged entry block, strip conflicting
  debug metadata on the synthetic dispatcher while preserving caller debug locs,
  intersect `nounwind` conservatively, and rewrite all direct call sites (including
  self/mutual recursion) before erasing dead originals. Cap at 4 groups/module,
  2–128 instructions/member, and 1,024 cloned instructions/module. Seed domain
  `function_merge`; coverage pass `function-merge`, unit `original_functions`.
- Function cloning independently uses the unchanged small fixed-identity,
  proven-defined MBA diversification, regardless of the MBA mode: only
  private/internal, non-address-taken, call-free leaves with at least two safe
  ordinary direct calls qualify. Keep the original plus at most one clone, both
  `noinline` only after successful diversification, with calls split between them.
  Preserve signatures and ABI attributes. Limit cloning to four original functions
  per module, 128 instructions per original, and a conservative total of 512 added
  instructions including up to five instructions of rewrite growth per clone.
  Backend retention and analysis resistance are not guaranteed.
- Block outlining (`--block-outline`) selects one single-block region first
  (preserving historical single-block behavior and seed streams), and falls back
  when no single block qualifies to a bounded single-entry acyclic multi-block
  region (2–4 safe non-entry blocks, 8–64 non-PHI/non-terminator instructions,
  1–2 external exits, <=6 inputs, <=2 outputs, call/alloca/EH/cycle free) via
  LLVM CodeExtractor. Coverage retains unit `basic_blocks` (`considered ==
  transformed + skipped`) and adds `regions_outlined`, `multi_block_regions`,
  and `outlined_blocks`.
- Bounded block duplication (`--block-duplicate`) runs after outlining and before
  opaque predicates. It clones eligible reachable non-entry multi-predecessor
  merge blocks (3–48 non-PHI/non-terminator instructions, strict SSA dominance so
  values defined in the block only feed internal uses or direct successor PHIs,
  no self-loops, no alloca/EH/indirectbr/inline-asm/musttail/convergent/returns_twice),
  deterministically splits incoming predecessors across original and clone, repairs
  PHIs, marks terminators `!lyra.block_dup` for idempotency, and optionally applies
  up to two proven-defined fixed-identity MBA rewrites per copy (no `freeze`, no
  external RNG or shared state). Budgets: <=4 blocks/function, <=32 blocks/module,
  <=1,024 added IR instructions/module. Seed domain `block_duplicate`; coverage
  pass `block-duplicate`, unit `basic_blocks`.
- Opaque predicates mask only nonconstant conditional branches with `condition AND
  true_guard` or `condition OR false_guard`, using the original condition once.
  Use only dominating `noundef` scalar integer parameters of width 8/16/32/64;
  never infer definedness for unknown loads, and skip constant/undef/poison conditions.
  For seeded `mixed = x XOR salt`, half-width-mask `z` before squaring: `z*z`
  fits the operand width. Its unsigned remainder modulo nonzero prime 3/5/7
  cannot equal a quadratic nonresidue (respectively 2; 2/3; 3/5/6).
  Keep all arithmetic unflagged, the branch instruction/metadata/successors/PHIs
  intact, and add no CFG edges/blocks, memory, globals, volatile operations,
  calls, traps, or `freeze`. Retain common function exclusions and reject
  `naked`, `returns_twice`, `convergent`, `presplitcoroutine`, and `optnone`.
  Cap guards at four/function and 32/module, six new IR instructions/guard
  (24/function, 192/module); use seed domain `opaque_predicates`, coverage pass
  `opaque-predicates`, and unit `conditional_branches`. Either MBA mode
  may transform the arithmetic further. This is expression masking, not
  flattening or resurrection of shared-global BCF. Arithmetic has runtime cost;
  outcomes are recoverable and optimizers may simplify them. Keep standalone,
  opaque-branch, opaque-basic, opaque-advanced, and all-pass advanced profiles.
- Control-flow flattening selects whole functions, never arbitrary fragments:
  at most four per module, each with 4–32 reachable blocks, at most 256
  instructions, a conditional branch or nonempty switch and a non-entry transfer.
  Accept `br`/`switch`/`ret`/`unreachable` terminators; source switches use i1–i64
  selectors with at most 16 explicit cases each and eight switches/function.
  Plan every switch and critical edge before mutation, including duplicate edges.
  Equality/select chains choose destination state IDs from the original selector;
  default-only switches choose the default state. LLVM demotion preserves loops,
  pointer/integer PHIs and parallel copies. Preserve reached-only source effects.
  Bound each function to 64 dispatcher cases after critical-edge splitting,
  32 spill slots plus one per-invocation `i32` state slot, and 512 added IR
  instructions (2,048 per module). No shared state globals, new volatile
  operations, `freeze`, or ABI rewrites. Skip unsafe/EH/frame/coroutine/GC,
  address-taken, and unsupported constructs intact. Dispatch and spills add
  runtime and memory cost; switch recovery is possible and native retention
  and analysis resistance are not guaranteed. Reject explicit undef/poison switch
  selectors, attached debug records and unsupported metadata. Preserve debug
  locations; discard old edge/branch-weight hints on new dispatcher transfers.
  Mark successful functions `lyra.flatten`; repeated flattening skips them.
  Coverage reports only successful whole-function source_switches/source_switch_cases.
  Keep flatten-only, branch, both MBA modes, constants, opaque and all-native
  switch compositions at seeds 0/1/42 alongside existing branch-only coverage.
- `--flatten-keyed` is an optional modifier requiring `--control-flow-flatten`,
  not another stage. Reject `--flatten-keyed` without `--control-flow-flatten`
  before loading or mutating IR; when off, unkeyed flattening output, budgets
  and seed streams remain unchanged. Require explicit `x86_64`/`aarch64`/`arm64`
  targets (skip unsupported triples with `unsupported_target`) and reject
  `optnone`. Allocate one extra per-invocation `i32` stack key slot initialized
  through a pure empty tied-register inline-asm barrier (`=r,0`, `memory(none)`,
  `nounwind`, `willreturn`); on each flattened transfer, roll the key via
  unflagged `mul` (odd seeded multiplier) + `xor` (nonzero seeded constant),
  store `next_state XOR next_key` into the state slot, and decode in the
  dispatcher via a second pure `=r,0` barrier on the loaded encoded state
  XORed with the current key. No shared globals, volatile loads, or `freeze`.
  Bound keyed growth to 1,024 added instructions/function (4,096/module) and
  report `keyed_functions`/`keyed_transitions` in `control-flow-flatten`
  coverage. Verify actual post-`opt -O2` machine-code retention, multi-thread
  and recursive stack isolation, and runtime/size costs separately.
- `--shuffle-layout` is an optional modifier requiring `--shuffle-blocks`, not
  another stage. Reject `--shuffle-layout` without `--shuffle-blocks` before
  loading or mutating IR; when off, legacy block-shuffling behavior and seed
  streams remain unchanged. When on, additionally permute up to 64 eligible
  defined non-COMDAT, non-sectioned, non-weak/ODR, non-startup/runtime/VM
  functions in module order (preserving constructor/COMDAT/policy ordering),
  and apply seeded Kahn topological scheduling within contiguous runs (2–64
  instructions) of strictly pure, non-trapping, non-memory, DbgRecord-free
  scalar integer/pointer SSA instructions (`add`/`sub`/`mul`/`and`/`or`/`xor`/
  `shl`/`lshr`/`ashr`/`icmp`/`select`/`zext`/`sext`/`trunc`), capped at 256
  moved instructions/function and 2,048/module. Report `functions_reordered`,
  `instructions_reordered`, and `runs_reordered` in `shuffle-blocks` coverage.
  Verify actual native symbol order and machine code instead of assuming LLVM
  or the linker retains textual IR order.
- Indirect branching additionally handles switches with 1–64-bit integer selectors
  and at most 16 explicit cases. Preserve the original successor order and edge
  multiplicity, PHIs, debug locations and supported branch weights. Skip attached
  debug records, other metadata, explicit undef/poison selectors and unsafe
  functions. Use a private immutable table and a compare/select index; never
  expand sparse numeric ranges or repeat the selector's defining operation.
  Keep the legacy br algorithm/seed stream unchanged; use `indirect_switch`.
  Bound retained marked switch rewrites to eight/function and 32/module, at most
  35 net instructions and 17 table entries/site (280/136 per function,
  1,120/544 per module). No new blocks, calls, writable state or freeze.
  Coverage unit `branch_terminators` includes br and switch, with separate switch
  metrics. Keep optimized native duplicate/default/loop PHIs, volatile memory,
  single-evaluation, both MBA modes, constant blinding and flattening compositions.
- Preserve PHIs, dominance, ABI attributes, unwind behavior, volatile/atomic
  effects, pointer semantics, and constructor ordering. Unsupported IR stays intact.
- MBA requires proven-defined scalar integer operands wider than one bit. Do not
  add floating-point rewrites or use `freeze` to broaden eligibility without proof
  and optimized native regressions. Preserve defined behavior, not poison outcomes.
- Keep legacy `--mba`'s two-round identity catalog unchanged. Advanced MBA generates
  seeded variable-coefficient linear combinations of Boolean functions by solving
  four-row truth-table residuals, equivalent modulo `2^width`. Reuse the
  existing poison/`undef` operand proof for scalar integer `add`/`sub`/`xor`/`and`/`or`;
  leave floats and unsupported inputs untouched. Add no `freeze`, volatile
  operations, or shared global state. Use the `mba_advanced` seed domain.
- Advanced MBA visits one original-candidate snapshot per function in seeded order,
  never recursively rewriting generated instructions. Bound it to eight
  replacements per function, 128 net added IR instructions per function, and
  1,024 per module, reserving 31 net instructions before each replacement
  (at most 32 new instructions replacing one). Conservative reservation may
  stop earlier. These are IR budgets, not runtime or security guarantees;
  simplifiers may recover the equations.
- Advanced coverage uses pass `mba-advanced` and unit `candidate_instructions`,
  with considered/eligible/transformed/skipped counts. Keep standalone,
  branch/call, clone, flattening, and all-pass advanced profiles alongside legacy
  profiles in native coverage and measurements; never stack both MBA modes.
- Nonlinear MBA (`--mba-nonlinear`) is a third mutually exclusive mode of the
  penultimate MBA stage using seed domain `mba_nonlinear`, coverage pass
  `mba-nonlinear` (`mode: "generated_nonlinear_poly"`, `degree2_encodes`,
  `degree3_inverses`), and unit `candidate_instructions`. It reuses the exact
  proven-defined operand proof for scalar `i8`–`i64` `add`/`sub`/`xor`/`and`/`or`
  (skipping narrower/wider widths with `unsupported_width`), splits seeded linear
  MBA into two partial sums `u` and `v`, evaluates a seeded quadratic permutation
  polynomial `P(u + v) = a2*(u+v)^2 + a1*(u+v) + a0` (`a1` odd, `a2 = c*2^ceil(w/3)`
  so `a2^3 == 0 mod 2^w`) without materializing `u + v`, and inverts with the exact
  nonzero cubic inverse `Q(z)`. Bound to eight replacements/function, at most 38 new
  instructions/site (37 net reservation), 256 net instructions/function, and 2,048/module.
  No `freeze`, poison-flag propagation, globals, or volatile operations; polynomial
  simplifiers may still recover the expression, and runtime/code-size costs require
  native measurement.
- Indirect global access uses private immutable typed-pointer tables and seeded
  register-decoded slot indices on explicit x86_64/aarch64/arm64 targets with
  explicit DataLayout, AS0 globals, 32/64-bit pointer/index widths and natural
  pointer ABI alignment. Never integer-encode data pointers. Preserve target
  initializers/linkage/storage, pointer identity, provenance and original
  memory-operation alignment/volatility/atomic ordering. Table loads are ordinary,
  not volatile: LLVM permits constant-memory reads under `memory(none)` and
  restricted memory contracts. Do not weaken function or call-site attributes.
- Select ordinary pointer operands of loads/stores/atomics/GEPs/selects/comparisons/
  returns and ordinary call arguments. Exclude PHI-edge operands, call targets,
  bundles, intrinsics, inline asm and unsafe/EH/frame/VM/runtime functions.
  Defined private/internal non-TLS, non-COMDAT data only; skip imported, aliased,
  externally initialized, explicit-section and generated-runtime globals.
  Materialize at most four scalar AS0 constant GEP/bitcast expressions at a
  selected use; preserve their flags and reject inrange, pointer-integer and
  address-space casts. Never mutate shared constant expressions.
- Exclude transitive constructor/destructor, loader-entry, early-section and
  `lyra.no_globals` dependencies, including callback/global-initializer tables.
  Share startup reachability with import analysis without changing its separate
  `lyra.no_imports` contract. Run before indirect-call obfuscation, while source
  calls remain visible; shared target tables otherwise over-approximate startup
  reachability. Cross-module early/signal or custom-loader contexts
  require preserved definition-side exclusions; unknown external reachability
  is not inferred. No new constructors, runtime calls, mutable state or freeze.
- Bound global indirection cumulatively to eight operand sites/function and
  128/module, 16 distinct source globals, 16 tables and 32 pointer entries
  (at most 256 bytes/module). Reuse retained marked table entries; include one
  null padding slot in each new shuffled table and create no empty artifacts.
  Direct operands add four IR instructions; bounded constant-expression chains
  add at most eight/site, 64/function and 1,024/module. Mark generated tables
  and instructions `lyra.indirect_global`, count marked pointer loads as sites,
  and exclude generated decoder literals from later constant blinding without
  charging its budget. Do not mark whole consumer functions or source operations.
  Use seed `indirect_global`, coverage `indirect-global`, unit `global_operand_sites`.
  Verify optimized native pointer-table retention, identity/aliasing, effects,
  startup/TLS exclusions and mapped all-fourteen compositions; measure lookup
  cost and code/data growth separately. References and targets remain recoverable.
- `--indirect-global-extended` is an optional modifier requiring
  `--indirect-global`, not another stage. Reject `--indirect-global-extended`
  without `--indirect-global` before loading or mutating IR; when off, legacy
  indirect-global selection, budgets and seed streams stay unchanged. When on,
  additionally accept: (1) defined local (`private`/`internal`) non-TLS,
  non-COMDAT, non-sectioned AS0 `GlobalAlias` chains (<=4 hops) whose aliasee
  resolves through <=4 combined constant GEP/bitcast expressions to an eligible
  `sourceGlobal` outside startup reachability (putting the underlying
  `GlobalVariable` in the pointer table and materializing the combined chain to
  preserve exact pointer identity and slot sharing across ELF/Mach-O/COFF); and
  (2) `PHINode` incoming pointer operands whose incoming block appears once in
  the PHI and terminates in `br` or `switch`, inserting the pure constant-table
  decoder/load/chain immediately before that predecessor's terminator. Keep all
  existing function/module/table/entry budgets, `memory(none)` compatibility,
  startup boundaries, and `lyra.indirect_global` markers; report `phi_sites`
  and `alias_sites` in `indirect-global` coverage JSON.
- GEP-offset obfuscation supports scalar AS0 GEP instructions with all-constant
  indices and nonzero offsets on explicit x86_64/aarch64/arm64 module triples.
  Require an explicit DataLayout and 32/64-bit pointer storage/index widths;
  allow narrower index widths without changing the pointer's other bits.
  Reject unstable/external-state pointer representations, dynamic indices,
  vector/scalable/unsized types and unsupported address spaces intact.
  LLVM DataLayout/APInt computes the byte offset, including padding, negative
  indices and index-width truncation/wrapping. Never guess field offsets or
  replace a required constant structure index with a variable.
- Rebuild as an i8 GEP from the same base pointer and decoded index-width offset.
  Preserve original inbounds/no-wrap flags, metadata/debug records, pointer
  identity/provenance, and unchanged memory-use alignment/volatile/atomic effects.
  Never round-trip pointers through integers. Constant-expression GEPs stay intact.
  Use the shared pure tied-register integer decoder; no new globals, helpers,
  constructors, memory operations, native call frames, CFG changes or freeze.
  Preserve common function exclusions and the decoder's unsafe-attribute/musttail exclusions.
- Bound GEP-offset work to eight sites/function and 128/module cumulatively on
  retained marked GEPs, exactly two net added IR instructions/site (16/function,
  256/module). Mark GEPs and decoders with `lyra.gep_offset`; repeated application
  does not re-encode them, and later constant blinding does not reselect their
  decoder literals. Its budget is independent of constant blinding. Use seed
  domain `gep_offset`, coverage pass `gep-offset`, unit `gep_instructions`.
  Verify actual optimized native decoding, pointer identities and memory effects;
  measure runtime/code-size costs separately. Keys and offsets remain recoverable.
  Retain existing nine/ten/eleven and mapped twelve-pass baselines; add explicit
  GEP compositions and mapped thirteen-pass profiles with real fixture mappings.
- `--gep-dynamic` is an opt-in modifier requiring `--gep-offset` (rejected before
  IR access otherwise). Without it, `--gep-offset` output, seed stream, budgets,
  and `dynamic_sites: 0` remain unchanged. With it, scalar AS0 GEPs with 1–2
  distinct dynamic scalar `i1`–`i64` index terms and a non-trivial layout constant
  (nonzero constant offset or stride != 1) are decomposed via LLVM `collectOffset`,
  coerced with exact `SExtOrTrunc`, multiplied by tied-register-decoded strides,
  and added to any decoded constant offset on an `i8` GEP (dropping `nuw` if the
  constant offset is signed-negative). All generated ops carry `lyra.gep_offset`
  and share the existing 8/fn, 128/module site caps; coverage adds `dynamic_sites`.
- Constant blinding uses seeded XOR encoding, a pure empty tied-register inline
  assembly barrier (`=r,0`), and XOR decoding for literal i8/i16/i32/i64 values.
  Support x86_64 and aarch64/arm64 module triples only; never guess a host target
  for missing or unsupported triples. Keep the barrier `memory(none)`, `nounwind`,
  and `willreturn`, without `returned`, side effects, clobbers, memory operations,
  globals, helpers, constructors, native call frames, CFG changes, or `freeze`.
  Preserve existing memory/ABI contracts, arithmetic flags, and metadata.
- Select only literal operands of integer arithmetic/bitwise/shifts, comparisons,
  select values, trunc/zext/sext, stores, and returns. Exclude i1, PHIs, GEPs,
  alloca sizes, switch cases, calls/intrinsics/asm, required immediates, pointers,
  floats, vectors, aggregates, undef/poison, unsafe functions, VM bodies, thunks,
  and functions containing musttail. Do not exclude independent literals merely
  because a harmless intrinsic occurs elsewhere in the function.
- Cap constant blinding at eight sites/function and 128/module, exactly two added
  IR instructions/site (16/function, 256/module). Count retained marked decoders
  toward cumulative budgets; never reselect generated decoder constants. Use seed
  domain `constant_blinding`, coverage pass `constant-blind`, unit
  `constant_operands`, and count rewritten operand sites, not functions.
  Keys and values remain recoverable. Verify real native XOR reconstruction after
  full LLVM optimization and measure target-specific runtime/code-size costs;
  neither IR budgets nor compiler barriers establish low overhead or secrecy.
- Transform only explicitly targeted rustc invocations. Host build dependencies
  must stay host code even when the same crate is selected for the deployment target.
- Preserve explicit `-C linker` selection and last-option precedence; use
  `LYRA_REAL_LINKER` only as fallback. Retain target/sysroot/deployment-floor flags.
  Pass Unix arguments directly to the driver; retain Windows response-file support.
- Emit objects directly, preserving separate function/data sections. Keep Cargo's
  `gnullvm` target selection while using LLVM's Windows GNU ABI spelling for lowering.
- Keep LTO off and one codegen unit for the main-object substitution contract.
  Mixed `cdylib`/`rlib`/`staticlib` outputs replace every emitted archive and
  linked artifact using the same generated object. Archive patching uses
  `src/archive.rs` to match the exact single-CGU member from emitted IR
  (`source_filename`), stage in a private sibling directory, regenerate the
  native symbol index (`llvm-ar rs`), verify member order/names, and publish
  atomically. `--crate-type staticlib` also requests `rustc`'s
  `--print=native-static-libs` for target-scoped staticlib builds (selected and
  unselected) so downstream native consumers receive required loader libraries.
  Qualify with `ci_smoke.py --suite staticlib` (included in `smoke` and `full`).
- `--strip-rich-header`, `--randomize-section-names` and `--jitter-section-sizes`
  are post-link PE options, not LLVM passes. Validate Windows linked-output scope before Cargo
  work; reject `staticlib` and non-Windows targets. Never forward these flags
  into IR processing or count them among the fifteen stages. Modify only the
  delivered EXE/DLL copy; retain the Cargo original and import libraries.
- Rich stripping validates one checksum-correct structure before publication.
  Bound DOS scanning/candidate work and zero only encoded DanS/padding/records
  plus the Rich/key trailer. Absent Rich is not stripped coverage; another
  selected post-link operation may still change the output. Names-only does not
  parse or alter Rich metadata. Malformed Rich fails when stripping is selected.
- Section naming changes only exact canonical padded `.text`, `.rdata`, `.data`,
  `.bss`, `.pdata`, `.xdata`, `.rsrc`, `.reloc`, `.idata`, `.edata` Name fields.
  Preserve TLS/CRT/custom/unknown/case-variant/long-table names. Generate eight
  bytes (dot + seven lowercase ASCII letters/digits), distinct from every original
  and generated name, with bounded collision handling. Report actual renamed and
  preserved counts; no eligible names is a no-op. Restrict naming to GUI/CUI
  native user-mode images, excluding system/driver/CLR images. Name-sensitive
  consumers are unsupported, including custom uses of conventional labels.
- Derive section names from explicit CLI seed, `pe_section_names` and original
  section-table bytes, not timestamps, output paths, Rich or checksum fields.
  No seed uses OS entropy. Preserve existing IR seed streams. Plan all selected PE
  operations on the original input and publish one copy, recomputing a nonzero
  checksum once only when bytes changed; preserve zero checksums and no-op bytes.
  Keep PE32/PE32+ bounds, section count/order/RVAs/flags, DOS/PE layout, imports/
  exports and entry point intact. Naming/Rich cleanup do not change file size.
- Section-size jitter selects at most one original canonical terminal initialized
  data section: `.rdata`, `.data`, `.pdata`, `.xdata`, `.rsrc`, `.reloc`, `.idata`
  or `.edata`, neither code/executable nor uninitialized, with nonzero VirtualSize
  no larger than raw size. It must be last in both nonempty raw and virtual
  allocation order, and its raw extent must end at EOF. Never move/consume overlays,
  materialize virtual zero-fill, add/reorder sections or relocate an entry point.
  No candidate, an overlay or no full padding unit means a reported no-op.
- Require paged GUI/CUI image geometry, valid power-of-two file/section alignment,
  disjoint aligned raw and virtual ranges, and bounds within file/SizeOfImage.
  Append zero-filled FileAlignment units only, within the old mapped span AND
  old raw-backed 4 KiB page span, and at most 4096 bytes above
  align_up(VirtualSize, FileAlignment). The cap remains fixed on repeated runs.
  Preserve VirtualSize, SizeOfImage, all old payload bytes/offsets and directory
  pointers; update only the tail SizeOfRawData, SizeOfInitializedData, appended
  zeros and an existing nonzero checksum, plus other explicitly selected metadata.
  Reject arithmetic overflow. Use independent seed domain pe_section_size_jitter
  and original section-table bytes; bounds additionally depend on image geometry.
  Finite choices may collide across seeds; do not promise unique sizes or evasion.
  Size-sensitive consumers and signed/system/CLR images are unsupported.
- Refuse embedded certificate-table entries rather than invalidating or removing
  Authenticode. Strip before embedded or catalog signing. Stage a private sibling
  file and publish atomically, preserving permissions, source and existing output
  on failure; reject output paths resolving to the source. Test real MSVC EXE/DLL
  runtime equivalence and exact allowed byte differences, plus portable parser,
  checksum, signature, ambiguity and publication failure cases.
  Section-name and size-jitter runtime probes additionally cover resources, TLS,
  caught unwind, static pointers and forced DLL relocation, with an independent
  byte oracle. Padding profiles must prove actual positive growth and unchanged
  mapped extents rather than counting skips as transformed coverage.
- Preserve full LLVM local names, including names sharing a 1,024-byte prefix.
- String encryption excludes TLS templates, marked pre-constructor dependencies
  and dependencies of priority-zero global constructors that may precede decryption.
  Annotate each cross-module pre-constructor entry definition with
  `#[unsafe(link_section = ".text.lyra.preinit")]` and `#[inline(never)]` so its
  boundary survives. On Mach-O use
  `__TEXT,__lyra_preinit,regular,pure_instructions` for the executable section.
  Match the segment/section pair independently of its attributes, not lookalike
  names. Preserve transitive helpers/data; ordinary strings stay eligible.
  Coverage distinguishes `thread_local` and `preinit_dependency` exclusions and
  reports `initialization_policy: 1` for this policy.
  Explicit wide-array selection additionally follows the
  [wide-string contract](#wide-string-qualification); it does not weaken this policy.
  `--string-lazy` is an opt-in modifier requiring `--string-enc` (rejected before
  input access otherwise). Without it, `--string-enc` stays startup-decoded and
  unchanged. With it, eligible encrypted strings whose entire transitive use graph
  lies in non-excluded, unrestricted-memory functions decode in place on first use
  through one shared `noinline`/`nounwind`/`lyra.runtime` atomic helper (`load
  acquire == 2` fast path, `cmpxchg 0->1 acq_rel/acquire` claim, `store release 2`
  publish, 1-byte private state per string; <=32 lazy strings, <=64 lazy call sites
  per module), omitting `llvm.global_ctors` when no ctor fallback is needed. Strings
  escaping to static tables or restrictive-memory callers fall back cleanly to the
  startup constructor without stripping function attributes. Coverage adds
  `lazy_strings`, `lazy_call_sites`, and `ctor_strings`. Plaintext remains in memory
  after first decode; do not claim post-decode secrecy.
- `LYRA_AUDIT_SCRIPT`/`LYRA_AUDIT_PYTHON` is optional inspection of original inputs.
  Do not make normal standalone operation depend on an audit controller or Python.

## Test expectations

Add a portable regression for each behavior change. Execute transformed code and
compare plain references with explicit expected results; a build or IR verifier
pass is not semantic verification. Check ABI, constructor/TLS behavior, selected
archive replacement, and plaintext canaries where relevant. Floating results must
match non-NaN bits, including signed zero; compare NaNs by classification.
Exercise individual and composed passes at fixed seeds. Do not weaken assertions,
silently skip selected crates, or count unchanged functions as transformed coverage.
New eligibility needs both LLVM-semantic reasoning and optimized backend tests.
Measure final code and cost separately from claims about analysis resistance.

## Contribution workflow

Keep README user-facing and concise: installation, usage, available options,
essential limitations and links. Detailed LLVM contracts, instruction budgets,
implementation notes and test matrices belong in this guide or focused source/test
documentation, not in README.

Follow [CONTRIBUTING.md](CONTRIBUTING.md) for branch, title, review, and merge rules.
The policy job runs `python scripts/check_contribution.py` with the GitHub event
environment and a full-history checkout. It checks PR titles and every new commit
subject; push events check the pushed head commit.

After merging, inspect active PRs and worktrees before deleting merged branches.
Never remove a branch still used by an open PR or active worktree.
