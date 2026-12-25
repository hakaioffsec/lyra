# Frontends, Profiles, and Build Integration

All frontends (`lyra`, `lyra cargo`, `lyra cc`, `lyra shim`, `lyra cmake`, `lyra compile-commands`, `lyra ir`) share the same option validation, profile format, and fixed pass pipeline.

## Pass profiles and function selection

`--profile profile.json` works with Cargo (`lyra` / `lyra cargo`), `ir`, `cc`, `shim`, `cmake`, and `compile-commands`.

Version-1 profile (single pass set):

```json
{
  "version": 1,
  "seed": 42,
  "passes": ["mba-advanced", "constant-blind"],
  "include-functions": ["work"]
}
```

Version-2 layered profile (base tier plus up to 16 per-function overrides and bounded `vm-max-functions` `1..=16`):

```json
{
  "version": 2,
  "seed": 42,
  "preset": "balanced",
  "exclude-functions": ["hot_loop"],
  "overrides": [
    {
      "functions": ["verify_license", "handshake_auth"],
      "preset": "vm-hardened",
      "vm-max-functions": 6
    }
  ]
}
```

- Repeat `--include-function NAME` or `--exclude-function NAME` for exact UTF-8 LLVM linkage names (not wildcards or source-name patterns).
- Missing names are no-matches, not errors. Global exclusions take precedence over includes and version-2 overrides.
- Version-2 overrides target disjoint sets of exact function names; each override may specify `preset`, `passes`, and `vm-max-functions` (`import-obfuscate` stays top-level). Shared constant tables and strings across active layers are transformed once in canonical pipeline order.
- CLI-enabled passes and selectors add to the profile's base tier; explicit `--seed` and `--vm-max-functions` win.
- Excluded bodies and directly referenced storage remain untransformed. See [AGENTS.md](../AGENTS.md#function-policy-qualification) for exact limits.
- `--seed <u64>` repeats transformation choices for fixed inputs, not necessarily identical final binary bytes.
- `--keep-temps` retains intermediate files for inspection; review them before sharing.

## Rust (Cargo)

```sh
cargo new --bin "$HOME/src/lyra-hello"
lyra --project "$HOME/src/lyra-hello" --output "$HOME/src/lyra-hello-obf" \
  --preset balanced-vm --seed 42
"$HOME/src/lyra-hello-obf"
```

Windows PowerShell:

```powershell
cargo new --bin "$env:USERPROFILE\src\lyra-hello"
lyra --project "$env:USERPROFILE\src\lyra-hello" `
  --output "$env:USERPROFILE\src\lyra-hello-obf.exe" --preset balanced-vm --seed 42
& "$env:USERPROFILE\src\lyra-hello-obf.exe"
```

Options:
- `--bin <name>`: select a binary in a multi-binary crate.
- `--crate-type cdylib`: build a C-ABI shared library.
- `--crate-type dylib`: build a Rust-ABI shared library. Producer, consumer, and dynamic `std` must use the exact same pinned Rust toolchain (`1.101.0`). Qualified with integer-only controls and the `balanced`, `balanced-vm`, and `vm-hardened` presets (see [AGENTS.md](../AGENTS.md#rust-dylib-qualification)).
- `--crate-type staticlib`: transform selected CGU members in place and propagate `rustc`'s `native-static-libs` diagnostic.
- `--features <names>`: forward Cargo features (repeatable or comma-separated).
- `--obfuscate-crate <name>`: explicitly select target crates (replaces default application-crate selection; host build dependencies stay untouched).
- `--target <triple>`: cross-target triple (requires matching Rust `std`, linker, and SDK).
- `--toolchain <name>`: select an explicit rustup toolchain (e.g. `1.101.0`, `nightly`, `nightly-2026-12-16`, with optional leading `+`). Both pinned Rust `1.101.0` and Rust nightly toolchains backed by LLVM 23 are supported; toolchains emitting any other LLVM major version fail closed before building. Project-local `rust-toolchain.toml` files are honored automatically when `--toolchain` and `RUSTUP_TOOLCHAIN` are unset.

Cargo LTO & codegen-unit contract:
- Lyra automatically overrides `[profile.release]` `lto` (including `lto = "thin"` and `lto = "fat"`) and `codegen-units` via `CARGO_PROFILE_RELEASE_LTO=off` and `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1` so per-crate IR can be transformed cleanly without editing `Cargo.toml`.
- Explicit `RUSTFLAGS` / `.cargo/config.toml` `-C lto=...` (anything other than `off`/`no`/`false`/`n`), `-C linker-plugin-lto`, and `-C codegen-units=N` (`N != 1`) cannot be combined with per-crate native-object replacement and fail closed with an actionable diagnostic.

### Cargo pass-through (`lyra cargo`)

For workflows that need arbitrary Cargo flags (`--no-default-features`, `--all-features`, `--package`, `--workspace`, `--example`, `--profile`, `--locked`, `--offline`, or running `cargo test` / `cargo run` / `cargo bench` / `cargo rustc`):

```sh
lyra cargo --preset balanced-vm --seed 42 -- \
  build --release --no-default-features --features fast --locked
lyra cargo --preset balanced-vm --seed 42 -- \
  +nightly build --release
lyra cargo --preset balanced --obfuscate-crate my_core -- \
  test --release -- --nocapture
```

- Executes `cargo` directly (never through a shell) with `RUSTC_WRAPPER` set to `lyra_wrapper`, validated `LYRA_*` pass options, and `LTO=off` / `CODEGEN_UNITS=1` overrides (including custom `--profile <NAME>`).
- Accepts both `--toolchain <name>` and leading `+toolchain` (e.g. `-- +nightly build --release`) and validates LLVM 23 compatibility across `rustc`, `cargo metadata`, `cargo clean`, and `cargo` builds.
- Supports multi-target and test-harness builds (`--bins`, `--examples`, `--tests`, `--test NAME`, `--benches`, `--bench NAME`, `--all-targets`), intercepting `--test` harness executables alongside package libraries with collision-free `{crate}{extra}` per-compilation-unit staging.
- Automatically forwards `--target <triple>` when omitted so host build scripts and proc-macros stay untouched while target crates are transformed.
- Automatically tracks a SHA-256 build-state fingerprint (pass flags, seed, selected crates, target, profile, and `rustc` version) in `<target-dir>/.lyra-cargo-state-*.txt` and runs a targeted `cargo clean -p <selected-pkg>` when Lyra settings change (or when `--seed` is omitted), preserving dependency caches while preventing stale unobfuscated artifacts. Pass `--clean` to wipe the entire target directory explicitly (pass profiles inside Cargo cleanup directories are rejected before cleanup).
- Structured diagnostics are emitted to `stderr` via `tracing` (`LYRA_LOG` / `RUST_LOG`, `LYRA_COLOR=always|never`, `NO_COLOR`), keeping `stdout` strictly clean for `--json` and `LYRA_COVERAGE` outputs.

## C and C++ (`lyra cc`)

Compile one translation unit at a time with the prepared SDK's Clang, then link normally:

```sh
# Linux / macOS
lyra cc --preset balanced --seed 42 -- \
  "$LYRA_LLVM_BIN/clang++" -std=c++17 -O2 -c example.cpp -o example.o
"$LYRA_LLVM_BIN/clang++" example.o -o example
```

```powershell
# Windows (x64 VS developer PowerShell)
lyra cc --preset balanced --seed 42 -- `
  "$env:LYRA_LLVM_BIN\clang-cl.exe" /nologo /O2 /EHsc /c example.cpp /Foexample.obj
& "$env:LYRA_LLVM_BIN\clang-cl.exe" /nologo example.obj /Feexample.exe
```

Contract notes:
- `lyra cc` is a Clang launcher, not a GCC or MSVC `cl.exe` plugin.
- Link-only, query, and preprocessing commands pass through without claiming obfuscation.
- By default, combined compile-and-link, ThinLTO, fat objects, offloading, implicit modules, header units, and PCH/full-LTO module mixtures are rejected rather than silently weakened. Use separate `-c`/`/c` compile and link steps, or pass opt-in `--compile-and-link` when a build system or quick driver compiles 1..=N C/C++ object TUs and links them in one command (each TU still compiles through the prepared SDK's IR + patched `llc` pipeline, and outputs are published atomically when staging is safe).
- Debug metadata is retained unless `--strip-debug` is passed. C++ exceptions and RTTI remain enabled; unsafe EH/frame constructs stay outside relevant pass subsets.
- Serialized diagnostics must name files. Hidden argument rewriting via `CCC_OVERRIDE_OPTIONS` and response markers in `CL` / `_CL_` are unsupported.

## Drop-in compiler shims (`lyra shim`)

For Make, Meson, Autotools (`./configure`), Ninja, `cc-rs`, and scripts that expect a single executable path in `CC` / `CXX` / `LD`:

```sh
lyra shim --output-dir build/lyra-shims --preset balanced-vm --seed 42 \
  --compile-and-link --meson-native-file build/lyra-meson.ini \
  --env-file build/lyra-env.sh --json
. build/lyra-env.sh && make
# Or pass directly to Meson:
meson setup build-meson --native-file build/lyra-meson.ini
```

- Validates the prepared schema-4 LLVM 23.1.6 SDK receipt up front, writes a locked `.lyra-shim-profile.json`, and emits executable shims (`lyra-clang`, `lyra-clang++`, `lyra-clang-cl` on Unix; `.cmd` equivalents using `setlocal DisableDelayedExpansion` plus `lyra-lld-link.cmd` when `lld-link.exe` is present on Windows) that preserve argument boundaries without word splitting.
- Optional `--meson-native-file FILE` emits a ready-to-use Meson `[binaries]` INI file (pointing `c`/`cpp` at `lyra-clang`/`lyra-clang++` on Unix or `lyra-clang-cl.cmd` + `c_ld`/`cpp_ld` at `lyra-lld-link.cmd` on Windows, alongside prepared `llvm-ar`/`llvm-ranlib`/`llvm-strip`), and optional `--env-file FILE` writes a sourceable Make/Autotools environment file.
- Pass `--full-lto` (requires a `--with-lld` prepared SDK; mutually exclusive with `--compile-and-link`) to keep `CC`/`CXX`/`CL` shims safe for `-flto=full -c` compilation, emit dedicated `--full-lto-link` linker shims (`lyra-clang-ld`, `lyra-clang++-ld`, `lyra-lld-link.cmd`), and populate `CFLAGS`/`CXXFLAGS`/`LDFLAGS`/`AR`/`RANLIB`/`CC_LD`/`CXX_LD` in `--env-file` and `[built-in options]` in `--meson-native-file`.
- Works across separate `-c` + link-only builds, and (with `--compile-and-link`) `./configure` compiler probes and single-command compile+link invocations.

## CMake (`lyra cmake` and manual launchers)

Your `CMakeLists.txt` does not need Lyra-specific edits:

```sh
lyra cmake --source . --build build --preset balanced-vm --seed 42
# Full-LTO build using the prepared --with-lld SDK (emits bitcode TUs + prepared LLD link):
lyra cmake --source . --build build-lto --preset balanced-vm --seed 42 --full-lto
# Extra CMake arguments follow --:
lyra cmake --source . --build build --preset vm-hardened --seed 42 -- -DBUILD_TESTING=OFF
```

- `--full-lto` validates the `--with-lld` SDK receipt, injects `-flto=full` (or `/clang:-flto=full` for `clang-cl`), selects prepared `llvm-ar`/`llvm-ranlib` (`llvm-lib` + `lld-link.exe` on MSVC), configures `CMAKE_{C,CXX}_LINKER_LAUNCHER` with `--full-lto-link`, and keeps compile launchers valid for `-c` bitcode emission. On Windows MSVC, CMake's `WINDOWS_EXPORT_ALL_SYMBOLS` (`bindexplib`) requires native COFF `.obj` files and cannot scan bitcode; shared DLLs under `--full-lto` should use explicit `__declspec(dllexport)` or `.def` files.

Manual `cmake` launcher (Unix + Ninja):

```sh
cmake -S . -B build -G Ninja \
  -DCMAKE_C_COMPILER="$LYRA_LLVM_BIN/clang" \
  -DCMAKE_CXX_COMPILER="$LYRA_LLVM_BIN/clang++" \
  "-DCMAKE_C_COMPILER_LAUNCHER=lyra;cc;--preset;balanced;--seed;42;--" \
  "-DCMAKE_CXX_COMPILER_LAUNCHER=lyra;cc;--preset;balanced;--seed;42;--"
cmake --build build
```

Windows PowerShell + Ninja:

```powershell
cmake -S . -B build -G Ninja `
  -DCMAKE_C_COMPILER="$env:LYRA_LLVM_BIN\clang-cl.exe" `
  -DCMAKE_CXX_COMPILER="$env:LYRA_LLVM_BIN\clang-cl.exe" `
  "-DCMAKE_C_COMPILER_LAUNCHER=lyra.exe;cc;--preset;balanced;--seed;42;--" `
  "-DCMAKE_CXX_COMPILER_LAUNCHER=lyra.exe;cc;--preset;balanced;--seed;42;--"
cmake --build build
```

Visual Studio **Open Folder** `CMakePresets.json` (with pass flags in `lyra.json`):

```json
{
  "version": 3,
  "configurePresets": [
    {
      "name": "windows-lyra",
      "displayName": "Windows x64 (Lyra)",
      "generator": "Ninja",
      "binaryDir": "${sourceDir}/build/lyra",
      "architecture": { "value": "x64", "strategy": "external" },
      "cacheVariables": {
        "CMAKE_BUILD_TYPE": "Release",
        "CMAKE_C_COMPILER": "$env{LYRA_LLVM_BIN}/clang-cl.exe",
        "CMAKE_CXX_COMPILER": "$env{LYRA_LLVM_BIN}/clang-cl.exe",
        "CMAKE_C_COMPILER_LAUNCHER": "lyra.exe;cc;--profile;${sourceDir}/lyra.json;--",
        "CMAKE_CXX_COMPILER_LAUNCHER": "lyra.exe;cc;--profile;${sourceDir}/lyra.json;--"
      }
    }
  ],
  "buildPresets": [
    { "name": "windows-lyra", "configurePreset": "windows-lyra" }
  ]
}
```

Classic MSBuild `.vcxproj` projects batch multiple `.cpp` files per invocation and use `/Yc`/`/Yu` through-header PCH; use CMake + Ninja or per-file `lyra.exe cc` commands instead.

## Compilation database replay (`lyra compile-commands`)

Replay multi-TU `compile_commands.json` databases generated by Meson, Bazel (`hedron_compile_commands`), Bear, Ninja (`-t compdb`), or CMake through `lyra cc` using the prepared LLVM 23.1.6 Clang driver without modifying build scripts:

```sh
# Emit obfuscated object files into a separate directory (non-destructive, default):
lyra compile-commands --database ./build/compile_commands.json \
  --output-dir ./build-obf --preset balanced-vm --seed 42 --jobs 4

# Rewrite only matching source files in place (e.g. before re-linking):
lyra compile-commands --database ./build/compile_commands.json \
  --in-place --filter src/auth --profile lyra.json --strict-annotations

# Preview the exact planned jobs and rewritten outputs as JSON:
lyra compile-commands --database ./build/compile_commands.json \
  --output-dir ./build-obf --preset balanced-vm --dry-run --json
```

Notes:
- Supports both `arguments` and `command` entries, unwraps existing `lyra cc --` launchers, rewrites POSIX `-o`/`-o<path>` and MSVC `clang-cl` `/Fo<path>`/`/Fo <path>` outputs cleanly, and skips non-C/C++ entries (such as `.S`/`.asm` assembly files) explicitly in the summary report.
- `--output-dir` disambiguates duplicate basenames across subdirectories and refuses collisions with source inputs, the database file, or the `--profile` file.
- `--jobs <1..=32>` bounds parallel translation-unit compilation (defaults to available host parallelism, capped at 32); `--in-place` rejects duplicate output paths rather than racing concurrent writes.
- Linking remains a separate step using your build system or linker against the emitted `.o`/`.obj` files.

## Precompiled headers (PCH)

Ordinary C/C++ PCH creation (`-x c-header` / `-x c++-header`) and consuming a single `-include-pch` input are supported, including CMake `target_precompile_headers`. PCH files remain unobfuscated Clang AST artifacts; passes run on consuming object compilations. Chained PCH, PCH codegen/debug sidecars, and clang-cl through-header modes remain unsupported.

## C++20 named modules

Explicit two-phase compilation of named module interfaces and interface partitions is supported; PCM files remain unobfuscated AST artifacts and their object jobs run the normal pipeline:

```sh
lyra cc -- "$LYRA_LLVM_BIN/clang++" -std=c++20 -O2 --precompile math.cppm -o math.pcm
lyra cc --constant-blind --seed 42 -- \
  "$LYRA_LLVM_BIN/clang++" -std=c++20 -O2 -c math.pcm -o math.o
lyra cc --constant-blind --seed 42 -- "$LYRA_LLVM_BIN/clang++" -std=c++20 -O2 \
  -fmodule-file=math=math.pcm -c main.cpp -o main.o
"$LYRA_LLVM_BIN/clang++" main.o math.o -o example
```

Supply explicit `-fmodule-file=NAME=PCM` bindings and matching compiler flags. Implicit modules, header units, implementation-partition caches, PCH/module mixtures, and combined object/BMI outputs remain unsupported. For CMake, see [tests/modules_cmake_project/CMakeLists.txt](../tests/modules_cmake_project/CMakeLists.txt).

## Full LTO

With an SDK prepared via `scripts/build_llvm.py --with-lld`, compile each TU to full-LTO bitcode and validate the prepared linker with `--full-lto-link`:

```sh
# Linux: ld.lld | macOS: ld64.lld | Windows GNU: ld.lld.exe | Windows MSVC: lld-link.exe
LTO_LINKER="$LYRA_LLVM_BIN/ld.lld"
lyra cc --preset balanced-vm --seed 42 -- \
  "$LYRA_LLVM_BIN/clang++" -O2 -flto=full -c example.cpp -o example.o
lyra cc --full-lto-link -- \
  "$LYRA_LLVM_BIN/clang++" -flto=full -fuse-ld=lld --ld-path="$LTO_LINKER" example.o -o example
```

- On Windows MSVC, use `-fuse-ld=lld` and omit `--ld-path` (ignored by MSVC Clang); Lyra validates the actual SDK `lld-link.exe`.
- On x86 macOS full-LTO executables exchanging C++ exceptions/RTTI with shared libraries, pass `-Wl,-export_dynamic` explicitly.
- Passes run pre-link; LLD LTO runs afterwards and can simplify some transformations. `--full-lto-link` validates the prepared linker rather than enabling LTO. Cargo keeps LTO off.

## Function inspection and starter v2 profiles (`lyra inspect`)

Inspect exact UTF-8 LLVM linkage names, loop classification (`none`, `bounded(<=N)`, `unbounded`, `in-hot-loop`), EH classification (`none`, `itanium`, `windows-msvc`, `unsupported`), Tier-3 high-entropy constant counts, `lyra.no_obfuscate` opt-outs, per-function VM cost tiers (`low`, `medium`, `high`, `excluded`) and coarse `.text` KB estimates, aggregated skip reasons, performance/exposure advisories (`standalone_table_getter`, `caller_indexed_table_consumer`, `hot_loop_indirect_call`), and VM eligibility (`vm-hardened` vs `balanced-vm`) across single IR files, single Clang TUs, Cargo projects/workspaces, or CMake/Ninja compilation databases:

```sh
# Inspect textual LLVM 23 IR and write a validated starter v2 profile:
lyra inspect --input input.ll --emit-profile starter-v2.json --seed 42

# Inspect a single C/C++ translation unit via the prepared Clang SDK (JSON):
lyra inspect --json --emit-profile starter-v2.json -- \
  "$LYRA_LLVM_BIN/clang++" -std=c++17 -O2 -c auth.cpp

# Inspect all workspace crates and targets in a Cargo project without mutating project target/:
lyra inspect --project ./my-workspace --workspace --all-targets --all-features \
  --emit-profile starter-v2.json --seed 42
# Target-specific selectors (`--bin`, `--bins`, `--lib`, `--test`, `--tests`,
# `--example`, `--examples`, `--bench`, `--benches`, `-p/--package`,
# `--no-default-features`, `--features`, `--cargo-profile`) mirror `lyra cargo`.

# Inspect all C/C++ translation units in a CMake/Ninja compile_commands.json:
lyra inspect --compile-commands ./build/compile_commands.json \
  --json --emit-profile starter-v2.json --seed 42
```

`--emit-profile` writes a unified, validated version-2 profile (`balanced` base + `vm-hardened` override targeting the top deduplicated cold/bounded-loop VM-eligible functions across inspected modules, bounded by `--vm-max-functions`). Both text and `--json` outputs report `balanced-vm` skips (`skip_reason_counts`) and `vm-hardened` skips (`vm_hardened_skip_reason_counts`) separately, and `LYRA_COVERAGE=1` emits per-pass `transformed_functions` arrays across all function-scoped passes for exact source-function attribution. `--project` builds into a private temporary `CARGO_TARGET_DIR` (Cargo metadata/build may still touch Cargo caches/lockfiles, while leaving the project's own `target/` untouched); `--compile-commands` supports both `arguments` and `command` entries (unwrapping `lyra cc --` launchers, skipping non-C/C++ sources, and always invoking the prepared LLVM 23.1.6 SDK read-only without creating `.o`/dependency outputs). Eligibility shares `virtualization`'s planning checks (`growth_budget` is only enforced during full transformation).

## Textual LLVM IR (`lyra ir`)

```sh
lyra ir --input input.ll --output output.ll --virtualize --seed 42
```

Processes textual LLVM 23 IR only (verified before and after transformation).

## Windows PE post-link options (`lyra pe` and Cargo)

These run after linking, separately from IR passes:

| Flag | Effect |
|---|---|
| `--strip-rich-header` | Zeroes validated MSVC Rich build metadata. |
| `--randomize-section-names` | Renames standard PE section labels in place without moving layout or contents. |
| `--jitter-section-sizes` | Adds bounded zero padding inside an eligible terminal initialized-data section's existing page extent. |

```powershell
# Cargo workflow:
lyra --project .\app --output .\app-clean.exe --target x86_64-pc-windows-msvc `
  --strip-rich-header --randomize-section-names --seed 42

# Standalone C/C++ or unsigned EXE/DLL:
lyra pe --input .\app.exe --output .\app-clean.exe `
  --strip-rich-header --randomize-section-names --jitter-section-sizes --seed 42
```

Apply before signing. Embedded signatures, managed/system images, and malformed inputs are refused.
