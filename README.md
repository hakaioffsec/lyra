# Lyra

Lyra obfuscates Rust crates through Cargo and C/C++ translation units through
Clang, without changing application source. It transforms LLVM IR and can also
clean up selected metadata in Windows PE outputs produced through the Cargo workflow.
Obfuscation changes representation; it does not guarantee secrecy or detection evasion.

## Build and install

Lyra requires **Rust 1.100.0**, **Python 3.12+**, and a prepared **LLVM/Clang 23.1.6**
SDK. You can install prebuilt Lyra binaries from GitHub Releases or build from
source below; either way, runtime execution requires `LYRA_LLVM_BIN` pointing to
a prepared LLVM 23.1.6 SDK (`scripts/build_llvm.py` and the required patches are
bundled inside each release archive).

### Prebuilt releases

Tagged releases (`v*`) publish prebuilt archives for `x86_64-unknown-linux-gnu`,
`aarch64-apple-darwin`, and `x86_64-pc-windows-msvc` on GitHub Releases along
with `SHA256SUMS.txt`. Each archive keeps `lyra`, `lyra_linker`, and
`lyra_wrapper` together in `bin/` alongside `scripts/build_llvm.py`, `patches/`,
and `tests/llvm23_*` so you can prepare your local LLVM 23.1.6 SDK without
cloning the repository.

If published to crates.io as `lyra-ir`:

- Prefer [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall) (`cargo binstall lyra-ir`)
  to fetch the prebuilt GitHub Release binaries directly.
- Raw `cargo install lyra-ir` compiles the native C++/LLVM bridges from source
  and requires `LLVM_SYS_231_PREFIX` pointing to an already-prepared LLVM 23.1.6
  SDK (plus static MSVC CRT flags on Windows).

The instructions below build LLVM from source, including Lyra's required
compiler patches. You do **not** need an existing LLVM installation for this route.

### What the LLVM directories mean

| Directory | Meaning |
|---|---|
| **Stock SDK** (`--base-prefix`, optional) | An untouched upstream LLVM 23.1.6 installation containing `bin/llvm-config`, headers and static libraries. Not an LLVM source checkout or just its `bin` directory. |
| **Private SDK** (`--prefix`) | The patched installation created for Lyra. `LLVM_SYS_231_PREFIX` points here; `LYRA_LLVM_BIN` points to its `bin` directory. |
| **Work directory** (`--work-dir`) | Downloaded source and compiler build files. Keep it separate from both SDK directories. |

“Absolute” simply means a complete path, such as `/home/alice/.local/opt/lyra-llvm-23.1.6`.
The commands use `$HOME` or `$env:USERPROFILE` to create complete paths automatically.
Use fresh directories: the builder refuses unrelated files or an SDK prepared with
different inputs rather than overwriting them.

### 1. Install prerequisites on Linux or macOS

**Ubuntu 24.04:**

```sh
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build python3 git curl \
  ca-certificates xz-utils pkg-config libffi-dev libzstd-dev zlib1g-dev \
  libxml2-dev liblzma-dev libedit-dev libncurses-dev
python3 --version
```

**macOS:** install the Command Line Tools, then install [Homebrew](https://brew.sh/)
if it is not already available:

```sh
xcode-select --install
# After the Command Line Tools installation finishes:
brew install cmake ninja python@3.12 git
export PATH="$(brew --prefix python@3.12)/libexec/bin:$PATH"
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
python3 --version
```

Continue with the following steps on either platform. Windows instructions follow
in their own section.

### 2. Install Rust and get Lyra

If rustup is not installed, install it from the official Rust installer:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --default-toolchain none
```

Then prepare the pinned toolchain and checkout:

```sh
. "$HOME/.cargo/env"
rustup toolchain install 1.100.0 --profile minimal --component rustfmt
export RUSTUP_TOOLCHAIN=1.100.0

mkdir -p "$HOME/src"
git clone https://github.com/hakaioffsec/lyra.git "$HOME/src/lyra"
cd "$HOME/src/lyra"
```

### 3. Build the patched LLVM SDK

```sh
export LLVM_SYS_231_PREFIX="$HOME/.local/opt/lyra-llvm-23.1.6"
python3 scripts/build_llvm.py \
  --prefix "$LLVM_SYS_231_PREFIX" \
  --work-dir "$HOME/.cache/lyra-llvm-23.1.6-build" \
  --jobs 4

export LYRA_LLVM_BIN="$LLVM_SYS_231_PREFIX/bin"
"$LYRA_LLVM_BIN/llvm-config" --version
"$LYRA_LLVM_BIN/clang" --version
```

The script downloads and verifies the pinned source archive, applies the compiler
patches, builds LLVM/Clang and runs the compiler regressions. `llvm-config` must print
`23.1.6`. This is a substantial compiler build; allow time and disk space, and
reduce `--jobs` if memory is limited.

Do not substitute an unpatched LLVM or a different patch release. Mixing LLVM
libraries, headers and tools is unsupported.
When upgrading, prepare a fresh private SDK with this revision: older SDKs lack
the Clang preview-output fix and are rejected by `lyra cc`.

### 4. Build and install Lyra

```sh
cargo build --release --locked --bins
cargo test --release --locked --bins
cargo install --path . --locked

lyra --help
lyra ir --help
lyra cc --help
```

The build produces `lyra`, `lyra_wrapper` and `lyra_linker`. Keep all three together
and from the same build. `cargo install` puts them in `$HOME/.cargo/bin`; alternatively,
run them directly from `target/release`.

Keep the environment settings for later terminals:

```sh
export RUSTUP_TOOLCHAIN=1.100.0
export LLVM_SYS_231_PREFIX="$HOME/.local/opt/lyra-llvm-23.1.6"
export LYRA_LLVM_BIN="$LLVM_SYS_231_PREFIX/bin"
# macOS only:
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
```

### Windows: complete build from source

Install Git, Python 3.12+, CMake, Ninja, rustup and **Visual Studio 2022 Build Tools**
with the **Desktop development with C++** workload and a Windows SDK. For example,
from PowerShell with [winget](https://learn.microsoft.com/windows/package-manager/winget/):

```powershell
winget install --id Git.Git --exact
winget install --id Python.Python.3.12 --exact
winget install --id Kitware.CMake --exact
winget install --id Ninja-build.Ninja --exact
winget install --id Rustlang.Rustup --exact
winget install --id Microsoft.VisualStudio.2022.BuildTools --exact `
  --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

After installation, open **x64 Native Tools Command Prompt for VS 2022**, then run
`powershell` inside it. This gives PowerShell the real x64 compiler and Windows SDK
environment; a regular PowerShell window is not sufficient.

```powershell
where.exe cl
python --version
rustup toolchain install 1.100.0 --profile minimal --component rustfmt
$env:RUSTUP_TOOLCHAIN = "1.100.0"

New-Item -ItemType Directory -Force "$env:USERPROFILE\src" | Out-Null
git clone https://github.com/hakaioffsec/lyra.git "$env:USERPROFILE\src\lyra"
Set-Location "$env:USERPROFILE\src\lyra"

$env:LLVM_SYS_231_PREFIX = "$env:USERPROFILE\lyra-tools\llvm-23.1.6"
python scripts/build_llvm.py `
  --prefix "$env:LLVM_SYS_231_PREFIX" `
  --work-dir "$env:USERPROFILE\lyra-tools\llvm-23.1.6-build" `
  --jobs 4
$env:LYRA_LLVM_BIN = "$env:LLVM_SYS_231_PREFIX\bin"
& "$env:LYRA_LLVM_BIN\llvm-config.exe" --version
```

Before building Lyra, match LLVM's static MSVC runtime and expose the SDK library
directories to Rust. Run these commands in the same developer PowerShell:

```powershell
$flags = @("-C", "target-feature=+crt-static", "-Lnative=$env:LLVM_SYS_231_PREFIX\lib")
$flags += ($env:LIB -split ";" | Where-Object { $_ } | ForEach-Object { "-Lnative=$_" })
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f

cargo build --release --locked --bins
cargo test --release --locked --bins
cargo install --path . --locked
lyra --help
lyra cc --help
```

In a new developer terminal, restore `RUSTUP_TOOLCHAIN`, `LLVM_SYS_231_PREFIX`,
`LYRA_LLVM_BIN` and the encoded Rust flags above. Keep the three `.exe` files together.

### Faster alternative: reuse an exact SDK

If you already have a complete, optimized LLVM 23.1.6 development SDK, the builder
can rebuild just the affected code generation instead of all LLVM:

```sh
# This directory must already contain the extracted/installed stock SDK.
STOCK="$HOME/.local/opt/llvm-23.1.6-stock"
"$STOCK/bin/llvm-config" --version

# Use different, fresh directories from the source-build route.
export LLVM_SYS_231_PREFIX="$HOME/.local/opt/lyra-llvm-23.1.6-targeted"
python3 scripts/build_llvm.py --base-prefix "$STOCK" \
  --prefix "$LLVM_SYS_231_PREFIX" \
  --work-dir "$HOME/.cache/lyra-llvm-23.1.6-targeted-build" --jobs 4
export LYRA_LLVM_BIN="$LLVM_SYS_231_PREFIX/bin"
```

The stock SDK must contain static LLVM and Clang libraries and matching generated
headers, not just `clang`. Official development archives are available from the
[LLVM 23.1.6 release](https://github.com/llvm/llvm-project/releases/tag/llvmorg-23.1.6).
On Windows, use the `clang+llvm-23.1.6-x86_64-pc-windows-msvc` development archive,
not the compiler-only installer; pass its extracted root as `--base-prefix` in
developer PowerShell. On Unix, keep the stock SDK installed: unchanged files are linked.
Never patch a shared stock installation in place.

A matching source-built Windows SDK can also be reused when zlib, zstd and
libxml2 are all disabled. Their disabled configuration is preserved; use a fresh
destination and an ABI-compatible native compiler. Mixed optional-dependency
configurations are not supported by the Windows repair path.

For optional C/C++ full LTO, add `--with-lld` to either SDK build route, using
fresh private/build directories. This also builds a linker with Lyra's patched
LLVM backend; an existing stock LLD is not a substitute.

## Use

### Pass profiles and function selection

`--profile profile.json` works with Cargo, `ir` and `cc`. A profile records pass
options and a seed; it does not promise identical binaries across toolchains.

```json
{
  "version": 1,
  "seed": 42,
  "passes": ["mba-advanced", "constant-blind"],
  "include-functions": ["work"]
}
```

Repeat `--include-function NAME` or `--exclude-function NAME` for exact LLVM
linkage names, not source-name patterns. Rust names may be mangled; missing names
in a module are no-matches, not transformed coverage. Exclusions win.
CLI-enabled passes and selectors add to the profile; an explicit `--seed` wins.
Excluded bodies and directly referenced storage stay out of transformation.
See [selection contracts](AGENTS.md#function-policy-qualification) for limits.

### Rust

Create a small application outside Lyra's checkout and obfuscate it:

```sh
cargo new --bin "$HOME/src/lyra-hello"
lyra --project "$HOME/src/lyra-hello" --output "$HOME/src/lyra-hello-obf" \
  --string-enc --indirect-branch --seed 42
"$HOME/src/lyra-hello-obf"
```

On Windows, use PowerShell paths and an `.exe` output:

```powershell
cargo new --bin "$env:USERPROFILE\src\lyra-hello"
lyra --project "$env:USERPROFILE\src\lyra-hello" `
  --output "$env:USERPROFILE\src\lyra-hello-obf.exe" --string-enc --seed 42
& "$env:USERPROFILE\src\lyra-hello-obf.exe"
```

- `--bin <name>` selects a binary in a multi-binary project.
- `--crate-type cdylib` builds a C-ABI shared library.
- `--crate-type dylib` builds a Rust-ABI shared library, not a C-ABI `cdylib`.
  Use the same pinned compiler for its Rust consumers, with runtime search paths
  for the delivered library and that compiler's dynamic standard library.
  Cross-version Rust ABI compatibility is not promised.
  Automatic library selection uses the project package or workspace default
  members; use a package directory to resolve ambiguous libraries.
- `--features <names>` forwards Cargo feature selection; repeat or separate names with commas.
- Repeat `--obfuscate-crate <name>` to select specific crates. Explicit selection
  replaces the default application-crate selection; host build dependencies stay untouched.
- `--target <triple>` selects a target; the default is the host. Cross-compilation
  still needs that target's Rust standard library, linker and SDK.

### C and C++

Use the prepared SDK's Clang to compile one translation unit at a time, then link
normally with the Clang driver. Create `example.cpp` in a separate working directory:

```cpp
#include <cstdio>
static const char message[] = "Hello from Lyra C++";
int main() { return std::puts(message) < 0 ? 1 : 0; }
```

On Linux/macOS:

```sh
lyra cc --string-enc --constant-blind --seed 42 -- \
  "$LYRA_LLVM_BIN/clang++" -std=c++17 -O2 -c example.cpp -o example.o
"$LYRA_LLVM_BIN/clang++" example.o -o example
./example
```

Use `clang` for C. On Windows:

```powershell
lyra cc --string-enc --constant-blind --seed 42 -- `
  "$env:LYRA_LLVM_BIN\clang-cl.exe" /nologo /O2 /EHsc /c example.cpp /Foexample.obj
& "$env:LYRA_LLVM_BIN\clang-cl.exe" /nologo example.obj /Feexample.exe
.\example.exe
```

For a CMake project, your `CMakeLists.txt` does **not** need any Lyra-specific
changes. The fastest way (on Linux, macOS, or Windows VS x64 PowerShell) is the
built-in **`lyra cmake`** driver with a curated **`--preset`** (`balanced`,
`balanced-vm`, `max-advanced`, `max-nonlinear`, or `vm-hardened`):

```sh
lyra cmake --source . --build build --preset balanced --seed 42
```

Extra CMake configure arguments can be passed after `--` (for example
`lyra cmake --source . --build build --preset max-nonlinear --seed 42 -- -DBUILD_TESTING=OFF`).
Built-in `--preset` profiles also work in Cargo (including Rust `dylib` for
`balanced`, `balanced-vm`, and `vm-hardened`), `lyra ir`, `lyra cc` (including
multi-TU full LTO), and combine with `--exclude-function`, `--include-function`,
and `--import-obfuscate`.

| Preset | Focus | Key passes |
|---|---|---|
| `balanced` | Low-overhead default hardening (no VM or flattening) | `--array-encode-indexed`, `--string-enc` (`--string-lazy`), `--function-clone`, `--function-merge-heterogeneous`, `--arg-pack`, `--block-outline`, `--opaque-predicates-coupled`, `--shuffle-layout`, `--indirect-global-extended`, `--indirect-call`, `--gep-dynamic`, `--mba-advanced`, `--constant-blind` (`-fp`, `-icmp`), `--opaque-symbols` |
| `balanced-vm` | Loop-safe VM + balanced native hardening | Adds `--virtualize` (`--vm-superinstructions`, `--vm-handler-diversify`, `--vm-handler-nonlinear`, `--vm-keyed-bytecode`, `--vm-opaque-dispatch`, `--vm-skip-loops`) to `balanced`, keeping natural CFG loops and transitive in-loop callees native |
| `vm-hardened` | Focused opaque-dispatch VM hardening | `--array-encode-indexed`, `--string-enc` (`--string-lazy`), full `--virtualize` stack (including loop-containing eligible functions), `--constant-blind` (`-fp`, `-icmp`), `--opaque-symbols` |
| `max-advanced` | Full non-import stack with linear MBA | All 17 non-import passes with `--mba-advanced`, `--string-lazy`, and full VM/flattening stack |
| `max-nonlinear` | Full non-import stack with nonlinear polynomial MBA | All 17 non-import passes with `--mba-nonlinear`, `--string-lazy`, and full VM/flattening stack |

If you prefer invoking `cmake` directly (Unix shell, Ninja generator):

```sh
cmake -S . -B build -G Ninja \
  -DCMAKE_C_COMPILER="$LYRA_LLVM_BIN/clang" \
  -DCMAKE_CXX_COMPILER="$LYRA_LLVM_BIN/clang++" \
  "-DCMAKE_C_COMPILER_LAUNCHER=lyra;cc;--string-enc;--constant-blind;--seed;42;--" \
  "-DCMAKE_CXX_COMPILER_LAUNCHER=lyra;cc;--string-enc;--constant-blind;--seed;42;--"
cmake --build build
```

On Windows (inside **x64 Native Tools Command Prompt for VS 2022** PowerShell,
with `lyra.exe` on `PATH` or given by full path):

```powershell
cmake -S . -B build -G Ninja `
  -DCMAKE_C_COMPILER="$env:LYRA_LLVM_BIN\clang-cl.exe" `
  -DCMAKE_CXX_COMPILER="$env:LYRA_LLVM_BIN\clang-cl.exe" `
  "-DCMAKE_C_COMPILER_LAUNCHER=lyra.exe;cc;--string-enc;--constant-blind;--seed;42;--" `
  "-DCMAKE_CXX_COMPILER_LAUNCHER=lyra.exe;cc;--string-enc;--constant-blind;--seed;42;--"
cmake --build build
```

For Visual Studio **Open Folder** CMake projects (or one-command CLI builds),
keep your pass flags in a `lyra.json` [profile](#pass-profiles-and-function-selection)
and add a `CMakePresets.json` next to `CMakeLists.txt`:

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

Then select **Windows x64 (Lyra)** in Visual Studio, or run
`cmake --preset windows-lyra && cmake --build --preset windows-lyra`. Classic
MSBuild `.vcxproj` projects are not a drop-in fit because MSBuild batches
multiple `.cpp` files per compiler call and uses `/Yc`/`/Yu` through-header PCH
by default; use CMake + Ninja or per-file `lyra.exe cc` commands instead.

The launcher preserves the original frontend arguments and emits transformed
objects with patched `llc`. It is not a GCC or MSVC `cl.exe` plugin. Ordinary
link-only and compiler-query/preprocessing actions pass through without claiming
obfuscation. ThinLTO, fat objects, offloading, implicit modules, header units,
PCH/full-LTO module mixtures and combined source-compile-and-link actions are
rejected rather than silently weakened.
Use separate `-c`/`/c` compilation and linking.

Ordinary C/C++ PCH creation (`-x c-header` / `-x c++-header`) and consuming one
`-include-pch` input are supported, including CMake `target_precompile_headers`.
PCH files remain **unobfuscated Clang AST artifacts**; passes run on their consuming
object jobs. Match compiler settings between creation and consumption.
Chained PCH generation, PCH codegen/debug sidecars and clang-cl through-header
modes remain unsupported.

C++20 named module interfaces and interface partitions support explicit two-phase
compilation. PCM caches remain **unobfuscated AST artifacts**; their object jobs
use the same pass pipeline. For a module declared `export module math;`:

```sh
lyra cc -- "$LYRA_LLVM_BIN/clang++" -std=c++20 -O2 --precompile math.cppm -o math.pcm
lyra cc --constant-blind --seed 42 -- \
  "$LYRA_LLVM_BIN/clang++" -std=c++20 -O2 -c math.pcm -o math.o
lyra cc --constant-blind --seed 42 -- "$LYRA_LLVM_BIN/clang++" -std=c++20 -O2 \
  -fmodule-file=math=math.pcm -c main.cpp -o main.o
"$LYRA_LLVM_BIN/clang++" main.o math.o -o example
```

Supply dependencies with explicit named `-fmodule-file=NAME=PCM` bindings and
matching compiler settings. Implicit modules, header units, implementation-partition
caches, PCH/module mixtures and combined object/BMI output remain unsupported.
For CMake, use an [explicit two-phase dependency graph](tests/modules_cmake_project/CMakeLists.txt);
automatic scanning/`FILE_SET` workflows are not qualified.

Serialized diagnostics must name files. Hidden argument rewriting through
`CCC_OVERRIDE_OPTIONS` and response markers in `CL` / `_CL_` are unsupported.

Debug metadata is retained unless `--strip-debug` is requested; transformed code
may have less precise source mappings. C++ exceptions/RTTI stay enabled. Unsafe
EH/frame constructs and coalesced definitions remain outside relevant pass subsets.
Static C/C++ libraries can contain transformed objects; Rust `--crate-type staticlib`
archives are also transformed in place via exact single-CGU member replacement.

#### Full LTO

With an SDK prepared using `--with-lld`, compile each source to full-LTO bitcode,
then explicitly validate the selected linker:

```sh
# Linux: ld.lld; macOS: ld64.lld.
# Windows GNU: ld.lld.exe; Windows MSVC: lld-link.exe.
LTO_LINKER="$LYRA_LLVM_BIN/ld.lld"
lyra cc --constant-blind --seed 42 -- \
  "$LYRA_LLVM_BIN/clang++" -O2 -flto=full -c example.cpp -o example.o
lyra cc --full-lto-link -- \
  "$LYRA_LLVM_BIN/clang++" -flto=full -fuse-ld=lld --ld-path="$LTO_LINKER" example.o -o example
```

MSVC Clang requires `-fuse-ld=lld`; `--ld-path` is ignored in that driver mode.
Use the prepared SDK's Clang and omit `--ld-path` for MSVC. Lyra validates the
actual SDK linker selected by the driver, including its Windows `.exe` suffix.

For x86 macOS full-LTO executables that exchange C++ types/exceptions with
shared libraries, explicitly add `-Wl,-export_dynamic` to the link command.
Without it, RTTI internalization can break exception matching. This exports more
executable symbols; Lyra never adds it automatically.

Passes run before link-time optimization, which can simplify their results.
`--full-lto-link` validates the prepared linker; it does not enable LTO or replace
your linker choice. Use it for archive-only links too. Manual external links
must obey the same prepared-linker contract; hidden archives/scripts are not
inspected. Windows requires an explicit linker path. Unresolved linker response
files, ThinLTO and fat objects remain unsupported. Cargo's LTO policy is unchanged.

### LLVM IR

```sh
lyra ir --input input.ll --output output.ll --virtualize --seed 42
```

This processes textual LLVM 23 IR, not source code or arbitrary binary files.
Use `lyra cc` for compiler-driver integration and object generation, and `lyra pe`
for post-link Windows PE metadata options on C/C++ or standalone binaries.

For all frontends, `--seed <u64>` repeats transformation choices for fixed inputs,
not necessarily final binary bytes. `--keep-temps` retains Cargo/compiler-launcher
intermediates for inspection; review them before sharing. `--help` lists options.

## Passes

All passes are **off by default** and run in the order below. Unsupported inputs
are left unchanged, and each pass has selection limits. Enabling a pass does not
mean every function will be transformed.

| Flag | What it does |
|---|---|
| `--import-obfuscate` + `--import-map SYMBOL=ANCHOR` | Resolve selected imports through an explicitly chosen provider. |
| `--array-encode` | Keep eligible constant tables encoded; decode scalar reads and supported fixed-size copies (or physically permuted elements, barrier-blinded keys, nonlinear 3-share keystreams, closed `select`-chosen table groups including differing lengths, and dominated cross-block/PHI/equality-`ICmp`/wrapper/2-stage consumer-coupled split-share fusion with `--array-encode-indexed`). |
| `--string-enc` | Encrypt eligible byte strings and explicitly selected wide arrays; decrypt at startup (or lazily on first use with `--string-lazy`, or ephemerally onto the stack from permuted `.rodata` in non-linear write order—plus masked dual-buffer consumer-coupled decoding for closed non-escaping byte-read loops—with volatile normal/unwind zero-on-exit via `--string-stack`). |
| `--virtualize` | Turn selected small functions into bytecode interpreted inside the original function. |
| `--function-clone` | Split calls between an original local function and a diversified copy. |
| `--function-merge` | Combine compatible local non-address-taken functions behind a seeded dispatcher (plus heterogeneous parameter lists and `void`/non-`void` peers via typed union slots with `--function-merge-heterogeneous`). |
| `--arg-encode` | Bijectively encode scalar `i32`/`i64` arguments and return values across direct local calls (plus pack narrow `i8`/`i16`/`i32` parameter pairs into encoded `i64` registers with `--arg-pack`). |
| `--block-outline` | Move eligible single-block or bounded acyclic multi-block regions into separate helper functions. |
| `--block-duplicate` | Duplicate eligible multi-predecessor merge blocks across split incoming edges with bounded copy diversification. |
| `--opaque-predicates` | Add known-outcome arithmetic guards to existing conditions (or live-parameter state-coupled affine/MBA/quadratic guards through tied-register barriers with `--opaque-predicates-coupled`). |
| `--control-flow-flatten` | Route selected functions, including bounded source switches, through a state-based dispatcher (plus per-invocation rolling-key state encoding with `--flatten-keyed`, and 2–3 chained dispatchers with `--flatten-distributed`). |
| `--shuffle-blocks` | Shuffle non-entry blocks (plus module function order and pure SSA DAG instruction scheduling with `--shuffle-layout`) before code generation. |
| `--indirect-branch` | Route branches and bounded switches through block-address tables. |
| `--indirect-global` | Route eligible local data references (plus PHI-edge and local-alias operands with `--indirect-global-extended`) through immutable pointer tables. |
| `--indirect-call` | Decode eligible local call targets from a pointer table. |
| `--gep-offset` | Encode constant structure-field and array/buffer offsets (plus bounded dynamic strides with `--gep-dynamic`) while retaining the base pointer. |
| `--mba` **or** `--mba-advanced` **or** `--mba-nonlinear` | Replace integer expressions with equivalent mixed Boolean/arithmetic (fixed, linear, or nonlinear polynomial) expressions. |
| `--constant-blind` | Encode and reconstruct selected integer literals (plus scalar IEEE-754 `float`/`double` literals bit-exactly with `--constant-blind-fp`, and loop-free non-trivial 32/64/128-bit constant equality checks, multi-word/expanded-`memcmp` `OR`-trees, `memcmp`/`bcmp` constant byte-slice equality up to 56 bytes, and non-trivial 32/64-bit `switch` cases via RSA-512 trapdoor point functions with `--constant-blind-icmp`). |
| `--opaque-symbols` | Rename eligible internal/private functions, globals, aliases, and Lyra block labels to neutral seeded identifiers while preserving external/ABI exports. |

The three MBA modes are alternatives, not additional stacked passes. Virtualization
supports bounded integer/pointer code, switches with up to 16 cases, and direct
scalar byte-swap, bit-reversal, population-count, leading/trailing zero count
(`ctlz`/`cttz`), funnel-shift (`fshl`/`fshr`), integer min/max
(`smin`/`smax`/`umin`/`umax`), saturating add/sub
(`sadd.sat`/`ssub.sat`/`uadd.sat`/`usub.sat`), and `abs` intrinsics. Floating-point,
vector and exception-handling instructions remain outside its subset.
VM-transformed functions skip later passes. Strings needed by TLS or marked
pre-initialization code remain plaintext.

With `--virtualize`, add `--vm-superinstructions` to fuse bounded adjacent integer
arithmetic/shift operations, integer compare/branch pairs, or integer
compare/select pairs into shared handlers, `--vm-handler-diversify`
to synthesize seeded linear-MBA handler bodies (with up to two variants per repeated
operation shape) for conservatively proven-defined `i2`–`i64` `add`/`sub`/`xor`/`and`/`or`
operations, `--vm-handler-nonlinear` (requiring `--vm-handler-diversify`) to upgrade
`i8`–`i64` diversified handlers to quadratic-encode/cubic-inverse nonlinear polynomial MBA,
and/or `--vm-keyed-bytecode` to encode every bytecode record word with a
per-PC/per-word key and blind scalar VM integer constants via pure register barriers,
plus `--vm-opaque-dispatch` (requiring `--vm-keyed-bytecode`) to shuffle physical
bytecode slots, replace sequential `PC + 1` increments with a keyed transition table
and affine-encoded PCs, dispatch handlers via `indirectbr` jump tables with
branchless PC selection and masked nonlinear multiplicative/cubic equality
comparisons, couple per-slot register
storage (`X = (x ^ B) * A`) to Feistel-hashed dynamic nonces under invocation-dynamic
nonce addressing, fuse single-block pure-integer `SuperDag` expression graphs
(folding small constant shift counts directly inside masked shift handlers) in a
dual-share Boolean/Additive masked domain (when paired with `--vm-superinstructions`),
prioritize eligible functions by deterministic structural complexity under the
4-function VM cap (expanding source-instruction eligibility to 512 and per-function
net IR growth to 6,144 with `freeze` support so post-array-encoded functions still
qualify while preserving the 256 post-coloring register slot ceiling and 24 combined
superinstruction-handler cap), compact non-conflicting PHI edges (`CopyJump`)
and temporary register lifetimes via exact backward-liveness slot coloring, initialize
constant pools through keyed tables, fold loop-free non-trivial 32/64-bit constant
equality comparisons and `switch` cases through a 512-bit RSA trapdoor point function on
supported 64-bit targets (discarding compile-time prime factors `p` and `q`; narrow or
small constants retain the 7-step Klimov-Shamir bijection or standard `SwitchCase`),
share per-pool dynamically blinded Boolean and unrolled additive-to-Boolean
register-commit blocks, and mix periodic
invocation-keyed nonlinear integrity checks over both register and nonce storage into
dispatch and rolling write-mask state (with volatile stack scrubbing on effectful
returns and pure loops on `memory(none)` functions).
Add `--vm-skip-loops` (requiring `--virtualize`, bundled into `--preset balanced-vm`)
to keep functions containing natural CFG loops and their transitive direct in-loop
callees native while still virtualizing loop-free control, dispatch, authentication,
and unrolled handshake functions.
These are VM modifiers, not extra passes; unproven operands stay on ordinary
handlers, and code-size, retention, and runtime effects depend on the workload.
None of these modifiers guarantee runtime secrecy or prevent white-box emulation.
With `--string-enc`, repeat `--wide-string-global NAME` to add eligible UTF-16/
UTF-32 storage by exact LLVM global name. In a profile, enable `string-enc` in
`passes` and list names in `wide-string-globals`. This adds wide arrays to normal
byte-string handling; it does not restrict that legacy handling or override
exclusions. See [wide-string limits](AGENTS.md#wide-string-qualification).

Array encoding supports closed local integer arrays on x86-64/AArch64, without
a startup decryptor or shared plaintext cache. Escaping pointers, unknown readers,
volatile/atomic accesses and startup-sensitive arrays leave the whole array unchanged.
Decoding costs instructions; keys and contents remain recoverable.

Flattening supports integer switches with up to 16 cases, at most eight switches
per function, within its existing whole-function limits. Unsupported or over-budget
functions stay intact; this extends the existing pass, not the pipeline length.

GEP-offset obfuscation supports fixed, nonzero offsets on x86-64/AArch64, bounded
to eight sites/function and 128/module. Adding `--gep-dynamic` extends it to 1–2
dynamic scalar indices with decoded strides; other unsupported GEPs stay
unchanged. It adds register decoding, not pointer encryption; offsets remain recoverable.

Indirect global access supports local, non-TLS data on x86-64/AArch64. It adds
ordinary pointer-table reads, not data encryption or integer-encoded pointers.
Startup/shutdown dependencies, imported/coalesced globals and aliases stay direct;
cross-module early entry definitions need preserved exclusion boundaries.

### Import obfuscation contract

Import obfuscation needs explicit mappings:

```sh
lyra --project ./app --output ./app-obfuscated \
  --import-obfuscate --import-map selected_export=provider_anchor
```

Repeat `--import-map` for additional symbols. The anchor must be a separate,
ordinary import from the intended provider; it remains visible and keeps that
provider loaded. This is **explicit binding**, not transparent loader emulation.

- Ordinary C calls only; interposition, explicit symbol versions, weak/ordinal/
  delay-load imports and cross-image forwarding/reexports are unsupported.
- With Rust 1.100.0, Windows GNU/GNU LLVM imports remain unobfuscated, including
  `raw-dylib` bindings; the pass skips those declarations.
- A missing export or wrong provider **terminates the process with exit code 127**.
  Binding failures can therefore occur when the call first executes.
- Do not use mapped calls in loader-locked, signal-handler or other sensitive
  startup/shutdown paths. Cross-module exclusions need explicit boundaries.
- POSIX requires PIC. Names and resolved targets remain recoverable.

For C/C++, pass the same import options to both compiler and linker launchers.
For example, invoke `lyra cc --import-obfuscate --import-map selected_export=provider_anchor -- clang++ ...`
for each compilation and the final object-only link. CMake has corresponding
`CMAKE_C_LINKER_LAUNCHER` and `CMAKE_CXX_LINKER_LAUNCHER` settings.
With MSVC-style tools on Windows, CMake invokes `link.exe`/`lld-link.exe` directly: add `--linker`
to the **linker** launcher only (for example, `lyra;cc;--linker;--import-obfuscate;--import-map;selected_export=provider_anchor;--`).
This mode expands MSVC response files, rejects delay-load options for mapped
imports, and keeps the original linker selection. Compiler launchers still use
ordinary `lyra cc`.
If linking manually without Lyra, supply `-ldl` on Linux or `kernel32.lib`
(`-lkernel32` for GNU toolchains) on Windows, and do not use delay-loaded imports.
The compiler launcher cannot inspect a later link performed outside it.

Read the [import safety rules](AGENTS.md#invariants) before enabling this option.

## Windows PE options

These run **after linking**, separately from the IR passes:

| Flag | What changes |
|---|---|
| `--strip-rich-header` | Removes validated Rich build metadata. |
| `--randomize-section-names` | Renames standard section labels without moving sections. |
| `--jitter-section-sizes` | Adds bounded zero padding to an eligible terminal data section. |

```sh
lyra --project ./app --output ./app-clean.exe \
  --target x86_64-pc-windows-msvc \
  --strip-rich-header --randomize-section-names --seed 42
```

For C/C++ or standalone unsigned Windows EXE/DLL binaries, run `lyra pe` after linking:

```powershell
lyra pe --input .\app.exe --output .\app-clean.exe `
  --strip-rich-header --randomize-section-names --jitter-section-sizes --seed 42
```

Apply these options **before embedded or catalog signing**. Embedded signatures
are refused; section edits also refuse managed/system images. Applications that
depend on section labels or exact file sizes are outside the relevant option's contract.
Some inputs legitimately produce no change; Lyra reports that rather than claiming coverage.
Cargo's original output and DLL import libraries are preserved.

## Compatibility and verification

Native CI covers **Linux x86-64, macOS ARM64 and Windows x86-64 MSVC**.
Other target/artifact combinations need their own runtime validation.
Rust `--crate-type staticlib` archives (and mixed `staticlib`/`rlib`/`cdylib`
targets) replace their exact selected main-CGU object atomically and emit
`rustc`'s `native-static-libs` diagnostic for downstream C/C++ linkers.
Pinned Rust `dylib` builds, multi-TU Clang/LLD full-LTO builds, and `lyra cmake`
targets are qualified with the three production presets (`balanced`, `balanced-vm`,
and `vm-hardened`); see [AGENTS.md](AGENTS.md) for the exact qualified matrices.

For reproducible cost and blinded analysis evaluation across held-out C, Rust,
and C++17 suites (`scripts/eval_analysis_impact.py`) and real-world upstream
workloads (`scripts/corpus_benchmark.py`: `zlib 1.3.1`, C++17 `fmt 12.2.1`, and
pure-Rust `lz4_flex 0.11.5`), see [ROADMAP.md](ROADMAP.md). Static metrics and
fixed-budget LLM runs measure bounded resistance-to-cost tradeoffs, not universal
resistance or runtime secrecy.

Passes can increase runtime, stack use, build time and binary size. Measure on
your workload and test the final artifact on its intended platform before shipping.
The VM is not a sandbox, and runtime strings, constants and targets remain recoverable.

From the Lyra checkout on Linux/macOS:

```sh
cargo test --release --locked --bins
CHECKS="$(mktemp -d)"
python3 scripts/ci_smoke.py --suite smoke --lyra "$PWD/target/release/lyra" \
  --output "$CHECKS/evidence"
```

In the Windows developer PowerShell:

```powershell
cargo test --release --locked --bins
$checks = Join-Path $env:TEMP ("lyra-checks-" + [guid]::NewGuid().ToString("N"))
python scripts/ci_smoke.py --suite smoke --lyra "$PWD\target\release\lyra.exe" `
  --output "$checks\evidence"
```

Use `--suite clang` for focused C/C++ checks. Each run needs a fresh output
directory; logs and failing intermediates are retained there.

Detailed eligibility, budgets and platform checks: [maintainer guide](AGENTS.md).
Planned work: [roadmap](ROADMAP.md). Contribution rules: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[GPL-3.0-or-later](LICENSE), with a [generated-output exception](LICENSE-EXCEPTION.md)
allowing independent processed programs, including inserted runtime support, to
retain their own licenses. The exception does not exempt Lyra or its modifications.
