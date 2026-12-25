# Building Lyra and Preparing the LLVM SDK

Lyra requires **Rust 1.101.0**, **Python 3.12+**, and a prepared **LLVM/Clang 23.1.6** SDK containing Lyra's required compiler patches.

## What the LLVM directories mean

| Directory | Meaning |
|---|---|
| **Stock SDK** (`--base-prefix`, optional) | An untouched upstream LLVM 23.1.6 installation containing `bin/llvm-config`, headers, and static libraries. Not an LLVM source checkout or just its `bin` directory. |
| **Private SDK** (`--prefix`) | The patched installation created for Lyra. `LLVM_SYS_231_PREFIX` points here; `LYRA_LLVM_BIN` points to its `bin` directory. |
| **Work directory** (`--work-dir`) | Downloaded source and compiler build files. Keep it separate from both SDK directories. |

Always pass absolute paths and fresh directories: `scripts/build_llvm.py` refuses unrelated files or an SDK prepared with different inputs rather than overwriting them. Never patch a shared stock LLVM installation in place.

## Linux and macOS (from source)

### 1. Prerequisites

**Ubuntu 24.04:**

```sh
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build python3 git curl \
  ca-certificates xz-utils pkg-config libffi-dev libzstd-dev zlib1g-dev \
  libxml2-dev liblzma-dev libedit-dev libncurses-dev
python3 --version
```

**macOS:** install Command Line Tools and [Homebrew](https://brew.sh/):

```sh
xcode-select --install
brew install cmake ninja python@3.12 git
export PATH="$(brew --prefix python@3.12)/libexec/bin:$PATH"
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
python3 --version
```

### 2. Rust toolchain and checkout

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --default-toolchain none
. "$HOME/.cargo/env"
rustup toolchain install 1.101.0 --profile minimal --component rustfmt
export RUSTUP_TOOLCHAIN=1.101.0

mkdir -p "$HOME/src"
git clone https://github.com/hakaioffsec/lyra.git "$HOME/src/lyra"
cd "$HOME/src/lyra"
```

### 3. Prepare the patched LLVM 23.1.6 SDK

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

`scripts/build_llvm.py` downloads and verifies the pinned LLVM 23.1.6 source archive, applies both required compiler patches, builds LLVM/Clang, and runs compiler regressions. `llvm-config` must print `23.1.6`. Do not substitute an unpatched LLVM or mix LLVM versions.

### 4. Build and install Lyra

```sh
cargo build --release --locked --bins
cargo test --release --locked --bins
cargo install --path . --locked
```

This produces `lyra`, `lyra_wrapper`, and `lyra_linker`. Keep all three executables together and from the same build.

For subsequent terminals:

```sh
export RUSTUP_TOOLCHAIN=1.101.0
export LLVM_SYS_231_PREFIX="$HOME/.local/opt/lyra-llvm-23.1.6"
export LYRA_LLVM_BIN="$LLVM_SYS_231_PREFIX/bin"
# macOS only:
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
```

## Windows (x64 MSVC, from source)

Install Git, Python 3.12+, CMake, Ninja, rustup, and **Visual Studio 2022 Build Tools** with the **Desktop development with C++** workload and a Windows SDK:

```powershell
winget install --id Git.Git --exact
winget install --id Python.Python.3.12 --exact
winget install --id Kitware.CMake --exact
winget install --id Ninja-build.Ninja --exact
winget install --id Rustlang.Rustup --exact
winget install --id Microsoft.VisualStudio.2022.BuildTools --exact `
  --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

Open **x64 Native Tools Command Prompt for VS 2022**, then start `powershell` inside it:

```powershell
where.exe cl
python --version
rustup toolchain install 1.101.0 --profile minimal --component rustfmt
$env:RUSTUP_TOOLCHAIN = "1.101.0"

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

Match LLVM's static MSVC runtime (`/MT`) and expose the SDK library directories before Cargo commands:

```powershell
$flags = @("-C", "target-feature=+crt-static", "-Lnative=$env:LLVM_SYS_231_PREFIX\lib")
$flags += ($env:LIB -split ";" | Where-Object { $_ } | ForEach-Object { "-Lnative=$_" })
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f

cargo build --release --locked --bins
cargo test --release --locked --bins
cargo install --path . --locked
```

Restore `RUSTUP_TOOLCHAIN`, `LLVM_SYS_231_PREFIX`, `LYRA_LLVM_BIN`, and `CARGO_ENCODED_RUSTFLAGS` in new developer shells. Keep all three `.exe` binaries together. `scripts/build_llvm.py` and `scripts/clang_sdk.py` automatically retry transient Windows file-lock errors (`WinError 5` / `WinError 32`) with bounded exponential backoff when publishing SDK files.

## Faster alternative: reuse an exact stock LLVM 23.1.6 SDK

If you already have an exact, optimized LLVM 23.1.6 development SDK (including static LLVM/Clang libraries and matching headers from the [LLVM 23.1.6 release](https://github.com/llvm/llvm-project/releases/tag/llvmorg-23.1.6)), rebuild only the affected components:

```sh
STOCK="$HOME/.local/opt/llvm-23.1.6-stock"
"$STOCK/bin/llvm-config" --version

export LLVM_SYS_231_PREFIX="$HOME/.local/opt/lyra-llvm-23.1.6-targeted"
python3 scripts/build_llvm.py --base-prefix "$STOCK" \
  --prefix "$LLVM_SYS_231_PREFIX" \
  --work-dir "$HOME/.cache/lyra-llvm-23.1.6-targeted-build" --jobs 4
export LYRA_LLVM_BIN="$LLVM_SYS_231_PREFIX/bin"
```

- On Windows, use the `clang+llvm-23.1.6-x86_64-pc-windows-msvc` development archive (not the compiler-only installer) inside an x64 VS developer PowerShell.
- On Unix, keep the stock SDK directory in place: unchanged files are linked.
- A source-built Windows SDK with zlib, zstd, and libxml2 all disabled is also supported; mixed optional-dependency configurations are rejected.

## Optional full-LTO SDK (`--with-lld`)

For C/C++ full-LTO support (`-flto=full` + `--full-lto-link`), add `--with-lld` to either `scripts/build_llvm.py` route using fresh private/work directories. This builds a matching static-LLVM LLD (`ld.lld`, `ld64.lld`, or `lld-link.exe`); an existing stock LLD is not accepted.

## Verify your environment (`lyra doctor`)

After installing Lyra and exporting `LYRA_LLVM_BIN`, run:

```sh
lyra doctor
# Strict checks for Cargo + C/C++ full LTO, or machine-readable JSON:
lyra doctor --require-rust --require-lto
lyra doctor --json
```

`lyra doctor` checks that `lyra`, `lyra_wrapper`, and `lyra_linker` are co-located, validates the schema-4 `.lyra-llvm-sdk.json` receipt and both required LLVM 23.1.6 patch digests, verifies `llc` and `clang` versions without reading user compiler settings, checks full-LTO LLD readiness, and checks the pinned Rust `1.101.0` toolchain.

## Prebuilt host targets vs. cross-compilation targets

Prebuilt GitHub Release archives are natively built and qualified on:
- `x86_64-unknown-linux-gnu`
- `aarch64-unknown-linux-gnu`
- `aarch64-apple-darwin`
- `x86_64-pc-windows-msvc` (static `/MT` CRT; also served to `x86_64-pc-windows-gnu` and `x86_64-pc-windows-gnullvm` hosts via `cargo-binstall`)

Intel macOS (`x86_64-apple-darwin`) and static `x86_64-unknown-linux-musl` host archives are not published because GitHub Actions retired Intel macOS runners and upstream LLVM does not publish static musl development SDKs. To compile **obfuscated outputs** for `x86_64-unknown-linux-musl`, `x86_64-pc-windows-gnullvm`, or other targets from a supported host, see [cross-compiling.md](cross-compiling.md); to run Lyra natively on Intel macOS, build from source on that host following the macOS steps above.
