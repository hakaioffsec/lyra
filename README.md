# Lyra

Lyra is an LLVM IR obfuscator for Rust, C, and C++ that transforms compiled code without modifying application source. It supports Cargo, Clang, CMake, textual LLVM IR, and optional Windows PE post-link cleanup.

Obfuscation raises analysis cost; it does not guarantee secrecy, universal analysis resistance, or detection evasion.

## Requirements

- **Rust 1.100.1** (for Rust projects or building Lyra from source)
- **Python 3.12+**
- **Prepared LLVM/Clang 23.1.6 SDK** (`LYRA_LLVM_BIN` pointing to its `bin/` directory)

Lyra uses two required LLVM 23.1.6 patches and refuses unpatched stock installations. See [docs/building.md](docs/building.md) to prepare the SDK from source or from a stock LLVM 23.1.6 archive.

## Install

### Prebuilt binaries

Download the archive for `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, or `x86_64-pc-windows-msvc` from [GitHub Releases](https://github.com/hakaioffsec/lyra/releases) and verify it against `SHA256SUMS.txt`, or install via [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall):

```sh
cargo binstall lyra-ir
```

Each archive bundles `lyra`, `lyra_linker`, and `lyra_wrapper` together in `bin/` alongside `scripts/build_llvm.py` and `patches/` so you can prepare your local LLVM 23.1.6 SDK without cloning the repository.

### From crates.io or source

Raw `cargo install lyra-ir` compiles the native C++/LLVM bridges and requires `LLVM_SYS_231_PREFIX` pointing to an already-prepared LLVM 23.1.6 SDK (plus static MSVC CRT flags on Windows). See [docs/building.md](docs/building.md) for step-by-step Linux, macOS, and Windows build instructions.

## Quick start

Ensure `LYRA_LLVM_BIN` points to your prepared LLVM 23.1.6 `bin/` directory.

### Rust (Cargo)

```sh
lyra --project ./my-app --output ./my-app-obf --preset balanced-vm --seed 42
```

### CMake (no `CMakeLists.txt` edits)

```sh
lyra cmake --source . --build build --preset balanced-vm --seed 42
```

### C / C++ (single translation unit)

```sh
lyra cc --preset balanced --seed 42 -- \
  "$LYRA_LLVM_BIN/clang++" -std=c++17 -O2 -c example.cpp -o example.o
"$LYRA_LLVM_BIN/clang++" example.o -o example
```

### Textual LLVM IR

```sh
lyra ir --input input.ll --output output.ll --preset vm-hardened --seed 42
```

### Windows PE post-link cleanup

```powershell
lyra pe --input .\app.exe --output .\app-clean.exe `
  --strip-rich-header --randomize-section-names --jitter-section-sizes --seed 42
```

All passes are off by default. Use `--help`, `lyra cc --help`, `lyra cmake --help`, `lyra ir --help`, or `lyra pe --help` for full CLI flags.

## Presets

| Preset | Purpose |
|---|---|
| `balanced` | Low-overhead default hardening across data, CFG, MBA, constants, and symbols (no VM or flattening). |
| `balanced-vm` | Adds opaque-dispatch VM on loop-free/cold functions (`--vm-skip-loops`) while keeping hot loops native. |
| `vm-hardened` | Focused opaque-dispatch VM hardening (including eligible loop functions), array/string encoding, and RSA-512 constant/comparison blinding. |
| `max-advanced` | Full 17-pass non-import stack with linear `--mba-advanced`. |
| `max-nonlinear` | Full 17-pass non-import stack with nonlinear polynomial `--mba-nonlinear`. |

Presets work across Cargo, `lyra cc`, `lyra cmake`, and `lyra ir`, and combine with `--profile`, `--include-function`, `--exclude-function`, and `--import-obfuscate`. See [docs/passes.md](docs/passes.md) for the exact pass list and pipeline order.

## Documentation

- [docs/building.md](docs/building.md): Preparing the patched LLVM 23.1.6 SDK (`--base-prefix`, full source, `--with-lld` for full LTO) and building Lyra on Linux, macOS, and Windows.
- [docs/frontends.md](docs/frontends.md): Rust crate types (`bin`, `cdylib`, `dylib`, `staticlib`), `lyra cc`, `lyra cmake`, Visual Studio `CMakePresets.json`, PCH, C++20 named modules, full LTO, JSON profiles, function selection, and Windows PE options.
- [docs/passes.md](docs/passes.md): All 18 opt-in passes in pipeline order, virtualization modifiers, supported subsets, and the import obfuscation contract.
- [AGENTS.md](AGENTS.md): Maintainer invariants, budgets, and qualification matrices.
- [ROADMAP.md](ROADMAP.md): Measured corpus benchmarks, held-out evaluations, evidence limits, and roadmap.
- [CHANGELOG.md](CHANGELOG.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Platform support and verification

Native CI qualifies **Linux x86-64**, **macOS ARM64**, and **Windows x86-64 MSVC** (plus Windows GNU MSVCRT/UCRT for Clang C/C++). Pinned Rust `dylib`, multi-TU Clang/LLD full-LTO, and `lyra cmake` builds are qualified with `balanced`, `balanced-vm`, and `vm-hardened`.

Run the test and smoke suite locally from a checkout:

```sh
cargo test --release --locked --bins
CHECKS="$(mktemp -d)"
python3 scripts/ci_smoke.py --suite smoke --lyra "$PWD/target/release/lyra" --output "$CHECKS/evidence"
```

Passes can increase runtime, stack usage, build time, and binary size. Measure on your own workload and test outputs on the target platform before shipping.

## License

[GPL-3.0-or-later](LICENSE), with a [generated-output exception](LICENSE-EXCEPTION.md) allowing independent processed programs, including inserted runtime support, to retain their own licenses. The exception does not exempt Lyra or its modifications.
