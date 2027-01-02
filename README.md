# Lyra

Lyra is an LLVM IR obfuscator for Rust, C, and C++ built to deliver fast, optimized obfuscation hardened against modern automated and LLM-led reverse engineering—including symbolic and concolic execution, binary-to-IR lifting, SMT solvers (such as Z3 and Bitwuzla), and micro-emulation/tracing frameworks (such as Unicorn). Its virtualization pass is specifically designed to resist LLM-led analysis and trace-based devirtualization while preserving practical runtime performance and native ABI/EH contracts. It transforms compiled code without modifying application source and supports Cargo (`lyra` and `lyra cargo` pass-through), Clang (`lyra cc`, `--whole-program-lto`, and drop-in `lyra shim` wrappers), CMake, `compile_commands.json` replay, textual LLVM IR, and optional Windows PE post-link cleanup.

Obfuscation raises analysis cost; it does not guarantee secrecy, universal analysis resistance, or detection evasion.

![Plain clang++ -O2 vs Lyra --preset vm-hardened ARM64 CFG and Ghidra 12.2 decompilation](docs/assets/cfg-before-after.png)

<details>
<summary>IDA Pro 9.1 Graph View — threaded VM dispatcher &amp; jump-table mesh (<code>td_tier_policy</code>, <code>--preset vm-hardened</code>, 116 blocks / 8,818 insns / 26 indirect branches)</summary>

![Lyra --preset vm-hardened in IDA Pro 9.1 Graph View](docs/assets/ida-vm-graph.png)

</details>

![Runtime overhead across real unmodified OSS workloads including rust-analyzer, sqlite3, fmt, lz4_flex, zlib, and serde_json](docs/assets/perf-benchmarks.png)

![Blind agentic LLM-RE evaluation on stripped Linux x86-64 maxproj across gpt-6.3-astra and gemini-4-carbon with Karyo v0.3.0+ and IDA Pro 9.1](docs/assets/blind-llm-eval.png)

## Requirements

- **Rust 1.101.0** (reference pin for building Lyra from source and Rust projects) **or a Rust nightly toolchain backed by LLVM 23** (for Cargo / `lyra cargo` / `lyra inspect --project` via `--toolchain nightly`, `+nightly`, `RUSTUP_TOOLCHAIN`, or `rust-toolchain.toml`; incompatible LLVM major versions fail closed)
- **Python 3.12+**
- **Prepared LLVM/Clang 23.1.6 SDK** (`LYRA_LLVM_BIN` pointing to its `bin/` directory)

Lyra uses two required LLVM 23.1.6 patches and refuses unpatched stock installations. See [docs/building.md](docs/building.md) to prepare the SDK from source or from a stock LLVM 23.1.6 archive.

## Install

### Prebuilt binaries

Download the archive for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`, or `aarch64-pc-windows-msvc` from [GitHub Releases](https://github.com/hakaioffsec/lyra/releases) and verify it against `SHA256SUMS.txt`, or install via [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall):

```sh
cargo binstall lyra-ir
```

Windows `x86_64-pc-windows-{gnu,gnullvm}` and `aarch64-pc-windows-{gnu,gnullvm}` hosts automatically receive the matching static-CRT (`/MT`) Windows archive through `cargo-binstall` (with no MSVC runtime DLL dependency). Prebuilt Intel macOS (`x86_64-apple-darwin`) and static musl Linux host binaries are not published because GitHub retired Intel macOS runners and upstream LLVM does not ship static musl SDKs; see [docs/building.md](docs/building.md) to build from source or [docs/cross-compiling.md](docs/cross-compiling.md) to target musl or Windows GNU via cross-compilation.

Each archive bundles `lyra`, `lyra_linker`, and `lyra_wrapper` together in `bin/` alongside `include/lyra.h`, `scripts/build_llvm.py`, and `patches/` so you can use C/C++ annotations and prepare your local LLVM 23.1.6 SDK without cloning the repository.

### From crates.io or source

Raw `cargo install lyra-ir` compiles the native C++/LLVM bridges and requires `LLVM_SYS_231_PREFIX` pointing to an already-prepared LLVM 23.1.6 SDK (plus static MSVC CRT flags on Windows). See [docs/building.md](docs/building.md) for step-by-step Linux, macOS, and Windows build instructions.

## Quick start

Ensure `LYRA_LLVM_BIN` points to your prepared LLVM 23.1.6 `bin/` directory, and verify your environment:

```sh
lyra doctor
```

### Rust (Cargo)

```sh
lyra --project ./my-app --output ./my-app-obf --preset balanced-vm --seed 42
```

Or pass arbitrary Cargo subcommands and flags directly (`build`, `test`, `run`, `bench`, `rustc`), including LLVM-23 Rust nightly toolchains:

```sh
lyra cargo --preset balanced-vm --seed 42 -- build --release --features custom
lyra cargo --preset balanced-vm --seed 42 -- +nightly build --release
```

Human diagnostics are emitted to `stderr` via structured lowercase colored `tracing` logs (configurable via `LYRA_LOG` / `RUST_LOG` and `LYRA_COLOR=always|never` / `NO_COLOR`), leaving `stdout` strictly clean for `--json` and `LYRA_COVERAGE` machine-readable outputs.

### CMake (no `CMakeLists.txt` edits)

```sh
lyra cmake --source . --build build --preset balanced-vm --seed 42
```

### Compiler shims (Make / Meson / Autotools / Ninja / `cc-rs`)

```sh
lyra shim --output-dir ./lyra-shims --preset balanced-vm --seed 42 --compile-and-link
CC=./lyra-shims/lyra-clang CXX=./lyra-shims/lyra-clang++ make
```

### C / C++ (`compile_commands.json` replay — Meson, Bazel, Bear, Ninja, CMake)

```sh
lyra compile-commands --database ./build/compile_commands.json \
  --output-dir ./build-obf --preset balanced-vm --seed 42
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

### Inspect IR, C/C++ databases, or Cargo projects and emit a starter v2 profile

```sh
lyra inspect --input input.ll --emit-profile starter.json
lyra inspect --project ./my-crate --emit-profile starter.json
lyra inspect --compile-commands ./build/compile_commands.json --emit-profile starter.json
```

### Function-level source annotations (`lyra-macros` & `include/lyra.h`)

Force VM virtualization, opt out hot loops, or assign per-function, `impl`-block, or inline `mod` passes directly in Rust or C/C++ with zero runtime overhead when building without Lyra (both `crates/lyra-macros` and `include/lyra.h` are dual-licensed `MIT OR Apache-2.0`):

```rust
use lyra_macros as lyra;

#[lyra::vm(strict)]
pub fn verify_key(x: u64) -> bool {
    (x ^ 0x9e37_79b9_7f4a_7c15) == 0xdead_beef_cafe_babe
}

#[lyra::flatten]
#[lyra::mba(nonlinear)]
pub fn mix_state(a: u32, b: u32) -> u32 { ... }

#[lyra::no_obfuscate]
pub fn hot_checksum(buf: &[u8]) -> u64 { ... }
```

See [docs/annotations.md](docs/annotations.md) for all Rust attributes, `include/lyra.h` C/C++ macros, precedence, and `--strict-annotations`.

### Windows PE post-link cleanup

```powershell
lyra pe --input .\app.exe --output .\app-clean.exe `
  --strip-rich-header --randomize-section-names --jitter-section-sizes --seed 42
```

All passes are off by default. Use `--help`, `lyra doctor --help`, `lyra inspect --help`, `lyra cargo --help`, `lyra cc --help`, `lyra shim --help`, `lyra cmake --help`, `lyra compile-commands --help`, `lyra ir --help`, or `lyra pe --help` for full CLI flags.

## Presets

| Preset | Purpose |
|---|---|
| `balanced` | Low-overhead default hardening across data, CFG, MBA, constants, and symbols (no VM or flattening). |
| `balanced-vm` | Adds opaque-dispatch VM on loop-free and small constant-bounded-loop (`<= 16` trips) cold functions (`--vm-skip-loops`) while keeping hot/unbounded loops native. |
| `vm-hardened` | Focused opaque-dispatch VM hardening (including eligible loop functions), array/string encoding, and RSA-512 constant/comparison blinding. |
| `max-advanced` | Full 18-pass non-import stack with linear `--mba-advanced`. |
| `max-nonlinear` | Full 18-pass non-import stack with nonlinear polynomial `--mba-nonlinear`. |

Presets work across Cargo (`lyra`, `lyra cargo`), `lyra cc`, `lyra shim`, `lyra cmake`, `lyra compile-commands`, and `lyra ir`, and combine with `--profile`, `--include-function`, `--exclude-function`, and `--import-obfuscate`.

## Passes

All 19 opt-in IR passes run in fixed order (off by default); see [docs/passes.md](docs/passes.md) for modifiers, VM options, supported subsets, and contracts.

| Flag | Summary |
|---|---|
| `--import-obfuscate` | Resolve explicitly mapped C imports at runtime through an anchor provider (`--import-map`). |
| `--array-encode` | Keep eligible constant integer tables encoded (`--array-encode-indexed` adds permutation and split-share fusion). |
| `--string-enc` | Encrypt eligible byte and selected wide strings (startup, `--string-lazy`, or `--string-stack`). |
| `--virtualize` | Compile bounded functions to private bytecode (`--vm-superinstructions`, `--vm-handler-diversify`, `--vm-handler-nonlinear`, `--vm-keyed-bytecode`, `--vm-opaque-dispatch`, `--vm-skip-loops`, `--vm-max-functions`). |
| `--function-clone` | Split local calls between an original function and an MBA-diversified clone. |
| `--function-merge` | Merge compatible local functions behind a seeded dispatcher (`--function-merge-heterogeneous`). |
| `--arg-encode` | Bijectively encode scalar arguments and returns across local calls (`--arg-pack`). |
| `--block-outline` | Outline eligible single-block or acyclic multi-block regions into helper functions. |
| `--block-duplicate` | Duplicate eligible multi-predecessor merge blocks with MBA diversification. |
| `--opaque-predicates` | Guard branches with known-outcome predicates (`--opaque-predicates-coupled`). |
| `--control-flow-flatten` | Route eligible functions and switches through a state dispatcher (`--flatten-keyed`, `--flatten-distributed`). |
| `--shuffle-blocks` | Shuffle non-entry blocks (`--shuffle-layout` also shuffles module order and pure SSA scheduling). |
| `--indirect-branch` | Route branches and switches through encoded block-address tables. |
| `--indirect-global` | Route local data references through immutable pointer tables (`--indirect-global-extended`). |
| `--indirect-call` | Load local call targets from an encoded pointer table. |
| `--gep-offset` | Encode nonzero structure/array offsets (`--gep-dynamic` adds dynamic strides). |
| `--mba` / `--mba-advanced` / `--mba-nonlinear` | Mutually exclusive fixed, linear truth-table, or polynomial MBA substitution. |
| `--constant-blind` | Blind integer literals (`--constant-blind-fp` for floats, `--constant-blind-icmp` for RSA-512 comparisons/switches). |
| `--opaque-symbols` | Rename eligible internal symbols and Lyra block labels to neutral seeded identifiers. |

Post-link Windows PE options (`lyra pe` or Cargo): `--strip-rich-header`, `--randomize-section-names`, `--jitter-section-sizes`.

## Documentation

- [docs/building.md](docs/building.md): Preparing the patched LLVM 23.1.6 SDK (`--base-prefix`, full source, `--with-lld` for full LTO) and building Lyra on Linux, macOS, and Windows.
- [docs/annotations.md](docs/annotations.md): Function-level Rust macros (`crates/lyra-macros`: `#[lyra::vm]`, `#[lyra::obfuscate(...)]`, `#[lyra::no_obfuscate]`, etc.), C/C++ `include/lyra.h`, precedence, and `--strict-annotations`.
- [docs/frontends.md](docs/frontends.md): Rust crate types (`bin`, `cdylib`, `dylib`, `staticlib`), `lyra cargo`, `lyra cc`, `lyra shim`, `lyra cmake`, Visual Studio `CMakePresets.json`, PCH, C++20 named modules, full LTO, JSON profiles, function selection, and Windows PE options.
- [docs/cross-compiling.md](docs/cross-compiling.md): Cross-compiling Rust, C, and C++ targets (`linux-musl`, `linux-gnu`, `windows-gnullvm`) using Zig or `cross` containers.
- [docs/passes.md](docs/passes.md): All 19 opt-in passes in pipeline order, virtualization modifiers, supported subsets, and the import obfuscation contract.
- [docs/stability.md](docs/stability.md): Semantic Versioning `1.x` compatibility guarantees for CLI modes, `schema_version: 1` JSON contracts, v1/v2 pass profiles, `lyra-macros` / `include/lyra.h`, and audited upstream toolchain status.
- [AGENTS.md](AGENTS.md): Maintainer invariants, budgets, and qualification matrices.
- [ROADMAP.md](ROADMAP.md): Measured corpus benchmarks, held-out evaluations, evidence limits, and roadmap.
- [CHANGELOG.md](CHANGELOG.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Platform support and verification

Native CI qualifies **Linux x86-64** (including static `x86_64-unknown-linux-musl` Rust/C smoke), **Linux ARM64** (including static `aarch64-unknown-linux-musl` Rust/C smoke), **macOS ARM64**, **Windows x86-64 MSVC** (plus CI-enforced Windows `gnullvm` UCRT Rust executable & `cdylib` smoke and `gnullvm` UCRT / `gnu` MSVCRT Clang/PCH/wide-string C/C++ suites via pinned LLVM-MinGW 23.1.6), and **Windows ARM64 MSVC** (`aarch64-pc-windows-msvc`, plus CI-enforced Windows ARM64 `aarch64-pc-windows-gnullvm` UCRT Rust executable & `cdylib` smoke and Clang/PCH/wide-string C/C++ suites via pinned LLVM-MinGW 23.1.6 ARM64). Pinned Rust `dylib`, multi-TU Clang/LLD full-LTO, `lyra cmake`, `lyra shim`, and `lyra compile-commands` builds are qualified with `balanced`, `balanced-vm`, and `vm-hardened`.

Run the test and smoke suite locally from a checkout:

```sh
cargo test --release --locked --bins
CHECKS="$(mktemp -d)"
python3 scripts/ci_smoke.py --suite smoke --lyra "$PWD/target/release/lyra" --output "$CHECKS/evidence"
```

Passes can increase runtime, stack usage, build time, and binary size. Measure on your own workload and test outputs on the target platform before shipping.

## License

[GPL-3.0-or-later](LICENSE), with a [generated-output exception](LICENSE-EXCEPTION.md) allowing independent processed programs, including inserted runtime support, to retain their own licenses. The exception does not exempt Lyra or its modifications.
