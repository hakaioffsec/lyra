# Lyra

Lyra obfuscates selected Rust crates through Cargo without changing their source.
It transforms LLVM IR and can also clean up selected metadata in Windows PE outputs.
Obfuscation changes representation; it does not guarantee secrecy or detection evasion.

## Build and install

Use **Rust 1.100.0**, **Python 3.12+**, and an exact **LLVM/Clang 23.1.6 development
SDK** with static libraries and headers. You also need Git, CMake, Ninja, a native
C++ compiler and your platform's SDK.

Prepare a private, patched LLVM installation, then build all three Lyra binaries:

```sh
rustup toolchain install 1.100.0 --profile minimal --component rustfmt
export RUSTUP_TOOLCHAIN=1.100.0
export LLVM_SYS_231_PREFIX="<absolute-private-prefix>"
python3 scripts/build_llvm.py --base-prefix "<absolute-stock-prefix>" \
  --prefix "$LLVM_SYS_231_PREFIX" --jobs 4
export LYRA_LLVM_BIN="$LLVM_SYS_231_PREFIX/bin"
cargo build --release --locked --bins
```

On macOS, first set `export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"`.
On Windows, use the [Visual Studio/PowerShell setup](AGENTS.md#windows-build-environment).
The compiler patch is required; keep libraries, headers and tools on the same
LLVM version. On Unix, keep the stock SDK installed because the private SDK links to it.

Keep `lyra`, `lyra_wrapper` and `lyra_linker` from the same build together.
Optionally install them with `cargo install --path . --locked`.
See the [build guide](AGENTS.md#toolchain-and-compiler-patch) for SDK requirements
and full-source builds.

## Use

Start with a small set of passes and test the result:

```sh
target/release/lyra --project ./app --output ./app-obfuscated \
  --string-enc --indirect-branch --seed 42
```

- `--bin <name>` selects a binary in a multi-binary project.
- `--crate-type cdylib` builds a C-ABI shared library.
- Repeat `--obfuscate-crate <name>` to select specific crates. Explicit selection
  replaces the default application-crate selection; host build dependencies stay untouched.
- `--target <triple>` selects a target; the default is the host. Cross-compilation
  still needs that target's Rust standard library, linker and SDK.
- `--seed <u64>` repeats transformation choices for fixed inputs, not necessarily
  final binary bytes.
- `--keep-temps` retains intermediate IR for inspection. Review it before sharing.
- `--help` lists all options.

## Passes

All passes are **off by default** and run in the order below. Unsupported inputs
are left unchanged, and each pass has selection limits. Enabling a pass does not
mean every function will be transformed.

| Flag | What it does |
|---|---|
| `--import-obfuscate` + `--import-map SYMBOL=ANCHOR` | Resolve selected imports through an explicitly chosen provider. |
| `--string-enc` | Encrypt eligible strings and decrypt them at startup. |
| `--virtualize` | Turn selected small functions into bytecode interpreted inside the original function. |
| `--function-clone` | Split calls between an original local function and a diversified copy. |
| `--block-outline` | Move eligible blocks into separate helper functions. |
| `--opaque-predicates` | Add known-outcome arithmetic guards to existing conditions. |
| `--control-flow-flatten` | Route selected functions through a state-based dispatcher. |
| `--shuffle-blocks` | Shuffle non-entry blocks before code generation. |
| `--indirect-branch` | Route branches and bounded switches through block-address tables. |
| `--indirect-call` | Decode eligible local call targets from a pointer table. |
| `--mba` **or** `--mba-advanced` | Replace integer expressions with equivalent mixed Boolean/arithmetic expressions. |
| `--constant-blind` | Encode and reconstruct selected integer literals. |

The two MBA modes are alternatives, not additional stacked passes. Virtualization
supports bounded integer/pointer code, including switches with up to 16 cases;
floating-point, vector and exception-handling instructions remain outside its subset.
VM-transformed functions skip later passes. Strings needed by TLS or marked
pre-initialization code remain plaintext.

### Import obfuscation contract

Import obfuscation needs explicit mappings:

```sh
target/release/lyra --project ./app --output ./app-obfuscated \
  --import-obfuscate --import-map selected_export=provider_anchor
```

Repeat `--import-map` for additional symbols. The anchor must be a separate,
ordinary import from the intended provider; it remains visible and keeps that
provider loaded. This is **explicit binding**, not transparent loader emulation.

- Ordinary C calls only; interposition, explicit symbol versions, weak/ordinal/
  delay-load imports and cross-image forwarding/reexports are unsupported.
- A missing export or wrong provider **terminates the process with exit code 127**.
  Binding failures can therefore occur when the call first executes.
- Do not use mapped calls in loader-locked, signal-handler or other sensitive
  startup/shutdown paths. Cross-module exclusions need explicit boundaries.
- POSIX requires PIC. Names and resolved targets remain recoverable.

Read the [import safety rules](AGENTS.md#invariants) before enabling this option.

## Windows PE options

These run **after linking**, separately from the twelve IR passes:

| Flag | What changes |
|---|---|
| `--strip-rich-header` | Removes validated Rich build metadata. |
| `--randomize-section-names` | Renames standard section labels without moving sections. |
| `--jitter-section-sizes` | Adds bounded zero padding to an eligible terminal data section. |

```sh
target/release/lyra --project ./app --output ./app-clean.exe \
  --target x86_64-pc-windows-msvc \
  --strip-rich-header --randomize-section-names --seed 42
```

Apply these options **before embedded or catalog signing**. Embedded signatures
are refused; section edits also refuse managed/system images. Applications that
depend on section labels or exact file sizes are outside the relevant option's contract.
Some inputs legitimately produce no change; Lyra reports that rather than claiming coverage.
Cargo's original output and DLL import libraries are preserved.

## Compatibility and verification

Native CI covers **Linux x86-64, macOS ARM64 and Windows x86-64 MSVC**.
Other target/artifact combinations need their own runtime validation.
`staticlib` archives currently pass through **without obfuscation**.

Passes can increase runtime, stack use, build time and binary size. Measure on
your workload and test the final artifact on its intended platform before shipping.
The VM is not a sandbox, and runtime strings, constants and targets remain recoverable.

```sh
cargo test --release --locked --bins
python3 scripts/ci_smoke.py --suite smoke --lyra "$PWD/target/release/lyra" \
  --output "<new-absolute-output-directory>"
```

Detailed eligibility, budgets and platform checks: [maintainer guide](AGENTS.md).
Planned work: [roadmap](ROADMAP.md). Contribution rules: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[GPL-3.0-or-later](LICENSE), with a [generated-output exception](LICENSE-EXCEPTION.md)
allowing independent processed programs, including inserted runtime support, to
retain their own licenses. The exception does not exempt Lyra or its modifications.
