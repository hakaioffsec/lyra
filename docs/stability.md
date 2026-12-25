# Stability & Compatibility Guarantees (`1.x`)

Starting with **Lyra `1.0.0`**, Lyra follows Semantic Versioning (`MAJOR.MINOR.PATCH`) for its public CLI modes, profile schemas, machine-readable JSON outputs, and source annotation APIs.

## Covered by `1.x` stability

### 1. Public CLI subcommands and presets

- Subcommands: `lyra` (default Cargo build), `lyra cargo`, `lyra cc`, `lyra cmake`, `lyra shim`, `lyra compile-commands`, `lyra ir`, `lyra inspect`, `lyra pe`, and `lyra doctor`.
- Named presets: `balanced`, `balanced-vm`, `vm-hardened`, `max-advanced`, and `max-nonlinear`.
- Existing pass flags and mode flags remain accepted throughout `1.x`. Within `1.x`, new optional flags or passes may be added, and preset internals may be refined to improve resistance-to-cost without breaking existing invocations or safety contracts.

### 2. Machine-readable JSON contracts (`schema_version: 1`)

Every `--json` / structured output carries an explicit integer `schema_version`:

| Surface | Current schema | Contract |
|---|---|---|
| `lyra doctor --json` | `schema_version: 1` | Top-level status, host, sibling binaries, LLVM SDK receipt/full-LTO checks, `include/lyra.h` discovery, and Rust toolchain checks. |
| `lyra inspect --json` | `schema_version: 1` | Module/function linkage names, loop/EH/VM eligibility, cost/skip diagnostics, and table-exposure advisories. |
| `lyra shim --json` | `schema_version: 1` | Emitted shim paths (`cc`, `cxx`, `cl`, optional `cc_ld`, `cxx_ld`, `lld_link`), `full_lto` / `compile_and_link` flags, and generated file paths. |
| `lyra compile-commands --json` | `schema_version: 1` | Per-TU replay counts, status, and output paths. |
| `LYRA_COVERAGE` JSONL | `schema_version: 1` | Per-pass `considered`, `eligible`, `transformed`, `skipped`, and `skip_reasons` records. |

Within `schema_version: 1`, Lyra may add new optional fields (consumers should ignore unknown keys) and will never remove or incompatibly retype existing fields without bumping `schema_version`.

### 3. Pass profile schemas (`version: 1` and `version: 2`)

- Version-1 (`"version": 1`) and version-2 (`"version": 2`) JSON profiles accepted by `--profile` remain strictly validated (4 MiB size cap, unknown/duplicate key rejection, explicit pass names without leading `--`) and backwards-compatible throughout `1.x`.
- Version-1 profiles continue rejecting version-2-only keys (`preset`, `vm-max-functions`, `overrides`).

### 4. Source annotations (`lyra-macros` `1.x` & `include/lyra.h`)

- `crates/lyra-macros` (`MIT OR Apache-2.0`, zero runtime or build dependencies) commits to stable Rust proc-macro attribute names and argument forms documented in [docs/annotations.md](annotations.md): `#[lyra::vm]`, `#[lyra::obfuscate(...)]`, `#[lyra::no_obfuscate]`, `#[lyra::flatten]`, `#[lyra::mba]`, `#[lyra::mba_nonlinear]`, `#[lyra::string_stack]`, `#[lyra::array_encode]`, `#[lyra::constant_blind]`, `#[lyra::opaque_predicates]`, `#[lyra::block_outline]`, `#[lyra::block_duplicate]`, `#[lyra::indirect_branch]`, `#[lyra::indirect_call]`, `#[lyra::shuffle_blocks]`, and `#[lyra::opaque_symbols]`.
- `include/lyra.h` (`MIT OR Apache-2.0`) commits to the corresponding C/C++ `LYRA_*` macros and safe no-op expansion under non-Clang compilers.

## Pinned toolchain status (audited 2026-12-23)

- **Rust:** `1.101.0` (reference pin; matches the latest upstream Rust stable release `1.101.0` / LLVM `23.1.8` as of 2026-12-24), plus Rust nightly toolchains backed by LLVM 23 (selected via `--toolchain`, `+nightly`, `RUSTUP_TOOLCHAIN`, or `rust-toolchain.toml`; incompatible LLVM major versions fail closed).
- **LLVM / Clang:** Private schema-4 patched LLVM `23.1.6` SDK (`scripts/build_llvm.py`). Although upstream LLVM has released `llvmorg-23.1.8` (2026-12-15), both required upstream fixes — LLVM PR `#246408` (*CodeGenPrepare static-alloca GEP unmerging across `indirectbr`*) and LLVM PR `#250885` (*Clang driver `-MJ` preservation during `-###` dry runs*) — remain **open** upstream as of 2026-12-23. Lyra therefore continues requiring the prepared schema-4 LLVM `23.1.6` SDK rather than an unpatched stock toolchain.

## Explicit non-guarantees

- **Byte-for-byte reproducibility across versions:** `--seed <u64>` is deterministic for fixed inputs and a fixed Lyra version + SDK, not across Lyra releases.
- **Internal IR helpers & pass-private metadata:** Internal symbol prefixes (`__lyra_*`), temporary pass attributes, and exact synthesized IR shapes are implementation details.
- **Security & analysis claims:** Lyra does not promise runtime secrecy, white-box/side-channel immunity, universal resistance against determined reverse engineering, or zero overhead. See [ROADMAP.md](../ROADMAP.md) for measured empirical benchmarks and evidence limits.
