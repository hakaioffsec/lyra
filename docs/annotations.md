# Function-Level Source Annotations (`lyra-macros` & `include/lyra.h`)

Lyra supports source-level per-function and container-level (`impl`-block and inline `mod name { ... }`) obfuscation directives for **Rust** (via the zero-dependency `lyra-macros` proc-macro crate) and per-function directives for **C / C++** (via the single-file `include/lyra.h` header). Both share one unified, zero-trace LLVM IR extractor (`src/annotations.rs` + `src/annotations.cpp`) across `lyra`, `lyra cc`, `lyra cmake`, `lyra compile-commands`, `lyra ir`, and `lyra inspect`.

Both `crates/lyra-macros` and `include/lyra.h` are dual-licensed **`MIT OR Apache-2.0`** so non-GPL target projects can depend on or vendor them cleanly.

---

## Rust Usage (`lyra-macros`)

Add `lyra-macros` to your target crate's `Cargo.toml` (zero dependencies, no LLVM requirement):

```toml
[dependencies]
lyra-macros = { path = "path/to/lyra/crates/lyra-macros" }
```

Import it as `lyra` and annotate target functions:

```rust
use lyra_macros as lyra;

/// Force opaque-dispatch VM virtualization (additive on top of base CLI/preset,
/// prioritized ahead of auto-selection, bypasses `--vm-skip-loops`, and allows
/// small 1–3 instruction functions).
#[lyra::vm]
pub fn check_license(key: u64) -> bool {
    (key ^ 0x9e37_79b9_7f4a_7c15) == 0xdead_beef_cafe_babe
}

/// Full `vm-hardened` preset; fail the Lyra build if virtualization is skipped.
#[lyra::vm(hardened, strict)]
pub fn verify_token(a: u64, b: u64) -> u64 {
    (a.wrapping_mul(0x517c_c1b7_2722_0a95) ^ b).wrapping_add(0x2545_f491_4f6c_dd1d)
}

/// Explicit per-function preset or pass list (full parity with v2 JSON overrides).
#[lyra::obfuscate(preset = "max-nonlinear")]
pub fn dispatch(cmd: u32) -> u32 {
    match cmd {
        0x11 => 0xaa,
        0x22 => 0xbb,
        _ => 0,
    }
}

/// Stackable individual pass shorthands (automatically upgrade MBA mode when
/// layered on top of `--preset balanced`).
#[lyra::flatten]
#[lyra::mba(nonlinear)]
pub fn state_step(a: u32, b: u32) -> u32 {
    if (a ^ b) & 1 != 0 { a.wrapping_add(b) } else { a ^ b }
}

/// Permanently opt out of all Lyra passes (maps to LLVM `lyra.no_obfuscate`).
#[lyra::no_obfuscate]
pub fn hot_checksum(buf: &[u8]) -> u64 {
    buf.iter().fold(0u64, |acc, &b| acc.wrapping_mul(31).wrapping_add(b as u64))
}

/// Container-level `impl`-block annotation: applies to every method in the
/// block while allowing per-method `#[lyra::no_obfuscate]` opt-outs (or
/// per-method obfuscation overrides inside a `#[lyra::no_obfuscate] impl`).
#[lyra::vm(strict)]
impl Vault {
    pub fn fold_key(&self, k: u64) -> u64 {
        (self.0 ^ k).wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }

    #[lyra::no_obfuscate]
    pub fn fast_tag(&self) -> u64 {
        self.0
    }
}

/// Container-level inline `mod` annotation: applies recursively to inner
/// synchronous functions, `impl` blocks, and nested inline modules while
/// honoring per-item `#[lyra::no_obfuscate]` opt-outs.
#[lyra::vm]
#[lyra::string_stack]
mod protocol {
    use super::lyra;

    pub fn verify_banner(input: &[u8]) -> bool {
        input == b"LYRA_SECRET_HANDSHAKE"
    }

    #[lyra::no_obfuscate]
    pub fn fast_len(input: &[u8]) -> usize {
        input.len()
    }
}
```

### Complete Rust Attribute Reference

| Attribute | Options | Behavior |
|---|---|---|
| `#[lyra::vm]` | optional `hardened` / `balanced` / `basic`; optional `strict` | Default (`#[lyra::vm]`) adds the full opaque-dispatch VM stack on top of the base CLI/preset, prioritizes the function ahead of auto-selection, clears `--vm-skip-loops`, and permits 1–3 instruction functions. `hardened` selects `vm-hardened`; `balanced` selects `balanced-vm` without loop skipping; `basic` adds bare `--virtualize`. |
| `#[lyra::no_obfuscate]` | *(none)* | Attaches persistent `lyra.no_obfuscate` (honored by all 19 passes and `lyra inspect`). Conflicts with obfuscation attributes on the same function. |
| `#[lyra::obfuscate(...)]` | `preset = "..."`, `passes = [...]`, `vm_max_functions = 1..=16`, `strict` | Full v2 per-function override (`import-obfuscate` remains top-level only). Preset-specifying annotations replace the base preset on that function; pass-only annotations add to / upgrade the base preset. |
| `#[lyra::flatten]` | `basic` / `keyed` / `distributed` (default), `strict` | Control-flow flattening (per-layer priority ahead of base layer 0). |
| `#[lyra::mba]` | `legacy` / `advanced` (default) / `nonlinear`, `strict` | Mixed Boolean-Arithmetic substitution (cleanly upgrades base MBA mode). |
| `#[lyra::mba_nonlinear]` | `strict` | Shorthand for `#[lyra::mba(nonlinear)]`. |
| `#[lyra::string_stack]` | `strict` | Per-call stack-decrypted and wiped string literals (`--string-enc --string-stack`). |
| `#[lyra::array_encode]` | `basic` / `indexed` (default), `strict` | Constant integer table encoding (`indexed` enables `--array-encode-indexed` permutation + split-share fusion). |
| `#[lyra::constant_blind]` | `int`, `fp`, `icmp` (default: all three), `strict` | Constant blinding. |
| `#[lyra::opaque_predicates]` | `basic` / `coupled` (default), `strict` | Opaque predicate branch guards. |
| `#[lyra::block_outline]` | `strict` | Acyclic block outlining. |
| `#[lyra::block_duplicate]` | `strict` | Merge-block duplication. |
| `#[lyra::indirect_branch]` | `strict` | Indirect branch / switch table rewriting. |
| `#[lyra::indirect_call]` | `strict` | Local encoded function-pointer call rewriting. |
| `#[lyra::shuffle_blocks]` | `basic` / `layout` (default), `strict` | Block / function / intra-block DAG layout shuffling. |
| `#[lyra::opaque_symbols]` | `strict` | Seeded neutral symbol and block-label renaming. |

---

## C / C++ Usage (`include/lyra.h`)

Add `-I <path/to/lyra/include>` (or vendor `include/lyra.h`, which is also bundled inside prebuilt native release archives at `include/lyra.h`) and annotate functions:

```c
#include "lyra.h"

LYRA_VM_STRICT
uint32_t check_pin(uint32_t x) {
    return (x == 0x12345678u) ? 1u : 0u;
}

LYRA_VM_HARDENED_STRICT
uint32_t verify_loop(uint32_t n, uint32_t seed) {
    uint32_t acc = seed;
    for (uint32_t i = 0; i < n; ++i) acc = (acc ^ 0x12345678u) + i * 17u;
    return acc;
}

LYRA_FLATTEN
LYRA_MBA_NONLINEAR
LYRA_ARRAY_ENCODE
LYRA_STRING_STACK_STRICT
uint32_t step(uint32_t a, uint32_t b) {
    return ((a ^ b) & 1u) ? (a + b) : (a - b);
}

LYRA_OBFUSCATE("preset=max-nonlinear,strict")
uint32_t dispatch(uint32_t cmd) { ... }

LYRA_NO_OBFUSCATE
uint32_t hot_helper(uint32_t x) { return x + 1u; }
```

Under Clang (`lyra cc` / `lyra cmake` / `lyra compile-commands`), each macro expands to `__attribute__((noinline, annotate("lyra:...")))`. Available C/C++ shorthands also include `LYRA_STRING_STACK`, `LYRA_STRING_STACK_STRICT`, `LYRA_ARRAY_ENCODE`, `LYRA_ARRAY_ENCODE_BASIC`, `LYRA_ARRAY_ENCODE_INDEXED`, and `LYRA_ARRAY_ENCODE_STRICT`. Under non-Clang compilers (GCC / plain MSVC), all macros expand to nothing so regular builds remain unaffected.

---

## Precedence, Zero-Trace Stripping & Honest Limits

### Precedence (highest to lowest)

1. CLI / profile `--exclude-function` (always wins; suppresses warnings and strict failures for excluded functions).
2. CLI / profile `--include-function` (when non-empty, functions outside it are excluded).
3. Source `#[lyra::no_obfuscate]` / `LYRA_NO_OBFUSCATE` (attaches `lyra.no_obfuscate`).
4. Explicit v2 JSON profile `overrides` (lets CI/release engineering tune a function without editing source code).
5. Source `#[lyra::...]` / `LYRA_*` annotations (automatically activate layered execution even when no CLI passes are specified; forced-VM functions auto-scale per-module VM slots up to Lyra's hard cap of 16).
6. Base CLI / preset / profile passes.

### Zero-Trace Carrier & `lyra inspect`

- **Rust carrier:** `#[inline(never)]` + comment-only `core::arch::asm!("/* lyra.attr:... */", options(nomem, nostack, preserves_flags))`. In plain `cargo build` / `cargo test`, this assembles to **0 machine bytes** with zero runtime cost on `x86_64`, `x86`, `aarch64`, `arm`, `riscv64`, and `riscv32`. Under Lyra, the marker `asm` call is deleted from LLVM IR before any pass runs.
- **C/C++ carrier:** Lyra removes every consumed `lyra:` entry from `@llvm.global.annotations` and deletes now-unused `llvm.metadata` string globals while preserving unrelated user annotations intact.
- **`lyra inspect`:** Strips markers in memory (never mutating files on disk), reports per-function `annotations` and `summary.annotated_functions`, evaluates forced-VM eligibility accurately, and prioritizes forced-VM functions in starter v2 profiles.

### Non-Negotiable Safety Contracts & Strict Mode

- **Fail-closed by default:** Source annotations never override ABI, unwinding, or IR safety invariants. If an annotated `#[lyra::vm]` / `LYRA_VM` function contains unsupported nested Windows MSVC funclets or non-alloca SSA capture into MSVC funclets, extended/quad FP (`half`/`fp128`), wide/ABI/scalable SIMD vectors, `i128` external calls, a variadic function definition, real inline assembly, or exceeds VM block/instruction/register/16-function budgets, Lyra keeps it native and prints a clear `[lyra warning]` to stderr.
- **Strict mode:** Pass `strict` in the annotation (`#[lyra::vm(strict)]`, `LYRA_VM_STRICT`) or pass `--strict-annotations` on the CLI (`lyra`, `lyra cargo`, `lyra cc`, `lyra shim`, `lyra cmake`, `lyra compile-commands`, `lyra ir`) to fail the build whenever an active source annotation is skipped.
- **Rust item constraints:** Standalone functions, inherent/trait `impl` blocks (with at least one synchronous method), and inline `mod name { ... }` blocks (with at least one synchronous function or eligible `impl`/nested inline `mod`; per-item `#[lyra::no_obfuscate]` opts out of an annotated container, and per-item obfuscation macros override `#[lyra::no_obfuscate] impl` or `#[lyra::no_obfuscate] mod`) are supported. Out-of-line `mod name;` declarations, empty inline `mod name {}` blocks, `const fn`, `async fn`, empty/method-less `impl` blocks, body-less declarations, non-`fn`/`impl`/`mod` items, and conflicting `#[inline]` / `#[inline(always)]` are rejected at macro expansion time. Crates with `#![forbid(unsafe_code)]` cannot expand `unsafe { core::arch::asm!(...) }` (use v2 JSON profiles or `#[deny(unsafe_code)]` instead, which `lyra-macros` satisfies locally via `#[allow(unsafe_code)]`).
