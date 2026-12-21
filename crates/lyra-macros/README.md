# lyra-macros

Zero-dependency procedural attribute macros for per-function and container-level (`impl` block and inline `mod { ... }`) obfuscation control with [Lyra](https://github.com/hakaioffsec/lyra).

## Usage

Add `lyra-macros` to your `Cargo.toml` (it has **zero dependencies**, requires **no LLVM**, and compiles cleanly in plain `cargo build` / `cargo test` with zero machine-code overhead):

```rust
use lyra_macros as lyra;

#[lyra::vm]
pub fn check_license(key: u64) -> u32 {
    // Forced opaque-dispatch VM virtualization (bypasses --vm-skip-loops,
    // prioritized ahead of auto-selected functions).
    ((key ^ 0x9e37_79b9_7f4a_7c15).rotate_left(13) as u32) & 1
}

#[lyra::vm(hardened, strict)]
pub fn verify_token(x: u64, y: u64) -> u64 {
    // Full vm-hardened preset; fails the Lyra build if virtualization is skipped.
    (x.wrapping_mul(0x517c_c1b7_2722_0a95) ^ y).wrapping_add(0x2545_f491_4f6c_dd1d)
}

#[lyra::obfuscate(preset = "max-nonlinear")]
pub fn critical_dispatch(cmd: u32) -> u32 {
    match cmd {
        0x11 => 0xaa,
        0x22 => 0xbb,
        _ => 0,
    }
}

#[lyra::flatten]
#[lyra::mba(nonlinear)]
pub fn state_step(a: u32, b: u32) -> u32 {
    if (a ^ b) & 1 != 0 { a.wrapping_add(b) } else { a ^ b }
}

#[lyra::no_obfuscate]
pub fn hot_inner_loop(buf: &[u8]) -> u64 {
    buf.iter().fold(0u64, |acc, &b| acc.wrapping_mul(31).wrapping_add(b as u64))
}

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
```

## Available Attributes

| Attribute | Effect |
|---|---|
| `#[lyra::vm]` | Force opaque-dispatch VM on this function (additive on top of base CLI/preset, bypasses `--vm-skip-loops`). |
| `#[lyra::vm(hardened)]` / `balanced` / `basic` | Explicit VM preset (`vm-hardened`, `balanced-vm` without loop-skipping, or bare `virtualize`). Add `, strict` to fail the Lyra build if virtualization cannot be applied. |
| `#[lyra::no_obfuscate]` | Opt out completely (maps to LLVM `lyra.no_obfuscate`). |
| `#[lyra::obfuscate(preset = "...", passes = [...], strict)]` | Full per-function preset/pass override (same pass names as v2 JSON profiles, excluding top-level `import-obfuscate`). |
| `#[lyra::flatten]` (`basic` / `keyed` / `distributed`) | Control-flow flattening (default: keyed distributed). |
| `#[lyra::mba]` (`legacy` / `advanced` / `nonlinear`) / `#[lyra::mba_nonlinear]` | Mixed Boolean-Arithmetic substitution (default: `advanced`). |
| `#[lyra::constant_blind]` (`int` / `fp` / `icmp`) | Constant blinding (default: integer + FP + RSA-512 icmp). |
| `#[lyra::opaque_predicates]` (`basic` / `coupled`) | Opaque predicate guards (default: parameter-coupled). |
| `#[lyra::block_outline]`, `#[lyra::block_duplicate]` | Block outlining / merge-block duplication. |
| `#[lyra::indirect_branch]`, `#[lyra::indirect_call]` | Indirect branch / indirect call rewriting. |
| `#[lyra::shuffle_blocks]` (`basic` / `layout`) | Block/DAG layout shuffling (default: `layout`). |
| `#[lyra::opaque_symbols]` | Neutral seeded symbol/label renaming. |
| `#[lyra::string_stack]` (`strict`) | Stack-ephemeral string decryption with zero-on-exit wiping (`--string-enc --string-stack`). |
| `#[lyra::array_encode]` (`basic` / `indexed`, `strict`) | Read-only local integer array encoding (default: `indexed`). |

## Contracts & Limits

- **Zero overhead without Lyra:** Expands to `#[inline(never)]` plus a comment-only `core::arch::asm!("/* lyra.attr:... */", options(nomem, nostack, preserves_flags))` statement that assembles to 0 bytes in plain `cargo build`/`cargo test` and is stripped completely by Lyra before any pass runs.
- **Safety remains fail-closed:** `#[lyra::vm]` bypasses `--vm-skip-loops`, permits small (1–3 instruction) functions, and prioritizes the function ahead of auto-selection, up to Lyra's hard per-module cap of 16 virtualized functions. Functions with unsupported IR constructs (nested Windows MSVC funclets or non-alloca SSA capture into MSVC funclets, extended/quad FP such as `half`/`fp128`, `i128` external calls, variadic function definitions, real inline assembly, or exceeding block/instruction/register budgets) remain unchanged and emit a warning — or fail the build under `strict` / `--strict-annotations`.
- **Supported & unsupported Rust item forms:** Supports standalone functions, inherent/trait `impl` blocks, and inline `mod name { ... }` blocks (recursing into inner functions, `impl` blocks, and nested inline `mod` blocks while preserving non-function items and honoring per-item `#[lyra::no_obfuscate]` opt-outs or per-item overrides inside `#[lyra::no_obfuscate]` containers). Rejects out-of-line `mod name;` declarations, `const fn`, `async fn`, empty/function-less `impl` or `mod` blocks, body-less declarations, non-`fn`/`impl`/`mod` items, `#[inline]` / `#[inline(always)]`, and crates with `#![forbid(unsafe_code)]` (crate-level `forbid` cannot be overridden by `#[allow(unsafe_code)]`).

## License

Dual-licensed under `MIT OR Apache-2.0`.
