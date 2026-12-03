// Copyright (c) 2025 Hakai Offensive Security.
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the
// Free Software Foundation, either version 3 or (at your option) any later
// version. See LICENSE and the generated-output permission in LICENSE-EXCEPTION.md.
//
// Per-build seed management.
//
// Every pass that uses randomness goes through `seed::for_pass(...)`.
// Behaviour:
//
//   * If the `LYRA_SEED` env var is set to a valid u64, each pass derives
//     its RNG seed deterministically from `(LYRA_SEED, pass_name,
//     module_name, module_source)` via FNV-1a 64. This fixes the RNG stream
//     for pinned inputs and dependencies; final artifact reproducibility
//     still requires separate pipeline/toolchain verification.
//
//   * If `LYRA_SEED` is unset, each pass pulls entropy from the OS via
//     `rand::rng()`. Fresh entropy does not guarantee different artifacts:
//     eligibility, selected variants and backend folding can leave bytes equal.
//
// The CLI flag `--seed <u64>` sets `LYRA_SEED` on the cargo invocation;
// the wrapper inherits it, and `lyra __obfuscate-ir` subprocesses read
// it directly via this helper.

use rand::rngs::StdRng;
use rand::SeedableRng;

/// Returns a seeded [`StdRng`] appropriate for the given pass on the
/// given module.
///
/// `pass_name` is a short identifier for the pass (e.g. `"shuffle_blocks"`).
/// `module_name` / `module_source` should come from the module being
/// transformed so different modules under the same seed get independent
/// streams.
pub fn for_pass(pass_name: &str, module_name: &str, module_source: &str) -> StdRng {
    if let Ok(raw) = std::env::var("LYRA_SEED") {
        if let Ok(master) = raw.parse::<u64>() {
            let input = format!(
                "{}::{}::{}::{}",
                master, pass_name, module_name, module_source
            );
            return StdRng::seed_from_u64(fnv1a64(&input));
        }
    }
    // Fall through to non-deterministic entropy.
    let mut os = rand::rng();
    StdRng::from_rng(&mut os)
}

/// Post-link randomness uses explicit CLI seed and stable image metadata, not
/// process environment, output paths, linker timestamps, or IR module names.
pub fn for_post_link(master: Option<u64>, pass_name: &str, input: &[u8]) -> StdRng {
    if let Some(master) = master {
        let domain = fnv1a64(pass_name);
        let keyed = extend_fnv1a64(domain, &master.to_le_bytes());
        return StdRng::seed_from_u64(extend_fnv1a64(keyed, input));
    }
    StdRng::from_rng(&mut rand::rng())
}

fn fnv1a64(input: &str) -> u64 {
    extend_fnv1a64(0xcbf29ce484222325, input.as_bytes())
}

fn extend_fnv1a64(mut h: u64, input: &[u8]) -> u64 {
    const PRIME: u64 = 0x100000001b3;
    for &b in input {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngExt;

    #[test]
    fn existing_fnv_identity_stays_unchanged() {
        assert_eq!(fnv1a64(""), 0xcbf29ce484222325);
        assert_eq!(fnv1a64("hello"), 0xa430d84680aabd0b);
    }

    #[test]
    fn post_link_stream_is_repeatable_and_separated_by_seed_domain_and_input() {
        let sample =
            |seed, domain, input| for_post_link(Some(seed), domain, input).random::<[u8; 32]>();
        let first = sample(0, "pe_section_names", b"section table");
        assert_eq!(first, sample(0, "pe_section_names", b"section table"));
        assert_ne!(first, sample(1, "pe_section_names", b"section table"));
        assert_ne!(first, sample(0, "another_domain", b"section table"));
        assert_ne!(first, sample(0, "pe_section_names", b"other table"));
    }
}
