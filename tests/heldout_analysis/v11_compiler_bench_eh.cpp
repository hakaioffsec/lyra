// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v11 ("v11_compiler_bench") — TU 2 (EH Dispatch & 80-Byte Record).
// Exercises Tier 56 adaptive Tier-3 constant-blinding headroom (12 genuine
// Tier-3 constants inside a single EH-hardened non-VM function), EH-aware
// flattening/indirect-branch/block-duplicate/--string-lazy, and chained
// 2-chunk RSA-512 @__lyra_pf_memeq over an 80-byte calibration record.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "lyra.h"

#if defined(__clang__) || defined(__GNUC__)
#define V11_NOINLINE __attribute__((noinline))
#else
#define V11_NOINLINE
#endif

extern "C" uint32_t bench_fold_export(uint32_t s0, uint32_t s1, uint32_t s2,
                                      uint32_t steps) noexcept;

namespace {

static const char BENCH_HEADER_80[81] =
    "BENCH_V11_CALIBRATION_RECORD_80B_4a7d2c9e6f180b53e8c2a4d719f605b3c8e1d4a792f60b!";

static const char BENCH_DOMAIN_TAG[30] = "BENCH_V11_PROFILE_SELECTOR_v1";

struct FallbackEvent {
    uint32_t code;
};

struct ScopeGuard {
    uint32_t &slot;
    uint32_t mask;
    ScopeGuard(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~ScopeGuard() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 7) | (v >> 25)) + 0x62b0e48du;
    }
};

V11_NOINLINE
static void raise_fallback(uint32_t code) {
    throw FallbackEvent{code};
}

LYRA_OBFUSCATE("pass=mba-advanced,pass=constant-blind,pass=opaque-predicates,strict")
V11_NOINLINE
static uint32_t bench_hash_tag(const char *tag, uint32_t init) noexcept {
    uint32_t h = init ^ 0x811c9dc5u;
    for (size_t i = 0u; i < 29u; ++i) {
        h ^= static_cast<uint8_t>(tag[i]);
        h *= 0x01000193u;
    }
    return h;
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V11_NOINLINE
static uint32_t bench_match_header80(const uint8_t *buf) noexcept {
    return (std::memcmp(buf, BENCH_HEADER_80, 80) == 0) ? 1u : 0u;
}

}  // namespace

extern "C" {

// Non-VM C++20 EH profile selector with 12 genuine Tier-3 high-entropy
// constants (exceeding the flat 8-site/function limit so Tier 56 adaptive
// Tier-3 headroom eliminates the 1/4 magic-constant leak).
#if defined(_MSC_VER)
LYRA_OBFUSCATE("preset=balanced,pass=indirect-branch,pass=block-duplicate,pass=string-lazy,pass=indirect-call,strict")
#else
LYRA_OBFUSCATE("preset=balanced,pass=control-flow-flatten,pass=flatten-keyed,pass=flatten-distributed,pass=indirect-branch,pass=block-duplicate,pass=string-lazy,pass=indirect-call,strict")
#endif
V11_NOINLINE
uint32_t bench_dispatch_select(uint64_t key, uint32_t mode) noexcept {
    uint32_t lo = static_cast<uint32_t>(key);
    uint32_t hi = static_cast<uint32_t>(key >> 32);
    uint32_t lane = ((lo & 0x0000ffffu) | ((hi & 0x00ff00ffu) ^ 0x01010101u)) & 0x7fffffffu;
    uint32_t tag = (lo ^ mode) + (lane & 0x00010000u);
    try {
        ScopeGuard guard(tag, 0x5c84f2afu);
        if (key == 0x6b4e82d9a371c5f7ULL && mode == 0x6d93f2a5u) {
            return 0xc85e74b1u;
        }
        uint32_t fb_code = 0u;
        switch (key) {
            case 0x6b4e82d9a371c5f7ULL:
                switch (mode) {
                    case 0x5b83ea27u:
                        fb_code = lo ^ 0x49d6f28cu;
                        break;
                    case 0x9e42d75bu:
                        fb_code = hi ^ 0x5ea3c825u;
                        break;
                    default:
                        fb_code = mode ^ 0x8f52ba47u;
                        break;
                }
                break;
            case 0x3f95ca62b8d47e2bULL:
                fb_code = lo + 0x63d9f25du;
                break;
            case 0xe6290473da158f99ULL:
                fb_code = hi * 0x7fa5d363u;
                break;
            default:
                fb_code = (lo ^ hi) + 0x9406e259u;
                break;
        }
        raise_fallback(fb_code);
    } catch (const FallbackEvent &e) {
        uint32_t dom_code = bench_hash_tag(BENCH_DOMAIN_TAG, e.code);
        uint32_t m0 = (tag & 0x7fffffffu) ^ ((dom_code + 0x00010000u) & 0x00ffffffu);
        uint32_t m1 = ((hi ^ mode) ^ 0x01010101u) + (lo & 0x0000ffffu);
        return bench_fold_export(m0 ^ dom_code, m1, lo + dom_code, 6u) & 0x7fffffffu;
    }
    return 0u;
}

// 80-byte calibration record matcher inside C++20 throw/catch + RAII VM.
LYRA_OBFUSCATE("preset=vm-hardened,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V11_NOINLINE
uint32_t bench_verify_header80(const uint8_t *buf, size_t len, uint32_t seed) noexcept {
    uint32_t h = bench_fold_export(seed, 0x7fa5d363u, 0xb963f84bu, 6u);
    uint32_t trace = seed ^ 0x9c50a7e3u;
    try {
        ScopeGuard guard(trace, 0x84f20635u);
        if (buf == nullptr || len < 80u) {
            raise_fallback(trace ^ 0x1111u);
        }
        if (bench_match_header80(buf) != 0u) {
            return h | 1u;
        }
        raise_fallback(trace ^ 0x2222u);
    } catch (const FallbackEvent &e) {
        return (h ^ ((e.code ^ trace) & ~1u)) & ~1u;
    }
    return h & ~1u;
}

}  // extern "C"
