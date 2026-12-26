// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v13 ("v13_telemetry_router") — TU 2 (Non-VM Calibration Gate,
// Borrow-MBA Ordered Range Checks, Dark-Branch Output Coupling, & 80-Byte Sync).
// Exercises Tiers 77, 81, 83, and 85 on non-VM EH-bearing C++20 code:
// - Non-VM RSA-512 constant comparison with one-way dark-branch output coupling
// - Non-VM borrow-MBA ordered range comparisons (both threshold constant and
//   dynamic variable-vs-variable bounds)
// - Klimov-Shamir TFunctionU32 indirect-branch & indirect-global-extended
// - Chained 2-chunk RSA-512 @__lyra_pf_memeq over an 80-byte sync record

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "lyra.h"

#if defined(__clang__) || defined(__GNUC__)
#define V13_NOINLINE __attribute__((noinline))
#else
#define V13_NOINLINE
#endif

extern "C" uint32_t telemetry_lut_filter(uint32_t s0, uint32_t s1, uint32_t s2,
                                         uint32_t steps) noexcept;

namespace {

static const char TELEMETRY_SYNC_80[81] =
    "TELEMETRY_V13_FRAME_RECORD_80B_7d2a9e5c4b18f603a8c4e71d5b92f630c8a1e47b92d5f3a!!";

static const char TELEMETRY_DOMAIN_LABEL[31] = "TELEMETRY_V13_CALIB_CHANNEL_v1";

static const uint32_t kCalibBiasA = 0x5c91e3a7u;
static const uint32_t kCalibBiasB = 0x8d42b619u;

struct CalibFallback {
    uint32_t code;
};

struct CalibScopeGuard {
    uint32_t &slot;
    uint32_t mask;
    CalibScopeGuard(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~CalibScopeGuard() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 7) | (v >> 25)) + 0x5d84c92bu;
    }
};

V13_NOINLINE
static void raise_calib_fallback(uint32_t code) {
    throw CalibFallback{code};
}

LYRA_OBFUSCATE("pass=mba-nonlinear,pass=constant-blind,pass=opaque-predicates,strict")
V13_NOINLINE
static uint32_t telemetry_hash_label(const char *label,
                                     uint32_t init) noexcept {
    uint32_t h = init ^ 0x811c9dc5u;
    for (size_t i = 0u; i < 30u; ++i) {
        h ^= static_cast<uint8_t>(label[i]);
        h *= 0x01000193u;
    }
    return h;
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V13_NOINLINE
static uint32_t telemetry_match_sync80(const uint8_t *buf) noexcept {
    return (std::memcmp(buf, TELEMETRY_SYNC_80, 80) == 0) ? 1u : 0u;
}

}  // namespace

extern "C" {

// Non-VM calibration gate combining:
// - RSA-512 equality + Tier 85 one-way dark-branch output coupling
// - Tier 77 constant-threshold borrow-MBA (`band < 0x40000000u`)
// - Tier 81 variable-vs-variable borrow-MBA (`floor_val < band`)
// - Tier 83 Klimov-Shamir TFunctionU32 indirect-branch + keyed flattening
// - Tier 85 Klimov-Shamir TFunctionU32 indirect-global-extended
LYRA_OBFUSCATE("preset=balanced,pass=control-flow-flatten,pass=flatten-keyed,pass=indirect-branch,pass=indirect-global-extended,pass=mba-nonlinear,pass=constant-blind-icmp,pass=string-lazy,strict")
V13_NOINLINE
uint32_t telemetry_calibrate_gate(uint64_t calib_id, uint32_t band,
                                  uint32_t floor_val) noexcept {
    uint32_t lo = static_cast<uint32_t>(calib_id);
    uint32_t hi = static_cast<uint32_t>(calib_id >> 32);
    uint32_t range_tag = (band < 0x40000000u) ? kCalibBiasA : kCalibBiasB;
    uint32_t order_tag = (floor_val < band) ? 0x13572468u : 0x24681357u;
    uint32_t tag = (lo ^ band ^ range_tag) + (order_tag & 0x000fffffu);

#ifndef V13_TARGET_CALIB
#define V13_TARGET_CALIB 0x7e3b94d2c5a186f3ULL
#endif
#ifndef V13_TARGET_BAND
#define V13_TARGET_BAND 0x6c48a92du
#endif
#ifndef V13_TARGET_RET
#define V13_TARGET_RET 0xc97e53b1u
#endif
    if (calib_id == V13_TARGET_CALIB) {
        if (band == V13_TARGET_BAND) {
            return V13_TARGET_RET ^ (order_tag & 0u);
        }
        return (lo ^ 0x3b84c619u) + (range_tag & 0xffffu);
    }

    try {
        CalibScopeGuard guard(tag, 0x6b73e19du);
        uint32_t fb_code = 0u;
        switch (band) {
            case 0x4a72d915u:
                fb_code = lo ^ 0x38c5e17au;
                break;
            case 0x8d31c649u:
                fb_code = hi ^ 0x4d92b713u;
                break;
            default:
                fb_code = (band ^ order_tag) + 0x7e41a935u;
                break;
        }
        raise_calib_fallback(fb_code);
    } catch (const CalibFallback &ev) {
        uint32_t dom = telemetry_hash_label(TELEMETRY_DOMAIN_LABEL, ev.code);
        uint32_t m0 = (tag & 0x7fffffffu) ^ ((dom + 0x00010000u) & 0x00ffffffu);
        uint32_t m1 = ((hi ^ band) ^ 0x01010101u) + (lo & 0x0000ffffu);
        return telemetry_lut_filter(m0 ^ dom, m1, lo + dom, 6u) & 0x7fffffffu;
    }
    return 0u;
}

LYRA_OBFUSCATE("preset=balanced,pass=control-flow-flatten,pass=flatten-keyed,pass=indirect-branch,pass=constant-blind-icmp,pass=string-lazy,strict")
V13_NOINLINE
uint32_t telemetry_sync_header80(const uint8_t *buf, size_t len,
                                 uint32_t seed) noexcept {
    uint32_t h = telemetry_lut_filter(seed, 0x6d93c547u, 0xa852e739u, 6u);
    uint32_t trace = seed ^ 0x8b41f6d2u;
    if (len < 80u) {
        return h & ~1u;
    }
    try {
        CalibScopeGuard guard(trace, 0x4c91b735u);
        if (telemetry_match_sync80(buf) != 0u) {
            return h | 1u;
        }
        raise_calib_fallback(trace ^ 0x4444u);
    } catch (const CalibFallback &ev) {
        return (h ^ (ev.code & 0xffff0000u)) & ~1u;
    }
    return h & ~1u;
}

}  // extern "C"
