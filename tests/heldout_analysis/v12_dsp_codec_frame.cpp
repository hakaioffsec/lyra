// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v12 ("v12_dsp_codec") — TU 2 (Band Selector & 80-Byte Sync).
// Exercises adaptive Tier-3 constant-blinding headroom (12 genuine Tier-3
// constants inside an EH-hardened non-VM function), EH-aware flattening /
// indirect-branch / block-duplicate / --string-lazy, and chained 2-chunk
// RSA-512 @__lyra_pf_memeq over an 80-byte telemetry sync frame.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "lyra.h"

#if defined(__clang__) || defined(__GNUC__)
#define V12_NOINLINE __attribute__((noinline))
#else
#define V12_NOINLINE
#endif

extern "C" uint32_t codec_filter_export(uint32_t s0, uint32_t s1, uint32_t s2,
                                        uint32_t steps) noexcept;

namespace {

static const char CODEC_SYNC_FRAME_80[81] =
    "DSP_CODEC_V12_SYNC_FRAME_80B_9c3f7e2a5b84d160f3e7c2a94b816d5f2a7c9e4b813d6f5a7!!";

static const char CODEC_PROFILE_LABEL[30] = "DSP_CODEC_V12_BAND_PROFILE_v1";

struct BandFallback {
    uint32_t code;
};

struct BandScopeGuard {
    uint32_t &slot;
    uint32_t mask;
    BandScopeGuard(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~BandScopeGuard() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 7) | (v >> 25)) + 0x5d84c92bu;
    }
};

V12_NOINLINE
static void raise_band_fallback(uint32_t code) {
    throw BandFallback{code};
}

LYRA_OBFUSCATE("pass=mba-advanced,pass=constant-blind,pass=opaque-predicates,strict")
V12_NOINLINE
static uint32_t codec_hash_label(const char *label, uint32_t init) noexcept {
    uint32_t h = init ^ 0x811c9dc5u;
    for (size_t i = 0u; i < 29u; ++i) {
        h ^= static_cast<uint8_t>(label[i]);
        h *= 0x01000193u;
    }
    return h;
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V12_NOINLINE
static uint32_t codec_match_sync80(const uint8_t *buf) noexcept {
    return (std::memcmp(buf, CODEC_SYNC_FRAME_80, 80) == 0) ? 1u : 0u;
}

}  // namespace

extern "C" {

// Non-VM C++20 EH band selector with 12 genuine Tier-3 high-entropy constants
// exercising adaptive Tier-3 headroom and EH-aware CFG/string hardening.
LYRA_OBFUSCATE("preset=balanced,pass=control-flow-flatten,pass=flatten-keyed,pass=flatten-distributed,pass=indirect-branch,pass=block-duplicate,pass=string-lazy,pass=indirect-call,strict")
V12_NOINLINE
uint32_t codec_band_select(uint64_t profile_id, uint32_t band) noexcept {
    uint32_t lo = static_cast<uint32_t>(profile_id);
    uint32_t hi = static_cast<uint32_t>(profile_id >> 32);
    uint32_t lane = ((lo & 0x0000ffffu) | ((hi & 0x00ff00ffu) ^ 0x01010101u)) & 0x7fffffffu;
    uint32_t tag = (lo ^ band) + (lane & 0x00010000u);
    try {
        BandScopeGuard guard(tag, 0x6b73e19du);
        if (profile_id == 0x5c8e3a71b492d6e5ULL && band == 0x7a5c39d3u) {
            return 0xd49b62e7u;
        }
        uint32_t fb_code = 0u;
        switch (profile_id) {
            case 0x5c8e3a71b492d6e5ULL:
                switch (band) {
                    case 0x4a72d915u:
                        fb_code = lo ^ 0x38c5e17au;
                        break;
                    case 0x8d31c649u:
                        fb_code = hi ^ 0x4d92b713u;
                        break;
                    default:
                        fb_code = band ^ 0x7e41a935u;
                        break;
                }
                break;
            case 0x2e84b951a7c36d19ULL:
                fb_code = lo + 0x52c8e14bu;
                break;
            case 0xd518f362c9047e87ULL:
                fb_code = hi * 0x6e94c251u;
                break;
            default:
                fb_code = (lo ^ hi) + 0x83f5d147u;
                break;
        }
        raise_band_fallback(fb_code);
    } catch (const BandFallback &e) {
        uint32_t lbl_code = codec_hash_label(CODEC_PROFILE_LABEL, e.code);
        uint32_t m0 = (tag & 0x7fffffffu) ^ ((lbl_code + 0x00010000u) & 0x00ffffffu);
        uint32_t m1 = ((hi ^ band) ^ 0x01010101u) + (lo & 0x0000ffffu);
        return codec_filter_export(m0 ^ lbl_code, m1, lo + lbl_code, 6u) & 0x7fffffffu;
    }
    return 0u;
}

// 80-byte telemetry sync-header matcher inside C++20 throw/catch + RAII VM.
LYRA_OBFUSCATE("preset=vm-hardened,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V12_NOINLINE
uint32_t codec_sync_header80(const uint8_t *buf, size_t len, uint32_t seed) noexcept {
    uint32_t h = codec_filter_export(seed, 0x6e94c251u, 0xa852e739u, 6u);
    uint32_t trace = seed ^ 0x8b49f6d1u;
    try {
        BandScopeGuard guard(trace, 0x73e1f523u);
        if (buf == nullptr || len < 80u) {
            raise_band_fallback(trace ^ 0x1111u);
        }
        if (codec_match_sync80(buf) != 0u) {
            return h | 1u;
        }
        raise_band_fallback(trace ^ 0x2222u);
    } catch (const BandFallback &e) {
        return (h ^ ((e.code ^ trace) & ~1u)) & ~1u;
    }
    return h & ~1u;
}

}  // extern "C"
