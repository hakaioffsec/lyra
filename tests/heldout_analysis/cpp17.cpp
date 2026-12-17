/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Held-out Suite v4 ("cpp17") behavioral fixture for reproducible
 * analysis-impact evaluation on idiomatic C++17 code:
 *   - Two small exported utility functions placed first (testing VM
 *     prioritization under the MAX_FUNCTIONS=4 budget)
 *   - Polymorphic virtual dispatch (`RoundStage` hierarchy with non-devirtualized
 *     vtable calls inside `cpp17_dynamic_handshake` and `cpp17_cipher_round`)
 *   - Sparse 64-bit + 32-bit switch dispatch (`cpp17_dispatch_cmd`)
 *   - 28-byte constant auth token check (`cpp17_verify_token`)
 *   - Stateful C++17 lambdas & `std::array` state inside hot `cpp17_cipher_round`
 *   - Non-noexcept C++17 RAII scope guard + `std::vector` + `std::string` +
 *     `throw`/`catch` unwinding (`cpp17_raii_audit`) verified on every profile
 *
 * Uses only public deterministic inputs and non-secret canary strings/tables.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#if defined(_MSC_VER)
#define LYRA_NOINLINE __declspec(noinline)
#else
#define LYRA_NOINLINE __attribute__((noinline))
#endif

namespace {

/* Non-standard high-entropy 16-word table (distinct from default/protocol/rust). */
static const uint32_t CPP17_TBL[16] = {
    0x7b3e91a5u, 0xd14c28f3u, 0x4e85b619u, 0x92f04d6bu,
    0x2a67c3e1u, 0xe813945du, 0x5c9b2e74u, 0xb3486a0fu,
    0x6f2d8c93u, 0x19a5e74bu, 0xc4703b2du, 0x8d5e19a7u,
    0x36c9f284u, 0xa5187d62u, 0xf0346b9cu, 0x48e2a51du
};

/* 28-byte constant auth token (with NUL terminator). */
static const char CPP17_AUTH_TOKEN[] = "LYRA_CPP17_AUTH_v1_4c7e9a2b6";

constexpr uint32_t rotl32(uint32_t v, unsigned r) noexcept {
    return (v << r) | (v >> (32u - r));
}

struct RoundStage {
    virtual ~RoundStage() noexcept = default;
    virtual uint32_t apply(uint32_t x, uint32_t k) const noexcept = 0;
};

struct AlphaStage final : RoundStage {
    LYRA_NOINLINE uint32_t apply(uint32_t x, uint32_t k) const noexcept override {
        uint32_t a = (x ^ 0xa719c4e3u) + (k * 0x13d79b25u);
        uint32_t b = (a >> 13) ^ (a << 7);
        return (b + 0x9c42e817u) ^ k;
    }
};

struct BetaStage final : RoundStage {
    LYRA_NOINLINE uint32_t apply(uint32_t x, uint32_t k) const noexcept override {
        uint32_t a = (x ^ 0x6e3b8f19u) + (k * 0x5a91c73du);
        uint32_t b = (a >> 11) ^ (a << 9);
        return (b + 0x71e5a24bu) ^ k;
    }
};

static const AlphaStage g_alpha_stage{};
static const BetaStage g_beta_stage{};

LYRA_NOINLINE
static const RoundStage *select_stage(uint32_t selector) noexcept {
    return (selector & 1u) != 0u
        ? static_cast<const RoundStage *>(&g_alpha_stage)
        : static_cast<const RoundStage *>(&g_beta_stage);
}

struct AuditError {
    uint32_t code;
};

struct ScopeAccumulator {
    uint32_t &acc;
    uint32_t final_mask;

    ScopeAccumulator(uint32_t &target, uint32_t mask) noexcept
        : acc(target), final_mask(mask) {}

    ~ScopeAccumulator() noexcept {
        acc = rotl32(acc ^ final_mask, 5u) + 0x2a67c3e1u;
    }
};

}  // namespace

extern "C" {

/* Two small straight-line exported utility functions placed first in the TU. */
LYRA_NOINLINE
uint32_t cpp17_pad_a(uint32_t x) noexcept {
    uint32_t t = (x ^ 0x51a7c389u) + rotl32(x, 7u);
    return t ^ 0x84d2e17bu;
}

LYRA_NOINLINE
uint32_t cpp17_pad_b(uint32_t x) noexcept {
    uint32_t t = (x * 0x4b89e25du) ^ (x >> 13);
    return t + 0x63f1a92bu;
}

/* Sparse high-entropy 64-bit outer switch + 32-bit inner switch.
 * Only (cmd=0xb47e2c9163d58a0fULL, sub=0x3d9a71c5u) returns 0xc841e6a7u. */
LYRA_NOINLINE
uint32_t cpp17_dispatch_cmd(uint64_t cmd, uint32_t sub) noexcept {
    switch (cmd) {
        case 0xb47e2c9163d58a0fULL:
            switch (sub) {
                case 0x3d9a71c5u:
                    return 0xc841e6a7u;
                case 0x72c81e43u:
                    return (CPP17_TBL[2] ^ 0x43a9f187u) & 0x7fffffffu;
                case 0x1f64b92du:
                    return (CPP17_TBL[5] + 0x2c83d549u) & 0x7fffffffu;
                default:
                    return ((sub ^ CPP17_TBL[1]) * 0xa719c4e3u) & 0x7fffffffu;
            }
        case 0x29c5e71a84b06f32ULL:
            return (((sub ^ CPP17_TBL[4]) + 0x5194d2c7u) ^ (sub >> 9)) & 0x7fffffffu;
        case 0xd6834b0f91a75e2cULL:
            return (((sub + CPP17_TBL[7]) * 0x13d79b25u) ^ 0x64b82e91u) & 0x7fffffffu;
        case 0x4f1298e63a7c5b81ULL:
            return (((sub ^ CPP17_TBL[10]) * 0x9c42e817u) + 0x18e7b345u) & 0x7fffffffu;
        default: {
            uint32_t folded = static_cast<uint32_t>(cmd ^ (cmd >> 32));
            return ((folded ^ sub) + CPP17_TBL[0]) & 0x7fffffffu;
        }
    }
}

/* 28-byte constant auth token check. Returns an odd value iff buf[0..28]
 * matches CPP17_AUTH_TOKEN exactly, and an even value otherwise. */
LYRA_NOINLINE
uint32_t cpp17_verify_token(const uint8_t *buf, uint32_t salt) noexcept {
    uint32_t acc = salt ^ CPP17_TBL[2];
    if (std::memcmp(buf, CPP17_AUTH_TOKEN, 28) == 0) {
        uint32_t m = (acc ^ 0x6e3b8f19u) * 0x5a91c73du;
        return ((m ^ (m >> 13)) + CPP17_TBL[12]) | 1u;
    }
    uint32_t f = (acc + static_cast<uint32_t>(buf[0])) * 0x71e5a24bu;
    return (f ^ (f >> 11) ^ CPP17_TBL[14]) & ~1u;
}

/* Dynamic runtime-computed 64-bit equality check exercising polymorphic virtual
 * dispatch through RoundStage + CPP17_TBL across 4 data-dependent rounds. */
LYRA_NOINLINE
uint32_t cpp17_dynamic_handshake(uint64_t nonce, uint64_t response) noexcept {
    uint32_t a = static_cast<uint32_t>(nonce & 0xffffffffu) ^ CPP17_TBL[3];
    uint32_t b = static_cast<uint32_t>(nonce >> 32) ^ CPP17_TBL[11];
    for (uint32_t r = 0; r < 4u; ++r) {
        uint32_t k0 = CPP17_TBL[(a ^ r) & 15u];
        uint32_t k1 = CPP17_TBL[((b >> 4) + r * 3u) & 15u];
        uint32_t mix = rotl32(a ^ k0, 9u) + (b * 0x29e73b51u);
        const RoundStage *stage = select_stage(mix & 1u);
        uint32_t arg_x = (mix & 1u) != 0u ? (b ^ mix) : (b + mix);
        uint32_t arg_k = (mix & 1u) != 0u ? (k1 ^ 0x8b2e6d43u) : (k1 + 0xa719c4e3u);
        uint32_t st = stage->apply(arg_x, arg_k);
        uint32_t tmp = a;
        a = st ^ (mix >> 11);
        b = tmp + rotl32(k1, 13u);
    }
    uint64_t expected = (static_cast<uint64_t>(b) << 32) | static_cast<uint64_t>(a);
    return response == expected ? 1u : 0u;
}

/* Hot stateful cipher-round loop exercising CPP17_TBL (including CPP17_TBL[6]),
 * polymorphic RoundStage virtual dispatch, std::array state, and a stateful lambda. */
LYRA_NOINLINE
uint32_t cpp17_cipher_round(uint32_t seed, uint32_t mode, uint32_t count) noexcept {
    uint32_t acc = seed ^ CPP17_TBL[6];
    uint32_t salt = 0x6e3b8f19u ^ (mode * 0x29e73b51u);
    std::array<uint32_t, 4> ring = {
        acc,
        acc ^ CPP17_TBL[1],
        salt + CPP17_TBL[4],
        (seed + mode) ^ CPP17_TBL[9]
    };
    uint32_t out = acc;
    auto fold_ring = [&ring](uint32_t v, uint32_t step) noexcept -> uint32_t {
        uint32_t next = rotl32(ring[0] ^ v, 5u) + CPP17_TBL[(v ^ step) & 15u];
        uint32_t mixed = next ^ ring[2];
        ring = {ring[1], ring[2], ring[3], next};
        return mixed;
    };
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t idx = (out ^ i) & 15u;
        uint32_t k = CPP17_TBL[idx];
        switch ((mode + i) & 3u) {
            case 0: {
                const RoundStage *stage = select_stage(1u);
                out = stage->apply(out + k, salt ^ i);
                break;
            }
            case 1: {
                const RoundStage *stage = select_stage(0u);
                out = stage->apply(out ^ k, acc + i);
                break;
            }
            case 2:
                if ((out & 1u) != 0u) {
                    uint32_t t0 = (out ^ 0x5a91c73du) + k;
                    uint32_t t1 = (t0 ^ (t0 >> 11)) * 0xa719c4e3u;
                    out = (t1 + CPP17_TBL[(idx + 6u) & 15u]) ^ (t0 << 3);
                } else {
                    out = cpp17_pad_a(out + k) ^ (salt ^ i);
                }
                break;
            default: {
                uint32_t mixed = rotl32(out ^ k, 7u) + CPP17_TBL[(idx + 3u) & 15u];
                const RoundStage *stage = select_stage(mixed & 1u);
                out = stage->apply(mixed, acc ^ i) ^ cpp17_pad_b(salt + i);
                break;
            }
        }
        out ^= fold_ring(out, i);
        acc ^= out;
    }
    if ((acc & 1u) != 0u) {
        uint32_t f = (acc ^ CPP17_TBL[13]) * 0x13d79b25u;
        acc = (f ^ (f >> 15)) + salt;
    }
    return acc ^ CPP17_TBL[15];
}

/* Non-noexcept C++17 RAII + STL + exception-unwinding oracle witness.
 * Exercises std::vector, std::string, RAII destructor execution on both normal
 * and thrown paths, and catch-handler recovery across obfuscated code. */
LYRA_NOINLINE
uint32_t cpp17_raii_audit(uint32_t seed) {
    std::vector<uint32_t> vals;
    vals.reserve(8);
    uint32_t st = seed ^ 0x6f2d8c93u;
    for (uint32_t i = 0; i < 8u; ++i) {
        st = rotl32(st + (0x48e2a51du ^ (i * 0x2a67c3e1u)), 7u) ^ (i * 0x13d79b25u);
        vals.push_back(st);
    }

    std::string label("CPP17_RAII_");
    label.push_back(static_cast<char>('A' + (seed & 15u)));
    label.push_back(static_cast<char>('0' + ((seed >> 4) & 7u)));

    uint32_t acc = seed ^ 0x36c9f284u;
    for (char ch : label) {
        acc = (acc * 16777619u) ^ static_cast<uint8_t>(ch);
    }
    try {
        ScopeAccumulator guard(acc, vals[3] ^ vals[7]);
        for (uint32_t v : vals) {
            acc = rotl32(acc ^ v, 3u) + 0x92f04d6bu;
        }
        if ((seed & 1u) != 0u) {
            throw AuditError{acc ^ 0xf0346b9cu};
        }
    } catch (const AuditError &err) {
        acc ^= rotl32(err.code, 11u);
    }
    return acc ^ 0x7b3e91a5u;
}

}  // extern "C"
