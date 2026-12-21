// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v9 ("v9_hybrid") — TU 2 (EH Entropy-Tiered Gate & Seal Auth).
// Exercises Tier 48 non-VM EH-aware passes + entropy-tiered constant blinding
// (high-entropy secret keys prioritized over structural bitmasks in the same
// C++20 try/catch/RAII function) alongside Tier 49 VM-protected 28-byte seal
// verification folded by @__lyra_pf_memeq.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "lyra.h"

#if defined(__clang__) || defined(__GNUC__)
#define V9_NOINLINE __attribute__((noinline))
#else
#define V9_NOINLINE
#endif

extern "C" uint32_t v9_vault_sponge(uint32_t s0, uint32_t s1, uint32_t s2,
                                    uint32_t rounds) noexcept;

namespace {

// 28-byte zero-plaintext auth seal — folded into @__lyra_pf_memeq so no
// plaintext ASCII or chunk immediates survive in the binary.
static const char V9_AUTH_SEAL[29] = "LYRA_V9_HYBRID_SEAL_3e7b1c94";

struct GateDeny {
    uint32_t code;
};

struct GateGuard {
    uint32_t &slot;
    uint32_t mask;
    GateGuard(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~GateGuard() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 7) | (v >> 25)) + 0x47b9c381u;
    }
};

V9_NOINLINE
static void throw_deny(uint32_t code) {
    throw GateDeny{code};
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V9_NOINLINE
static uint32_t v9_gate_fold(uint32_t tag, uint32_t code, uint32_t a,
                             uint32_t b) noexcept {
    // Structural bitmasks mixed with high-entropy constants test Tier 48
    // entropy-tiered constant blinding prioritization.
    uint32_t m0 = (tag & 0x7fffffffu) ^ ((code + 0x00010000u) & 0x00ffffffu);
    uint32_t m1 = (a ^ 0x01010101u) + (b & 0x0000ffffu);
    return v9_vault_sponge(m0 ^ code, m1, b + code, 6u) & 0x7fffffffu;
}

LYRA_OBFUSCATE("preset=balanced,pass=string-stack,strict")
V9_NOINLINE
static uint32_t v9_check_seal_bytes(const uint8_t *buf) noexcept {
    return (std::memcmp(buf, V9_AUTH_SEAL, 28) == 0) ? 1u : 0u;
}

}  // namespace

extern "C" {

// Non-VM C++20 EH function on `annotations-only` (preset=balanced, NO VM):
// tests Tier 48 EH-aware MBA, shuffle-blocks, opaque-predicates, indirect-call,
// and entropy-tiered constant blinding (high-entropy secret keys competing with
// structural masks 0x7fffffff, 0x00010000, 0x01010101, 0x0000ffff).
// On `annotations-hardened` (--preset vm-hardened), this function is also
// promoted into the opaque-dispatch VM.
LYRA_OBFUSCATE("preset=balanced,pass=array-encode-indexed,pass=indirect-call,pass=string-stack,strict")
V9_NOINLINE
uint32_t v9_eh_entropy_gate(uint64_t cmd, uint32_t sub) noexcept {
    uint32_t lo = static_cast<uint32_t>(cmd);
    uint32_t hi = static_cast<uint32_t>(cmd >> 32);
    // Deliberate structural masks to verify Tier 48 prioritizes high-entropy
    // command/return secrets ahead of structural masks within the site cap.
    uint32_t lane = ((lo & 0x0000ffffu) | ((hi & 0x00ff00ffu) ^ 0x01010101u)) & 0x7fffffffu;
    uint32_t tag = (lo ^ sub) + (lane & 0x00010000u);
    try {
        GateGuard guard(tag, 0x39c4e71bu);
        if (cmd == 0x8d4b2f61c9e37a55ULL && sub == 0x6b4e93a7u) {
            return 0xd37f4a29u;
        }
        switch (cmd) {
            case 0x8d4b2f61c9e37a55ULL:
                switch (sub) {
                    case 0x3e91c5b7u:
                        throw_deny(lo ^ 0x294b7d53u);
                    case 0x94d26a1fu:
                        throw_deny(hi ^ 0x3a71e5c9u);
                    default:
                        throw_deny(sub ^ 0x6c4f82b5u);
                }
            case 0x3f71c84a92d65e13ULL:
                throw_deny(lo + 0x41a9d62bu);
            case 0xc629e471b83a5d97ULL:
                throw_deny(hi * 0x5d83b149u);
            default:
                throw_deny((lo ^ hi) + 0x71e4c935u);
        }
    } catch (const GateDeny &e) {
        return v9_gate_fold(tag, e.code, hi ^ sub, lo);
    }
    return 0u;
}

// 28-byte zero-plaintext seal verification inside C++20 throw/catch + RAII VM.
LYRA_OBFUSCATE("preset=vm-hardened,pass=arg-encode,pass=arg-pack,pass=indirect-call,pass=string-stack,strict")
V9_NOINLINE
uint32_t v9_verify_seal(const uint8_t *buf, size_t len, uint32_t salt) noexcept {
    uint32_t h = v9_vault_sponge(salt, 0x5d83b149u, 0x9e41d627u, 6u);
    uint32_t audit = salt ^ 0x7a3e85c1u;
    try {
        GateGuard guard(audit, 0x62d9f413u);
        if (buf == nullptr || len < 28u) {
            throw_deny(audit ^ 0x1111u);
        }
        if (v9_check_seal_bytes(buf) != 0u) {
            return h | 1u;
        }
        throw_deny(audit ^ 0x2222u);
    } catch (const GateDeny &e) {
        return (h ^ ((e.code ^ audit) & ~1u)) & ~1u;
    }
    return h & ~1u;
}

}  // extern "C"
