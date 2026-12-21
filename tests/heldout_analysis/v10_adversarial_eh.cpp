// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v10 ("v10_adversarial") — TU 2 (EH-Hardened Gate & 80-Byte Token).
// Exercises Tier 53 EH-aware non-VM passes (--control-flow-flatten --flatten-keyed
// --flatten-distributed on Itanium EH, plus --indirect-branch, --block-duplicate,
// and --string-lazy on Itanium + Windows MSVC EH) alongside Tier 48 entropy-tiered
// constant blinding and Tier 53 chained 2-chunk RSA-512 @__lyra_pf_memeq over an
// 80-byte zero-plaintext authentication token.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "lyra.h"

#if defined(__clang__) || defined(__GNUC__)
#define V10_NOINLINE __attribute__((noinline))
#else
#define V10_NOINLINE
#endif

extern "C" uint32_t v10_vault_sponge(uint32_t s0, uint32_t s1, uint32_t s2,
                                     uint32_t rounds) noexcept;

namespace {

// Exact 80-byte zero-plaintext auth token — folded into 2 balanced 40-byte
// branchlessly-ANDed RSA-512 @__lyra_pf_memeq checks so zero plaintext bytes
// survive anywhere in .rodata or disassembly.
static const char V10_AUTH_TOKEN_80[81] =
    "LYRA_V10_ADVERSARIAL_TOKEN_80B_9f3c7e2a5b8d1046f2c9a4e7b3186d05a1f4c8e2b7930d6a!";

// Non-secret audit domain prefix hashed on the reject path inside a C++20
// try/catch function to exercise Tier 53 EH-aware --string-lazy.
static const char V10_AUDIT_DOMAIN[30] = "LYRA_V10_POLICY_GATE_AUDIT_v1";

struct PolicyDeny {
    uint32_t code;
};

struct PolicyGuard {
    uint32_t &slot;
    uint32_t mask;
    PolicyGuard(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~PolicyGuard() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 7) | (v >> 25)) + 0x51a9d37bu;
    }
};

V10_NOINLINE
static void throw_policy_deny(uint32_t code) {
    throw PolicyDeny{code};
}

LYRA_OBFUSCATE("pass=mba-advanced,pass=constant-blind,pass=opaque-predicates,strict")
V10_NOINLINE
static uint32_t v10_hash_domain(const char *domain, uint32_t init) noexcept {
    uint32_t h = init ^ 0x811c9dc5u;
    for (size_t i = 0u; i < 29u; ++i) {
        h ^= static_cast<uint8_t>(domain[i]);
        h *= 0x01000193u;
    }
    return h;
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V10_NOINLINE
static uint32_t v10_check_token80_bytes(const uint8_t *buf) noexcept {
    return (std::memcmp(buf, V10_AUTH_TOKEN_80, 80) == 0) ? 1u : 0u;
}

}  // namespace

extern "C" {

// Non-VM C++20 EH policy gate hardened with Tier 53 EH-aware flattening
// (Itanium EH), indirect-branch, block-duplicate, and --string-lazy alongside
// Tier 48 entropy-tiered constant blinding.
#if defined(_MSC_VER)
LYRA_OBFUSCATE("preset=balanced,pass=indirect-branch,pass=block-duplicate,pass=string-lazy,pass=indirect-call,strict")
#else
LYRA_OBFUSCATE("preset=balanced,pass=control-flow-flatten,pass=flatten-keyed,pass=flatten-distributed,pass=indirect-branch,pass=block-duplicate,pass=string-lazy,pass=indirect-call,strict")
#endif
V10_NOINLINE
uint32_t v10_eh_policy_gate(uint64_t cmd, uint32_t sub) noexcept {
    uint32_t lo = static_cast<uint32_t>(cmd);
    uint32_t hi = static_cast<uint32_t>(cmd >> 32);
    uint32_t lane = ((lo & 0x0000ffffu) | ((hi & 0x00ff00ffu) ^ 0x01010101u)) & 0x7fffffffu;
    uint32_t tag = (lo ^ sub) + (lane & 0x00010000u);
    try {
        PolicyGuard guard(tag, 0x4b73e19du);
        if (cmd == 0x7d3e94a1c5b28f63ULL && sub == 0x5c82e7b9u) {
            return 0xe94b63d5u;
        }
        uint32_t deny_code = 0u;
        switch (cmd) {
            case 0x7d3e94a1c5b28f63ULL:
                switch (sub) {
                    case 0x4a72d915u:
                        deny_code = lo ^ 0x38c5e17bu;
                        break;
                    case 0x8f31c64du:
                        deny_code = hi ^ 0x4d92b713u;
                        break;
                    default:
                        deny_code = sub ^ 0x7e41a935u;
                        break;
                }
                break;
            case 0x2e84b951a7c36d19ULL:
                deny_code = lo + 0x52c8e14bu;
                break;
            case 0xd518f362c9a47e87ULL:
                deny_code = hi * 0x6e94c251u;
                break;
            default:
                deny_code = (lo ^ hi) + 0x83f5d147u;
                break;
        }
        throw_policy_deny(deny_code);
    } catch (const PolicyDeny &e) {
        uint32_t audit_code = v10_hash_domain(V10_AUDIT_DOMAIN, e.code);
        uint32_t m0 = (tag & 0x7fffffffu) ^ ((audit_code + 0x00010000u) & 0x00ffffffu);
        uint32_t m1 = ((hi ^ sub) ^ 0x01010101u) + (lo & 0x0000ffffu);
        return v10_vault_sponge(m0 ^ audit_code, m1, lo + audit_code, 6u) & 0x7fffffffu;
    }
    return 0u;
}

// 80-byte zero-plaintext token verification inside C++20 throw/catch + RAII VM.
LYRA_OBFUSCATE("preset=vm-hardened,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V10_NOINLINE
uint32_t v10_verify_token80(const uint8_t *buf, size_t len, uint32_t salt) noexcept {
    uint32_t h = v10_vault_sponge(salt, 0x6e94c251u, 0xa852e739u, 6u);
    uint32_t audit = salt ^ 0x8b4f96d1u;
    try {
        PolicyGuard guard(audit, 0x73e1f523u);
        if (buf == nullptr || len < 80u) {
            throw_policy_deny(audit ^ 0x1111u);
        }
        if (v10_check_token80_bytes(buf) != 0u) {
            return h | 1u;
        }
        throw_policy_deny(audit ^ 0x2222u);
    } catch (const PolicyDeny &e) {
        return (h ^ ((e.code ^ audit) & ~1u)) & ~1u;
    }
    return h & ~1u;
}

}  // extern "C"
