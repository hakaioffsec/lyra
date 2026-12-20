// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v8 ("cpp20_eh"), TU 2: C++20 EH command dispatcher and
// zero-plaintext 28-byte token verifier compiled via `lyra compile-commands`
// with `include/lyra.h` annotations.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include "lyra.h"

#if defined(_MSC_VER)
#define V8_NOINLINE __declspec(noinline)
#else
#define V8_NOINLINE __attribute__((noinline))
#endif

extern "C" uint32_t v8_vault_sponge(uint32_t s0, uint32_t s1, uint32_t s2,
                                    uint32_t rounds) noexcept;

namespace {

// Fresh 28-byte ASCII canary token (distinct from Suites v1..v7).
static const uint8_t V8_AUTH_TOKEN[28] = {
    'L', 'Y', 'R', 'A', '_', 'C', 'P', 'P', '2', '0', '_', 'E', 'H', '_',
    'v', '8', '_', '6', 'a', '4', 'd', '9', 'f', '2', 'e', '7', 'c', '1'
};

constexpr uint32_t rotl32(uint32_t v, unsigned r) noexcept {
    return (v << r) | (v >> (32u - r));
}

struct AuditReject {
    uint32_t code;
};

struct PolicyGuard {
    uint32_t &acc;
    uint32_t mask;

    PolicyGuard(uint32_t &target, uint32_t m) noexcept : acc(target), mask(m) {}
    ~PolicyGuard() noexcept {
        acc = rotl32(acc ^ mask, 7u) + 0x39e7c541u;
    }
};

V8_NOINLINE
static void throw_reject(uint32_t code) {
    throw AuditReject{code};
}

LYRA_OBFUSCATE("preset=balanced,pass=constant-blind-icmp")
V8_NOINLINE
static uint32_t v8_check_token_bytes(const uint8_t *buf) noexcept {
    return std::memcmp(buf, V8_AUTH_TOKEN, 28) == 0 ? 1u : 0u;
}

LYRA_OBFUSCATE("preset=balanced")
V8_NOINLINE
static uint32_t policy_fold(uint32_t tag, uint32_t code, uint32_t hi, uint32_t lo) noexcept {
    return v8_vault_sponge(tag ^ code, hi, lo + code, 6u) & 0x7fffffffu;
}

}  // namespace

extern "C" {

// Benign telemetry helper opted out of all obfuscation passes.
LYRA_NO_OBFUSCATE
V8_NOINLINE
uint32_t v8_abi_tag(uint32_t x) noexcept {
    return (x * 0x00080001u) ^ 0x00000808u;
}

// Sparse 64-bit + 32-bit nested command dispatch WITH C++20 throw/catch + RAII
// virtualized inside the opaque-dispatch VM! Only
// (0x6f3c8a19e4b72d51ULL, 0x4c9e2b71u) returns 0xe5a73d19u; all non-target
// paths throw AuditReject, unwind PolicyGuard, and route through `policy_fold`.
LYRA_OBFUSCATE("preset=vm-hardened,pass=arg-encode,pass=arg-pack,pass=indirect-call,pass=string-stack,strict")
V8_NOINLINE
uint32_t v8_dispatch_cmd(uint64_t cmd, uint32_t sub) noexcept {
    uint32_t lo = static_cast<uint32_t>(cmd);
    uint32_t hi = static_cast<uint32_t>(cmd >> 32);
    uint32_t tag = lo ^ sub;
    try {
        PolicyGuard guard(tag, 0x27b84e93u);
        switch (cmd) {
            case 0x6f3c8a19e4b72d51ULL:
                switch (sub) {
                    case 0x4c9e2b71u:
                        return 0xe5a73d19u;
                    case 0x2a7d5e93u:
                        throw_reject(lo ^ 0x13579bdfu);
                    case 0x81b4c62du:
                        throw_reject(hi ^ 0x2468ace1u);
                    default:
                        throw_reject(sub ^ 0x5a3c91e7u);
                }
            case 0x2b85d94071e63a19ULL:
                throw_reject(lo + 0x35e18c2du);
            case 0xd4197e628a50c3b7ULL:
                throw_reject(hi * 0x4b73e19du);
            case 0x48a2f15d9c370e83ULL:
                throw_reject(lo * 0x2e85c61bu);
            default:
                throw_reject((lo ^ hi) + 0x7f4a7c15u);
        }
    } catch (const AuditReject &e) {
        return policy_fold(tag, e.code, hi ^ sub, lo);
    }
    return 0u;
}

// 28-byte zero-plaintext auth check WITH C++20 throw/catch + RAII virtualized
// inside the opaque-dispatch VM. `std::memcmp(buf, V8_AUTH_TOKEN, 28) == 0`
// is folded by Tier 44 `@__lyra_pf_memeq` with `V8_AUTH_TOKEN` erased completely.
LYRA_OBFUSCATE("preset=vm-hardened,pass=arg-encode,pass=arg-pack,pass=indirect-call,pass=string-stack,strict")
V8_NOINLINE
uint32_t v8_verify_token(const uint8_t *buf, size_t len, uint32_t salt) noexcept {
    uint32_t h = v8_vault_sponge(salt, 0x4b73e19du, 0x8d02f4c9u, 6u);
    uint32_t audit = salt ^ 0x6c4a91e5u;
    try {
        PolicyGuard guard(audit, 0x54f0a83bu);
        if (buf == nullptr || len < 28u) {
            throw_reject(audit ^ 0x1111u);
        }
        if (v8_check_token_bytes(buf) != 0u) {
            return h | 1u;
        }
        throw_reject(audit ^ 0x2222u);
    } catch (const AuditReject &e) {
        return (h ^ ((e.code ^ audit) & ~1u)) & ~1u;
    }
    return h & ~1u;
}

}  // extern "C"
