/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Portable native driver for Held-Out Suite v4 ("cpp17").
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <cstdint>
#include <cstdio>
#include <cstring>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static uint64_t now_ns(void) {
    LARGE_INTEGER freq, counter;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return static_cast<uint64_t>((counter.QuadPart * 1000000000ULL) /
                                 static_cast<uint64_t>(freq.QuadPart));
}
#else
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}
#endif

extern "C" {
uint32_t cpp17_dispatch_cmd(uint64_t cmd, uint32_t sub) noexcept;
uint32_t cpp17_verify_token(const uint8_t *buf, uint32_t salt) noexcept;
uint32_t cpp17_dynamic_handshake(uint64_t nonce, uint64_t response) noexcept;
uint32_t cpp17_cipher_round(uint32_t seed, uint32_t mode, uint32_t count) noexcept;
uint32_t cpp17_raii_audit(uint32_t seed);
}

int main() {
    uint32_t oracle = 0;
    for (uint32_t m = 0; m < 4; ++m) {
        for (uint32_t s = 1; s <= 16; ++s) {
            oracle ^= cpp17_cipher_round(s * 0x01010101u, m, 12);
        }
    }

    static const char good_tok_str[] = "LYRA_CPP17_AUTH_v1_4c7e9a2b6";
    const auto *good_tok = reinterpret_cast<const uint8_t *>(good_tok_str);
    uint8_t bad_tok[28];
    std::memcpy(bad_tok, good_tok, 28);
    bad_tok[27] ^= 1u;

    uint32_t tok0 = cpp17_verify_token(good_tok, oracle);
    uint32_t tok1 = cpp17_verify_token(bad_tok, oracle);

    uint32_t disp_ok =
        (cpp17_dispatch_cmd(0xb47e2c9163d58a0fULL, 0x3d9a71c5u) == 0xc841e6a7u)
            ? 1u
            : 0u;
    uint32_t disp_bad =
        ((cpp17_dispatch_cmd(0xb47e2c9163d58a0eULL, 0x3d9a71c5u) == 0xc841e6a7u) ||
         (cpp17_dispatch_cmd(0xb47e2c9163d58a0fULL, 0x3d9a71c4u) == 0xc841e6a7u) ||
         (cpp17_dispatch_cmd(0x29c5e71a84b06f32ULL, 0x3d9a71c5u) == 0xc841e6a7u) ||
         (cpp17_dispatch_cmd(0ULL, 0x3d9a71c5u) == 0xc841e6a7u))
            ? 1u
            : 0u;

    uint32_t hs_ok = cpp17_dynamic_handshake(
        0x62f18a4d9c35e70bULL, 0x9dd859afc8ba2deeULL);
    uint32_t hs_bad =
        cpp17_dynamic_handshake(0x62f18a4d9c35e70bULL, 0x9dd859afc8ba2defULL) |
        cpp17_dynamic_handshake(0x62f18a4d9c35e70bULL, 0x9dd859aec8ba2deeULL) |
        cpp17_dynamic_handshake(0x62f18a4d9c35e70aULL, 0x9dd859afc8ba2deeULL);

    uint32_t trig =
        ((disp_ok & hs_ok) << 1) | ((disp_bad | (hs_bad ? 1u : 0u)) ? 1u : 0u);

    uint32_t switch_mix =
        cpp17_dispatch_cmd(0xb47e2c9163d58a0fULL, 0x72c81e43u) ^
        cpp17_dispatch_cmd(0xb47e2c9163d58a0fULL, 0x1f64b92du) ^
        cpp17_dispatch_cmd(0x29c5e71a84b06f32ULL, 0x3d9a71c5u) ^
        cpp17_dispatch_cmd(0xd6834b0f91a75e2cULL, 0x72c81e43u) ^
        cpp17_dispatch_cmd(0x4f1298e63a7c5b81ULL, 0x1f64b92du);

    /* Exercise both non-throwing (even) and throwing+unwinding (odd) RAII paths. */
    uint32_t raii_mix = cpp17_raii_audit(oracle & ~1u) ^ cpp17_raii_audit(oracle | 1u);
    tok1 ^= ((switch_mix ^ raii_mix) & ~1u);

    uint32_t warmup = 0;
    for (uint32_t i = 0; i < 10000; ++i) {
        warmup ^= cpp17_cipher_round(i, i & 3u, 8);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0; i < 120000; ++i) {
        bench ^= cpp17_cipher_round(i, i & 3u, 8);
    }
    uint64_t dt = now_ns() - t0;
    std::printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
                oracle, tok0, tok1, trig, bench, static_cast<unsigned long long>(dt));
    return 0;
}
