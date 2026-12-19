/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Portable native driver for Held-Out Suite v7 ("macro_rust"), linked against
 * the Lyra-obfuscated `lyra_macro_rust_witness` staticlib.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static uint64_t now_ns(void) {
    LARGE_INTEGER freq, counter;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return (uint64_t)((counter.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
}
#else
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

extern uint32_t lyra_mrs_version_tag(uint32_t x);
extern uint32_t lyra_mrs_dispatch_cmd(uint64_t cmd, uint32_t sub);
extern uint32_t lyra_mrs_verify_token(const uint8_t *ptr, size_t len, uint32_t salt);
extern uint32_t lyra_mrs_dynamic_handshake(uint64_t nonce, uint64_t response);
extern uint32_t lyra_mrs_stream_mac(uint32_t seed, uint32_t mode, uint32_t rounds);

int main(void) {
    uint32_t oracle = 0;
    for (uint32_t m = 0; m < 4; ++m) {
        for (uint32_t s = 1; s <= 16; ++s) {
            oracle ^= lyra_mrs_stream_mac(s * 0x01010101u, m, 12u);
        }
    }

    static const char good_tok_str[] = "LYRA_MACRORUST_v7_3e9b5c7a1d";
    const uint8_t *good_tok = (const uint8_t *)good_tok_str;
    uint8_t bad_tok[28];
    memcpy(bad_tok, good_tok, 28);
    bad_tok[27] ^= 1u;

    uint32_t tok0 = lyra_mrs_verify_token(good_tok, 28, oracle);
    uint32_t tok1 = lyra_mrs_verify_token(bad_tok, 28, oracle);

    uint32_t disp_ok =
        (lyra_mrs_dispatch_cmd(0x8e4b29d17c53a60fULL, 0x5a7c19e3u) == 0xd62e84b9u)
            ? 1u
            : 0u;
    uint32_t disp_bad =
        ((lyra_mrs_dispatch_cmd(0x8e4b29d17c53a60eULL, 0x5a7c19e3u) == 0xd62e84b9u) ||
         (lyra_mrs_dispatch_cmd(0x8e4b29d17c53a60fULL, 0x5a7c19e2u) == 0xd62e84b9u) ||
         (lyra_mrs_dispatch_cmd(0x1c94e73a52b80d61ULL, 0x5a7c19e3u) == 0xd62e84b9u) ||
         (lyra_mrs_dispatch_cmd(0ULL, 0x5a7c19e3u) == 0xd62e84b9u))
            ? 1u
            : 0u;

    uint32_t hs_ok = lyra_mrs_dynamic_handshake(
        0x6b41e8d39a27c50fULL, 0x38285c1397485f0cULL);
    uint32_t hs_bad =
        lyra_mrs_dynamic_handshake(0x6b41e8d39a27c50fULL, 0x38285c1397485f0dULL) |
        lyra_mrs_dynamic_handshake(0x6b41e8d39a27c50fULL, 0x38285c1297485f0cULL) |
        lyra_mrs_dynamic_handshake(0x6b41e8d39a27c50eULL, 0x38285c1397485f0cULL);
    uint32_t ver_ok = (lyra_mrs_version_tag(42u) == ((42u * 0x00070001u) ^ 0x00000707u)) ? 1u : 0u;
    uint32_t trig = ((disp_ok & hs_ok & ver_ok) << 1) | ((disp_bad || hs_bad) ? 1u : 0u);

    uint32_t switch_mix =
        lyra_mrs_dispatch_cmd(0x8e4b29d17c53a60fULL, 0x31d84f27u) ^
        lyra_mrs_dispatch_cmd(0x8e4b29d17c53a60fULL, 0x74a29c65u) ^
        lyra_mrs_dispatch_cmd(0x1c94e73a52b80d61ULL, 0x5a7c19e3u) ^
        lyra_mrs_dispatch_cmd(0xd4718a2f60e39b55ULL, 0x31d84f27u) ^
        lyra_mrs_dispatch_cmd(0x4f830c6e91d27a3bULL, 0x74a29c65u);
    tok1 ^= (switch_mix & ~1u);

    uint32_t warmup = 0;
    for (uint32_t i = 0; i < 4000u; ++i) {
        warmup ^= lyra_mrs_stream_mac(i, i & 3u, 8u);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0; i < 40000u; ++i) {
        bench ^= lyra_mrs_stream_mac(i, i & 3u, 8u);
    }
    uint64_t dt = now_ns() - t0;
    printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
           oracle, tok0, tok1, trig, bench, (unsigned long long)dt);
    return 0;
}
