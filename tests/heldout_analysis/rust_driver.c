/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Portable native driver for the Held-Out Rust Suite ("rust"), linked against
 * the Lyra-obfuscated `lyra_rust_witness` staticlib.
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

uint32_t lyra_rs_dispatch_cmd(uint64_t cmd, uint32_t sub);
uint32_t lyra_rs_verify_token(const uint8_t *ptr, size_t len, uint32_t salt);
uint32_t lyra_rs_dynamic_handshake(uint64_t nonce, uint64_t response);
uint32_t lyra_rs_cipher_round(uint32_t seed, uint32_t mode, uint32_t count);

int main(void) {
    uint32_t oracle = 0;
    for (uint32_t m = 0; m < 4; ++m) {
        for (uint32_t s = 1; s <= 16; ++s) {
            oracle ^= lyra_rs_cipher_round(s * 0x01010101u, m, 12);
        }
    }

    static const char good_tok_str[] = "LYRA_RUST_AUTH_v1_8d4f2a6c9e";
    const uint8_t *good_tok = (const uint8_t *)good_tok_str;
    uint8_t bad_tok[28];
    memcpy(bad_tok, good_tok, 28);
    bad_tok[27] ^= 1u;

    uint32_t tok0 = lyra_rs_verify_token(good_tok, 28, oracle);
    uint32_t tok1 = lyra_rs_verify_token(bad_tok, 28, oracle);

    uint32_t disp_ok =
        (lyra_rs_dispatch_cmd(0xc37b19e48a52d607ULL, 0x4b8e219du) == 0xb4917c3fu)
            ? 1u
            : 0u;
    uint32_t disp_bad =
        ((lyra_rs_dispatch_cmd(0xc37b19e48a52d606ULL, 0x4b8e219du) == 0xb4917c3fu) ||
         (lyra_rs_dispatch_cmd(0xc37b19e48a52d607ULL, 0x4b8e219cu) == 0xb4917c3fu) ||
         (lyra_rs_dispatch_cmd(0x1d8a4f297c63b502ULL, 0x4b8e219du) == 0xb4917c3fu) ||
         (lyra_rs_dispatch_cmd(0ULL, 0x4b8e219du) == 0xb4917c3fu))
            ? 1u
            : 0u;

    uint32_t hs_ok = lyra_rs_dynamic_handshake(
        0x4d92a61fe3087c5bULL, 0x71955ce3b54dfaceULL);
    uint32_t hs_bad =
        lyra_rs_dynamic_handshake(0x4d92a61fe3087c5bULL, 0x71955ce3b54dfacfULL) |
        lyra_rs_dynamic_handshake(0x4d92a61fe3087c5bULL, 0x71955ce2b54dfaceULL) |
        lyra_rs_dynamic_handshake(0x4d92a61fe3087c5aULL, 0x71955ce3b54dfaceULL);

    uint32_t trig = ((disp_ok & hs_ok) << 1) | ((disp_bad | (hs_bad ? 1u : 0u)) ? 1u : 0u);

    uint32_t switch_mix =
        lyra_rs_dispatch_cmd(0xc37b19e48a52d607ULL, 0x71c49a23u) ^
        lyra_rs_dispatch_cmd(0xc37b19e48a52d607ULL, 0x39a2e581u) ^
        lyra_rs_dispatch_cmd(0x1d8a4f297c63b502ULL, 0x4b8e219du) ^
        lyra_rs_dispatch_cmd(0xe52c9b174f813a6dULL, 0x71c49a23u) ^
        lyra_rs_dispatch_cmd(0x27f46c8391d5e84bULL, 0x39a2e581u);
    tok1 ^= (switch_mix & ~1u);

    uint32_t warmup = 0;
    for (uint32_t i = 0; i < 10000; ++i) {
        warmup ^= lyra_rs_cipher_round(i, i & 3u, 8);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0; i < 120000; ++i) {
        bench ^= lyra_rs_cipher_round(i, i & 3u, 8);
    }
    uint64_t dt = now_ns() - t0;
    printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
           oracle, tok0, tok1, trig, bench, (unsigned long long)dt);
    return 0;
}
