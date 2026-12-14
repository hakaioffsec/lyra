/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Portable native driver for Held-Out Suite v2 ("protocol").
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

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

uint32_t proto_dispatch_tag(uint64_t cmd, uint32_t sub);
uint32_t proto_verify_token(const uint8_t *buf, uint32_t salt);
uint32_t proto_dynamic_handshake(uint64_t nonce, uint64_t response);
uint32_t proto_cipher_round(uint32_t seed, uint32_t mode, uint32_t count);

int main(void) {
    uint32_t oracle = 0;
    for (uint32_t m = 0; m < 4; ++m) {
        for (uint32_t s = 1; s <= 16; ++s) {
            oracle ^= proto_cipher_round(s * 0x01010101u, m, 12);
        }
    }

    static const char good_tok_str[] = "LYRA_PROTO_AUTH_v2_9f3a7c11e";
    const uint8_t *good_tok = (const uint8_t *)good_tok_str;
    uint8_t bad_tok[28];
    memcpy(bad_tok, good_tok, 28);
    bad_tok[27] ^= 1u;

    uint32_t tok0 = proto_verify_token(good_tok, oracle);
    uint32_t tok1 = proto_verify_token(bad_tok, oracle);

    uint32_t disp_ok =
        (proto_dispatch_tag(0x90c857eb575b5ed8ULL, 0x14564358u) == 0xa026a11fu)
            ? 1u
            : 0u;
    uint32_t disp_bad =
        ((proto_dispatch_tag(0x90c857eb575b5ed9ULL, 0x14564358u) == 0xa026a11fu) ||
         (proto_dispatch_tag(0x90c857eb575b5ed8ULL, 0x14564359u) == 0xa026a11fu) ||
         (proto_dispatch_tag(0x0c3a0fcab68e3dcaULL, 0x14564358u) == 0xa026a11fu) ||
         (proto_dispatch_tag(0ULL, 0x14564358u) == 0xa026a11fu))
            ? 1u
            : 0u;

    uint32_t hs_ok = proto_dynamic_handshake(
        0x7a4e19c3b82d6051ULL, 0x1a72c88fd1305ea9ULL);
    uint32_t hs_bad =
        proto_dynamic_handshake(0x7a4e19c3b82d6051ULL, 0x1a72c88fd1305ea8ULL) |
        proto_dynamic_handshake(0x7a4e19c3b82d6051ULL, 0x1a72c88ed1305ea9ULL) |
        proto_dynamic_handshake(0x7a4e19c3b82d6050ULL, 0x1a72c88fd1305ea9ULL);

    /* Pack dispatch + handshake checks into trig: bit 1 = all ok, bit 0 = any bad. */
    uint32_t trig = ((disp_ok & hs_ok) << 1) | ((disp_bad | (hs_bad ? 1u : 0u)) ? 1u : 0u);

    /* Exercise extra switch arms so optimizer/linker can never treat them as dead. */
    uint32_t switch_mix =
        proto_dispatch_tag(0x90c857eb575b5ed8ULL, 0x64a20bb0u) ^
        proto_dispatch_tag(0x90c857eb575b5ed8ULL, 0x2b302482u) ^
        proto_dispatch_tag(0x0c3a0fcab68e3dcaULL, 0x14564358u) ^
        proto_dispatch_tag(0xec3ed4eccb179243ULL, 0x64a20bb0u) ^
        proto_dispatch_tag(0x142fb27ca6a91d59ULL, 0x2b302482u);
    tok1 ^= (switch_mix & ~1u);

    uint32_t warmup = 0;
    for (uint32_t i = 0; i < 10000; ++i) {
        warmup ^= proto_cipher_round(i, i & 3u, 8);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0; i < 120000; ++i) {
        bench ^= proto_cipher_round(i, i & 3u, 8);
    }
    uint64_t dt = now_ns() - t0;
    printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
           oracle, tok0, tok1, trig, bench, (unsigned long long)dt);
    return 0;
}
