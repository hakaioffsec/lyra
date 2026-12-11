/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

static int equal(uint64_t actual, uint64_t expected, const char *label) {
    if (actual == expected)
        return 1;
    fprintf(stderr, "%s: got %016" PRIx64 ", expected %016" PRIx64 "\n",
            label, actual, expected);
    return 0;
}

static uint64_t advance(uint64_t *state) {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return *state;
}

static uint64_t mask_w(unsigned w) {
    return w == 64u ? ~UINT64_C(0) : ((UINT64_C(1) << w) - 1u);
}

static uint64_t fshl_ref(uint64_t a, uint64_t b, uint64_t s, unsigned w) {
    uint64_t m = mask_w(w);
    uint64_t av = a & m, bv = b & m;
    unsigned k = (unsigned)((s & m) % w);
    if (k == 0u)
        return av;
    return ((av << k) | (bv >> (w - k))) & m;
}

static uint64_t fshr_ref(uint64_t a, uint64_t b, uint64_t s, unsigned w) {
    uint64_t m = mask_w(w);
    uint64_t av = a & m, bv = b & m;
    unsigned k = (unsigned)((s & m) % w);
    if (k == 0u)
        return bv;
    return ((bv >> k) | (av << (w - k))) & m;
}

static int64_t sext_w(uint64_t v, unsigned w) {
    uint64_t m = mask_w(w);
    v &= m;
    uint64_t sign = UINT64_C(1) << (w - 1u);
    if (v & sign)
        return (int64_t)(v | ~m);
    return (int64_t)v;
}

static uint64_t smin_ref(uint64_t a, uint64_t b, unsigned w) {
    int64_t sa = sext_w(a, w), sb = sext_w(b, w);
    return (uint64_t)(sa < sb ? sa : sb) & mask_w(w);
}

static uint64_t smax_ref(uint64_t a, uint64_t b, unsigned w) {
    int64_t sa = sext_w(a, w), sb = sext_w(b, w);
    return (uint64_t)(sa > sb ? sa : sb) & mask_w(w);
}

static uint64_t umin_ref(uint64_t a, uint64_t b, unsigned w) {
    uint64_t m = mask_w(w);
    uint64_t av = a & m, bv = b & m;
    return av < bv ? av : bv;
}

static uint64_t umax_ref(uint64_t a, uint64_t b, unsigned w) {
    uint64_t m = mask_w(w);
    uint64_t av = a & m, bv = b & m;
    return av > bv ? av : bv;
}

static uint64_t abs_wrap_ref(uint64_t x, unsigned w) {
    uint64_t m = mask_w(w);
    uint64_t xv = x & m;
    uint64_t sign = UINT64_C(1) << (w - 1u);
    if (xv & sign)
        return (UINT64_C(0) - xv) & m;
    return xv;
}

#ifdef VM_SI_PRODUCER
extern uint64_t vm_si_c_rotate(uint64_t, uint64_t, uint32_t);
extern uint64_t vm_si_c_minmax(int64_t, int64_t, uint64_t, uint64_t);
extern int64_t vm_si_c_abs(int64_t, int32_t);
extern uint64_t vm_si_c_timed(uint64_t, uint64_t, uint32_t);

static uint64_t c_rotate_ref(uint64_t x, uint64_t y, uint32_t k) {
    uint64_t r1 = fshl_ref(x ^ y, x ^ y, k, 64u);
    uint32_t r2 = (uint32_t)fshr_ref(r1, r1, k + 5u, 32u);
    uint64_t r3 = fshl_ref(r1 + (uint64_t)r2, r1 + (uint64_t)r2, 17u, 64u);
    return (r3 ^ y) + (uint64_t)r2;
}

static uint64_t c_minmax_ref(int64_t a, int64_t b, uint64_t u, uint64_t v) {
    int64_t slo = a < b ? a : b;
    int64_t shi = a > b ? a : b;
    uint64_t ulo = u < v ? u : v;
    uint64_t uhi = u > v ? u : v;
    return ((uint64_t)slo ^ (uint64_t)shi) + (ulo ^ uhi);
}

static int64_t c_abs_ref(int64_t x, int32_t y) {
    uint64_t ax = abs_wrap_ref((uint64_t)x, 64u);
    uint32_t ay = (uint32_t)abs_wrap_ref((uint64_t)(uint32_t)y, 32u);
    return (int64_t)((ax ^ ((uint64_t)ay << 16)) + 37u);
}

static uint64_t c_timed_ref(uint64_t x, uint64_t y, uint32_t rounds) {
    uint64_t acc = fshl_ref(x + y, x + y, 11u, 64u);
    for (uint32_t i = 0; i < rounds; ++i) {
        uint64_t r = fshl_ref(acc ^ y, acc ^ y, 7u, 64u);
        uint64_t lo = r < acc ? r : acc;
        uint64_t hi = r > x ? r : x;
        uint64_t mag = abs_wrap_ref(lo, 64u);
        acc = (hi ^ mag) + 19u;
        if ((acc & UINT64_C(0xfff)) == UINT64_C(0x5a5))
            break;
    }
    return acc;
}

static int oracle(uint64_t seed) {
    const uint64_t edges[] = {
        UINT64_C(0), UINT64_C(1), UINT64_C(7), UINT64_C(31), UINT64_C(32),
        UINT64_C(63), UINT64_C(64), UINT64_C(0x7fffffff), UINT64_C(0x80000001),
        UINT64_C(0xffffffff), UINT64_C(0x7fffffffffffffff),
        UINT64_C(0x8000000000000001), UINT64_C(0xffffffffffffffff)
    };
    const size_t n = sizeof(edges) / sizeof(edges[0]);
    for (size_t i = 0; i < n; ++i) {
        uint64_t x = edges[i];
        uint64_t y = edges[(i + 5) % n];
        uint32_t k = (uint32_t)edges[(i + 2) % n];
        if (!equal(vm_si_c_rotate(x, y, k), c_rotate_ref(x, y, k), "vm_si_c_rotate"))
            return 0;
        if (!equal(vm_si_c_minmax((int64_t)x, (int64_t)y, x, y),
                   c_minmax_ref((int64_t)x, (int64_t)y, x, y), "vm_si_c_minmax"))
            return 0;
        int64_t sx = (x == UINT64_C(0x8000000000000000)) ? (int64_t)1 : (int64_t)x;
        int32_t sy = ((uint32_t)y == 0x80000000u) ? 1 : (int32_t)(uint32_t)y;
        if (!equal((uint64_t)vm_si_c_abs(sx, sy), (uint64_t)c_abs_ref(sx, sy), "vm_si_c_abs"))
            return 0;
        for (uint32_t r = 0; r <= 4; ++r) {
            if (!equal(vm_si_c_timed(x, y, r), c_timed_ref(x, y, r), "vm_si_c_timed"))
                return 0;
        }
    }
    uint64_t state = seed;
    for (unsigned i = 0; i < 64; ++i) {
        uint64_t x = advance(&state);
        uint64_t y = advance(&state);
        uint32_t k = (uint32_t)advance(&state);
        int64_t sx = (x == UINT64_C(0x8000000000000000)) ? 0 : (int64_t)x;
        int32_t sy = ((uint32_t)y == 0x80000000u) ? 0 : (int32_t)(uint32_t)y;
        if (!equal(vm_si_c_rotate(x, y, k), c_rotate_ref(x, y, k), "vm_si_c_rotate_rng") ||
            !equal(vm_si_c_minmax((int64_t)x, (int64_t)y, x, y),
                   c_minmax_ref((int64_t)x, (int64_t)y, x, y), "vm_si_c_minmax_rng") ||
            !equal((uint64_t)vm_si_c_abs(sx, sy), (uint64_t)c_abs_ref(sx, sy), "vm_si_c_abs_rng") ||
            !equal(vm_si_c_timed(x, y, i & 7u), c_timed_ref(x, y, i & 7u), "vm_si_c_timed_rng"))
            return 0;
    }
    return 1;
}
#else
extern uint64_t vm_si_funnel(uint64_t, uint64_t, uint64_t);
extern uint64_t vm_si_minmax(uint64_t, uint64_t);
extern uint64_t vm_si_abs(uint64_t);
extern uint64_t vm_si_timed(uint64_t, uint64_t, uint32_t);

static uint64_t funnel_ref(uint64_t a, uint64_t b, uint64_t s) {
    uint64_t fl1 = fshl_ref(a, b, s, 1u), fr1 = fshr_ref(a, b, s, 1u);
    uint64_t fl7 = fshl_ref(a, b, s, 7u), fr7 = fshr_ref(a, b, s, 7u);
    uint64_t fl8 = fshl_ref(a, b, s, 8u), fr13 = fshr_ref(a, b, s, 13u);
    uint64_t fl16 = fshl_ref(a, b, s, 16u);
    uint64_t fl32 = fshl_ref(a, b, s, 32u), fr32 = fshr_ref(a, b, s, 32u);
    uint64_t fl48 = fshl_ref(a, b, s, 48u);
    uint64_t fl64 = fshl_ref(a, b, s, 64u), fr64 = fshr_ref(a, b, s, 64u);
    uint64_t m = fl64 + fr64;
    m ^= fl48;
    m += fl32;
    m ^= fr32;
    m += fl16;
    m ^= fr13;
    m += fl8;
    m ^= fl7;
    m += fr7;
    m ^= fl1;
    return m + fr1;
}

static uint64_t minmax_ref(uint64_t a, uint64_t b) {
    uint64_t s1 = smin_ref(a, b, 1u), u1 = umax_ref(a, b, 1u);
    uint64_t s7 = smax_ref(a, b, 7u), u7 = umin_ref(a, b, 7u);
    uint64_t s8a = smin_ref(a, b, 8u), s8b = smax_ref(a, b, 8u);
    uint64_t u16a = umin_ref(a, b, 16u), u16b = umax_ref(a, b, 16u);
    uint64_t s32a = smin_ref(a, b, 32u), s32b = smax_ref(a, b, 32u);
    uint64_t u64a = umin_ref(a, b, 64u), u64b = umax_ref(a, b, 64u);
    uint64_t m = u64a ^ u64b;
    m += s32a;
    m ^= s32b;
    m += u16a;
    m ^= u16b;
    m += s8a;
    m ^= s8b;
    m += s7;
    m ^= u7;
    m += s1;
    return m ^ u1;
}

static uint64_t ir_abs_ref(uint64_t x) {
    uint64_t r1 = abs_wrap_ref(x, 1u);
    uint64_t r7 = abs_wrap_ref(x, 7u);
    uint64_t r8 = abs_wrap_ref(x, 8u);
    uint64_t r16 = abs_wrap_ref(x, 16u);
    uint64_t r32 = abs_wrap_ref(x, 32u);
    uint64_t r64 = abs_wrap_ref(x, 64u);
    uint64_t m = r64 + r32;
    m ^= r32;
    m += r16;
    m ^= r8;
    m += r7;
    return m ^ r1;
}

static uint64_t ir_timed_ref(uint64_t x, uint64_t y, uint32_t rounds) {
    uint64_t acc = fshl_ref(x + y, x, 13u, 64u);
    for (uint32_t i = 0; i < rounds; ++i) {
        uint64_t rot = fshr_ref(acc, y, 7u, 64u);
        uint64_t lo = rot < acc ? rot : acc;
        uint64_t hi = rot > x ? rot : x;
        uint64_t mag = abs_wrap_ref(lo, 64u);
        acc = (hi ^ mag) + 19u;
    }
    return acc;
}

static int oracle(uint64_t seed) {
    const uint64_t edges[] = {
        UINT64_C(0), UINT64_C(1), UINT64_C(0x3f), UINT64_C(0x40), UINT64_C(0x7f),
        UINT64_C(0x80), UINT64_C(0xff), UINT64_C(0x7fff), UINT64_C(0x8000),
        UINT64_C(0xffff), UINT64_C(0x7fffffff), UINT64_C(0x80000000),
        UINT64_C(0xffffffff), UINT64_C(0x7fffffffffffffff),
        UINT64_C(0x8000000000000000), UINT64_C(0xffffffffffffffff)
    };
    const size_t n = sizeof(edges) / sizeof(edges[0]);
    for (size_t i = 0; i < n; ++i) {
        uint64_t a = edges[i];
        uint64_t b = edges[(i + 5) % n];
        uint64_t s = edges[(i + 3) % n];
        if (!equal(vm_si_funnel(a, b, s), funnel_ref(a, b, s), "vm_si_funnel") ||
            !equal(vm_si_minmax(a, b), minmax_ref(a, b), "vm_si_minmax") ||
            !equal(vm_si_abs(a), ir_abs_ref(a), "vm_si_abs"))
            return 0;
        for (uint32_t r = 0; r <= 4; ++r) {
            if (!equal(vm_si_timed(a, b, r), ir_timed_ref(a, b, r), "vm_si_timed"))
                return 0;
        }
    }
    uint64_t state = seed;
    for (unsigned i = 0; i < 64; ++i) {
        uint64_t a = advance(&state);
        uint64_t b = advance(&state);
        uint64_t s = advance(&state);
        if (!equal(vm_si_funnel(a, b, s), funnel_ref(a, b, s), "vm_si_funnel_rng") ||
            !equal(vm_si_minmax(a, b), minmax_ref(a, b), "vm_si_minmax_rng") ||
            !equal(vm_si_abs(a), ir_abs_ref(a), "vm_si_abs_rng") ||
            !equal(vm_si_timed(a, b, i & 7u), ir_timed_ref(a, b, i & 7u), "vm_si_timed_rng"))
            return 0;
    }
    return 1;
}
#endif

static uint64_t nanoseconds(void) {
#ifdef _WIN32
    LARGE_INTEGER counter, frequency;
    if (!QueryPerformanceCounter(&counter) || !QueryPerformanceFrequency(&frequency) ||
        frequency.QuadPart <= 0)
        exit(2);
    return (uint64_t)(counter.QuadPart / frequency.QuadPart) * UINT64_C(1000000000)
         + (uint64_t)(counter.QuadPart % frequency.QuadPart) * UINT64_C(1000000000)
           / (uint64_t)frequency.QuadPart;
#else
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        exit(2);
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
#endif
}

static int benchmark(uint64_t seed) {
    const unsigned calls = 2000;
    const unsigned rounds = 4;
    uint64_t expected = 0, actual = 0;
#ifdef VM_SI_PRODUCER
    for (unsigned i = 0; i < calls; ++i)
        expected += c_timed_ref(seed + i, (seed ^ UINT64_C(0x55555555)) + i, rounds);
    uint64_t start = nanoseconds();
    for (unsigned i = 0; i < calls; ++i)
        actual += vm_si_c_timed(seed + i, (seed ^ UINT64_C(0x55555555)) + i, rounds);
#else
    for (unsigned i = 0; i < calls; ++i)
        expected += ir_timed_ref(seed + i, (seed ^ UINT64_C(0x55555555)) + i, rounds);
    uint64_t start = nanoseconds();
    for (unsigned i = 0; i < calls; ++i)
        actual += vm_si_timed(seed + i, (seed ^ UINT64_C(0x55555555)) + i, rounds);
#endif
    uint64_t elapsed = nanoseconds() - start;
    if (!equal(actual, expected, "timed checksum"))
        return 1;
    printf("{\"calls\":%u,\"rounds\":%u,\"work_ns\":%" PRIu64 ",\"checksum\":%" PRIu64 "}\n",
           calls, rounds, elapsed, actual);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--bench") == 0)
        return benchmark(UINT64_C(0x0123456789abcdef));
    uint64_t seed = UINT64_C(0x0123456789abcdef);
    if (argc == 2) {
        char *end = NULL;
        seed = strtoull(argv[1], &end, 0);
        if (!end || *end || seed == 0)
            return 2;
    } else if (argc != 1) {
        return 2;
    }
    if (!oracle(seed))
        return 1;
#ifdef VM_SI_PRODUCER
    puts("VM scalar intrinsics producer ok");
#else
    puts("VM scalar intrinsics ok");
#endif
    return 0;
}
