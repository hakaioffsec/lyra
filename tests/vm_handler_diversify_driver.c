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

/* Compiled independently, never passed to Lyra and never linked with LTO. */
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

#ifdef VM_DIV_PRODUCER
extern uint64_t vm_c_mix(uint64_t, uint64_t);
extern uint32_t vm_c_variants(uint32_t, uint32_t, uint32_t);
extern uint32_t vm_c_branch(uint32_t, uint32_t);
extern uint64_t vm_c_timed(uint64_t, uint64_t, uint32_t);

static uint64_t mix_ref(uint64_t x, uint64_t y) {
    uint64_t a = x + y;
    uint64_t b = a ^ (x + 17u);
    uint64_t c = (b - y) | (x & UINT64_C(0xff00ff00ff00ff00));
    uint64_t d = (c + a) ^ (b & y);
    return (d - x) + (c ^ UINT64_C(0x9e3779b97f4a7c15));
}

static uint32_t variants_ref(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t a = (x + y) ^ z;
    uint32_t b = (a + x) ^ (y + 23u);
    uint32_t c = (b + z) - (a & x);
    uint32_t d = (c + y) | (b ^ 0x5a5a5a5au);
    return (d + a) - (c ^ z);
}

static uint32_t branch_ref(uint32_t x, uint32_t y) {
    uint32_t a = (x ^ y) + 19u;
    uint32_t b = (a & 0x0f0f0f0fu) | (x & 0xf0f0f0f0u);
    if ((b & 1u) != 0u)
        return (b + y) ^ (a - x);
    return (b - y) + (a ^ x);
}

static uint64_t timed_ref(uint64_t x, uint64_t y, uint32_t rounds) {
    uint64_t acc = (x + y) ^ (x - 31u);
    uint64_t mask = (x & y) | UINT64_C(0x55aa55aa55aa55aa);
    for (uint32_t i = 0; i < rounds; ++i) {
        acc = (acc + mask) ^ (acc - y);
        mask = (mask ^ x) + 7u;
        if ((acc & UINT64_C(0xfff)) == UINT64_C(0x5a5))
            break;
    }
    return (acc ^ mask) + (x & UINT64_C(0xffff));
}

static int oracle(uint64_t seed) {
    const uint64_t edges[] = {
        UINT64_C(0), UINT64_C(1), UINT64_C(2), UINT64_C(0x7fffffff),
        UINT64_C(0x80000000), UINT64_C(0xffffffff),
        UINT64_C(0x5555555555555555), UINT64_C(0xaaaaaaaaaaaaaaaa),
        UINT64_C(0x7fffffffffffffff), UINT64_C(0x8000000000000000),
        UINT64_C(0xffffffffffffffff)
    };
    const size_t n = sizeof(edges) / sizeof(edges[0]);
    for (size_t i = 0; i < n; ++i) {
        uint64_t x = edges[i];
        uint64_t y = edges[(i + 3) % n];
        uint32_t z = (uint32_t)edges[(i + 7) % n];
        if (!equal(vm_c_mix(x, y), mix_ref(x, y), "vm_c_mix"))
            return 0;
        if (!equal(vm_c_variants((uint32_t)x, (uint32_t)y, z),
                   variants_ref((uint32_t)x, (uint32_t)y, z), "vm_c_variants"))
            return 0;
        if (!equal(vm_c_branch((uint32_t)x, (uint32_t)y),
                   branch_ref((uint32_t)x, (uint32_t)y), "vm_c_branch"))
            return 0;
        for (uint32_t r = 0; r <= 4; ++r) {
            if (!equal(vm_c_timed(x, y, r), timed_ref(x, y, r), "vm_c_timed"))
                return 0;
        }
    }
    uint64_t state = seed;
    for (unsigned i = 0; i < 64; ++i) {
        uint64_t x = advance(&state);
        uint64_t y = advance(&state);
        uint32_t z = (uint32_t)advance(&state);
        if (!equal(vm_c_mix(x, y), mix_ref(x, y), "vm_c_mix_rng") ||
            !equal(vm_c_variants((uint32_t)x, (uint32_t)y, z),
                   variants_ref((uint32_t)x, (uint32_t)y, z), "vm_c_variants_rng") ||
            !equal(vm_c_branch((uint32_t)x, (uint32_t)y),
                   branch_ref((uint32_t)x, (uint32_t)y), "vm_c_branch_rng") ||
            !equal(vm_c_timed(x, y, i & 7u), timed_ref(x, y, i & 7u), "vm_c_timed_rng"))
            return 0;
    }
    return 1;
}
#else
extern uint64_t vm_div_widths(uint64_t, uint64_t);
extern uint32_t vm_div_variants(uint32_t, uint32_t);
extern uint32_t vm_div_isolation(uint32_t, uint32_t, const uint32_t *);
extern uint64_t vm_div_timed(uint64_t, uint64_t, uint32_t);

static uint64_t widths_ref(uint64_t x, uint64_t y) {
    uint64_t x2 = x & 3u, y2 = y & 3u;
    uint64_t r2 = (((x2 + y2) & 3u) - y2) & 3u;
    uint8_t x8 = (uint8_t)x, y8 = (uint8_t)y;
    uint64_t r8 = (uint8_t)((uint8_t)(x8 ^ y8) & y8);
    uint16_t x16 = (uint16_t)x, y16 = (uint16_t)y;
    uint64_t r16 = (uint16_t)((uint16_t)(x16 | y16) - x16);
    uint32_t x32 = (uint32_t)x, y32 = (uint32_t)y;
    uint64_t r32 = (uint32_t)((uint32_t)(x32 + y32) ^ x32);
    uint64_t m1 = r2 + r8;
    uint64_t m2 = m1 ^ r16;
    uint64_t m3 = m2 - r32;
    uint64_t m4 = m3 & x;
    return m4 | y;
}

static uint32_t ir_variants_ref(uint32_t x, uint32_t y) {
    uint32_t a1 = x + y;
    uint32_t a2 = a1 + 13u;
    uint32_t a3 = a2 + x;
    uint32_t a4 = a3 + y;
    uint32_t x1 = a4 ^ x;
    uint32_t x2 = x1 ^ 29u;
    uint32_t x3 = x2 ^ y;
    uint32_t s1 = y - x3;
    return 101u - s1;
}

static uint32_t isolation_ref(uint32_t x, uint32_t unproven, uint32_t mem) {
    uint32_t def_add = x + 7u;
    uint32_t u1 = mem + x;
    uint32_t u2 = unproven + def_add;
    uint32_t def_xor = mem ^ x;
    uint32_t bit32 = (x != 0u) ? 1u : 0u;
    return ((u1 + u2) ^ def_xor) + bit32;
}

static uint64_t ir_timed_ref(uint64_t x, uint64_t y, uint32_t rounds) {
    uint64_t k1 = x + y;
    uint64_t k2 = k1 ^ UINT64_C(165);
    uint64_t k3 = k2 - x;
    uint64_t k4 = k3 & y;
    uint64_t k5 = k4 | x;
    uint64_t acc = k5 + k1;
    for (uint32_t i = 0; i < rounds; ++i) {
        uint64_t t1 = acc + k1;
        uint64_t t2 = t1 ^ k2;
        uint64_t t3 = t2 - k3;
        acc = t3 + UINT64_C(3);
    }
    return acc;
}

static int oracle(uint64_t seed) {
    const uint64_t edges[] = {
        UINT64_C(0), UINT64_C(1), UINT64_C(2), UINT64_C(3),
        UINT64_C(0x7f), UINT64_C(0x80), UINT64_C(0xff),
        UINT64_C(0x7fff), UINT64_C(0x8000), UINT64_C(0xffff),
        UINT64_C(0x7fffffff), UINT64_C(0x80000000), UINT64_C(0xffffffff),
        UINT64_C(0x5555555555555555), UINT64_C(0xaaaaaaaaaaaaaaaa),
        UINT64_C(0x7fffffffffffffff), UINT64_C(0x8000000000000000),
        UINT64_C(0xffffffffffffffff)
    };
    const size_t n = sizeof(edges) / sizeof(edges[0]);
    for (size_t i = 0; i < n; ++i) {
        uint64_t x = edges[i];
        uint64_t y = edges[(i + 5) % n];
        uint32_t mem = (uint32_t)edges[(i + 9) % n];
        if (!equal(vm_div_widths(x, y), widths_ref(x, y), "vm_div_widths"))
            return 0;
        if (!equal(vm_div_variants((uint32_t)x, (uint32_t)y),
                   ir_variants_ref((uint32_t)x, (uint32_t)y), "vm_div_variants"))
            return 0;
        if (!equal(vm_div_isolation((uint32_t)x, (uint32_t)y, &mem),
                   isolation_ref((uint32_t)x, (uint32_t)y, mem), "vm_div_isolation"))
            return 0;
        for (uint32_t r = 0; r <= 4; ++r) {
            if (!equal(vm_div_timed(x, y, r), ir_timed_ref(x, y, r), "vm_div_timed"))
                return 0;
        }
    }
    uint64_t state = seed;
    for (unsigned i = 0; i < 64; ++i) {
        uint64_t x = advance(&state);
        uint64_t y = advance(&state);
        uint32_t mem = (uint32_t)advance(&state);
        if (!equal(vm_div_widths(x, y), widths_ref(x, y), "vm_div_widths_rng") ||
            !equal(vm_div_variants((uint32_t)x, (uint32_t)y),
                   ir_variants_ref((uint32_t)x, (uint32_t)y), "vm_div_variants_rng") ||
            !equal(vm_div_isolation((uint32_t)x, (uint32_t)y, &mem),
                   isolation_ref((uint32_t)x, (uint32_t)y, mem), "vm_div_isolation_rng") ||
            !equal(vm_div_timed(x, y, i & 7u), ir_timed_ref(x, y, i & 7u), "vm_div_timed_rng"))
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
#ifdef VM_DIV_PRODUCER
    for (unsigned i = 0; i < calls; ++i)
        expected += timed_ref(seed + i, (seed ^ UINT64_C(0x55555555)) + i, rounds);
    uint64_t start = nanoseconds();
    for (unsigned i = 0; i < calls; ++i)
        actual += vm_c_timed(seed + i, (seed ^ UINT64_C(0x55555555)) + i, rounds);
#else
    for (unsigned i = 0; i < calls; ++i)
        expected += ir_timed_ref(seed + i, (seed ^ UINT64_C(0x55555555)) + i, rounds);
    uint64_t start = nanoseconds();
    for (unsigned i = 0; i < calls; ++i)
        actual += vm_div_timed(seed + i, (seed ^ UINT64_C(0x55555555)) + i, rounds);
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
#ifdef VM_DIV_PRODUCER
    puts("VM handler diversify producer ok");
#else
    puts("VM handler diversify ok");
#endif
    return 0;
}
