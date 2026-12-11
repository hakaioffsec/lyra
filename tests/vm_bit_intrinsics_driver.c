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

/* This translation unit is compiled independently, never passed to Lyra and
 * never linked with LTO. References use mathematical bit loops, not builtins. */
static uint64_t reverse_bits(uint64_t x, unsigned width) {
    uint64_t result = 0;
    for (unsigned bit = 0; bit < width; ++bit)
        result = (result << 1) | ((x >> bit) & 1);
    return result;
}

static uint64_t population(uint64_t x, unsigned width) {
    uint64_t result = 0;
    for (unsigned bit = 0; bit < width; ++bit)
        result += (x >> bit) & 1;
    return result;
}

static uint64_t swap_bytes(uint64_t x, unsigned width) {
    uint64_t result = 0;
    for (unsigned byte = 0; byte < width / 8; ++byte)
        result = (result << 8) | ((x >> (byte * 8)) & 255);
    return result;
}

static int equal(uint64_t actual, uint64_t expected, const char *operation, unsigned width) {
    if (actual == expected)
        return 1;
    fprintf(stderr, "%s i%u: got %016" PRIx64 ", expected %016" PRIx64 "\n",
            operation, width, actual, expected);
    return 0;
}

static uint64_t advance(uint64_t *state) {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return *state;
}

#ifdef VM_BITS_PRODUCER
extern uint64_t vm_producer_bswap(uint64_t);
extern uint64_t vm_producer_reverse(uint64_t);
extern uint64_t vm_producer_popcount(uint64_t);
extern uint64_t vm_producer_pair(uint64_t);

static uint64_t pair_reference(uint64_t x) {
    return swap_bytes(x, 32) ^ reverse_bits(x >> 32, 32) ^ population(x, 64);
}

static int oracle(uint64_t seed) {
    const uint64_t fixed[] = {0, 1, UINT64_C(0x8000000000000000), UINT64_MAX,
                             UINT64_C(0x5555555555555555), UINT64_C(0x0123456789abcdef)};
    if (!equal(vm_producer_bswap(fixed[5]), UINT64_C(0xefcdab8967452301), "producer swap", 64)
        || !equal(vm_producer_reverse(fixed[5]), UINT64_C(0xf7b3d591e6a2c480), "producer reverse", 64)
        || !equal(vm_producer_popcount(fixed[5]), 32, "producer popcount", 64)
        || !equal(vm_producer_reverse(1), fixed[2], "producer high bit", 64)
        || !equal(vm_producer_popcount(UINT64_MAX), 64, "producer ones", 64))
        return 0;
    for (unsigned i = 0; i < 38; ++i) {
        uint64_t x = i < 6 ? fixed[i] : advance(&seed);
        if (!equal(vm_producer_bswap(x), swap_bytes(x, 64), "producer swap", 64)
            || !equal(vm_producer_reverse(x), reverse_bits(x, 64), "producer reverse", 64)
            || !equal(vm_producer_popcount(x), population(x, 64), "producer popcount", 64)
            || !equal(vm_producer_pair(x), pair_reference(x), "producer pair", 64))
            return 0;
    }
    return 1;
}
#else
extern uint64_t vm_bits_bswap(uint64_t, uint32_t);
extern uint64_t vm_bits_reverse(uint64_t, uint32_t);
extern uint64_t vm_bits_popcount(uint64_t, uint32_t);
extern uint64_t vm_bits_effects(uint64_t, uint32_t, uint64_t *);
extern uint64_t vm_bits_ctlz(uint64_t);
extern uint64_t vm_bits_vector(uint64_t);
extern uint64_t vm_bits_cttz(uint64_t);
extern uint64_t vm_bits_wide(uint64_t);
extern uint64_t vm_bits_unsafe(uint64_t);
extern uint64_t vm_bits_overflow(uint64_t);
extern double vm_bits_fp(double);
extern void vm_bits_memory(void *, const void *, uint64_t);

uint64_t vm_bits_tick(uint64_t x, uint64_t *state) {
    ++*state;
    return x + 3;
}

static uint64_t effects_reference(uint64_t x, unsigned rounds) {
    for (unsigned i = 0; i < (rounds & 3); ++i) {
        uint64_t swapped = swap_bytes(x, 64);
        uint64_t reversed = reverse_bits(swapped, 64);
        uint64_t sum = population(reversed, 64) + population(x ^ (i + 1), 64);
        x = (reversed + sum + 3) ^ swapped;
    }
    return x;
}

static int oracle(uint64_t seed) {
    /* Expected masks, high bits and alternating reversals are explicit, not
     * scraped from transformed IR or computed using a compiler intrinsic. */
    const struct { unsigned width; uint64_t mask, high, alternating, reversed; } cases[] = {
        {1, 1, 1, 0, 0},
        {7, 0x7f, 0x40, 0x55, 0x55},
        {8, 0xff, 0x80, 0x55, 0xaa},
        {13, 0x1fff, 0x1000, 0x1555, 0x1555},
        {16, 0xffff, 0x8000, 0x5555, 0xaaaa},
        {32, UINT64_C(0xffffffff), UINT64_C(0x80000000), UINT64_C(0x55555555), UINT64_C(0xaaaaaaaa)},
        {48, UINT64_C(0xffffffffffff), UINT64_C(0x800000000000), UINT64_C(0x555555555555), UINT64_C(0xaaaaaaaaaaaa)},
        {64, UINT64_MAX, UINT64_C(0x8000000000000000), UINT64_C(0x5555555555555555), UINT64_C(0xaaaaaaaaaaaaaaaa)}
    };
    for (unsigned c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
        unsigned w = cases[c].width;
        const uint64_t inputs[] = {0, 1, cases[c].high, cases[c].mask, cases[c].alternating};
        const uint64_t reversed[] = {0, cases[c].high, 1, cases[c].mask, cases[c].reversed};
        const uint64_t counts[] = {0, 1, 1, w, w == 1 ? 0 : (w + 1) / 2};
        for (unsigned i = 0; i < 37; ++i) {
            uint64_t x = i < 5 ? inputs[i] : advance(&seed);
            if (!equal(vm_bits_reverse(x, w), i < 5 ? reversed[i] : reverse_bits(x, w), "reverse", w)
                || !equal(vm_bits_popcount(x, w), i < 5 ? counts[i] : population(x, w), "popcount", w))
                return 0;
            if (w >= 16 && !equal(vm_bits_bswap(x, w), swap_bytes(x, w), "swap", w))
                return 0;
        }
    }
    if (!equal(vm_bits_bswap(UINT64_C(0x0123456789abcdef), 16), 0xefcd, "explicit swap", 16)
        || !equal(vm_bits_bswap(UINT64_C(0x0123456789abcdef), 32), UINT64_C(0xefcdab89), "explicit swap", 32)
        || !equal(vm_bits_bswap(UINT64_C(0x0123456789abcdef), 48), UINT64_C(0xefcdab896745), "explicit swap", 48)
        || !equal(vm_bits_bswap(UINT64_C(0x0123456789abcdef), 64), UINT64_C(0xefcdab8967452301), "explicit swap", 64))
        return 0;
    for (unsigned i = 0; i < 16; ++i) {
        uint64_t x = advance(&seed);
        for (unsigned rounds = 0; rounds <= 4; ++rounds) {
            uint64_t calls = 0;
            /* Passing null on the untaken path catches hoisted callbacks and
             * speculative memory accesses, not just a wrong returned value. */
            uint64_t actual = vm_bits_effects(x, rounds, (rounds & 3) ? &calls : NULL);
            if (!equal(actual, effects_reference(x, rounds), "effects", 64)
                || !equal(calls, rounds & 3, "callback count", 64))
                return 0;
        }
    }
    char source[] = "bounded", destination[sizeof(source)] = {0};
    vm_bits_memory(destination, source, sizeof(source));
    if (memcmp(source, destination, sizeof(source)) != 0 || vm_bits_fp(-3.5) != 3.5
        || !equal(vm_bits_ctlz(0), 64, "preserved ctlz", 64)
        || !equal(vm_bits_cttz(0), 64, "preserved cttz", 64)
        || !equal(vm_bits_ctlz(1), 63, "preserved ctlz", 64)
        || !equal(vm_bits_cttz(8), 3, "preserved ctttz", 64)
        || !equal(vm_bits_wide(UINT64_MAX), 64, "preserved i128", 128)
        || !equal(vm_bits_vector(UINT64_MAX), UINT64_C(0x0000002000000020), "preserved vector", 64)
        || !equal(vm_bits_unsafe(1), UINT64_C(0x0100000000000000), "preserved unsafe", 64)
        || !equal(vm_bits_overflow(UINT64_MAX), 0, "preserved overflow", 64))
        return 0;
    /* Poison/undef witnesses deliberately have no executable oracle. */
    return 1;
}
#endif

static uint64_t nanoseconds(void) {
#ifdef _WIN32
    LARGE_INTEGER counter, frequency;
    if (!QueryPerformanceCounter(&counter) || !QueryPerformanceFrequency(&frequency))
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
    uint64_t expected = 0, actual = 0;
#ifdef VM_BITS_PRODUCER
    const unsigned rounds = 0;
    for (unsigned i = 0; i < calls; ++i)
        expected += pair_reference(seed + i);
    uint64_t start = nanoseconds();
    for (unsigned i = 0; i < calls; ++i)
        actual += vm_producer_pair(seed + i);
#else
    const unsigned rounds = 3;
    uint64_t effects = 0;
    for (unsigned i = 0; i < calls; ++i)
        expected += effects_reference(seed + i, rounds);
    uint64_t start = nanoseconds();
    for (unsigned i = 0; i < calls; ++i)
        actual += vm_bits_effects(seed + i, rounds, &effects);
#endif
    uint64_t elapsed = nanoseconds() - start;
#ifndef VM_BITS_PRODUCER
    if (!equal(effects, calls * rounds, "timed callback count", 64))
        return 1;
#endif
    if (!equal(actual, expected, "timed checksum", 64))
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
#ifdef VM_BITS_PRODUCER
    puts("VM bit producer ok");
#else
    puts("VM bit intrinsics ok");
#endif
    return 0;
}
