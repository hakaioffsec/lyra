/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Native semantic oracle and bounded timing driver for --shuffle-blocks --shuffle-layout.
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static uint64_t now_ns(void) {
    LARGE_INTEGER freq, count;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&count);
    return (uint64_t)((count.QuadPart * 1000000000LL) / freq.QuadPart);
}
#else
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

uint32_t sl_ext_mix(uint32_t v) {
    return (v * 0x45d9f3bu) ^ (v >> 13);
}

#ifdef SL_LAY_PRODUCER
extern uint32_t sl_c_dag_one(uint32_t x, uint32_t y, uint32_t z);
extern uint32_t sl_c_dag_two(uint32_t a, uint32_t b);
extern uint32_t sl_c_dag_three(uint32_t a, uint32_t b);
extern uint32_t sl_c_dag_four(uint32_t a, uint32_t b);
extern uint32_t sl_c_dag_five(uint32_t a, uint32_t b);

static uint32_t ref_one(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t a = (x + 17u) ^ (z * 13u);
    uint32_t b = (y ^ 29u) + (x - y);
    uint32_t c = (z << 3) - (y & 4095u);
    uint32_t d = (x | 85u) ^ (z >> 2);
    uint32_t p1 = a + b;
    uint32_t p2 = c ^ d;
    if ((int32_t)p1 > (int32_t)p2) return sl_ext_mix(p1 * 3u) ^ p2;
    return sl_ext_mix(p2 + 41u) - p1;
}
#else
extern int32_t sl_protected(int32_t x);
extern int32_t sl_dag_one(int32_t x, int32_t y, int32_t z);
extern int32_t sl_dag_two(int32_t a, int32_t b);
extern int32_t sl_dag_three(int32_t a, int32_t b);
extern int32_t sl_dag_four(int32_t a, int32_t b);
extern int32_t sl_dag_five(int32_t a, int32_t b);

static uint32_t ref_ir_one(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t a = (x + 17u) ^ (z * 13u);
    uint32_t b = (y ^ 29u) + (x - y);
    uint32_t c = (z << 3) - (y & 4095u);
    uint32_t d = (x | 85u) ^ (z >> 2);
    uint32_t p1 = a + b;
    uint32_t p2 = c ^ d;
    if ((int32_t)p1 > (int32_t)p2) return (p1 * 3u) ^ p2;
    return (p2 + 41u) - p1;
}
#endif

static uint32_t ref_two(uint32_t a, uint32_t b) {
    return ((a + 7u) ^ (a * 5u)) + ((b ^ 19u) + (b - 11u));
}
static uint32_t ref_three(uint32_t a, uint32_t b) {
    return ((a << 1) ^ (b >> 1)) - ((a | 15u) + (b & 255u));
}
static uint32_t ref_four(uint32_t a, uint32_t b) {
    return (a * 9u + (b + 31u)) ^ (a ^ b);
}
static uint32_t ref_five(uint32_t a, uint32_t b) {
    return (a - 23u) * (b ^ 61u) + (a & 1023u);
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--bench") == 0) {
        int rounds = atoi(argv[2]);
        if (rounds <= 0) rounds = 1;
        uint64_t start = now_ns();
        uint64_t checksum = 0;
        for (int r = 0; r < rounds; ++r) {
            for (uint32_t i = 0; i < 50000u; ++i) {
                uint32_t x = i * 37u + (uint32_t)r;
                uint32_t y = i * 97u ^ 0x12345u;
                uint32_t z = i * 193u + 7u;
#ifdef SL_LAY_PRODUCER
                uint32_t v = sl_c_dag_one(x, y, z) ^ sl_c_dag_two(x, y) ^ sl_c_dag_three(y, z);
#else
                uint32_t v = (uint32_t)sl_dag_one((int32_t)x, (int32_t)y, (int32_t)z)
                           ^ (uint32_t)sl_dag_two((int32_t)x, (int32_t)y)
                           ^ (uint32_t)sl_dag_three((int32_t)y, (int32_t)z);
#endif
                checksum = (checksum * 131u) ^ (uint64_t)v;
            }
        }
        uint64_t elapsed = now_ns() - start;
        printf("work_ns=%llu checksum=%016llx\n",
               (unsigned long long)elapsed, (unsigned long long)checksum);
        return 0;
    }

    const uint32_t vals[] = {0u, 1u, 2u, 7u, 42u, 0x7fffffffu, 0x80000000u, 0xffffffffu};
    for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); ++i) {
        for (size_t j = 0; j < sizeof(vals) / sizeof(vals[0]); ++j) {
            uint32_t a = vals[i], b = vals[j], c = a ^ (b * 3u + 5u);
#ifdef SL_LAY_PRODUCER
            if (sl_c_dag_one(a, b, c) != ref_one(a, b, c)) return 1;
            if (sl_c_dag_two(a, b) != ref_two(a, b)) return 2;
            if (sl_c_dag_three(a, b) != ref_three(a, b)) return 3;
            if (sl_c_dag_four(a, b) != ref_four(a, b)) return 4;
            if (sl_c_dag_five(a, b) != ref_five(a, b)) return 5;
#else
            if ((uint32_t)sl_protected((int32_t)a) != a + 101u) return 10;
            if ((uint32_t)sl_dag_one((int32_t)a, (int32_t)b, (int32_t)c) != ref_ir_one(a, b, c)) return 1;
            if ((uint32_t)sl_dag_two((int32_t)a, (int32_t)b) != ref_two(a, b)) return 2;
            if ((uint32_t)sl_dag_three((int32_t)a, (int32_t)b) != ref_three(a, b)) return 3;
            if ((uint32_t)sl_dag_four((int32_t)a, (int32_t)b) != ref_four(a, b)) return 4;
            if ((uint32_t)sl_dag_five((int32_t)a, (int32_t)b) != ref_five(a, b)) return 5;
#endif
        }
    }
#ifdef SL_LAY_PRODUCER
    puts("shuffle-layout-producer-ok");
#else
    puts("shuffle-layout-ir-ok");
#endif
    return 0;
}
