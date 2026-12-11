/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Native semantic + bounded timing driver for --gep-offset --gep-dynamic.
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static uint64_t monotonic_ns(void) {
    LARGE_INTEGER freq, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    return (uint64_t)((now.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
}
#else
#include <time.h>
static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

typedef struct {
    uint8_t tag;
    uint32_t value;
    uint16_t lanes[3];
} DynRec;

#ifdef GD_PRODUCER
extern uint32_t gd_c_sum(const DynRec *arr, size_t n);
extern uint32_t gd_c_timed(const DynRec *arr, ptrdiff_t idx);

int main(int argc, char **argv) {
    DynRec recs[8];
    for (size_t i = 0; i < 8; ++i) {
        recs[i].tag = (uint8_t)(i + 1);
        recs[i].value = (uint32_t)(0x1000U + i * 37U);
        recs[i].lanes[0] = (uint16_t)(i * 3U + 1U);
        recs[i].lanes[1] = (uint16_t)(i * 5U + 2U);
        recs[i].lanes[2] = (uint16_t)(i * 7U + 3U);
    }
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        unsigned long rounds = strtoul(argv[2], NULL, 10);
        uint64_t acc = 0x2468ace013579bdfULL;
        uint64_t t0 = monotonic_ns();
        for (unsigned long r = 0; r < rounds; ++r) {
            for (unsigned long k = 0; k < 50000UL; ++k) {
                ptrdiff_t idx = (ptrdiff_t)((k + r) & 7UL);
                acc ^= (uint64_t)gd_c_timed(recs, idx);
            }
        }
        uint64_t t1 = monotonic_ns();
        printf("work_ns=%llu checksum=%016llx\n",
               (unsigned long long)(t1 - t0), (unsigned long long)acc);
        return 0;
    }
    uint32_t exp_sum = 0U;
    for (size_t i = 0; i < 8; ++i) {
        exp_sum += recs[i].value ^ ((uint32_t)recs[i].lanes[2] << 3);
    }
    if (gd_c_sum(recs, 8) != exp_sum) return 1;
    for (ptrdiff_t idx = -3; idx <= 3; ++idx) {
        const DynRec *mid = &recs[4];
        uint32_t got = gd_c_timed(mid, idx);
        uint32_t exp = mid[idx].value + (uint32_t)mid[idx].lanes[1];
        if (got != exp) return 2;
    }
    puts("gep-dynamic-producer-ok");
    return 0;
}
#else
extern void *gd_i32_idx(void *base, int64_t idx);
extern void *gd_struct_field(void *base, int32_t idx);
extern void *gd_2d_narrow(void *base, int16_t row, int8_t col);
extern uint32_t gd_timed(const DynRec *arr, int64_t idx);
extern void *gd_const_field(void *base);
extern void *gd_unit_i8_neg(void *base, int64_t idx);
extern void *gd_three_terms_neg(void *base, int64_t a, int64_t b, int64_t c);

int main(int argc, char **argv) {
    DynRec recs[8];
    for (size_t i = 0; i < 8; ++i) {
        recs[i].tag = (uint8_t)(i + 1);
        recs[i].value = (uint32_t)(0x2000U + i * 41U);
        recs[i].lanes[0] = (uint16_t)(i + 10U);
        recs[i].lanes[1] = (uint16_t)(i + 20U);
        recs[i].lanes[2] = (uint16_t)(i + 30U);
    }
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        unsigned long rounds = strtoul(argv[2], NULL, 10);
        uint64_t acc = 0x2468ace013579bdfULL;
        uint64_t t0 = monotonic_ns();
        for (unsigned long r = 0; r < rounds; ++r) {
            for (unsigned long k = 0; k < 50000UL; ++k) {
                int64_t idx = (int64_t)((k + r) & 7UL);
                acc ^= (uint64_t)gd_timed(recs, idx);
            }
        }
        uint64_t t1 = monotonic_ns();
        printf("work_ns=%llu checksum=%016llx\n",
               (unsigned long long)(t1 - t0), (unsigned long long)acc);
        return 0;
    }
    uint32_t words[16] = {0};
    uint32_t *wmid = &words[8];
    for (int64_t idx = -4; idx <= 4; ++idx) {
        if (gd_i32_idx(wmid, idx) != (void *)(wmid + idx)) return 1;
    }
    DynRec *rmid = &recs[4];
    for (int32_t idx = -3; idx <= 3; ++idx) {
        if (gd_struct_field(rmid, idx) != (void *)&rmid[idx].lanes[2]) return 2;
        if (gd_timed(rmid, (int64_t)idx) != rmid[idx].value) return 3;
    }
    uint32_t grid[6][4];
    uint32_t (*gmid)[4] = &grid[3];
    for (int16_t r = -2; r <= 2; ++r) {
        for (int8_t c = 0; c < 4; ++c) {
            if (gd_2d_narrow(gmid, r, c) != (void *)&gmid[r][c]) return 4;
        }
    }
    if (gd_const_field(&recs[0]) != (void *)&recs[0].value) return 5;
    unsigned char buf[16] = {0};
    if (gd_unit_i8_neg(&buf[8], -3) != (void *)&buf[5]) return 6;
    uint32_t cube[2][4][3];
    if (gd_three_terms_neg(cube, 1, 2, 1) != (void *)&cube[1][2][1]) return 7;
    puts("gep-dynamic-ir-ok");
    return 0;
}
#endif
