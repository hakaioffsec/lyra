// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern double fp_blind_mix_f64(double x, uint64_t k);
extern float fp_blind_mix_f32(float x);
extern double fp_blind_neg_zero(double x);
extern uint32_t fp_blind_subnormal_bits_f32(int select_min);

static uint64_t f64_bits(double v) {
    uint64_t b = 0;
    memcpy(&b, &v, sizeof(b));
    return b;
}

static uint32_t f32_bits(float v) {
    uint32_t b = 0;
    memcpy(&b, &v, sizeof(b));
    return b;
}

int main(void) {
    const double xs64[] = {-5.5, -0.0, 0.0, 0.75, 2.5, 100.25};
    const float xs32[] = {-3.25f, -0.0f, 0.0f, 0.5f, 1.5f, 9.75f};
    uint64_t acc = 0x123456789ABCDEF0ULL;
    for (size_t i = 0; i < sizeof(xs64) / sizeof(xs64[0]); ++i) {
        uint64_t b = f64_bits(fp_blind_mix_f64(xs64[i], (uint64_t)(i + 1) * 13ULL));
        acc ^= b + (uint64_t)(i * 0x9E3779B9ULL);
        acc = (acc << 7) | (acc >> 57);
    }
    for (size_t i = 0; i < sizeof(xs32) / sizeof(xs32[0]); ++i) {
        uint32_t b = f32_bits(fp_blind_mix_f32(xs32[i]));
        acc ^= ((uint64_t)b << 17) ^ (uint64_t)b;
        acc = (acc << 11) | (acc >> 53);
    }
    uint64_t nz = f64_bits(fp_blind_neg_zero(0.0));
    uint64_t nz2 = f64_bits(fp_blind_neg_zero(4.0));
    uint32_t sub = fp_blind_subnormal_bits_f32(1);
    uint32_t nzf = fp_blind_subnormal_bits_f32(0);
    if (nz != 0x8000000000000000ULL) {
        fprintf(stderr, "neg_zero f64 mismatch: %016llx\n", (unsigned long long)nz);
        return 1;
    }
    if (sub != 0x00000001U) {
        fprintf(stderr, "subnormal f32 mismatch: %08x\n", sub);
        return 2;
    }
    if (nzf != 0x80000000U) {
        fprintf(stderr, "neg_zero f32 mismatch: %08x\n", nzf);
        return 3;
    }
    printf("fp_blind_ok acc=%016llx nz2=%016llx sub=%08x nzf=%08x\n",
           (unsigned long long)acc, (unsigned long long)nz2, sub, nzf);
    return 0;
}
