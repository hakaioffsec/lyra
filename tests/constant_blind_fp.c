// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>
#include <string.h>

double fp_blind_mix_f64(double x, uint64_t k) {
    double a = x * 3.14159265358979323846;
    double b = a + (-2.71828182845904523536);
    double c = (b > 1.61803398874989484820) ? (b - 0.57721566490153286060)
                                            : (b + 1.41421356237309504880);
    uint64_t tag = (k ^ 0x9E3779B97F4A7C15ULL) + 0x13579BDF2468ACE0ULL;
    return c + (double)(tag & 7ULL);
}

float fp_blind_mix_f32(float x) {
    float a = x * 6.2831854820251465f;
    float b = a + (-0.6931471824645996f);
    return (b < 2.2360680103302002f) ? (b + 1.7320507764816284f)
                                     : (b - 0.8660253882408142f);
}

double fp_blind_neg_zero(double x) {
    return (x == 0.0) ? -0.0 : (x * -1.25);
}

uint32_t fp_blind_subnormal_bits_f32(int select_min) {
    float v = select_min ? 1.401298464324817e-45f : -0.0f;
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    return bits;
}
