// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdint.h>
#include <stdio.h>

extern int32_t vm_switch_widths(int32_t input);
extern int32_t vm_switch_sparse(int64_t input);
extern int32_t vm_switch_loop(int32_t limit, const int32_t *left, const int32_t *right);
extern int32_t vm_switch_effects(volatile int32_t *source, int32_t *calls,
                                 volatile int32_t *state, const volatile int32_t *hazard,
                                 int32_t divisor);
extern int32_t vm_switch_overlimit(int32_t input);
extern int32_t vm_switch_wide128(uint64_t low, uint64_t high);

int32_t vm_selector_once(int32_t input, int32_t *calls, volatile int32_t *source) {
    ++*calls;
    *source = 99;
    return input;
}

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "VM switch oracle failed at line %d\n", __LINE__); \
        return 1; \
    } \
} while (0)

int main(void) {
    static const struct { int32_t input, expected; } widths[] = {
        {0, 133}, {1, 244}, {-1, 222}, {127, 244}, {128, 114},
        {255, 224}, {256, 134}, {-128, 114}, {-32768, 131},
        {32767, 224}, {32768, 131}, {65535, 222}, {65536, 133},
        {INT32_MIN, 133}, {INT32_MAX, 222}
    };
    static const struct { int64_t input; int32_t expected; } sparse[] = {
        {INT64_MIN, 201}, {INT64_MIN + 1, 202}, {-INT64_C(4294967297), 203},
        {-INT64_C(2147483648), 204}, {-INT64_C(65537), 205}, {-17, 206},
        {-1, 207}, {0, 208}, {1, 209}, {7, 210}, {42, 211},
        {INT64_C(4294967296), 212}, {INT64_C(4294967297), 213},
        {INT64_C(81985529216486895), 214}, {INT64_MAX - 1, 215}, {INT64_MAX, 216},
        {INT64_MIN + 2, 299}, {-2, 299}, {2, 299}, {43, 299},
        {INT64_C(8589934593), 299}, {INT64_MAX - 2, 299}
    };
    static const struct { int32_t input, expected, state_after; } effects[] = {
        {-1, 41, 10}, {0, 41, 10}, {1, 41, 10}, {7, 85, 15},
        {INT32_MIN, 41, 10}, {INT32_MAX, 41, 10}
    };
    static const struct { int32_t limit, expected; } loops[] = {
        {-1, 340}, {0, 340}, {1, 943}, {2, 340}, {7, 943}, {8, 340}, {31, 943}
    };
    for (unsigned i = 0; i < sizeof(widths) / sizeof(widths[0]); ++i)
        CHECK(vm_switch_widths(widths[i].input) == widths[i].expected);
    for (unsigned i = 0; i < sizeof(sparse) / sizeof(sparse[0]); ++i)
        CHECK(vm_switch_sparse(sparse[i].input) == sparse[i].expected);
    int32_t left = 11, right = 23;
    for (unsigned i = 0; i < sizeof(loops) / sizeof(loops[0]); ++i) {
        CHECK(vm_switch_loop(loops[i].limit, &left, &right) == loops[i].expected);
        CHECK(left == 11 && right == 23);
    }
    CHECK(vm_switch_loop(0, &left, &left) == 328);
    CHECK(vm_switch_loop(1, &left, &left) == 823);
    for (unsigned i = 0; i < sizeof(effects) / sizeof(effects[0]); ++i) {
        volatile int32_t source = effects[i].input, state = 10;
        int32_t calls = 0;
        CHECK(vm_switch_effects(&source, &calls, &state, NULL, 0) == effects[i].expected);
        CHECK(source == 99 && calls == 1 && state == effects[i].state_after);
    }
    volatile int32_t source = 8, state = 10, hazard = 9;
    int32_t calls = 0;
    CHECK(vm_switch_effects(&source, &calls, &state, &hazard, 7) == 21);
    CHECK(source == 99 && calls == 1 && state == 10 && hazard == 9);
    source = 8;
    CHECK(vm_switch_effects(&source, &calls, &state, &hazard, -7) == -3);
    CHECK(source == 99 && calls == 2 && state == 10 && hazard == 9);
    for (int32_t i = 0; i <= 16; ++i)
        CHECK(vm_switch_overlimit(i) == 801 + i);
    CHECK(vm_switch_overlimit(-1) == 899);
    CHECK(vm_switch_overlimit(17) == 899);
    CHECK(vm_switch_wide128(0, 0) == 701);
    CHECK(vm_switch_wide128(0, 1) == 702);
    CHECK(vm_switch_wide128(UINT64_MAX, UINT64_MAX) == 703);
    CHECK(vm_switch_wide128(1, 0) == 799);
    CHECK(vm_switch_wide128(0, 2) == 799);
    puts("VM switches ok");
    return 0;
}
