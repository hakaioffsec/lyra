/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Optimized C producer fixture for bounded keyed dispatcher flattening
 * (--control-flow-flatten --flatten-keyed). Compiled with Clang -O2 -std=c11
 * without optnone, noinline, or volatile.
 */
#include <stdint.h>

extern uint32_t fk_mix_external(uint32_t v);

uint32_t fk_c_state_machine(uint32_t x, int32_t steps) {
    uint32_t acc = x ^ 0x9e3779b9u;
    for (int32_t i = 0; i < steps; ++i) {
        uint32_t mode = (acc + (uint32_t)i) & 3u;
        switch (mode) {
        case 0:
            acc = fk_mix_external(acc + 17u);
            break;
        case 1:
            acc = (acc * 33u) ^ (uint32_t)(i * 7 + 3);
            break;
        case 2:
            acc = fk_mix_external(acc ^ 0x55aau) + (uint32_t)i;
            break;
        default:
            acc = (acc >> 3) + (acc << 5) + 11u;
            break;
        }
    }
    return acc;
}

uint32_t fk_c_recurse(int32_t depth, uint32_t acc) {
    if (depth <= 0) {
        return acc;
    }
    if ((depth & 1) == 0) {
        uint32_t next = fk_mix_external(acc + (uint32_t)depth);
        return fk_c_recurse(depth - 1, next);
    }
    uint32_t next = fk_mix_external(acc ^ (uint32_t)(depth * 13));
    return fk_c_recurse(depth - 1, next + 5u);
}
