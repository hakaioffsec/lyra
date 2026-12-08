// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "revision.h"
#include "include with spaces/fields.h"
#include <stdint.h>
#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif
static const char private_canary[] = "LYRA_PRIVATE_NATIVE_CANARY_9F27";
NOINLINE const char *lyra_private_string(void) { return private_canary; }
NOINLINE const char *lyra_definition(void) { return LYRA_MESSAGE; }
NOINLINE int lyra_revision(void) { return LYRA_NATIVE_REVISION; }
NOINLINE uint32_t *lyra_c_field_address(struct LyraFields *fields) { return &fields->cells[1]; }
static volatile uint64_t ig_c_value;
NOINLINE void lyra_c_global_store(uint64_t value) { ig_c_value = value; }
NOINLINE uint64_t lyra_c_global_load(void) { return ig_c_value; }
NOINLINE volatile uint64_t *lyra_c_global_address(void) { return &ig_c_value; }
// Two live direct call sites make this local leaf an actual clone candidate.
NOINLINE static uint32_t lyra_local_mix(uint32_t value, uint32_t salt) {
    return (value ^ salt) + ((value & salt) << 1u);
}
NOINLINE uint32_t lyra_c_algorithm(uint32_t value) {
    for (uint32_t i = 0; i != 9; ++i) {
        value = lyra_local_mix(value * 33u, i + 17u);
        if ((value & 7u) == 3u) value += i * 11u;
        else value = lyra_local_mix(value, i * 5u);
    }
    return value;
}
