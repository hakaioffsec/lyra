// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif
__attribute__((noinline)) uint64_t policy_selected(uint64_t value) {
    return (value + UINT64_C(17)) ^ UINT64_C(90);
}
__attribute__((noinline)) uint64_t policy_excluded(uint64_t value) {
    return (value + UINT64_C(7)) ^ UINT64_C(21);
}
#ifdef __cplusplus
}
#endif

int main(void) {
    const uint64_t values[] = {0, 1, 7, 42, UINT64_MAX};
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        volatile uint64_t value = values[i];
        if (policy_selected(value) != ((value + UINT64_C(17)) ^ UINT64_C(90))) return 1;
        if (policy_excluded(value) != ((value + UINT64_C(7)) ^ UINT64_C(21))) return 2;
    }
    puts("function policy: ok");
    return 0;
}
