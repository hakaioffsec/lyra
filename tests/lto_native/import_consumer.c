/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdint.h>
#include <stdio.h>

#if defined(_WIN32)
#define IMPORT __declspec(dllimport)
#else
#define IMPORT
#endif
IMPORT uint32_t lto_selected(uint32_t);
IMPORT uint32_t lto_control(uint32_t);
IMPORT int lto_anchor(void);

__attribute__((noinline)) uint32_t call_selected_c(uint32_t value) {
    return lto_selected(value);
}

int main(void) {
    const uint32_t inputs[] = {0u, 1u, 0xffffffffu, 0x80000000u};
    const uint32_t expected[] = {0x674du, 0x674eu, 0xffff8c08u, 0x8000674du};
    if (lto_anchor() != 29 || lto_control(5) != 0x235du) return 10;
    for (unsigned i = 0; i < 4; ++i) {
        volatile uint32_t input = inputs[i];
        if (call_selected_c(input) != expected[i]) return 11;
    }
    puts("full LTO imports: ordinary C calls passed");
    return 0;
}
