/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Optimized C producer fixture for bounded lazy string decoding (--string-enc --string-lazy).
 * Compiled with Clang -O2 -std=c11 without optnone, noinline, or volatile.
 */
#include <stddef.h>

extern void sl_observe(const char *s);
/* File-scope static const arrays emit internal non-COMDAT storage on MSVC as
 * well as ELF/Mach-O/MinGW (bare literals on MSVC use linkonce_odr COMDATs
 * that string encryption intentionally preserves untouched). */
static const char sl_c_taken_str[] = "LYRA_CLAZY_TAKEN_CANARY1";
static const char sl_c_deferred_str[] = "LYRA_CLAZY_DEFERRED_THR2";
static const char sl_c_untaken_str[] = "LYRA_CLAZY_UNTAKEN_PATH3";

const char *sl_c_taken(void) {
    sl_observe(sl_c_taken_str);
    return sl_c_taken_str;
}

const char *sl_c_deferred(void) {
    sl_observe(sl_c_deferred_str);
    return sl_c_deferred_str;
}

const char *sl_c_untaken(void) {
    sl_observe(sl_c_untaken_str);
    return sl_c_untaken_str;
}
