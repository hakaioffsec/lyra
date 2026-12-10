// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef LYRA_STRING_WIDE_FIXTURE_H
#define LYRA_STRING_WIDE_FIXTURE_H
#include <stdint.h>
// Fixture-local aliases exercise C11 literals without requiring libc uchar.h.
#ifndef __cplusplus
typedef uint_least16_t wide_char16;
typedef uint_least32_t wide_char32;
_Static_assert(sizeof(wide_char16) == 2 && sizeof(wide_char32) == 4, "wide code-unit ABI");
#else
using wide_char16 = char16_t;
using wide_char32 = char32_t;
static_assert(sizeof(wide_char16) == 2 && sizeof(wide_char32) == 4, "wide code-unit ABI");
inline constexpr char32_t wide_coalesced[] = U"Coalesced\0\u03bb";
extern "C" {
#endif
const wide_char16 *wide_c16(void);
const wide_char32 *wide_c32(void);
const uint16_t *wide_c_numeric(void);
const wide_char16 *wide_c_mutable(void);
const wide_char16 *wide_c_zero(void);
const wide_char16 *wide_cpp16(void);
const wide_char32 *wide_cpp32(void);
const uint32_t *wide_cpp_numeric(void);
const wide_char16 *wide_cpp_startup(void);
const wide_char16 *wide_cpp_tls(void);
const wide_char32 *wide_cpp_protected(void);
const wide_char32 *wide_cpp_coalesced(void);
void wide_startup_consume(const wide_char16 *value);
uint32_t wide_c_mix(uint32_t value);
uint32_t wide_c_table(uint32_t index);
uint32_t wide_cpp_mix(uint32_t value);
#ifdef __cplusplus
}
#endif
#endif
