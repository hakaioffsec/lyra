// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "string_wide_fixture.h"

static const wide_char16 text16[] = u"Lyra16:\0\u03a9\U0001f642!";
static const wide_char32 text32[] = U"Lyra32:\0\u03a9\U0001f642!";
static const uint16_t numeric[] = {0x1964, 0, 0xd812, 0xdc34, 0xffff, 0x7081};
static wide_char16 mutable_units[] = {0x1234, 0, 0xd800, 0xffff};
static const wide_char16 zero_units[4] = {0};

const wide_char16 *wide_c16(void) { return text16; }
const wide_char32 *wide_c32(void) { return text32; }
const uint16_t *wide_c_numeric(void) { return numeric; }
const wide_char16 *wide_c_mutable(void) { return mutable_units; }
const wide_char16 *wide_c_zero(void) { return zero_units; }

uint32_t wide_c_table(uint32_t index) {
    static const uint32_t values[] = {0x1937a6b5u, 0xfedc9876u, 0x8264ace0u, 0x13579bdfu};
    return values[index & 3u];
}

uint32_t wide_c_mix(uint32_t value) {
    const uint32_t a = value + 0x1234u;
    const uint32_t b = (value ^ 0x5678u) | a;
    return (b - 0x1357u) ^ 0x2468u;
}
