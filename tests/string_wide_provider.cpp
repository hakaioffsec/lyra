// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "string_wide_fixture.h"

namespace {
const char16_t text16[] = {0x4358, 0x1616, 0, 0xd83d, 0xde80, 0xd800, 0xffff, 0};
const char32_t text32[] = {0x43585050, 0x3232, 0, 0x1f680, 0xd800, 0xffffffff, 0x80000000, 0};
const uint32_t numeric[] = {0x19641964, 0, 0xdeadbeef, 0xffffffff, 0x708190a1};
const char16_t startup_units[] = u"Startup\0\u03a3";
thread_local const char16_t tls_units[] = u"Thread\0\u03c4";
const char32_t protected_units[] = U"Protected\0\u03c0";
#if defined(__APPLE__)
#define WIDE_PREINIT __attribute__((section("__TEXT,__lyra_preinit,regular,pure_instructions")))
#else
#define WIDE_PREINIT __attribute__((section(".text.lyra.preinit")))
#endif
#if defined(_WIN32)
static WIDE_PREINIT int early_startup() {
    wide_startup_consume(wide_cpp_startup());
    return 0;
}
// The CRT finds this registration by section, not by a C++ source reference.
__attribute__((used, section(".CRT$XIB")))
static int (*const early_registration)() = early_startup;
#else
__attribute__((constructor(0))) static WIDE_PREINIT void early_startup() {
    wide_startup_consume(wide_cpp_startup());
}
#endif
#undef WIDE_PREINIT
}

extern "C" const char16_t *wide_cpp16() { return text16; }
extern "C" const char32_t *wide_cpp32() { return text32; }
extern "C" const uint32_t *wide_cpp_numeric() { return numeric; }
extern "C" const char16_t *wide_cpp_startup() { return startup_units; }
extern "C" const char16_t *wide_cpp_tls() { return tls_units; }
extern "C" const char32_t *wide_cpp_protected() { return protected_units; }
extern "C" const char32_t *wide_cpp_coalesced() { return wide_coalesced; }

extern "C" uint32_t wide_cpp_mix(uint32_t value) {
    const uint32_t a = value + 0x9876u;
    const uint32_t b = (value ^ 0x4321u) & a;
    return (b + 0x1827u) ^ 0x3645u;
}
