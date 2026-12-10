// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "string_wide_fixture.h"
#include <cstdio>
#include <thread>

static int startup_calls;
static bool startup_ok;
static const char16_t *startup_address;

// Expectations belong only to this separately compiled, untransformed driver.
// The object-byte oracle inspects provider objects, never this object/executable.
template <class T, unsigned N>
static bool equal_units(const T *actual, const T (&expected)[N]) {
    if (reinterpret_cast<uintptr_t>(actual) % alignof(T)) return false;
    for (unsigned i = 0; i != N; ++i)
        if (actual[i] != expected[i]) return false;
    return true;
}

extern "C" void wide_startup_consume(const char16_t *value) {
    const char16_t expected[] = {83, 116, 97, 114, 116, 117, 112, 0, 0x03a3, 0};
    ++startup_calls;
    startup_ok = equal_units(value, expected);
    startup_address = value;
}

int main() {
    const char16_t c16[] = {76, 121, 114, 97, 49, 54, 58, 0, 0x03a9, 0xd83d, 0xde42, 33, 0};
    const char32_t c32[] = {76, 121, 114, 97, 51, 50, 58, 0, 0x03a9, 0x1f642, 33, 0};
    const char16_t cpp16[] = {0x4358, 0x1616, 0, 0xd83d, 0xde80, 0xd800, 0xffff, 0};
    const char32_t cpp32[] = {0x43585050, 0x3232, 0, 0x1f680, 0xd800, 0xffffffff, 0x80000000, 0};
    const uint16_t numeric16[] = {0x1964, 0, 0xd812, 0xdc34, 0xffff, 0x7081};
    const uint32_t numeric32[] = {0x19641964, 0, 0xdeadbeef, 0xffffffff, 0x708190a1};
    const char16_t mutable16[] = {0x1234, 0, 0xd800, 0xffff};
    const char16_t zero16[] = {0, 0, 0, 0};
    const char16_t tls16[] = {84, 104, 114, 101, 97, 100, 0, 0x03c4, 0};
    const char32_t protected32[] = {80, 114, 111, 116, 101, 99, 116, 101, 100, 0, 0x03c0, 0};
    const char32_t coalesced32[] = {67, 111, 97, 108, 101, 115, 99, 101, 100, 0, 0x03bb, 0};
    if (!equal_units(wide_c16(), c16) || !equal_units(wide_c32(), c32)
        || !equal_units(wide_cpp16(), cpp16) || !equal_units(wide_cpp32(), cpp32)) return 1;
    if (wide_c16() != wide_c16() || wide_c32() != wide_c32()
        || wide_cpp16() != wide_cpp16() || wide_cpp32() != wide_cpp32()) return 2;
    if (!equal_units(wide_c_numeric(), numeric16) || !equal_units(wide_cpp_numeric(), numeric32)
        || !equal_units(wide_c_mutable(), mutable16) || !equal_units(wide_c_zero(), zero16)) return 3;
    if (startup_calls != 1 || !startup_ok || startup_address != wide_cpp_startup()) return 4;
    if (!equal_units(wide_cpp_protected(), protected32)
        || !equal_units(wide_cpp_coalesced(), coalesced32)
        || wide_cpp_coalesced() != wide_coalesced) return 5;
    const auto *main_tls = wide_cpp_tls();
    if (!equal_units(main_tls, tls16) || main_tls != wide_cpp_tls()) return 6;
    bool thread_ok = false;
    std::thread worker([&] {
        const auto *other = wide_cpp_tls();
        thread_ok = other != main_tls && other == wide_cpp_tls() && equal_units(other, tls16);
    });
    worker.join();
    if (!thread_ok || !equal_units(main_tls, tls16)) return 7;
    for (uint32_t i = 0; i != 97; ++i) {
        const uint32_t c = (((i ^ 0x5678u) | (i + 0x1234u)) - 0x1357u) ^ 0x2468u;
        const uint32_t cpp = (((i ^ 0x4321u) & (i + 0x9876u)) + 0x1827u) ^ 0x3645u;
        if (wide_c_mix(i) != c || wide_cpp_mix(i) != cpp) return 8;
        const uint32_t table[] = {0x1937a6b5u, 0xfedc9876u, 0x8264ace0u, 0x13579bdfu};
        if (wide_c_table(i) != table[i & 3u]) return 9;
    }
    std::puts("typed wide strings: ok");
    return 0;
}
