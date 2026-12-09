// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "fixture.hpp"
#include <cmath>
#include <cstdio>
#include <limits>
#include <memory>
#include <thread>
#include <typeinfo>

LTO_NOINLINE std::uint32_t call_selected(std::uint32_t value) {
#ifdef LTO_SHARED_USE
    return lto_selected(value);
#else
    return native_selected(value);
#endif
}
int main() {
    if (startup_state() != 37 || startup_count() != 1 || lto_anchor() != 29) return 10;
#ifndef LTO_SHARED_USE
    if (library_inline_address() != &inline_identity || inline_identity != 47 ||
        library_template_address() != template_identity<int>() || *template_identity<int>() != 53)
        return 11;
#endif
    constexpr std::uint32_t values[] = {0u, 1u, 0xffffffffu, 0x80000000u};
    constexpr std::uint32_t expected[] = {0x674du, 0x674eu, 0xffff8c08u, 0x8000674du};
    for (unsigned i = 0; i < 4; ++i) {
        volatile std::uint32_t input = values[i];
        if (call_selected(input) != expected[i]) return 12;
    }
#ifdef LTO_SHARED_USE
    if (lto_control(5) != 0x235du) return 13;
#else
    if (native_control(5) != 0x235du) return 13;
#endif
    volatile std::uint64_t argument = 5;
    const auto pair = mix_pair({7, 11}, argument);
    if (pair.first != 5 || pair.second != 38) return 14;
    std::unique_ptr<Base> base(make_derived(argument));
    const auto* derived = dynamic_cast<const Derived*>(base.get());
    if (!derived || derived->payload != 5 || base->value() != 22 ||
        typeid(*base) != typeid(Derived)) return 15;
    int local_unwinds = 0;
    try {
        struct Guard { int& value; ~Guard() { ++value; } } guard{local_unwinds};
        throw_across(73);
        return 16;
    } catch (const Failure& failure) {
        if (failure.code != 73 || local_unwinds != 1 || library_unwinds() != 1) return 17;
    }
    if (tls_next() != 61) return 18;
    int first = 0, second = 0;
    std::thread worker([&] { first = tls_next(); second = tls_next(); });
    worker.join();
    if (first != 61 || second != 62 || tls_next() != 62 || tls_destructors() != 1) return 19;
    if (reached_effect(false, 9) != 0 || reached_effect(true, 5) != 5 ||
        reached_effect(false, 99) != 5) return 20;
    if (scale_value(2.0) != 3.0 || !std::signbit(scale_value(-0.0)) ||
        !std::isnan(scale_value(std::numeric_limits<double>::quiet_NaN()))) return 21;
    std::puts("full LTO: values, identity, ABI, unwind, startup, TLS and reached effects passed");
    return 0;
}
