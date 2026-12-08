// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "identity.h"
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <thread>
#include <typeinfo>
static int constructed;
static int tls_live;
static int tls_destroyed;
static bool completed;
static const char early_string[] = "LYRA_EARLY_CTOR_6A09";
#ifndef _MSC_VER
__attribute__((constructor(0))) static void early_constructor() {
    const volatile char *value = early_string;
    if (value[0] != 'L' || value[19] != '9') std::abort();
    constructed = 1;
}
#endif
struct Lifetime {
    Lifetime() {
#ifdef _MSC_VER
        constructed = 1;
#endif
        if (constructed != 1) std::abort();
        constructed = 2;
    }
    ~Lifetime() { if (!completed || tls_live != 0 || tls_destroyed != 2) std::abort(); }
};
static Lifetime lifetime;
struct ThreadValue {
    int value = 13;
    ThreadValue() { ++tls_live; }
    ~ThreadValue() { --tls_live; ++tls_destroyed; }
};
static thread_local ThreadValue thread_value;
struct Guard {
    int &value;
    ~Guard() { value += 7; }
};
struct Base {
    virtual ~Base() = default;
    virtual int run(int value) const = 0;
};
struct Derived final : Base {
    int run(int value) const override { return value * 3 + 1; }
};
LYRA_NOINLINE static int dispatch(const Base &base, int input) { return base.run(input); }
LYRA_NOINLINE static void throws(int &state) {
    Guard guard{state};
    throw std::runtime_error("native exception payload");
}
extern "C" int lyra_cpp_effects() {
    int state = 0;
    try { throws(state); }
    catch (const std::runtime_error &error) {
        if (std::strcmp(error.what(), "native exception payload") != 0) return 1;
        state += 11;
    }
    Derived derived;
    Base *base = &derived;
    if (state != 18 || dispatch(*base, 9) != 28 || dynamic_cast<Derived *>(base) != &derived
        || typeid(*base) != typeid(Derived) || constructed != 2) return 2;
    if (peer_inline_address() != lyra_inline_identity
        || peer_template_address() != lyra_template_identity<int>()
        || peer_function_address() != &lyra_template_identity<int>) return 3;
    int values[2] = {0, 0};
    // Sequential joins keep the TLS lifetime oracle race-free without shared atomics.
    for (int i = 0; i != 2; ++i) {
        std::thread worker([&values, i] { values[i] = thread_value.value++; });
        worker.join();
    }
    if (values[0] != 13 || values[1] != 13 || tls_live != 0 || tls_destroyed != 2) return 4;
    completed = true;
    return 0;
}
