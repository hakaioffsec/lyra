// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "identity.h"
#include "include with spaces/fields.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <thread>
#include <typeinfo>
static int constructed;
static int tls_live;
static int tls_destroyed;
static bool completed;
static LyraFields startup_fields{3, {11, 22, 33}, 44};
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
        auto *cell = lyra_c_field_address(&startup_fields);
        auto *tail = lyra_cpp_field_address(&startup_fields);
        if (cell != &startup_fields.cells[1] || tail != &startup_fields.tail
            || *cell != 22 || *tail != 44) std::abort();
    }
    ~Lifetime() {
        if (!completed || tls_live != 0 || tls_destroyed != 3) {
            std::fprintf(stderr, "C++ lifetime failure: completed=%d live=%d destroyed=%d\n",
                         static_cast<int>(completed), tls_live, tls_destroyed);
            std::abort();
        }
    }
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
    // Namespace-scope TLS may initialize eagerly on Windows. Explicitly use
    // the main-thread instance so both eager and lazy implementations have
    // exactly three instances: this thread plus the two workers below.
    if (thread_value.value != 13 || tls_live != 1 || tls_destroyed != 0) return 4;
    int values[2] = {0, 0};
    // Sequential joins keep the TLS lifetime oracle race-free without shared atomics.
    for (int i = 0; i != 2; ++i) {
        std::thread worker([&values, i] {
            static thread_local LyraFields fields{3, {11, 22, 33}, 44};
            auto *cell = lyra_c_field_address(&fields);
            auto *tail = lyra_cpp_field_address(&fields);
            if (cell != &fields.cells[1] || tail != &fields.tail
                || *cell != 22 || *tail != 44) std::abort();
            ++*cell;
            ++*tail;
            values[i] = thread_value.value++;
        });
        worker.join();
    }
    if (values[0] != 13 || values[1] != 13 || thread_value.value != 13
        || tls_live != 1 || tls_destroyed != 2) return 5;
    completed = true;
    return 0;
}
