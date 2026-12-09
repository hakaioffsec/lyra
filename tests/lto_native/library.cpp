// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "fixture.hpp"
#include <atomic>

namespace {
volatile int initialization_seed = 37;
int initialized_value = 0;
int initialization_count = 0;
struct Startup {
    Startup() { initialized_value = initialization_seed; ++initialization_count; }
} startup;
std::atomic<int> thread_destructors{0};
struct ThreadState {
    int value = 61;
    ~ThreadState() { thread_destructors.fetch_add(1, std::memory_order_relaxed); }
};
thread_local ThreadState thread_state;
int unwinds = 0;
volatile std::uint32_t effects = 0;
}

extern "C" LTO_NOINLINE std::uint32_t lto_selected(std::uint32_t x) {
    const auto a = x + 0x1234u;
    const auto b = (x ^ 0x5678u) | a;
    return (b - 0x1357u) ^ 0x2468u;
}
extern "C" LTO_NOINLINE std::uint32_t lto_control(std::uint32_t x) {
    return (x + 19u) ^ 0x2345u;
}
extern "C" LTO_NOINLINE int lto_anchor() { return 29; }
LTO_NOINLINE Pair mix_pair(Pair p, std::uint64_t x) {
    return {(p.first ^ x) + 3u, p.second * 3u + x};
}
Base::~Base() = default;
Derived::Derived(std::uint64_t value) : payload(value) {}
Derived::~Derived() = default;
std::uint64_t Derived::value() const { return payload + 17u; }
LTO_NOINLINE Base* make_derived(std::uint64_t value) { return new Derived(value); }
const void* library_inline_address() { return &inline_identity; }
const void* library_template_address() { return template_identity<int>(); }
int startup_state() { return initialized_value; }
int startup_count() { return initialization_count; }
LTO_NOINLINE int tls_next() { return thread_state.value++; }
int tls_destructors() { return thread_destructors.load(std::memory_order_relaxed); }
LTO_NOINLINE void throw_across(int code) {
    struct Guard { ~Guard() { ++unwinds; } } guard;
    throw Failure{code};
}
int library_unwinds() { return unwinds; }
LTO_NOINLINE std::uint32_t reached_effect(bool take, std::uint32_t value) {
    if (take) effects = effects + value;
    return effects;
}
LTO_NOINLINE double scale_value(double value) { return value * 1.5; }
