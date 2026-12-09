// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
module;
#include <atomic>
#include <typeinfo>
export module base;

export inline constexpr int module_revision = 7;
export inline int base_initializations = 0;
export inline int cleanup_count = 0;
export inline std::atomic<int> tls_constructed{0};
export inline std::atomic<int> tls_destroyed{0};
export struct BaseStartup {
    int value;
    BaseStartup() : value(module_revision + 100) { ++base_initializations; }
};
export inline BaseStartup base_startup;

export struct ThreadState {
    int value;
    ThreadState() : value(module_revision + 3) { ++tls_constructed; }
    ~ThreadState() { ++tls_destroyed; }
};
export inline thread_local ThreadState thread_state;
export struct ModuleError { int value; };
export struct Guard { ~Guard() { ++cleanup_count; } };
export struct Polymorphic { virtual ~Polymorphic() = default; };
export struct Derived : Polymorphic { int value = module_revision + 9; };
export struct Payload { int integer; double real; unsigned long long wide; };

export template <class T> struct Box {
    inline static T storage = 41;
    static T evaluate(T value) { return value * 2 + module_revision; }
};
export inline int &inline_identity() {
    static int value = 23;
    return value;
}
export using IdentityFunction = int &(*)();
export extern "C" __attribute__((noinline)) unsigned module_base_witness(unsigned value) {
    return ((value + 17u) ^ 85u) + module_revision;
}
