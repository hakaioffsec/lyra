// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#if defined(_WIN32) && defined(LTO_SHARED_BUILD)
#define LTO_API __declspec(dllexport)
#elif defined(_WIN32) && defined(LTO_SHARED_USE)
#define LTO_API __declspec(dllimport)
#else
#define LTO_API __attribute__((visibility("default")))
#endif
#define LTO_NOINLINE __attribute__((noinline))

inline int inline_identity = 47;
template<class T> T* template_identity() { static T value = 53; return &value; }
struct Pair { std::uint64_t first, second; };
struct Failure { int code; };
struct LTO_API Base {
    virtual ~Base();
    virtual std::uint64_t value() const = 0;
};
struct LTO_API Derived final : Base {
    explicit Derived(std::uint64_t value);
    ~Derived() override;
    std::uint64_t value() const override;
    std::uint64_t payload;
};
extern "C" {
LTO_API std::uint32_t lto_selected(std::uint32_t);
LTO_API std::uint32_t lto_control(std::uint32_t);
LTO_API int lto_anchor();
std::uint32_t native_selected(std::uint32_t);
std::uint32_t native_control(std::uint32_t);
}
LTO_API Pair mix_pair(Pair, std::uint64_t);
LTO_API Base* make_derived(std::uint64_t);
LTO_API const void* library_inline_address();
LTO_API const void* library_template_address();
LTO_API int startup_state();
LTO_API int startup_count();
LTO_API int tls_next();
LTO_API int tls_destructors();
LTO_API void throw_across(int);
LTO_API int library_unwinds();
LTO_API std::uint32_t reached_effect(bool, std::uint32_t);
LTO_API double scale_value(double);
