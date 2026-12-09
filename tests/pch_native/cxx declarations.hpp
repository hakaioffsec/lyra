// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef LYRA_PCH_CXX_DECLARATIONS_HPP
#define LYRA_PCH_CXX_DECLARATIONS_HPP
#include "nested values.h"
#ifndef PCH_BIAS
#error PCH_BIAS must come from the compiler command
#endif
namespace pch_fixture {
using Word = unsigned int;
template<class T> struct Record {
    T value;
    T revision;
};
using NativeRecord = Record<Word>;
constexpr Word bias = PCH_BIAS;
}
#endif
