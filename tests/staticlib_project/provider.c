// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdint.h>
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif
EXPORT uint32_t static_provider_anchor(uint32_t value) { return value + 17u; }
EXPORT uint32_t static_provider_value(uint32_t value) { return value * 13u; }
