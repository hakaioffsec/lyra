// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#if defined(_WIN32)
#define MODULE_EXPORT __declspec(dllexport)
#else
#define MODULE_EXPORT __attribute__((visibility("default")))
#endif
extern "C" MODULE_EXPORT void module_provider_anchor() {}
extern "C" MODULE_EXPORT int module_secret_value_7F23(int value) {
    return value * 9 + 7;
}
