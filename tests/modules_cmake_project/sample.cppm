// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
export module sample;
export import base;
export import :part;

export inline int sample_initializations = 0;
export struct SampleStartup {
    int value;
    SampleStartup() : value(base_startup.value + 1) { ++sample_initializations; }
};
export inline SampleStartup sample_startup;
export extern "C" __attribute__((noinline)) unsigned module_sample_witness(unsigned value) {
    return ((value + 43u) ^ 119u) + module_revision;
}
