// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
export module sample:part;
import base;

export int partition_value(int value) { return value * 3 + module_revision; }
export extern "C" __attribute__((noinline)) unsigned module_part_witness(unsigned value) {
    return ((value + 29u) ^ 51u) + module_revision;
}
