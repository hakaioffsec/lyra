// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
export module fixture_sample:part;
import fixture_base;

export extern "C" [[gnu::noinline]] unsigned module_partition_selected(unsigned value) {
    return value * 3u + 5u;
}
export extern "C" int module_partition_base() { return module_base_value; }
