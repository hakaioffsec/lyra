// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_similar_value(value: u32) -> u32 {
    value.wrapping_add(73)
}
