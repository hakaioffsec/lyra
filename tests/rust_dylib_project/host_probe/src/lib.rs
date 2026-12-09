// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#[no_mangle]
#[inline(never)]
pub fn lyra_dylib_host_probe(value: u64) -> u64 {
    value.wrapping_add(17) ^ 90
}
