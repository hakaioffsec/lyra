// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#[no_mangle]
#[inline(never)]
pub extern "C" fn policy_selected(value: u64) -> u64 {
    value.wrapping_add(17) ^ 90
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn policy_excluded(value: u64) -> u64 {
    value.wrapping_add(7) ^ 21
}

#[export_name = "-policy name λ \"quoted\""]
#[inline(never)]
pub extern "C" fn policy_quoted(value: u64) -> u64 {
    value.wrapping_mul(3) ^ 0x00ab_cdef
}

fn main() {
    for value in [0, 1, 7, 42, u64::MAX] {
        assert_eq!(
            policy_selected(std::hint::black_box(value)),
            value.wrapping_add(17) ^ 90
        );
        assert_eq!(
            policy_excluded(std::hint::black_box(value)),
            value.wrapping_add(7) ^ 21
        );
        assert_eq!(
            policy_quoted(std::hint::black_box(value)),
            value.wrapping_mul(3) ^ 0x00ab_cdef
        );
    }
    println!("function policy: ok");
}
