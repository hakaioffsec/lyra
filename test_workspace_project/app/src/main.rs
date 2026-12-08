// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

fn main() {
    for (input, expected) in [(0, 0x0f0f_0f15), (11, 0x0f0f_0efa)] {
        assert_eq!(hyphen_lib::vm_probe(std::hint::black_box(input)), expected);
    }
    let pair = std::hint::black_box(hyphen_lib::FieldPair {
        prefix: 17,
        value: 91,
    });
    let field = hyphen_lib::field_address(&pair);
    assert_eq!(field, std::ptr::addr_of!(pair.value));
    assert_eq!(unsafe { *field }, 91);
    println!("LYRA_HYPHEN_BINARY_CANARY");
    println!("{}", hyphen_lib::message());
    println!("{}", hyphen_lib::adjusted(std::hint::black_box(11)));
}
