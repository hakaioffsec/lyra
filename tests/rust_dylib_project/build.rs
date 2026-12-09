// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

fn main() {
    let value = dylib_host_probe::lyra_dylib_host_probe(7);
    assert_eq!(value, 66);
    println!("cargo:rustc-env=LYRA_DYLIB_BUILD_VALUE={value}");
    println!("cargo:rerun-if-changed=build.rs");
}
