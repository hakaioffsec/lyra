// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

fn main() {
    assert_eq!(static_probe_dependency::host_message(), "staticlib host dependency remains ordinary Rust");
    assert_eq!(static_probe_dependency::static_dependency_value(0), 0x55aa_1234u32.wrapping_mul(7).wrapping_add(19));
    println!("cargo:warning=staticlib host dependency executed unchanged");
    if std::env::var_os("CARGO_FEATURE_IMPORTS").is_some() {
        let directory = std::env::var("STATIC_PROVIDER_DIR").expect("native provider directory");
        println!("cargo:rustc-link-search=native={directory}");
        println!("cargo:rustc-link-lib=dylib=static_provider");
    }
}
