// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

fn main() {
    let result = pe_section_probe::pe_section_probe();
    if result != 0 {
        eprintln!("PE section probe failed: {result}");
        std::process::exit(1);
    }
    println!("PE section probe: resources, TLS, unwind and pointers passed");
}
