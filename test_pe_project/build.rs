// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use std::{env, path::PathBuf, process::Command};

fn main() {
    assert!(
        env::var("HOST").unwrap().ends_with("-pc-windows-msvc")
            && env::var("TARGET").unwrap().ends_with("-pc-windows-msvc"),
        "the PE section probe requires native Windows MSVC and Windows SDK rc.exe"
    );
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=resources/resource101.rc");
    println!("cargo:rerun-if-changed=resources/resource101.txt");

    let resources = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("resources");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("resource101.res");
    let status = Command::new("rc.exe")
        .current_dir(resources)
        .arg("/nologo")
        .arg("/fo")
        .arg(&output)
        .arg("resource101.rc")
        .status()
        .expect("run Windows SDK rc.exe (put the SDK bin directory on PATH)");
    assert!(status.success(), "Windows SDK rc.exe failed: {status}");
    println!(
        "cargo:rustc-link-arg-bin=pe-section-probe={}",
        output.display()
    );
    println!("cargo:rustc-link-arg-cdylib={}", output.display());
}
