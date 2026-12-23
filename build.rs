// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn llvm_config(config: &Path, option: &str) -> String {
    let output = Command::new(config)
        .arg(option)
        .output()
        .unwrap_or_else(|error| panic!("cannot run {} {option}: {error}", config.display()));
    assert!(
        output.status.success(),
        "{} {option} failed: {}",
        config.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("llvm-config output is not UTF-8")
        .trim()
        .to_owned()
}

fn main() {
    // llvm-sys declares links="llvm-23". Its metadata pins headers/flags to
    // the library already selected for the Rust bindings, not another PATH LLVM.
    println!("cargo:rerun-if-env-changed=DEP_LLVM_23_CONFIG_PATH");
    let config = PathBuf::from(env::var_os("DEP_LLVM_23_CONFIG_PATH").expect(
        "llvm-sys must export DEP_LLVM_23_CONFIG_PATH; LLVM 23 development files are required",
    ));
    let version = llvm_config(&config, "--version");
    assert!(
        version == "23.1.6",
        "native bridges require the pinned LLVM 23.1.6 SDK, got {version}"
    );
    let include = PathBuf::from(llvm_config(&config, "--includedir"));
    for header in [
        "clang/Options/Options.h",
        "clang/Options/Options.inc",
        "llvm/Support/CommandLine.h",
        "llvm/Option/ArgList.h",
        "llvm/Transforms/Utils/CodeExtractor.h",
        "llvm/Transforms/Utils/Cloning.h",
        "llvm/IR/DataLayout.h",
        "llvm/Analysis/CFG.h",
        "llvm/Transforms/Utils/BasicBlockUtils.h",
        "llvm/Transforms/Utils/Local.h",
        "llvm/Config/abi-breaking.h",
    ] {
        let path = include.join(header);
        assert!(
            path.is_file(),
            "LLVM C++ development header missing: {}",
            path.display()
        );
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!("cargo:rerun-if-changed={}", config.display());
    println!("cargo:rerun-if-changed=src/annotations.cpp");
    println!("cargo:rerun-if-changed=src/clang_args.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/block_outline.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/block_duplicate.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/function_clone.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/function_merge.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/arg_encode.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/control_flow_flatten.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/virtualization.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/import_obfuscation.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/array_encoding.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/gep_offset.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/indirect_global.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/shuffle_layout.cpp");
    println!("cargo:rerun-if-changed=src/obfuscator/startup_analysis.h");
    println!("cargo:rerun-if-changed=src/obfuscator/loop_analysis.h");
    println!("cargo:rerun-if-changed=src/obfuscator/point_function.h");
    println!("cargo:rerun-if-changed=src/obfuscator/point_function.cpp");

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .std("c++17")
        .include(&include)
        .file("src/annotations.cpp")
        .file("src/clang_args.cpp")
        .file("src/obfuscator/block_outline.cpp")
        .file("src/obfuscator/block_duplicate.cpp")
        .file("src/obfuscator/function_clone.cpp")
        .file("src/obfuscator/function_merge.cpp")
        .file("src/obfuscator/arg_encode.cpp")
        .file("src/obfuscator/control_flow_flatten.cpp")
        .file("src/obfuscator/virtualization.cpp")
        .file("src/obfuscator/import_obfuscation.cpp")
        .file("src/obfuscator/array_encoding.cpp")
        .file("src/obfuscator/gep_offset.cpp")
        .file("src/obfuscator/indirect_global.cpp")
        .file("src/obfuscator/point_function.cpp")
        .file("src/obfuscator/shuffle_layout.cpp");
    let compiler = build.get_compiler();
    let msvc = compiler.is_like_msvc();
    if msvc {
        // The supported Windows LLVM bundle uses the static CRT (/MT).
        // cc otherwise follows Rust's default /MD and mixes two C++ runtimes
        // when this shim is linked with LLVM's static libraries.
        build.static_crt(true);
        if !compiler.is_like_clang_cl() {
            // Clang's generated option table requires conforming macro expansion.
            build.flag("/Zc:preprocessor");
        }
    }
    let libdir = PathBuf::from(llvm_config(&config, "--libdir"));
    let clang_options = libdir.join(if msvc {
        "clangOptions.lib"
    } else {
        "libclangOptions.a"
    });
    assert!(
        clang_options.is_file(),
        "Clang static option table missing: {}",
        clang_options.display()
    );
    println!("cargo:rerun-if-changed={}", clang_options.display());
    let flags = llvm_config(&config, "--cxxflags");
    // Windows llvm-config can emit quoted native paths. Forward slashes retain
    // their meaning to MSVC/clang-cl without POSIX shell unescaping backslashes.
    let flags = if cfg!(windows) {
        flags.replace('\\', "/")
    } else {
        flags
    };
    for flag in shlex::split(&flags).expect("invalid quoting in llvm-config --cxxflags") {
        if flag.starts_with("-std=") || flag.starts_with("/std:") {
            continue; // cc chooses the correct driver spelling for C++17.
        }
        match flag.as_str() {
            "-fno-exceptions" if msvc => {
                build.flag("/EHs-c-");
            }
            "-fno-rtti" if msvc => {
                build.flag("/GR-");
            }
            "-stdlib=libc++" => {
                build.cpp_set_stdlib("c++");
            }
            "-stdlib=libstdc++" => {
                build.cpp_set_stdlib("stdc++");
            }
            _ => {
                build.flag(&flag);
            }
        }
    }
    build.compile("lyra_obfuscator");
    println!("cargo:rustc-link-search=native={}", libdir.display());
    println!("cargo:rustc-link-lib=static=clangOptions");
}
