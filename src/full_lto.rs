// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Build provenance is checked without reading the large linker on compile jobs.
pub(super) struct Receipt<'a> {
    prefix: &'a Path,
    lto: &'a Value,
}

impl<'a> Receipt<'a> {
    pub(super) fn validate(prefix: &'a Path, receipt: &'a Value) -> Result<Self> {
        super::validate_receipt(receipt)?;
        let lto = &receipt["lto"];
        ensure!(
            lto["schema"] == 1
                && lto["llvm_linkage"] == "static"
                && lto["regressions"]
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item == "full_lto_native")),
            "full LTO requires a prepared SDK with the static LLD receipt; prepare with --with-lld"
        );
        let archive = if cfg!(windows) {
            "lib/LLVMCodeGen.lib"
        } else {
            "lib/libLLVMCodeGen.a"
        };
        let linker = format!("bin/lld{}", std::env::consts::EXE_SUFFIX);
        ensure!(
            lto["codegen_archive"] == archive && lto["linker"] == linker,
            "unexpected full-LTO SDK archive/linker paths"
        );
        for (path, checksum) in [
            (archive, "codegen_sha256"),
            (linker.as_str(), "linker_sha256"),
        ] {
            let hash = lto[checksum]
                .as_str()
                .context("missing full-LTO SDK checksum")?;
            ensure!(
                valid_digest(hash) && receipt["outputs"][path] == hash,
                "full-LTO SDK checksum does not match the prepared output receipt: {path}"
            );
            owned_file(prefix, path)?;
        }
        for (flavor, name) in [
            ("elf", "ld.lld"),
            ("macho", "ld64.lld"),
            ("coff", "lld-link"),
        ] {
            let path = format!("bin/{name}{}", std::env::consts::EXE_SUFFIX);
            ensure!(
                lto["flavors"][flavor] == path && receipt["outputs"][&path] == lto["linker_sha256"],
                "full-LTO SDK lacks a matching genuine {flavor} LLD flavor"
            );
            owned_file(prefix, &path)?;
        }
        Ok(Self { prefix, lto })
    }

    pub(super) fn validate_linker(&self, selected: &Path) -> Result<PathBuf> {
        let selected = resolve_program(selected)?;
        let name = selected
            .file_name()
            .and_then(|name| name.to_str())
            .context("non-UTF-8 linker name")?
            .to_ascii_lowercase();
        let name = name.strip_suffix(".exe").unwrap_or(&name);
        let flavor = match name {
            "ld.lld" => "elf",
            "ld64.lld" => "macho",
            "lld-link" => "coff",
            _ => bail!(
                "full LTO requires the selected linker to be a prepared LLD flavor, not {}",
                selected.display()
            ),
        };
        let expected = owned_file(
            self.prefix,
            self.lto["flavors"][flavor]
                .as_str()
                .context("missing LLD flavor")?,
        )?;
        ensure!(selected.canonicalize().context("resolve selected LTO linker")? == expected,
            "selected LTO linker is outside the prepared SDK; select its real LLD flavor explicitly (the launcher never replaces your linker)");
        ensure!(
            sha256(&selected)?
                == self.lto["linker_sha256"]
                    .as_str()
                    .context("missing LLD digest")?,
            "selected LTO linker SHA-256 does not match the prepared SDK receipt"
        );
        Ok(selected)
    }
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn owned_file(prefix: &Path, relative: &str) -> Result<PathBuf> {
    let canonical_prefix = prefix
        .canonicalize()
        .with_context(|| format!("resolve prepared SDK prefix {}", prefix.display()))?;
    let path = canonical_prefix
        .join(relative)
        .canonicalize()
        .with_context(|| format!("resolve full-LTO SDK tool {relative}"))?;
    ensure!(
        path.starts_with(&canonical_prefix) && path.is_file(),
        "full-LTO SDK file must be owned by its prepared prefix: {relative}"
    );
    Ok(path)
}

fn sha256(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("read selected LTO linker {}", path.display()))?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn resolve_program(program: &Path) -> Result<PathBuf> {
    if program.components().count() > 1 || program.is_absolute() {
        if cfg!(windows)
            && program
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    ["lld-link", "ld.lld", "ld64.lld"]
                        .iter()
                        .any(|flavor| name.eq_ignore_ascii_case(flavor))
                })
        {
            ensure!(
                !program
                    .try_exists()
                    .context("inspect suffix-free Windows linker")?,
                "ambiguous suffix-free Windows linker path; select the explicit prepared .exe"
            );
            let mut executable = program.as_os_str().to_owned();
            executable.push(".exe");
            return Ok(PathBuf::from(executable));
        }
        return Ok(program.to_owned());
    }
    // Windows process search also includes implicit OS/application locations.
    // Do not replace that selection with a guessed PATH-only search.
    ensure!(!cfg!(windows),
        "full LTO requires an explicit selected linker path on Windows; use -fuse-ld=lld with the prepared SDK's Clang or an explicit prepared lld-link.exe path");
    let paths =
        std::env::var_os("PATH").context("PATH is unset; select an explicit prepared LLD path")?;
    for directory in std::env::split_paths(&paths) {
        let candidate = directory.join(program);
        if let Ok(metadata) = fs::metadata(&candidate) {
            if !metadata.is_file() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o111 == 0 {
                    continue;
                }
            }
            return Ok(candidate);
        }
    }
    bail!(
        "cannot resolve selected LTO linker {}; use its explicit prepared SDK path",
        program.display()
    )
}

pub(super) fn validate_direct_link(program: &Path) -> Result<PathBuf> {
    let bin = PathBuf::from(
        std::env::var_os("LYRA_LLVM_BIN").context("full LTO requires LYRA_LLVM_BIN")?,
    )
    .canonicalize()?;
    let prefix = bin.parent().context("LLVM bin has no SDK prefix")?;
    let receipt = super::sdk_receipt::parse(&fs::read(prefix.join(".lyra-llvm-sdk.json"))?)?;
    Receipt::validate(prefix, &receipt)?.validate_linker(program)
}

/// Only visible inputs and resolved options are observable. Archives, linker
/// scripts and external/manual links still require the caller's LTO contract.
pub(super) fn link_requested(args: &[String]) -> Result<bool> {
    let mut requested = false;
    let mut ltcg = None;
    let mut skip_values = 0;
    let mut plugin_value = false;
    for arg in args {
        if skip_values != 0 {
            skip_values -= 1;
            continue;
        }
        if plugin_value {
            reject_plugin_mode(&arg.to_ascii_lowercase())?;
            plugin_value = false;
            continue;
        }
        if let Some(option) = arg.strip_prefix('/').or_else(|| arg.strip_prefix('-')) {
            if option.eq_ignore_ascii_case("ltcg")
                || option
                    .get(..5)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ltcg:"))
            {
                ltcg = Some(option.get(5..).unwrap_or(""));
                continue;
            }
        }
        let lower = arg.to_ascii_lowercase();
        ensure!(![
            "--thinlto", "-thinlto", "/thinlto", "--lto=thin", "-flto=thin",
            "/lldltocache", "-lldltocache", "--fat-lto",
            "--lto-whole-program-visibility", "--lto-emit-asm", "--lto-emit-llvm",
            "--lto-partitions", "/opt:lldltopartitions", "-opt:lldltopartitions",
            "--lto-cs-profile", "/lldemit:", "-lldemit:",
            "--lto-newpm-passes", "--lto-aa-pipeline", "--load-pass-plugin",
        ].iter().any(|prefix| lower.starts_with(prefix)),
            "unsupported LTO linker control {arg}; ThinLTO, fat/split outputs and whole-program contracts are unsupported");
        if let Some(control) = lower
            .strip_prefix("--plugin-opt=")
            .or_else(|| lower.strip_prefix("-plugin-opt="))
        {
            reject_plugin_mode(control)?;
            requested = true;
            continue;
        }
        if matches!(arg.as_str(), "-plugin-opt" | "--plugin-opt") {
            requested = true;
            plugin_value = true;
            continue;
        }
        if arg == "-platform_version" {
            skip_values = 3;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-o" | "-Map"
                | "-L"
                | "-l"
                | "-rpath"
                | "-syslibroot"
                | "-arch"
                | "-install_name"
                | "-exported_symbols_list"
                | "-unexported_symbols_list"
                | "-force_load"
                | "-filelist"
                | "-lto_library"
        ) {
            // Darwin's -lto_library is unconditional, including native-only links.
            skip_values = 1;
            continue;
        }
        if matches!(arg.as_str(), "-object_path_lto" | "-plugin") {
            requested = true;
            skip_values = 1;
            continue;
        }
        if lower.starts_with("--lto-")
            || lower.starts_with("-lto-")
            || lower.starts_with("--lto=")
            || lower.starts_with("/lldlto")
            || lower.starts_with("-lldlto")
            || lower.starts_with("/opt:lldlto")
            || lower.starts_with("-opt:lldlto")
        {
            requested = true;
        }
        // Linkers accept bitcode even without an LTO flag. Inspect only the
        // magic of visible regular object files, never hidden archive members.
        if !requested && !arg.starts_with('-') && !arg.starts_with('@') {
            let path = Path::new(arg);
            if path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| {
                    ["o", "obj", "bc"]
                        .iter()
                        .any(|suffix| extension.eq_ignore_ascii_case(suffix))
                })
                && path.is_file()
            {
                if let Ok(mut file) = File::open(path) {
                    let mut magic = [0; 4];
                    requested = file.read_exact(&mut magic).is_ok()
                        && (magic == *b"BC\xc0\xde" || magic == [0xde, 0xc0, 0x17, 0x0b]);
                }
            }
        }
    }
    ensure!(!plugin_value, "missing LTO plugin option value");
    if let Some(mode) = ltcg {
        ensure!(
            mode.is_empty() || mode.eq_ignore_ascii_case("on") || mode.eq_ignore_ascii_case("off"),
            "unsupported /LTCG mode; only ordinary full LTO is supported"
        );
        requested |= !mode.eq_ignore_ascii_case("off");
    }
    Ok(requested)
}

fn reject_plugin_mode(control: &str) -> Result<()> {
    ensure!(
        ![
            "thinlto",
            "emit-llvm",
            "split-lto-unit",
            "whole-program-visibility",
            "lto-partitions",
            "lto-newpm-passes",
            "load-pass-plugin"
        ]
        .iter()
        .any(|prefix| control.starts_with(prefix)),
        "unsupported LTO plugin control {control}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{validate_visible_link_options, validate_visible_link_options_at};
    use super::*;
    use crate::workdir::WorkDir;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }

    fn prepared(prefix: &Path) -> Value {
        fs::create_dir_all(prefix.join("bin")).unwrap();
        fs::create_dir_all(prefix.join("lib")).unwrap();
        let archive = if cfg!(windows) {
            "lib/LLVMCodeGen.lib"
        } else {
            "lib/libLLVMCodeGen.a"
        };
        let linker = format!("bin/lld{}", std::env::consts::EXE_SUFFIX);
        fs::write(prefix.join(archive), b"patched archive fixture").unwrap();
        fs::write(prefix.join(&linker), b"linker digest fixture").unwrap();
        let archive_hash = sha256(&prefix.join(archive)).unwrap();
        let linker_hash = sha256(&prefix.join(&linker)).unwrap();
        let mut receipt = serde_json::json!({
            "complete": true,
            "identity": {"schema": super::super::SDK_SCHEMA, "version": super::super::LLVM_VERSION,
                "patch_sha256": super::super::PATCH_SHA256,
                "clang_patch_sha256": super::super::CLANG_PATCH_SHA256, "mode": "targeted"},
            "regressions": ["static_alloca", "nonstatic_control", "clang_driver_outputs"],
            "outputs": {},
            "lto": {"schema": 1, "llvm_linkage": "static", "codegen_archive": archive,
                "codegen_sha256": archive_hash, "linker": linker, "linker_sha256": linker_hash,
                "flavors": {}, "regressions": ["full_lto_native"]}
        });
        receipt["outputs"][archive] = archive_hash.into();
        receipt["outputs"][&linker] = linker_hash.clone().into();
        for (flavor, name) in [
            ("elf", "ld.lld"),
            ("macho", "ld64.lld"),
            ("coff", "lld-link"),
        ] {
            let path = format!("bin/{name}{}", std::env::consts::EXE_SUFFIX);
            fs::copy(prefix.join(&linker), prefix.join(&path)).unwrap();
            receipt["outputs"][&path] = linker_hash.clone().into();
            receipt["lto"]["flavors"][flavor] = path.into();
        }
        super::super::sdk_receipt::parse(&serde_json::to_vec(&receipt).unwrap()).unwrap()
    }

    #[test]
    fn full_lto_receipt_and_selected_linker_must_match() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let prefix = work.path().canonicalize().unwrap();
        let receipt = prepared(&prefix);
        let qualified = Receipt::validate(&prefix, &receipt).unwrap();
        let simplified = dunce::canonicalize(&prefix).unwrap();
        assert!(Receipt::validate(&simplified, &receipt).is_ok());
        let selected = prefix.join(receipt["lto"]["flavors"]["elf"].as_str().unwrap());
        assert_eq!(qualified.validate_linker(&selected).unwrap(), selected);
        let outside = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let foreign = outside.path().join(selected.file_name().unwrap());
        fs::copy(&selected, &foreign).unwrap();
        assert!(qualified.validate_linker(&foreign).is_err());
        assert!(qualified
            .validate_linker(&prefix.join(receipt["lto"]["linker"].as_str().unwrap()))
            .is_err());
        fs::write(&selected, b"mismatched linker").unwrap();
        // Compilation validates provenance metadata only, never hashes the linker.
        assert!(Receipt::validate(&prefix, &receipt).is_ok());
        assert!(qualified.validate_linker(&selected).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn full_lto_windows_plans_resolve_the_prepared_exe_without_path_search() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let prefix = work.path().canonicalize().unwrap();
        let receipt = prepared(&prefix);
        let qualified = Receipt::validate(&prefix, &receipt).unwrap();
        let simplified = dunce::canonicalize(&prefix).unwrap();
        assert!(Receipt::validate(&simplified, &receipt).is_ok());
        for name in ["lld-link", "ld.lld", "ld64.lld"] {
            let planned = prefix.join("bin").join(name);
            let executable = prefix.join("bin").join(format!("{name}.exe"));
            assert_eq!(qualified.validate_linker(&planned).unwrap(), executable);
            fs::write(&planned, b"ambiguous suffix-free executable").unwrap();
            assert!(qualified.validate_linker(&planned).is_err());
            assert!(qualified.validate_linker(&executable).is_ok());
        }
        assert!(qualified.validate_linker(Path::new("lld-link")).is_err());
    }

    #[test]
    fn full_lto_rejects_old_incomplete_and_inconsistent_receipts() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let prefix = work.path().canonicalize().unwrap();
        let receipt = prepared(&prefix);
        for (pointer, replacement) in [
            ("/lto", Value::Null),
            ("/identity/schema", 3.into()),
            ("/lto/llvm_linkage", "shared".into()),
            ("/lto/regressions", serde_json::json!([])),
            ("/lto/linker_sha256", "0".repeat(64).into()),
            ("/lto/codegen_sha256", "0".repeat(64).into()),
            ("/lto/flavors/elf", "../foreign/ld.lld".into()),
        ] {
            let mut invalid = receipt.clone();
            *invalid.pointer_mut(pointer).unwrap() = replacement;
            let invalid =
                super::super::sdk_receipt::parse(&serde_json::to_vec(&invalid).unwrap()).unwrap();
            assert!(Receipt::validate(&prefix, &invalid).is_err(), "{pointer}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn full_lto_rejects_sdk_flavors_symlinked_outside_the_prefix() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let outside = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let prefix = work.path().canonicalize().unwrap();
        let receipt = prepared(&prefix);
        let selected = prefix.join("bin/ld.lld");
        let foreign = outside.path().join("ld.lld");
        fs::rename(&selected, &foreign).unwrap();
        std::os::unix::fs::symlink(&foreign, &selected).unwrap();
        assert!(Receipt::validate(&prefix, &receipt).is_err());
    }

    #[test]
    fn full_lto_link_detection_retains_native_linker_choices_and_ltcg_precedence() {
        assert!(!link_requested(&strings(&[
            "-lto_library",
            "/sdk/lib/libLTO.dylib",
            "-o",
            "output.o"
        ]))
        .unwrap());
        for args in [
            vec!["/LTCG:OFF", "/ltcg"],
            vec!["/ltcg:off", "-LTCG:ON"],
            vec!["-plugin-opt=mcpu=x86-64"],
            vec!["-object_path_lto", "temporary.o"],
        ] {
            assert!(link_requested(&strings(&args)).unwrap());
        }
        assert!(!link_requested(&strings(&["/LTCG", "/ltcg:off"])).unwrap());
        assert!(!link_requested(&strings(&["/LTCG:incremental", "/ltcg:off"])).unwrap());
        for arg in [
            "/LTCG:incremental",
            "--thinlto-cache-dir=cache",
            "-plugin-opt=thinlto",
            "--lto-whole-program-visibility",
            "--lto-emit-llvm",
            "/lldemit:llvm",
        ] {
            assert!(link_requested(&strings(&[arg])).is_err(), "{arg}");
        }
        assert!(!link_requested(&strings(&[
            "-o",
            "-thinlto-output",
            "-lto_library",
            "thinlto/libLTO.dylib"
        ]))
        .unwrap());
        assert!(!link_requested(&strings(&["thinlto ordinary.o"])).unwrap());
        assert!(link_requested(&strings(&["--plugin-opt", "thinlto"])).is_err());
        assert!(link_requested(&strings(&["--fat-lto-objects"])).is_err());
        assert!(validate_visible_link_options(&strings(&["@hidden.rsp"])).is_err());
        assert!(validate_visible_link_options(&strings(&["ordinary archive.a"])).is_ok());
    }

    #[test]
    fn full_lto_preserves_literal_dyld_paths_but_rejects_response_ambiguity() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        for path in [
            "@loader_path",
            "@executable_path/../lib",
            "@rpath/library.dylib",
        ] {
            assert!(
                validate_visible_link_options_at(&strings(&["-rpath", path]), work.path()).is_ok()
            );
        }
        for path in ["@hidden.rsp", "@loader_path_suffix"] {
            assert!(validate_visible_link_options_at(&strings(&[path]), work.path()).is_err());
        }
        fs::write(
            work.path().join("loader_path"),
            b"--thinlto-cache-dir=hidden",
        )
        .unwrap();
        assert!(validate_visible_link_options_at(
            &strings(&["-rpath", "@loader_path"]),
            work.path()
        )
        .is_err());
        fs::create_dir(work.path().join("rpath")).unwrap();
        fs::write(work.path().join("rpath/library.dylib"), b"@nested.rsp").unwrap();
        assert!(validate_visible_link_options_at(
            &strings(&["-install_name", "@rpath/library.dylib"]),
            work.path()
        )
        .is_err());
    }

    #[test]
    fn full_lto_link_detects_visible_bitcode_even_with_ltcg_off() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = work.path().join("thinlto named input.o");
        let output = work.path().join("existing output.o");
        for magic in [b"BC\xc0\xde".as_slice(), &[0xde, 0xc0, 0x17, 0x0b]] {
            fs::write(&input, magic).unwrap();
            fs::write(&output, b"existing output").unwrap();
            assert!(link_requested(&strings(&[
                "/ltcg:off",
                input.to_str().unwrap(),
                "-o",
                output.to_str().unwrap()
            ]))
            .unwrap());
            assert_eq!(fs::read(&output).unwrap(), b"existing output");
            assert!(!link_requested(&strings(&["-o", input.to_str().unwrap()])).unwrap());
        }
    }

    #[test]
    fn full_lto_direct_msvc_response_mode_uses_last_option() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let response = work.path().join("link options.rsp");
        for (options, requested) in [
            (vec!["/LTCG:OFF", "/ltcg"], true),
            (vec!["/LTCG", "/ltcg:off"], false),
        ] {
            super::super::linker_response::write_response_file(&response, &strings(&options), true)
                .unwrap();
            let raw = [std::ffi::OsString::from(format!("@{}", response.display()))];
            let expanded = super::super::msvc_link_arguments(&raw, false).unwrap();
            assert_eq!(link_requested(&expanded).unwrap(), requested);
        }
    }

    #[test]
    fn full_lto_explicit_link_guard_rejects_before_touching_outputs() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let prefix = work.path().canonicalize().unwrap();
        let mut receipt = prepared(&prefix);
        receipt["lto"]["linker_sha256"] = "0".repeat(64).into();
        let output = prefix.join("existing.exe");
        fs::write(&output, b"existing executable").unwrap();
        let sdk = super::super::Sdk {
            driver: prefix.join("must-not-run"),
            llc: prefix.join("unused-llc"),
            opt: prefix.join("unused-opt"),
            llvm_nm: prefix.join("unused-llvm-nm"),
            prefix: prefix.clone(),
            receipt,
        };
        let plan = super::super::Plan {
            jobs: vec![vec![
                prefix.join("bin/ld.lld").to_string_lossy().into_owned(),
                "-o".into(),
                output.to_string_lossy().into_owned(),
            ]],
            target: Some("x86_64-unknown-linux-gnu".into()),
        };
        let error = super::super::link(&sdk, &[], &plan, false, true).unwrap_err();
        assert!(error.to_string().contains("checksum"), "{error}");
        assert_eq!(fs::read(&output).unwrap(), b"existing executable");
    }
}
