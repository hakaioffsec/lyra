// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! First-class CMake driver (`lyra cmake`) that configures and builds a C/C++
//! CMake project through `lyra cc` and the prepared LLVM 23.1.6 SDK without
//! requiring manual `CMakeLists.txt` modifications or shell quoting.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};
use clap::Parser;
use rand::RngExt;
use serde::Serialize;

use crate::clang;
use crate::ir::{self, PassOptions};

const PROFILE_FILE_NAME: &str = ".lyra-cmake-profile.json";

#[derive(Debug, Parser)]
#[command(
    name = "lyra cmake",
    about = "Configure and build a C/C++ CMake project through lyra cc and the prepared LLVM 23 SDK"
)]
struct CmakeArgs {
    /// Path to the CMake source directory containing CMakeLists.txt.
    #[arg(short = 'S', long, value_name = "DIR")]
    source: PathBuf,
    /// Path to the out-of-source CMake build directory.
    #[arg(short = 'B', long, value_name = "DIR")]
    build: PathBuf,
    #[command(flatten)]
    passes: PassOptions,
    /// Reproducible transformation seed shared across all translation units.
    #[arg(long, value_name = "U64")]
    seed: Option<u64>,
    /// CMake build type (default: Release).
    #[arg(long, default_value = "Release", value_name = "TYPE")]
    build_type: String,
    /// CMake generator (defaults to Ninja when available on PATH).
    #[arg(short = 'G', long, value_name = "GENERATOR")]
    generator: Option<String>,
    /// CMake target(s) to build (repeatable; builds default targets when omitted).
    #[arg(long = "target", value_name = "NAME")]
    targets: Vec<String>,
    /// Parallel build job count forwarded to `cmake --build --parallel`.
    #[arg(short = 'j', long, value_name = "N")]
    jobs: Option<usize>,
    /// Configure only; skip `cmake --build`.
    #[arg(long)]
    configure_only: bool,
    /// Discard debug metadata during IR obfuscation.
    #[arg(long)]
    strip_debug: bool,
    /// Retain intermediate IR and compiler outputs in private temp directories.
    #[arg(long)]
    keep_temps: bool,
    /// Enable full-LTO bitcode compilation (-flto=full) and qualified prepared LLD linking
    /// (requires a `--with-lld` prepared SDK).
    #[arg(long)]
    full_lto: bool,
    /// Override C compiler name inside the prepared SDK bin directory (default: clang / clang-cl.exe).
    #[arg(long, value_name = "NAME")]
    c_compiler: Option<String>,
    /// Override C++ compiler name inside the prepared SDK bin directory (default: clang++ / clang-cl.exe).
    #[arg(long, value_name = "NAME")]
    cxx_compiler: Option<String>,
    /// Extra arguments passed verbatim to the CMake configure invocation.
    #[arg(last = true, value_name = "CMAKE_ARG")]
    cmake_args: Vec<OsString>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct GeneratedProfile {
    version: u64,
    seed: u64,
    passes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vm_max_functions: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    import_map: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    include_functions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exclude_functions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    wide_string_globals: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    overrides: Vec<crate::profile::ProfileOverride>,
}

fn to_cmake_path(path: &Path) -> Result<String> {
    let clean = dunce::simplified(path);
    let text = clean
        .to_str()
        .with_context(|| format!("path must be valid UTF-8 for CMake: {}", clean.display()))?;
    ensure!(
        !text.contains(';'),
        "CMake launcher and compiler paths cannot contain ';': {text}"
    );
    Ok(if cfg!(windows) {
        let trimmed = text.strip_prefix(r"\\?\").unwrap_or(text);
        trimmed.replace('\\', "/")
    } else {
        text.to_owned()
    })
}

fn cmake_flag_arg(prefix: &str, path: &Path) -> Result<String> {
    let clean = to_cmake_path(path)?;
    ensure!(
        !clean.contains('"') && !clean.contains('\''),
        "CMake flag path cannot contain quotes: {clean}"
    );
    let combined = format!("{prefix}{clean}");
    if combined.chars().any(char::is_whitespace) {
        Ok(format!("\"{combined}\""))
    } else {
        Ok(combined)
    }
}

fn resolve_sdk_bin(require_full_lto: bool) -> Result<PathBuf> {
    let raw = std::env::var_os("LYRA_LLVM_BIN")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LLVM_SYS_231_PREFIX").map(|p| PathBuf::from(p).join("bin")))
        .context(
            "lyra cmake requires LYRA_LLVM_BIN or LLVM_SYS_231_PREFIX pointing to the prepared LLVM 23.1.6 SDK",
        )?;
    let bin = dunce::canonicalize(&raw)
        .with_context(|| format!("resolve LLVM SDK bin directory {}", raw.display()))?;
    let prefix = bin
        .parent()
        .context("LLVM SDK bin directory has no parent prefix")?;
    let receipt_path = prefix.join(".lyra-llvm-sdk.json");
    let receipt_bytes = fs::read(&receipt_path).with_context(|| {
        format!(
            "prepared LLVM 23.1.6 SDK receipt not found at {}; prepare an SDK with scripts/build_llvm.py",
            receipt_path.display()
        )
    })?;
    let receipt = clang::parse_sdk_receipt(&receipt_bytes).context("parse SDK receipt")?;
    clang::validate_sdk_receipt(&receipt)?;
    if require_full_lto {
        clang::validate_full_lto_receipt(prefix, &receipt)?;
    }
    Ok(bin)
}

fn resolve_sdk_tool(sdk_bin: &Path, stem: &str) -> Result<PathBuf> {
    let path = sdk_bin.join(format!("{stem}{}", std::env::consts::EXE_SUFFIX));
    ensure!(
        path.is_file(),
        "prepared SDK tool not found: {}",
        path.display()
    );
    Ok(path)
}

fn resolve_sdk_compiler(
    sdk_bin: &Path,
    override_name: Option<&str>,
    default_name: &str,
) -> Result<PathBuf> {
    let chosen = override_name.unwrap_or(default_name);
    let stem = chosen.strip_suffix(".exe").unwrap_or(chosen);
    ensure!(
        matches!(stem, "clang" | "clang++" | "clang-cl"),
        "lyra cmake compiler must be clang, clang++, or clang-cl inside the prepared SDK, got {chosen}"
    );
    let filename = format!("{stem}{}", std::env::consts::EXE_SUFFIX);
    let path = sdk_bin.join(&filename);
    ensure!(
        path.is_file(),
        "prepared SDK compiler not found: {}",
        path.display()
    );
    Ok(path)
}

fn ninja_available() -> bool {
    Command::new("ninja")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn build_launcher(
    lyra_exe: &Path,
    profile_path: &Path,
    strip_debug: bool,
    keep_temps: bool,
    linker_mode: bool,
    full_lto_link: bool,
) -> Result<String> {
    let mut parts = vec![to_cmake_path(lyra_exe)?, "cc".to_owned()];
    if linker_mode {
        parts.push("--linker".to_owned());
    }
    if full_lto_link {
        parts.push("--full-lto-link".to_owned());
    }
    if strip_debug {
        parts.push("--strip-debug".to_owned());
    }
    if keep_temps {
        parts.push("--keep-temps".to_owned());
    }
    parts.push("--profile".to_owned());
    parts.push(to_cmake_path(profile_path)?);
    parts.push("--".to_owned());
    Ok(parts.join(";"))
}

pub(crate) fn serialize_profile(passes: &PassOptions, seed: u64) -> Result<String> {
    let overrides = passes.export_overrides();
    let needs_v2 = passes.vm_max_functions.is_some() || !overrides.is_empty();
    let doc = GeneratedProfile {
        version: if needs_v2 { 2 } else { 1 },
        seed,
        passes: passes
            .enabled_pass_names()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        vm_max_functions: passes.vm_max_functions,
        import_map: passes
            .import_map
            .iter()
            .map(|m| format!("{}={}", m.symbol, m.anchor))
            .collect(),
        include_functions: passes.include_function.clone(),
        exclude_functions: passes.exclude_function.clone(),
        wide_string_globals: passes.wide_string_global.clone(),
        overrides,
    };
    let mut json = serde_json::to_string_pretty(&doc).context("serialize CMake pass profile")?;
    json.push('\n');
    Ok(json)
}

fn validate_directories(source: &Path, build: &Path) -> Result<(PathBuf, PathBuf)> {
    ensure!(
        source.is_dir(),
        "CMake source directory does not exist: {}",
        source.display()
    );
    ensure!(
        source.join("CMakeLists.txt").is_file(),
        "not a CMake project (missing CMakeLists.txt): {}",
        source.display()
    );
    let canonical_source = dunce::canonicalize(source)
        .with_context(|| format!("resolve CMake source directory {}", source.display()))?;
    let resolved_build = dunce::simplified(&ir::resolve_destination_path(build)?).to_path_buf();
    ensure!(
        canonical_source != resolved_build,
        "lyra cmake requires an out-of-source --build directory distinct from --source ({})",
        canonical_source.display()
    );
    Ok((canonical_source, resolved_build))
}

pub(crate) fn run(raw: &[OsString]) -> Result<()> {
    let mut args = match CmakeArgs::try_parse_from(
        std::iter::once(OsString::from("lyra cmake")).chain(raw.iter().cloned()),
    ) {
        Ok(args) => args,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            error.exit()
        }
        Err(error) => return Err(error.into()),
    };

    if let Some(jobs) = args.jobs {
        ensure!(jobs > 0, "--jobs must be at least 1");
    }

    let resolved_seed = args.passes.resolve_profile(args.seed)?;
    let (seed, seed_generated) = match resolved_seed {
        Some(seed) => (seed, false),
        None => (rand::rng().random::<u64>(), true),
    };

    let (source_dir, build_dir) = validate_directories(&args.source, &args.build)?;
    let profile_path = build_dir.join(PROFILE_FILE_NAME);
    args.passes.protect_profile(&profile_path)?;

    let sdk_bin = resolve_sdk_bin(args.full_lto)?;
    let default_c = if cfg!(windows) { "clang-cl" } else { "clang" };
    let default_cxx = if cfg!(windows) { "clang-cl" } else { "clang++" };
    let c_compiler = resolve_sdk_compiler(&sdk_bin, args.c_compiler.as_deref(), default_c)?;
    let cxx_compiler = resolve_sdk_compiler(&sdk_bin, args.cxx_compiler.as_deref(), default_cxx)?;
    let is_msvc_cl = c_compiler
        .file_stem()
        .and_then(OsStr::to_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("clang-cl"));

    struct FullLtoCmakeConfig {
        compile_flag: String,
        ar: PathBuf,
        ranlib: Option<PathBuf>,
        linker: Option<PathBuf>,
        link_flags: Option<String>,
    }
    let lto_config = if args.full_lto {
        if is_msvc_cl {
            Some(FullLtoCmakeConfig {
                compile_flag: "/clang:-flto=full".to_owned(),
                ar: resolve_sdk_tool(&sdk_bin, "llvm-lib")?,
                ranlib: None,
                linker: Some(resolve_sdk_tool(&sdk_bin, "lld-link")?),
                link_flags: None,
            })
        } else {
            let link_flags = if cfg!(target_os = "macos") {
                let lld = resolve_sdk_tool(&sdk_bin, "ld64.lld")?;
                format!(
                    "-flto=full -fuse-ld=lld {}",
                    cmake_flag_arg("--ld-path=", &lld)?
                )
            } else if cfg!(windows) {
                "-flto=full -fuse-ld=lld".to_owned()
            } else {
                let lld = resolve_sdk_tool(&sdk_bin, "ld.lld")?;
                format!(
                    "-flto=full -fuse-ld=lld {}",
                    cmake_flag_arg("--ld-path=", &lld)?
                )
            };
            Some(FullLtoCmakeConfig {
                compile_flag: "-flto=full".to_owned(),
                ar: resolve_sdk_tool(&sdk_bin, "llvm-ar")?,
                ranlib: Some(resolve_sdk_tool(&sdk_bin, "llvm-ranlib")?),
                linker: None,
                link_flags: Some(link_flags),
            })
        }
    } else {
        None
    };

    let lyra_exe =
        dunce::canonicalize(std::env::current_exe().context("resolve current lyra executable")?)
            .context("canonicalize current lyra executable")?;

    let profile_json = serialize_profile(&args.passes, seed)?;

    // Only create build_dir and write the profile after every validation passes.
    fs::create_dir_all(&build_dir)
        .with_context(|| format!("create CMake build directory {}", build_dir.display()))?;
    fs::write(&profile_path, &profile_json)
        .with_context(|| format!("write generated CMake profile {}", profile_path.display()))?;
    // Self-check that the written profile obeys Lyra's strict schema.
    crate::profile::load(&profile_path).context("validate generated CMake pass profile")?;

    let launcher = build_launcher(
        &lyra_exe,
        &profile_path,
        args.strip_debug,
        args.keep_temps,
        false,
        false,
    )?;

    let generator = match &args.generator {
        Some(g) => Some(g.clone()),
        None if ninja_available() => Some("Ninja".to_owned()),
        None => None,
    };

    let pass_names = args.passes.enabled_pass_names();
    tracing::info!(
        target: "lyra::cmake",
        source = %source_dir.display(),
        build = %build_dir.display(),
        lto = if args.full_lto { "full" } else { "off" },
        seed = seed,
        seed_mode = if seed_generated { "generated" } else { "fixed" },
        passes = %if pass_names.is_empty() {
            "none".to_owned()
        } else {
            pass_names.join(", ")
        },
        "configuring cmake build"
    );

    let mut configure = Command::new("cmake");
    configure.env("LYRA_LLVM_BIN", &sdk_bin);
    if let Some(gen) = &generator {
        configure.arg("-G").arg(gen);
    }
    configure
        .arg("-S")
        .arg(&source_dir)
        .arg("-B")
        .arg(&build_dir)
        .arg(format!("-DCMAKE_BUILD_TYPE={}", args.build_type))
        .arg(format!(
            "-DCMAKE_C_COMPILER={}",
            to_cmake_path(&c_compiler)?
        ))
        .arg(format!(
            "-DCMAKE_CXX_COMPILER={}",
            to_cmake_path(&cxx_compiler)?
        ))
        .arg(format!("-DCMAKE_C_COMPILER_LAUNCHER={launcher}"))
        .arg(format!("-DCMAKE_CXX_COMPILER_LAUNCHER={launcher}"));

    if let Some(lto) = &lto_config {
        configure
            .arg(format!("-DCMAKE_C_FLAGS_INIT={}", lto.compile_flag))
            .arg(format!("-DCMAKE_CXX_FLAGS_INIT={}", lto.compile_flag))
            .arg(format!("-DCMAKE_AR={}", to_cmake_path(&lto.ar)?));
        if let Some(ranlib) = &lto.ranlib {
            configure.arg(format!("-DCMAKE_RANLIB={}", to_cmake_path(ranlib)?));
        }
        if let Some(linker) = &lto.linker {
            configure.arg(format!("-DCMAKE_LINKER={}", to_cmake_path(linker)?));
        }
        if let Some(link_flags) = &lto.link_flags {
            configure
                .arg(format!("-DCMAKE_EXE_LINKER_FLAGS_INIT={link_flags}"))
                .arg(format!("-DCMAKE_SHARED_LINKER_FLAGS_INIT={link_flags}"))
                .arg(format!("-DCMAKE_MODULE_LINKER_FLAGS_INIT={link_flags}"));
        }
    }

    if args.passes.import_obfuscate || args.full_lto {
        let linker_launcher = build_launcher(
            &lyra_exe,
            &profile_path,
            args.strip_debug,
            args.keep_temps,
            is_msvc_cl,
            args.full_lto,
        )?;
        configure
            .arg(format!("-DCMAKE_C_LINKER_LAUNCHER={linker_launcher}"))
            .arg(format!("-DCMAKE_CXX_LINKER_LAUNCHER={linker_launcher}"));
        if is_msvc_cl {
            configure.arg("-DCMAKE_NINJA_FORCE_RESPONSE_FILE=ON");
        }
    }

    configure.args(&args.cmake_args);

    let status = configure
        .status()
        .context("failed to execute `cmake` configure; ensure CMake is installed on PATH")?;
    if !status.success() {
        bail!("cmake configure failed with exit status {status}");
    }

    if args.configure_only {
        tracing::info!(
            target: "lyra::cmake",
            status = "done",
            "configure complete (skipped build due to --configure-only)"
        );
        return Ok(());
    }

    let mut build = Command::new("cmake");
    build
        .env("LYRA_LLVM_BIN", &sdk_bin)
        .arg("--build")
        .arg(&build_dir);
    for target in &args.targets {
        build.arg("--target").arg(target);
    }
    if let Some(jobs) = args.jobs {
        build.arg("--parallel").arg(jobs.to_string());
    }
    let build_status = build
        .status()
        .context("failed to execute `cmake --build`")?;
    if !build_status.success() {
        bail!("cmake --build failed with exit status {build_status}");
    }

    tracing::info!(
        target: "lyra::cmake",
        status = "done",
        build = %build_dir.display(),
        "cmake build complete"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::Preset;
    use crate::workdir::WorkDir;

    #[test]
    fn generated_profile_round_trips_strict_loader_for_all_presets() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        for preset in [
            Preset::Balanced,
            Preset::BalancedVm,
            Preset::MaxAdvanced,
            Preset::MaxNonlinear,
            Preset::VmHardened,
        ] {
            let mut passes = PassOptions::default();
            passes.preset = Some(preset);
            passes.exclude_function = vec!["keep_me".to_owned()];
            let seed = passes.resolve_profile(Some(42)).unwrap().unwrap();
            assert_eq!(seed, 42);
            let json = serialize_profile(&passes, seed).unwrap();
            let path = work.path().join(format!("{preset:?}.json"));
            fs::write(&path, &json).unwrap();
            let loaded = crate::profile::load(&path).unwrap();
            assert_eq!(loaded.version, 1);
            assert_eq!(loaded.seed, 42);
            assert_eq!(loaded.exclude_functions, vec!["keep_me"]);
            assert_eq!(loaded.passes.len(), preset.passes().len());
        }

        // Layered version-2 profile + vm-max-functions round-trips as version 2.
        let v2_in = work.path().join("in_v2.json");
        fs::write(
            &v2_in,
            r#"{
                "version": 2,
                "seed": 7,
                "preset": "balanced-vm",
                "vm-max-functions": 8,
                "overrides": [
                    {"functions": ["critical_fn"], "preset": "vm-hardened", "vm-max-functions": 6}
                ]
            }"#,
        )
        .unwrap();
        let mut v2_passes = PassOptions::default();
        v2_passes.profile = Some(v2_in);
        let v2_seed = v2_passes.resolve_profile(None).unwrap().unwrap();
        assert_eq!(v2_seed, 7);
        let v2_json = serialize_profile(&v2_passes, v2_seed).unwrap();
        let v2_out = work.path().join("out_v2.json");
        fs::write(&v2_out, &v2_json).unwrap();
        let loaded_v2 = crate::profile::load(&v2_out).unwrap();
        assert_eq!(loaded_v2.version, 2);
        assert_eq!(loaded_v2.vm_max_functions, Some(8));
        assert_eq!(loaded_v2.overrides.len(), 1);
        assert_eq!(loaded_v2.overrides[0].functions, vec!["critical_fn"]);
        assert_eq!(loaded_v2.overrides[0].vm_max_functions, Some(6));
    }

    #[test]
    fn launcher_and_directory_validation_enforce_contracts() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let src = work.path().join("src");
        let build = work.path().join("build");
        fs::create_dir_all(&src).unwrap();
        // Missing CMakeLists.txt is rejected before creating build dir.
        assert!(validate_directories(&src, &build).is_err());
        assert!(!build.exists());

        fs::write(
            src.join("CMakeLists.txt"),
            "cmake_minimum_required(VERSION 3.20)\n",
        )
        .unwrap();
        // In-source build is rejected.
        assert!(validate_directories(&src, &src).is_err());
        assert!(validate_directories(&src, &build).is_ok());

        // Semicolon in path is rejected for CMake launcher safety.
        assert!(to_cmake_path(Path::new("/tmp/bad;path/lyra")).is_err());
        let launcher = build_launcher(
            Path::new("/opt/lyra/bin/lyra"),
            Path::new("/tmp/build/.lyra-cmake-profile.json"),
            true,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            launcher,
            "/opt/lyra/bin/lyra;cc;--strip-debug;--profile;/tmp/build/.lyra-cmake-profile.json;--"
        );

        // Full-LTO linker launchers carry --full-lto-link (and --linker for clang-cl),
        // while compiler launchers omit --full-lto-link so -c compilations remain valid.
        let unix_lto_linker = build_launcher(
            Path::new("/opt/lyra/bin/lyra"),
            Path::new("/tmp/build/.lyra-cmake-profile.json"),
            false,
            true,
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            unix_lto_linker,
            "/opt/lyra/bin/lyra;cc;--full-lto-link;--keep-temps;--profile;/tmp/build/.lyra-cmake-profile.json;--"
        );
        let msvc_lto_linker = build_launcher(
            Path::new("/opt/lyra/bin/lyra"),
            Path::new("/tmp/build/.lyra-cmake-profile.json"),
            false,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(
            msvc_lto_linker,
            "/opt/lyra/bin/lyra;cc;--linker;--full-lto-link;--profile;/tmp/build/.lyra-cmake-profile.json;--"
        );
        assert_eq!(
            cmake_flag_arg("--ld-path=", Path::new("/opt/sdk/bin/ld.lld")).unwrap(),
            "--ld-path=/opt/sdk/bin/ld.lld"
        );
        assert_eq!(
            cmake_flag_arg("--ld-path=", Path::new("/opt/my sdk/bin/ld64.lld")).unwrap(),
            "\"--ld-path=/opt/my sdk/bin/ld64.lld\""
        );
        assert!(cmake_flag_arg("--ld-path=", Path::new("/opt/bad\"sdk/ld.lld")).is_err());

        let parsed = CmakeArgs::try_parse_from([
            "lyra cmake",
            "-S",
            "src",
            "-B",
            "build",
            "--preset",
            "balanced-vm",
            "--full-lto",
            "--seed",
            "42",
        ])
        .unwrap();
        assert!(parsed.full_lto);
    }
}
