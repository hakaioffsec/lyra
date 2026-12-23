// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Drop-in compiler and linker shim generator (`lyra shim`) for Make, Meson,
//! Autotools, Ninja, `cc-rs`, and custom build scripts that expect single-path
//! `CC`/`CXX`/`LD` executables rather than multi-argument launcher lists.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use clap::Parser;
use rand::RngExt;
use serde::Serialize;

use crate::clang;
use crate::cmake;
use crate::ir::{self, PassOptions};

const PROFILE_FILE_NAME: &str = ".lyra-shim-profile.json";

#[derive(Debug, Parser)]
#[command(
    name = "lyra shim",
    about = "Generate drop-in CC/CXX/CL/LD shim executables wrapping lyra cc and the prepared LLVM 23 SDK",
    long_about = "Writes validated executable compiler/linker shims and a locked pass profile into --output-dir.\n\nUse the emitted paths directly as CC/CXX in Make, Meson, Autotools, Ninja, or Cargo cc-rs builds."
)]
struct ShimArgs {
    /// Directory where generated shims and `.lyra-shim-profile.json` will be written.
    #[arg(short, long, value_name = "DIR")]
    output_dir: PathBuf,

    #[command(flatten)]
    passes: PassOptions,

    /// Reproducible transformation seed shared across all translation units.
    #[arg(long, value_name = "U64")]
    seed: Option<u64>,

    /// Discard debug metadata during IR obfuscation.
    #[arg(long)]
    strip_debug: bool,

    /// Retain intermediate IR and object staging files in private temp directories.
    #[arg(long)]
    keep_temps: bool,

    /// Enable opt-in single-command compile-and-link support (`lyra cc --compile-and-link`)
    /// inside the generated compiler shims (useful for `./configure`, Make, and quick drivers).
    #[arg(long)]
    compile_and_link: bool,

    /// Configure full-LTO mode: validate a `--with-lld` prepared SDK, keep CC/CXX/CL shims
    /// safe for `-flto=full -c` compilation, emit dedicated `--full-lto-link` linker shims
    /// (`lyra-clang-ld` / `lyra-clang++-ld` / `lyra-lld-link`), and populate full-LTO flags
    /// in `--env-file` and `--meson-native-file`.
    #[arg(long)]
    full_lto: bool,

    /// Enable `--full-lto-link` validation directly on generated shims (link-only mode;
    /// prefer `--full-lto` when compiling and linking in the same build).
    #[arg(long)]
    full_lto_link: bool,

    /// Optionally write a ready-to-use Meson `[binaries]` native file pointing to the generated shims.
    #[arg(long, value_name = "FILE")]
    meson_native_file: Option<PathBuf>,

    /// Optionally write a sourceable shell/cmd environment file (`CC`, `CXX`, `CL`, `LD`) for Make/Autotools.
    #[arg(long, value_name = "FILE")]
    env_file: Option<PathBuf>,

    /// Emit machine-readable JSON describing the generated shim paths and profile.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct ShimReport {
    schema_version: u32,
    output_dir: String,
    profile: String,
    seed: u64,
    sdk_bin: String,
    compile_and_link: bool,
    full_lto: bool,
    full_lto_link: bool,
    shims: ShimPaths,
    #[serde(skip_serializing_if = "Option::is_none")]
    meson_native_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env_file: Option<String>,
}

#[derive(Debug, Serialize)]
struct ShimPaths {
    cc: String,
    cxx: String,
    cl: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cc_ld: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cxx_ld: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lld_link: Option<String>,
}

fn resolve_validated_sdk_bin(require_lto: bool) -> Result<PathBuf> {
    let raw = std::env::var_os("LYRA_LLVM_BIN")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LLVM_SYS_231_PREFIX").map(|p| PathBuf::from(p).join("bin")))
        .context(
            "lyra shim requires LYRA_LLVM_BIN or LLVM_SYS_231_PREFIX pointing to the prepared LLVM 23.1.6 SDK",
        )?;
    let bin = dunce::canonicalize(&raw)
        .with_context(|| format!("resolve LLVM SDK bin directory {}", raw.display()))?;
    let prefix = bin
        .parent()
        .context("LLVM SDK bin directory has no parent prefix")?;
    let receipt_path = prefix.join(".lyra-llvm-sdk.json");
    let receipt_bytes = fs::read(&receipt_path).with_context(|| {
        format!(
            "read prepared SDK receipt {}; prepare an SDK with scripts/build_llvm.py",
            receipt_path.display()
        )
    })?;
    let receipt = clang::parse_sdk_receipt(&receipt_bytes).context("parse SDK receipt")?;
    clang::validate_sdk_receipt(&receipt)?;
    if require_lto {
        clang::validate_full_lto_receipt(prefix, &receipt)?;
    }
    for tool in ["clang", "clang++", "clang-cl", "llc"] {
        let p = bin.join(format!("{tool}{}", std::env::consts::EXE_SUFFIX));
        ensure!(p.is_file(), "prepared SDK tool missing: {}", p.display());
    }
    Ok(bin)
}

#[cfg(unix)]
fn posix_quote(path: &Path) -> Result<String> {
    let text = path.to_str().with_context(|| {
        format!(
            "path must be valid UTF-8 for POSIX shim: {}",
            path.display()
        )
    })?;
    ensure!(
        !text.contains('\0') && !text.contains('\n') && !text.contains('\r'),
        "shim path cannot contain NUL or newline characters: {text}"
    );
    Ok(format!("'{}'", text.replace('\'', "'\\''")))
}

#[cfg(any(windows, test))]
fn validate_cmd_path(path: &Path) -> Result<String> {
    let clean = dunce::simplified(path);
    let text = clean.to_str().with_context(|| {
        format!(
            "path must be valid UTF-8 for Windows shim: {}",
            clean.display()
        )
    })?;
    let trimmed = text.strip_prefix(r"\\?\").unwrap_or(text);
    const FORBIDDEN: &[char] = &['%', '!', '"', '&', '|', '<', '>', '^', '\r', '\n', '\0'];
    ensure!(
        !trimmed.chars().any(|c| FORBIDDEN.contains(&c)),
        "Windows .cmd shim path contains unsupported shell metacharacter: {trimmed}"
    );
    Ok(trimmed.to_owned())
}

fn meson_quote(path: &Path) -> Result<String> {
    let clean = dunce::simplified(path);
    let text = clean.to_str().with_context(|| {
        format!(
            "path must be valid UTF-8 for Meson native file: {}",
            clean.display()
        )
    })?;
    let trimmed = text.strip_prefix(r"\\?\").unwrap_or(text);
    ensure!(
        !trimmed.contains('\0') && !trimmed.contains('\n') && !trimmed.contains('\r'),
        "Meson native file path cannot contain NUL or newline characters: {trimmed}"
    );
    let escaped = trimmed.replace('\\', "\\\\").replace('\'', "\\'");
    Ok(format!("'{escaped}'"))
}

fn meson_str(text: &str) -> Result<String> {
    ensure!(
        !text.contains('\0') && !text.contains('\n') && !text.contains('\r'),
        "Meson native file value cannot contain NUL or newline characters: {text}"
    );
    let escaped = text.replace('\\', "\\\\").replace('\'', "\\'");
    Ok(format!("'{escaped}'"))
}

fn render_meson_native_file(
    cc_shim: &Path,
    cxx_shim: &Path,
    ar_tool: Option<&Path>,
    ranlib_tool: Option<&Path>,
    strip_tool: Option<&Path>,
    windows_cl_shim: Option<&Path>,
    windows_lld_link_shim: Option<&Path>,
    full_lto: bool,
    unix_lld_tool: Option<&Path>,
) -> Result<String> {
    let mut out = String::from(
        "# Generated by lyra shim — pass via `meson setup build --native-file <this-file>`.\n[binaries]\n",
    );
    if let Some(cl) = windows_cl_shim {
        let q = meson_quote(cl)?;
        out.push_str(&format!("c = {q}\ncpp = {q}\n"));
    } else {
        out.push_str(&format!(
            "c = {}\ncpp = {}\n",
            meson_quote(cc_shim)?,
            meson_quote(cxx_shim)?
        ));
    }
    if let Some(lld_link) = windows_lld_link_shim {
        let q = meson_quote(lld_link)?;
        out.push_str(&format!("c_ld = {q}\ncpp_ld = {q}\n"));
    }
    if let Some(ar) = ar_tool {
        out.push_str(&format!("ar = {}\n", meson_quote(ar)?));
    }
    if let Some(ranlib) = ranlib_tool {
        out.push_str(&format!("ranlib = {}\n", meson_quote(ranlib)?));
    }
    if let Some(strip) = strip_tool {
        out.push_str(&format!("strip = {}\n", meson_quote(strip)?));
    }
    if full_lto {
        out.push_str("\n[built-in options]\n");
        if windows_cl_shim.is_some() {
            out.push_str("c_args = ['/clang:-flto=full']\n");
            out.push_str("cpp_args = ['/clang:-flto=full']\n");
        } else {
            out.push_str("c_args = ['-flto=full']\n");
            out.push_str("cpp_args = ['-flto=full']\n");
            let mut link_args = vec!["'-flto=full'".to_owned(), "'-fuse-ld=lld'".to_owned()];
            if let Some(lld) = unix_lld_tool {
                let clean = dunce::simplified(lld);
                let text = clean.to_str().with_context(|| {
                    format!(
                        "path must be valid UTF-8 for Meson native file: {}",
                        clean.display()
                    )
                })?;
                link_args.push(meson_str(&format!("--ld-path={text}"))?);
            }
            let joined = link_args.join(", ");
            out.push_str(&format!("c_link_args = [{joined}]\n"));
            out.push_str(&format!("cpp_link_args = [{joined}]\n"));
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn render_unix_env_file(
    sdk_bin: &Path,
    cc_shim: &Path,
    cxx_shim: &Path,
    ar_tool: Option<&Path>,
    ranlib_tool: Option<&Path>,
    cc_ld_shim: Option<&Path>,
    cxx_ld_shim: Option<&Path>,
    unix_lld_tool: Option<&Path>,
    full_lto: bool,
) -> Result<String> {
    let mut out = format!(
        "# Source with `. <file>` for Make / Autotools (`./configure`) builds.\nexport LYRA_LLVM_BIN={}\nexport CC={}\nexport CXX={}\n",
        posix_quote(sdk_bin)?,
        posix_quote(cc_shim)?,
        posix_quote(cxx_shim)?,
    );
    if let Some(cc_ld) = cc_ld_shim {
        out.push_str(&format!("export CC_LD={}\n", posix_quote(cc_ld)?));
    }
    if let Some(cxx_ld) = cxx_ld_shim {
        out.push_str(&format!("export CXX_LD={}\n", posix_quote(cxx_ld)?));
    }
    if let Some(ar) = ar_tool {
        out.push_str(&format!("export AR={}\n", posix_quote(ar)?));
    }
    if let Some(ranlib) = ranlib_tool {
        out.push_str(&format!("export RANLIB={}\n", posix_quote(ranlib)?));
    }
    if full_lto {
        out.push_str("export CFLAGS='-flto=full'\n");
        out.push_str("export CXXFLAGS='-flto=full'\n");
        if let Some(lld) = unix_lld_tool {
            let text = lld.to_str().with_context(|| {
                format!(
                    "path must be valid UTF-8 for POSIX env file: {}",
                    lld.display()
                )
            })?;
            ensure!(
                !text.contains('\0') && !text.contains('\n') && !text.contains('\r'),
                "shim path cannot contain NUL or newline characters: {text}"
            );
            let ld_path_arg = format!("--ld-path={text}");
            let quoted_arg = format!("'{}'", ld_path_arg.replace('\'', "'\\''"));
            out.push_str(&format!(
                "export LDFLAGS=\"-flto=full -fuse-ld=lld \"{}\n",
                quoted_arg
            ));
        } else {
            out.push_str("export LDFLAGS='-flto=full -fuse-ld=lld'\n");
        }
    }
    Ok(out)
}

#[cfg(any(windows, test))]
fn render_windows_env_file(
    sdk_bin: &Path,
    cc_shim: &Path,
    cxx_shim: &Path,
    cl_shim: &Path,
    lld_link_shim: Option<&Path>,
    llvm_lib_tool: Option<&Path>,
    full_lto: bool,
) -> Result<String> {
    let mut out = format!(
        "@echo off\r\nset \"LYRA_LLVM_BIN={}\"\r\nset \"CC={}\"\r\nset \"CXX={}\"\r\nset \"CL_SHIM={}\"\r\n",
        validate_cmd_path(sdk_bin)?,
        validate_cmd_path(cc_shim)?,
        validate_cmd_path(cxx_shim)?,
        validate_cmd_path(cl_shim)?,
    );
    if let Some(ld) = lld_link_shim {
        out.push_str(&format!("set \"LD={}\"\r\n", validate_cmd_path(ld)?));
    }
    if full_lto {
        if let Some(lib_tool) = llvm_lib_tool {
            out.push_str(&format!("set \"AR={}\"\r\n", validate_cmd_path(lib_tool)?));
        }
        out.push_str("set \"CFLAGS=/clang:-flto=full\"\r\n");
        out.push_str("set \"CXXFLAGS=/clang:-flto=full\"\r\n");
        out.push_str("set \"LDFLAGS=-flto=full -fuse-ld=lld\"\r\n");
    }
    Ok(out)
}

fn render_unix_shim(
    sdk_bin: &Path,
    lyra_exe: &Path,
    profile_path: &Path,
    tool_path: &Path,
    flags: &[&str],
) -> Result<String> {
    #[cfg(unix)]
    {
        let mut args = vec![posix_quote(lyra_exe)?, "cc".to_owned()];
        for flag in flags {
            args.push((*flag).to_owned());
        }
        args.push("--profile".to_owned());
        args.push(posix_quote(profile_path)?);
        args.push("--".to_owned());
        args.push(posix_quote(tool_path)?);
        Ok(format!(
            "#!/bin/sh\n# Generated by lyra shim — preserves argument boundaries without word splitting.\nexport LYRA_LLVM_BIN={}\nexec {} \"$@\"\n",
            posix_quote(sdk_bin)?,
            args.join(" ")
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = (sdk_bin, lyra_exe, profile_path, tool_path, flags);
        unreachable!()
    }
}

#[cfg(any(windows, test))]
fn render_windows_shim(
    sdk_bin: &Path,
    lyra_exe: &Path,
    profile_path: &Path,
    tool_path: &Path,
    flags: &[&str],
) -> Result<String> {
    let sdk = validate_cmd_path(sdk_bin)?;
    let lyra = validate_cmd_path(lyra_exe)?;
    let prof = validate_cmd_path(profile_path)?;
    let tool = validate_cmd_path(tool_path)?;
    let extra = if flags.is_empty() {
        String::new()
    } else {
        format!(" {}", flags.join(" "))
    };
    Ok(format!(
        "@echo off\r\nsetlocal DisableDelayedExpansion\r\nset \"LYRA_LLVM_BIN={sdk}\"\r\n\"{lyra}\" cc{extra} --profile \"{prof}\" -- \"{tool}\" %*\r\nexit /b %ERRORLEVEL%\r\n"
    ))
}

fn write_shim_file(path: &Path, content: &str) -> Result<()> {
    fs::write(path, content).with_context(|| format!("write generated shim {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("chmod +x generated shim {}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn run(raw: &[OsString]) -> Result<()> {
    let mut args = match ShimArgs::try_parse_from(
        std::iter::once(OsString::from("lyra shim")).chain(raw.iter().cloned()),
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

    ensure!(
        !(args.full_lto && args.compile_and_link),
        "--full-lto cannot be combined with --compile-and-link; compile with -flto=full -c and link with the emitted linker shims"
    );

    let resolved_seed = args.passes.resolve_profile(args.seed)?;
    let seed = match resolved_seed {
        Some(seed) => seed,
        None => rand::rng().random::<u64>(),
    };

    let require_lto = args.full_lto || args.full_lto_link;
    let sdk_bin = resolve_validated_sdk_bin(require_lto)?;
    let lyra_exe =
        dunce::canonicalize(std::env::current_exe().context("resolve current lyra executable")?)
            .context("canonicalize current lyra executable")?;

    let out_dir = dunce::simplified(&ir::resolve_destination_path(&args.output_dir)?).to_path_buf();
    let profile_path = out_dir.join(PROFILE_FILE_NAME);
    args.passes.protect_profile(&profile_path)?;

    let ext = if cfg!(windows) { ".cmd" } else { "" };
    let cc_shim = out_dir.join(format!("lyra-clang{ext}"));
    let cxx_shim = out_dir.join(format!("lyra-clang++{ext}"));
    let cl_shim = out_dir.join(format!("lyra-clang-cl{ext}"));
    let cc_ld_shim = (cfg!(unix) && args.full_lto).then(|| out_dir.join("lyra-clang-ld"));
    let cxx_ld_shim = (cfg!(unix) && args.full_lto).then(|| out_dir.join("lyra-clang++-ld"));
    let lld_link_tool = sdk_bin.join(format!("lld-link{}", std::env::consts::EXE_SUFFIX));
    let lld_link_shim = (cfg!(windows) && lld_link_tool.is_file())
        .then(|| out_dir.join(format!("lyra-lld-link{ext}")));
    let meson_path = args
        .meson_native_file
        .as_deref()
        .map(ir::resolve_destination_path)
        .transpose()?
        .map(|p| dunce::simplified(&p).to_path_buf());
    let env_path = args
        .env_file
        .as_deref()
        .map(ir::resolve_destination_path)
        .transpose()?
        .map(|p| dunce::simplified(&p).to_path_buf());

    for path in [&cc_shim, &cxx_shim, &cl_shim]
        .into_iter()
        .chain(cc_ld_shim.iter())
        .chain(cxx_ld_shim.iter())
        .chain(lld_link_shim.iter())
        .chain(meson_path.iter())
        .chain(env_path.iter())
    {
        args.passes.protect_profile(path)?;
    }

    let profile_json = cmake::serialize_profile(&args.passes, seed)?;

    let mut compiler_flags: Vec<&str> = Vec::new();
    if args.strip_debug {
        compiler_flags.push("--strip-debug");
    }
    if args.keep_temps {
        compiler_flags.push("--keep-temps");
    }
    if args.compile_and_link {
        compiler_flags.push("--compile-and-link");
    }
    if args.full_lto_link && !args.full_lto {
        compiler_flags.push("--full-lto-link");
    }

    #[cfg(unix)]
    let mut driver_linker_flags: Vec<&str> = Vec::new();
    #[cfg(unix)]
    {
        if args.strip_debug {
            driver_linker_flags.push("--strip-debug");
        }
        if args.keep_temps {
            driver_linker_flags.push("--keep-temps");
        }
        driver_linker_flags.push("--full-lto-link");
    }

    #[cfg(windows)]
    let mut linker_flags: Vec<&str> = vec!["--linker"];
    #[cfg(windows)]
    {
        if args.keep_temps {
            linker_flags.push("--keep-temps");
        }
        if require_lto {
            linker_flags.push("--full-lto-link");
        }
    }

    let tool_exe = |stem: &str| sdk_bin.join(format!("{stem}{}", std::env::consts::EXE_SUFFIX));
    #[cfg(unix)]
    let (cc_content, cxx_content, cl_content, cc_ld_content, cxx_ld_content, lld_content): (
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = (
        render_unix_shim(
            &sdk_bin,
            &lyra_exe,
            &profile_path,
            &tool_exe("clang"),
            &compiler_flags,
        )?,
        render_unix_shim(
            &sdk_bin,
            &lyra_exe,
            &profile_path,
            &tool_exe("clang++"),
            &compiler_flags,
        )?,
        render_unix_shim(
            &sdk_bin,
            &lyra_exe,
            &profile_path,
            &tool_exe("clang-cl"),
            &compiler_flags,
        )?,
        if cc_ld_shim.is_some() {
            Some(render_unix_shim(
                &sdk_bin,
                &lyra_exe,
                &profile_path,
                &tool_exe("clang"),
                &driver_linker_flags,
            )?)
        } else {
            None
        },
        if cxx_ld_shim.is_some() {
            Some(render_unix_shim(
                &sdk_bin,
                &lyra_exe,
                &profile_path,
                &tool_exe("clang++"),
                &driver_linker_flags,
            )?)
        } else {
            None
        },
        None,
    );
    #[cfg(windows)]
    let (cc_content, cxx_content, cl_content, cc_ld_content, cxx_ld_content, lld_content): (
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = (
        render_windows_shim(
            &sdk_bin,
            &lyra_exe,
            &profile_path,
            &tool_exe("clang"),
            &compiler_flags,
        )?,
        render_windows_shim(
            &sdk_bin,
            &lyra_exe,
            &profile_path,
            &tool_exe("clang++"),
            &compiler_flags,
        )?,
        render_windows_shim(
            &sdk_bin,
            &lyra_exe,
            &profile_path,
            &tool_exe("clang-cl"),
            &compiler_flags,
        )?,
        None,
        None,
        if lld_link_shim.is_some() {
            Some(render_windows_shim(
                &sdk_bin,
                &lyra_exe,
                &profile_path,
                &lld_link_tool,
                &linker_flags,
            )?)
        } else {
            None
        },
    );

    let ar_tool = if cfg!(windows) && args.full_lto {
        let llvm_lib = tool_exe("llvm-lib");
        if llvm_lib.is_file() {
            llvm_lib
        } else {
            tool_exe("llvm-ar")
        }
    } else {
        tool_exe("llvm-ar")
    };
    let ranlib_tool = tool_exe("llvm-ranlib");
    let strip_tool = tool_exe("llvm-strip");
    let unix_lld_tool = if cfg!(target_os = "macos") {
        tool_exe("ld64.lld")
    } else {
        tool_exe("ld.lld")
    };
    let unix_lld_opt =
        (cfg!(unix) && args.full_lto && unix_lld_tool.is_file()).then_some(unix_lld_tool.as_path());
    let meson_content = meson_path
        .as_ref()
        .map(|_| {
            render_meson_native_file(
                &cc_shim,
                &cxx_shim,
                ar_tool.is_file().then_some(ar_tool.as_path()),
                (cfg!(unix) && ranlib_tool.is_file()).then_some(ranlib_tool.as_path()),
                strip_tool.is_file().then_some(strip_tool.as_path()),
                cfg!(windows).then_some(cl_shim.as_path()),
                lld_link_shim.as_deref(),
                args.full_lto,
                unix_lld_opt,
            )
        })
        .transpose()?;
    #[cfg(unix)]
    let env_content = env_path
        .as_ref()
        .map(|_| {
            render_unix_env_file(
                &sdk_bin,
                &cc_shim,
                &cxx_shim,
                ar_tool.is_file().then_some(ar_tool.as_path()),
                ranlib_tool.is_file().then_some(ranlib_tool.as_path()),
                cc_ld_shim.as_deref(),
                cxx_ld_shim.as_deref(),
                unix_lld_opt,
                args.full_lto,
            )
        })
        .transpose()?;
    #[cfg(windows)]
    let env_content = env_path
        .as_ref()
        .map(|_| {
            let llvm_lib = tool_exe("llvm-lib");
            render_windows_env_file(
                &sdk_bin,
                &cc_shim,
                &cxx_shim,
                &cl_shim,
                lld_link_shim.as_deref(),
                llvm_lib.is_file().then_some(llvm_lib.as_path()),
                args.full_lto,
            )
        })
        .transpose()?;

    // Only create output_dir and write artifacts after every validation & render succeeds.
    fs::create_dir_all(&out_dir)
        .with_context(|| format!("create shim output directory {}", out_dir.display()))?;
    fs::write(&profile_path, &profile_json)
        .with_context(|| format!("write generated shim profile {}", profile_path.display()))?;
    crate::profile::load(&profile_path).context("validate generated shim pass profile")?;

    write_shim_file(&cc_shim, &cc_content)?;
    write_shim_file(&cxx_shim, &cxx_content)?;
    write_shim_file(&cl_shim, &cl_content)?;
    if let (Some(path), Some(content)) = (&cc_ld_shim, &cc_ld_content) {
        write_shim_file(path, content)?;
    }
    if let (Some(path), Some(content)) = (&cxx_ld_shim, &cxx_ld_content) {
        write_shim_file(path, content)?;
    }
    if let (Some(path), Some(content)) = (&lld_link_shim, &lld_content) {
        write_shim_file(path, content)?;
    }
    if let (Some(path), Some(content)) = (&meson_path, &meson_content) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create directory for {}", path.display()))?;
        }
        fs::write(path, content)
            .with_context(|| format!("write Meson native file {}", path.display()))?;
    }
    if let (Some(path), Some(content)) = (&env_path, &env_content) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create directory for {}", path.display()))?;
        }
        fs::write(path, content)
            .with_context(|| format!("write shim environment file {}", path.display()))?;
    }

    let report = ShimReport {
        schema_version: 1,
        output_dir: out_dir.display().to_string(),
        profile: profile_path.display().to_string(),
        seed,
        sdk_bin: sdk_bin.display().to_string(),
        compile_and_link: args.compile_and_link,
        full_lto: args.full_lto,
        full_lto_link: args.full_lto_link,
        shims: ShimPaths {
            cc: cc_shim.display().to_string(),
            cxx: cxx_shim.display().to_string(),
            cl: cl_shim.display().to_string(),
            cc_ld: cc_ld_shim.as_ref().map(|p| p.display().to_string()),
            cxx_ld: cxx_ld_shim.as_ref().map(|p| p.display().to_string()),
            lld_link: lld_link_shim.as_ref().map(|p| p.display().to_string()),
        },
        meson_native_file: meson_path.as_ref().map(|p| p.display().to_string()),
        env_file: env_path.as_ref().map(|p| p.display().to_string()),
    };

    if args.json {
        crate::logging::write_stdout_line(&serde_json::to_string_pretty(&report)?)?;
    } else {
        tracing::info!(
            target: "lyra::shim",
            status = "done",
            output_dir = %report.output_dir,
            profile = %report.profile,
            seed = report.seed,
            lto = if report.full_lto { "full" } else { "off" },
            "generated compiler shims"
        );
        tracing::info!(target: "lyra::shim", cc = %report.shims.cc, cxx = %report.shims.cxx, cl = %report.shims.cl, "compiler wrappers");
        if let Some(cc_ld) = &report.shims.cc_ld {
            tracing::info!(target: "lyra::shim", cc_ld = %cc_ld, "c linker wrapper");
        }
        if let Some(cxx_ld) = &report.shims.cxx_ld {
            tracing::info!(target: "lyra::shim", cxx_ld = %cxx_ld, "c++ linker wrapper");
        }
        if let Some(ld) = &report.shims.lld_link {
            tracing::info!(target: "lyra::shim", ld = %ld, "lld-link wrapper");
        }
        if let Some(meson) = &report.meson_native_file {
            tracing::info!(target: "lyra::shim", meson = %meson, "meson native file");
        }
        if let Some(env_file) = &report.env_file {
            tracing::info!(target: "lyra::shim", env = %env_file, "environment file");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn unix_shim_escapes_spaces_and_single_quotes_without_word_splitting() {
        let rendered = render_unix_shim(
            Path::new("/opt/lyra's sdk/bin"),
            Path::new("/tmp/my lyra/bin/lyra"),
            Path::new("/tmp/out dir/.lyra-shim-profile.json"),
            Path::new("/opt/lyra's sdk/bin/clang"),
            &["--strip-debug", "--compile-and-link"],
        )
        .unwrap();
        assert!(rendered.starts_with("#!/bin/sh\n"));
        assert!(rendered.contains("export LYRA_LLVM_BIN='/opt/lyra'\\''s sdk/bin'\n"));
        assert!(rendered.contains(
            "exec '/tmp/my lyra/bin/lyra' cc --strip-debug --compile-and-link --profile '/tmp/out dir/.lyra-shim-profile.json' -- '/opt/lyra'\\''s sdk/bin/clang' \"$@\"\n"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_shim_rejects_newlines_in_paths() {
        let err = posix_quote(Path::new("/tmp/bad\npath")).unwrap_err();
        assert!(err.to_string().contains("newline"));
    }

    #[test]
    fn windows_shim_uses_disable_delayed_expansion_and_rejects_metachars() {
        let rendered = render_windows_shim(
            Path::new(r"C:\lyra sdk\bin"),
            Path::new(r"C:\lyra bin\lyra.exe"),
            Path::new(r"C:\out dir\.lyra-shim-profile.json"),
            Path::new(r"C:\lyra sdk\bin\clang-cl.exe"),
            &["--compile-and-link"],
        )
        .unwrap();
        assert!(rendered.contains("setlocal DisableDelayedExpansion\r\n"));
        assert!(rendered.contains("set \"LYRA_LLVM_BIN=C:\\lyra sdk\\bin\"\r\n"));
        assert!(rendered.contains("--compile-and-link --profile \"C:\\out dir\\.lyra-shim-profile.json\" -- \"C:\\lyra sdk\\bin\\clang-cl.exe\" %*\r\n"));

        let bad = validate_cmd_path(Path::new(r"C:\bad!dir\lyra.exe")).unwrap_err();
        assert!(bad.to_string().contains("metacharacter"));

        let env_cmd = render_windows_env_file(
            Path::new(r"C:\lyra sdk\bin"),
            Path::new(r"C:\out\lyra-clang.cmd"),
            Path::new(r"C:\out\lyra-clang++.cmd"),
            Path::new(r"C:\out\lyra-clang-cl.cmd"),
            Some(Path::new(r"C:\out\lyra-lld-link.cmd")),
            Some(Path::new(r"C:\lyra sdk\bin\llvm-lib.exe")),
            true,
        )
        .unwrap();
        assert!(env_cmd.contains("set \"CL_SHIM=C:\\out\\lyra-clang-cl.cmd\"\r\n"));
        assert!(env_cmd.contains("set \"LD=C:\\out\\lyra-lld-link.cmd\"\r\n"));
        assert!(env_cmd.contains("set \"AR=C:\\lyra sdk\\bin\\llvm-lib.exe\"\r\n"));
        assert!(env_cmd.contains("set \"CFLAGS=/clang:-flto=full\"\r\n"));
        assert!(env_cmd.contains("set \"LDFLAGS=-flto=full -fuse-ld=lld\"\r\n"));
    }

    #[test]
    fn meson_native_file_escapes_backslashes_and_quotes() {
        let unix_ini = render_meson_native_file(
            Path::new("/tmp/lyra's out/lyra-clang"),
            Path::new("/tmp/lyra's out/lyra-clang++"),
            Some(Path::new("/opt/sdk/bin/llvm-ar")),
            Some(Path::new("/opt/sdk/bin/llvm-ranlib")),
            Some(Path::new("/opt/sdk/bin/llvm-strip")),
            None,
            None,
            true,
            Some(Path::new("/opt/sdk's bin/ld.lld")),
        )
        .unwrap();
        assert!(unix_ini.contains("[binaries]\n"));
        assert!(unix_ini.contains("c = '/tmp/lyra\\'s out/lyra-clang'\n"));
        assert!(unix_ini.contains("cpp = '/tmp/lyra\\'s out/lyra-clang++'\n"));
        assert!(unix_ini.contains("ar = '/opt/sdk/bin/llvm-ar'\n"));
        assert!(unix_ini.contains("ranlib = '/opt/sdk/bin/llvm-ranlib'\n"));
        assert!(unix_ini.contains("strip = '/opt/sdk/bin/llvm-strip'\n"));
        assert!(unix_ini.contains("[built-in options]\n"));
        assert!(unix_ini.contains("c_args = ['-flto=full']\n"));
        assert!(unix_ini.contains(
            "c_link_args = ['-flto=full', '-fuse-ld=lld', '--ld-path=/opt/sdk\\'s bin/ld.lld']\n"
        ));

        let win_ini = render_meson_native_file(
            Path::new(r"C:\out\lyra-clang.cmd"),
            Path::new(r"C:\out\lyra-clang++.cmd"),
            Some(Path::new(r"C:\sdk\bin\llvm-lib.exe")),
            None,
            None,
            Some(Path::new(r"C:\out\lyra-clang-cl.cmd")),
            Some(Path::new(r"C:\out\lyra-lld-link.cmd")),
            true,
            None,
        )
        .unwrap();
        assert!(win_ini.contains("c = 'C:\\\\out\\\\lyra-clang-cl.cmd'\n"));
        assert!(win_ini.contains("cpp = 'C:\\\\out\\\\lyra-clang-cl.cmd'\n"));
        assert!(win_ini.contains("c_ld = 'C:\\\\out\\\\lyra-lld-link.cmd'\n"));
        assert!(win_ini.contains("cpp_ld = 'C:\\\\out\\\\lyra-lld-link.cmd'\n"));
        assert!(win_ini.contains("c_args = ['/clang:-flto=full']\n"));
        assert!(win_ini.contains("cpp_args = ['/clang:-flto=full']\n"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_full_lto_env_file_exports_dedicated_linker_shims_and_flags() {
        let env_sh = render_unix_env_file(
            Path::new("/opt/sdk/bin"),
            Path::new("/tmp/out/lyra-clang"),
            Path::new("/tmp/out/lyra-clang++"),
            Some(Path::new("/opt/sdk/bin/llvm-ar")),
            Some(Path::new("/opt/sdk/bin/llvm-ranlib")),
            Some(Path::new("/tmp/out/lyra-clang-ld")),
            Some(Path::new("/tmp/out/lyra-clang++-ld")),
            Some(Path::new("/opt/sdk's bin/ld64.lld")),
            true,
        )
        .unwrap();
        assert!(env_sh.contains("export CC_LD='/tmp/out/lyra-clang-ld'\n"));
        assert!(env_sh.contains("export CXX_LD='/tmp/out/lyra-clang++-ld'\n"));
        assert!(env_sh.contains("export RANLIB='/opt/sdk/bin/llvm-ranlib'\n"));
        assert!(env_sh.contains("export CFLAGS='-flto=full'\n"));
        assert!(env_sh.contains("export CXXFLAGS='-flto=full'\n"));
        assert!(env_sh.contains(
            "export LDFLAGS=\"-flto=full -fuse-ld=lld \"'--ld-path=/opt/sdk'\\''s bin/ld64.lld'\n"
        ));
    }

    #[test]
    fn full_lto_rejects_compile_and_link_combination() {
        let err = run(&[
            OsString::from("--output-dir"),
            OsString::from("/tmp/unused-shim-out"),
            OsString::from("--full-lto"),
            OsString::from("--compile-and-link"),
        ])
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("--full-lto cannot be combined with --compile-and-link"));
    }
}
