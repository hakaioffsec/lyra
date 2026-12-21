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

    /// Enable `--full-lto-link` validation on link-only invocations through generated shims
    /// (requires an LLD-enabled prepared SDK).
    #[arg(long)]
    full_lto_link: bool,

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
    full_lto_link: bool,
    shims: ShimPaths,
}

#[derive(Debug, Serialize)]
struct ShimPaths {
    cc: String,
    cxx: String,
    cl: String,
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

#[cfg(windows)]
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

#[cfg(windows)]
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
        "@echo off\r\nsetlocal\r\nset \"LYRA_LLVM_BIN={sdk}\"\r\n\"{lyra}\" cc{extra} --profile \"{prof}\" -- \"{tool}\" %*\r\nexit /b %ERRORLEVEL%\r\n"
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

    let resolved_seed = args.passes.resolve_profile(args.seed)?;
    let seed = match resolved_seed {
        Some(seed) => seed,
        None => rand::rng().random::<u64>(),
    };

    let sdk_bin = resolve_validated_sdk_bin(args.full_lto_link)?;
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
    let lld_link_tool = sdk_bin.join(format!("lld-link{}", std::env::consts::EXE_SUFFIX));
    let lld_link_shim = (cfg!(windows) && lld_link_tool.is_file())
        .then(|| out_dir.join(format!("lyra-lld-link{ext}")));

    for path in [&cc_shim, &cxx_shim, &cl_shim]
        .into_iter()
        .chain(lld_link_shim.iter())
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
    if args.full_lto_link {
        compiler_flags.push("--full-lto-link");
    }

    let mut linker_flags: Vec<&str> = vec!["--linker"];
    if args.keep_temps {
        linker_flags.push("--keep-temps");
    }
    if args.full_lto_link {
        linker_flags.push("--full-lto-link");
    }

    let tool_exe = |stem: &str| sdk_bin.join(format!("{stem}{}", std::env::consts::EXE_SUFFIX));
    #[cfg(unix)]
    let (cc_content, cxx_content, cl_content, lld_content): (
        String,
        String,
        String,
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
        None,
    );
    #[cfg(windows)]
    let (cc_content, cxx_content, cl_content, lld_content): (
        String,
        String,
        String,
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

    // Only create output_dir and write artifacts after every validation & render succeeds.
    fs::create_dir_all(&out_dir)
        .with_context(|| format!("create shim output directory {}", out_dir.display()))?;
    fs::write(&profile_path, &profile_json)
        .with_context(|| format!("write generated shim profile {}", profile_path.display()))?;
    crate::profile::load(&profile_path).context("validate generated shim pass profile")?;

    write_shim_file(&cc_shim, &cc_content)?;
    write_shim_file(&cxx_shim, &cxx_content)?;
    write_shim_file(&cl_shim, &cl_content)?;
    if let (Some(path), Some(content)) = (&lld_link_shim, &lld_content) {
        write_shim_file(path, content)?;
    }

    let report = ShimReport {
        schema_version: 1,
        output_dir: out_dir.display().to_string(),
        profile: profile_path.display().to_string(),
        seed,
        sdk_bin: sdk_bin.display().to_string(),
        compile_and_link: args.compile_and_link,
        full_lto_link: args.full_lto_link,
        shims: ShimPaths {
            cc: cc_shim.display().to_string(),
            cxx: cxx_shim.display().to_string(),
            cl: cl_shim.display().to_string(),
            lld_link: lld_link_shim.as_ref().map(|p| p.display().to_string()),
        },
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("[*] Generated Lyra compiler shims in {}", report.output_dir);
        println!("    Profile : {} (seed={})", report.profile, report.seed);
        println!("    CC      : {}", report.shims.cc);
        println!("    CXX     : {}", report.shims.cxx);
        println!("    CL      : {}", report.shims.cl);
        if let Some(ld) = &report.shims.lld_link {
            println!("    LD      : {ld}");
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
}
