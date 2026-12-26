// Copyright (c) 2025 Hakai Offensive Security.
// Licensed under GNU GPL version 3 or later (see LICENSE).
// Generated-output permission: see LICENSE-EXCEPTION.md.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};
use clap::Parser;

use crate::ir::{self, PassOptions};
use crate::workdir::WorkDir;

#[path = "import_link_options.rs"]
mod import_link_options;

#[path = "linker_response.rs"]
mod linker_response;

#[path = "full_lto.rs"]
mod full_lto;

#[path = "whole_program_lto.rs"]
mod whole_program_lto;

#[path = "sdk_receipt.rs"]
mod sdk_receipt;

#[path = "clang_modules.rs"]
mod named_modules;

pub(crate) const LLVM_VERSION: &str = "23.1.6";
pub(crate) const SDK_SCHEMA: u64 = 4;
const PATCH_SHA256: &str = "f583bab89c7b7be3c28b65473bb359798a46a69a7a1f1163392222508f8dbd8f";
const CLANG_PATCH_SHA256: &str = "4b78cb988aaa55ff6d085ef0faae3e427c4666392f835320092684db942d2aa8";

pub(crate) fn parse_sdk_receipt(bytes: &[u8]) -> serde_json::Result<serde_json::Value> {
    sdk_receipt::parse(bytes)
}

pub(crate) fn validate_sdk_receipt(receipt: &serde_json::Value) -> Result<()> {
    validate_receipt(receipt)
}

pub(crate) fn validate_full_lto_receipt(prefix: &Path, receipt: &serde_json::Value) -> Result<()> {
    full_lto::Receipt::validate(prefix, receipt).map(|_| ())
}

pub(crate) fn check_clang_version(program: &Path) -> Result<()> {
    require_clang_version(Command::new(program))
}

pub(crate) fn check_llc_version(program: &Path) -> Result<()> {
    require_version(Command::new(program), "LLVM version ")
}

/// Resolve a compiler program token from `compile_commands.json` (such as
/// `clang`, `clang++`, `clang-cl`, `cc`, `c++`, `gcc`, `g++`, `cl`, or an
/// absolute path to one) to the matching Clang driver inside the prepared
/// schema-4 LLVM 23.1.6 SDK (`LYRA_LLVM_BIN`). Never runs an unqualified
/// external compiler.
pub(crate) fn resolve_inspect_driver_from_command(requested: &OsStr) -> Result<PathBuf> {
    if let Ok(sdk) = Sdk::resolve(requested) {
        return Ok(sdk.driver);
    }
    let raw_name = Path::new(requested)
        .file_name()
        .and_then(OsStr::to_str)
        .context("compiler executable name in compile_commands.json must be UTF-8")?;
    let lower = raw_name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    let mapped = if stem == "clang-cl" || stem == "cl" {
        "clang-cl"
    } else if stem.ends_with("++") {
        "clang++"
    } else if stem == "cc"
        || stem == "gcc"
        || stem == "clang"
        || stem.ends_with("-cc")
        || stem.ends_with("-gcc")
        || stem.ends_with("-clang")
        || stem.starts_with("clang-")
        || stem.starts_with("gcc-")
    {
        "clang"
    } else {
        anyhow::bail!(
            "unsupported compiler {raw_name:?} in compile_commands.json; expected a C/C++ compiler (clang, clang++, clang-cl, cc, c++, gcc, g++, cl)"
        );
    };
    let bin = std::env::var_os("LYRA_LLVM_BIN")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LLVM_SYS_231_PREFIX").map(|p| PathBuf::from(p).join("bin")))
        .context(
            "compile_commands.json driver resolution requires LYRA_LLVM_BIN or LLVM_SYS_231_PREFIX pointing to the prepared LLVM 23.1.6 SDK",
        )?;
    let candidate = if cfg!(windows) {
        bin.join(format!("{mapped}.exe"))
    } else {
        bin.join(mapped)
    };
    let sdk = Sdk::resolve(candidate.as_os_str())?;
    Ok(sdk.driver)
}

/// Emit textual LLVM IR for a single C/C++ translation unit into `dest_ll`
/// without mutating or creating any user compiler/dependency outputs. Used by
/// `lyra inspect -- <clang|clang++|clang-cl> ...`.
pub(crate) fn emit_ir_for_inspect(compiler: &[OsString], dest_ll: &Path) -> Result<PathBuf> {
    emit_ir_for_inspect_in_dir(compiler, dest_ll, None)
}

/// Emit textual LLVM IR for a single C/C++ translation unit into `dest_ll`
/// executing driver planning and `-cc1` in `cwd` (when provided, e.g. from a
/// `compile_commands.json` entry's `directory`) without mutating any user build
/// outputs or process working directory.
pub(crate) fn emit_ir_for_inspect_in_dir(
    compiler: &[OsString],
    dest_ll: &Path,
    cwd: Option<&Path>,
) -> Result<PathBuf> {
    ensure!(
        !compiler.is_empty(),
        "expected a compiler command after `--`"
    );
    let sdk = Sdk::resolve(&compiler[0])?;
    let raw_driver_args = &compiler[1..];
    ensure!(
        !raw_driver_args.iter().any(|arg| {
            matches!(
                arg.to_str(),
                Some("-###" | "--version" | "--help" | "-help" | "/?")
            )
        }),
        "lyra inspect expects a single-TU compile invocation (with -c or /c), not a driver probe"
    );
    // When inspecting from a compile_commands.json directory, resolve relative
    // `@response` paths against that directory so Clang option planning reads
    // the right response file without mutating the process working directory.
    let driver_args: Vec<OsString> = if let Some(dir) = cwd {
        raw_driver_args
            .iter()
            .map(|arg| {
                if let Some(text) = arg.to_str() {
                    if let Some(rsp) = text.strip_prefix('@') {
                        let rsp_path = Path::new(rsp);
                        if !rsp.is_empty() && rsp_path.is_relative() {
                            let joined = dir.join(rsp_path);
                            let mut prefixed = OsString::from("@");
                            prefixed.push(joined.as_os_str());
                            return prefixed;
                        }
                    }
                }
                arg.clone()
            })
            .collect()
    } else {
        raw_driver_args.to_vec()
    };
    let prepared = crate::clang_args::prepare(&sdk.driver, &driver_args, false)?;
    let mut plan_cmd = prepared.command(&sdk.driver, &driver_args, true);
    if let Some(dir) = cwd {
        plan_cmd.current_dir(dir);
    }
    let output = plan_cmd
        .output()
        .context("start pinned Clang driver planning (-###)")?;
    let text = std::str::from_utf8(&output.stderr)
        .context("Clang driver plan is not UTF-8; non-UTF-8 job paths are unsupported")?;
    ensure!(
        output.status.success(),
        "Clang driver planning failed ({}):\n{text}",
        output.status
    );
    let mut plan = Plan::parse(text)?;
    prepared.restore(&mut plan.jobs)?;
    let frontends: Vec<_> = plan
        .jobs
        .iter()
        .filter(|job| job.iter().any(|arg| arg == "-cc1"))
        .collect();
    ensure!(
        plan.jobs.len() == 1 && frontends.len() == 1,
        "lyra inspect supports one C/C++ translation unit at a time (pass -c / clang-cl /c)"
    );
    let job = frontends[0];
    let output_kind = compile_output(job)?;
    ensure!(
        matches!(output_kind, CompileOutput::Object | CompileOutput::FullLto),
        "lyra inspect supports C/C++ object or full-LTO compile jobs (not PCH/PCM/preprocess)"
    );
    ensure!(
        fs::canonicalize(&job[0]).context("resolve planned Clang frontend")?
            == fs::canonicalize(&sdk.driver)?,
        "driver selected a frontend outside the prepared LLVM SDK"
    );
    let raw_source = PathBuf::from(job.last().context("missing Clang source input")?);
    ensure!(
        raw_source != Path::new("-") && !raw_source.as_os_str().is_empty(),
        "stdin sources are unsupported; pass an explicit source file path"
    );
    let resolved_source = if let Some(dir) = cwd {
        if raw_source.is_relative() {
            dir.join(&raw_source)
        } else {
            raw_source.clone()
        }
    } else {
        raw_source.clone()
    };
    ensure!(
        fs::metadata(&resolved_source)
            .with_context(|| format!("inspect source {}", resolved_source.display()))?
            .is_file(),
        "source input must be a regular file"
    );

    let mut frontend = Command::new(&job[0]);
    if let Some(dir) = cwd {
        frontend.current_dir(dir);
    }
    for (arg, value) in frontend_options(job) {
        match arg {
            "-emit-obj" | "-emit-llvm-bc" => {
                frontend.arg("-emit-llvm");
            }
            "-o" => {
                frontend.arg("-o").arg(dest_ll);
            }
            // Strip side-output and stdout-chatter flags so `lyra inspect` stays
            // strictly read-only and never corrupts `--json` output (e.g. CMake
            // Ninja `/showIncludes` on Windows `clang-cl`).
            "-dependency-file"
            | "-MT"
            | "-MQ"
            | "-sys-header-deps"
            | "-serialize-diagnostic-file"
            | "-header-include-file"
            | "--show-includes"
            | "-show-includes"
            | "-H" => {}
            other => {
                frontend.arg(other);
                if let Some(value) = value {
                    frontend.arg(value);
                }
            }
        }
    }
    frontend.arg(&raw_source);
    let fe_out = frontend
        .output()
        .context("start Clang LLVM frontend (inspect)")?;
    if !fe_out.status.success() {
        let stderr = String::from_utf8_lossy(&fe_out.stderr);
        anyhow::bail!(
            "Clang LLVM frontend (inspect) failed ({}):\n{}",
            fe_out.status,
            stderr.trim()
        );
    }
    ensure!(
        dest_ll.is_file(),
        "Clang frontend did not emit textual IR for inspection"
    );
    Ok(resolved_source)
}

#[derive(Debug, Parser)]
#[command(
    name = "lyra cc",
    about = "Transform a single Clang C/C++ object compilation; pass probes and linking through"
)]
struct CcArgs {
    #[command(flatten)]
    passes: PassOptions,
    /// Reproducible transformation seed.
    #[arg(long)]
    seed: Option<u64>,
    /// Retain private original/transformed LLVM IR and backend output.
    #[arg(long)]
    keep_temps: bool,
    /// Explicitly discard debug metadata (otherwise preserve requested debug info).
    #[arg(long)]
    strip_debug: bool,
    /// Run a direct MSVC-style link.exe/lld-link launcher (no IR compilation).
    #[arg(long)]
    linker: bool,
    /// Validate the selected prepared LLD for a link-only job; does not enable LTO.
    /// Required for qualified full-LTO archive/manual links whose inputs are hidden.
    #[arg(long)]
    full_lto_link: bool,
    /// Opt-in support for single-command C/C++ compile-and-link invocations
    /// (1..=N object frontends followed by one linker job). Off by default so
    /// accidental multi-job commands remain fail-closed.
    #[arg(long)]
    compile_and_link: bool,
    /// Post-optimization whole-program merged-bitcode obfuscation: merges
    /// multi-TU LLVM bitcode, internalizes non-exported symbols on executables,
    /// runs LLVM `opt` *before* Lyra's passes (eliminating post-pass LTO
    /// erosion and unlocking cross-TU merging/indirection), lowers once via
    /// patched `llc`, and links natively.
    #[arg(long)]
    whole_program_lto: bool,
    /// Compiler (or MSVC linker with --linker), followed by its arguments.
    #[arg(last = true, required = true, num_args = 1.., value_name = "PROGRAM ARG...")]
    compiler: Vec<OsString>,
}

pub(crate) fn run(raw: &[OsString]) -> Result<()> {
    let mut args = match CcArgs::try_parse_from(
        std::iter::once(OsString::from("lyra cc")).chain(raw.iter().cloned()),
    ) {
        Ok(args) => args,
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayHelp => {
            error.print()?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    args.seed = args.passes.resolve_profile(args.seed)?;
    ensure!(
        !(args.whole_program_lto && args.full_lto_link),
        "--whole-program-lto cannot be combined with --full-lto-link"
    );
    ensure!(
        !(args.whole_program_lto && args.linker),
        "--whole-program-lto requires the Clang driver, not --linker"
    );
    if args.linker {
        return direct_msvc_link(&args);
    }
    let sdk = Sdk::resolve(&args.compiler[0])?;
    let driver_args = &args.compiler[1..];
    let prepared = crate::clang_args::prepare(&sdk.driver, driver_args, args.keep_temps)?;
    // Driver probes must remain probes, even if they describe a compile action.
    if driver_args.iter().any(|arg| {
        matches!(
            arg.to_str(),
            Some("-###" | "--version" | "--help" | "-help" | "/?")
        )
    }) {
        return execute(
            &mut prepared.command(
                &sdk.driver,
                driver_args,
                prepared.diagnostic_output().is_some(),
            ),
            "Clang probe",
        );
    }
    let output = prepared
        .command(&sdk.driver, driver_args, true)
        .output()
        .context("start pinned Clang driver planning (-###)")?;
    let text = std::str::from_utf8(&output.stderr)
        .context("Clang driver plan is not UTF-8; non-UTF-8 job paths are unsupported")?;
    ensure!(
        output.status.success(),
        "Clang driver planning failed ({}):\n{text}",
        output.status
    );
    let mut plan = Plan::parse(text)?;
    prepared.restore(&mut plan.jobs)?;
    if let Some(diagnostics) = prepared.diagnostic_output() {
        args.passes.protect_profile(diagnostics)?;
    }
    for job in &plan.jobs {
        protect_job_outputs(&args.passes, job)?;
    }
    let frontends: Vec<_> = plan
        .jobs
        .iter()
        .filter(|job| job.iter().any(|arg| arg == "-cc1"))
        .collect();
    for job in &frontends {
        protect_frontend_diagnostics(job, prepared.diagnostic_output())?;
    }
    if frontends.is_empty() {
        if plan.jobs.is_empty() {
            return execute(
                &mut prepared.command(
                    &sdk.driver,
                    driver_args,
                    prepared.diagnostic_output().is_some(),
                ),
                "Clang probe",
            );
        }
        ensure!(plan.jobs.len() == 1 && is_linker(&plan.jobs[0][0]),
            "unsupported Clang action: expected one C/C++ frontend or a link-only job (assembly/offloading is unsupported)");
        if args.whole_program_lto {
            return run_whole_program_link(&sdk, &args, driver_args, &plan);
        }
        return link(
            &sdk,
            driver_args,
            &plan,
            args.passes.import_obfuscate,
            args.full_lto_link,
        );
    }
    if frontends.len() == plan.jobs.len()
        && frontends.iter().all(|job| {
            job.iter()
                .any(|arg| matches!(arg.as_str(), "-E" | "-Eonly" | "-fsyntax-only"))
        })
    {
        return execute(
            Command::new(&sdk.driver).args(driver_args),
            "Clang preprocessing/dependency/syntax check",
        );
    }
    ensure!(
        !args.full_lto_link,
        "--full-lto-link is a link-only guard, not a compilation option"
    );
    if (args.compile_and_link || args.whole_program_lto)
        && plan.jobs.len() >= 2
        && frontends.len() == plan.jobs.len() - 1
        && plan.jobs.last().is_some_and(|job| is_linker(&job[0]))
    {
        if args.whole_program_lto {
            return run_whole_program_compile_and_link(&sdk, &args, &plan);
        }
        return run_compile_and_link(&sdk, &args, &plan, text);
    }
    ensure!(
        !args.whole_program_lto,
        "--whole-program-lto applies to multi-TU compile-and-link or bitcode link invocations, not single-TU -c compilation"
    );
    ensure!(plan.jobs.len() == 1 && frontends.len() == 1,
        "unsupported multi-job compilation: compile one C/C++ translation unit with -c (clang-cl: /c), then link separately through the original driver (or pass --compile-and-link / --whole-program-lto for compile+link workflows)");
    let job = frontends[0];
    let output_kind = compile_output(job)?;
    let pch_output = output_kind == CompileOutput::Pch;
    let module_output = output_kind == CompileOutput::Module;
    if output_kind == CompileOutput::FullLto {
        full_lto::Receipt::validate(&sdk.prefix, &sdk.receipt)?;
    }
    let modules = named_modules::Inputs::from_job(job)?;
    ensure!(
        fs::canonicalize(&job[0]).context("resolve planned Clang frontend")?
            == fs::canonicalize(&sdk.driver)?,
        "driver selected a frontend outside the prepared LLVM SDK"
    );
    let pch = pch_input(job)?;
    modules.validate_context(job, &output_kind, pch)?;
    let backend = if pch_output {
        ensure!(pch.is_none(), "chained PCH generation is unsupported");
        validate_pch_job(job)?;
        None
    } else if module_output {
        frontend_target(job, false)?;
        validate_frontend_options(job)?;
        None
    } else {
        let backend = Backend::from_job(job)?;
        if args.passes.import_obfuscate {
            require_import_pic(&backend)?;
        }
        Some(backend)
    };
    if let Some(pch) = pch {
        ensure!(
            fs::metadata(pch)
                .with_context(|| format!("inspect PCH input {}", pch.display()))?
                .is_file(),
            "PCH input must be a regular file"
        );
    }
    emit_driver_diagnostics(text);
    let output_path = PathBuf::from(required_value(job, "-o")?);
    let source = PathBuf::from(job.last().context("missing Clang source input")?);
    ensure!(
        source != Path::new("-") && output_path != Path::new("-"),
        "stdin sources and stdout output are unsupported; use explicit source/output paths"
    );
    ensure!(
        !source.as_os_str().is_empty() && !output_path.as_os_str().is_empty(),
        "empty source/output path"
    );
    ensure!(
        fs::metadata(&source)
            .with_context(|| format!("inspect source {}", source.display()))?
            .is_file(),
        "source input must be a regular file, not stdin, a device or a pipe"
    );
    ensure!(
        !output_path.exists() || fs::metadata(&output_path)?.is_file(),
        "compiler output must be a regular file path, not stdout, a device or a directory"
    );
    reject_compile_aliases(&source, pch, &output_path)?;
    modules.reject_aliases(&output_path)?;
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let work = WorkDir::create(parent, args.keep_temps)?;
    // Creating a parent can make new/../source resolve to the input.
    reject_compile_aliases(&source, pch, &output_path)?;
    modules.reject_aliases(&output_path)?;
    args.passes.protect_profile(&output_path)?;
    for flag in ["-dependency-file", "-serialize-diagnostic-file"] {
        if let Some(side_output) = value(job, flag) {
            let side_output = Path::new(side_output);
            reject_compile_aliases(&source, pch, side_output)?;
            modules.reject_aliases(side_output)?;
            args.passes.protect_profile(side_output)?;
            ensure!(destination_identity(&output_path)? != destination_identity(side_output)?,
                "{flag} aliases the primary output; refusing to overwrite it before successful compilation");
            if output_path.exists() {
                ir::reject_alias(&output_path, side_output)?;
            }
        }
    }
    if let (Some(dependency), Some(diagnostics)) = (
        value(job, "-dependency-file"),
        value(job, "-serialize-diagnostic-file"),
    ) {
        let dependency = Path::new(dependency);
        let diagnostics = Path::new(diagnostics);
        ensure!(
            destination_identity(dependency)? != destination_identity(diagnostics)?,
            "dependency and diagnostic outputs alias one another"
        );
        if dependency.exists() {
            ir::reject_alias(dependency, diagnostics)
                .context("dependency and diagnostic outputs alias one another")?;
        }
    }
    modules.validate_files(
        &sdk.driver,
        (required_value(job, "-x")? == "pcm").then_some(source.as_path()),
    )?;
    let original = work.path().join(if pch_output {
        "output.pch"
    } else if module_output {
        "output.pcm"
    } else {
        "original.ll"
    });
    if backend.is_some() {
        if let Some(seed) = args.seed {
            std::env::set_var("LYRA_SEED", seed.to_string());
        }
    }
    let mut frontend = Command::new(&job[0]);
    for (arg, value) in frontend_options(job) {
        match arg {
            "-emit-obj" | "-emit-llvm-bc" => {
                frontend.arg("-emit-llvm");
            }
            "-o" => {
                frontend.arg("-o").arg(&original);
            }
            other => {
                frontend.arg(other);
                if let Some(value) = value {
                    frontend.arg(value);
                }
            }
        }
    }
    frontend.arg(&source);
    execute(
        &mut frontend,
        if pch_output {
            "Clang PCH frontend"
        } else if module_output {
            "Clang named-module frontend"
        } else {
            "Clang LLVM frontend"
        },
    )?;
    let Some(backend) = backend else {
        if module_output {
            ensure!(original.is_file(), "Clang did not produce a PCM file");
            modules.inspect(&sdk.driver, &original, None)?;
            fs::rename(&original, &output_path)
                .with_context(|| format!("atomically publish PCM {}", output_path.display()))?;
            tracing::info!(
                target: "lyra::cc",
                "created compiler pcm; llvm passes apply to consuming object jobs"
            );
        } else {
            ensure!(original.is_file(), "Clang did not produce a PCH file");
            fs::rename(&original, &output_path)
                .with_context(|| format!("atomically publish PCH {}", output_path.display()))?;
            tracing::info!(
                target: "lyra::cc",
                "created compiler pch; llvm passes apply to consuming object jobs"
            );
        }
        return Ok(());
    };
    if output_kind == CompileOutput::FullLto {
        let bitcode = work.path().join("output.o");
        ir::process_file_bitcode(&original, &bitcode, &args.passes, args.strip_debug)
            .context("transform Clang full-LTO IR")?;
        fs::rename(&bitcode, &output_path)
            .with_context(|| format!("atomically publish bitcode {}", output_path.display()))?;
        tracing::info!(
            target: "lyra::cc",
            "emitted full-lto bitcode; link with --full-lto-link and the qualified prepared lld"
        );
        return Ok(());
    }
    let transformed = work.path().join("transformed.ll");
    let object = work.path().join("output.o");
    ir::process_file(&original, &transformed, &args.passes, args.strip_debug)
        .context("transform Clang LLVM IR")?;
    execute(
        Command::new(&sdk.llc)
            .args(&backend.args)
            .arg(&transformed)
            .arg("-o")
            .arg(&object),
        "patched LLVM llc",
    )?;
    ensure!(
        object.is_file(),
        "patched llc did not produce an object file"
    );
    fs::rename(&object, &output_path)
        .with_context(|| format!("atomically publish object {}", output_path.display()))?;
    Ok(())
}

fn link_job_output_path(args: &[String]) -> Option<PathBuf> {
    let mut out = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "-o" {
            if let Some(val) = iter.next() {
                out = Some(PathBuf::from(val));
            }
        } else if let Some((key, val)) = arg.split_once(':') {
            if key.eq_ignore_ascii_case("/out") || key.eq_ignore_ascii_case("-out") {
                out = Some(PathBuf::from(val));
            }
        }
    }
    out
}

fn should_stage_link_output(link_args: &[String], msvc_linker: bool) -> bool {
    if !msvc_linker {
        return true;
    }
    !link_args.iter().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower == "/dll"
            || lower == "-dll"
            || lower.starts_with("/implib:")
            || lower.starts_with("-implib:")
            || lower.starts_with("/pdb:")
            || lower.starts_with("-pdb:")
    })
}

fn rewrite_compile_and_link_args(
    link_args: &[String],
    replacements: &[(String, PathBuf)],
    staged_output: Option<&Path>,
) -> Result<Vec<String>> {
    let mut matched = vec![false; replacements.len()];
    let mut rewritten = Vec::with_capacity(link_args.len() + 2);
    let mut i = 0;
    while i < link_args.len() {
        let arg = &link_args[i];
        if arg == "-o" && i + 1 < link_args.len() {
            rewritten.push(arg.clone());
            if let Some(staged) = staged_output {
                rewritten.push(staged.to_string_lossy().into_owned());
            } else {
                rewritten.push(link_args[i + 1].clone());
            }
            i += 2;
            continue;
        }
        if let Some((key, _)) = arg.split_once(':') {
            if (key.eq_ignore_ascii_case("/out") || key.eq_ignore_ascii_case("-out"))
                && staged_output.is_some()
            {
                rewritten.push(format!("{key}:{}", staged_output.unwrap().display()));
                i += 1;
                continue;
            }
        }
        if let Some((idx, (_, staged_obj))) = replacements
            .iter()
            .enumerate()
            .find(|(_, (planned, _))| planned == arg)
        {
            matched[idx] = true;
            rewritten.push(staged_obj.to_string_lossy().into_owned());
        } else {
            rewritten.push(arg.clone());
        }
        i += 1;
    }
    for (idx, hit) in matched.iter().enumerate() {
        ensure!(
            *hit,
            "planned temporary object {} was not referenced by the linker job; refusing partial substitution",
            replacements[idx].0
        );
    }
    Ok(rewritten)
}

fn run_compile_and_link(sdk: &Sdk, args: &CcArgs, plan: &Plan, driver_text: &str) -> Result<()> {
    let frontend_jobs = &plan.jobs[..plan.jobs.len() - 1];
    let link_job = plan.jobs.last().context("missing linker job")?;
    ensure!(
        frontend_jobs
            .iter()
            .all(|job| job.iter().any(|a| a == "-cc1")),
        "unsupported multi-job compilation: every pre-link job must be a C/C++ frontend"
    );
    ensure!(
        !full_lto::link_requested(&link_job[1..])?,
        "--compile-and-link does not support full-LTO linking; compile with -flto=full -c and link with --full-lto-link"
    );
    let final_output = link_job_output_path(&link_job[1..])
        .context("cannot determine final output path for --compile-and-link")?;
    ensure!(
        final_output != Path::new("-") && !final_output.as_os_str().is_empty(),
        "stdout or empty output paths are unsupported for --compile-and-link"
    );
    ensure!(
        !final_output.exists() || fs::metadata(&final_output)?.is_file(),
        "linker output must be a regular file path, not stdout, a device or a directory"
    );
    args.passes.protect_profile(&final_output)?;

    if args.passes.import_obfuscate {
        let target = plan
            .target
            .as_deref()
            .context("cannot identify link target for --import-obfuscate")?;
        validate_import_link_options(target, &link_job[1..])?;
        if target.contains("windows") {
            validate_msvc_link_environment()?;
        }
    }

    let sdk_driver_canon = fs::canonicalize(&sdk.driver)?;
    struct ValidatedTu<'a> {
        job: &'a [String],
        backend: Backend,
        source: PathBuf,
        planned_obj: String,
        pch: Option<&'a Path>,
        modules: named_modules::Inputs<'a>,
    }
    let mut tus = Vec::with_capacity(frontend_jobs.len());
    for job in frontend_jobs {
        let output_kind = compile_output(job)?;
        ensure!(
            output_kind == CompileOutput::Object,
            "--compile-and-link only supports object compilation frontends (PCH/module/full-LTO jobs require separate -c)"
        );
        ensure!(
            fs::canonicalize(&job[0]).context("resolve planned Clang frontend")?
                == sdk_driver_canon,
            "driver selected a frontend outside the prepared LLVM SDK"
        );
        let modules = named_modules::Inputs::from_job(job)?;
        let pch = pch_input(job)?;
        modules.validate_context(job, &output_kind, pch)?;
        let backend = Backend::from_job(job)?;
        if args.passes.import_obfuscate {
            require_import_pic(&backend)?;
        }
        if let Some(pch) = pch {
            ensure!(
                fs::metadata(pch)
                    .with_context(|| format!("inspect PCH input {}", pch.display()))?
                    .is_file(),
                "PCH input must be a regular file"
            );
        }
        let planned_obj = required_value(job, "-o")?.to_owned();
        let source = PathBuf::from(job.last().context("missing Clang source input")?);
        ensure!(
            source != Path::new("-") && !source.as_os_str().is_empty(),
            "stdin or empty source paths are unsupported"
        );
        ensure!(
            fs::metadata(&source)
                .with_context(|| format!("inspect source {}", source.display()))?
                .is_file(),
            "source input must be a regular file, not stdin, a device or a pipe"
        );
        reject_compile_aliases(&source, pch, &final_output)?;
        modules.reject_aliases(&final_output)?;
        for flag in ["-dependency-file", "-serialize-diagnostic-file"] {
            if let Some(side_output) = value(job, flag) {
                let side_output = Path::new(side_output);
                reject_compile_aliases(&source, pch, side_output)?;
                modules.reject_aliases(side_output)?;
                args.passes.protect_profile(side_output)?;
                ensure!(
                    destination_identity(&final_output)? != destination_identity(side_output)?,
                    "{flag} aliases the primary output"
                );
            }
        }
        modules.validate_files(
            &sdk.driver,
            (required_value(job, "-x")? == "pcm").then_some(source.as_path()),
        )?;
        tus.push(ValidatedTu {
            job,
            backend,
            source,
            planned_obj,
            pch,
            modules,
        });
    }

    emit_driver_diagnostics(driver_text);

    let parent = final_output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let work = WorkDir::create(parent, args.keep_temps)?;
    for tu in &tus {
        reject_compile_aliases(&tu.source, tu.pch, &final_output)?;
        tu.modules.reject_aliases(&final_output)?;
    }
    args.passes.protect_profile(&final_output)?;

    if let Some(seed) = args.seed {
        std::env::set_var("LYRA_SEED", seed.to_string());
    }

    let mut replacements: Vec<(String, PathBuf)> = Vec::with_capacity(tus.len());
    for (idx, tu) in tus.iter().enumerate() {
        let tu_dir = work.path().join(format!("tu-{idx}"));
        fs::create_dir_all(&tu_dir).context("creating compile-and-link TU staging dir")?;
        let original = tu_dir.join("original.ll");
        let transformed = tu_dir.join("transformed.ll");
        let ext = if tu.planned_obj.ends_with(".obj") {
            "obj"
        } else {
            "o"
        };
        let object = tu_dir.join(format!("output.{ext}"));

        let mut frontend = Command::new(&tu.job[0]);
        for (arg, val) in frontend_options(tu.job) {
            match arg {
                "-emit-obj" | "-emit-llvm-bc" => {
                    frontend.arg("-emit-llvm");
                }
                "-o" => {
                    frontend.arg("-o").arg(&original);
                }
                other => {
                    frontend.arg(other);
                    if let Some(val) = val {
                        frontend.arg(val);
                    }
                }
            }
        }
        frontend.arg(&tu.source);
        execute(&mut frontend, "Clang LLVM frontend")?;
        ir::process_file(&original, &transformed, &args.passes, args.strip_debug)
            .context("transform Clang LLVM IR")?;
        execute(
            Command::new(&sdk.llc)
                .args(&tu.backend.args)
                .arg(&transformed)
                .arg("-o")
                .arg(&object),
            "patched LLVM llc",
        )?;
        ensure!(
            object.is_file(),
            "patched llc did not produce an object file"
        );
        replacements.push((tu.planned_obj.clone(), object));
    }

    let linker_stem = Path::new(&link_job[0])
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or("");
    let is_msvc_linker =
        linker_stem.eq_ignore_ascii_case("link") || linker_stem.eq_ignore_ascii_case("lld-link");
    let stage_out = should_stage_link_output(&link_job[1..], is_msvc_linker);
    let staged_out = stage_out.then(|| {
        let ext = final_output
            .extension()
            .and_then(OsStr::to_str)
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        work.path().join(format!("linked{ext}"))
    });

    let mut rewritten =
        rewrite_compile_and_link_args(&link_job[1..], &replacements, staged_out.as_deref())?;
    if args.passes.import_obfuscate {
        let target = plan.target.as_deref().unwrap_or("");
        if target.contains("windows") {
            if is_msvc_linker {
                if !rewritten.iter().any(|arg| {
                    arg.rsplit(['/', '\\'])
                        .next()
                        .is_some_and(|n| n.eq_ignore_ascii_case("kernel32.lib"))
                }) {
                    rewritten.push("kernel32.lib".to_owned());
                }
            } else if !rewritten.iter().any(|a| a == "-lkernel32") {
                rewritten.push("-lkernel32".to_owned());
            }
        } else if target.contains("apple") || target.contains("darwin") {
            if !rewritten.iter().any(|a| a == "-lSystem") {
                rewritten.push("-lSystem".to_owned());
            }
        } else if target.contains("linux") {
            if !rewritten.iter().any(|a| a == "-ldl") {
                rewritten.push("-ldl".to_owned());
            }
        } else {
            bail!("unsupported import-loader link target: {target}");
        }
    }

    if is_msvc_linker {
        let rsp = work.path().join("link.rsp");
        linker_response::write_response_file(&rsp, &rewritten, true)?;
        execute(
            Command::new(&link_job[0]).arg(format!("@{}", rsp.display())),
            "Clang compile-and-link",
        )?;
    } else {
        execute(
            Command::new(&link_job[0]).args(&rewritten),
            "Clang compile-and-link",
        )?;
    }

    if let Some(staged) = staged_out {
        ensure!(
            staged.is_file(),
            "linker did not produce staged output {}",
            staged.display()
        );
        fs::rename(&staged, &final_output).with_context(|| {
            format!(
                "atomically publish linked output {}",
                final_output.display()
            )
        })?;
    }
    Ok(())
}

fn run_whole_program_compile_and_link(sdk: &Sdk, args: &CcArgs, plan: &Plan) -> Result<()> {
    ensure!(
        sdk.opt.is_file(),
        "prepared LLVM SDK is missing opt ({})",
        sdk.opt.display()
    );
    ensure!(
        sdk.llvm_nm.is_file(),
        "prepared LLVM SDK is missing llvm-nm ({})",
        sdk.llvm_nm.display()
    );
    let frontend_jobs = &plan.jobs[..plan.jobs.len() - 1];
    let link_job = plan.jobs.last().context("missing linker job")?;
    ensure!(
        frontend_jobs
            .iter()
            .all(|job| job.iter().any(|a| a == "-cc1")),
        "unsupported multi-job compilation: every pre-link job must be a C/C++ frontend"
    );
    let final_output = link_job_output_path(&link_job[1..])
        .context("cannot determine final output path for --whole-program-lto")?;
    ensure!(
        final_output != Path::new("-") && !final_output.as_os_str().is_empty(),
        "stdout or empty output paths are unsupported for --whole-program-lto"
    );
    ensure!(
        !final_output.exists() || fs::metadata(&final_output)?.is_file(),
        "linker output must be a regular file path, not stdout, a device or a directory"
    );
    args.passes.protect_profile(&final_output)?;
    if args.passes.import_obfuscate {
        let target = plan
            .target
            .as_deref()
            .context("Clang driver did not report a target for import linking")?;
        validate_import_link_options(target, &link_job[1..])?;
        if target.contains("windows-msvc") {
            validate_msvc_link_environment()?;
        }
    }

    let sdk_driver_canon = fs::canonicalize(&sdk.driver)?;
    struct TuSpec<'a> {
        job: &'a [String],
        source: PathBuf,
        planned_obj: String,
        backend: Backend,
        pch: Option<&'a Path>,
        modules: named_modules::Inputs<'a>,
    }
    let mut tus = Vec::with_capacity(frontend_jobs.len());
    for job in frontend_jobs {
        let output_kind = compile_output(job)?;
        ensure!(
            matches!(output_kind, CompileOutput::Object | CompileOutput::FullLto),
            "--whole-program-lto only supports object/full-LTO compilation frontends"
        );
        ensure!(
            fs::canonicalize(&job[0]).context("resolve planned Clang frontend")?
                == sdk_driver_canon,
            "driver selected a frontend outside the prepared LLVM SDK"
        );
        let modules = named_modules::Inputs::from_job(job)?;
        let pch = pch_input(job)?;
        modules.validate_context(job, &output_kind, pch)?;
        let backend = Backend::from_job(job)?;
        let planned_obj = required_value(job, "-o")?.to_owned();
        let source = PathBuf::from(job.last().context("missing Clang source input")?);
        ensure!(
            source != Path::new("-") && source.is_file(),
            "source input must be a regular file, not stdin, a device or a pipe"
        );
        reject_compile_aliases(&source, pch, &final_output)?;
        modules.reject_aliases(&final_output)?;
        if args.passes.import_obfuscate {
            require_import_pic(&backend)?;
        }
        tus.push(TuSpec {
            job,
            source,
            planned_obj,
            backend,
            pch,
            modules,
        });
    }

    let base_backend = &tus[0].backend;
    for tu in &tus[1..] {
        ensure!(
            tu.backend.triple == base_backend.triple
                && tu.backend.relocation == base_backend.relocation,
            "--whole-program-lto requires all merged translation units to share target triple ({} vs {}) and relocation model ({} vs {})",
            base_backend.triple,
            tu.backend.triple,
            base_backend.relocation,
            tu.backend.relocation,
        );
    }

    let parent = final_output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let work = WorkDir::create(parent, args.keep_temps)?;
    if let Some(seed) = args.seed {
        std::env::set_var("LYRA_SEED", seed.to_string());
    }

    let mut bitcode_paths = Vec::with_capacity(tus.len());
    let mut consumed_inputs = Vec::with_capacity(tus.len());
    let mut planned_set = std::collections::HashSet::with_capacity(tus.len());
    for (idx, tu) in tus.iter().enumerate() {
        let tu_dir = work.path().join(format!("tu-{idx}"));
        fs::create_dir_all(&tu_dir).context("creating whole-program TU staging dir")?;
        let bc_out = tu_dir.join("unit.bc");
        let mut frontend = Command::new(&tu.job[0]);
        for (arg, val) in frontend_options(tu.job) {
            match arg {
                "-emit-obj" | "-emit-llvm" | "-emit-llvm-bc" => {
                    frontend.arg("-emit-llvm-bc");
                }
                "-o" => {
                    frontend.arg("-o").arg(&bc_out);
                }
                other => {
                    frontend.arg(other);
                    if let Some(val) = val {
                        frontend.arg(val);
                    }
                }
            }
        }
        let _ = (&tu.pch, &tu.modules);
        frontend.arg(&tu.source);
        execute(&mut frontend, "Clang whole-program bitcode frontend")?;
        ensure!(
            bc_out.is_file(),
            "Clang frontend produced no bitcode output for {}",
            tu.source.display()
        );
        bitcode_paths.push(bc_out);
        planned_set.insert(tu.planned_obj.clone());
        consumed_inputs.push(tu.planned_obj.clone());
    }

    let (extra_bc, native_inputs) =
        whole_program_lto::partition_link_inputs(&link_job[1..], &planned_set);
    for bc in extra_bc {
        consumed_inputs.push(bc.to_string_lossy().into_owned());
        bitcode_paths.push(bc);
    }

    let mut preserve =
        whole_program_lto::collect_external_native_undefs(&sdk.llvm_nm, &native_inputs)?;
    for entry in whole_program_lto::extract_entry_symbols(&link_job[1..]) {
        preserve.insert(entry);
    }
    let internalize = !whole_program_lto::link_preserves_default_exports(&link_job[1..]);

    let merged_ll = work.path().join("whole_program.merged.ll");
    let post_opt_ll = work.path().join("whole_program.post_opt.ll");
    let transformed_ll = work.path().join("whole_program.transformed.ll");
    let ext = if tus[0].planned_obj.ends_with(".obj") {
        "obj"
    } else {
        "o"
    };
    let whole_obj = work.path().join(format!("whole_program.{ext}"));

    let summary = whole_program_lto::merge_bitcode_modules(
        &bitcode_paths,
        &merged_ll,
        &preserve,
        internalize,
    )?;
    tracing::info!(
        target: "lyra::cc",
        "whole-program-lto: merged {} module(s) triple={} internalized_fns={} internalized_globals={} protected_annotated={}",
        summary.merged_modules,
        summary.target_triple,
        summary.internalized_functions,
        summary.internalized_globals,
        summary.protected_annotated_functions
    );

    let opt_flag = base_backend
        .args
        .get(3)
        .map(String::as_str)
        .unwrap_or("-O2");
    whole_program_lto::run_post_opt_obfuscate_and_lower(
        &sdk.opt,
        &sdk.llc,
        &merged_ll,
        &post_opt_ll,
        &transformed_ll,
        &whole_obj,
        opt_flag,
        &base_backend.args,
        &args.passes,
        args.strip_debug,
    )?;

    finish_whole_program_link(
        link_job,
        plan,
        args,
        &work,
        &final_output,
        &consumed_inputs,
        &whole_obj,
    )
}

fn run_whole_program_link(
    sdk: &Sdk,
    args: &CcArgs,
    driver_args: &[OsString],
    plan: &Plan,
) -> Result<()> {
    ensure!(
        sdk.opt.is_file(),
        "prepared LLVM SDK is missing opt ({})",
        sdk.opt.display()
    );
    ensure!(
        sdk.llvm_nm.is_file(),
        "prepared LLVM SDK is missing llvm-nm ({})",
        sdk.llvm_nm.display()
    );
    let link_job = &plan.jobs[0];
    let final_output = link_job_output_path(&link_job[1..])
        .context("cannot determine final output path for --whole-program-lto link")?;
    ensure!(
        final_output != Path::new("-") && !final_output.as_os_str().is_empty(),
        "stdout or empty output paths are unsupported for --whole-program-lto"
    );
    ensure!(
        !final_output.exists() || fs::metadata(&final_output)?.is_file(),
        "linker output must be a regular file path, not stdout, a device or a directory"
    );
    args.passes.protect_profile(&final_output)?;
    if args.passes.import_obfuscate {
        let target = plan
            .target
            .as_deref()
            .context("Clang driver did not report a target for import linking")?;
        validate_import_link_options(target, &link_job[1..])?;
        if target.contains("windows-msvc") {
            validate_msvc_link_environment()?;
        }
    }

    let empty_planned = std::collections::HashSet::new();
    let (bitcode_paths, native_inputs) =
        whole_program_lto::partition_link_inputs(&link_job[1..], &empty_planned);
    ensure!(
        !bitcode_paths.is_empty(),
        "--whole-program-lto link job found no LLVM bitcode inputs (.o/.obj/.bc); compile translation units with -flto=full -c or pass C/C++ sources directly"
    );
    for bc in &bitcode_paths {
        reject_compile_aliases(bc, None, &final_output)?;
    }

    let consumed_inputs: Vec<String> = bitcode_paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let mut preserve =
        whole_program_lto::collect_external_native_undefs(&sdk.llvm_nm, &native_inputs)?;
    for entry in whole_program_lto::extract_entry_symbols(&link_job[1..]) {
        preserve.insert(entry);
    }
    let internalize = !whole_program_lto::link_preserves_default_exports(&link_job[1..]);

    let parent = final_output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let work = WorkDir::create(parent, args.keep_temps)?;
    if let Some(seed) = args.seed {
        std::env::set_var("LYRA_SEED", seed.to_string());
    }

    let merged_ll = work.path().join("whole_program.merged.ll");
    let post_opt_ll = work.path().join("whole_program.post_opt.ll");
    let transformed_ll = work.path().join("whole_program.transformed.ll");

    let summary = whole_program_lto::merge_bitcode_modules(
        &bitcode_paths,
        &merged_ll,
        &preserve,
        internalize,
    )?;
    tracing::info!(
        target: "lyra::cc",
        "whole-program-lto: merged {} bitcode input(s) triple={} internalized_fns={} internalized_globals={} protected_annotated={}",
        summary.merged_modules,
        summary.target_triple,
        summary.internalized_functions,
        summary.internalized_globals,
        summary.protected_annotated_functions
    );

    let ext = if summary.target_triple.to_ascii_lowercase().contains("msvc") {
        "obj"
    } else {
        "o"
    };
    let whole_obj = work.path().join(format!("whole_program.{ext}"));
    let opt_flag = whole_program_lto::infer_opt_level(driver_args);
    let llc_args = whole_program_lto::derive_link_only_llc_args(
        &summary.target_triple,
        opt_flag,
        &link_job[1..],
    );

    whole_program_lto::run_post_opt_obfuscate_and_lower(
        &sdk.opt,
        &sdk.llc,
        &merged_ll,
        &post_opt_ll,
        &transformed_ll,
        &whole_obj,
        opt_flag,
        &llc_args,
        &args.passes,
        args.strip_debug,
    )?;

    finish_whole_program_link(
        link_job,
        plan,
        args,
        &work,
        &final_output,
        &consumed_inputs,
        &whole_obj,
    )
}

fn finish_whole_program_link(
    link_job: &[String],
    plan: &Plan,
    args: &CcArgs,
    work: &WorkDir,
    final_output: &Path,
    consumed_inputs: &[String],
    whole_obj: &Path,
) -> Result<()> {
    let linker_stem = Path::new(&link_job[0])
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_msvc_linker =
        linker_stem.eq_ignore_ascii_case("link") || linker_stem.eq_ignore_ascii_case("lld-link");
    let stage_out = should_stage_link_output(&link_job[1..], is_msvc_linker);
    let staged_out = stage_out.then(|| {
        let ext = final_output
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        work.path().join(format!("linked{ext}"))
    });

    let mut rewritten = whole_program_lto::rewrite_whole_program_link_args(
        &link_job[1..],
        consumed_inputs,
        whole_obj,
        staged_out.as_deref(),
    )?;
    if args.passes.import_obfuscate {
        let target = plan.target.as_deref().unwrap_or("");
        if target.contains("windows") {
            if is_msvc_linker {
                if !rewritten
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case("kernel32.lib"))
                {
                    rewritten.push("kernel32.lib".to_owned());
                }
            } else if !rewritten.iter().any(|a| a == "-lkernel32") {
                rewritten.push("-lkernel32".to_owned());
            }
        } else if target.contains("linux") {
            if !rewritten.iter().any(|a| a == "-ldl") {
                rewritten.push("-ldl".to_owned());
            }
        } else if target.contains("darwin") || target.contains("apple") {
            if !rewritten.iter().any(|a| a == "-lSystem") {
                rewritten.push("-lSystem".to_owned());
            }
        } else {
            bail!("unsupported import-loader link target: {target}");
        }
    }

    if is_msvc_linker {
        let rsp = work.path().join("link.rsp");
        linker_response::write_response_file(&rsp, &rewritten, true)?;
        execute(
            Command::new(&link_job[0]).arg(format!("@{}", rsp.display())),
            "Clang whole-program LTO link",
        )?;
    } else {
        execute(
            Command::new(&link_job[0]).args(&rewritten),
            "Clang whole-program LTO link",
        )?;
    }

    if let Some(staged) = staged_out {
        ensure!(
            staged.is_file(),
            "Clang whole-program LTO link produced no output file"
        );
        fs::rename(&staged, final_output).with_context(|| {
            format!(
                "atomically publish whole-program output {}",
                final_output.display()
            )
        })?;
    }
    Ok(())
}

struct Sdk {
    driver: PathBuf,
    llc: PathBuf,
    opt: PathBuf,
    llvm_nm: PathBuf,
    prefix: PathBuf,
    receipt: serde_json::Value,
}

impl Sdk {
    fn resolve(requested: &OsStr) -> Result<Self> {
        let bin = PathBuf::from(std::env::var_os("LYRA_LLVM_BIN")
            .context("lyra cc requires LYRA_LLVM_BIN pointing to the prepared LLVM 23.1.6 SDK's bin directory")?)
            .canonicalize().context("resolve LYRA_LLVM_BIN")?;
        let receipt_path = bin
            .parent()
            .context("LLVM bin has no SDK prefix")?
            .join(".lyra-llvm-sdk.json");
        let receipt: serde_json::Value =
            sdk_receipt::parse(&fs::read(&receipt_path).with_context(|| {
                format!(
                    "read prepared SDK receipt {}; run scripts/build_llvm.py",
                    receipt_path.display()
                )
            })?)?;
        validate_receipt(&receipt)?;
        let requested_path = Path::new(requested);
        let name = requested_path
            .file_name()
            .and_then(OsStr::to_str)
            .context("compiler name must be UTF-8")?;
        let name = name.strip_suffix(".exe").unwrap_or(name);
        ensure!(
            matches!(name, "clang" | "clang++" | "clang-cl"),
            "expected clang, clang++, or clang-cl from LYRA_LLVM_BIN, not {name}"
        );
        let driver = bin.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        if requested_path.components().count() > 1 {
            ensure!(
                requested_path
                    .canonicalize()
                    .context("resolve requested Clang")?
                    == driver.canonicalize().context("resolve SDK Clang")?,
                "requested compiler does not match LYRA_LLVM_BIN; use the prepared SDK's {name}"
            );
        }
        let llc = bin.join(format!("llc{}", std::env::consts::EXE_SUFFIX));
        let opt = bin.join(format!("opt{}", std::env::consts::EXE_SUFFIX));
        let llvm_nm = bin.join(format!("llvm-nm{}", std::env::consts::EXE_SUFFIX));
        require_clang_version(Command::new(&driver))?;
        require_version(Command::new(&llc), "LLVM version ")?;
        let prefix = bin
            .parent()
            .context("LLVM bin has no SDK prefix")?
            .to_owned();
        Ok(Self {
            driver,
            llc,
            opt,
            llvm_nm,
            prefix,
            receipt,
        })
    }
}

fn validate_receipt(receipt: &serde_json::Value) -> Result<()> {
    let identity = &receipt["identity"];
    ensure!(receipt["complete"] == true
        && identity["schema"] == SDK_SCHEMA
        && identity["version"] == LLVM_VERSION
        && identity["patch_sha256"] == PATCH_SHA256
        && identity["clang_patch_sha256"] == CLANG_PATCH_SHA256
        && matches!(identity["mode"].as_str(), Some("source" | "targeted"))
        && receipt["regressions"].as_array().is_some_and(|items| {
            ["static_alloca", "nonstatic_control", "clang_driver_outputs"]
                .iter().all(|required| items.iter().any(|item| item == *required))
        }), "LLVM SDK receipt lacks Lyra's required LLVM 23.1.6 compiler patches or checks; prepare a fresh SDK with scripts/build_llvm.py");
    Ok(())
}

fn require_clang_version(mut command: Command) -> Result<()> {
    // Identity probes must not consume per-invocation compiler settings:
    // Clang can create or remove outputs even with --version.
    command
        .arg("--no-default-config")
        .env_remove("CL")
        .env_remove("_CL_")
        .env_remove("CCC_OVERRIDE_OPTIONS");
    require_version(command, "clang version ")
}

fn require_version(mut command: Command, marker: &str) -> Result<()> {
    let output = command.arg("--version").output().with_context(|| {
        format!(
            "inspect {} version",
            Path::new(command.get_program()).display()
        )
    })?;
    let text = std::str::from_utf8(&output.stdout).context("tool version is not UTF-8")?;
    ensure!(
        output.status.success()
            && text.lines().any(|line| line
                .split_once(marker)
                .is_some_and(|(_, tail)| tail.split_whitespace().next() == Some(LLVM_VERSION))),
        "{} must report exact LLVM/Clang {LLVM_VERSION}, matching the prepared SDK",
        Path::new(command.get_program()).display()
    );
    Ok(())
}

fn execute(command: &mut Command, stage: &str) -> Result<()> {
    let status = command.status().with_context(|| format!("start {stage}"))?;
    ensure!(status.success(), "{stage} failed ({status})");
    Ok(())
}

#[derive(Debug)]
struct Plan {
    jobs: Vec<Vec<String>>,
    target: Option<String>,
}

impl Plan {
    fn parse(text: &str) -> Result<Self> {
        let mut jobs = Vec::new();
        let mut target = None;
        for line in text.lines() {
            let line = line.trim();
            if let Some(value) = line.strip_prefix("Target: ") {
                target = Some(value.trim().to_owned());
            } else if line.starts_with('"') {
                let argv = shlex::split(line)
                    .context("invalid quoting in Clang -### job; no shell commands are executed")?;
                ensure!(
                    !argv.is_empty() && !argv[0].is_empty(),
                    "empty Clang driver job"
                );
                jobs.push(argv);
            }
        }
        Ok(Self { jobs, target })
    }
}

fn is_linker(program: &str) -> bool {
    let name = Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("");
    let name = name.strip_suffix(".exe").unwrap_or(name);
    matches!(
        name,
        "ld" | "ld.lld" | "ld64.lld" | "ld.gold" | "ld.bfd" | "link" | "lld-link" | "lld"
    ) || name.ends_with("-ld")
        || name.ends_with("-ld.lld")
}

fn direct_msvc_link(args: &CcArgs) -> Result<()> {
    let program = &args.compiler[0];
    let name = Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .context("MSVC linker name must be UTF-8")?
        .to_ascii_lowercase();
    ensure!(
        matches!(
            name.as_str(),
            "link" | "link.exe" | "lld-link" | "lld-link.exe"
        ),
        "--linker expects link.exe or lld-link, not {name}"
    );
    if args.passes.import_obfuscate {
        validate_msvc_link_environment()?;
    }
    let expanded = msvc_link_arguments(&args.compiler[1..], args.passes.import_obfuscate)?;
    let probe = expanded.iter().any(|arg| {
        matches!(
            arg.to_ascii_lowercase().as_str(),
            "/?" | "/help" | "-help" | "--help" | "--version"
        )
    });
    let observed_lto = !probe && full_lto::link_requested(&expanded)?;
    let selected = if !probe && (args.full_lto_link || observed_lto) {
        validate_msvc_link_environment()?;
        Some(full_lto::validate_direct_link(Path::new(program))?)
    } else {
        None
    };
    protect_job_outputs(&args.passes, &expanded)?;
    let output = expanded.iter().rev().find_map(|arg| {
        let (key, value) = arg.split_once(':')?;
        (key.eq_ignore_ascii_case("/out") || key.eq_ignore_ascii_case("-out"))
            .then_some(Path::new(value))
    });
    let parent = output
        .and_then(Path::parent)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let work = WorkDir::create(parent, args.keep_temps)?;
    let response = work.path().join("link.rsp");
    // Execute the validated expansion, not the original files a second time.
    // A private response also avoids Windows' process command-line length limit.
    linker_response::write_response_file(&response, &expanded, true)?;
    execute(
        Command::new(selected.as_deref().unwrap_or_else(|| Path::new(program)))
            .arg(format!("@{}", response.display())),
        "MSVC link",
    )
}

/// Check every explicit destination in the resolved driver/linker plan before
/// executing even pass-through jobs (preprocessing and linking can write files).
fn protect_job_outputs(passes: &PassOptions, job: &[String]) -> Result<()> {
    if passes.profile.is_none() {
        return Ok(());
    }
    let mut args = job.iter();
    while let Some(arg) = args.next() {
        if matches!(
            arg.as_str(),
            "-o" | "-dependency-file"
                | "-serialize-diagnostic-file"
                | "-MF"
                | "-Map"
                | "--out-implib"
                | "--dependency-file"
                | "-coverage-notes-file"
                | "-coverage-data-file"
        ) {
            if let Some(path) = args.next() {
                if path != "-" {
                    passes.protect_profile(Path::new(path))?;
                }
            }
        } else {
            if let Some((key, path)) = arg.split_once(':') {
                if [
                    "/out", "-out", "/implib", "-implib", "/pdb", "-pdb", "/map", "-map",
                ]
                .iter()
                .any(|option| key.eq_ignore_ascii_case(option))
                {
                    passes.protect_profile(Path::new(path))?;
                }
            }
            if let Some((key, path)) = arg.split_once('=') {
                if matches!(key, "-Map" | "--out-implib" | "--dependency-file") {
                    passes.protect_profile(Path::new(path))?;
                }
            }
        }
    }
    Ok(())
}

fn msvc_link_arguments(raw: &[OsString], imports: bool) -> Result<Vec<String>> {
    let args = raw
        .iter()
        .map(|arg| {
            arg.to_str()
                .context("non-UTF-8 linker argument")
                .map(str::to_owned)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut expanded = expand_msvc_responses(args, &mut Vec::new())?;
    if imports {
        validate_import_link_options("windows-msvc", &expanded)?;
        if !expanded.iter().any(|arg| {
            arg.rsplit(['/', '\\'])
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("kernel32.lib"))
        }) {
            expanded.push("kernel32.lib".into());
        }
    }
    Ok(expanded)
}

fn expand_msvc_responses(args: Vec<String>, active: &mut Vec<PathBuf>) -> Result<Vec<String>> {
    let mut expanded = Vec::with_capacity(args.len());
    for arg in args {
        if let Some(path) = arg.strip_prefix('@') {
            let path = fs::canonicalize(path)
                .with_context(|| format!("resolve linker response {path}"))?;
            ensure!(
                active.len() < 32 && !active.contains(&path),
                "recursive or excessively nested linker response: {}",
                path.display()
            );
            let bytes = fs::read(&path)
                .with_context(|| format!("read linker response {}", path.display()))?;
            let tokens = linker_response::tokenize_response_file(
                &linker_response::decode_response_bytes(&bytes),
            );
            active.push(path);
            expanded.extend(expand_msvc_responses(tokens, active)?);
            active.pop();
        } else {
            expanded.push(arg);
        }
    }
    Ok(expanded)
}

fn validate_msvc_link_environment() -> Result<()> {
    ensure!(["LINK", "_LINK_"].iter().all(|key| std::env::var_os(key).is_none_or(|value| value.is_empty())),
        "link validation cannot inspect hidden LINK/_LINK_ environment options; pass linker flags visibly");
    Ok(())
}

fn link(
    sdk: &Sdk,
    raw: &[OsString],
    plan: &Plan,
    imports: bool,
    full_lto_link: bool,
) -> Result<()> {
    let observed_lto = full_lto::link_requested(&plan.jobs[0][1..])?;
    if full_lto_link || observed_lto {
        validate_visible_link_options(&plan.jobs[0][1..])?;
        let receipt = full_lto::Receipt::validate(&sdk.prefix, &sdk.receipt)?;
        let selected = receipt.validate_linker(Path::new(&plan.jobs[0][0]))?;
        if selected
            .file_stem()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.eq_ignore_ascii_case("lld-link"))
        {
            validate_msvc_link_environment()?;
        }
    }
    let mut command = Command::new(&sdk.driver);
    if !imports {
        return execute(command.args(raw), "Clang link");
    }
    let target = plan
        .target
        .as_deref()
        .context("cannot identify link target for --import-obfuscate")?;
    ensure!(!raw.iter().any(|arg| arg == "--"), "--import-obfuscate link launcher cannot append loader libraries after a driver -- separator");
    validate_import_link_options(target, &plan.jobs[0][1..])?;
    if target.contains("windows") {
        validate_msvc_link_environment()?;
        let linker = Path::new(&plan.jobs[0][0])
            .file_stem()
            .and_then(OsStr::to_str)
            .unwrap_or("");
        if matches!(linker, "link" | "lld-link") {
            // -Xlinker works in both GNU and CL driver modes. Put it
            // before user arguments so even a response-file /link cannot
            // turn it into an unrecognized link.exe option.
            command.args(["-Xlinker", "kernel32.lib"]).args(raw);
        } else {
            command.args(raw).arg("-lkernel32");
        }
    } else if target.contains("apple") || target.contains("darwin") {
        command.args(raw).arg("-lSystem");
    } else if target.contains("linux") {
        command.args(raw).arg("-ldl");
    } else {
        bail!("unsupported import-loader link target: {target}");
    }
    execute(&mut command, "Clang link")
}

fn validate_visible_link_options(args: &[String]) -> Result<()> {
    if !args.iter().any(|arg| arg.starts_with('@')) {
        return Ok(());
    }
    validate_visible_link_options_at(args, &std::env::current_dir()?)
}

fn validate_visible_link_options_at(args: &[String], cwd: &Path) -> Result<()> {
    for arg in args.iter().filter(|arg| arg.starts_with('@')) {
        // Mach-O install names/rpaths use these dyld tokens. LLVM leaves a
        // nonexistent @file literal, but an existing file would expand before
        // option parsing. Reject that ambiguity instead of hiding its options.
        let dyld_path = ["@rpath", "@loader_path", "@executable_path"]
            .iter()
            .any(|prefix| {
                arg.as_str() == *prefix
                    || arg
                        .strip_prefix(*prefix)
                        .is_some_and(|suffix| suffix.starts_with('/'))
            });
        ensure!(dyld_path && !cwd.join(&arg[1..]).try_exists()
                .with_context(|| format!("inspect potential linker response {arg}"))?,
            "link validation requires visible linker options; expand linker response files through the compiler driver (direct MSVC responses are supported)");
    }
    Ok(())
}

fn validate_import_link_options(target: &str, args: &[String]) -> Result<()> {
    validate_visible_link_options(args)
        .context("--import-obfuscate rejects hidden linker response indirection")?;
    for arg in args {
        ensure!(
            !arg.starts_with("-Wl,@") && arg != "-filelist",
            "--import-obfuscate rejects hidden linker response/file-list indirection"
        );
        if target.contains("windows") {
            ensure!(
                !import_link_options::has_windows_delay_load(arg),
                "--import-obfuscate does not support Windows delay-load configuration"
            );
        }
    }
    Ok(())
}

fn require_import_pic(backend: &Backend) -> Result<()> {
    ensure!(backend.triple.contains("windows") || backend.relocation == "pic",
        "--import-obfuscate requires resolved PIC on POSIX; compile with -fPIC or -fPIE (do not override it with -fno-pic)");
    Ok(())
}

fn emit_driver_diagnostics(plan: &str) {
    // Jobs are executed directly below, not through another driver. Preserve
    // driver diagnostics (including unused-option warnings) without printing
    // the synthetic -### command listing or its version banner.
    for line in plan.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('"')
            || trimmed == "(in-process)"
            || trimmed.contains("clang version ")
            || [
                "Target: ",
                "Thread model: ",
                "InstalledDir: ",
                "Configuration file: ",
            ]
            .iter()
            .any(|prefix| trimmed.starts_with(prefix))
        {
            continue;
        }
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    }
}

fn value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .rev()
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str())
}

fn required_value<'a>(args: &'a [String], flag: &str) -> Result<&'a str> {
    value(args, flag).with_context(|| format!("Clang plan lacks required {flag}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompileOutput {
    Object,
    FullLto,
    Pch,
    Module,
}

fn frontend_options(job: &[String]) -> impl Iterator<Item = (&str, Option<&str>)> {
    let mut index = 1;
    std::iter::from_fn(move || {
        if index + 1 >= job.len() {
            return None;
        }
        let arg = job[index].as_str();
        index += 1;
        let value = if takes_frontend_value(arg) {
            let value = job[index].as_str();
            index += 1;
            Some(value)
        } else {
            None
        };
        Some((arg, value))
    })
}

fn compile_output(job: &[String]) -> Result<CompileOutput> {
    let mut action = None;
    let mut lto = None;
    for (arg, _) in frontend_options(job) {
        match arg {
            "-emit-obj"
            | "-emit-pch"
            | "-emit-module-interface"
            | "-emit-llvm-bc"
            | "-emit-llvm"
            | "-S" => {
                ensure!(
                    action.is_none_or(|previous| previous == arg),
                    "conflicting Clang emission actions are unsupported"
                );
                action = Some(arg);
            }
            "-flto" | "-flto=full" => lto = Some("full"),
            "-fno-lto" => lto = None,
            _ if arg.starts_with("-flto=") => lto = arg.strip_prefix("-flto="),
            _ => {}
        }
    }
    ensure!(
        lto.is_none() || lto == Some("full"),
        "only full LTO is supported; ThinLTO is unsupported"
    );
    match (action, lto) {
        (Some("-emit-obj"), None) => Ok(CompileOutput::Object),
        (Some("-emit-pch"), None) => Ok(CompileOutput::Pch),
        (Some("-emit-module-interface"), None) => Ok(CompileOutput::Module),
        (Some("-emit-llvm-bc"), Some("full")) => Ok(CompileOutput::FullLto),
        _ => bail!("unsupported Clang emission mode: expected one native object, explicit full-LTO bitcode object, ordinary header PCH, or explicit named-interface PCM job"),
    }
}

fn validate_llvm_option(option: &str) -> Result<()> {
    ensure!(matches!(option, "-x86-asm-syntax=intel" | "-x86-asm-syntax=att"),
        "unsupported backend option -mllvm {option}; refusing to silently drop code generation controls");
    Ok(())
}

fn frontend_target(job: &[String], header: bool) -> Result<&str> {
    ensure!(!job.iter().any(|arg| arg.starts_with('@')),
        "unresolved frontend response indirection; compiler responses must be resolved by the driver");
    let language = required_value(job, "-x")?;
    let supported = if header {
        matches!(language, "c-header" | "c++-header")
    } else {
        matches!(
            language,
            "c" | "c++" | "cpp-output" | "c++-cpp-output" | "pcm"
        )
    };
    ensure!(
        supported,
        "unsupported frontend language {language} for this compiler action"
    );
    let triple = required_value(job, "-triple")?;
    ensure!(
        triple.starts_with("x86_64-")
            || triple.starts_with("aarch64-")
            || triple.starts_with("arm64-"),
        "unsupported compiler target {triple}; this frontend supports x86_64 and AArch64 plans"
    );
    Ok(triple)
}

fn validate_pch_job(job: &[String]) -> Result<()> {
    frontend_target(job, true)?;
    ensure!(
        compile_output(job)? == CompileOutput::Pch,
        "expected an ordinary non-LTO PCH job"
    );
    let modules = named_modules::Inputs::from_job(job)?;
    modules.validate_context(job, &CompileOutput::Pch, None)?;
    validate_frontend_options(job)
}

fn validate_frontend_options(job: &[String]) -> Result<()> {
    for (arg, value) in frontend_options(job) {
        if arg == "-mllvm" {
            validate_llvm_option(value.context("missing -mllvm option")?)?;
        } else {
            reject_unsupported_codegen(arg)?;
        }
    }
    Ok(())
}

fn pch_input(job: &[String]) -> Result<Option<&Path>> {
    let mut input = None;
    for (arg, value) in frontend_options(job) {
        if arg == "-include-pch" {
            ensure!(input.is_none(), "multiple PCH inputs are unsupported");
            input = Some(Path::new(value.context("Clang plan lacks PCH input")?));
        }
    }
    Ok(input)
}

fn reject_compile_aliases(source: &Path, pch: Option<&Path>, output: &Path) -> Result<()> {
    ir::reject_alias(source, output)?;
    if let Some(pch) = pch {
        ir::reject_alias(pch, output).context("output aliases the PCH input")?;
    }
    Ok(())
}

fn protect_frontend_diagnostics(job: &[String], requested: Option<&Path>) -> Result<()> {
    let actual = value(job, "-serialize-diagnostic-file").map(Path::new);
    if requested.is_none() && actual.is_none() {
        return Ok(());
    }
    let pch = pch_input(job)?;
    let modules = named_modules::Inputs::from_job(job)?;
    for output in requested
        .into_iter()
        .chain(actual.filter(|path| Some(*path) != requested))
    {
        if output.as_os_str().is_empty() {
            continue;
        }
        ensure!(
            output != Path::new("-"),
            "serialized diagnostics require a file output, not stdout"
        );
        modules.reject_aliases(output)?;
        let resolved = ir::resolve_destination_path(output)?;
        if let Some(source) = job.last().filter(|source| source.as_str() != "-") {
            ir::reject_alias(Path::new(source), output)?;
            ir::reject_alias(Path::new(source), &resolved)?;
        }
        if let Some(pch) = pch {
            ir::reject_alias(pch, output).context("diagnostics alias the PCH input")?;
            ir::reject_alias(pch, &resolved).context("diagnostics alias the PCH input")?;
        }
        for flag in ["-o", "-dependency-file"] {
            if let Some(other) = value(job, flag).filter(|value| !value.is_empty() && *value != "-")
            {
                let other = Path::new(other);
                ensure!(
                    ir::resolve_destination_path(other)? != resolved,
                    "serialized diagnostics alias another compiler output"
                );
                if other.exists() {
                    ir::reject_alias(other, output)
                        .context("serialized diagnostics alias another compiler output")?;
                }
            }
        }
    }
    Ok(())
}

struct Backend {
    args: Vec<String>,
    triple: String,
    relocation: String,
}

impl Backend {
    fn from_job(job: &[String]) -> Result<Self> {
        compile_output(job)?;
        let triple = frontend_target(job, false)?.to_owned();
        let relocation = value(job, "-mrelocation-model")
            .unwrap_or("static")
            .to_owned();
        let mut args = vec![
            "-filetype=obj".to_owned(),
            format!("-mtriple={triple}"),
            format!("-relocation-model={relocation}"),
            "-O0".to_owned(),
        ];
        args.push("--non-global-value-max-name-size=-1".to_owned());
        for (cc1, llc) in [
            ("-target-cpu", "-mcpu"),
            ("-target-abi", "-target-abi"),
            ("-tune-cpu", "-mtune"),
        ] {
            if let Some(value) = value(job, cc1) {
                args.push(format!("{llc}={value}"));
            }
        }
        let features: Vec<_> = job
            .windows(2)
            .filter(|pair| pair[0] == "-target-feature")
            .map(|pair| pair[1].as_str())
            .collect();
        if !features.is_empty() {
            args.push(format!("-mattr={}", features.join(",")));
        }
        // cc1's absent -faddrsig means false, while llc's default is target
        // dependent. Make the resolved setting explicit in both directions.
        args.push(format!(
            "-addrsig={}",
            job.iter().any(|arg| arg == "-faddrsig")
        ));
        args.push(format!(
            "-enable-tlsdesc={}",
            job.iter().any(|arg| arg == "-enable-tlsdesc")
        ));
        let mut index = 1;
        while index + 1 < job.len() {
            let arg = job[index].as_str();
            match arg {
                "-O0" | "-O1" | "-O2" | "-O3" => args[3] = arg.to_owned(),
                "-Os" | "-Oz" => args[3] = "-O2".to_owned(),
                "-Og" => args[3] = "-O1".to_owned(),
                "-ffunction-sections" => args.push("-function-sections".into()),
                "-fdata-sections" => args.push("-data-sections".into()),
                "-mrelax-all" => args.push("-mc-relax-all".into()),
                "-mstackrealign" => args.push("-stackrealign".into()),
                "-femulated-tls" => args.push("-emulated-tls".into()),
                "-fno-use-init-array" => args.push("-use-ctors=true".into()),
                "-gstrict-dwarf" => args.push("-strict-dwarf".into()),
                "-fno-zero-initialized-in-bss" => args.push("-nozero-initialized-in-bss".into()),
                _ if arg.starts_with("-mframe-pointer=") => {
                    args.push(arg.replacen("-mframe-pointer=", "-frame-pointer=", 1))
                }
                "-exception-model=seh" => args.push("-exception-model=wineh".into()),
                _ if arg.starts_with("-exception-model=") => args.push(arg.to_owned()),
                _ if arg.starts_with("-mcmodel=") => {
                    args.push(arg.replacen("-mcmodel=", "-code-model=", 1))
                }
                _ if arg.starts_with("-mlarge-data-threshold=") => {
                    args.push(arg.replacen("-mlarge-data-threshold=", "-large-data-threshold=", 1))
                }
                _ if arg.starts_with("-dwarf-version=") => args.push(arg.to_owned()),
                _ if arg.starts_with("-debugger-tuning=") => {
                    args.push(arg.replacen("-debugger-tuning=", "-debugger-tune=", 1))
                }
                "-mllvm" => {
                    index += 1;
                    let option = job.get(index).context("missing -mllvm option")?;
                    validate_llvm_option(option)?;
                    args.push(option.clone());
                }
                _ => {
                    reject_unsupported_codegen(arg)?;
                    // Do not mistake include paths, macro values or Make
                    // targets for compiler options.
                    if takes_frontend_value(arg) {
                        index += 1;
                    }
                }
            }
            index += 1;
        }
        Ok(Self {
            args,
            triple,
            relocation,
        })
    }
}

fn reject_unsupported_mode(arg: &str) -> Result<()> {
    // These driver defaults are frontend/IR metadata, not enabled LTO or
    // coverage instrumentation. In particular clang-cl emits the first even
    // for ordinary non-LTO /c compilations.
    // Reduced-BMI policy alone does not request a second compiler output.
    if arg == "-flto-visibility-public-std"
        || matches!(arg, "-flto" | "-fno-lto" | "-flto-unit")
        || arg.starts_with("-flto=")
        || arg == "-fpch-instantiate-templates"
        || arg.starts_with("-fcoverage-compilation-dir=")
        || arg == "-emit-module-interface"
        || arg == "-fmodules-reduced-bmi"
        || arg.starts_with("-fmodule-file=")
        || arg.starts_with("-fmodule-name=")
        || arg.starts_with("-fmodule-format=")
    {
        return Ok(());
    }
    // These modes need extra jobs, side outputs or backend state that is not
    // represented by ordinary frontend IR. Do not pretend they survive llc.
    const PREFIXES: &[&str] = &[
        "-flto",
        "-ffat-lto",
        "-fsplit-lto",
        "-fwhole-program",
        "-fvirtual-function-elimination",
        "-fembed-bitcode",
        "-fmodule",
        "-fimplicit-module",
        "-fprebuilt-module",
        "-include-pth",
        "-emit-module",
        "-emit-header-unit",
        "-fopenmp",
        "-fopenacc",
        "-fcuda",
        "-fhip",
        "-fsycl",
        "-fprofile",
        "-fcoverage",
        "-ftest-coverage",
        "-fcs-profile",
        "-fmemory-profile",
        "-fsanitize",
        "-fxray",
        "-fpatchable-function",
        "-fsplit-machine",
        "-fbasic-block-sections",
        "-funique-basic-block",
        "-fbasic-block-address",
        "-fstack-size-section",
        "-fstack-usage",
        "-fcall-graph",
        "-fembed-offload",
        "-foffload",
        "-fthinlto",
        "-fembed-object",
        "-foptimization-record",
        "-opt-record",
        "-split-dwarf",
        "-gsplit-dwarf",
        "-fexperimental-new-pass-manager",
        "-flegacy-pass-manager",
        "-fno-integrated-as",
        "-no-integrated-as",
        "-fglobal-isel",
        "-fexperimental-isel",
        "-faddrsig=",
        "-falign-functions",
        "-falign-loops",
        "-falign-jumps",
        "-falign-labels",
        "-fno-unique-section-names",
        "-fstack-clash-protection",
        "-fstack-check",
        "-fzero-call-used-regs",
        "-ftrivial-auto-var-init-stop-after",
        "-objc",
        "-load",
        "-plugin",
        "-add-plugin",
        "-ast-merge",
        "-working-directory",
        "-fpass-plugin",
        "-fdebug-pass-manager",
        "-ftime-trace",
        "-ftime-report",
        "-stats-file",
        "-finstrument",
        "-pg",
        "-coverage-",
        "-dump-coverage",
        "-stack-usage-file",
        "-fexperimental-call-graph",
        "-fpartition-static-data",
        "-fseparate-named-sections",
        "-fpch",
        "-pch-through-",
        "-fno-validate-pch",
        "-fno-emulated-tls",
        "-fsplit-stack",
        "-fenable-new-pm-codegen",
        "-fno-enable-new-pm-codegen",
        "-compress-debug-sections",
        "-gdwarf64",
        "-gcodeview-ghash",
        "--gsframe",
        "-fforce-dwarf-frame",
        "-femit-dwarf-unwind",
        "-dwarf-ext-refs",
        "-fno-dwarf",
        "-dependency-dot",
        "-header-include-file",
        "-module-dependency-dir",
        "-fmodules-cache-path",
    ];
    ensure!(
        !PREFIXES.iter().any(|prefix| arg.starts_with(prefix)),
        "unsupported Clang mode {arg}; use ordinary C/C++ native or full-LTO object compilation"
    );
    Ok(())
}

fn reject_unsupported_codegen(arg: &str) -> Result<()> {
    reject_unsupported_mode(arg)?;
    if arg.starts_with("-m")
        && !matches!(
            arg,
            "-main-file-name"
                | "-mrelocation-model"
                | "-mconstructor-aliases"
                | "-mthread-model"
                | "-mms-bitfields"
                | "-mrelax-all"
                | "-mstackrealign"
        )
        && !arg.starts_with("-mframe-pointer=")
        && !arg.starts_with("-mcmodel=")
        && !arg.starts_with("-mlarge-data-threshold=")
        && !arg.starts_with("-module-file-deps=")
    {
        bail!("unsupported resolved backend control {arg}; refusing to lose target/code-generation semantics");
    }
    Ok(())
}

fn takes_frontend_value(arg: &str) -> bool {
    matches!(
        arg,
        "-triple"
            | "-target-cpu"
            | "-target-abi"
            | "-target-feature"
            | "-tune-cpu"
            | "-target-linker-version"
            | "-mrelocation-model"
            | "-mthread-model"
            | "-pic-level"
            | "-main-file-name"
            | "-o"
            | "-x"
            | "-dumpdir"
            | "-mllvm"
            | "-D"
            | "-U"
            | "-I"
            | "-F"
            | "-include"
            | "-include-pch"
            | "-imacros"
            | "-isystem"
            | "-isysroot"
            | "-iquote"
            | "-idirafter"
            | "-iframework"
            | "-iframeworkwithsysroot"
            | "-internal-isystem"
            | "-internal-externc-isystem"
            | "-internal-iframework"
            | "-resource-dir"
            | "-ivfsoverlay"
            | "-dependency-file"
            | "-MT"
            | "-MQ"
            | "-serialize-diagnostic-file"
            | "-header-include-file"
            | "-ferror-limit"
            | "-fmacro-backtrace-limit"
            | "-fmessage-length"
            | "-fdiagnostics-format"
            | "-stack-protector"
            | "-stack-protector-buffer-size"
    )
}

fn destination_identity(path: &Path) -> Result<PathBuf> {
    if let Ok(canonical) = path.canonicalize() {
        return Ok(canonical);
    }
    let absolute = std::path::absolute(path)?;
    let parent = absolute.parent().context("output has no parent")?;
    Ok(parent
        .canonicalize()
        .unwrap_or_else(|_| parent.to_owned())
        .join(absolute.file_name().context("output has no file name")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn job(extra: &[&str]) -> Vec<String> {
        [
            "/sdk/bin/clang",
            "-cc1",
            "-triple",
            "x86_64-unknown-linux-gnu",
            "-emit-obj",
            "-mrelocation-model",
            "pic",
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .chain(["-o", "output.o", "-x", "c++", "source.cpp"])
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn repeated_identical_emission_actions_preserve_cmake_pch_jobs() {
        for (action, lto, expected) in [
            ("-emit-obj", None, CompileOutput::Object),
            ("-emit-pch", None, CompileOutput::Pch),
            ("-emit-llvm-bc", Some("-flto=full"), CompileOutput::FullLto),
        ] {
            let mut planned = job(&[action]);
            planned[4] = action.into();
            if let Some(lto) = lto {
                planned.insert(5, lto.into());
            }
            assert_eq!(compile_output(&planned).unwrap(), expected);
            let conflict = if action == "-emit-obj" {
                "-emit-pch"
            } else {
                "-emit-obj"
            };
            planned.insert(5, conflict.into());
            assert!(compile_output(&planned).is_err());
        }
    }

    #[test]
    fn full_lto_requires_an_explicit_prelink_bitcode_action() {
        let mut full = job(&[
            "-flto=full",
            "-flto-unit",
            "-include-pch",
            "cached header.pch",
        ]);
        full[4] = "-emit-llvm-bc".into();
        assert_eq!(compile_output(&full).unwrap(), CompileOutput::FullLto);
        assert!(Backend::from_job(&full).is_ok());
        assert_eq!(
            pch_input(&full).unwrap(),
            Some(Path::new("cached header.pch"))
        );
        assert!(frontend_options(&full).any(|option| option == ("-flto=full", None)));
        for mode in [
            "-ffat-lto-objects",
            "-fsplit-lto-unit",
            "-fwhole-program-vtables",
            "-fvirtual-function-elimination",
            "-fsanitize=cfi",
            "-split-dwarf-file",
        ] {
            let mut unsupported = full.clone();
            unsupported.insert(5, mode.into());
            assert!(Backend::from_job(&unsupported).is_err(), "{mode}");
        }
        full[4] = "-emit-llvm".into();
        assert!(compile_output(&full).is_err());
        full[4] = "-emit-obj".into();
        assert!(compile_output(&full).is_err());
        let mut bare = job(&[]);
        bare[4] = "-emit-llvm-bc".into();
        assert!(compile_output(&bare).is_err());
    }

    #[test]
    fn full_lto_uses_effective_frontend_mode_and_keeps_option_values() {
        for (options, expected) in [
            (
                vec!["-flto=thin", "-flto=full"],
                Some(CompileOutput::FullLto),
            ),
            (vec!["-flto=full", "-flto=thin"], None),
            (vec!["-flto=full", "-fno-lto"], Some(CompileOutput::Object)),
        ] {
            let mut planned = job(&options);
            if expected != Some(CompileOutput::Object) {
                planned[4] = "-emit-llvm-bc".into();
            }
            assert_eq!(compile_output(&planned).ok(), expected);
            assert_eq!(Backend::from_job(&planned).is_ok(), expected.is_some());
        }
        let plan = Plan::parse(concat!(
            "Target: x86_64-unknown-linux-gnu\n",
            " \"/sdk/bin/clang\" \"-cc1\" \"-triple\" \"x86_64-unknown-linux-gnu\" ",
            "\"-emit-llvm-bc\" \"-flto=full\" \"-I\" \"-flto=thin\" ",
            "\"-include-pch\" \"cached header.pch\" \"-MT\" \"original object.o\" ",
            "\"-dependency-file\" \"original deps.d\" \"-o\" \"original object.o\" \"-x\" \"c++\" \"source.cpp\"\n"
        )).unwrap();
        let job = &plan.jobs[0];
        assert_eq!(compile_output(job).unwrap(), CompileOutput::FullLto);
        assert!(Backend::from_job(job).is_ok());
        let options: Vec<_> = frontend_options(job).collect();
        assert!(options.contains(&("-MT", Some("original object.o"))));
        assert!(options.contains(&("-dependency-file", Some("original deps.d"))));
        assert!(options.contains(&("-I", Some("-flto=thin"))));
    }

    #[test]
    fn pch_inputs_do_not_reinterpret_include_filenames_as_options() {
        let plan = job(&[
            "-include",
            "-include-pch",
            "-include-pch",
            "cached header.pch",
        ]);
        assert_eq!(
            pch_input(&plan).unwrap(),
            Some(Path::new("cached header.pch"))
        );
        assert!(Backend::from_job(&plan).is_ok());
        assert!(pch_input(&job(&[
            "-include-pch",
            "first.pch",
            "-include-pch",
            "second.pch"
        ]))
        .is_err());
        assert!(matches!(
            compile_output(&plan).unwrap(),
            CompileOutput::Object
        ));
        let action_named_include = job(&["-include", "-emit-pch"]);
        assert!(matches!(
            compile_output(&action_named_include).unwrap(),
            CompileOutput::Object
        ));
        let replay: Vec<_> = frontend_options(&action_named_include).collect();
        assert!(replay.contains(&("-include", Some("-emit-pch"))));
    }

    #[test]
    fn pch_creation_retains_unsupported_mode_boundaries() {
        let header = |extra: &[&str]| {
            let mut plan = job(extra);
            plan[4] = "-emit-pch".into();
            let language = plan.iter().rposition(|arg| arg == "-x").unwrap() + 1;
            plan[language] = "c++-header".into();
            plan
        };
        assert!(validate_pch_job(&header(&["-fpch-instantiate-templates"])).is_ok());
        for mode in [
            "-flto=thin",
            "-fmodules",
            "-fopenmp",
            "-fpch-codegen",
            "-fpch-debuginfo",
            "-pch-through-header=header.hpp",
            "-fno-validate-pch",
        ] {
            assert!(validate_pch_job(&header(&[mode])).is_err(), "{mode}");
        }
        assert!(validate_pch_job(&job(&[])).is_err());
        assert!(Backend::from_job(&header(&[])).is_err());
        assert!(validate_pch_job(&header(&["-mllvm", "-enable-unsafe-fp-math"])).is_err());
    }

    #[test]
    fn explicit_module_jobs_reject_unsupported_semantics_and_pch_mixtures() {
        let mut producer = job(&["-fmodules-reduced-bmi"]);
        producer[4] = "-emit-module-interface".into();
        assert!(matches!(
            compile_output(&producer).unwrap(),
            CompileOutput::Module
        ));
        assert!(validate_frontend_options(&producer).is_ok());
        let bindings = named_modules::Inputs::from_job(&producer).unwrap();
        assert!(bindings
            .validate_context(&producer, &CompileOutput::Module, None)
            .is_ok());
        let consumer = job(&["-fmodule-file=sample=sample.pcm", "-fmodules-reduced-bmi"]);
        assert!(validate_frontend_options(&consumer).is_ok());
        let bindings = named_modules::Inputs::from_job(&consumer).unwrap();
        assert!(bindings
            .validate_context(&consumer, &CompileOutput::Object, None)
            .is_ok());
        assert!(bindings
            .validate_context(
                &consumer,
                &CompileOutput::Object,
                Some(Path::new("header.pch"))
            )
            .is_err());
        assert!(bindings
            .validate_context(&consumer, &CompileOutput::Pch, None)
            .is_err());
        assert!(bindings
            .validate_context(&consumer, &CompileOutput::FullLto, None)
            .is_err());
        for mode in [
            "-fmodule-output=combined.pcm",
            "-fmodule-output",
            "-fmodules",
            "-fimplicit-modules",
            "-fimplicit-module-maps",
            "-fmodule-map-file=module.modulemap",
            "-fprebuilt-module-path=cache",
            "-fmodule-header",
            "-emit-header-unit",
            "-fembed-bitcode=all",
            "-fopenmp",
        ] {
            assert!(validate_frontend_options(&job(&[mode])).is_err(), "{mode}");
        }
        for lto in ["-flto=full", "-flto=thin"] {
            let mut lto_producer = producer.clone();
            lto_producer.insert(5, lto.into());
            assert!(compile_output(&lto_producer).is_err(), "{lto}");
        }
        producer[4] = "-emit-header-unit".into();
        assert!(compile_output(&producer).is_err());
    }

    #[test]
    fn profile_aliases_in_compile_and_link_side_outputs_are_rejected() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let profile = work.path().join("profile.json");
        let original = br#"{"version":1,"seed":1,"passes":[]}"#;
        fs::write(&profile, original).unwrap();
        let hardlink = work.path().join("side output");
        fs::hard_link(&profile, &hardlink).unwrap();
        let mut args = CcArgs::try_parse_from([
            "lyra cc",
            "--profile",
            profile.to_str().unwrap(),
            "--",
            "clang",
            "-c",
            "source.c",
        ])
        .unwrap();
        args.passes.resolve_profile(None).unwrap();
        for option in [
            "-o",
            "-dependency-file",
            "-serialize-diagnostic-file",
            "--out-implib",
        ] {
            assert!(protect_job_outputs(
                &args.passes,
                &[option.into(), hardlink.to_str().unwrap().into()]
            )
            .is_err());
        }
        for option in [
            "/OUT:",
            "-out:",
            "/IMPLIB:",
            "/PDB:",
            "/MAP:",
            "--out-implib=",
        ] {
            assert!(protect_job_outputs(
                &args.passes,
                &[format!("{option}{}", hardlink.display())]
            )
            .is_err());
        }
        assert_eq!(fs::read(&profile).unwrap(), original);
    }

    #[test]
    fn parses_quoted_driver_paths_without_shell_execution() {
        let plan = Plan::parse("clang version 23.1.6\nTarget: x86_64-pc-windows-msvc\n \"C:\\\\LLVM SDK\\\\bin\\\\clang.exe\" \"-cc1\" \"-DNAME=hello world\" \"-o\" \"a b.obj\" \"a b.cpp\"\n").unwrap();
        assert_eq!(plan.jobs[0][0], "C:\\LLVM SDK\\bin\\clang.exe");
        assert_eq!(plan.jobs[0][2], "-DNAME=hello world");
        assert_eq!(plan.jobs[0][4], "a b.obj");
        assert_eq!(plan.target.as_deref(), Some("x86_64-pc-windows-msvc"));
        assert!(Plan::parse(" \"clang\" \"unterminated").is_err());
        assert_eq!(
            Plan::parse(" \"ld\" \"@hidden.rsp\"").unwrap().jobs[0][1],
            "@hidden.rsp"
        );
        assert!(Backend::from_job(&job(&["@hidden.rsp"])).is_err());
    }

    #[test]
    fn preserves_resolved_backend_controls_and_precedence() {
        let backend = Backend::from_job(&job(&[
            "-target-cpu",
            "x86-64-v3",
            "-tune-cpu",
            "haswell",
            "-target-feature",
            "+avx2",
            "-target-feature",
            "-avx2",
            "-mcmodel=large",
            "-mlarge-data-threshold=0",
            "-O1",
            "-O3",
            "-ffunction-sections",
            "-fdata-sections",
            "-faddrsig",
            "-fno-use-init-array",
            "-exception-model=seh",
            "-mllvm",
            "-x86-asm-syntax=intel",
        ]))
        .unwrap();
        for expected in [
            "-mcpu=x86-64-v3",
            "-mtune=haswell",
            "-mattr=+avx2,-avx2",
            "-code-model=large",
            "-large-data-threshold=0",
            "-O3",
            "-function-sections",
            "-data-sections",
            "-addrsig=true",
            "-use-ctors=true",
            "-exception-model=wineh",
            "-x86-asm-syntax=intel",
            "-relocation-model=pic",
        ] {
            assert!(backend.args.iter().any(|arg| arg == expected), "{expected}");
        }
        assert!(!backend.args.iter().any(|arg| arg == "-O1"));
        let plain = Backend::from_job(&job(&[])).unwrap();
        assert!(plain.args.iter().any(|arg| arg == "-addrsig=false"));
    }

    #[test]
    fn accepts_resolved_darwin_and_msvc_metadata_without_losing_debug() {
        for metadata in [
            vec![
                "-mframe-pointer=non-leaf-no-reserve",
                "-enable-tlsdesc",
                "-target-abi",
                "darwinpcs",
                "-fobjc-msgsend-selector-stubs",
                "-fdebug-compilation-dir=/path with spaces",
                "-fcoverage-compilation-dir=/path with spaces",
                "-dwarf-version=5",
                "-debugger-tuning=lldb",
            ],
            vec![
                "-flto-visibility-public-std",
                "-gcodeview",
                "-object-file-name=C:\\path with spaces\\output.obj",
                "--dependent-lib=libcmt",
            ],
        ] {
            let backend = Backend::from_job(&job(&metadata)).unwrap();
            if metadata.contains(&"-enable-tlsdesc") {
                for expected in [
                    "-target-abi=darwinpcs",
                    "-enable-tlsdesc=true",
                    "-dwarf-version=5",
                    "-debugger-tune=lldb",
                ] {
                    assert!(backend.args.iter().any(|arg| arg == expected), "{expected}");
                }
            }
        }
    }

    #[test]
    fn refuses_unhandled_backend_and_instrumentation_modes() {
        for option in [
            "-flto=thin",
            "-fembed-bitcode=all",
            "-fsanitize=address",
            "-fprofile-instrument=clang",
            "-fmodules",
            "-fopenmp",
            "-split-dwarf-file",
            "-mbranch-protection=pac-ret",
            "-fstack-usage",
            "-fpass-plugin=plugin.so",
        ] {
            assert!(Backend::from_job(&job(&[option])).is_err(), "{option}");
        }
        assert!(Backend::from_job(&job(&["-mllvm", "-enable-unsafe-fp-math"])).is_err());
    }

    #[test]
    fn import_contract_rejects_non_pic_delay_load_and_hidden_linker_responses() {
        let pic = Backend::from_job(&job(&[])).unwrap();
        assert!(require_import_pic(&pic).is_ok());
        let non_pic = Backend::from_job(&job(&["-mrelocation-model", "static"])).unwrap();
        assert!(require_import_pic(&non_pic).is_err());
        for option in [
            "/DELAYLOAD:provider.dll",
            "-delayload:provider.dll",
            "/DELAY:UNLOAD",
            "@hidden.rsp",
            "-filelist",
        ] {
            assert!(
                validate_import_link_options("x86_64-pc-windows-msvc", &[option.into()]).is_err(),
                "{option}"
            );
        }
        assert!(
            validate_import_link_options("x86_64-unknown-linux-gnu", &["@hidden.rsp".into()])
                .is_err()
        );
        assert!(validate_import_link_options(
            "x86_64-pc-windows-msvc",
            &["provider_delayload.lib".into()]
        )
        .is_ok());
    }

    #[test]
    fn direct_msvc_link_expands_responses_and_rejects_hidden_delay_load() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let inner = work.path().join("inner arguments.rsp");
        let outer = work.path().join("outer arguments.rsp");
        let args = vec![
            r"\\?\C:\object directory\input.obj".into(),
            "/OUT:program.exe".into(),
        ];
        linker_response::write_response_file(&inner, &args, true).unwrap();
        fs::write(&outer, format!("\"@{}\"", inner.display())).unwrap();
        let raw = [OsString::from(format!("@{}", outer.display()))];
        assert_eq!(msvc_link_arguments(&raw, false).unwrap(), args);
        let mut with_runtime = args.clone();
        with_runtime.push("kernel32.lib".into());
        assert_eq!(msvc_link_arguments(&raw, true).unwrap(), with_runtime);
        linker_response::write_response_file(&inner, &with_runtime, true).unwrap();
        assert_eq!(msvc_link_arguments(&raw, true).unwrap(), with_runtime);
        with_runtime.push("/DeLaYlOaD:provider.dll".into());
        linker_response::write_response_file(&inner, &with_runtime, true).unwrap();
        assert!(msvc_link_arguments(&raw, true)
            .unwrap_err()
            .to_string()
            .contains("delay-load"));
        assert_eq!(msvc_link_arguments(&raw, false).unwrap(), with_runtime);
        linker_response::write_response_file(&inner, &[format!("@{}", outer.display())], true)
            .unwrap();
        assert!(msvc_link_arguments(&raw, false)
            .unwrap_err()
            .to_string()
            .contains("recursive"));
        fs::remove_file(&inner).unwrap();
        assert!(msvc_link_arguments(&raw, false).is_err());
    }

    #[test]
    fn keeps_option_like_dependency_targets_as_values() {
        let backend = Backend::from_job(&job(&[
            "-MT",
            "-mnot-a-codegen-flag",
            "-I",
            "-fmodules",
            "-mframe-pointer=all",
            "-exception-model=sjlj",
        ]))
        .unwrap();
        assert!(backend.args.iter().any(|arg| arg == "-frame-pointer=all"));
        assert!(backend
            .args
            .iter()
            .any(|arg| arg == "-exception-model=sjlj"));
    }

    #[test]
    fn rejects_source_aliases_without_touching_existing_files() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let source = work.path().join("source.c");
        let object = work.path().join("source.o");
        fs::write(&source, b"int untouched;").unwrap();
        fs::write(&object, b"previous object").unwrap();
        assert!(ir::reject_alias(&source, &source).is_err());
        assert!(ir::reject_alias(&source, &object).is_ok());
        assert_eq!(fs::read(&source).unwrap(), b"int untouched;");
        assert_eq!(fs::read(&object).unwrap(), b"previous object");
        let absent = work.path().join("future.o");
        assert_eq!(
            destination_identity(&absent).unwrap(),
            destination_identity(&work.path().join(".").join("future.o")).unwrap()
        );
        let alias = work.path().join("alias.o");
        fs::hard_link(&source, &alias).unwrap();
        assert!(ir::reject_alias(&source, &alias).is_err());
    }

    fn native_version_command() -> Command {
        let compiler = Path::new(env!("LLVM_SYS_231_PREFIX"))
            .join("bin")
            .join(format!("clang{}", std::env::consts::EXE_SUFFIX));
        let mut command = Command::new(compiler);
        command
            .env_remove("CL")
            .env_remove("_CL_")
            .env_remove("CCC_OVERRIDE_OPTIONS");
        command
    }

    #[test]
    fn version_probe_preserves_outputs_requested_by_environment() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let database = work.path().join("probe.json");
        let original = b"previous compilation database\n";
        for (name, value) in [
            ("CL", "/clang:-MJ /clang:probe.json"),
            ("_CL_", "/clang:-MJ /clang:probe.json"),
            ("CCC_OVERRIDE_OPTIONS", "^probe.json ^-MJ"),
        ] {
            fs::write(&database, original).unwrap();
            let mut command = native_version_command();
            command.current_dir(work.path()).env(name, value);
            if name != "CCC_OVERRIDE_OPTIONS" {
                command.arg("--driver-mode=cl");
            }
            require_clang_version(command).unwrap();
            assert_eq!(fs::read(&database).unwrap(), original, "{name}");
        }
    }

    #[test]
    fn version_probe_ignores_default_configuration_without_changing_files() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let config = work.path().join("x86_64-unknown-linux-gnu-clang.cfg");
        let command = || {
            let mut command = native_version_command();
            command
                .current_dir(work.path())
                .arg("--target=x86_64-unknown-linux-gnu")
                .arg(format!("--config-user-dir={}", work.path().display()))
                .arg(format!("--config-system-dir={}", work.path().display()))
                .env_remove("CLANG_NO_DEFAULT_CONFIG");
            command
        };
        // Establish that this real compiler loads the selected default config.
        fs::write(&config, "--lyra-version-probe-invalid\n").unwrap();
        let control = command().arg("--version").output().unwrap();
        assert!(!control.status.success());
        assert!(String::from_utf8_lossy(&control.stderr).contains("--lyra-version-probe-invalid"));

        let contents = "-MJ probe.json\n";
        fs::write(&config, contents).unwrap();
        let database = work.path().join("probe.json");
        let original = b"previous compilation database\n";
        fs::write(&database, original).unwrap();
        require_clang_version(command()).unwrap();
        assert_eq!(fs::read(&database).unwrap(), original);
        assert_eq!(fs::read_to_string(&config).unwrap(), contents);
    }

    #[test]
    fn rejects_incomplete_or_wrong_patch_receipts() {
        let validate = |value: &serde_json::Value| -> Result<()> {
            validate_receipt(&sdk_receipt::parse(&serde_json::to_vec(value)?)?)
        };
        let receipt = serde_json::json!({
            "complete": true,
            "identity": {
                "schema": SDK_SCHEMA,
                "version": LLVM_VERSION,
                "patch_sha256": PATCH_SHA256,
                "clang_patch_sha256": CLANG_PATCH_SHA256,
                "mode": "targeted"
            },
            "regressions": ["static_alloca", "nonstatic_control", "clang_driver_outputs"]
        });
        assert!(validate(&receipt).is_ok());
        for schema in [1, 2, 3] {
            let mut invalid = receipt.clone();
            invalid["identity"]["schema"] = schema.into();
            assert!(validate(&invalid).is_err());
        }
        for (pointer, replacement) in [
            ("/complete", serde_json::json!(false)),
            ("/identity/patch_sha256", serde_json::json!("stock")),
            ("/identity/clang_patch_sha256", serde_json::Value::Null),
            ("/identity/clang_patch_sha256", serde_json::json!("stock")),
        ] {
            let mut invalid = receipt.clone();
            *invalid.pointer_mut(pointer).unwrap() = replacement;
            assert!(validate(&invalid).is_err(), "{pointer}");
        }
        for required in ["static_alloca", "nonstatic_control", "clang_driver_outputs"] {
            let mut invalid = receipt.clone();
            invalid["regressions"]
                .as_array_mut()
                .unwrap()
                .retain(|entry| entry != required);
            assert!(validate(&invalid).is_err(), "{required}");
        }
    }

    #[test]
    fn compile_and_link_rewrites_planned_objects_and_stages_output() {
        let unix_args: Vec<String> = [
            "-dynamic",
            "-o",
            "/tmp/out/app",
            "/tmp/a-1234.o",
            "/tmp/b-5678.o",
            "-lSystem",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(
            link_job_output_path(&unix_args),
            Some(PathBuf::from("/tmp/out/app"))
        );
        let rewritten = rewrite_compile_and_link_args(
            &unix_args,
            &[
                (
                    "/tmp/a-1234.o".to_owned(),
                    PathBuf::from("/work/tu-0/output.o"),
                ),
                (
                    "/tmp/b-5678.o".to_owned(),
                    PathBuf::from("/work/tu-1/output.o"),
                ),
            ],
            Some(Path::new("/work/linked")),
        )
        .unwrap();
        assert_eq!(
            rewritten,
            vec![
                "-dynamic",
                "-o",
                "/work/linked",
                "/work/tu-0/output.o",
                "/work/tu-1/output.o",
                "-lSystem",
            ]
        );

        let msvc_args: Vec<String> = ["-out:C:\\out\\app.exe", "-nologo", "C:\\temp\\a.obj"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            link_job_output_path(&msvc_args),
            Some(PathBuf::from("C:\\out\\app.exe"))
        );
        assert!(should_stage_link_output(&msvc_args, true));
        let msvc_dll_args = vec![
            "-out:C:\\out\\app.dll".to_owned(),
            "/dll".to_owned(),
            "C:\\temp\\a.obj".to_owned(),
        ];
        assert!(!should_stage_link_output(&msvc_dll_args, true));
        let missing = rewrite_compile_and_link_args(
            &unix_args,
            &[("/tmp/unreferenced.o".to_owned(), PathBuf::from("/work/u.o"))],
            None,
        );
        assert!(missing.is_err());
    }
}
