// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pass-through Cargo launcher (`lyra cargo`) that runs arbitrary Cargo
//! build/test/run/bench/rustc invocations through `lyra_wrapper` and
//! `lyra_linker` without requiring manual `RUSTC_WRAPPER` or `LYRA_*` wiring.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};
use clap::Parser;
use sha2::{Digest, Sha256};

use crate::argument_codec;
use crate::ir::PassOptions;
use crate::toolchain;
use crate::workdir::WorkDir;

const SUPPORTED_SUBCOMMANDS: &[&str] = &["build", "b", "test", "t", "run", "r", "bench", "rustc"];

#[derive(Debug, Parser)]
#[command(
    name = "lyra cargo",
    about = "Run a Cargo build/test/run/bench/rustc command with Lyra IR obfuscation",
    long_about = "Executes Cargo directly (never through a shell) with RUSTC_WRAPPER set to lyra_wrapper and validated Lyra pass options.\n\nExample:\n  lyra cargo --preset balanced-vm --seed 42 -- build --release --no-default-features --features fast\n  lyra cargo --preset balanced --obfuscate-crate my_core --clean -- test --release"
)]
struct CargoArgs {
    /// Working directory containing Cargo.toml (defaults to current directory or --manifest-path parent).
    #[arg(short, long, value_name = "DIR")]
    project: Option<PathBuf>,

    /// Target triple (defaults to Cargo's --target flag if given, otherwise host triple).
    #[arg(long, value_name = "TRIPLE")]
    target: Option<String>,

    /// Rust toolchain override (e.g. `nightly`, `nightly-2026-12-16`, or `1.100.1`;
    /// optional leading `+` is accepted; `+toolchain` after `--` is also supported).
    /// Must use an LLVM 23 backend.
    #[arg(long, value_name = "TOOLCHAIN")]
    toolchain: Option<String>,

    /// Select Rust crates to obfuscate (repeatable; hyphens normalize to underscores).
    /// When omitted, selects the target crate(s) in Cargo's package/target scope.
    #[arg(long = "obfuscate-crate", value_name = "CRATE")]
    obfuscate_crate: Vec<String>,

    #[command(flatten)]
    passes: PassOptions,

    /// Master RNG seed for IR passes.
    #[arg(long, value_name = "U64")]
    seed: Option<u64>,

    /// Run `cargo clean` before invoking the requested Cargo command so stale
    /// unobfuscated fingerprints are never reused.
    #[arg(long)]
    clean: bool,

    /// Retain intermediate IR and object staging files for debugging.
    #[arg(long)]
    keep_temps: bool,

    /// Mirror lyra_wrapper / lyra_linker diagnostics to stderr.
    #[arg(long)]
    verbose_link: bool,

    /// Cargo subcommand and arguments passed verbatim after `--`.
    #[arg(last = true, required = true, num_args = 1.., value_name = "CARGO_ARG")]
    cargo_args: Vec<OsString>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedCargoInvocation {
    toolchain: Option<String>,
    has_leading_toolchain: bool,
    subcommand_index: usize,
    subcommand: String,
    target: Option<String>,
    profile: Option<String>,
    manifest_path: Option<PathBuf>,
    packages: Vec<String>,
    bins: Vec<String>,
    examples: Vec<String>,
    tests: Vec<String>,
    benches: Vec<String>,
    workspace: bool,
    lib_only: bool,
    all_bins: bool,
    all_examples: bool,
    all_tests: bool,
    all_benches: bool,
    all_targets: bool,
}

fn parse_cargo_invocation(args: &[OsString]) -> Result<ParsedCargoInvocation> {
    ensure!(
        !args.is_empty(),
        "lyra cargo requires a Cargo command after `--`"
    );
    let mut i = 0;
    let mut toolchain = None;
    let mut has_leading_toolchain = false;
    if let Some(first) = args[0].to_str() {
        if first.starts_with('+') {
            toolchain = Some(toolchain::normalize_toolchain_name(first)?);
            has_leading_toolchain = true;
            i = 1;
        }
    }

    // Locate the Cargo subcommand, skipping leading global flags.
    let mut manifest_path: Option<PathBuf> = None;
    while i < args.len() {
        let Some(token) = args[i].to_str() else {
            break;
        };
        if token == "--" {
            bail!("missing Cargo subcommand before `--`");
        }
        if !token.starts_with('-') {
            break;
        }
        if matches!(token, "--color" | "--config" | "-Z" | "-C") {
            i += 2;
            continue;
        }
        if token == "--manifest-path" {
            let val = args
                .get(i + 1)
                .context("--manifest-path requires a file path")?;
            manifest_path = Some(PathBuf::from(val));
            i += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--manifest-path=") {
            manifest_path = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        i += 1;
    }

    ensure!(
        i < args.len(),
        "lyra cargo could not find a Cargo subcommand (supported: {})",
        SUPPORTED_SUBCOMMANDS.join(", ")
    );
    let subcommand = args[i]
        .to_str()
        .context("Cargo subcommand must be valid UTF-8")?
        .to_owned();
    ensure!(
        SUPPORTED_SUBCOMMANDS.contains(&subcommand.as_str()),
        "unsupported Cargo subcommand `{subcommand}` for lyra cargo (supported: {})",
        SUPPORTED_SUBCOMMANDS.join(", ")
    );

    let mut out = ParsedCargoInvocation {
        toolchain,
        has_leading_toolchain,
        subcommand_index: i,
        subcommand,
        manifest_path,
        ..Default::default()
    };

    // Inspect Cargo options before any inner `--` forwarding separator.
    let mut j = i + 1;
    while j < args.len() {
        let Some(token) = args[j].to_str() else {
            j += 1;
            continue;
        };
        if token == "--" {
            break;
        }
        if token == "--target" {
            let val = args
                .get(j + 1)
                .and_then(|v| v.to_str())
                .context("--target requires a UTF-8 target triple")?;
            ensure!(
                out.target.as_deref().is_none_or(|prev| prev == val),
                "lyra cargo supports a single --target per invocation"
            );
            out.target = Some(val.to_owned());
            j += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--target=") {
            ensure!(
                !val.is_empty(),
                "--target= requires a non-empty target triple"
            );
            ensure!(
                out.target.as_deref().is_none_or(|prev| prev == val),
                "lyra cargo supports a single --target per invocation"
            );
            out.target = Some(val.to_owned());
            j += 1;
            continue;
        }
        if token == "--profile" {
            let val = args
                .get(j + 1)
                .and_then(|v| v.to_str())
                .context("--profile requires a profile name")?;
            out.profile = Some(val.to_owned());
            j += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--profile=") {
            ensure!(
                !val.is_empty(),
                "--profile= requires a non-empty profile name"
            );
            out.profile = Some(val.to_owned());
            j += 1;
            continue;
        }
        if token == "--manifest-path" {
            let val = args
                .get(j + 1)
                .context("--manifest-path requires a file path")?;
            out.manifest_path = Some(PathBuf::from(val));
            j += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--manifest-path=") {
            out.manifest_path = Some(PathBuf::from(val));
            j += 1;
            continue;
        }
        if matches!(token, "-p" | "--package") {
            let val = args
                .get(j + 1)
                .and_then(|v| v.to_str())
                .context("--package requires a package name")?;
            out.packages.push(val.to_owned());
            j += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--package=") {
            out.packages.push(val.to_owned());
            j += 1;
            continue;
        }
        if token == "--bin" {
            let val = args
                .get(j + 1)
                .and_then(|v| v.to_str())
                .context("--bin requires a binary target name")?;
            out.bins.push(val.to_owned());
            j += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--bin=") {
            out.bins.push(val.to_owned());
            j += 1;
            continue;
        }
        if token == "--example" {
            let val = args
                .get(j + 1)
                .and_then(|v| v.to_str())
                .context("--example requires an example target name")?;
            out.examples.push(val.to_owned());
            j += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--example=") {
            out.examples.push(val.to_owned());
            j += 1;
            continue;
        }
        if token == "--test" {
            let val = args
                .get(j + 1)
                .and_then(|v| v.to_str())
                .context("--test requires an integration test target name")?;
            out.tests.push(val.to_owned());
            j += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--test=") {
            ensure!(!val.is_empty(), "--test= requires a non-empty test name");
            out.tests.push(val.to_owned());
            j += 1;
            continue;
        }
        if token == "--bench" {
            let val = args
                .get(j + 1)
                .and_then(|v| v.to_str())
                .context("--bench requires a benchmark target name")?;
            out.benches.push(val.to_owned());
            j += 2;
            continue;
        }
        if let Some(val) = token.strip_prefix("--bench=") {
            ensure!(!val.is_empty(), "--bench= requires a non-empty bench name");
            out.benches.push(val.to_owned());
            j += 1;
            continue;
        }
        if matches!(token, "--workspace" | "--all") {
            out.workspace = true;
        } else if token == "--lib" {
            out.lib_only = true;
        } else if token == "--bins" {
            out.all_bins = true;
        } else if token == "--examples" {
            out.all_examples = true;
        } else if token == "--tests" {
            out.all_tests = true;
        } else if token == "--benches" {
            out.all_benches = true;
        } else if token == "--all-targets" {
            out.all_targets = true;
        }
        j += 1;
    }

    Ok(out)
}

fn normalize_crate_name(name: &str) -> String {
    name.replace('-', "_")
}

fn profile_env_prefix(profile: &str) -> Result<String> {
    ensure!(
        !profile.is_empty()
            && profile
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "invalid Cargo profile name `{profile}`"
    );
    Ok(format!(
        "CARGO_PROFILE_{}",
        profile.to_ascii_uppercase().replace('-', "_")
    ))
}

fn read_cargo_metadata_with_manifest(
    project_dir: &Path,
    manifest_path: Option<&Path>,
    toolchain: Option<&str>,
) -> Result<serde_json::Value> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(project_dir)
        .args(["metadata", "--format-version", "1", "--no-deps"]);
    toolchain::apply_toolchain_env(&mut cmd, toolchain);
    if let Some(manifest) = manifest_path {
        cmd.arg("--manifest-path").arg(manifest);
    }
    let out = cmd.output().context("cargo metadata")?;
    ensure!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    serde_json::from_slice(&out.stdout).context("parse cargo metadata")
}

fn resolve_default_crates(
    project_dir: &Path,
    manifest_path: Option<&Path>,
    metadata: &serde_json::Value,
    parsed: &ParsedCargoInvocation,
) -> Result<Vec<String>> {
    let mut selected = BTreeSet::new();

    for name in parsed
        .bins
        .iter()
        .chain(parsed.examples.iter())
        .chain(parsed.tests.iter())
        .chain(parsed.benches.iter())
    {
        selected.insert(normalize_crate_name(name));
    }

    let has_explicit_target_filter = parsed.lib_only
        || parsed.all_bins
        || parsed.all_examples
        || parsed.all_tests
        || parsed.all_benches
        || parsed.all_targets
        || !parsed.bins.is_empty()
        || !parsed.examples.is_empty()
        || !parsed.tests.is_empty()
        || !parsed.benches.is_empty();
    let is_test_subcmd = matches!(parsed.subcommand.as_str(), "test" | "t");
    let is_bench_subcmd = parsed.subcommand == "bench";
    let want_all_bins = parsed.all_targets
        || parsed.all_bins
        || (!has_explicit_target_filter)
        || (parsed.all_tests && parsed.bins.is_empty());
    let want_all_examples = parsed.all_targets || parsed.all_examples;
    let want_all_tests =
        parsed.all_targets || parsed.all_tests || (is_test_subcmd && !has_explicit_target_filter);
    let want_all_benches = parsed.all_targets
        || parsed.all_benches
        || (is_bench_subcmd && !has_explicit_target_filter);
    // Always include in-scope library targets so named binaries, integration
    // tests, examples, and benchmarks that depend on their package's `lib.rs`
    // also get obfuscated library code.
    let want_libs = true;

    let packages = metadata["packages"]
        .as_array()
        .context("cargo metadata has no packages")?;
    let default_members = metadata["workspace_default_members"]
        .as_array()
        .context("cargo metadata has no workspace_default_members")?;

    let effective_manifest = match manifest_path {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => project_dir.join(p),
        None => project_dir.join("Cargo.toml"),
    };
    let canonical_manifest = fs::canonicalize(&effective_manifest).ok();

    let mut matched_root_id: Option<&str> = None;
    if let Some(canon) = &canonical_manifest {
        for pkg in packages {
            if let Some(mp) = pkg["manifest_path"].as_str() {
                if fs::canonicalize(mp).ok().as_ref() == Some(canon) {
                    matched_root_id = pkg["id"].as_str();
                    break;
                }
            }
        }
    }

    for pkg in packages {
        let pkg_name = pkg["name"].as_str().unwrap_or("");
        let pkg_id = pkg["id"].as_str().unwrap_or("");
        let in_scope = if !parsed.packages.is_empty() {
            parsed.packages.iter().any(|p| p == pkg_name)
        } else if parsed.workspace {
            true
        } else if let Some(root_id) = matched_root_id {
            pkg_id == root_id
        } else {
            default_members.iter().any(|m| m.as_str() == Some(pkg_id))
        };
        if !in_scope {
            continue;
        }
        if let Some(targets) = pkg["targets"].as_array() {
            for target in targets {
                let Some(kinds) = target["kind"].as_array() else {
                    continue;
                };
                let is_lib = kinds.iter().any(|k| {
                    matches!(
                        k.as_str(),
                        Some("lib" | "rlib" | "cdylib" | "dylib" | "staticlib")
                    )
                });
                let is_bin = kinds.iter().any(|k| k.as_str() == Some("bin"));
                let is_example = kinds.iter().any(|k| k.as_str() == Some("example"));
                let is_test = kinds.iter().any(|k| k.as_str() == Some("test"));
                let is_bench = kinds.iter().any(|k| k.as_str() == Some("bench"));
                let include = (want_libs && is_lib)
                    || (want_all_bins && is_bin)
                    || (want_all_examples && is_example)
                    || (want_all_tests && is_test)
                    || (want_all_benches && is_bench);
                if include {
                    if let Some(name) = target["name"].as_str() {
                        selected.insert(normalize_crate_name(name));
                    }
                }
            }
        }
    }

    ensure!(
        !selected.is_empty(),
        "lyra cargo could not determine which crate(s) to obfuscate; pass --obfuscate-crate <CRATE>"
    );
    Ok(selected.into_iter().collect())
}

fn build_forwarded_cargo_args(
    raw: &[OsString],
    parsed: &ParsedCargoInvocation,
    resolved_target: &str,
) -> Vec<OsString> {
    let start = usize::from(parsed.has_leading_toolchain);
    if parsed.target.is_some() {
        return raw[start..].to_vec();
    }
    let mut forwarded = Vec::with_capacity(raw.len().saturating_sub(start) + 2);
    forwarded.extend_from_slice(&raw[start..=parsed.subcommand_index]);
    forwarded.push(OsString::from("--target"));
    forwarded.push(OsString::from(resolved_target));
    forwarded.extend_from_slice(&raw[parsed.subcommand_index + 1..]);
    forwarded
}

fn resolve_selected_packages(
    metadata: &serde_json::Value,
    crates_to_obfuscate: &[String],
) -> Vec<String> {
    let crate_set: BTreeSet<&str> = crates_to_obfuscate.iter().map(String::as_str).collect();
    let mut pkgs = BTreeSet::new();
    if let Some(packages) = metadata["packages"].as_array() {
        for pkg in packages {
            let Some(pkg_name) = pkg["name"].as_str() else {
                continue;
            };
            if crate_set.contains(normalize_crate_name(pkg_name).as_str()) {
                pkgs.insert(pkg_name.to_owned());
                continue;
            }
            if let Some(targets) = pkg["targets"].as_array() {
                for target in targets {
                    if let Some(tname) = target["name"].as_str() {
                        if crate_set.contains(normalize_crate_name(tname).as_str()) {
                            pkgs.insert(pkg_name.to_owned());
                            break;
                        }
                    }
                }
            }
        }
    }
    pkgs.into_iter().collect()
}

fn compute_cargo_state_fingerprint(
    crates_to_obfuscate: &[String],
    encoded_flags: &str,
    seed: Option<u64>,
    resolved_target: &str,
    profile_key: &str,
    rustc_release: &str,
    rustc_llvm: &str,
    lyra_exe: &Path,
) -> Option<String> {
    // Non-deterministic OS-entropy builds must never reuse prior obfuscated artifacts.
    let seed = seed?;
    let mut h = Sha256::new();
    h.update(b"lyra-cargo-state-v2\0");
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update(b"\0");
    h.update(rustc_release.as_bytes());
    h.update(b"\0");
    h.update(rustc_llvm.as_bytes());
    h.update(b"\0");
    h.update(resolved_target.as_bytes());
    h.update(b"\0");
    h.update(profile_key.as_bytes());
    h.update(b"\0");
    h.update(seed.to_le_bytes());
    h.update(b"\0");
    h.update(encoded_flags.as_bytes());
    h.update(b"\0");
    for c in crates_to_obfuscate {
        h.update(c.as_bytes());
        h.update(b",");
    }
    if let Ok(meta) = fs::metadata(lyra_exe) {
        h.update(meta.len().to_le_bytes());
        if let Ok(mtime) = meta.modified() {
            if let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH) {
                h.update(dur.as_secs().to_le_bytes());
                h.update(dur.subsec_nanos().to_le_bytes());
            }
        }
    }
    Some(format!("{:x}", h.finalize()))
}

fn state_file_path(
    metadata: &serde_json::Value,
    resolved_target: &str,
    profile_key: &str,
) -> Option<PathBuf> {
    let target_dir = metadata["target_directory"].as_str()?;
    let sanitize = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    Some(PathBuf::from(target_dir).join(format!(
        ".lyra-cargo-state-{}-{}.txt",
        sanitize(resolved_target),
        sanitize(profile_key)
    )))
}

fn detected_profile_key(parsed: &ParsedCargoInvocation, raw_args: &[OsString]) -> String {
    if let Some(p) = &parsed.profile {
        return p.clone();
    }
    if raw_args.iter().any(|a| a == "--release" || a == "-r") {
        return "release".to_owned();
    }
    match parsed.subcommand.as_str() {
        "bench" => "bench".to_owned(),
        "test" | "t" => "test".to_owned(),
        _ => "dev".to_owned(),
    }
}

pub(crate) fn run(raw: &[OsString]) -> Result<()> {
    let mut args = match CargoArgs::try_parse_from(
        std::iter::once(OsString::from("lyra cargo")).chain(raw.iter().cloned()),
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

    args.seed = args.passes.resolve_profile(args.seed)?;
    let parsed = parse_cargo_invocation(&args.cargo_args)?;

    let project_dir = match &args.project {
        Some(dir) => dir.clone(),
        None => std::env::current_dir().context("resolve current working directory")?,
    };
    ensure!(
        project_dir.is_dir(),
        "Project directory does not exist: {}",
        project_dir.display()
    );
    if parsed.manifest_path.is_none() {
        ensure!(
            project_dir.join("Cargo.toml").is_file(),
            "Not a valid Rust project (missing Cargo.toml in {}): pass --project DIR or --manifest-path",
            project_dir.display()
        );
    }

    let cli_toolchain = args
        .toolchain
        .as_deref()
        .map(toolchain::normalize_toolchain_name)
        .transpose()?;
    let resolved_toolchain = match (&cli_toolchain, &parsed.toolchain) {
        (Some(cli_tc), Some(plus_tc)) => {
            ensure!(
                cli_tc == plus_tc,
                "conflicting Rust toolchains: --toolchain `{cli_tc}` != `+{plus_tc}`"
            );
            Some(cli_tc.clone())
        }
        (Some(tc), None) | (None, Some(tc)) => Some(tc.clone()),
        (None, None) => None,
    };

    let rustc_info =
        toolchain::ensure_compatible_rustc(resolved_toolchain.as_deref(), Some(&project_dir))?;

    let resolved_target = match (&args.target, &parsed.target) {
        (Some(lyra_t), Some(cargo_t)) => {
            ensure!(
                lyra_t == cargo_t,
                "conflicting targets: lyra cargo --target `{lyra_t}` != Cargo --target `{cargo_t}`"
            );
            lyra_t.clone()
        }
        (Some(lyra_t), None) => lyra_t.clone(),
        (None, Some(cargo_t)) => cargo_t.clone(),
        (None, None) => rustc_info.host.clone(),
    };

    let metadata = read_cargo_metadata_with_manifest(
        &project_dir,
        parsed.manifest_path.as_deref(),
        resolved_toolchain.as_deref(),
    )?;
    crate::protect_profile_from_cargo_cleanup(&args.passes, &metadata)?;

    let crates_to_obfuscate: Vec<String> = if !args.obfuscate_crate.is_empty() {
        let mut seen = BTreeSet::new();
        args.obfuscate_crate
            .iter()
            .map(|c| normalize_crate_name(c))
            .filter(|c| seen.insert(c.clone()))
            .collect()
    } else {
        resolve_default_crates(
            &project_dir,
            parsed.manifest_path.as_deref(),
            &metadata,
            &parsed,
        )?
    };

    let real_linker = crate::find_real_linker(&resolved_target)?;
    let shim_path = crate::find_self_bin("lyra_linker")?;
    let wrapper_path = crate::find_self_bin("lyra_wrapper")?;
    let lyra_exe = std::env::current_exe().context("current_exe")?;
    let llvm_bin = crate::find_llvm_project_bin().context(
        "Could not locate prepared LLVM 23 SDK bin directory; set LYRA_LLVM_BIN or LLVM_SYS_231_PREFIX",
    )?;
    let llc_abs = crate::absolutize(&llvm_bin.join(crate::exe_name("llc")))?;
    let llvm_ar_abs = crate::absolutize(&llvm_bin.join(crate::exe_name("llvm-ar")))?;

    let work = WorkDir::create(&std::env::temp_dir(), args.keep_temps)?;
    let obf_dir = work.path().join("obf");
    fs::create_dir_all(&obf_dir).context("creating obfuscation staging dir")?;

    let encoded_flags = argument_codec::encode(&args.passes.internal_args())?;
    let profile_key = detected_profile_key(&parsed, &args.cargo_args);
    let desired_state = compute_cargo_state_fingerprint(
        &crates_to_obfuscate,
        &encoded_flags,
        args.seed,
        &resolved_target,
        &profile_key,
        &rustc_info.release,
        &rustc_info.llvm_version,
        &lyra_exe,
    );
    let state_path = state_file_path(&metadata, &resolved_target, &profile_key);

    if args.clean {
        let mut clean = Command::new("cargo");
        clean.current_dir(&project_dir).arg("clean");
        toolchain::apply_toolchain_env(&mut clean, resolved_toolchain.as_deref());
        if let Some(manifest) = &parsed.manifest_path {
            clean.arg("--manifest-path").arg(manifest);
        }
        let status = clean.status().context("cargo clean")?;
        ensure!(status.success(), "cargo clean failed ({status})");
    } else if let Some(path) = &state_path {
        let previous = fs::read_to_string(path).ok().map(|s| s.trim().to_owned());
        let needs_invalidation = match (&desired_state, &previous) {
            (Some(want), Some(prev)) => want != prev,
            _ => true,
        };
        if needs_invalidation {
            let selected_pkgs = resolve_selected_packages(&metadata, &crates_to_obfuscate);
            if !selected_pkgs.is_empty() {
                let mut clean = Command::new("cargo");
                clean
                    .current_dir(&project_dir)
                    .arg("clean")
                    .arg("--target")
                    .arg(&resolved_target);
                toolchain::apply_toolchain_env(&mut clean, resolved_toolchain.as_deref());
                if let Some(manifest) = &parsed.manifest_path {
                    clean.arg("--manifest-path").arg(manifest);
                }
                if let Some(custom_profile) = &parsed.profile {
                    clean.arg("--profile").arg(custom_profile);
                } else if profile_key == "release" {
                    clean.arg("--release");
                }
                for pkg in &selected_pkgs {
                    clean.arg("-p").arg(pkg);
                }
                // Best-effort targeted package clean; keeps dependency crates cached.
                let _ = clean.status();
            }
        }
        let _ = fs::remove_file(path);
    }

    let forwarded = build_forwarded_cargo_args(&args.cargo_args, &parsed, &resolved_target);
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&project_dir);
    toolchain::apply_toolchain_env(&mut cmd, resolved_toolchain.as_deref());
    cmd.env("RUSTC_WRAPPER", &wrapper_path);
    cmd.env("LYRA_OBFUSCATE_CRATES", crates_to_obfuscate.join(","));
    cmd.env("LYRA_OBF_DIR", &obf_dir);
    cmd.env("LYRA_MULTI_UNIT", "1");
    cmd.env("LYRA_LYRA_EXE", &lyra_exe);
    cmd.env("LYRA_LLC", &llc_abs);
    cmd.env("LYRA_LLVM_AR", &llvm_ar_abs);
    cmd.env("LYRA_TARGET", &resolved_target);
    cmd.env("LYRA_OBFUSCATE_FLAGS", &encoded_flags);
    cmd.env("LYRA_LINKER_SHIM", &shim_path);
    cmd.env("LYRA_REAL_LINKER", &real_linker);
    if std::env::var_os("LYRA_COLOR").is_none() {
        cmd.env("LYRA_COLOR", crate::logging::child_color_env());
    }

    for profile in ["RELEASE", "DEV", "TEST", "BENCH"] {
        cmd.env(format!("CARGO_PROFILE_{profile}_LTO"), "off");
        cmd.env(format!("CARGO_PROFILE_{profile}_CODEGEN_UNITS"), "1");
    }
    if let Some(custom_profile) = &parsed.profile {
        let prefix = profile_env_prefix(custom_profile)?;
        cmd.env(format!("{prefix}_LTO"), "off");
        cmd.env(format!("{prefix}_CODEGEN_UNITS"), "1");
    }
    if args.verbose_link {
        cmd.env("LYRA_DEBUG", "1");
    }
    if let Some(seed) = args.seed {
        cmd.env("LYRA_SEED", seed.to_string());
    }
    cmd.args(&forwarded);

    tracing::info!(
        target: "lyra::cargo",
        subcommand = %parsed.subcommand,
        target = %resolved_target,
        crates = %crates_to_obfuscate.join(","),
        "invoking cargo"
    );
    let status = cmd.status().context("execute cargo via lyra_wrapper")?;
    if !status.success() {
        bail!(
            "lyra cargo command `cargo {}` failed ({})",
            forwarded
                .iter()
                .map(|a| a.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" "),
            status
        );
    }
    if let (Some(path), Some(fp)) = (&state_path, &desired_state) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(path, fp);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_subcommand_target_profile_and_stops_at_inner_separator() {
        let raw = os(&[
            "--locked",
            "test",
            "--release",
            "--profile=dist-fast",
            "--package",
            "alpha",
            "--bin",
            "demo-bin",
            "--",
            "--target",
            "not-a-cargo-target",
            "--nocapture",
        ]);
        let parsed = parse_cargo_invocation(&raw).unwrap();
        assert_eq!(parsed.subcommand_index, 1);
        assert_eq!(parsed.subcommand, "test");
        assert_eq!(parsed.target, None);
        assert_eq!(parsed.profile.as_deref(), Some("dist-fast"));
        assert_eq!(parsed.packages, vec!["alpha"]);
        assert_eq!(parsed.bins, vec!["demo-bin"]);
        assert_eq!(
            profile_env_prefix("dist-fast").unwrap(),
            "CARGO_PROFILE_DIST_FAST"
        );

        let forwarded = build_forwarded_cargo_args(&raw, &parsed, "aarch64-apple-darwin");
        assert_eq!(
            forwarded[..4],
            os(&["--locked", "test", "--target", "aarch64-apple-darwin"])
        );
        // Inner `-- --target not-a-cargo-target` remains verbatim after `--`.
        assert_eq!(forwarded.last().unwrap(), OsStr::new("--nocapture"));
    }

    #[test]
    fn preserves_explicit_target_and_rejects_unsupported_subcommands() {
        let raw = os(&["build", "--release", "--target=x86_64-unknown-linux-musl"]);
        let parsed = parse_cargo_invocation(&raw).unwrap();
        assert_eq!(parsed.target.as_deref(), Some("x86_64-unknown-linux-musl"));
        assert_eq!(
            build_forwarded_cargo_args(&raw, &parsed, "x86_64-unknown-linux-musl"),
            raw
        );

        let err = parse_cargo_invocation(&os(&["publish", "--dry-run"])).unwrap_err();
        assert!(err.to_string().contains("unsupported Cargo subcommand"));

        let nightly_raw = os(&["+nightly", "build", "--release"]);
        let nightly = parse_cargo_invocation(&nightly_raw).unwrap();
        assert_eq!(nightly.toolchain.as_deref(), Some("nightly"));
        assert!(nightly.has_leading_toolchain);
        assert_eq!(nightly.subcommand, "build");
        assert_eq!(
            build_forwarded_cargo_args(&nightly_raw, &nightly, "aarch64-apple-darwin"),
            os(&["build", "--target", "aarch64-apple-darwin", "--release"])
        );

        let err = parse_cargo_invocation(&os(&["+", "build"])).unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn rejects_multiple_conflicting_targets_and_invalid_profile_names() {
        let err = parse_cargo_invocation(&os(&[
            "build",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--target=aarch64-unknown-linux-gnu",
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("single --target"));
        assert!(profile_env_prefix("bad;name").is_err());
    }

    #[test]
    fn resolves_multi_target_bins_tests_examples_and_all_targets() {
        let metadata = serde_json::json!({
            "packages": [{
                "id": "demo 0.1.0",
                "name": "demo",
                "manifest_path": "/nonexistent/Cargo.toml",
                "targets": [
                    { "name": "demo-core", "kind": ["lib"] },
                    { "name": "demo-cli", "kind": ["bin"] },
                    { "name": "demo-tool", "kind": ["bin"] },
                    { "name": "integration-suite", "kind": ["test"] },
                    { "name": "sample-ex", "kind": ["example"] },
                    { "name": "perf-bench", "kind": ["bench"] },
                    { "name": "build-script-build", "kind": ["custom-build"] }
                ]
            }],
            "workspace_default_members": ["demo 0.1.0"]
        });
        let dummy = Path::new("/nonexistent");

        let p_test = parse_cargo_invocation(&os(&["test", "--release"])).unwrap();
        assert_eq!(
            resolve_default_crates(dummy, None, &metadata, &p_test).unwrap(),
            vec!["demo_cli", "demo_core", "demo_tool", "integration_suite"]
        );

        let p_one_test =
            parse_cargo_invocation(&os(&["test", "--release", "--test", "integration-suite"]))
                .unwrap();
        assert_eq!(p_one_test.tests, vec!["integration-suite"]);
        assert_eq!(
            resolve_default_crates(dummy, None, &metadata, &p_one_test).unwrap(),
            vec!["demo_core", "integration_suite"]
        );

        let p_all = parse_cargo_invocation(&os(&["build", "--all-targets"])).unwrap();
        assert!(p_all.all_targets);
        assert_eq!(
            resolve_default_crates(dummy, None, &metadata, &p_all).unwrap(),
            vec![
                "demo_cli",
                "demo_core",
                "demo_tool",
                "integration_suite",
                "perf_bench",
                "sample_ex"
            ]
        );

        let p_ex = parse_cargo_invocation(&os(&["build", "--examples"])).unwrap();
        assert_eq!(
            resolve_default_crates(dummy, None, &metadata, &p_ex).unwrap(),
            vec!["demo_core", "sample_ex"]
        );

        let p_lib = parse_cargo_invocation(&os(&["test", "--lib"])).unwrap();
        assert_eq!(
            resolve_default_crates(dummy, None, &metadata, &p_lib).unwrap(),
            vec!["demo_core"]
        );
    }

    #[test]
    fn state_fingerprint_tracks_flags_seed_crates_and_toolchain() {
        let dummy_exe = Path::new("/nonexistent/lyra");
        let crates = vec!["app".to_owned()];
        assert!(compute_cargo_state_fingerprint(
            &crates,
            "balanced",
            None,
            "x86_64-unknown-linux-gnu",
            "release",
            "1.100.1",
            "23.1.5",
            dummy_exe,
        )
        .is_none());

        let base = compute_cargo_state_fingerprint(
            &crates,
            "balanced",
            Some(42),
            "x86_64-unknown-linux-gnu",
            "release",
            "1.100.1",
            "23.1.5",
            dummy_exe,
        )
        .unwrap();
        let diff_flags = compute_cargo_state_fingerprint(
            &crates,
            "max-nonlinear",
            Some(42),
            "x86_64-unknown-linux-gnu",
            "release",
            "1.100.1",
            "23.1.5",
            dummy_exe,
        )
        .unwrap();
        let diff_seed = compute_cargo_state_fingerprint(
            &crates,
            "balanced",
            Some(7),
            "x86_64-unknown-linux-gnu",
            "release",
            "1.100.1",
            "23.1.5",
            dummy_exe,
        )
        .unwrap();
        let diff_toolchain = compute_cargo_state_fingerprint(
            &crates,
            "balanced",
            Some(42),
            "x86_64-unknown-linux-gnu",
            "release",
            "1.102.0-nightly",
            "23.1.8",
            dummy_exe,
        )
        .unwrap();
        assert_ne!(base, diff_flags);
        assert_ne!(base, diff_seed);
        assert_ne!(base, diff_toolchain);
    }
}
