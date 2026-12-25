// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Environment and SDK diagnostics for `lyra doctor`.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Result};
use clap::Parser;
use serde::Serialize;

use crate::clang;
use crate::toolchain::{self, ToolchainCompatibility, EXPECTED_LLVM_MAJOR, PINNED_RUST_VERSION};

#[derive(Debug, Parser)]
#[command(
    name = "lyra doctor",
    about = "Diagnose Lyra binaries, prepared LLVM 23.1.6 SDK, full-LTO LLD, and Rust toolchain (stable 1.101.0 or LLVM-23 nightly)"
)]
struct DoctorArgs {
    /// Override LLVM SDK bin directory (defaults to LYRA_LLVM_BIN or LLVM_SYS_231_PREFIX/bin).
    #[arg(long, value_name = "DIR")]
    llvm_bin: Option<PathBuf>,
    /// Rust toolchain to probe (e.g. `nightly`, `nightly-2026-12-16`, or `1.101.0`).
    #[arg(long, value_name = "TOOLCHAIN")]
    toolchain: Option<String>,
    /// Emit machine-readable JSON diagnostics.
    #[arg(long)]
    json: bool,
    /// Fail if the prepared SDK lacks full-LTO static LLD support (`--with-lld`).
    #[arg(long)]
    require_lto: bool,
    /// Fail if a compatible LLVM-23 Rust toolchain is missing or mismatched.
    #[arg(long)]
    require_rust: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Serialize)]
struct CheckItem {
    id: &'static str,
    status: CheckStatus,
    required: bool,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remediation: Option<String>,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    schema_version: u32,
    version: &'static str,
    os: &'static str,
    arch: &'static str,
    ok: bool,
    checks: Vec<CheckItem>,
}

impl DoctorReport {
    fn counts(&self) -> (usize, usize, usize) {
        let mut pass = 0;
        let mut warn = 0;
        let mut fail = 0;
        for item in &self.checks {
            match item.status {
                CheckStatus::Pass => pass += 1,
                CheckStatus::Warn => warn += 1,
                CheckStatus::Fail => fail += 1,
            }
        }
        (pass, warn, fail)
    }

    fn emit_tracing(&self) {
        tracing::info!(
            target: "lyra::doctor",
            version = self.version,
            os = self.os,
            arch = self.arch,
            "environment diagnostics"
        );
        for item in &self.checks {
            let detail = item.detail.as_str();
            match item.status {
                CheckStatus::Pass => {
                    tracing::info!(
                        target: "lyra::doctor",
                        status = "ok",
                        "{}: {}",
                        item.id,
                        detail
                    );
                }
                CheckStatus::Warn => {
                    tracing::warn!(
                        target: "lyra::doctor",
                        status = "warn",
                        "{}: {}",
                        item.id,
                        detail
                    );
                }
                CheckStatus::Fail => {
                    tracing::error!(
                        target: "lyra::doctor",
                        status = "fail",
                        "{}: {}",
                        item.id,
                        detail
                    );
                }
            }
            if let Some(remediation) = &item.remediation {
                tracing::info!(
                    target: "lyra::doctor",
                    status = "skip",
                    "fix ({}): {}",
                    item.id,
                    remediation
                );
            }
        }
        let (pass, warn, fail) = self.counts();
        let warn_word = if warn == 1 { "warning" } else { "warnings" };
        if self.ok {
            tracing::info!(
                target: "lyra::doctor",
                status = "done",
                passed = pass,
                warnings = warn,
                failed = fail,
                "ready ({pass} passed, {warn} {warn_word}, {fail} failed)"
            );
        } else {
            tracing::error!(
                target: "lyra::doctor",
                status = "fail",
                passed = pass,
                warnings = warn,
                failed = fail,
                "not ready ({pass} passed, {warn} {warn_word}, {fail} failed)"
            );
        }
    }

    #[cfg(test)]
    fn render_text(&self) -> String {
        let mut out = format!(
            "lyra doctor (lyra-ir {}, os={}, arch={})\n",
            self.version, self.os, self.arch
        );
        for item in &self.checks {
            let tag = match item.status {
                CheckStatus::Pass => "OK  ",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
            };
            out.push_str(&format!("  [{tag}] {}: {}\n", item.id, item.detail));
            if let Some(remediation) = &item.remediation {
                out.push_str(&format!("         fix: {remediation}\n"));
            }
        }
        let (pass, warn, fail) = self.counts();
        let state = if self.ok { "ready" } else { "not ready" };
        let warn_word = if warn == 1 { "warning" } else { "warnings" };
        out.push_str(&format!(
            "Status: {state} ({pass} passed, {warn} {warn_word}, {fail} failed)\n"
        ));
        out
    }
}

pub(crate) fn run(raw: &[OsString]) -> Result<()> {
    let args = match DoctorArgs::try_parse_from(
        std::iter::once(OsString::from("lyra doctor")).chain(raw.iter().cloned()),
    ) {
        Ok(args) => args,
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayHelp => {
            error.print()?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };

    let resolved_toolchain = args
        .toolchain
        .as_deref()
        .map(toolchain::normalize_toolchain_name)
        .transpose()?;
    let current_exe = std::env::current_exe().ok();
    let report = diagnose(
        current_exe.as_deref(),
        args.llvm_bin.as_deref(),
        resolved_toolchain.as_deref(),
        args.require_lto,
        args.require_rust,
    );

    if args.json {
        crate::logging::write_stdout_line(&serde_json::to_string_pretty(&report)?)?;
    } else {
        report.emit_tracing();
    }

    if !report.ok {
        let (_, _, failed) = report.counts();
        bail!("lyra doctor found {failed} failed required check(s)");
    }
    Ok(())
}

fn diagnose(
    current_exe: Option<&Path>,
    cli_llvm_bin: Option<&Path>,
    toolchain: Option<&str>,
    require_lto: bool,
    require_rust: bool,
) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Sibling Lyra binaries
    checks.push(check_lyra_binaries(current_exe));

    // 2. Prepared LLVM SDK path resolution
    let (sdk_check, resolved_sdk) = check_llvm_sdk_path(cli_llvm_bin);
    checks.push(sdk_check);

    // 3. SDK receipt (schema 4 + both LLVM 23.1.6 patch hashes)
    let (receipt_check, parsed_receipt) = match &resolved_sdk {
        Some((prefix, _)) => check_llvm_sdk_receipt(prefix),
        None => (
            CheckItem {
                id: "llvm_sdk_receipt",
                status: CheckStatus::Fail,
                required: true,
                detail: "skipped (no LLVM SDK directory resolved)".into(),
                remediation: Some(
                    "Set LYRA_LLVM_BIN=<prepared-llvm-prefix>/bin and prepare with scripts/build_llvm.py.".into(),
                ),
            },
            None,
        ),
    };
    checks.push(receipt_check);

    // 4. Prepared llc & clang version probes
    checks.push(match &resolved_sdk {
        Some((_, bin)) => check_llvm_tools(bin),
        None => CheckItem {
            id: "llvm_tools",
            status: CheckStatus::Fail,
            required: true,
            detail: "skipped (no LLVM SDK directory resolved)".into(),
            remediation: Some("Set LYRA_LLVM_BIN=<prepared-llvm-prefix>/bin.".into()),
        },
    });

    // 5. Optional full-LTO static LLD receipt
    checks.push(check_full_lto(
        resolved_sdk.as_ref().map(|(prefix, _)| prefix.as_path()),
        parsed_receipt.as_ref(),
        require_lto,
    ));

    // 6. Rust toolchain (stable 1.101.0 or LLVM-23 nightly; required for Cargo mode)
    checks.push(check_rust_toolchain(require_rust, toolchain));

    // 7. CMake/Ninja availability (informational for `lyra cmake`)
    checks.push(check_cmake_ninja());

    // 8. C/C++ annotation header discovery (informational for `lyra cc`/`cmake`/`compile-commands`)
    checks.push(check_c_header(current_exe));

    // 9. macOS SDKROOT check
    #[cfg(target_os = "macos")]
    checks.push(check_macos_sdkroot());

    let ok = checks.iter().all(|c| c.status != CheckStatus::Fail);
    DoctorReport {
        schema_version: 1,
        version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        ok,
        checks,
    }
}

fn is_regular_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn check_lyra_binaries(current_exe: Option<&Path>) -> CheckItem {
    let Some(exe) = current_exe else {
        return CheckItem {
            id: "lyra_binaries",
            status: CheckStatus::Fail,
            required: true,
            detail: "unable to resolve current executable path".into(),
            remediation: Some(
                "Invoke lyra from an installed directory containing lyra, lyra_wrapper, and lyra_linker.".into(),
            ),
        };
    };
    let Some(dir) = exe.parent() else {
        return CheckItem {
            id: "lyra_binaries",
            status: CheckStatus::Fail,
            required: true,
            detail: format!("executable {} has no parent directory", exe.display()),
            remediation: Some(
                "Keep lyra, lyra_wrapper, and lyra_linker together in the same directory.".into(),
            ),
        };
    };
    let suffix = std::env::consts::EXE_SUFFIX;
    let required_bins = [
        format!("lyra_wrapper{suffix}"),
        format!("lyra_linker{suffix}"),
    ];
    let missing: Vec<String> = required_bins
        .into_iter()
        .filter(|name| !is_regular_executable(&dir.join(name)))
        .collect();
    if missing.is_empty() {
        CheckItem {
            id: "lyra_binaries",
            status: CheckStatus::Pass,
            required: true,
            detail: format!(
                "lyra, lyra_wrapper, and lyra_linker present in {}",
                dir.display()
            ),
            remediation: None,
        }
    } else {
        CheckItem {
            id: "lyra_binaries",
            status: CheckStatus::Fail,
            required: true,
            detail: format!(
                "missing sibling executable(s) {} in {}",
                missing.join(", "),
                dir.display()
            ),
            remediation: Some(
                "Build all binaries with `cargo build --release --locked --bins` and keep lyra, lyra_wrapper, and lyra_linker in the same directory.".into(),
            ),
        }
    }
}

fn resolve_sdk_bin(cli_llvm_bin: Option<&Path>) -> Option<(PathBuf, &'static str)> {
    if let Some(path) = cli_llvm_bin {
        return Some((path.to_path_buf(), "--llvm-bin"));
    }
    if let Some(val) = std::env::var_os("LYRA_LLVM_BIN").filter(|v| !v.is_empty()) {
        return Some((PathBuf::from(val), "LYRA_LLVM_BIN"));
    }
    if let Some(prefix) = std::env::var_os("LLVM_SYS_231_PREFIX").filter(|v| !v.is_empty()) {
        return Some((PathBuf::from(prefix).join("bin"), "LLVM_SYS_231_PREFIX/bin"));
    }
    None
}

fn check_llvm_sdk_path(cli_llvm_bin: Option<&Path>) -> (CheckItem, Option<(PathBuf, PathBuf)>) {
    let Some((candidate, source)) = resolve_sdk_bin(cli_llvm_bin) else {
        return (
            CheckItem {
                id: "llvm_sdk_path",
                status: CheckStatus::Fail,
                required: true,
                detail: "neither --llvm-bin, LYRA_LLVM_BIN, nor LLVM_SYS_231_PREFIX is set".into(),
                remediation: Some(
                    "Set `export LYRA_LLVM_BIN=<prepared-llvm-prefix>/bin` (prepared with `python3 scripts/build_llvm.py`).".into(),
                ),
            },
            None,
        );
    };
    let Ok(canonical_bin) = fs::canonicalize(&candidate) else {
        return (
            CheckItem {
                id: "llvm_sdk_path",
                status: CheckStatus::Fail,
                required: true,
                detail: format!("{} (from {source}) does not exist", candidate.display()),
                remediation: Some(
                    "Point LYRA_LLVM_BIN to an existing prepared LLVM 23.1.6 SDK bin directory."
                        .into(),
                ),
            },
            None,
        );
    };
    if !canonical_bin.is_dir() {
        return (
            CheckItem {
                id: "llvm_sdk_path",
                status: CheckStatus::Fail,
                required: true,
                detail: format!(
                    "{} (from {source}) is not a directory",
                    canonical_bin.display()
                ),
                remediation: Some(
                    "Point LYRA_LLVM_BIN to the SDK's `bin` directory, not a single executable."
                        .into(),
                ),
            },
            None,
        );
    }
    let Some(prefix) = canonical_bin.parent().map(Path::to_path_buf) else {
        return (
            CheckItem {
                id: "llvm_sdk_path",
                status: CheckStatus::Fail,
                required: true,
                detail: format!("{} has no parent SDK prefix", canonical_bin.display()),
                remediation: Some("Point LYRA_LLVM_BIN to `<prepared-llvm-prefix>/bin`.".into()),
            },
            None,
        );
    };
    let status = if source == "LLVM_SYS_231_PREFIX/bin" {
        CheckStatus::Warn
    } else {
        CheckStatus::Pass
    };
    let remediation = if source == "LLVM_SYS_231_PREFIX/bin" {
        Some(format!(
            "Export `LYRA_LLVM_BIN={}` explicitly so `lyra cc`, `lyra cmake`, and Cargo modes resolve the prepared SDK.",
            canonical_bin.display()
        ))
    } else {
        None
    };
    (
        CheckItem {
            id: "llvm_sdk_path",
            status,
            required: true,
            detail: format!("{} (via {source})", canonical_bin.display()),
            remediation,
        },
        Some((prefix, canonical_bin)),
    )
}

fn check_llvm_sdk_receipt(prefix: &Path) -> (CheckItem, Option<serde_json::Value>) {
    let receipt_path = prefix.join(".lyra-llvm-sdk.json");
    let bytes = match fs::read(&receipt_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return (
                CheckItem {
                    id: "llvm_sdk_receipt",
                    status: CheckStatus::Fail,
                    required: true,
                    detail: format!("cannot read {}: {err}", receipt_path.display()),
                    remediation: Some(
                        "Prepare a private LLVM 23.1.6 SDK with `python3 scripts/build_llvm.py --base-prefix <stock-prefix> --prefix <private-prefix>`.".into(),
                    ),
                },
                None,
            );
        }
    };
    let receipt = match clang::parse_sdk_receipt(&bytes) {
        Ok(val) => val,
        Err(err) => {
            return (
                CheckItem {
                    id: "llvm_sdk_receipt",
                    status: CheckStatus::Fail,
                    required: true,
                    detail: format!("malformed SDK receipt {}: {err}", receipt_path.display()),
                    remediation: Some(
                        "Re-prepare the private LLVM 23.1.6 SDK in a fresh prefix with `scripts/build_llvm.py`.".into(),
                    ),
                },
                None,
            );
        }
    };
    match clang::validate_sdk_receipt(&receipt) {
        Ok(()) => {
            let mode = receipt["identity"]["mode"].as_str().unwrap_or("unknown");
            (
                CheckItem {
                    id: "llvm_sdk_receipt",
                    status: CheckStatus::Pass,
                    required: true,
                    detail: format!(
                        "schema {}, LLVM {} ({mode}), CodeGenPrepare + Clang -MJ patches verified",
                        clang::SDK_SCHEMA,
                        clang::LLVM_VERSION
                    ),
                    remediation: None,
                },
                Some(receipt),
            )
        }
        Err(err) => (
            CheckItem {
                id: "llvm_sdk_receipt",
                status: CheckStatus::Fail,
                required: true,
                detail: format!("invalid SDK receipt: {err}"),
                remediation: Some(
                    "Re-prepare a schema-4 LLVM 23.1.6 SDK with `python3 scripts/build_llvm.py --base-prefix <stock-prefix> --prefix <private-prefix>`.".into(),
                ),
            },
            Some(receipt),
        ),
    }
}

fn check_llvm_tools(bin: &Path) -> CheckItem {
    let suffix = std::env::consts::EXE_SUFFIX;
    let llc = bin.join(format!("llc{suffix}"));
    let clang_exe = bin.join(format!("clang{suffix}"));
    let mut errors = Vec::new();
    if let Err(err) = clang::check_llc_version(&llc) {
        errors.push(format!("llc: {err}"));
    }
    if let Err(err) = clang::check_clang_version(&clang_exe) {
        errors.push(format!("clang: {err}"));
    }
    if errors.is_empty() {
        CheckItem {
            id: "llvm_tools",
            status: CheckStatus::Pass,
            required: true,
            detail: format!(
                "llc {} and clang {} verified",
                clang::LLVM_VERSION,
                clang::LLVM_VERSION
            ),
            remediation: None,
        }
    } else {
        CheckItem {
            id: "llvm_tools",
            status: CheckStatus::Fail,
            required: true,
            detail: errors.join("; "),
            remediation: Some(
                "Ensure LYRA_LLVM_BIN points to a complete prepared LLVM 23.1.6 SDK containing patched llc and clang.".into(),
            ),
        }
    }
}

fn check_full_lto(
    prefix: Option<&Path>,
    receipt: Option<&serde_json::Value>,
    required: bool,
) -> CheckItem {
    let fail_status = if required {
        CheckStatus::Fail
    } else {
        CheckStatus::Warn
    };
    let (Some(prefix), Some(receipt)) = (prefix, receipt) else {
        return CheckItem {
            id: "full_lto_lld",
            status: fail_status,
            required,
            detail: "unavailable (no valid LLVM SDK receipt)".into(),
            remediation: Some(
                "Prepare the SDK with `scripts/build_llvm.py --with-lld` to enable C/C++ full LTO."
                    .into(),
            ),
        };
    };
    match clang::validate_full_lto_receipt(prefix, receipt) {
        Ok(()) => CheckItem {
            id: "full_lto_lld",
            status: CheckStatus::Pass,
            required,
            detail: "static LLD receipt verified (ld.lld, ld64.lld, lld-link)".into(),
            remediation: None,
        },
        Err(err) => CheckItem {
            id: "full_lto_lld",
            status: fail_status,
            required,
            detail: format!("full LTO unavailable: {err}"),
            remediation: Some(
                "Re-run `scripts/build_llvm.py --with-lld` in a fresh owned prefix to enable C/C++ full LTO (`-flto=full`).".into(),
            ),
        },
    }
}

fn classify_rustc_check(
    info: &toolchain::RustcInfo,
    required: bool,
    explicit_toolchain: bool,
) -> CheckItem {
    let fail_status = if required || explicit_toolchain {
        CheckStatus::Fail
    } else {
        CheckStatus::Warn
    };
    match info.compatibility() {
        ToolchainCompatibility::PinnedStable => CheckItem {
            id: "rust_toolchain",
            status: CheckStatus::Pass,
            required: required || explicit_toolchain,
            detail: format!(
                "rustc {} (host {}, LLVM {})",
                info.release, info.host, info.llvm_version
            ),
            remediation: None,
        },
        ToolchainCompatibility::NightlyCompatible => CheckItem {
            id: "rust_toolchain",
            status: CheckStatus::Pass,
            required: required || explicit_toolchain,
            detail: format!(
                "rustc {} (host {}, LLVM {}; nightly supported with LLVM {})",
                info.release, info.host, info.llvm_version, EXPECTED_LLVM_MAJOR
            ),
            remediation: None,
        },
        ToolchainCompatibility::OtherCompatible => CheckItem {
            id: "rust_toolchain",
            status: CheckStatus::Warn,
            required: required || explicit_toolchain,
            detail: format!(
                "rustc {} (host {}, LLVM {}); compatible LLVM {}, pinned stable is {}",
                info.release,
                info.host,
                info.llvm_version,
                EXPECTED_LLVM_MAJOR,
                PINNED_RUST_VERSION
            ),
            remediation: Some(format!(
                "Use Rust {PINNED_RUST_VERSION} or an LLVM-{EXPECTED_LLVM_MAJOR} nightly (`export RUSTUP_TOOLCHAIN={PINNED_RUST_VERSION}` or `--toolchain nightly`)."
            )),
        },
        ToolchainCompatibility::IncompatibleLlvm => CheckItem {
            id: "rust_toolchain",
            status: fail_status,
            required: required || explicit_toolchain,
            detail: format!(
                "rustc {} emits LLVM {}, incompatible with Lyra's LLVM {} SDK",
                info.release, info.llvm_version, EXPECTED_LLVM_MAJOR
            ),
            remediation: Some(format!(
                "Select Rust {PINNED_RUST_VERSION} or a Rust nightly toolchain backed by LLVM {EXPECTED_LLVM_MAJOR} (`--toolchain {PINNED_RUST_VERSION}` or `--toolchain nightly`)."
            )),
        },
    }
}

fn check_rust_toolchain(required: bool, toolchain: Option<&str>) -> CheckItem {
    let explicit = toolchain.is_some();
    let fail_status = if required || explicit {
        CheckStatus::Fail
    } else {
        CheckStatus::Warn
    };
    match toolchain::probe_rustc(toolchain, None) {
        Ok(info) => classify_rustc_check(&info, required, explicit),
        Err(err) => CheckItem {
            id: "rust_toolchain",
            status: fail_status,
            required: required || explicit,
            detail: format!("rustc probe failed ({err}); Cargo mode unavailable"),
            remediation: Some(format!(
                "Install Rust {PINNED_RUST_VERSION} or an LLVM-{EXPECTED_LLVM_MAJOR} nightly via rustup (`rustup toolchain install {PINNED_RUST_VERSION} --profile minimal` or `rustup toolchain install nightly --profile minimal`)."
            )),
        },
    }
}

fn check_cmake_ninja() -> CheckItem {
    let has_cmake = Command::new("cmake")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let has_ninja = Command::new("ninja")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    match (has_cmake, has_ninja) {
        (true, true) => CheckItem {
            id: "cmake_ninja",
            status: CheckStatus::Pass,
            required: false,
            detail: "cmake and ninja available on PATH".into(),
            remediation: None,
        },
        (true, false) => CheckItem {
            id: "cmake_ninja",
            status: CheckStatus::Warn,
            required: false,
            detail: "cmake found, but ninja not found on PATH (`lyra cmake` uses Ninja by default)"
                .into(),
            remediation: Some(
                "Install Ninja or pass `-G <generator>` to `lyra cmake -- ...`.".into(),
            ),
        },
        _ => CheckItem {
            id: "cmake_ninja",
            status: CheckStatus::Warn,
            required: false,
            detail: "cmake not found on PATH (`lyra cmake` unavailable)".into(),
            remediation: Some("Install CMake and Ninja if using `lyra cmake`.".into()),
        },
    }
}

fn locate_c_header(current_exe: Option<&Path>, cwd: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(exe) = current_exe {
        if let Some(bin_dir) = exe.parent() {
            // Release bundle: <root>/lyra + <root>/include/lyra.h
            candidates.push(bin_dir.join("include").join("lyra.h"));
            if let Some(parent) = bin_dir.parent() {
                // Installed prefix: <prefix>/bin/lyra + <prefix>/include/lyra.h
                candidates.push(parent.join("include").join("lyra.h"));
                if let Some(grandparent) = parent.parent() {
                    // Cargo target dir: <repo>/target/<profile>/lyra + <repo>/include/lyra.h
                    candidates.push(grandparent.join("include").join("lyra.h"));
                }
            }
        }
    }
    if let Some(dir) = cwd {
        candidates.push(dir.join("include").join("lyra.h"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn check_c_header(current_exe: Option<&Path>) -> CheckItem {
    let cwd = std::env::current_dir().ok();
    match locate_c_header(current_exe, cwd.as_deref()) {
        Some(path) => CheckItem {
            id: "c_annotation_header",
            status: CheckStatus::Pass,
            required: false,
            detail: format!("include/lyra.h found at {}", path.display()),
            remediation: None,
        },
        None => CheckItem {
            id: "c_annotation_header",
            status: CheckStatus::Warn,
            required: false,
            detail: "include/lyra.h not found near binary or working directory (optional C/C++ annotation macros)".into(),
            remediation: Some(
                "Keep the bundled include/lyra.h directory beside the Lyra binaries or pass -I<lyra-root>/include when compiling C/C++ with LYRA_* macros.".into(),
            ),
        },
    }
}

#[cfg(target_os = "macos")]
fn check_macos_sdkroot() -> CheckItem {
    if let Some(sdkroot) = std::env::var_os("SDKROOT").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(&sdkroot);
        if path.is_dir() {
            return CheckItem {
                id: "macos_sdkroot",
                status: CheckStatus::Pass,
                required: false,
                detail: format!("SDKROOT={}", path.display()),
                remediation: None,
            };
        }
        return CheckItem {
            id: "macos_sdkroot",
            status: CheckStatus::Warn,
            required: false,
            detail: format!("SDKROOT={} does not exist", path.display()),
            remediation: Some(
                "Run `export SDKROOT=\"$(xcrun --sdk macosx --show-sdk-path)\"`.".into(),
            ),
        };
    }
    let xcrun_ok = Command::new("xcrun")
        .args(["--sdk", "macosx", "--show-sdk-path"])
        .output()
        .is_ok_and(|o| o.status.success());
    CheckItem {
        id: "macos_sdkroot",
        status: CheckStatus::Warn,
        required: false,
        detail: if xcrun_ok {
            "SDKROOT is unset (Xcode SDK is installed)".into()
        } else {
            "SDKROOT is unset and xcrun failed".into()
        },
        remediation: Some(
            "Run `export SDKROOT=\"$(xcrun --sdk macosx --show-sdk-path)\"` before running Clang/CMake/Cargo builds on macOS.".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workdir::WorkDir;
    use sha2::{Digest, Sha256};

    fn sha256_bytes(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        format!("{:x}", h.finalize())
    }

    fn write_stub_exe(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(path, perms).unwrap();
        }
    }

    fn create_fake_sdk(prefix: &Path, with_lto: bool) {
        fs::create_dir_all(prefix.join("bin")).unwrap();
        fs::create_dir_all(prefix.join("lib")).unwrap();
        let archive = if cfg!(windows) {
            "lib/LLVMCodeGen.lib"
        } else {
            "lib/libLLVMCodeGen.a"
        };
        let linker = format!("bin/lld{}", std::env::consts::EXE_SUFFIX);
        let archive_bytes = b"fake codegen archive";
        let linker_bytes = b"fake lld binary";
        fs::write(prefix.join(archive), archive_bytes).unwrap();
        fs::write(prefix.join(&linker), linker_bytes).unwrap();
        let archive_hash = sha256_bytes(archive_bytes);
        let linker_hash = sha256_bytes(linker_bytes);

        let mut receipt = serde_json::json!({
            "complete": true,
            "identity": {
                "schema": clang::SDK_SCHEMA,
                "version": clang::LLVM_VERSION,
                "patch_sha256": "f583bab89c7b7be3c28b65473bb359798a46a69a7a1f1163392222508f8dbd8f",
                "clang_patch_sha256": "4b78cb988aaa55ff6d085ef0faae3e427c4666392f835320092684db942d2aa8",
                "mode": "targeted"
            },
            "regressions": ["static_alloca", "nonstatic_control", "clang_driver_outputs"],
            "outputs": {}
        });
        if with_lto {
            receipt["outputs"][archive] = archive_hash.clone().into();
            receipt["outputs"][&linker] = linker_hash.clone().into();
            receipt["lto"] = serde_json::json!({
                "schema": 1,
                "llvm_linkage": "static",
                "codegen_archive": archive,
                "codegen_sha256": archive_hash,
                "linker": linker,
                "linker_sha256": linker_hash,
                "flavors": {},
                "regressions": ["full_lto_native"]
            });
            for (flavor, name) in [
                ("elf", "ld.lld"),
                ("macho", "ld64.lld"),
                ("coff", "lld-link"),
            ] {
                let rel = format!("bin/{name}{}", std::env::consts::EXE_SUFFIX);
                fs::write(prefix.join(&rel), linker_bytes).unwrap();
                receipt["outputs"][&rel] = linker_hash.clone().into();
                receipt["lto"]["flavors"][flavor] = rel.into();
            }
        }
        fs::write(
            prefix.join(".lyra-llvm-sdk.json"),
            serde_json::to_vec_pretty(&receipt).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn check_lyra_binaries_detects_present_and_missing_siblings() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let suffix = std::env::consts::EXE_SUFFIX;
        let lyra = work.path().join(format!("lyra{suffix}"));
        write_stub_exe(&lyra, "#!/bin/sh\n");

        let missing = check_lyra_binaries(Some(&lyra));
        assert_eq!(missing.status, CheckStatus::Fail);
        assert!(missing.detail.contains("lyra_wrapper"));
        assert!(missing.detail.contains("lyra_linker"));

        write_stub_exe(
            &work.path().join(format!("lyra_wrapper{suffix}")),
            "#!/bin/sh\n",
        );
        write_stub_exe(
            &work.path().join(format!("lyra_linker{suffix}")),
            "#!/bin/sh\n",
        );
        let ok = check_lyra_binaries(Some(&lyra));
        assert_eq!(ok.status, CheckStatus::Pass);
    }

    #[test]
    fn check_receipt_and_full_lto_validate_schema4_and_reject_corrupt_receipts() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let prefix = work.path().canonicalize().unwrap();

        // Missing receipt fails closed.
        let (missing_check, missing_val) = check_llvm_sdk_receipt(&prefix);
        assert_eq!(missing_check.status, CheckStatus::Fail);
        assert!(missing_val.is_none());

        // Valid schema-4 without LTO passes receipt check, warns on optional LTO, fails required LTO.
        create_fake_sdk(&prefix, false);
        let (ok_check, ok_val) = check_llvm_sdk_receipt(&prefix);
        assert_eq!(ok_check.status, CheckStatus::Pass, "{}", ok_check.detail);
        assert_eq!(
            check_full_lto(Some(&prefix), ok_val.as_ref(), false).status,
            CheckStatus::Warn
        );
        assert_eq!(
            check_full_lto(Some(&prefix), ok_val.as_ref(), true).status,
            CheckStatus::Fail
        );

        // Valid schema-4 with LTO passes both.
        create_fake_sdk(&prefix, true);
        let (ok_lto_check, ok_lto_val) = check_llvm_sdk_receipt(&prefix);
        assert_eq!(ok_lto_check.status, CheckStatus::Pass);
        assert_eq!(
            check_full_lto(Some(&prefix), ok_lto_val.as_ref(), true).status,
            CheckStatus::Pass
        );

        // Tampered schema version fails closed.
        fs::write(
            prefix.join(".lyra-llvm-sdk.json"),
            br#"{"complete":true,"identity":{"schema":3,"version":"23.1.6"}}"#,
        )
        .unwrap();
        let (bad_check, _) = check_llvm_sdk_receipt(&prefix);
        assert_eq!(bad_check.status, CheckStatus::Fail);
    }

    #[cfg(unix)]
    #[test]
    fn diagnose_end_to_end_with_stub_sdk_and_json_output() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let root = work.path().canonicalize().unwrap();
        let bin_dir = root.join("lyra-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let lyra = bin_dir.join("lyra");
        write_stub_exe(&lyra, "#!/bin/sh\n");
        write_stub_exe(&bin_dir.join("lyra_wrapper"), "#!/bin/sh\n");
        write_stub_exe(&bin_dir.join("lyra_linker"), "#!/bin/sh\n");

        let sdk = root.join("sdk");
        create_fake_sdk(&sdk, true);
        write_stub_exe(
            &sdk.join("bin/llc"),
            "#!/bin/sh\necho 'LLVM (http://llvm.org/):'\necho '  LLVM version 23.1.6'\n",
        );
        write_stub_exe(
            &sdk.join("bin/clang"),
            "#!/bin/sh\necho 'clang version 23.1.6'\n",
        );

        let report = diagnose(Some(&lyra), Some(&sdk.join("bin")), None, true, false);
        assert!(report.ok, "{}", report.render_text());
        let rendered = report.render_text();
        assert!(rendered.contains("[OK  ] lyra_binaries"));
        assert!(rendered.contains("[OK  ] llvm_sdk_receipt"));
        assert!(rendered.contains("[OK  ] llvm_tools"));
        assert!(rendered.contains("[OK  ] full_lto_lld"));
        let json_val: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(json_val["schema_version"], 1);
        assert_eq!(json_val["ok"], true);
    }

    #[test]
    fn check_c_header_discovers_release_bundle_and_checkout_layouts() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let root = work.path().canonicalize().unwrap();
        let suffix = std::env::consts::EXE_SUFFIX;

        // Missing everywhere -> None.
        let bare_dir = root.join("bare");
        fs::create_dir_all(&bare_dir).unwrap();
        let bare_lyra = bare_dir.join(format!("lyra{suffix}"));
        write_stub_exe(&bare_lyra, "");
        assert!(locate_c_header(Some(&bare_lyra), Some(&bare_dir)).is_none());

        // Release archive layout: <bundle>/lyra + <bundle>/include/lyra.h
        let bundle = root.join("bundle");
        fs::create_dir_all(bundle.join("include")).unwrap();
        let bundle_lyra = bundle.join(format!("lyra{suffix}"));
        write_stub_exe(&bundle_lyra, "");
        let bundle_hdr = bundle.join("include/lyra.h");
        fs::write(&bundle_hdr, "#pragma once\n").unwrap();
        assert_eq!(
            locate_c_header(Some(&bundle_lyra), Some(&bare_dir)),
            Some(bundle_hdr)
        );

        // Cargo checkout layout: <repo>/target/release/lyra + <repo>/include/lyra.h
        let repo = root.join("repo");
        let target_release = repo.join("target/release");
        fs::create_dir_all(&target_release).unwrap();
        fs::create_dir_all(repo.join("include")).unwrap();
        let repo_lyra = target_release.join(format!("lyra{suffix}"));
        write_stub_exe(&repo_lyra, "");
        let repo_hdr = repo.join("include/lyra.h");
        fs::write(&repo_hdr, "#pragma once\n").unwrap();
        assert_eq!(
            locate_c_header(Some(&repo_lyra), Some(&bare_dir)),
            Some(repo_hdr)
        );
    }

    #[test]
    fn classify_rustc_check_supports_pinned_stable_and_llvm23_nightly() {
        let pinned = toolchain::RustcInfo {
            release: "1.101.0".into(),
            host: "x86_64-unknown-linux-gnu".into(),
            llvm_version: "23.1.8".into(),
            commit_hash: None,
            commit_date: None,
        };
        assert_eq!(
            classify_rustc_check(&pinned, true, false).status,
            CheckStatus::Pass
        );

        let nightly_ok = toolchain::RustcInfo {
            release: "1.102.0-nightly".into(),
            host: "aarch64-apple-darwin".into(),
            llvm_version: "23.1.8".into(),
            commit_hash: None,
            commit_date: None,
        };
        let nightly_item = classify_rustc_check(&nightly_ok, true, true);
        assert_eq!(nightly_item.status, CheckStatus::Pass);
        assert!(nightly_item
            .detail
            .contains("nightly supported with LLVM 23"));

        let other_ok = toolchain::RustcInfo {
            release: "1.101.0-beta.1".into(),
            host: "x86_64-unknown-linux-gnu".into(),
            llvm_version: "23.1.7".into(),
            commit_hash: None,
            commit_date: None,
        };
        assert_eq!(
            classify_rustc_check(&other_ok, false, false).status,
            CheckStatus::Warn
        );

        let nightly_llvm24 = toolchain::RustcInfo {
            release: "1.105.0-nightly".into(),
            host: "aarch64-apple-darwin".into(),
            llvm_version: "24.0.0".into(),
            commit_hash: None,
            commit_date: None,
        };
        assert_eq!(
            classify_rustc_check(&nightly_llvm24, false, false).status,
            CheckStatus::Warn
        );
        assert_eq!(
            classify_rustc_check(&nightly_llvm24, true, false).status,
            CheckStatus::Fail
        );
        assert_eq!(
            classify_rustc_check(&nightly_llvm24, false, true).status,
            CheckStatus::Fail
        );
    }
}
