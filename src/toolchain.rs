// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Rust toolchain discovery and LLVM-23 compatibility validation.
//!
//! Lyra's prepared LLVM SDK is LLVM 23.1.6. Both the pinned stable Rust
//! toolchain (`1.101.0`) and Rust nightly toolchains backed by LLVM 23 are
//! supported across Cargo, `lyra cargo`, `lyra inspect --project`, and
//! `lyra doctor`. Toolchains emitting an incompatible LLVM major version
//! (e.g. LLVM 22 or a future LLVM 24 nightly) fail closed before building.

use std::path::Path;
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};

pub(crate) const PINNED_RUST_VERSION: &str = "1.101.0";
pub(crate) const EXPECTED_LLVM_MAJOR: &str = "23";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RustcInfo {
    pub release: String,
    pub host: String,
    pub llvm_version: String,
    pub commit_hash: Option<String>,
    pub commit_date: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ToolchainCompatibility {
    /// Exact pinned stable toolchain (`1.101.0` + LLVM 23).
    PinnedStable,
    /// Rust nightly toolchain backed by LLVM 23 (first-class support).
    NightlyCompatible,
    /// Another Rust channel/release backed by LLVM 23 (e.g. beta or 1.100.x/1.101.x).
    OtherCompatible,
    /// Toolchain backed by a different LLVM major version; rejected fail-closed.
    IncompatibleLlvm,
}

impl RustcInfo {
    pub(crate) fn is_nightly(&self) -> bool {
        self.release.contains("-nightly")
    }

    pub(crate) fn llvm_major(&self) -> Option<&str> {
        self.llvm_version
            .split('.')
            .next()
            .filter(|s| !s.is_empty())
    }

    pub(crate) fn compatibility(&self) -> ToolchainCompatibility {
        if self.llvm_major() != Some(EXPECTED_LLVM_MAJOR) {
            return ToolchainCompatibility::IncompatibleLlvm;
        }
        if self.release == PINNED_RUST_VERSION {
            ToolchainCompatibility::PinnedStable
        } else if self.is_nightly() {
            ToolchainCompatibility::NightlyCompatible
        } else {
            ToolchainCompatibility::OtherCompatible
        }
    }

    #[cfg(test)]
    pub(crate) fn is_llvm_compatible(&self) -> bool {
        self.compatibility() != ToolchainCompatibility::IncompatibleLlvm
    }
}

/// Validate and normalize a user-supplied Rust toolchain selector
/// (e.g. `nightly`, `+nightly`, `nightly-2026-12-16`, or `1.101.0`).
pub(crate) fn normalize_toolchain_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let name = trimmed.strip_prefix('+').unwrap_or(trimmed);
    ensure!(
        !name.is_empty(),
        "Rust toolchain override must not be empty"
    );
    ensure!(
        !name.starts_with('-') && !name.starts_with('+'),
        "invalid Rust toolchain name `{raw}`"
    );
    ensure!(
        name.bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace()),
        "invalid Rust toolchain name `{raw}`: expected printable ASCII without whitespace"
    );
    Ok(name.to_owned())
}

/// Apply an optional toolchain override to a child `cargo` or `rustc` command.
pub(crate) fn apply_toolchain_env(cmd: &mut Command, toolchain: Option<&str>) {
    if let Some(tc) = toolchain {
        cmd.env("RUSTUP_TOOLCHAIN", tc);
    }
}

/// Parse the stdout of `rustc -vV`.
pub(crate) fn parse_rustc_vv(stdout: &str) -> Result<RustcInfo> {
    let mut release = None;
    let mut host = None;
    let mut llvm_version = None;
    let mut commit_hash = None;
    let mut commit_date = None;
    for line in stdout.lines() {
        if let Some(v) = line.strip_prefix("release: ") {
            let v = v.trim();
            if !v.is_empty() {
                release = Some(v.to_owned());
            }
        } else if let Some(v) = line.strip_prefix("host: ") {
            let v = v.trim();
            if !v.is_empty() {
                host = Some(v.to_owned());
            }
        } else if let Some(v) = line.strip_prefix("LLVM version: ") {
            let v = v.trim();
            if !v.is_empty() {
                llvm_version = Some(v.to_owned());
            }
        } else if let Some(v) = line.strip_prefix("commit-hash: ") {
            let v = v.trim();
            if !v.is_empty() {
                commit_hash = Some(v.to_owned());
            }
        } else if let Some(v) = line.strip_prefix("commit-date: ") {
            let v = v.trim();
            if !v.is_empty() {
                commit_date = Some(v.to_owned());
            }
        }
    }
    Ok(RustcInfo {
        release: release.context("`rustc -vV` output did not contain a `release:` line")?,
        host: host.context("`rustc -vV` output did not contain a `host:` line")?,
        llvm_version: llvm_version
            .context("`rustc -vV` output did not contain an `LLVM version:` line")?,
        commit_hash,
        commit_date,
    })
}

/// Probe `rustc -vV` using an optional `RUSTUP_TOOLCHAIN` override and
/// optional working directory (so project-local `rust-toolchain.toml` is honored).
pub(crate) fn probe_rustc(toolchain: Option<&str>, cwd: Option<&Path>) -> Result<RustcInfo> {
    let mut cmd = Command::new("rustc");
    cmd.arg("-vV");
    if let Some(dir) = cwd.filter(|d| d.is_dir()) {
        cmd.current_dir(dir);
    }
    apply_toolchain_env(&mut cmd, toolchain);
    let output = cmd.output().with_context(|| match toolchain {
        Some(tc) => format!("failed to run `rustc -vV` with toolchain `{tc}`"),
        None => "failed to run `rustc -vV`".to_owned(),
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        if detail.is_empty() {
            bail!("`rustc -vV` exited with {}", output.status);
        }
        bail!("`rustc -vV` exited with {}: {detail}", output.status);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_rustc_vv(&stdout)
}

/// Probe `rustc -vV` and fail closed if the selected Rust toolchain does not
/// emit LLVM 23 IR compatible with Lyra's prepared LLVM 23.1.6 SDK.
pub(crate) fn ensure_compatible_rustc(
    toolchain: Option<&str>,
    cwd: Option<&Path>,
) -> Result<RustcInfo> {
    let info = probe_rustc(toolchain, cwd)?;
    match info.compatibility() {
        ToolchainCompatibility::PinnedStable => {}
        ToolchainCompatibility::NightlyCompatible => {
            tracing::info!(
                target: "lyra::toolchain",
                release = %info.release,
                llvm = %info.llvm_version,
                "using nightly rust toolchain"
            );
        }
        ToolchainCompatibility::OtherCompatible => {
            tracing::warn!(
                target: "lyra::toolchain",
                release = %info.release,
                llvm = %info.llvm_version,
                pinned = PINNED_RUST_VERSION,
                "using non-pinned rust toolchain with compatible llvm"
            );
        }
        ToolchainCompatibility::IncompatibleLlvm => {
            bail!(
                "rustc {} emits LLVM {}, which is incompatible with Lyra's LLVM {} SDK; \
                 select Rust {} or a Rust nightly toolchain backed by LLVM {} \
                 (via `--toolchain`, `+nightly`, `RUSTUP_TOOLCHAIN`, or `rust-toolchain.toml`)",
                info.release,
                info.llvm_version,
                EXPECTED_LLVM_MAJOR,
                PINNED_RUST_VERSION,
                EXPECTED_LLVM_MAJOR,
            );
        }
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_validates_toolchain_names() {
        assert_eq!(normalize_toolchain_name("nightly").unwrap(), "nightly");
        assert_eq!(normalize_toolchain_name("+nightly").unwrap(), "nightly");
        assert_eq!(
            normalize_toolchain_name("+nightly-2026-12-16").unwrap(),
            "nightly-2026-12-16"
        );
        assert_eq!(normalize_toolchain_name("1.101.0").unwrap(), "1.101.0");

        assert!(normalize_toolchain_name("").is_err());
        assert!(normalize_toolchain_name("+").is_err());
        assert!(normalize_toolchain_name("++nightly").is_err());
        assert!(normalize_toolchain_name("--nightly").is_err());
        assert!(normalize_toolchain_name("nightly bad").is_err());
    }

    #[test]
    fn classifies_pinned_nightly_other_and_incompatible_llvm() {
        let stable = parse_rustc_vv(
            "rustc 1.101.0 (4fe83d837 2026-12-22)\n\
             binary: rustc\n\
             commit-hash: 4fe83d837\n\
             commit-date: 2026-12-22\n\
             host: aarch64-apple-darwin\n\
             release: 1.101.0\n\
             LLVM version: 23.1.8\n",
        )
        .unwrap();
        assert_eq!(stable.compatibility(), ToolchainCompatibility::PinnedStable);
        assert!(stable.is_llvm_compatible());
        assert!(!stable.is_nightly());

        let nightly_ok = parse_rustc_vv(
            "rustc 1.102.0-nightly (09a4ad6b6 2026-12-16)\n\
             binary: rustc\n\
             commit-hash: 09a4ad6b6\n\
             commit-date: 2026-12-16\n\
             host: x86_64-unknown-linux-gnu\n\
             release: 1.102.0-nightly\n\
             LLVM version: 23.1.8\n",
        )
        .unwrap();
        assert_eq!(
            nightly_ok.compatibility(),
            ToolchainCompatibility::NightlyCompatible
        );
        assert!(nightly_ok.is_llvm_compatible());
        assert!(nightly_ok.is_nightly());

        let other_ok = parse_rustc_vv(
            "rustc 1.101.0-beta.2 (def 2026-12-01)\n\
             host: x86_64-pc-windows-msvc\n\
             release: 1.101.0-beta.2\n\
             LLVM version: 23.1.7\n",
        )
        .unwrap();
        assert_eq!(
            other_ok.compatibility(),
            ToolchainCompatibility::OtherCompatible
        );
        assert!(other_ok.is_llvm_compatible());

        let nightly_llvm24 = parse_rustc_vv(
            "rustc 1.105.0-nightly (fed 2027-03-01)\n\
             host: aarch64-apple-darwin\n\
             release: 1.105.0-nightly\n\
             LLVM version: 24.0.0\n",
        )
        .unwrap();
        assert_eq!(
            nightly_llvm24.compatibility(),
            ToolchainCompatibility::IncompatibleLlvm
        );
        assert!(!nightly_llvm24.is_llvm_compatible());

        let old_llvm22 = parse_rustc_vv(
            "rustc 1.98.0 (111 2026-08-01)\n\
             host: x86_64-unknown-linux-gnu\n\
             release: 1.98.0\n\
             LLVM version: 22.1.4\n",
        )
        .unwrap();
        assert_eq!(
            old_llvm22.compatibility(),
            ToolchainCompatibility::IncompatibleLlvm
        );
        assert!(!old_llvm22.is_llvm_compatible());
    }
}
