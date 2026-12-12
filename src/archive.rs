// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{bail, ensure, Context, Result};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::Command;

/// rustc's IR source filename identifies the CGU, unlike the crate-name prefix
/// (which also matches allocator shims and similarly named dependencies).
fn object_identity(ir: &Path, crate_name: &str, extra: &str) -> Result<String> {
    let prefix = format!("{}{extra}", crate_name.replace('-', "_"));
    let stem = ir
        .file_stem()
        .and_then(|s| s.to_str())
        .context("non-UTF8 IR name")?;
    ensure!(
        stem == prefix || stem.starts_with(&format!("{prefix}.")),
        "IR filename does not belong to this rustc invocation"
    );
    let mut source = None;
    for line in BufReader::new(fs::File::open(ir)?).lines() {
        let line = line?;
        if let Some(value) = line
            .strip_prefix("source_filename = \"")
            .and_then(|s| s.strip_suffix('"'))
        {
            ensure!(source.is_none(), "multiple LLVM source filenames");
            source = Some(value.to_owned());
        }
        if line.starts_with("target triple =") {
            break;
        }
    }
    let source = source.context("missing rustc CGU source_filename")?;
    ensure!(
        source.starts_with(&format!("{}.", crate_name.replace('-', "_")))
            && source.ends_with("-cgu.0")
            && source
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c)),
        "unsupported rustc single-CGU identity: {source}"
    );
    let object_stem = format!("{prefix}.{source}.rcgu");
    ensure!(
        stem == prefix || stem == object_stem,
        "IR filename disagrees with rustc CGU source_filename"
    );
    Ok(object_stem)
}

fn select_member<'a>(listing: &'a str, identity: &str) -> Result<&'a str> {
    let mut matches = listing.lines().filter(|name| {
        name.strip_suffix(".o")
            .or_else(|| name.strip_suffix(".obj"))
            == Some(identity)
    });
    let member = matches
        .next()
        .context("selected archive has no exact main CGU member")?;
    ensure!(
        matches.next().is_none(),
        "selected archive has multiple exact main CGU members"
    );
    Ok(member)
}

fn list(ar: &str, archive: &Path) -> Result<String> {
    let output = Command::new(ar)
        .arg("t")
        .arg(archive)
        .output()
        .context("listing archive")?;
    ensure!(
        output.status.success(),
        "llvm-ar t failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).context("non-UTF8 archive member listing")
}

/// All fallible mutation and validation happens on a private sibling. Rename is
/// the only operation on the delivered archive; failure leaves it unchanged.
fn staged_update(archive: &Path, update: impl FnOnce(&Path, &Path) -> Result<()>) -> Result<()> {
    let stage = crate::workdir::WorkDir::create(archive.parent().unwrap_or(Path::new(".")), false)?;
    let staged = stage
        .path()
        .join(archive.file_name().context("archive has no filename")?);
    fs::copy(archive, &staged).context("staging original archive")?;
    update(&staged, stage.path())?;
    // Windows FlushFileBuffers requires a writable handle.
    fs::OpenOptions::new()
        .write(true)
        .open(&staged)?
        .sync_all()
        .context("syncing staged archive")?;
    fs::rename(&staged, archive).context("atomically publishing archive")
}

pub(crate) fn replace_main(
    archive: &Path,
    crate_name: &str,
    extra: &str,
    ir: &Path,
    object: &Path,
) -> Result<()> {
    let ar = std::env::var("LYRA_LLVM_AR").unwrap_or_else(|_| "llvm-ar".to_owned());
    let identity = object_identity(ir, crate_name, extra)?;
    let original = list(&ar, archive)?;
    let member = select_member(&original, &identity)?;
    staged_update(archive, |staged, directory| {
        // Keep the exact member basename: `r` replaces in place, preserving
        // member order; `s` regenerates the native symbol index (including COFF).
        let replacement = directory.join(member);
        fs::copy(object, &replacement).context("staging replacement object")?;
        let archive_name = staged.to_string_lossy();
        crate::audit::run("archive-save", [crate_name, archive_name.as_ref()])?;
        let output = Command::new(&ar)
            .arg("rs")
            .arg(staged)
            .arg(&replacement)
            .output()?;
        if !output.status.success() {
            bail!(
                "llvm-ar rs failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        ensure!(
            list(&ar, staged)? == original,
            "archive replacement changed member names/order"
        );
        crate::audit::run("archive-finish", [crate_name, archive_name.as_ref()])?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_member_excludes_allocator_and_similar_dependencies() {
        let listing = "lib.rmeta\napp-current.app.abc-cgu.0.rcgu.o\napp-current.allocator.rcgu.o\napp-helper.app.abc-cgu.0.rcgu.o\napp-current.app.def-cgu.0.rcgu.o\n";
        let identity = "app-current.app.abc-cgu.0.rcgu";
        assert_eq!(
            select_member(listing, identity).unwrap(),
            "app-current.app.abc-cgu.0.rcgu.o"
        );
        assert!(select_member(listing, "app-stale.app.abc-cgu.0.rcgu").is_err());
        assert!(select_member(
            &format!("{listing}app-current.app.abc-cgu.0.rcgu.o\n"),
            identity
        )
        .is_err());
        assert!(select_member(
            &format!("{listing}app-current.app.abc-cgu.0.rcgu.obj\n"),
            identity
        )
        .is_err());
    }

    #[test]
    fn identity_uses_both_invocation_and_emitted_ir() {
        let directory = crate::workdir::WorkDir::create(&std::env::temp_dir(), false).unwrap();
        for filename in ["app-current.ll", "app-current.app.abc-cgu.0.rcgu.ll"] {
            let ir = directory.path().join(filename);
            fs::write(
                &ir,
                "source_filename = \"app.abc-cgu.0\"\ntarget triple = \"test\"\n",
            )
            .unwrap();
            assert_eq!(
                object_identity(&ir, "app", "-current").unwrap(),
                "app-current.app.abc-cgu.0.rcgu"
            );
            assert!(object_identity(&ir, "app", "-stale").is_err());
            fs::write(&ir, "source_filename = \"app.abc-cgu.1\"\n").unwrap();
            assert!(object_identity(&ir, "app", "-current").is_err());
        }
    }

    #[test]
    fn mutation_and_validation_failure_preserve_archive_and_clean_staging() {
        let directory = crate::workdir::WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let archive = directory.path().join("original.a");
        fs::write(&archive, b"original archive bytes").unwrap();
        for mutate in [false, true] {
            assert!(staged_update(&archive, |staged, _| {
                if mutate {
                    fs::write(staged, b"partially rewritten archive")?;
                }
                bail!("operation/validation failure")
            })
            .is_err());
            assert_eq!(fs::read(&archive).unwrap(), b"original archive bytes");
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
        }
        staged_update(&archive, |staged, _| {
            Ok(fs::write(staged, b"complete archive")?)
        })
        .unwrap();
        assert_eq!(fs::read(&archive).unwrap(), b"complete archive");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
