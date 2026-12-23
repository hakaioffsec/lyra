// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

/// A private staging directory. Only a successfully created directory is owned.
pub(crate) struct WorkDir {
    path: PathBuf,
    keep: bool,
}

impl WorkDir {
    pub(crate) fn create(parent: &Path, keep: bool) -> Result<Self> {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        fs::create_dir_all(parent).context("creating staging parent directory")?;
        // Anchor ownership independently of later working-directory changes.
        let parent = fs::canonicalize(parent).context("resolving staging parent directory")?;
        for _ in 0..64 {
            let serial = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".lyra-{}-{serial}", std::process::id()));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path, keep }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error).context("creating private staging directory"),
            }
        }
        anyhow::bail!("could not create a unique staging directory after 64 collisions")
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if self.keep {
            tracing::info!(
                target: "lyra::workdir",
                path = %self.path.display(),
                "intermediate files kept"
            );
        } else if let Err(error) = fs::remove_dir_all(&self.path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(
                    target: "lyra::workdir",
                    path = %self.path.display(),
                    error = %error,
                    "could not remove staging directory"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_directories_clean_up_only_their_own_tree() {
        let parent = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let first = WorkDir::create(parent.path(), false).unwrap();
        let second = WorkDir::create(parent.path(), false).unwrap();
        fs::write(first.path().join("owned"), b"first").unwrap();
        fs::write(second.path().join("owned"), b"second").unwrap();
        let removed = first.path().to_owned();
        drop(first);
        assert!(!removed.exists());
        assert_eq!(fs::read(second.path().join("owned")).unwrap(), b"second");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(second.path()).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn kept_directory_survives_drop() {
        let parent = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let kept = WorkDir::create(&parent.path().join("nested"), true).unwrap();
        let file = kept.path().join("retained.ll");
        fs::write(&file, b"retained").unwrap();
        drop(kept);
        assert_eq!(fs::read(file).unwrap(), b"retained");
    }
}
