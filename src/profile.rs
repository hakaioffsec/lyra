// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_PROFILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct Profile {
    pub(crate) version: u64,
    pub(crate) seed: u64,
    pub(crate) passes: Vec<String>,
    #[serde(default)]
    pub(crate) import_map: Vec<String>,
    #[serde(default)]
    pub(crate) include_functions: Vec<String>,
    #[serde(default)]
    pub(crate) exclude_functions: Vec<String>,
    #[serde(default)]
    pub(crate) wide_string_globals: Vec<String>,
}

pub(crate) fn load(path: &Path) -> Result<Profile> {
    anyhow::ensure!(
        std::fs::metadata(path)?.is_file(),
        "profile must be a regular file"
    );
    let file = File::open(path).context("open pass profile")?;
    anyhow::ensure!(file.metadata()?.is_file(), "profile must be a regular file");
    let mut bytes = Vec::new();
    file.take(MAX_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read pass profile")?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_PROFILE_BYTES,
        "profile exceeds 4 MiB"
    );
    let profile: Profile =
        serde_json::from_slice(&bytes).context("parse version-1 JSON profile")?;
    anyhow::ensure!(
        profile.version == 1,
        "unsupported profile version (expected 1)"
    );
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workdir::WorkDir;

    #[test]
    fn strict_schema_and_read_bound() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let path = work.path().join("profile.json");
        for invalid in [
            r#"{"version":1,"version":1,"seed":0,"passes":[]}"#,
            r#"{"version":1,"seed":0,"passes":[],"seed":1}"#,
            r#"{"version":1,"seed":0,"passes":[],"unknown":false}"#,
            r#"{"version":2,"seed":0,"passes":[]}"#,
            r#"{"version":1,"seed":-1,"passes":[]}"#,
            r#"{"version":1,"seed":18446744073709551616,"passes":[]}"#,
            r#"{"version":1,"seed":0,"passes":[],"include-functions":null}"#,
            r#"{"version":1,"seed":0,"passes":[],"wide-string-globals":null}"#,
            r#"{"version":1,"seed":0,"passes":[],"wide-string-globals":[1]}"#,
            r#"{"version":1,"seed":0,"passes":[],"wide-string-globals":[],"wide-string-globals":[]}"#,
            r#"{"version":1,"seed":0,"passes":[],"wide_string_globals":[]}"#,
            r#"{"version":1,"seed":0}"#,
            r#"[]"#,
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(load(&path).is_err(), "{invalid}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), invalid);
        }
        std::fs::write(&path, [0xff]).unwrap();
        assert!(load(&path).is_err());
        let file = File::create(&path).unwrap();
        file.set_len(MAX_PROFILE_BYTES + 1).unwrap();
        assert!(load(&path).unwrap_err().to_string().contains("4 MiB"));
    }
}
