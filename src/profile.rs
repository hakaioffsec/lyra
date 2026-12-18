// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_PROFILE_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAX_OVERRIDES: usize = 16;

/// Distinguishes an omitted JSON field from an explicit value while rejecting
/// JSON `null` (unlike `Option<T>` with `#[serde(default)]`).
#[derive(Debug, Default)]
enum OptField<T> {
    #[default]
    Missing,
    Present(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for OptField<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        T::deserialize(deserializer).map(OptField::Present)
    }
}

impl<T> OptField<T> {
    fn into_option(self) -> Option<T> {
        match self {
            Self::Missing => None,
            Self::Present(value) => Some(value),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawProfileOverride {
    functions: Vec<String>,
    #[serde(default)]
    preset: OptField<String>,
    #[serde(default)]
    passes: OptField<Vec<String>>,
    #[serde(default)]
    vm_max_functions: OptField<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawProfile {
    version: u64,
    seed: u64,
    #[serde(default)]
    preset: OptField<String>,
    #[serde(default)]
    passes: OptField<Vec<String>>,
    #[serde(default)]
    vm_max_functions: OptField<usize>,
    #[serde(default)]
    import_map: Vec<String>,
    #[serde(default)]
    include_functions: Vec<String>,
    #[serde(default)]
    exclude_functions: Vec<String>,
    #[serde(default)]
    wide_string_globals: Vec<String>,
    #[serde(default)]
    overrides: OptField<Vec<RawProfileOverride>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct ProfileOverride {
    pub(crate) functions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) preset: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) passes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) vm_max_functions: Option<usize>,
}

#[derive(Debug)]
pub(crate) struct Profile {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) version: u64,
    pub(crate) seed: u64,
    pub(crate) preset: Option<String>,
    pub(crate) passes: Vec<String>,
    pub(crate) vm_max_functions: Option<usize>,
    pub(crate) import_map: Vec<String>,
    pub(crate) include_functions: Vec<String>,
    pub(crate) exclude_functions: Vec<String>,
    pub(crate) wide_string_globals: Vec<String>,
    pub(crate) overrides: Vec<ProfileOverride>,
}

fn validate_overrides(raw: Vec<RawProfileOverride>) -> Result<Vec<ProfileOverride>> {
    anyhow::ensure!(
        raw.len() <= MAX_OVERRIDES,
        "at most {MAX_OVERRIDES} override layers per profile"
    );
    let mut seen_functions: HashSet<String> = HashSet::new();
    let mut overrides = Vec::with_capacity(raw.len());
    for entry in raw {
        anyhow::ensure!(
            !entry.functions.is_empty(),
            "profile override functions list must not be empty"
        );
        crate::selection::validate_names(&entry.functions)?;
        for name in &entry.functions {
            anyhow::ensure!(
                seen_functions.insert(name.clone()),
                "duplicate function in profile overrides: {name}"
            );
        }
        overrides.push(ProfileOverride {
            functions: entry.functions,
            preset: entry.preset.into_option(),
            passes: entry.passes.into_option().unwrap_or_default(),
            vm_max_functions: entry.vm_max_functions.into_option(),
        });
    }
    Ok(overrides)
}

pub(crate) fn parse_overrides_json(raw: &str) -> Result<Vec<ProfileOverride>> {
    anyhow::ensure!(
        raw.len() as u64 <= MAX_PROFILE_BYTES,
        "internal override payload exceeds 4 MiB"
    );
    let entries: Vec<RawProfileOverride> =
        serde_json::from_str(raw).context("parse internal layer overrides JSON")?;
    validate_overrides(entries)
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
    parse_bytes(&bytes)
}

pub(crate) fn parse_bytes(bytes: &[u8]) -> Result<Profile> {
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_PROFILE_BYTES,
        "profile exceeds 4 MiB"
    );
    let raw: RawProfile =
        serde_json::from_slice(bytes).context("parse version-1 or version-2 JSON profile")?;
    match raw.version {
        1 => {
            let passes = raw
                .passes
                .into_option()
                .context("version-1 profile requires passes array")?;
            anyhow::ensure!(
                raw.preset.into_option().is_none(),
                "profile field `preset` requires version 2"
            );
            anyhow::ensure!(
                raw.vm_max_functions.into_option().is_none(),
                "profile field `vm-max-functions` requires version 2"
            );
            anyhow::ensure!(
                raw.overrides.into_option().is_none(),
                "profile field `overrides` requires version 2"
            );
            Ok(Profile {
                version: 1,
                seed: raw.seed,
                preset: None,
                passes,
                vm_max_functions: None,
                import_map: raw.import_map,
                include_functions: raw.include_functions,
                exclude_functions: raw.exclude_functions,
                wide_string_globals: raw.wide_string_globals,
                overrides: Vec::new(),
            })
        }
        2 => {
            let overrides = match raw.overrides.into_option() {
                Some(entries) => validate_overrides(entries)?,
                None => Vec::new(),
            };
            Ok(Profile {
                version: 2,
                seed: raw.seed,
                preset: raw.preset.into_option(),
                passes: raw.passes.into_option().unwrap_or_default(),
                vm_max_functions: raw.vm_max_functions.into_option(),
                import_map: raw.import_map,
                include_functions: raw.include_functions,
                exclude_functions: raw.exclude_functions,
                wide_string_globals: raw.wide_string_globals,
                overrides,
            })
        }
        _ => anyhow::bail!("unsupported profile version (expected 1 or 2)"),
    }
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
            r#"{"version":3,"seed":0,"passes":[]}"#,
            r#"{"version":1,"seed":0,"passes":[],"preset":"balanced"}"#,
            r#"{"version":1,"seed":0,"passes":[],"vm-max-functions":8}"#,
            r#"{"version":1,"seed":0,"passes":[],"overrides":[]}"#,
            r#"{"version":1,"seed":-1,"passes":[]}"#,
            r#"{"version":1,"seed":18446744073709551616,"passes":[]}"#,
            r#"{"version":1,"seed":0,"passes":[],"include-functions":null}"#,
            r#"{"version":1,"seed":0,"passes":[],"wide-string-globals":null}"#,
            r#"{"version":1,"seed":0,"passes":[],"wide-string-globals":[1]}"#,
            r#"{"version":1,"seed":0,"passes":[],"wide-string-globals":[],"wide-string-globals":[]}"#,
            r#"{"version":1,"seed":0,"passes":null}"#,
            r#"{"version":1,"seed":0}"#,
            r#"{"version":2,"seed":0,"preset":null}"#,
            r#"{"version":2,"seed":0,"passes":null}"#,
            r#"{"version":2,"seed":0,"vm-max-functions":null}"#,
            r#"{"version":2,"seed":0,"overrides":null}"#,
            r#"{"version":2,"seed":0,"overrides":[{"functions":[]}]}"#,
            r#"{"version":2,"seed":0,"overrides":[{"functions":["a","a"]}]}"#,
            r#"{"version":2,"seed":0,"overrides":[{"functions":["a"]},{"functions":["a"]}]}"#,
            r#"{"version":2,"seed":0,"overrides":[{"functions":["a"],"unknown":1}]}"#,
            r#"{"version":2,"seed":0,"overrides":[{"functions":["a"],"preset":null}]}"#,
            r#"[]"#,
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(load(&path).is_err(), "{invalid}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), invalid);
        }
        // More than MAX_OVERRIDES entries is rejected.
        let too_many: Vec<String> = (0..=MAX_OVERRIDES)
            .map(|i| format!(r#"{{"functions":["f{i}"]}}"#))
            .collect();
        let over_limit = format!(
            r#"{{"version":2,"seed":1,"overrides":[{}]}}"#,
            too_many.join(",")
        );
        std::fs::write(&path, &over_limit).unwrap();
        assert!(load(&path).is_err());

        // Valid version-2 layered profile loads cleanly.
        let valid_v2 = r#"{
            "version": 2,
            "seed": 42,
            "preset": "balanced",
            "vm-max-functions": 8,
            "exclude-functions": ["hot_loop"],
            "overrides": [
                {
                    "functions": ["secret_auth", " spaces'\"雪 "],
                    "preset": "vm-hardened",
                    "vm-max-functions": 6
                }
            ]
        }"#;
        std::fs::write(&path, valid_v2).unwrap();
        let loaded = load(&path).unwrap();
        assert_eq!(loaded.version, 2);
        assert_eq!(loaded.seed, 42);
        assert_eq!(loaded.preset.as_deref(), Some("balanced"));
        assert_eq!(loaded.vm_max_functions, Some(8));
        assert_eq!(loaded.overrides.len(), 1);
        assert_eq!(
            loaded.overrides[0].functions,
            vec!["secret_auth", " spaces'\"雪 "]
        );
        assert_eq!(loaded.overrides[0].preset.as_deref(), Some("vm-hardened"));
        assert_eq!(loaded.overrides[0].vm_max_functions, Some(6));

        std::fs::write(&path, [0xff]).unwrap();
        assert!(load(&path).is_err());
        let file = File::create(&path).unwrap();
        file.set_len(MAX_PROFILE_BYTES + 1).unwrap();
        assert!(load(&path).unwrap_err().to_string().contains("4 MiB"));
    }
}
