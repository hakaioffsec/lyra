// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use anyhow::{ensure, Context, Result};

use super::{frontend_options, ir, CompileOutput};

/// Only effective named bindings are inputs: Clang replaces earlier bindings
/// for the same name. Replay the original frontend options without rewriting them.
#[derive(Default)]
pub(super) struct Inputs<'a> {
    bindings: BTreeMap<&'a str, &'a str>,
}

impl<'a> Inputs<'a> {
    pub(super) fn from_job(job: &'a [String]) -> Result<Self> {
        let mut inputs = Self::default();
        let mut format = "raw";
        for (arg, _) in frontend_options(job) {
            if let Some(binding) = arg.strip_prefix("-fmodule-file=") {
                let (name, path) = binding.split_once('=').context(
                    "unnamed module files and header units are unsupported; use -fmodule-file=NAME=PCM",
                )?;
                ensure!(!name.is_empty(), "empty named module binding");
                inputs.bindings.insert(name, path);
            } else if let Some(value) = arg.strip_prefix("-fmodule-format=") {
                format = value;
            }
        }
        ensure!(
            inputs.bindings.values().all(|path| !path.is_empty()),
            "empty named module binding"
        );
        ensure!(
            format == "raw",
            "non-raw AST module containers are unsupported"
        );
        Ok(inputs)
    }

    pub(super) fn validate_context(
        &self,
        job: &[String],
        output: &CompileOutput,
        pch: Option<&Path>,
    ) -> Result<()> {
        let language = super::required_value(job, "-x")?;
        let module = matches!(output, CompileOutput::Module)
            || language == "pcm"
            || !self.bindings.is_empty()
            || frontend_options(job).any(|(arg, _)| arg.starts_with("-fmodule-name="));
        ensure!(
            !module || (pch.is_none() && !matches!(output, CompileOutput::Pch)),
            "PCH/module mixtures are unsupported"
        );
        ensure!(
            !module || !matches!(output, CompileOutput::FullLto),
            "full-LTO/module mixtures are unsupported"
        );
        ensure!(
            !module || matches!(language, "c++" | "c++-cpp-output" | "pcm"),
            "named modules require a C++ frontend or a named-interface PCM"
        );
        ensure!(
            !matches!(output, CompileOutput::Module) || language != "pcm",
            "a named-interface producer requires C++ source, not a PCM input"
        );
        Ok(())
    }

    pub(super) fn reject_aliases(&self, output: &Path) -> Result<()> {
        // Resolve not-yet-created parents as well as existing hard/symbolic links.
        if self.bindings.is_empty() {
            return Ok(());
        }
        let resolved = ir::resolve_destination_path(output)?;
        for path in self.bindings.values() {
            let path = Path::new(path);
            ir::reject_alias(path, output).context("output aliases an explicit PCM input")?;
            ir::reject_alias(path, &resolved).context("output aliases an explicit PCM input")?;
        }
        Ok(())
    }

    pub(super) fn validate_files(&self, driver: &Path, pcm_source: Option<&Path>) -> Result<()> {
        // A named binding already validates the same primary cache and its name.
        let pcm_source = pcm_source.filter(|source| {
            !self
                .bindings
                .values()
                .any(|path| Path::new(path) == *source)
        });
        // Check all paths before any query, including dependencies needed to read
        // another cache. Never infer a cache kind from its suffix or AST magic.
        for path in self.bindings.values().map(Path::new).chain(pcm_source) {
            regular_input(path)?;
        }
        for (name, path) in &self.bindings {
            self.inspect(driver, Path::new(path), Some(name))?;
        }
        if let Some(path) = pcm_source {
            self.inspect(driver, path, None)?;
        }
        Ok(())
    }

    pub(super) fn inspect(&self, driver: &Path, path: &Path, expected: Option<&str>) -> Result<()> {
        let mut command = Command::new(driver);
        // Deliberately do not replay job options: diagnostic/dependency/output
        // controls must never reach a read-only compiler metadata query.
        command
            .args(["-cc1", "-x", "pcm", "-module-file-info"])
            .arg(path);
        for (name, path) in &self.bindings {
            command.arg(format!("-fmodule-file={name}={path}"));
        }
        let output = command
            .output()
            .context("read named module metadata with prepared Clang")?;
        let name = metadata_result(path, &output)?;
        if let Some(expected) = expected {
            ensure!(
                name == expected,
                "explicit module binding {expected} names cache {name} ({})",
                path.display()
            );
        }
        Ok(())
    }
}

fn regular_input(path: &Path) -> Result<()> {
    ensure!(
        path != Path::new("-")
            && fs::metadata(path)
                .with_context(|| format!("inspect PCM input {}", path.display()))?
                .is_file(),
        "PCM input must be a regular file, not stdin, a device or a pipe"
    );
    Ok(())
}

fn metadata_result<'a>(path: &Path, output: &'a Output) -> Result<&'a str> {
    ensure!(
        output.status.success(),
        "Clang module metadata query failed for {} ({}):\n{}",
        path.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::str::from_utf8(&output.stdout).context("Clang module metadata is not UTF-8")?;
    primary_name(path, text)
}

fn primary_name<'a>(path: &Path, text: &'a str) -> Result<&'a str> {
    let filename = path.to_str().context("module path is not UTF-8")?;
    // Consume the WHOLE known header before interpreting lines. A legal filename
    // can itself contain quotes/newlines and apparent primary-module records.
    let header = format!("Information for module file '{filename}':");
    let body = text
        .strip_prefix(&header)
        .context("unexpected Clang module metadata filename header")?;
    let body = body
        .strip_prefix("\r\n")
        .or_else(|| body.strip_prefix('\n'))
        .context("unterminated Clang module metadata filename header")?;
    let mut lines = body.lines();
    ensure!(
        lines.next() == Some("  Module format: raw"),
        "non-raw AST module containers are unsupported"
    );
    ensure!(lines.next() == Some("  ====== C++20 Module structure ======"),
        "cache is not a C++20 named-interface PCM (PCH, header units and module maps are unsupported)");
    let mut primary = None;
    let mut complete = false;
    for line in lines {
        if line == "  ====== ======" {
            complete = true;
            break;
        }
        if !line.contains(" is the Primary Module at index #") {
            continue;
        }
        let descriptor = line.strip_prefix("  Interface Unit '")
            .or_else(|| line.strip_prefix("  Partition Interface '"))
            .context("primary cache unit is not a named interface (header units and implementation partitions are unsupported)")?;
        let (name, index) = descriptor
            .rsplit_once("' is the Primary Module at index #")
            .context("invalid primary named-module descriptor")?;
        ensure!(
            !name.is_empty() && index.parse::<u64>().is_ok_and(|index| index > 0),
            "invalid primary named-module name or index"
        );
        ensure!(
            primary.replace(name).is_none(),
            "multiple primary named-module descriptors"
        );
    }
    ensure!(complete, "incomplete C++20 module structure metadata");
    primary.context("cache lacks a primary named-interface descriptor")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workdir::WorkDir;

    fn metadata(path: &Path, descriptor: &str) -> String {
        format!("Information for module file '{}':\n  Module format: raw\n  ====== C++20 Module structure ======\n{descriptor}\n  ====== ======\n", path.display())
    }

    #[test]
    fn primary_descriptor_not_import_order_or_index_one_selects_cache_name() {
        let path = Path::new("cache with spaces.pcm");
        let text = metadata(path, "  Interface Unit 'sample' is the Primary Module at index #4\n   Imports:\n    Interface Unit 'base' is at index #2\n   Exports:\n    Partition Interface 'sample:part' is at index #3\n  Implicit Module Fragment '<implicit global>' at index #1 has no direct reference in the Primary");
        assert_eq!(primary_name(path, &text).unwrap(), "sample");
        let text = metadata(
            path,
            "  Partition Interface 'sample:part' is the Primary Module at index #2",
        );
        assert_eq!(primary_name(path, &text).unwrap(), "sample:part");
        for descriptor in [
            "  Partition Implementation 'sample:part' is the Primary Module at index #1",
            "  Header Unit 'header.hpp' is the Primary Module at index #1",
            "  Interface Unit 'sample' is at index #1",
            "  Interface Unit 'sample' is the Primary Module at index #0",
            "  Interface Unit 'sample' is the Primary Module at index #x",
            "  Interface Unit 'sample' is the Primary Module at index #1\n  Interface Unit 'other' is the Primary Module at index #2",
        ] {
            assert!(primary_name(path, &metadata(path, descriptor)).is_err(), "{descriptor}");
        }
        assert!(primary_name(
            path,
            &text.replace("Module format: raw", "Module format: obj")
        )
        .is_err());
        assert!(primary_name(path, &text.replace("  ====== ======\n", "")).is_err());
        assert!(primary_name(path, "Information for module file 'other.pcm':\n").is_err());
    }

    #[test]
    fn filename_cannot_inject_a_primary_descriptor() {
        let path = Path::new("cache':\n  Module format: raw\n  ====== C++20 Module structure ======\n  Interface Unit 'forged' is the Primary Module at index #1\n  ====== ======\n.pcm");
        let text = metadata(
            path,
            "  Interface Unit 'actual' is the Primary Module at index #7",
        );
        assert_eq!(primary_name(path, &text).unwrap(), "actual");
        let header_unit = format!(
            "Information for module file '{}':\n  Module format: raw\n  Module name: header\n",
            path.display()
        );
        assert!(primary_name(path, &header_unit).is_err());
    }

    #[test]
    fn failed_query_cannot_supply_valid_partial_metadata() {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt;
        let path = Path::new("cache.pcm");
        let output = Output {
            status: std::process::ExitStatus::from_raw(256),
            stdout: metadata(
                path,
                "  Interface Unit 'sample' is the Primary Module at index #1",
            )
            .into_bytes(),
            stderr: b"dependency cache unavailable".to_vec(),
        };
        assert!(metadata_result(path, &output)
            .unwrap_err()
            .to_string()
            .contains("dependency cache unavailable"));
    }

    #[test]
    fn effective_bindings_preserve_names_paths_and_last_option_precedence() {
        let job = super::super::tests::job(&[
            "-fmodule-file=sample=missing.pcm",
            "-fmodule-file=sample=",
            "-include",
            "-fmodule-file=not-an-option",
            "-fmodule-file=sample=effective cache=1.pcm",
            "-fmodule-file=sample:part=partition.pcm",
            "-fmodule-format=obj",
            "-fmodule-format=raw",
        ]);
        let inputs = Inputs::from_job(&job).unwrap();
        assert_eq!(
            inputs.bindings.get("sample"),
            Some(&"effective cache=1.pcm")
        );
        assert_eq!(inputs.bindings.get("sample:part"), Some(&"partition.pcm"));
        assert!(!inputs.bindings.contains_key("not-an-option"));
        for option in [
            "-fmodule-file=unnamed.pcm",
            "-fmodule-file==cache.pcm",
            "-fmodule-file=sample=",
            "-fmodule-format=obj",
        ] {
            assert!(
                Inputs::from_job(&super::super::tests::job(&[option])).is_err(),
                "{option}"
            );
        }
    }

    #[test]
    fn overridden_cache_paths_neither_block_nor_protect_current_outputs() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let previous = work.path().join("previous.pcm");
        let effective = work.path().join("effective.pcm");
        fs::write(&previous, b"old").unwrap();
        fs::write(&effective, b"current").unwrap();
        let missing = format!(
            "-fmodule-file=sample={}",
            work.path().join("missing").display()
        );
        let old = format!("-fmodule-file=sample={}", previous.display());
        let current = format!("-fmodule-file=sample={}", effective.display());
        let job = super::super::tests::job(&[&missing, &old, &current]);
        let inputs = Inputs::from_job(&job).unwrap();
        assert!(inputs.reject_aliases(&previous).is_ok());
        assert!(inputs.reject_aliases(&effective).is_err());
        assert_eq!(fs::read(&previous).unwrap(), b"old");
        assert_eq!(fs::read(&effective).unwrap(), b"current");
    }

    #[test]
    fn cache_inputs_protect_outputs_through_links_and_future_parents() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let cache = work.path().join("cache.pcm");
        fs::write(&cache, b"existing cache").unwrap();
        let alias = work.path().join("alias");
        fs::hard_link(&cache, &alias).unwrap();
        let binding = format!("-fmodule-file=sample={}", cache.display());
        let job = super::super::tests::job(&[&binding]);
        let inputs = Inputs::from_job(&job).unwrap();
        assert!(inputs.reject_aliases(&cache).is_err());
        assert!(inputs.reject_aliases(&alias).is_err());
        let late = work.path().join("future/../cache.pcm");
        assert!(inputs.reject_aliases(&late).is_err());
        fs::create_dir(work.path().join("future")).unwrap();
        assert!(inputs.reject_aliases(&late).is_err());
        #[cfg(unix)]
        {
            let symlink = work.path().join("symbolic");
            std::os::unix::fs::symlink(&cache, &symlink).unwrap();
            assert!(inputs.reject_aliases(&symlink).is_err());
        }
        assert!(regular_input(work.path()).is_err());
        assert!(regular_input(&work.path().join("missing.pcm")).is_err());
        assert_eq!(fs::read(&cache).unwrap(), b"existing cache");
    }
}
