// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Compilation-database execution driver (`lyra compile-commands`) that replays
//! C/C++ translation units from a `compile_commands.json` file (Meson, Ninja,
//! Bazel, Make, CMake, etc.) through `lyra cc` and the prepared LLVM 23.1.6 SDK.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use anyhow::{bail, ensure, Context, Result};
use clap::Parser;
use rand::RngExt;
use serde::Serialize;

use crate::clang;
use crate::cmake;
use crate::inspect::{
    is_c_or_cxx_source_file, read_compile_database, split_compile_command, unwrap_lyra_cc_launcher,
    CompileCommandEntry,
};
use crate::ir::{self, PassOptions};
use crate::workdir::WorkDir;

const MAX_REPLAY_UNITS: usize = 512;
const MAX_JOBS: usize = 32;

#[derive(Debug, Parser)]
#[command(
    name = "lyra compile-commands",
    about = "Replay C/C++ translation units from compile_commands.json through lyra cc and the prepared LLVM 23 SDK"
)]
struct CompileCommandsArgs {
    /// Path to a JSON compilation database (compile_commands.json).
    #[arg(long, value_name = "FILE")]
    database: PathBuf,
    /// Write obfuscated object files into this directory (leaving original build outputs untouched).
    #[arg(long, value_name = "DIR", conflicts_with = "in_place")]
    output_dir: Option<PathBuf>,
    /// Overwrite the object output paths recorded in compile_commands.json in place.
    #[arg(long, conflicts_with = "output_dir")]
    in_place: bool,
    /// Only replay C/C++ translation units whose source path contains at least one substring (repeatable).
    #[arg(long = "filter", value_name = "SUBSTR")]
    filters: Vec<String>,
    /// Number of concurrent `lyra cc` worker processes (1..=32, default 1).
    #[arg(short = 'j', long, default_value_t = 1, value_name = "N")]
    jobs: usize,
    /// Validate database, pass configuration, and planned TU outputs without invoking compilers.
    #[arg(long)]
    dry_run: bool,
    /// Emit machine-readable JSON execution report.
    #[arg(long)]
    json: bool,
    /// Reproducible transformation seed shared across all replayed translation units.
    #[arg(long, value_name = "U64")]
    seed: Option<u64>,
    /// Discard debug metadata during IR obfuscation.
    #[arg(long)]
    strip_debug: bool,
    /// Retain intermediate IR and compiler outputs in private temp directories.
    #[arg(long)]
    keep_temps: bool,
    #[command(flatten)]
    passes: PassOptions,
}

#[derive(Debug, Clone)]
struct PlannedUnit {
    index: usize,
    directory: PathBuf,
    source_label: String,
    driver: PathBuf,
    args: Vec<String>,
    output_path: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
struct SkippedDbUnit {
    index: usize,
    file: String,
    reason: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct UnitOutcome {
    index: usize,
    file: String,
    driver: String,
    output: String,
    status: &'static str,
    elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct CompileCommandsReport {
    schema_version: u32,
    database: String,
    mode: &'static str,
    dry_run: bool,
    seed: u64,
    jobs: usize,
    planned_units: usize,
    succeeded_units: usize,
    failed_units: usize,
    skipped_units: Vec<SkippedDbUnit>,
    units: Vec<UnitOutcome>,
}

fn is_clang_cl_driver(driver: &Path) -> bool {
    driver
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("clang-cl"))
}

fn parse_fo_arg(arg: &str) -> Option<&str> {
    let rest = arg
        .strip_prefix("/Fo")
        .or_else(|| arg.strip_prefix("-Fo"))?;
    Some(rest.strip_prefix(':').unwrap_or(rest))
}

fn extract_output_from_args(args: &[String], is_cl: bool) -> Option<String> {
    let mut found: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-o" {
            if let Some(next) = args.get(i + 1) {
                found = Some(next.clone());
                i += 2;
                continue;
            }
        } else if let Some(val) = a.strip_prefix("-o") {
            if !val.is_empty() {
                found = Some(val.to_owned());
                i += 1;
                continue;
            }
        } else if is_cl {
            if let Some(val) = parse_fo_arg(a) {
                if !val.is_empty() {
                    found = Some(val.to_owned());
                    i += 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    found
}

fn rewrite_output_in_args(args: &[String], new_output: &Path, is_cl: bool) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len() + 2);
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-o" {
            i += if i + 1 < args.len() { 2 } else { 1 };
            continue;
        }
        if a.starts_with("-o") && a.len() > 2 {
            i += 1;
            continue;
        }
        if is_cl && parse_fo_arg(a).is_some() {
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    let rendered = new_output.to_string_lossy().into_owned();
    if is_cl {
        out.push(format!("/Fo{rendered}"));
    } else {
        out.push("-o".to_owned());
        out.push(rendered);
    }
    out
}

fn derive_output_filename(
    entry: &CompileCommandEntry,
    orig_output: Option<&str>,
    is_cl: bool,
) -> String {
    let raw_hint = orig_output.or(entry.output.as_deref());
    if let Some(hint) = raw_hint {
        let trimmed = hint.trim();
        if !trimmed.is_empty() && !trimmed.ends_with('/') && !trimmed.ends_with('\\') {
            if let Some(name) = Path::new(trimmed).file_name().and_then(|n| n.to_str()) {
                if !name.is_empty() && name != "." && name != ".." {
                    return name.to_owned();
                }
            }
        }
    }
    let stem = Path::new(&entry.file)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("unit");
    let ext = if is_cl { "obj" } else { "o" };
    format!("{stem}.{ext}")
}

fn resolve_entry_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else {
        base_dir.join(p)
    }
}

fn build_plan(
    db_path: &Path,
    entries: &[CompileCommandEntry],
    output_dir: Option<&Path>,
    filters: &[String],
    passes: &PassOptions,
) -> Result<(Vec<PlannedUnit>, Vec<SkippedDbUnit>)> {
    let db_parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut planned = Vec::new();
    let mut skipped = Vec::new();
    let mut used_out_names: HashSet<String> = HashSet::new();
    let mut used_out_paths: HashSet<PathBuf> = HashSet::new();

    for (idx, entry) in entries.iter().enumerate() {
        ensure!(
            !entry.directory.is_empty() && !entry.file.is_empty(),
            "compile_commands.json entry {idx} has empty directory or file"
        );
        if !is_c_or_cxx_source_file(Path::new(&entry.file)) {
            skipped.push(SkippedDbUnit {
                index: idx,
                file: entry.file.clone(),
                reason: "non_c_cxx_source",
            });
            continue;
        }
        if !filters.is_empty() && !filters.iter().any(|f| entry.file.contains(f.as_str())) {
            skipped.push(SkippedDbUnit {
                index: idx,
                file: entry.file.clone(),
                reason: "filtered_out",
            });
            continue;
        }
        ensure!(
            planned.len() < MAX_REPLAY_UNITS,
            "compile_commands.json exceeds maximum replayable C/C++ translation units ({MAX_REPLAY_UNITS})"
        );

        let raw_tokens: Vec<String> = if let Some(argv) = &entry.arguments {
            ensure!(
                !argv.is_empty(),
                "compile_commands.json entry {idx} ({}) has empty arguments array",
                entry.file
            );
            argv.clone()
        } else if let Some(cmd) = &entry.command {
            let parsed = split_compile_command(cmd).with_context(|| {
                format!(
                    "parse compile_commands.json entry {idx} ({}) command string",
                    entry.file
                )
            })?;
            ensure!(
                !parsed.is_empty(),
                "compile_commands.json entry {idx} ({}) has empty command string",
                entry.file
            );
            parsed
        } else {
            bail!(
                "compile_commands.json entry {idx} ({}) must specify either `arguments` or `command`",
                entry.file
            );
        };

        let unwrapped = unwrap_lyra_cc_launcher(&raw_tokens);
        ensure!(
            !unwrapped.is_empty(),
            "compile_commands.json entry {idx} ({}) has no compiler command",
            entry.file
        );

        let driver = clang::resolve_inspect_driver_from_command(unwrapped[0].as_ref())
            .with_context(|| {
                format!(
                    "resolve Clang SDK driver for compile_commands.json entry {idx} ({})",
                    entry.file
                )
            })?;
        let is_cl = is_clang_cl_driver(&driver);

        let entry_dir = resolve_entry_path(db_parent, &entry.directory);
        ensure!(
            entry_dir.is_dir(),
            "compile_commands.json entry {idx} directory does not exist: {}",
            entry_dir.display()
        );
        let source_path = resolve_entry_path(&entry_dir, &entry.file);

        let raw_args = &unwrapped[1..];
        let orig_output_str = extract_output_from_args(raw_args, is_cl);
        let (final_args, output_path) = if let Some(out_dir) = output_dir {
            let base_name = derive_output_filename(entry, orig_output_str.as_deref(), is_cl);
            let unique_name = if used_out_names.insert(base_name.clone()) {
                base_name
            } else {
                let disambig = format!("{idx:04}_{base_name}");
                ensure!(
                    used_out_names.insert(disambig.clone()),
                    "output filename collision for entry {idx}: {disambig}"
                );
                disambig
            };
            let target_out = out_dir.join(unique_name);
            let rewritten = rewrite_output_in_args(raw_args, &target_out, is_cl);
            (rewritten, target_out)
        } else {
            let hint = orig_output_str
                .as_deref()
                .or(entry.output.as_deref())
                .map(|s| resolve_entry_path(&entry_dir, s))
                .unwrap_or_else(|| entry_dir.join(derive_output_filename(entry, None, is_cl)));
            (raw_args.to_vec(), hint)
        };

        ir::reject_alias(db_path, &output_path)?;
        ir::reject_alias(&source_path, &output_path)?;
        passes.protect_profile(&output_path)?;

        let normalized_out = ir::resolve_destination_path(&output_path)?;
        ensure!(
            used_out_paths.insert(normalized_out),
            "multiple compile_commands.json entries write to the same output path: {}",
            output_path.display()
        );

        planned.push(PlannedUnit {
            index: idx,
            directory: entry_dir,
            source_label: entry.file.clone(),
            driver,
            args: final_args,
            output_path,
        });
    }

    ensure!(
        !planned.is_empty(),
        "compile database {} contained no matching C/C++ translation units to compile",
        db_path.display()
    );
    Ok((planned, skipped))
}

fn execute_unit(
    lyra_exe: &Path,
    profile_path: &Path,
    strip_debug: bool,
    keep_temps: bool,
    strict_annotations: bool,
    unit: &PlannedUnit,
) -> UnitOutcome {
    let start = Instant::now();
    if let Some(parent) = unit.output_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(err) = fs::create_dir_all(parent) {
                return UnitOutcome {
                    index: unit.index,
                    file: unit.source_label.clone(),
                    driver: unit.driver.display().to_string(),
                    output: unit.output_path.display().to_string(),
                    status: "failed",
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    error: Some(format!("create output parent {}: {err}", parent.display())),
                };
            }
        }
    }

    let mut cmd = Command::new(lyra_exe);
    cmd.arg("cc");
    if strip_debug {
        cmd.arg("--strip-debug");
    }
    if keep_temps {
        cmd.arg("--keep-temps");
    }
    if strict_annotations {
        cmd.arg("--strict-annotations");
    }
    cmd.arg("--profile").arg(profile_path);
    cmd.arg("--");
    cmd.arg(&unit.driver);
    cmd.args(&unit.args);
    cmd.current_dir(&unit.directory);

    match cmd.output() {
        Ok(out) if out.status.success() => UnitOutcome {
            index: unit.index,
            file: unit.source_label.clone(),
            driver: unit.driver.display().to_string(),
            output: unit.output_path.display().to_string(),
            status: "ok",
            elapsed_ms: start.elapsed().as_millis() as u64,
            error: None,
        },
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let mut detail = format!("lyra cc exited with status {}", out.status);
            if !stderr.is_empty() {
                detail.push_str("\nstderr:\n");
                detail.push_str(&stderr);
            }
            if !stdout.is_empty() {
                detail.push_str("\nstdout:\n");
                detail.push_str(&stdout);
            }
            UnitOutcome {
                index: unit.index,
                file: unit.source_label.clone(),
                driver: unit.driver.display().to_string(),
                output: unit.output_path.display().to_string(),
                status: "failed",
                elapsed_ms: start.elapsed().as_millis() as u64,
                error: Some(detail),
            }
        }
        Err(err) => UnitOutcome {
            index: unit.index,
            file: unit.source_label.clone(),
            driver: unit.driver.display().to_string(),
            output: unit.output_path.display().to_string(),
            status: "failed",
            elapsed_ms: start.elapsed().as_millis() as u64,
            error: Some(format!("spawn lyra cc: {err}")),
        },
    }
}

pub(crate) fn run(raw: &[OsString]) -> Result<()> {
    let mut args = match CompileCommandsArgs::try_parse_from(
        std::iter::once(OsString::from("lyra compile-commands")).chain(raw.iter().cloned()),
    ) {
        Ok(args) => args,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            error.print()?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };

    ensure!(
        args.output_dir.is_some() || args.in_place,
        "specify either `--output-dir <DIR>` (recommended) or `--in-place` to control where obfuscated objects are written"
    );
    ensure!(
        (1..=MAX_JOBS).contains(&args.jobs),
        "--jobs must be between 1 and {MAX_JOBS} (got {})",
        args.jobs
    );
    for filter in &args.filters {
        ensure!(!filter.is_empty(), "--filter substring cannot be empty");
    }

    let resolved_seed = args.passes.resolve_profile(args.seed)?;
    let seed = resolved_seed.unwrap_or_else(|| rand::rng().random::<u64>());
    let profile_json = cmake::serialize_profile(&args.passes, seed)?;

    let entries = read_compile_database(&args.database)?;
    let resolved_output_dir = match &args.output_dir {
        Some(dir) => {
            let resolved = dunce::simplified(&ir::resolve_destination_path(dir)?).to_path_buf();
            ir::reject_alias(&args.database, &resolved)?;
            args.passes.protect_profile(&resolved)?;
            Some(resolved)
        }
        None => None,
    };

    let (planned, skipped) = build_plan(
        &args.database,
        &entries,
        resolved_output_dir.as_deref(),
        &args.filters,
        &args.passes,
    )?;

    let mode = if args.in_place {
        "in-place"
    } else {
        "output-dir"
    };

    if args.dry_run {
        let units: Vec<UnitOutcome> = planned
            .iter()
            .map(|u| UnitOutcome {
                index: u.index,
                file: u.source_label.clone(),
                driver: u.driver.display().to_string(),
                output: u.output_path.display().to_string(),
                status: "planned",
                elapsed_ms: 0,
                error: None,
            })
            .collect();
        let report = CompileCommandsReport {
            schema_version: 1,
            database: args.database.display().to_string(),
            mode,
            dry_run: true,
            seed,
            jobs: args.jobs,
            planned_units: units.len(),
            succeeded_units: 0,
            failed_units: 0,
            skipped_units: skipped,
            units,
        };
        if args.json {
            crate::logging::write_stdout_line(&serde_json::to_string_pretty(&report)?)?;
        } else {
            tracing::info!(
                target: "lyra::ccdb",
                planned = report.planned_units,
                skipped = report.skipped_units.len(),
                mode = %report.mode,
                seed = report.seed,
                "compile-commands dry-run"
            );
            for u in &report.units {
                tracing::info!(
                    target: "lyra::ccdb",
                    status = "plan",
                    "{} -> {}",
                    u.file,
                    u.output
                );
            }
        }
        return Ok(());
    }

    if let Some(out_dir) = &resolved_output_dir {
        fs::create_dir_all(out_dir)
            .with_context(|| format!("create --output-dir {}", out_dir.display()))?;
    }

    let lyra_exe = std::env::current_exe().context("resolve current lyra executable path")?;
    let staging = WorkDir::create(&std::env::temp_dir(), args.keep_temps)?;
    let profile_path = staging.path().join("compile-commands-profile.json");
    fs::write(&profile_path, &profile_json)
        .with_context(|| format!("write staged pass profile {}", profile_path.display()))?;

    let worker_count = args.jobs.min(planned.len()).max(1);
    let cursor = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<UnitOutcome>>> = Mutex::new(vec![None; planned.len()]);

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                let slot = cursor.fetch_add(1, Ordering::Relaxed);
                if slot >= planned.len() {
                    break;
                }
                let outcome = execute_unit(
                    &lyra_exe,
                    &profile_path,
                    args.strip_debug,
                    args.keep_temps,
                    args.passes.strict_annotations,
                    &planned[slot],
                );
                results.lock().unwrap()[slot] = Some(outcome);
            });
        }
    });

    let units: Vec<UnitOutcome> = results
        .into_inner()
        .unwrap()
        .into_iter()
        .map(|o| o.expect("every planned unit must record an outcome"))
        .collect();
    let succeeded_units = units.iter().filter(|u| u.status == "ok").count();
    let failed_units = units.len() - succeeded_units;

    let report = CompileCommandsReport {
        schema_version: 1,
        database: args.database.display().to_string(),
        mode,
        dry_run: false,
        seed,
        jobs: worker_count,
        planned_units: units.len(),
        succeeded_units,
        failed_units,
        skipped_units: skipped,
        units,
    };

    if args.json {
        crate::logging::write_stdout_line(&serde_json::to_string_pretty(&report)?)?;
    } else {
        tracing::info!(
            target: "lyra::ccdb",
            succeeded = report.succeeded_units,
            planned = report.planned_units,
            skipped = report.skipped_units.len(),
            mode = %report.mode,
            jobs = report.jobs,
            seed = report.seed,
            "compile-commands summary"
        );
        for u in &report.units {
            if u.status == "ok" {
                tracing::info!(
                    target: "lyra::ccdb",
                    status = "ok",
                    elapsed_ms = u.elapsed_ms,
                    "{} -> {}",
                    u.file,
                    u.output
                );
            } else {
                tracing::error!(
                    target: "lyra::ccdb",
                    status = "fail",
                    "{} -> {}: {}",
                    u.file,
                    u.output,
                    u.error.as_deref().unwrap_or("unknown error")
                );
            }
        }
    }

    if failed_units > 0 {
        bail!(
            "lyra compile-commands failed on {failed_units}/{} translation unit(s)",
            report.planned_units
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_and_rewrite_output_flags_cover_posix_and_clang_cl() {
        let posix_args = vec![
            "-O2".to_owned(),
            "-c".to_owned(),
            "src/auth.c".to_owned(),
            "-o".to_owned(),
            "build/auth.o".to_owned(),
        ];
        assert_eq!(
            extract_output_from_args(&posix_args, false).as_deref(),
            Some("build/auth.o")
        );
        let rewritten = rewrite_output_in_args(&posix_args, Path::new("/out/auth.o"), false);
        assert_eq!(
            rewritten,
            vec!["-O2", "-c", "src/auth.c", "-o", "/out/auth.o"]
        );

        let attached_posix = vec!["-O2".to_owned(), "-obuild/a.o".to_owned(), "-c".to_owned()];
        assert_eq!(
            extract_output_from_args(&attached_posix, false).as_deref(),
            Some("build/a.o")
        );
        assert_eq!(
            rewrite_output_in_args(&attached_posix, Path::new("/out/a.o"), false),
            vec!["-O2", "-c", "-o", "/out/a.o"]
        );

        let cl_args = vec![
            "/O2".to_owned(),
            "/c".to_owned(),
            "/Fo:build\\auth.obj".to_owned(),
            "src\\auth.cpp".to_owned(),
        ];
        assert_eq!(
            extract_output_from_args(&cl_args, true).as_deref(),
            Some("build\\auth.obj")
        );
        assert_eq!(
            rewrite_output_in_args(&cl_args, Path::new("C:\\out\\auth.obj"), true),
            vec!["/O2", "/c", "src\\auth.cpp", "/FoC:\\out\\auth.obj"]
        );
    }

    #[test]
    fn derive_output_filename_falls_back_cleanly_on_dir_or_missing_hint() {
        let entry = CompileCommandEntry {
            directory: "/work".to_owned(),
            file: "src/vault.cpp".to_owned(),
            output: None,
            arguments: None,
            command: None,
        };
        assert_eq!(derive_output_filename(&entry, None, false), "vault.o");
        assert_eq!(derive_output_filename(&entry, None, true), "vault.obj");
        assert_eq!(
            derive_output_filename(&entry, Some("build/obj/"), true),
            "vault.obj"
        );
        assert_eq!(
            derive_output_filename(&entry, Some("build/custom.o"), false),
            "custom.o"
        );
    }

    #[test]
    fn cli_rejects_missing_output_mode_invalid_jobs_and_empty_filter() {
        let missing = run(&[
            OsString::from("--database"),
            OsString::from("compile_commands.json"),
        ]);
        assert!(missing.is_err());
        assert!(missing.unwrap_err().to_string().contains("--output-dir"));

        let bad_jobs = run(&[
            OsString::from("--database"),
            OsString::from("compile_commands.json"),
            OsString::from("--in-place"),
            OsString::from("--jobs"),
            OsString::from("0"),
        ]);
        assert!(bad_jobs.is_err());
        assert!(bad_jobs.unwrap_err().to_string().contains("--jobs"));

        let empty_filter = run(&[
            OsString::from("--database"),
            OsString::from("compile_commands.json"),
            OsString::from("--in-place"),
            OsString::from("--filter"),
            OsString::from(""),
        ]);
        assert!(empty_filter.is_err());
        assert!(empty_filter.unwrap_err().to_string().contains("--filter"));
    }

    #[test]
    fn dry_run_plans_disambiguated_outputs_and_skips_non_c_and_filtered_entries() {
        if std::env::var_os("LYRA_LLVM_BIN").is_none()
            && std::env::var_os("LLVM_SYS_231_PREFIX").is_none()
        {
            return;
        }
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let src_a = work.path().join("a");
        let src_b = work.path().join("b");
        fs::create_dir_all(&src_a).unwrap();
        fs::create_dir_all(&src_b).unwrap();
        let file_a = src_a.join("util.c");
        let file_b = src_b.join("util.c");
        let file_s = work.path().join("boot.S");
        fs::write(&file_a, "int a(int x) { return x + 1; }\n").unwrap();
        fs::write(&file_b, "int b(int x) { return x + 2; }\n").unwrap();
        fs::write(&file_s, ".text\n").unwrap();

        let db_path = work.path().join("compile_commands.json");
        let entries = serde_json::json!([
            {
                "directory": work.path(),
                "file": file_a,
                "arguments": ["clang", "-O2", "-c", &file_a, "-o", "a_dir/util.o"]
            },
            {
                "directory": work.path(),
                "file": file_b,
                "arguments": ["clang", "-O2", "-c", &file_b, "-o", "b_dir/util.o"]
            },
            {
                "directory": work.path(),
                "file": file_s,
                "arguments": ["clang", "-c", &file_s, "-o", "boot.o"]
            }
        ]);
        fs::write(&db_path, serde_json::to_string_pretty(&entries).unwrap()).unwrap();

        let parsed = read_compile_database(&db_path).unwrap();
        let out_dir = work.path().join("obf_objs");
        let (planned, skipped) = build_plan(
            &db_path,
            &parsed,
            Some(&out_dir),
            &[],
            &PassOptions::default(),
        )
        .unwrap();
        assert_eq!(planned.len(), 2);
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].reason, "non_c_cxx_source");
        assert_ne!(
            planned[0].output_path, planned[1].output_path,
            "duplicate basenames must be deterministically disambiguated"
        );
        assert_eq!(
            planned[0]
                .output_path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap(),
            "util.o"
        );
        assert_eq!(
            planned[1]
                .output_path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap(),
            "0001_util.o"
        );

        // Filter narrows to a single TU cleanly.
        let (filtered, skipped_f) = build_plan(
            &db_path,
            &parsed,
            Some(&out_dir),
            &["b/util.c".to_owned(), "b\\util.c".to_owned()],
            &PassOptions::default(),
        )
        .unwrap();
        assert_eq!(filtered.len(), 1);
        assert!(skipped_f.iter().any(|s| s.reason == "filtered_out"));

        // Dry-run CLI succeeds end-to-end without creating output_dir.
        run(&[
            OsString::from("--database"),
            db_path.as_os_str().to_owned(),
            OsString::from("--output-dir"),
            out_dir.as_os_str().to_owned(),
            OsString::from("--preset"),
            OsString::from("balanced-vm"),
            OsString::from("--seed"),
            OsString::from("46"),
            OsString::from("--dry-run"),
            OsString::from("--json"),
        ])
        .unwrap();
        assert!(!out_dir.exists(), "--dry-run must not create --output-dir");
    }
}
