// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Read-only LLVM IR, single-TU Clang, project-wide Cargo (`--project`), and
//! CMake/Ninja `compile_commands.json` (`--compile-commands`) function
//! inspection and starter v2 profile generation for `lyra inspect`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};
use clap::Parser;
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::context::Context as LLVMContext;
use inkwell::module::{Linkage, Module};
use inkwell::types::{AnyTypeEnum, BasicTypeEnum};
use inkwell::values::{AsValueRef, FunctionValue, GlobalValue, InstructionOpcode, IntValue};
use llvm_sys::core::{LLVMGetOperand, LLVMIsAConstantInt};
use llvm_sys::prelude::{LLVMModuleRef, LLVMValueRef};
use serde::{Deserialize, Serialize};

unsafe extern "C" {
    fn lyra_collect_unresolved_hot_loop_indirect_callers(
        module: LLVMModuleRef,
        out: *mut LLVMValueRef,
        max_out: u32,
    ) -> u32;
}

fn collect_unresolved_hot_loop_indirect_callers(module: &Module<'_>) -> HashSet<usize> {
    let raw = module.as_mut_ptr();
    let count =
        unsafe { lyra_collect_unresolved_hot_loop_indirect_callers(raw, std::ptr::null_mut(), 0) }
            as usize;
    if count == 0 {
        return HashSet::new();
    }
    let mut buf: Vec<LLVMValueRef> = vec![std::ptr::null_mut(); count];
    let written = unsafe {
        lyra_collect_unresolved_hot_loop_indirect_callers(raw, buf.as_mut_ptr(), count as u32)
    } as usize;
    buf.into_iter()
        .take(written)
        .filter(|p| !p.is_null())
        .map(|p| p as usize)
        .collect()
}

use crate::clang;
use crate::ir::{self, Preset};
use crate::obfuscator::constant_blinding;
use crate::obfuscator::virtualization::{
    self, InspectedFunction, LoopKind, DEFAULT_MAX_FUNCTIONS, MAX_VM_FUNCTIONS_LIMIT,
};
use crate::profile;
use crate::toolchain;
use crate::workdir::WorkDir;
use crate::CrateKind;

const MAX_PROFILE_NAME_BYTES: usize = 4096;
const MAX_COMPILE_DB_BYTES: u64 = 16 * 1024 * 1024;
const MAX_INSPECT_UNITS: usize = 256;
const MAX_PROFDATA_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "lyra inspect",
    about = "Inspect exact LLVM linkage names, loop/EH/VM eligibility, cost/skip signals, and generate a starter v2 profile",
    long_about = "Inspect LLVM linkage names, loop/EH/VM eligibility, and cost/skip signals across:\n  - a single textual LLVM 23 IR file (`--input FILE.ll`)\n  - a single C/C++ Clang compile command (`-- clang -O2 -c file.c`)\n  - a Cargo project/workspace (`--project DIR`, built into a private temporary target directory without modifying project `target/`)\n  - a CMake/Ninja compilation database (`--compile-commands compile_commands.json`, strictly read-only against user build outputs)\n\nNote: `--project` invokes Cargo metadata/build, which may read or update Cargo caches/lockfiles while keeping the project's own `target/` directory untouched."
)]
struct InspectArgs {
    /// Textual LLVM 23 IR file (.ll) to inspect.
    #[arg(long, value_name = "FILE")]
    input: Option<PathBuf>,

    /// Cargo project or workspace directory to inspect across target crates.
    #[arg(long, value_name = "DIR")]
    project: Option<PathBuf>,

    /// CMake/Ninja compile_commands.json database to inspect across all C/C++ TUs.
    #[arg(long, value_name = "FILE")]
    compile_commands: Option<PathBuf>,

    /// Target triple for `--project` (defaults to host triple).
    #[arg(long, value_name = "TRIPLE")]
    target: Option<String>,

    /// Rust toolchain override for `--project` (e.g. `nightly` or `1.101.0`;
    /// must use an LLVM 23 backend).
    #[arg(long, value_name = "TOOLCHAIN")]
    toolchain: Option<String>,

    /// Binary target name(s) for `--project` (repeatable).
    #[arg(long, value_name = "NAME")]
    bin: Vec<String>,

    /// Inspect all binary targets (`--bins`) for `--project`.
    #[arg(long)]
    bins: bool,

    /// Inspect library target (`--lib`) for `--project`.
    #[arg(long)]
    lib: bool,

    /// Integration test target name(s) for `--project` (repeatable).
    #[arg(long, value_name = "NAME")]
    test: Vec<String>,

    /// Inspect all test targets (`--tests`) for `--project`.
    #[arg(long)]
    tests: bool,

    /// Example target name(s) for `--project` (repeatable).
    #[arg(long, value_name = "NAME")]
    example: Vec<String>,

    /// Inspect all example targets (`--examples`) for `--project`.
    #[arg(long)]
    examples: bool,

    /// Benchmark target name(s) for `--project` (repeatable).
    #[arg(long, value_name = "NAME")]
    bench: Vec<String>,

    /// Inspect all benchmark targets (`--benches`) for `--project`.
    #[arg(long)]
    benches: bool,

    /// Inspect all Cargo targets (`--all-targets`) for `--project`.
    #[arg(long)]
    all_targets: bool,

    /// Package(s) to inspect in a Cargo workspace (`-p`/`--package`, repeatable).
    #[arg(short = 'p', long, value_name = "SPEC")]
    package: Vec<String>,

    /// Inspect all workspace members (`--workspace`) for `--project`.
    #[arg(long)]
    workspace: bool,

    /// Explicit crate type (`bin`, `cdylib`, `dylib`, `staticlib`) for `--project`.
    #[arg(long = "crate-type", value_enum)]
    crate_type: Option<CrateKind>,

    /// Restrict `--project` inspection to specific crate name(s) (repeatable).
    #[arg(long = "obfuscate-crate", value_name = "CRATE")]
    obfuscate_crate: Vec<String>,

    /// Cargo features forwarded when inspecting `--project` (repeatable).
    #[arg(long, value_name = "FEATURES")]
    features: Vec<String>,

    /// Activate all available Cargo features (`--all-features`) for `--project`.
    #[arg(long)]
    all_features: bool,

    /// Do not activate the `default` Cargo feature (`--no-default-features`) for `--project`.
    #[arg(long)]
    no_default_features: bool,

    /// Cargo build profile for `--project` (defaults to `release`).
    #[arg(long = "cargo-profile", value_name = "PROFILE")]
    cargo_profile: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,

    /// Write a validated version-2 starter profile JSON to FILE transactionally.
    #[arg(long, value_name = "FILE")]
    emit_profile: Option<PathBuf>,

    /// Seed embedded in the generated starter v2 profile.
    #[arg(long, value_name = "U64", default_value_t = 42)]
    seed: u64,

    /// Maximum functions selected for the starter profile VM override (1..=16).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_FUNCTIONS)]
    vm_max_functions: usize,

    /// Base preset in the generated starter v2 profile.
    #[arg(long, value_name = "NAME", default_value = "balanced")]
    base_preset: String,

    /// Per-function override preset in the generated starter v2 profile.
    #[arg(long, value_name = "NAME", default_value = "vm-hardened")]
    override_preset: String,

    /// Optional LLVM PGO profile (`.profdata` indexed file or `llvm-profdata show`/`.proftext`/KV text) to classify hot vs. cold functions and guide starter v2 profile VM placement.
    #[arg(long, value_name = "FILE")]
    profdata: Option<PathBuf>,

    /// Explicit execution-count threshold classifying functions as PGO-hot (requires `--profdata`; default: `max(100, max_count / 100)`).
    #[arg(long, value_name = "COUNT")]
    pgo_hot_threshold: Option<u64>,

    /// Optional single-TU Clang invocation after `--` (e.g. `-- clang -O2 -c auth.c`).
    #[arg(last = true, value_name = "PROGRAM ARG...")]
    compiler: Vec<OsString>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
struct StarterOverride {
    functions: Vec<String>,
    preset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    vm_max_functions: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
struct StarterProfile {
    version: u64,
    seed: u64,
    preset: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    overrides: Vec<StarterOverride>,
}

#[derive(Debug, Clone, Serialize)]
struct ModuleSummary {
    label: String,
    source: String,
    target_triple: String,
    total_defined_functions: usize,
    vm_hardened_eligible: usize,
    balanced_vm_eligible: usize,
}

#[derive(Debug, Clone, Serialize)]
struct SkippedUnit {
    file: String,
    reason: String,
}

#[derive(Debug, Clone, Serialize)]
struct InspectAdvisory {
    code: &'static str,
    severity: &'static str,
    module: String,
    function: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    global: Option<String>,
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct FunctionRow {
    module: String,
    #[serde(flatten)]
    info: InspectedFunction,
    eh_kind: &'static str,
    high_entropy_constants: usize,
    small_constants: usize,
    estimated_vm_cost_tier: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    estimated_vm_text_kb: Option<u32>,
    recommended_for_vm_override: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pgo_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pgo_hot: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    annotations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct InspectSummary {
    total_defined_functions: usize,
    vm_hardened_eligible: usize,
    balanced_vm_eligible: usize,
    loop_hot_functions: usize,
    bounded_small_loop_functions: usize,
    eh_functions: usize,
    itanium_eh_functions: usize,
    windows_msvc_eh_functions: usize,
    total_high_entropy_constants: usize,
    total_small_constants: usize,
    no_obfuscate_functions: usize,
    annotated_functions: usize,
    advisories: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pgo_hot_threshold: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pgo_matched_functions: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pgo_hot_functions: Option<usize>,
}

/// Parsed LLVM PGO profile mapping linkage names to maximum observed execution
/// counts (`max(Function count, max(Block counts))`) and a hot/cold cutoff.
#[derive(Debug, Clone)]
struct PgoProfile {
    counts: BTreeMap<String, u64>,
    suffix_counts: BTreeMap<String, Option<u64>>,
    hot_threshold: u64,
}

impl PgoProfile {
    fn from_counts(
        counts: BTreeMap<String, u64>,
        explicit_threshold: Option<u64>,
        source_label: String,
    ) -> Result<Self> {
        ensure!(
            !counts.is_empty(),
            "PGO profile {source_label} contained no function execution counts"
        );
        let max_count = counts.values().copied().max().unwrap_or(0);
        let hot_threshold = match explicit_threshold {
            Some(t) => t.max(1),
            None => {
                if max_count == 0 {
                    1
                } else {
                    (max_count / 100).max(100).min(max_count)
                }
            }
        };
        let mut suffix_counts: BTreeMap<String, Option<u64>> = BTreeMap::new();
        for (k, &v) in &counts {
            if let Some((_, suffix)) = k.rsplit_once(':') {
                if !suffix.is_empty() {
                    suffix_counts
                        .entry(suffix.to_string())
                        .and_modify(|slot| *slot = None)
                        .or_insert(Some(v));
                }
            }
        }
        Ok(Self {
            counts,
            suffix_counts,
            hot_threshold,
        })
    }

    fn lookup(&self, linkage_name: &str) -> Option<u64> {
        if let Some(&v) = self.counts.get(linkage_name) {
            return Some(v);
        }
        let trimmed = linkage_name.strip_prefix('_').unwrap_or(linkage_name);
        if trimmed != linkage_name {
            if let Some(&v) = self.counts.get(trimmed) {
                return Some(v);
            }
        }
        if let Some(Some(v)) = self.suffix_counts.get(linkage_name) {
            return Some(*v);
        }
        if trimmed != linkage_name {
            if let Some(Some(v)) = self.suffix_counts.get(trimmed) {
                return Some(*v);
            }
        }
        None
    }

    fn is_hot(&self, count: u64) -> bool {
        count >= self.hot_threshold
    }
}

fn record_pgo_count(out: &mut BTreeMap<String, u64>, name: &str, count: u64) {
    let key = name.trim();
    if key.is_empty() {
        return;
    }
    out.entry(key.to_string())
        .and_modify(|cur| *cur = (*cur).max(count))
        .or_insert(count);
}

fn parse_pgo_text(text: &str) -> BTreeMap<String, u64> {
    let mut out: BTreeMap<String, u64> = BTreeMap::new();

    // Format 1: `llvm-profdata show --all-functions --counts` text output
    // (frontend profiles emit `Function count:` + `Block counts:`; IR profiles emit `Block counts:`).
    if text.contains("Function count:") || text.contains("Block counts:") {
        let mut cur_name: Option<String> = None;
        let mut cur_max: u64 = 0;
        let mut have_count = false;
        let flush = |out: &mut BTreeMap<String, u64>,
                     name: &mut Option<String>,
                     cur_max: &mut u64,
                     have_count: &mut bool| {
            if let Some(n) = name.take() {
                if *have_count {
                    record_pgo_count(out, &n, *cur_max);
                }
            }
            *cur_max = 0;
            *have_count = false;
        };
        for raw in text.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("Instrumentation level:")
                || trimmed.starts_with("Functions shown:")
                || trimmed.starts_with("Total functions:")
                || trimmed.starts_with("Maximum function count:")
                || trimmed.starts_with("Maximum internal block count:")
                || trimmed.starts_with("Total number of blocks:")
                || trimmed.starts_with("Total count:")
                || trimmed == "Counters:"
            {
                if trimmed.starts_with("Instrumentation level:")
                    || trimmed.starts_with("Total functions:")
                {
                    flush(&mut out, &mut cur_name, &mut cur_max, &mut have_count);
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("Function count:") {
                if let Ok(v) = rest.trim().parse::<u64>() {
                    cur_max = cur_max.max(v);
                    have_count = true;
                }
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("Block counts:") {
                let inner = rest.trim().trim_start_matches('[').trim_end_matches(']');
                for tok in inner.split(',') {
                    if let Ok(v) = tok.trim().parse::<u64>() {
                        cur_max = cur_max.max(v);
                        have_count = true;
                    }
                }
                continue;
            }
            if trimmed.starts_with("Hash:") || trimmed.starts_with("Counters:") {
                continue;
            }
            if let Some(header) = trimmed.strip_suffix(':') {
                if !header.is_empty() && !header.contains(' ') {
                    flush(&mut out, &mut cur_name, &mut cur_max, &mut have_count);
                    cur_name = Some(header.to_string());
                }
            }
        }
        flush(&mut out, &mut cur_name, &mut cur_max, &mut have_count);
        if !out.is_empty() {
            return out;
        }
    }

    // Format 2: LLVM `.proftext` IR/frontend text format:
    //   <name>\n<hash>\n<num_counters>\n<c0>\n...
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(':'))
        .collect();
    let mut i = 0usize;
    let mut matched_proftext = false;
    while i + 3 < lines.len() {
        let name = lines[i];
        let hash_ok = lines[i + 1].parse::<u64>().is_ok()
            || lines[i + 1]
                .strip_prefix("0x")
                .and_then(|h| u64::from_str_radix(h, 16).ok())
                .is_some();
        let n_counters = lines[i + 2].parse::<usize>().ok();
        if !name.contains(' ') && hash_ok {
            if let Some(nc) = n_counters {
                if nc >= 1 && i + 3 + nc <= lines.len() {
                    let mut cvals = Vec::with_capacity(nc);
                    let mut all_ok = true;
                    for &s in &lines[i + 3..i + 3 + nc] {
                        if let Ok(v) = s.parse::<u64>() {
                            cvals.push(v);
                        } else {
                            all_ok = false;
                            break;
                        }
                    }
                    if all_ok {
                        matched_proftext = true;
                        let max_v = cvals.into_iter().max().unwrap_or(0);
                        record_pgo_count(&mut out, name, max_v);
                        i += 3 + nc;
                        continue;
                    }
                }
            }
        }
        break;
    }
    if matched_proftext && !out.is_empty() {
        return out;
    }

    // Format 3: Simple `<linkage_name> <count>` (whitespace or `=` separated) lines.
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = if trimmed.contains('=') {
            trimmed.splitn(2, '=').map(str::trim).collect()
        } else {
            trimmed.split_whitespace().collect()
        };
        if parts.len() == 2 {
            if let Ok(v) = parts[1].parse::<u64>() {
                record_pgo_count(&mut out, parts[0], v);
            }
        }
    }
    out
}

fn resolve_llvm_profdata_bin() -> Result<PathBuf> {
    let bin_dir = std::env::var_os("LYRA_LLVM_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("LLVM_SYS_231_PREFIX")
                .filter(|v| !v.is_empty())
                .map(|p| PathBuf::from(p).join("bin"))
        })
        .context(
            "binary `.profdata` inspection requires LYRA_LLVM_BIN or LLVM_SYS_231_PREFIX pointing to the prepared LLVM 23 SDK",
        )?;
    let exe_name = if cfg!(windows) {
        "llvm-profdata.exe"
    } else {
        "llvm-profdata"
    };
    let tool = bin_dir.join(exe_name);
    ensure!(
        tool.is_file(),
        "prepared SDK tool `{}` not found; pass a text profile or ensure `llvm-profdata` is present in LYRA_LLVM_BIN",
        tool.display()
    );
    Ok(tool)
}

fn load_pgo_profile(path: &Path, explicit_threshold: Option<u64>) -> Result<PgoProfile> {
    let meta =
        fs::metadata(path).with_context(|| format!("inspect PGO profile {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "PGO profile {} is not a regular file",
        path.display()
    );
    ensure!(
        meta.len() > 0 && meta.len() <= MAX_PROFDATA_BYTES,
        "PGO profile {} size ({} bytes) must be in 1..={MAX_PROFDATA_BYTES}",
        path.display(),
        meta.len()
    );
    let mut bytes = Vec::with_capacity(meta.len().min(65536) as usize);
    File::open(path)
        .with_context(|| format!("open PGO profile {}", path.display()))?
        .take(MAX_PROFDATA_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read PGO profile {}", path.display()))?;
    ensure!(
        bytes.len() as u64 <= MAX_PROFDATA_BYTES,
        "PGO profile {} exceeded {MAX_PROFDATA_BYTES} byte limit",
        path.display()
    );

    let is_binary_profdata = bytes.starts_with(b"\x81profr")
        || bytes.starts_with(b"\xfflprofi")
        || std::str::from_utf8(&bytes).is_err();

    let text = if is_binary_profdata {
        let tool = resolve_llvm_profdata_bin()?;
        let output = Command::new(&tool)
            .args(["show", "--all-functions", "--counts"])
            .arg(path)
            .output()
            .with_context(|| format!("execute {} on {}", tool.display(), path.display()))?;
        ensure!(
            output.status.success(),
            "llvm-profdata show failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        String::from_utf8(output.stdout).context("llvm-profdata output was not valid UTF-8")?
    } else {
        String::from_utf8(bytes).context("PGO text profile was not valid UTF-8")?
    };

    let counts = parse_pgo_text(&text);
    PgoProfile::from_counts(counts, explicit_threshold, path.display().to_string())
}

#[derive(Debug, Clone, Serialize)]
struct InspectReport {
    schema_version: u32,
    version: &'static str,
    mode: &'static str,
    input: String,
    target_triple: String,
    data_layout: String,
    vm_max_functions: usize,
    modules: Vec<ModuleSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skipped_units: Vec<SkippedUnit>,
    summary: InspectSummary,
    skip_reason_counts: BTreeMap<String, usize>,
    vm_hardened_skip_reason_counts: BTreeMap<String, usize>,
    recommended_vm_override_functions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    advisories: Vec<InspectAdvisory>,
    functions: Vec<FunctionRow>,
    starter_profile: StarterProfile,
}

struct ModuleInput {
    label: String,
    source: String,
    ir_path: PathBuf,
}

fn estimated_vm_cost_tier(info: &InspectedFunction) -> &'static str {
    if !info.vm_hardened_eligible {
        "excluded"
    } else if info.loop_kind.is_hot() {
        "high"
    } else if info.loop_kind == LoopKind::BoundedSmall {
        "medium"
    } else {
        "low"
    }
}

fn estimated_vm_text_kb(info: &InspectedFunction) -> Option<u32> {
    if !info.vm_hardened_eligible {
        return None;
    }
    let est = 3u32.saturating_add((info.instructions as u32) / 12);
    Some(est.min(48))
}

fn classify_eh_kind(func: FunctionValue<'_>, info: &InspectedFunction) -> &'static str {
    let mut has_itanium = false;
    let mut has_msvc = false;
    for bb in func.get_basic_block_iter() {
        for inst in bb.get_instructions() {
            match inst.get_opcode() {
                InstructionOpcode::LandingPad => has_itanium = true,
                InstructionOpcode::CatchPad
                | InstructionOpcode::CleanupPad
                | InstructionOpcode::CatchSwitch => has_msvc = true,
                _ => {}
            }
        }
    }
    if !has_itanium && !has_msvc {
        return "none";
    }
    if info.vm_hardened_skip_reason.as_deref() == Some("unsupported_eh")
        || (has_itanium && has_msvc)
    {
        return "unsupported";
    }
    if has_msvc {
        "windows-msvc"
    } else {
        "itanium"
    }
}

fn count_high_entropy_constants(func: FunctionValue<'_>) -> usize {
    let mut count = 0usize;
    for bb in func.get_basic_block_iter() {
        for inst in bb.get_instructions() {
            if constant_blinding::is_assume_only_instruction(inst) {
                continue;
            }
            let opcode = inst.get_opcode();
            for idx in 0..inst.get_num_operands() {
                if !constant_blinding::is_eligible_operand(opcode, idx) {
                    continue;
                }
                let raw = unsafe { LLVMGetOperand(inst.as_value_ref(), idx) };
                if raw.is_null() || unsafe { LLVMIsAConstantInt(raw).is_null() } {
                    continue;
                }
                let literal = unsafe { IntValue::new(raw) };
                let width = literal.get_type().get_bit_width();
                if matches!(width, 32 | 64) {
                    if let Some(bits) = literal.get_zero_extended_constant() {
                        if constant_blinding::literal_priority(width, bits, false).0 >= 3 {
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    count
}

fn count_small_constants(func: FunctionValue<'_>) -> usize {
    let mut count = 0usize;
    for bb in func.get_basic_block_iter() {
        for inst in bb.get_instructions() {
            if constant_blinding::is_assume_only_instruction(inst) {
                continue;
            }
            let opcode = inst.get_opcode();
            for idx in 0..inst.get_num_operands() {
                if !constant_blinding::is_eligible_operand(opcode, idx) {
                    continue;
                }
                let raw = unsafe { LLVMGetOperand(inst.as_value_ref(), idx) };
                if raw.is_null() || unsafe { LLVMIsAConstantInt(raw).is_null() } {
                    continue;
                }
                let literal = unsafe { IntValue::new(raw) };
                let width = literal.get_type().get_bit_width();
                if let Some(bits) = literal.get_zero_extended_constant() {
                    if constant_blinding::is_nontrivial_small_or_narrow_literal(width, bits) {
                        count += 1;
                    }
                }
            }
        }
    }
    count
}

fn is_local_const_int_array(gv: GlobalValue<'_>) -> bool {
    if !gv.is_constant() || gv.is_declaration() || gv.is_thread_local() {
        return false;
    }
    if !matches!(gv.get_linkage(), Linkage::Private | Linkage::Internal) {
        return false;
    }
    let AnyTypeEnum::ArrayType(arr) = gv.get_value_type() else {
        return false;
    };
    if arr.len() < 4 {
        return false;
    }
    matches!(
        arr.get_element_type(),
        BasicTypeEnum::IntType(it) if matches!(it.get_bit_width(), 8 | 16 | 32 | 64)
    )
}

fn detect_standalone_table_getter(module: &Module<'_>, func: FunctionValue<'_>) -> Option<String> {
    if func.count_basic_blocks() == 0 || func.count_basic_blocks() > 3 {
        return None;
    }
    let noinline = Attribute::get_named_enum_kind_id("noinline");
    let is_noinline = func
        .get_enum_attribute(AttributeLoc::Function, noinline)
        .is_some();
    if !is_noinline && !matches!(func.get_linkage(), Linkage::Private | Linkage::Internal) {
        return None;
    }
    if !matches!(
        func.get_type().get_return_type(),
        Some(BasicTypeEnum::IntType(_))
    ) {
        return None;
    }
    let mut local_arrays: BTreeMap<usize, String> = BTreeMap::new();
    for gv in module.get_globals() {
        if is_local_const_int_array(gv) {
            local_arrays.insert(
                gv.as_value_ref() as usize,
                gv.get_name().to_string_lossy().into_owned(),
            );
        }
    }
    if local_arrays.is_empty() {
        return None;
    }
    let mut total_insts = 0usize;
    let mut matched_global: Option<String> = None;
    for bb in func.get_basic_block_iter() {
        for inst in bb.get_instructions() {
            total_insts += 1;
            if total_insts > 24 {
                return None;
            }
            match inst.get_opcode() {
                InstructionOpcode::Call | InstructionOpcode::Invoke => {
                    // Reject functions performing ordinary calls; a standalone table
                    // getter only computes an index, loads from the table, and returns.
                    let n = inst.get_num_operands();
                    let is_safe_intrinsic = n > 0
                        && inst
                            .get_operand(n - 1)
                            .and_then(|o| o.value())
                            .is_some_and(|v| {
                                let raw = v.as_value_ref();
                                let f = unsafe { llvm_sys::core::LLVMIsAFunction(raw) };
                                if f.is_null() {
                                    return false;
                                }
                                let Some(fv) = (unsafe { FunctionValue::new(f) }) else {
                                    return false;
                                };
                                fv.get_name().to_str().is_ok_and(|s| s.starts_with("llvm."))
                            });
                    if !is_safe_intrinsic {
                        return None;
                    }
                }
                InstructionOpcode::Store => return None,
                InstructionOpcode::GetElementPtr => {
                    let base = unsafe { LLVMGetOperand(inst.as_value_ref(), 0) } as usize;
                    if let Some(name) = local_arrays.get(&base) {
                        matched_global = Some(name.clone());
                    }
                }
                InstructionOpcode::Load => {
                    let ptr = unsafe { LLVMGetOperand(inst.as_value_ref(), 0) } as usize;
                    if let Some(name) = local_arrays.get(&ptr) {
                        matched_global = Some(name.clone());
                    }
                }
                _ => {}
            }
        }
    }
    // Only warn when the getter is explicitly `noinline` (preventing LLVM from
    // inlining it into its consumer so `--array-encode-indexed` can fuse shares).
    if is_noinline {
        matched_global
    } else {
        None
    }
}

/// Detect non-VM functions that dynamically index a local constant integer
/// array while remaining directly reachable from outside the module (either
/// non-local linkage or a loop-hot local function called by an exported
/// wrapper), which exposes table entries to dynamic micro-emulation even when
/// static formula lifting is blocked.
fn detect_caller_indexed_table_consumer(
    module: &Module<'_>,
    func: FunctionValue<'_>,
    info: &InspectedFunction,
    forced_vm: bool,
) -> Option<String> {
    if forced_vm || info.has_no_obfuscate || func.count_basic_blocks() == 0 {
        return None;
    }
    let is_local = matches!(func.get_linkage(), Linkage::Private | Linkage::Internal);
    if is_local && !info.loop_kind.is_hot() {
        return None;
    }
    let mut local_arrays: BTreeMap<usize, String> = BTreeMap::new();
    for gv in module.get_globals() {
        if is_local_const_int_array(gv) {
            local_arrays.insert(
                gv.as_value_ref() as usize,
                gv.get_name().to_string_lossy().into_owned(),
            );
        }
    }
    if local_arrays.is_empty() {
        return None;
    }
    let mut dynamic_global: Option<String> = None;
    for bb in func.get_basic_block_iter() {
        for inst in bb.get_instructions() {
            if inst.get_opcode() != InstructionOpcode::GetElementPtr {
                continue;
            }
            let base = unsafe { LLVMGetOperand(inst.as_value_ref(), 0) } as usize;
            let Some(name) = local_arrays.get(&base) else {
                continue;
            };
            let has_dynamic_index = (1..inst.get_num_operands()).any(|idx| {
                let op = unsafe { LLVMGetOperand(inst.as_value_ref(), idx) };
                !op.is_null() && unsafe { LLVMIsAConstantInt(op).is_null() }
            });
            if has_dynamic_index {
                dynamic_global = Some(name.clone());
                break;
            }
        }
        if dynamic_global.is_some() {
            break;
        }
    }
    let global_name = dynamic_global?;
    if !is_local {
        return Some(global_name);
    }
    // For loop-hot local functions (which `balanced-vm` keeps native), check
    // whether any non-local (exported) function directly calls `func`.
    let target_raw = func.as_value_ref() as usize;
    let called_by_nonlocal = module.get_functions().any(|caller| {
        if caller.count_basic_blocks() == 0
            || matches!(caller.get_linkage(), Linkage::Private | Linkage::Internal)
        {
            return false;
        }
        caller.get_basic_block_iter().any(|bb| {
            bb.get_instructions().any(|inst| {
                if !matches!(
                    inst.get_opcode(),
                    InstructionOpcode::Call | InstructionOpcode::Invoke
                ) {
                    return false;
                }
                let n = inst.get_num_operands();
                n > 0
                    && inst
                        .get_operand(n - 1)
                        .and_then(|o| o.value())
                        .is_some_and(|v| v.as_value_ref() as usize == target_raw)
            })
        })
    });
    if called_by_nonlocal {
        Some(global_name)
    } else {
        None
    }
}

impl InspectReport {
    fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "lyra inspect (lyra-ir {}, mode={})\n",
            self.version, self.mode
        ));
        out.push_str(&format!("Input  : {}\n", self.input));
        out.push_str(&format!(
            "Target : {}\n",
            if self.target_triple.is_empty() {
                "(unspecified)"
            } else {
                &self.target_triple
            }
        ));
        if self.modules.len() > 1 {
            out.push_str(&format!(
                "Modules: {} inspected{}\n",
                self.modules.len(),
                if self.skipped_units.is_empty() {
                    String::new()
                } else {
                    format!(" ({} non-C/C++ skipped)", self.skipped_units.len())
                }
            ));
        } else if !self.skipped_units.is_empty() {
            out.push_str(&format!(
                "Skipped: {} non-C/C++ unit(s)\n",
                self.skipped_units.len()
            ));
        }
        let ann_suffix = if self.summary.annotated_functions > 0 {
            format!(", {} annotated", self.summary.annotated_functions)
        } else {
            String::new()
        };
        if let (Some(thresh), Some(matched), Some(hot)) = (
            self.summary.pgo_hot_threshold,
            self.summary.pgo_matched_functions,
            self.summary.pgo_hot_functions,
        ) {
            out.push_str(&format!(
                "PGO    : hot_threshold>={thresh}, matched={matched}, pgo_hot={hot}\n"
            ));
        }
        out.push_str(&format!(
            "Summary: {} defined ({} vm-hardened eligible, {} balanced-vm eligible, {} loop-hot, {} bounded-loop, {} EH [{} Itanium, {} MSVC], {} tier-3 constants, {} no_obfuscate{ann_suffix})\n",
            self.summary.total_defined_functions,
            self.summary.vm_hardened_eligible,
            self.summary.balanced_vm_eligible,
            self.summary.loop_hot_functions,
            self.summary.bounded_small_loop_functions,
            self.summary.eh_functions,
            self.summary.itanium_eh_functions,
            self.summary.windows_msvc_eh_functions,
            self.summary.total_high_entropy_constants,
            self.summary.no_obfuscate_functions,
        ));
        if !self.skip_reason_counts.is_empty() {
            let mut by_count: Vec<(&String, &usize)> = self.skip_reason_counts.iter().collect();
            by_count.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            let formatted: Vec<String> = by_count
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            out.push_str(&format!(
                "Skips  : {} (balanced-vm)\n",
                formatted.join(", ")
            ));
        }
        if !self.vm_hardened_skip_reason_counts.is_empty() {
            let mut by_count: Vec<(&String, &usize)> =
                self.vm_hardened_skip_reason_counts.iter().collect();
            by_count.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            let formatted: Vec<String> = by_count
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            out.push_str(&format!("Skips (vm-hardened): {}\n", formatted.join(", ")));
        }
        if self.functions.is_empty() {
            out.push_str("\n(no defined functions in inspected module(s))\n");
            return out;
        }
        let show_module = self.modules.len() > 1;
        let mod_width = if show_module {
            self.functions
                .iter()
                .map(|row| row.module.len())
                .max()
                .unwrap_or(6)
                .clamp(6, 28)
        } else {
            0
        };
        let name_width = self
            .functions
            .iter()
            .map(|row| row.info.name.len())
            .max()
            .unwrap_or(8)
            .clamp(8, 56);
        out.push('\n');
        if show_module {
            out.push_str(&format!(
                "{:<mwidth$}  {:<width$}  {:>3}  {:>5}  {:<13}  {:<3}  {:<8}  {:>5}  {:<22}  {:<22}  Rec\n",
                "Module",
                "Function",
                "BBs",
                "Insts",
                "Loop",
                "EH",
                "Cost",
                "Score",
                "vm-hardened",
                "balanced-vm",
                mwidth = mod_width,
                width = name_width,
            ));
            out.push_str(&"-".repeat(mod_width + 2 + name_width + 97));
        } else {
            out.push_str(&format!(
                "{:<width$}  {:>3}  {:>5}  {:<13}  {:<3}  {:<8}  {:>5}  {:<22}  {:<22}  Rec\n",
                "Function",
                "BBs",
                "Insts",
                "Loop",
                "EH",
                "Cost",
                "Score",
                "vm-hardened",
                "balanced-vm",
                width = name_width,
            ));
            out.push_str(&"-".repeat(name_width + 97));
        }
        out.push('\n');
        for row in &self.functions {
            let loop_str = match row.info.loop_kind {
                LoopKind::None => "none".to_string(),
                LoopKind::BoundedSmall => match row.info.max_bounded_trip_count {
                    Some(t) => format!("bounded(<={t})"),
                    None => "bounded".to_string(),
                },
                LoopKind::UnboundedOrNested => "unbounded".to_string(),
                LoopKind::InHotLoopCallee => "in-hot-loop".to_string(),
            };
            let eh_str = match row.eh_kind {
                "itanium" => "ita",
                "windows-msvc" => "msv",
                "unsupported" => "uns",
                _ => "no",
            };
            let vmh_str = if row.info.vm_hardened_eligible {
                "eligible"
            } else {
                row.info
                    .vm_hardened_skip_reason
                    .as_deref()
                    .unwrap_or("skipped")
            };
            let bvm_str = if row.info.balanced_vm_eligible {
                "eligible"
            } else {
                row.info
                    .balanced_vm_skip_reason
                    .as_deref()
                    .unwrap_or("skipped")
            };
            let rec_str = if row.recommended_for_vm_override {
                "*"
            } else {
                ""
            };
            let attr_note = if row.annotations.is_empty() {
                String::new()
            } else {
                format!("  [attr: {}]", row.annotations.join("; "))
            };
            if show_module {
                out.push_str(&format!(
                    "{:<mwidth$}  {:<width$}  {:>3}  {:>5}  {:<13}  {:<3}  {:<8}  {:>5}  {:<22}  {:<22}  {}{attr_note}\n",
                    row.module,
                    row.info.name,
                    row.info.basic_blocks,
                    row.info.instructions,
                    loop_str,
                    eh_str,
                    row.estimated_vm_cost_tier,
                    row.info.vm_priority_score,
                    vmh_str,
                    bvm_str,
                    rec_str,
                    mwidth = mod_width,
                    width = name_width,
                ));
            } else {
                out.push_str(&format!(
                    "{:<width$}  {:>3}  {:>5}  {:<13}  {:<3}  {:<8}  {:>5}  {:<22}  {:<22}  {}{attr_note}\n",
                    row.info.name,
                    row.info.basic_blocks,
                    row.info.instructions,
                    loop_str,
                    eh_str,
                    row.estimated_vm_cost_tier,
                    row.info.vm_priority_score,
                    vmh_str,
                    bvm_str,
                    rec_str,
                    width = name_width,
                ));
            }
        }
        if !self.advisories.is_empty() {
            out.push_str(&format!("\nAdvisories ({}):\n", self.advisories.len()));
            for adv in &self.advisories {
                out.push_str(&format!(
                    "  [{}] {} ({}): {}\n",
                    adv.severity, adv.function, adv.code, adv.message
                ));
            }
        }
        if !self.recommended_vm_override_functions.is_empty() {
            out.push_str(&format!(
                "\nRecommended v2 override functions ({}, vm-max-functions={}):\n",
                self.recommended_vm_override_functions.len(),
                self.vm_max_functions
            ));
            for name in &self.recommended_vm_override_functions {
                out.push_str(&format!("  - {name}\n"));
            }
        } else {
            out.push_str("\nNo cold/bounded-loop VM-eligible override candidates found; starter profile uses base preset only.\n");
        }
        out
    }
}

fn is_valid_profile_function_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_PROFILE_NAME_BYTES && !name.as_bytes().contains(&0)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn build_multi_module_report(
    mode: &'static str,
    input_label: String,
    module_inputs: &[ModuleInput],
    skipped_units: Vec<SkippedUnit>,
    seed: u64,
    vm_max_functions: usize,
    base_preset: &str,
    override_preset: &str,
) -> Result<InspectReport> {
    build_multi_module_report_with_pgo(
        mode,
        input_label,
        module_inputs,
        skipped_units,
        seed,
        vm_max_functions,
        base_preset,
        override_preset,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_multi_module_report_with_pgo(
    mode: &'static str,
    input_label: String,
    module_inputs: &[ModuleInput],
    skipped_units: Vec<SkippedUnit>,
    seed: u64,
    vm_max_functions: usize,
    base_preset: &str,
    override_preset: &str,
    pgo: Option<&PgoProfile>,
) -> Result<InspectReport> {
    ensure!(
        !module_inputs.is_empty(),
        "no LLVM IR modules were collected for inspection"
    );

    let mut module_summaries = Vec::with_capacity(module_inputs.len());
    struct EntryRecord {
        mod_order: usize,
        module_label: String,
        info: InspectedFunction,
        eh_kind: &'static str,
        high_entropy_constants: usize,
        small_constants: usize,
        annotations: Vec<String>,
        forced_vm: bool,
        pgo_count: Option<u64>,
        pgo_hot: Option<bool>,
    }
    let mut all_entries: Vec<EntryRecord> = Vec::new();
    let mut advisories: Vec<InspectAdvisory> = Vec::new();
    let mut primary_triple = String::new();
    let mut primary_layout = String::new();

    for (mod_order, item) in module_inputs.iter().enumerate() {
        let context = LLVMContext::create();
        let mut module = ir::load_verified_ir_module(&context, &item.ir_path)
            .with_context(|| format!("load verified IR for module {}", item.label))?;
        let extracted = crate::annotations::extract_and_strip(&mut module)
            .with_context(|| format!("parse source annotations in module {}", item.label))?;
        let ann_by_name: BTreeMap<String, (Vec<String>, bool)> = extracted
            .by_fn
            .values()
            .map(|ann| {
                (
                    ann.name.clone(),
                    (ann.raw_specs.clone(), ann.forced_vm && !ann.no_obfuscate),
                )
            })
            .collect();
        let triple = module.get_triple().as_str().to_string_lossy().into_owned();
        let layout = module
            .get_data_layout()
            .as_str()
            .to_string_lossy()
            .into_owned();
        if primary_triple.is_empty() && !triple.is_empty() {
            primary_triple = triple.clone();
        }
        if primary_layout.is_empty() && !layout.is_empty() {
            primary_layout = layout;
        }
        let _force_guard =
            crate::annotations::ForceVmGuard::apply(&module, &extracted.forced_vm_set());
        let inspected = virtualization::inspect_module_functions(&module)
            .with_context(|| format!("inspect functions in module {}", item.label))?;
        drop(_force_guard);
        let vmh_ok = inspected.iter().filter(|f| f.vm_hardened_eligible).count();
        let bvm_ok = inspected.iter().filter(|f| f.balanced_vm_eligible).count();
        module_summaries.push(ModuleSummary {
            label: item.label.clone(),
            source: item.source.clone(),
            target_triple: triple,
            total_defined_functions: inspected.len(),
            vm_hardened_eligible: vmh_ok,
            balanced_vm_eligible: bvm_ok,
        });
        let unresolved_indirect_hot_callers = collect_unresolved_hot_loop_indirect_callers(&module);
        let fn_by_name: BTreeMap<String, FunctionValue<'_>> = module
            .get_functions()
            .filter(|f| f.count_basic_blocks() > 0)
            .map(|f| (f.get_name().to_string_lossy().into_owned(), f))
            .collect();
        for info in inspected {
            let (annotations, forced_vm) = ann_by_name.get(&info.name).cloned().unwrap_or_default();
            let (eh_kind, high_entropy_constants, small_constants) = match fn_by_name
                .get(&info.name)
                .copied()
            {
                Some(func) => {
                    if let Some(global_name) = (info.loop_kind == LoopKind::None)
                        .then(|| detect_standalone_table_getter(&module, func))
                        .flatten()
                    {
                        advisories.push(InspectAdvisory {
                            code: "standalone_table_getter",
                            severity: "warning",
                            module: item.label.clone(),
                            function: info.name.clone(),
                            global: Some(global_name.clone()),
                            message: format!(
                                "noinline table getter reading constant array `{global_name}` prevents --array-encode-indexed consumer fusion and remains a directly callable oracle under dynamic tracing; allow inlining into the consumer or virtualize the consumer"
                            ),
                        });
                    } else if let Some(global_name) =
                        detect_caller_indexed_table_consumer(&module, func, &info, forced_vm)
                    {
                        advisories.push(InspectAdvisory {
                            code: "caller_indexed_table_consumer",
                            severity: "warning",
                            module: item.label.clone(),
                            function: info.name.clone(),
                            global: Some(global_name.clone()),
                            message: format!(
                                "non-VM function dynamically indexes constant array `{global_name}` behind an externally reachable entry point; dynamic micro-emulation can still probe table entries unless the consumer is virtualized (#[lyra::vm] / LYRA_VM) or kept internal behind caller-entangled --arg-encode"
                            ),
                        });
                    }
                    if !info.has_no_obfuscate
                        && unresolved_indirect_hot_callers.contains(&(func.as_value_ref() as usize))
                    {
                        advisories.push(InspectAdvisory {
                            code: "hot_loop_indirect_call",
                            severity: "warning",
                            module: item.label.clone(),
                            function: info.name.clone(),
                            global: None,
                            message: "hot loop invokes an unresolved indirect call (dynamic callback or external vtable); static hot-loop throttling cannot see its callees — annotate hot callback targets with #[lyra::no_constant_blind_icmp] or #[lyra::no_obfuscate] if they contain high-entropy comparisons".to_string(),
                        });
                    }
                    (
                        classify_eh_kind(func, &info),
                        count_high_entropy_constants(func),
                        count_small_constants(func),
                    )
                }
                None => (if info.has_eh { "itanium" } else { "none" }, 0, 0),
            };
            let pgo_count = pgo.and_then(|p| p.lookup(&info.name));
            let pgo_hot = match (pgo, pgo_count) {
                (Some(p), Some(c)) => Some(p.is_hot(c)),
                _ => None,
            };
            all_entries.push(EntryRecord {
                mod_order,
                module_label: item.label.clone(),
                info,
                eh_kind,
                high_entropy_constants,
                small_constants,
                annotations,
                forced_vm,
                pgo_count,
                pgo_hot,
            });
        }
    }

    // Rank eligible functions across all modules:
    // - Explicitly forced-VM source-annotated functions always come first.
    // - When PGO data is supplied (`--profdata`), empirically hot functions
    //   (`pgo_hot == Some(true)`) are demoted out of automatic VM overrides
    //   into the native base preset, while empirically cold functions
    //   (`pgo_hot == Some(false)`) that are `vm_hardened_eligible` are unlocked
    //   and ranked ahead of unprofiled functions.
    let mut ranked: Vec<(bool, bool, usize, &InspectedFunction)> = all_entries
        .iter()
        .filter(|e| {
            if !is_valid_profile_function_name(&e.info.name) {
                return false;
            }
            if e.forced_vm && e.info.vm_hardened_eligible {
                return true;
            }
            match e.pgo_hot {
                Some(true) => false,
                Some(false) => e.info.vm_hardened_eligible,
                None => e.info.balanced_vm_eligible,
            }
        })
        .map(|e| {
            let pgo_cold = e.pgo_hot == Some(false);
            (e.forced_vm, pgo_cold, e.mod_order, &e.info)
        })
        .collect();
    ranked.sort_by(|(fa, ca, ma, a), (fb, cb, mb, b)| {
        fb.cmp(fa)
            .then_with(|| cb.cmp(ca))
            .then_with(|| b.vm_priority_score.cmp(&a.vm_priority_score))
            .then_with(|| ma.cmp(mb))
            .then_with(|| a.module_index.cmp(&b.module_index))
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut recommended: Vec<String> = Vec::new();
    let mut rec_set: HashSet<String> = HashSet::new();
    for (_, _, _, cand) in ranked {
        if recommended.len() >= vm_max_functions {
            break;
        }
        if rec_set.insert(cand.name.clone()) {
            recommended.push(cand.name.clone());
        }
    }

    let mut skip_reason_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut vm_hardened_skip_reason_counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &all_entries {
        if let Some(reason) = &entry.info.balanced_vm_skip_reason {
            *skip_reason_counts.entry(reason.clone()).or_insert(0) += 1;
        }
        if let Some(reason) = &entry.info.vm_hardened_skip_reason {
            *vm_hardened_skip_reason_counts
                .entry(reason.clone())
                .or_insert(0) += 1;
        }
    }

    let summary = InspectSummary {
        total_defined_functions: all_entries.len(),
        vm_hardened_eligible: all_entries
            .iter()
            .filter(|e| e.info.vm_hardened_eligible)
            .count(),
        balanced_vm_eligible: all_entries
            .iter()
            .filter(|e| e.info.balanced_vm_eligible)
            .count(),
        loop_hot_functions: all_entries
            .iter()
            .filter(|e| e.info.loop_kind.is_hot())
            .count(),
        bounded_small_loop_functions: all_entries
            .iter()
            .filter(|e| e.info.loop_kind == LoopKind::BoundedSmall)
            .count(),
        eh_functions: all_entries.iter().filter(|e| e.info.has_eh).count(),
        itanium_eh_functions: all_entries
            .iter()
            .filter(|e| e.eh_kind == "itanium")
            .count(),
        windows_msvc_eh_functions: all_entries
            .iter()
            .filter(|e| e.eh_kind == "windows-msvc")
            .count(),
        total_high_entropy_constants: all_entries.iter().map(|e| e.high_entropy_constants).sum(),
        total_small_constants: all_entries.iter().map(|e| e.small_constants).sum(),
        no_obfuscate_functions: all_entries
            .iter()
            .filter(|e| e.info.has_no_obfuscate)
            .count(),
        annotated_functions: all_entries
            .iter()
            .filter(|e| !e.annotations.is_empty())
            .count(),
        advisories: advisories.len(),
        pgo_hot_threshold: pgo.map(|p| p.hot_threshold),
        pgo_matched_functions: pgo
            .map(|_| all_entries.iter().filter(|e| e.pgo_count.is_some()).count()),
        pgo_hot_functions: pgo.map(|_| {
            all_entries
                .iter()
                .filter(|e| e.pgo_hot == Some(true))
                .count()
        }),
    };

    let functions: Vec<FunctionRow> = all_entries
        .into_iter()
        .map(|entry| {
            let cost_tier = match entry.pgo_hot {
                Some(true) if entry.info.vm_hardened_eligible => "high (pgo-hot)",
                Some(false) if entry.info.vm_hardened_eligible => "low (pgo-cold)",
                _ => estimated_vm_cost_tier(&entry.info),
            };
            let est_kb = estimated_vm_text_kb(&entry.info);
            let rec = rec_set.contains(&entry.info.name);
            FunctionRow {
                module: entry.module_label,
                info: entry.info,
                eh_kind: entry.eh_kind,
                high_entropy_constants: entry.high_entropy_constants,
                small_constants: entry.small_constants,
                estimated_vm_cost_tier: cost_tier,
                estimated_vm_text_kb: est_kb,
                recommended_for_vm_override: rec,
                pgo_count: entry.pgo_count,
                pgo_hot: entry.pgo_hot,
                annotations: entry.annotations,
            }
        })
        .collect();

    let overrides = if recommended.is_empty() {
        Vec::new()
    } else {
        vec![StarterOverride {
            functions: recommended.clone(),
            preset: override_preset.to_string(),
            vm_max_functions: (vm_max_functions != DEFAULT_MAX_FUNCTIONS)
                .then_some(vm_max_functions),
        }]
    };
    let starter_profile = StarterProfile {
        version: 2,
        seed,
        preset: base_preset.to_string(),
        overrides,
    };

    // Self-validate starter profile JSON against the production v2 parser.
    let serialized =
        serde_json::to_vec_pretty(&starter_profile).context("serialize starter v2 profile")?;
    profile::parse_bytes(&serialized)
        .context("internal error: generated starter v2 profile failed validation")?;

    Ok(InspectReport {
        schema_version: 1,
        version: env!("CARGO_PKG_VERSION"),
        mode,
        input: input_label,
        target_triple: primary_triple,
        data_layout: primary_layout,
        vm_max_functions,
        modules: module_summaries,
        skipped_units,
        summary,
        skip_reason_counts,
        vm_hardened_skip_reason_counts,
        recommended_vm_override_functions: recommended,
        advisories,
        functions,
        starter_profile,
    })
}

fn write_profile_atomic(
    output: &Path,
    alias_sources: &[PathBuf],
    profile_obj: &StarterProfile,
) -> Result<()> {
    for src in alias_sources {
        ir::reject_alias(src, output)?;
    }
    let mut json =
        serde_json::to_string_pretty(profile_obj).context("serialize starter v2 profile")?;
    json.push('\n');
    profile::parse_bytes(json.as_bytes()).context("validate generated starter v2 profile")?;

    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).context("create starter profile output directory")?;
    for src in alias_sources {
        ir::reject_alias(src, output)?;
    }
    let staging = WorkDir::create(parent, false)?;
    let staged = staging.path().join("profile.json");
    fs::write(&staged, json.as_bytes()).context("write staged starter profile")?;
    fs::rename(&staged, output).context("atomically publish starter profile")?;
    Ok(())
}

// ===========================================================================
// Cargo project-wide IR collection (`lyra inspect --project DIR`)
// ===========================================================================

#[derive(Debug, Deserialize)]
struct WrapperInspectMeta {
    #[serde(rename = "crate")]
    crate_name: String,
    crate_types: Vec<String>,
    ll: String,
}

fn cargo_profile_env_suffix(profile: &str) -> Result<String> {
    ensure!(
        !profile.is_empty()
            && profile
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid --cargo-profile {profile:?}: expected non-empty ASCII letters, digits, `-`, or `_`"
    );
    Ok(profile.replace('-', "_").to_ascii_uppercase())
}

fn selected_project_crate_names(
    args: &InspectArgs,
    metadata: &serde_json::Value,
) -> Result<Vec<String>> {
    let packages = metadata["packages"]
        .as_array()
        .context("cargo metadata has no packages")?;
    let members: HashSet<&str> = metadata["workspace_members"]
        .as_array()
        .context("cargo metadata has no workspace_members")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let package_filter: HashSet<&str> = args.package.iter().map(String::as_str).collect();
    let want_tests = args.tests || !args.test.is_empty() || args.all_targets;
    let want_examples = args.examples || !args.example.is_empty() || args.all_targets;
    let want_benches = args.benches || !args.bench.is_empty() || args.all_targets;

    let mut names = BTreeSet::new();
    for pkg in packages {
        let Some(id) = pkg["id"].as_str() else {
            continue;
        };
        if !members.contains(id) {
            continue;
        }
        if !package_filter.is_empty() {
            let pkg_name = pkg["name"].as_str().unwrap_or("");
            if !package_filter.contains(pkg_name) {
                continue;
            }
        }
        if let Some(targets) = pkg["targets"].as_array() {
            for target in targets {
                let is_relevant = target["kind"].as_array().is_some_and(|kinds| {
                    kinds.iter().any(|k| match k.as_str() {
                        Some("bin" | "lib" | "rlib" | "cdylib" | "dylib" | "staticlib") => true,
                        Some("test") => want_tests,
                        Some("example") => want_examples,
                        Some("bench") => want_benches,
                        _ => false,
                    })
                });
                if is_relevant {
                    if let Some(name) = target["name"].as_str() {
                        names.insert(name.replace('-', "_"));
                    }
                }
            }
        }
    }
    for explicit in args
        .bin
        .iter()
        .chain(args.test.iter())
        .chain(args.example.iter())
        .chain(args.bench.iter())
    {
        names.insert(explicit.replace('-', "_"));
    }
    Ok(names.into_iter().collect())
}

fn has_explicit_cargo_target_flags(args: &InspectArgs) -> bool {
    args.lib
        || !args.bin.is_empty()
        || args.bins
        || !args.test.is_empty()
        || args.tests
        || !args.example.is_empty()
        || args.examples
        || !args.bench.is_empty()
        || args.benches
        || args.all_targets
        || args.crate_type.is_some()
}

fn validate_inspect_args(args: &InspectArgs) -> Result<()> {
    ensure!(
        (1..=MAX_VM_FUNCTIONS_LIMIT).contains(&args.vm_max_functions),
        "--vm-max-functions must be between 1 and {MAX_VM_FUNCTIONS_LIMIT} (got {})",
        args.vm_max_functions
    );
    Preset::from_name(&args.base_preset)
        .with_context(|| format!("invalid --base-preset {:?}", args.base_preset))?;
    Preset::from_name(&args.override_preset)
        .with_context(|| format!("invalid --override-preset {:?}", args.override_preset))?;

    let mode_count = usize::from(args.input.is_some())
        + usize::from(args.project.is_some())
        + usize::from(args.compile_commands.is_some())
        + usize::from(!args.compiler.is_empty());
    ensure!(
        mode_count == 1,
        "provide exactly one of `--input FILE.ll`, `--project CARGO_DIR`, `--compile-commands FILE`, or `-- <clang|clang++|clang-cl> <ARGS>`"
    );

    let has_cargo_opts = args.target.is_some()
        || args.toolchain.is_some()
        || has_explicit_cargo_target_flags(args)
        || !args.package.is_empty()
        || args.workspace
        || !args.obfuscate_crate.is_empty()
        || !args.features.is_empty()
        || args.all_features
        || args.no_default_features
        || args.cargo_profile.is_some();
    ensure!(
        args.project.is_some() || !has_cargo_opts,
        "--target, --toolchain, --bin/--bins, --lib, --test/--tests, --example/--examples, --bench/--benches, --all-targets, --package, --workspace, --crate-type, --obfuscate-crate, --features/--all-features/--no-default-features, and --cargo-profile are only valid with --project"
    );
    if let Some(profile) = &args.cargo_profile {
        cargo_profile_env_suffix(profile)?;
    }
    if !args.bin.is_empty() {
        ensure!(
            !args.lib && !matches!(args.crate_type, Some(k) if k != CrateKind::Bin),
            "--bin cannot be combined with --lib or a non-bin --crate-type"
        );
    }
    if args.crate_type.is_some() {
        ensure!(
            !args.lib
                && !args.bins
                && !args.tests
                && args.test.is_empty()
                && !args.examples
                && args.example.is_empty()
                && !args.benches
                && args.bench.is_empty()
                && !args.all_targets,
            "--crate-type cannot be combined with --lib, --bins, --test/--tests, --example/--examples, --bench/--benches, or --all-targets"
        );
    }
    ensure!(
        args.pgo_hot_threshold.is_none() || args.profdata.is_some(),
        "--pgo-hot-threshold requires --profdata"
    );
    Ok(())
}

fn selected_package_has_lib(project_dir: &Path, metadata: &serde_json::Value) -> Result<bool> {
    let packages = metadata["packages"]
        .as_array()
        .context("cargo metadata has no packages")?;
    let manifest = project_dir
        .join("Cargo.toml")
        .canonicalize()
        .context("resolve project Cargo.toml")?;
    for pkg in packages {
        if let Some(pm) = pkg["manifest_path"].as_str() {
            if Path::new(pm).canonicalize().ok().as_deref() == Some(manifest.as_path()) {
                return Ok(pkg["targets"].as_array().is_some_and(|targets| {
                    targets.iter().any(|t| {
                        t["kind"].as_array().is_some_and(|kinds| {
                            kinds.iter().any(|k| {
                                matches!(
                                    k.as_str(),
                                    Some("lib" | "rlib" | "cdylib" | "dylib" | "staticlib")
                                )
                            })
                        })
                    })
                }));
            }
        }
    }
    Ok(false)
}

fn collect_cargo_project_ir(
    args: &InspectArgs,
    project_dir: &Path,
    staging: &Path,
) -> Result<(Vec<ModuleInput>, Vec<PathBuf>)> {
    let manifest = project_dir.join("Cargo.toml");
    ensure!(
        project_dir.is_dir() && manifest.is_file(),
        "--project expects a Cargo project directory containing Cargo.toml: {}",
        project_dir.display()
    );
    if let Some(profile_out) = &args.emit_profile {
        ir::reject_alias(&manifest, profile_out)?;
    }

    let resolved_toolchain = args
        .toolchain
        .as_deref()
        .map(toolchain::normalize_toolchain_name)
        .transpose()?;
    let rustc_info =
        toolchain::ensure_compatible_rustc(resolved_toolchain.as_deref(), Some(project_dir))?;

    let target = match &args.target {
        Some(t) => t.clone(),
        None => rustc_info.host.clone(),
    };
    let metadata =
        crate::read_cargo_metadata_with_toolchain(project_dir, resolved_toolchain.as_deref())?;

    let mut build_target_args: Vec<String> = Vec::new();
    if args.workspace {
        build_target_args.push("--workspace".into());
    }
    for pkg in &args.package {
        build_target_args.push("--package".into());
        build_target_args.push(pkg.clone());
    }
    if has_explicit_cargo_target_flags(args) {
        if let Some(kind) = args.crate_type {
            if !args.bin.is_empty() {
                for bin_name in &args.bin {
                    build_target_args.push("--bin".into());
                    build_target_args.push(bin_name.clone());
                }
            } else {
                let name = crate::detect_default_target(project_dir, &metadata, kind)?;
                build_target_args.extend(kind.cargo_build_arg(&name));
            }
        } else {
            if args.lib {
                build_target_args.push("--lib".into());
            }
            for bin_name in &args.bin {
                build_target_args.push("--bin".into());
                build_target_args.push(bin_name.clone());
            }
            if args.bins {
                build_target_args.push("--bins".into());
            }
            for test_name in &args.test {
                build_target_args.push("--test".into());
                build_target_args.push(test_name.clone());
            }
            if args.tests {
                build_target_args.push("--tests".into());
            }
            for example_name in &args.example {
                build_target_args.push("--example".into());
                build_target_args.push(example_name.clone());
            }
            if args.examples {
                build_target_args.push("--examples".into());
            }
            for bench_name in &args.bench {
                build_target_args.push("--bench".into());
                build_target_args.push(bench_name.clone());
            }
            if args.benches {
                build_target_args.push("--benches".into());
            }
            if args.all_targets {
                build_target_args.push("--all-targets".into());
            }
        }
    } else if !args.workspace && args.package.is_empty() {
        if let Ok(bin_name) = crate::detect_default_target(project_dir, &metadata, CrateKind::Bin) {
            build_target_args.push("--bin".into());
            build_target_args.push(bin_name);
        } else if selected_package_has_lib(project_dir, &metadata)? {
            build_target_args.push("--lib".into());
        } else {
            build_target_args.push("--workspace".into());
        }
    }

    let mut crates: Vec<String> = args
        .obfuscate_crate
        .iter()
        .map(|name| name.replace('-', "_"))
        .collect();
    if crates.is_empty() {
        crates = selected_project_crate_names(args, &metadata)?;
    }
    ensure!(
        !crates.is_empty(),
        "no inspectable workspace crates found in {}",
        project_dir.display()
    );

    let wrapper = crate::find_self_bin("lyra_wrapper")?;
    let cargo_target_dir = staging.join("cargo-target");
    let inspect_ir_dir = staging.join("ir");
    fs::create_dir_all(&cargo_target_dir).context("create private Cargo staging target dir")?;
    fs::create_dir_all(&inspect_ir_dir).context("create private inspect IR dir")?;

    let mut cmd = Command::new("cargo");
    cmd.current_dir(project_dir);
    toolchain::apply_toolchain_env(&mut cmd, resolved_toolchain.as_deref());
    cmd.env("CARGO_TARGET_DIR", &cargo_target_dir);
    cmd.env("CARGO_PROFILE_RELEASE_LTO", "off");
    cmd.env("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "1");
    cmd.env("CARGO_PROFILE_DEV_LTO", "off");
    cmd.env("CARGO_PROFILE_DEV_CODEGEN_UNITS", "1");
    cmd.env("CARGO_PROFILE_TEST_LTO", "off");
    cmd.env("CARGO_PROFILE_TEST_CODEGEN_UNITS", "1");
    cmd.env("CARGO_PROFILE_BENCH_LTO", "off");
    cmd.env("CARGO_PROFILE_BENCH_CODEGEN_UNITS", "1");
    if let Some(profile) = &args.cargo_profile {
        let suffix = cargo_profile_env_suffix(profile)?;
        cmd.env(format!("CARGO_PROFILE_{suffix}_LTO"), "off");
        cmd.env(format!("CARGO_PROFILE_{suffix}_CODEGEN_UNITS"), "1");
    }
    cmd.env("RUSTC_WRAPPER", &wrapper);
    cmd.env("LYRA_INSPECT_IR_DIR", &inspect_ir_dir);
    cmd.env("LYRA_OBFUSCATE_CRATES", crates.join(","));
    cmd.env("LYRA_TARGET", &target);
    cmd.arg("build");
    if let Some(profile) = &args.cargo_profile {
        cmd.arg("--profile").arg(profile);
    } else {
        cmd.arg("--release");
    }
    cmd.args(["--target", &target]);
    cmd.args(&build_target_args);
    if args.all_features {
        cmd.arg("--all-features");
    }
    if args.no_default_features {
        cmd.arg("--no-default-features");
    }
    for feat in &args.features {
        cmd.arg("--features").arg(feat);
    }

    let output = cmd
        .output()
        .context("run cargo build for `lyra inspect --project`")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "cargo inspect build failed ({}):\n{}",
            output.status,
            stderr.trim()
        );
    }

    let mut meta_files: Vec<PathBuf> = fs::read_dir(&inspect_ir_dir)
        .context("read captured inspect IR directory")?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
        })
        .collect();
    meta_files.sort();

    let mut collected: Vec<(String, String, PathBuf)> = Vec::new();
    for meta_path in meta_files {
        let bytes = fs::read(&meta_path)
            .with_context(|| format!("read inspect metadata {}", meta_path.display()))?;
        let meta: WrapperInspectMeta = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse inspect metadata {}", meta_path.display()))?;
        let ll_path = inspect_ir_dir.join(&meta.ll);
        ensure!(
            ll_path.is_file(),
            "captured inspect IR missing for crate {}: {}",
            meta.crate_name,
            ll_path.display()
        );
        let kind_suffix = if meta.crate_types.is_empty() {
            String::new()
        } else {
            format!(" ({})", meta.crate_types.join(","))
        };
        let label = format!("{}{kind_suffix}", meta.crate_name);
        collected.push((meta.crate_name, label, ll_path));
    }
    collected.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    ensure!(
        !collected.is_empty(),
        "cargo build completed without capturing LLVM IR for requested crate(s) {:?}; check --bin / --lib / --obfuscate-crate",
        crates
    );

    let modules = collected
        .into_iter()
        .map(|(crate_name, label, ir_path)| ModuleInput {
            label: crate_name,
            source: label,
            ir_path,
        })
        .collect();
    Ok((modules, vec![manifest]))
}

// ===========================================================================
// CMake/Ninja compile_commands.json IR collection (`--compile-commands FILE`)
// ===========================================================================

#[derive(Debug, Deserialize)]
pub(crate) struct CompileCommandEntry {
    pub(crate) directory: String,
    pub(crate) file: String,
    #[serde(default)]
    pub(crate) output: Option<String>,
    #[serde(default)]
    pub(crate) arguments: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) command: Option<String>,
}

pub(crate) fn is_c_or_cxx_source_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "c" | "cc" | "cpp" | "cxx" | "c++" | "cp" | "m" | "mm" | "i" | "ii"
    )
}

/// Tokenize a `compile_commands.json` `command` string without invoking a shell.
///
/// On POSIX, honors single quotes, double quotes, and backslash escapes.
/// On Windows, treats `\` as a literal path separator outside quotes and honors
/// `\"` / `\\` escapes preceding quotes per MSVC/CMake quoting conventions.
fn split_compile_command_for_platform(command: &str, windows_mode: bool) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = command.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '\\' {
                if let Some(&next) = chars.peek() {
                    if next == '"'
                        || next == '\\'
                        || (!windows_mode && (next == '$' || next == '`'))
                    {
                        cur.push(chars.next().unwrap());
                    } else {
                        cur.push(ch);
                    }
                } else {
                    cur.push(ch);
                }
            } else if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            c if c.is_ascii_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\'' if !windows_mode => {
                in_single = true;
                in_token = true;
            }
            '\\' if !windows_mode => {
                in_token = true;
                if let Some(escaped) = chars.next() {
                    cur.push(escaped);
                } else {
                    bail!("unterminated trailing backslash in compile command");
                }
            }
            other => {
                in_token = true;
                cur.push(other);
            }
        }
    }
    ensure!(
        !in_single && !in_double,
        "unterminated quote in compile_commands.json command string"
    );
    if in_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

pub(crate) fn split_compile_command(command: &str) -> Result<Vec<String>> {
    split_compile_command_for_platform(command, cfg!(windows))
}

/// If a compilation database was generated with `lyra cmake` (`lyra cc ... -- <driver> ...`),
/// unwrap the `lyra cc` launcher prefix to expose the underlying compiler command.
pub(crate) fn unwrap_lyra_cc_launcher(tokens: &[String]) -> Vec<String> {
    if tokens.len() >= 4 {
        let prog_stem = Path::new(&tokens[0])
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if prog_stem == "lyra" && tokens[1] == "cc" {
            if let Some(sep) = tokens.iter().position(|t| t == "--") {
                if sep + 1 < tokens.len() {
                    return tokens[sep + 1..].to_vec();
                }
            }
        }
    }
    tokens.to_vec()
}

pub(crate) fn read_compile_database(db_path: &Path) -> Result<Vec<CompileCommandEntry>> {
    let meta = fs::metadata(db_path)
        .with_context(|| format!("stat compile database {}", db_path.display()))?;
    ensure!(
        meta.is_file(),
        "--compile-commands must point to a regular JSON file: {}",
        db_path.display()
    );
    let file = File::open(db_path)
        .with_context(|| format!("open compile database {}", db_path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_COMPILE_DB_BYTES + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("read compile database {}", db_path.display()))?;
    ensure!(
        (buf.len() as u64) <= MAX_COMPILE_DB_BYTES,
        "compile database {} exceeds maximum supported size ({} MiB)",
        db_path.display(),
        MAX_COMPILE_DB_BYTES / (1024 * 1024)
    );
    let entries: Vec<CompileCommandEntry> = serde_json::from_slice(&buf)
        .with_context(|| format!("parse JSON compilation database {}", db_path.display()))?;
    ensure!(
        !entries.is_empty(),
        "compile database {} contains no entries",
        db_path.display()
    );
    Ok(entries)
}

fn collect_compile_commands_ir(
    args: &InspectArgs,
    db_path: &Path,
    staging: &Path,
) -> Result<(Vec<ModuleInput>, Vec<SkippedUnit>, Vec<PathBuf>)> {
    if let Some(profile_out) = &args.emit_profile {
        ir::reject_alias(db_path, profile_out)?;
    }
    let entries = read_compile_database(db_path)?;
    let ir_dir = staging.join("ir");
    fs::create_dir_all(&ir_dir).context("create staging IR directory for compile_commands")?;

    let mut modules = Vec::new();
    let mut skipped_units = Vec::new();
    let mut alias_sources = vec![db_path.to_path_buf()];

    for (idx, entry) in entries.iter().enumerate() {
        ensure!(
            !entry.directory.is_empty() && !entry.file.is_empty(),
            "compile_commands.json entry {idx} has empty directory or file"
        );
        let file_path = Path::new(&entry.file);
        if !is_c_or_cxx_source_file(file_path) {
            skipped_units.push(SkippedUnit {
                file: entry.file.clone(),
                reason: "non_c_cxx_source".to_string(),
            });
            continue;
        }
        ensure!(
            modules.len() < MAX_INSPECT_UNITS,
            "compile_commands.json exceeds maximum inspectable C/C++ translation units ({MAX_INSPECT_UNITS})"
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
        let mut compiler_cmd: Vec<OsString> = Vec::with_capacity(unwrapped.len());
        compiler_cmd.push(driver.into_os_string());
        compiler_cmd.extend(unwrapped[1..].iter().map(OsString::from));

        let entry_dir = PathBuf::from(&entry.directory);
        ensure!(
            entry_dir.is_dir(),
            "compile_commands.json entry {idx} directory does not exist: {}",
            entry_dir.display()
        );
        let staged_ll = ir_dir.join(format!("unit_{idx:04}.ll"));
        let source = clang::emit_ir_for_inspect_in_dir(&compiler_cmd, &staged_ll, Some(&entry_dir))
            .with_context(|| {
                format!(
                    "emit read-only IR for compile_commands.json entry {idx} ({})",
                    entry.file
                )
            })?;
        if let Some(profile_out) = &args.emit_profile {
            ir::reject_alias(&source, profile_out)?;
        }
        let label = source
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&entry.file)
            .to_string();
        alias_sources.push(source.clone());
        modules.push(ModuleInput {
            label,
            source: source.display().to_string(),
            ir_path: staged_ll,
        });
    }

    ensure!(
        !modules.is_empty(),
        "compile database {} contained no inspectable C/C++ translation units",
        db_path.display()
    );
    Ok((modules, skipped_units, alias_sources))
}

pub(crate) fn run(raw: &[OsString]) -> Result<()> {
    let args = match InspectArgs::try_parse_from(
        std::iter::once(OsString::from("lyra inspect")).chain(raw.iter().cloned()),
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

    validate_inspect_args(&args)?;

    // Keep temporary IR/Cargo staging alive until inspection completes.
    let _staging_guard: Option<WorkDir>;
    let (mode, input_label, modules, skipped_units, alias_sources) =
        if let Some(input) = &args.input {
            if let Some(profile_out) = &args.emit_profile {
                ir::reject_alias(input, profile_out)?;
            }
            _staging_guard = None;
            let label = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("module")
                .to_string();
            (
                "ir",
                input.display().to_string(),
                vec![ModuleInput {
                    label,
                    source: input.display().to_string(),
                    ir_path: input.clone(),
                }],
                Vec::new(),
                vec![input.clone()],
            )
        } else if let Some(project_dir) = &args.project {
            let staging = WorkDir::create(&std::env::temp_dir(), false)?;
            let (modules, alias_sources) =
                collect_cargo_project_ir(&args, project_dir, staging.path())?;
            _staging_guard = Some(staging);
            (
                "cargo-project",
                project_dir.display().to_string(),
                modules,
                Vec::new(),
                alias_sources,
            )
        } else if let Some(db_path) = &args.compile_commands {
            let staging = WorkDir::create(&std::env::temp_dir(), false)?;
            let (modules, skipped_units, alias_sources) =
                collect_compile_commands_ir(&args, db_path, staging.path())?;
            _staging_guard = Some(staging);
            (
                "compile-commands",
                db_path.display().to_string(),
                modules,
                skipped_units,
                alias_sources,
            )
        } else {
            let staging = WorkDir::create(&std::env::temp_dir(), false)?;
            let staged_ll = staging.path().join("inspect.ll");
            let source = clang::emit_ir_for_inspect(&args.compiler, &staged_ll)?;
            if let Some(profile_out) = &args.emit_profile {
                ir::reject_alias(&source, profile_out)?;
            }
            let label = source
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("module")
                .to_string();
            _staging_guard = Some(staging);
            (
                "clang",
                source.display().to_string(),
                vec![ModuleInput {
                    label,
                    source: source.display().to_string(),
                    ir_path: staged_ll,
                }],
                Vec::new(),
                vec![source],
            )
        };

    let pgo_profile = match &args.profdata {
        Some(path) => {
            if let Some(profile_out) = &args.emit_profile {
                ir::reject_alias(path, profile_out)?;
            }
            Some(load_pgo_profile(path, args.pgo_hot_threshold)?)
        }
        None => None,
    };
    let report = build_multi_module_report_with_pgo(
        mode,
        input_label,
        &modules,
        skipped_units,
        args.seed,
        args.vm_max_functions,
        &args.base_preset,
        &args.override_preset,
        pgo_profile.as_ref(),
    )?;

    if let Some(profile_out) = &args.emit_profile {
        write_profile_atomic(profile_out, &alias_sources, &report.starter_profile)?;
    }

    if args.json {
        crate::logging::write_stdout_line(&serde_json::to_string_pretty(&report)?)?;
    } else {
        crate::logging::write_stdout_raw(&report.render_text())?;
        if let Some(profile_out) = &args.emit_profile {
            tracing::info!(
                target: "lyra::inspect",
                status = "ok",
                path = %profile_out.display(),
                "wrote starter v2 profile"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::PassOptions;

    const SAMPLE_IR: &str = r#"
declare i32 @__gxx_personality_v0(...)
declare void @ext_throw()

define i32 @cold_auth_gate(i64 %k) nounwind {
entry:
  %a = xor i64 %k, 11400714819323198485
  %b = mul i64 %a, 7046029254386353131
  %eq = icmp eq i64 %b, 11190917226401535503
  %res = select i1 %eq, i32 1, i32 0
  ret i32 %res
}

define i32 @bounded_handshake(i32 %seed) nounwind {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %seed, %entry ], [ %nacc, %loop ]
  %m = mul i32 %acc, 666066193
  %nacc = xor i32 %m, %i
  %ni = add nuw nsw i32 %i, 1
  %c = icmp ult i32 %ni, 4
  br i1 %c, label %loop, label %done
done:
  ret i32 %nacc
}

define internal i32 @hot_leaf(i32 %x) noinline nounwind {
entry:
  %a = xor i32 %x, 1650317971
  %b = add i32 %a, 2971215073
  %c = mul i32 %b, 2654435761
  ret i32 %c
}

define i32 @hot_cipher_loop(i32 %seed, i32 %n) nounwind {
entry:
  %z = icmp eq i32 %n, 0
  br i1 %z, label %done, label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %seed, %entry ], [ %nacc, %loop ]
  %s = call i32 @hot_leaf(i32 %acc)
  %nacc = xor i32 %s, %i
  %ni = add nuw nsw i32 %i, 1
  %c = icmp ult i32 %ni, %n
  br i1 %c, label %loop, label %done
done:
  %out = phi i32 [ %seed, %entry ], [ %nacc, %loop ]
  ret i32 %out
}

define i32 @eh_func(i32 %x) personality ptr @__gxx_personality_v0 {
entry:
  invoke void @ext_throw() to label %ok unwind label %lpad
ok:
  %r = add i32 %x, 1
  ret i32 %r
lpad:
  %lp = landingpad { ptr, i32 } cleanup
  resume { ptr, i32 } %lp
}

define i32 @unsupported_eh_func(i32 %x) personality ptr @__gxx_personality_v0 {
entry:
  invoke void @ext_throw() to label %ok unwind label %catch.dispatch
ok:
  %r = add i32 %x, 1
  ret i32 %r
catch.dispatch:
  %cs = catchswitch within none [label %catch] unwind to caller
catch:
  %cp = catchpad within %cs [ptr null, i32 64, ptr null]
  invoke void @ext_throw() [ "funclet"(token %cp) ] to label %c1 unwind label %nested.cleanup
c1:
  catchret from %cp to label %caught
nested.cleanup:
  %ncl = cleanuppad within %cp []
  cleanupret from %ncl unwind to caller
caught:
  ret i32 -1
}

define i32 @opted_out(i32 %x) #0 {
entry:
  %a = xor i32 %x, 12345
  %b = mul i32 %a, 666066193
  %c = add i32 %b, 99
  ret i32 %c
}

attributes #0 = { nounwind "lyra.no_obfuscate" }
"#;

    const SECOND_TU_IR: &str = r#"
define i32 @cold_auth_gate(i64 %k) nounwind {
entry:
  %a = xor i64 %k, 11400714819323198485
  %b = mul i64 %a, 7046029254386353131
  %eq = icmp eq i64 %b, 11190917226401535503
  %res = select i1 %eq, i32 1, i32 0
  ret i32 %res
}

define i32 @second_tu_switch_dispatch(i64 %cmd) nounwind {
entry:
  switch i64 %cmd, label %def [
    i64 11400714819323198485, label %c1
    i64 7046029254386353131, label %c2
    i64 11190917226401535503, label %c3
  ]
c1:
  ret i32 11
c2:
  ret i32 22
c3:
  ret i32 33
def:
  ret i32 0
}
"#;

    #[test]
    fn inspect_classifies_functions_emits_valid_v2_profile_and_roundtrips() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let in_ll = work.path().join("sample.ll");
        let prof_json = work.path().join("starter.json");
        let out_ll = work.path().join("out.ll");
        fs::write(&in_ll, SAMPLE_IR).unwrap();

        let report = build_multi_module_report(
            "ir",
            in_ll.display().to_string(),
            &[ModuleInput {
                label: "sample.ll".to_string(),
                source: in_ll.display().to_string(),
                ir_path: in_ll.clone(),
            }],
            Vec::new(),
            77,
            4,
            "balanced",
            "vm-hardened",
        )
        .unwrap();

        assert_eq!(report.schema_version, 1);
        assert_eq!(report.mode, "ir");
        assert_eq!(report.modules.len(), 1);
        assert_eq!(report.summary.total_defined_functions, 7);
        assert_eq!(report.summary.vm_hardened_eligible, 5);
        assert_eq!(report.summary.balanced_vm_eligible, 3);
        assert_eq!(report.summary.loop_hot_functions, 2);
        assert_eq!(report.summary.bounded_small_loop_functions, 1);
        assert_eq!(report.summary.eh_functions, 2);
        assert_eq!(report.summary.no_obfuscate_functions, 1);
        assert_eq!(report.skip_reason_counts.get("loop_function"), Some(&2));
        assert_eq!(
            report.skip_reason_counts.get("function_exclusion"),
            Some(&1)
        );
        assert_eq!(report.skip_reason_counts.get("unsafe_function"), Some(&1));
        assert_eq!(report.recommended_vm_override_functions.len(), 3);
        assert!(report
            .recommended_vm_override_functions
            .contains(&"cold_auth_gate".to_string()));
        assert!(report
            .recommended_vm_override_functions
            .contains(&"bounded_handshake".to_string()));
        assert!(report
            .recommended_vm_override_functions
            .contains(&"eh_func".to_string()));

        let by_name: BTreeMap<&str, &FunctionRow> = report
            .functions
            .iter()
            .map(|r| (r.info.name.as_str(), r))
            .collect();
        assert_eq!(by_name["cold_auth_gate"].estimated_vm_cost_tier, "low");
        assert_eq!(
            by_name["bounded_handshake"].estimated_vm_cost_tier,
            "medium"
        );
        assert_eq!(by_name["hot_cipher_loop"].estimated_vm_cost_tier, "high");
        assert_eq!(by_name["eh_func"].estimated_vm_cost_tier, "low");
        assert!(by_name["eh_func"].info.has_eh);
        assert_eq!(
            by_name["unsupported_eh_func"].estimated_vm_cost_tier,
            "excluded"
        );
        assert_eq!(by_name["opted_out"].estimated_vm_cost_tier, "excluded");

        let text = report.render_text();
        assert!(text.contains("cold_auth_gate"));
        assert!(text.contains("bounded(<=4)"));
        assert!(text.contains("unbounded"));
        assert!(text.contains("in-hot-loop"));
        assert!(text.contains("eh_func"));
        assert!(text.contains("function_exclusion"));
        assert!(text.contains("Skips  :"));

        // Write starter profile and round-trip through PassOptions + ir::process_file!
        write_profile_atomic(&prof_json, &[in_ll.clone()], &report.starter_profile).unwrap();
        let parsed = profile::load(&prof_json).unwrap();
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.seed, 77);
        assert_eq!(parsed.preset.as_deref(), Some("balanced"));
        assert_eq!(parsed.overrides.len(), 1);
        assert_eq!(parsed.overrides[0].preset.as_deref(), Some("vm-hardened"));

        let mut passes = PassOptions::default();
        passes.profile = Some(prof_json.clone());
        let resolved_seed = passes.resolve_profile(None).unwrap();
        assert_eq!(resolved_seed, Some(77));

        std::env::set_var("LYRA_SEED", "77");
        ir::process_file(&in_ll, &out_ll, &passes, false).unwrap();
        let transformed = fs::read_to_string(&out_ll).unwrap();
        assert!(transformed.contains("lyra.vm.opaque_dispatch"));
        let ctx = LLVMContext::create();
        let out_mod = ir::load_verified_ir_module(&ctx, &out_ll).unwrap();
        for vm_fn in ["cold_auth_gate", "bounded_handshake"] {
            assert!(
                out_mod
                    .get_function(vm_fn)
                    .unwrap()
                    .get_string_attribute(inkwell::attributes::AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{vm_fn} should be virtualized by generated starter v2 profile"
            );
        }
        assert!(
            out_mod
                .get_function("hot_cipher_loop")
                .unwrap()
                .get_string_attribute(inkwell::attributes::AttributeLoc::Function, "lyra.vm")
                .is_none(),
            "hot_cipher_loop must remain native under generated starter v2 profile"
        );
    }

    #[test]
    fn multi_module_report_ranks_deduplicates_and_aggregates_skips_across_units() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let tu1 = work.path().join("tu_a.ll");
        let tu2 = work.path().join("tu_b.ll");
        fs::write(&tu1, SAMPLE_IR).unwrap();
        fs::write(&tu2, SECOND_TU_IR).unwrap();

        let report = build_multi_module_report(
            "compile-commands",
            "compile_commands.json".to_string(),
            &[
                ModuleInput {
                    label: "tu_a.c".to_string(),
                    source: tu1.display().to_string(),
                    ir_path: tu1.clone(),
                },
                ModuleInput {
                    label: "tu_b.c".to_string(),
                    source: tu2.display().to_string(),
                    ir_path: tu2.clone(),
                },
            ],
            vec![SkippedUnit {
                file: "boot.S".to_string(),
                reason: "non_c_cxx_source".to_string(),
            }],
            42,
            4,
            "balanced",
            "vm-hardened",
        )
        .unwrap();

        assert_eq!(report.modules.len(), 2);
        assert_eq!(report.skipped_units.len(), 1);
        assert_eq!(report.summary.total_defined_functions, 9);
        // Duplicate linkage name `cold_auth_gate` across two TUs must appear
        // only once in recommended_vm_override_functions so v2 profile stays valid.
        let recs = &report.recommended_vm_override_functions;
        assert_eq!(recs.len(), 4);
        assert_eq!(recs.iter().filter(|n| *n == "cold_auth_gate").count(), 1);
        assert!(recs.contains(&"second_tu_switch_dispatch".to_string()));
        assert!(recs.contains(&"bounded_handshake".to_string()));
        assert!(recs.contains(&"eh_func".to_string()));

        let text = report.render_text();
        assert!(text.contains("Modules: 2 inspected (1 non-C/C++ skipped)"));
        assert!(text.contains("tu_a.c"));
        assert!(text.contains("tu_b.c"));
    }

    #[test]
    fn compile_command_tokenizer_unwrapper_and_extension_filter_handle_posix_and_windows() {
        // POSIX quoting, spaces, escaped spaces, and single quotes.
        let posix = split_compile_command_for_platform(
            r#"/usr/bin/clang++ -O2 -DMSG="hello \"world\"" -I'/tmp/my dir' -Ipath\ with\ space -c foo.cpp"#,
            false,
        )
        .unwrap();
        assert_eq!(
            posix,
            vec![
                "/usr/bin/clang++",
                "-O2",
                "-DMSG=hello \"world\"",
                "-I/tmp/my dir",
                "-Ipath with space",
                "-c",
                "foo.cpp",
            ]
        );

        // Windows paths with backslashes and quoted executable with spaces.
        let win = split_compile_command_for_platform(
            r#""C:\Program Files\LLVM\bin\clang-cl.exe" /O2 /I"C:\my proj\inc" /c C:\src\auth.cpp"#,
            true,
        )
        .unwrap();
        assert_eq!(
            win,
            vec![
                r"C:\Program Files\LLVM\bin\clang-cl.exe",
                "/O2",
                r"/IC:\my proj\inc",
                "/c",
                r"C:\src\auth.cpp",
            ]
        );

        // Unterminated quotes must fail clearly.
        assert!(split_compile_command_for_platform("clang -D\"unterminated", false).is_err());
        assert!(split_compile_command_for_platform("clang -D'unterminated", false).is_err());

        // Unwrap `lyra cc ... -- <driver> ...` launcher prefix.
        let wrapped = vec![
            "/opt/bin/lyra".to_string(),
            "cc".to_string(),
            "--preset".to_string(),
            "balanced".to_string(),
            "--".to_string(),
            "/opt/llvm/bin/clang".to_string(),
            "-O2".to_string(),
            "-c".to_string(),
            "a.c".to_string(),
        ];
        assert_eq!(
            unwrap_lyra_cc_launcher(&wrapped),
            vec!["/opt/llvm/bin/clang", "-O2", "-c", "a.c"]
        );

        // Extension classification.
        assert!(is_c_or_cxx_source_file(Path::new("src/auth.c")));
        assert!(is_c_or_cxx_source_file(Path::new("src/auth.CPP")));
        assert!(is_c_or_cxx_source_file(Path::new("src/auth.cc")));
        assert!(is_c_or_cxx_source_file(Path::new("src/auth.mm")));
        assert!(!is_c_or_cxx_source_file(Path::new("src/boot.S")));
        assert!(!is_c_or_cxx_source_file(Path::new("src/res.rc")));
        assert!(!is_c_or_cxx_source_file(Path::new("src/kernel.cu")));
    }

    #[test]
    fn inspect_empty_recommendations_omits_overrides_and_rejects_bad_args_and_aliases() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let only_hot = work.path().join("only_hot.ll");
        fs::write(
            &only_hot,
            r#"
define i32 @only_hot(i32 %x, i32 %n) nounwind {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %x, %entry ], [ %nacc, %loop ]
  %nacc = add i32 %acc, %i
  %ni = add nuw nsw i32 %i, 1
  %c = icmp ult i32 %ni, %n
  br i1 %c, label %loop, label %done
done:
  ret i32 %nacc
}
"#,
        )
        .unwrap();

        let report = build_multi_module_report(
            "ir",
            only_hot.display().to_string(),
            &[ModuleInput {
                label: "only_hot.ll".to_string(),
                source: only_hot.display().to_string(),
                ir_path: only_hot.clone(),
            }],
            Vec::new(),
            42,
            4,
            "balanced",
            "vm-hardened",
        )
        .unwrap();
        assert!(report.recommended_vm_override_functions.is_empty());
        assert!(report.starter_profile.overrides.is_empty());

        let prof = work.path().join("empty_ov.json");
        write_profile_atomic(&prof, &[only_hot.clone()], &report.starter_profile).unwrap();
        let parsed = profile::load(&prof).unwrap();
        assert_eq!(parsed.version, 2);
        assert!(parsed.overrides.is_empty());

        // Reject alias between --emit-profile and --input.
        assert!(
            write_profile_atomic(&only_hot, &[only_hot.clone()], &report.starter_profile).is_err()
        );

        // Reject invalid CLI combinations.
        assert!(run(&[]).is_err());
        assert!(run(&[
            OsString::from("--input"),
            only_hot.as_os_str().to_os_string(),
            OsString::from("--vm-max-functions"),
            OsString::from("0"),
        ])
        .is_err());
        assert!(run(&[
            OsString::from("--input"),
            only_hot.as_os_str().to_os_string(),
            OsString::from("--vm-max-functions"),
            OsString::from("17"),
        ])
        .is_err());
        assert!(run(&[
            OsString::from("--input"),
            only_hot.as_os_str().to_os_string(),
            OsString::from("--base-preset"),
            OsString::from("nonexistent"),
        ])
        .is_err());
        assert!(run(&[
            OsString::from("--input"),
            only_hot.as_os_str().to_os_string(),
            OsString::from("--emit-profile"),
            only_hot.as_os_str().to_os_string(),
        ])
        .is_err());
        // Reject mutually exclusive input modes and Cargo-only flags without --project.
        assert!(run(&[
            OsString::from("--input"),
            only_hot.as_os_str().to_os_string(),
            OsString::from("--project"),
            work.path().as_os_str().to_os_string(),
        ])
        .is_err());
        assert!(run(&[
            OsString::from("--input"),
            only_hot.as_os_str().to_os_string(),
            OsString::from("--bin"),
            OsString::from("foo"),
        ])
        .is_err());
        assert!(run(&[
            OsString::from("--project"),
            work.path().as_os_str().to_os_string(),
            OsString::from("--bin"),
            OsString::from("foo"),
            OsString::from("--lib"),
        ])
        .is_err());
        // Reject empty/malformed compile_commands.json.
        let empty_db = work.path().join("empty_compile_commands.json");
        fs::write(&empty_db, "[]").unwrap();
        assert!(read_compile_database(&empty_db).is_err());
    }

    #[test]
    fn inspect_reports_source_annotations_and_strips_markers_in_memory() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let ir_path = work.path().join("annotated.ll");
        let ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i1 @small_forced_vm(i32 %x) noinline {
entry:
  tail call void asm sideeffect "/* lyra.attr:vm,strict */", ""()
  %c = icmp eq i32 %x, 305419896
  ret i1 %c
}

define i32 @opted_out_fn(i32 %x) noinline {
entry:
  tail call void asm sideeffect "/* lyra.attr:no_obfuscate */", ""()
  %a = xor i32 %x, 305419896
  %b = add i32 %a, 17
  %c = mul i32 %b, 3
  ret i32 %c
}

define i32 @bigger_auto(i32 %x, i32 %y) noinline {
entry:
  %a = xor i32 %x, 305419896
  %b = add i32 %a, %y
  %c = mul i32 %b, 19
  %d = xor i32 %c, 19088743
  %e = add i32 %d, %x
  ret i32 %e
}
"#;
        fs::write(&ir_path, ir).unwrap();
        let report = build_multi_module_report(
            "ir",
            ir_path.display().to_string(),
            &[ModuleInput {
                label: "annotated.ll".to_string(),
                source: ir_path.display().to_string(),
                ir_path: ir_path.clone(),
            }],
            Vec::new(),
            42,
            2,
            "balanced",
            "vm-hardened",
        )
        .unwrap();
        assert_eq!(report.summary.annotated_functions, 2);
        assert_eq!(report.summary.no_obfuscate_functions, 1);

        let by_name: BTreeMap<&str, &FunctionRow> = report
            .functions
            .iter()
            .map(|r| (r.info.name.as_str(), r))
            .collect();
        let small = by_name["small_forced_vm"];
        assert!(
            small.info.vm_hardened_eligible,
            "2-instruction #[lyra::vm] function must be reported eligible after in-memory marker strip: {:?}",
            small.info.vm_hardened_skip_reason
        );
        assert_eq!(small.annotations, vec!["vm,strict".to_owned()]);
        assert_eq!(
            report
                .recommended_vm_override_functions
                .first()
                .map(String::as_str),
            Some("small_forced_vm"),
            "forced-VM annotated function must sort first in recommendations"
        );
        assert!(by_name["opted_out_fn"].info.has_no_obfuscate);
        assert!(!by_name["opted_out_fn"].info.vm_hardened_eligible);
        // Verify original IR file on disk was NOT mutated.
        assert_eq!(fs::read_to_string(&ir_path).unwrap(), ir);
        let rendered = report.render_text();
        assert!(rendered.contains("2 annotated"));
        assert!(rendered.contains("[attr: vm,strict]"));
    }

    #[test]
    fn reports_eh_breakdown_constant_entropy_and_standalone_table_getter_advisory() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let ir_path = dir.path().join("tier54_inspect.ll");
        let ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

@secret_tbl = private constant [8 x i32] [
    i32 305419896, i32 -1455048749, i32 1513922161, i32 -559038737,
    i32 2271560481, i32 19088743, i32 -1985229329, i32 4275878552
]
@mut_tbl = internal global [8 x i32] zeroinitializer

declare i32 @__gxx_personality_v0(...)
declare void @may_throw()

define internal i32 @bad_getter(i32 %idx) noinline {
entry:
  %m = and i32 %idx, 7
  %p = getelementptr inbounds [8 x i32], ptr @secret_tbl, i64 0, i32 %m
  %v = load i32, ptr %p, align 4
  ret i32 %v
}

define internal i32 @inlineable_getter(i32 %idx) {
entry:
  %m = and i32 %idx, 7
  %p = getelementptr inbounds [8 x i32], ptr @secret_tbl, i64 0, i32 %m
  %v = load i32, ptr %p, align 4
  ret i32 %v
}

define internal i32 @mut_getter(i32 %idx) noinline {
entry:
  %m = and i32 %idx, 7
  %p = getelementptr inbounds [8 x i32], ptr @mut_tbl, i64 0, i32 %m
  %v = load i32, ptr %p, align 4
  ret i32 %v
}

define i32 @itanium_auth(i32 %x) personality ptr @__gxx_personality_v0 {
entry:
  invoke void @may_throw() to label %ok unwind label %lpad
ok:
  %a = xor i32 %x, -1455048749
  %b = add i32 %a, 1513922161
  ret i32 %b
lpad:
  %lp = landingpad { ptr, i32 } cleanup
  resume { ptr, i32 } %lp
}
"#;
        fs::write(&ir_path, ir).unwrap();
        let report = build_multi_module_report(
            "ir",
            ir_path.display().to_string(),
            &[ModuleInput {
                label: "tier54_inspect.ll".to_string(),
                source: ir_path.display().to_string(),
                ir_path: ir_path.clone(),
            }],
            Vec::new(),
            42,
            4,
            "balanced",
            "vm-hardened",
        )
        .unwrap();
        assert_eq!(report.summary.itanium_eh_functions, 1);
        assert_eq!(report.summary.windows_msvc_eh_functions, 0);
        assert_eq!(report.summary.total_high_entropy_constants, 2);
        assert_eq!(report.summary.advisories, 1);
        assert_eq!(report.advisories.len(), 1);
        assert_eq!(report.advisories[0].code, "standalone_table_getter");
        assert_eq!(report.advisories[0].function, "bad_getter");
        assert_eq!(report.advisories[0].global.as_deref(), Some("secret_tbl"));

        let by_name: BTreeMap<&str, &FunctionRow> = report
            .functions
            .iter()
            .map(|r| (r.info.name.as_str(), r))
            .collect();
        assert_eq!(by_name["itanium_auth"].eh_kind, "itanium");
        assert_eq!(by_name["itanium_auth"].high_entropy_constants, 2);
        assert!(by_name["itanium_auth"].estimated_vm_text_kb.is_some());

        let text = report.render_text();
        assert!(text.contains("1 Itanium, 0 MSVC"), "{text}");
        assert!(text.contains("2 tier-3 constants"), "{text}");
        assert!(text.contains("standalone_table_getter"), "{text}");
    }

    #[test]
    fn tier58_project_target_feature_and_profile_parity_validation_and_selection() {
        let parse_and_validate = |argv: &[&str]| {
            let args = InspectArgs::try_parse_from(
                std::iter::once("lyra inspect").chain(argv.iter().copied()),
            )
            .expect("clap parse");
            validate_inspect_args(&args).map(|()| args)
        };

        // Valid multi-target / feature / package / custom-profile invocations.
        let ok = parse_and_validate(&[
            "--project",
            "tests/test_workspace_project",
            "--package",
            "my-app",
            "--bins",
            "--tests",
            "--example",
            "demo-ex",
            "--bench",
            "perf-bench",
            "--no-default-features",
            "--features",
            "fast",
            "--cargo-profile",
            "release-lto",
        ])
        .expect("valid project inspect args");
        assert_eq!(
            cargo_profile_env_suffix(ok.cargo_profile.as_deref().unwrap()).unwrap(),
            "RELEASE_LTO"
        );

        let all_t = parse_and_validate(&[
            "--project",
            "tests/test_project",
            "--all-targets",
            "--all-features",
            "--workspace",
        ])
        .expect("valid --all-targets");
        assert!(all_t.all_targets && all_t.all_features && all_t.workspace);

        // Cargo-only options must fail without --project.
        for bad in [
            &["--input", "a.ll", "--tests"][..],
            &["--input", "a.ll", "--all-targets"][..],
            &["--input", "a.ll", "--all-features"][..],
            &["--input", "a.ll", "--no-default-features"][..],
            &["--input", "a.ll", "--package", "foo"][..],
            &["--input", "a.ll", "--cargo-profile", "release"][..],
        ] {
            assert!(
                parse_and_validate(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        // Conflicting --crate-type and target flags must fail.
        for bad in [
            &["--project", "p", "--crate-type", "cdylib", "--tests"][..],
            &["--project", "p", "--crate-type", "bin", "--all-targets"][..],
            &["--project", "p", "--cargo-profile", "bad profile!"][..],
        ] {
            assert!(
                parse_and_validate(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        // Metadata filtering honors --package and target kinds (test/example/bench).
        let meta = serde_json::json!({
            "workspace_members": ["pkg-a", "pkg-b"],
            "packages": [
                {
                    "id": "pkg-a",
                    "name": "my-app",
                    "targets": [
                        { "name": "my-app", "kind": ["bin"] },
                        { "name": "it-suite", "kind": ["test"] },
                        { "name": "demo-ex", "kind": ["example"] },
                        { "name": "perf-bench", "kind": ["bench"] }
                    ]
                },
                {
                    "id": "pkg-b",
                    "name": "other-lib",
                    "targets": [
                        { "name": "other-lib", "kind": ["lib"] },
                        { "name": "other-test", "kind": ["test"] }
                    ]
                }
            ]
        });

        let selected = selected_project_crate_names(&ok, &meta).unwrap();
        assert_eq!(
            selected,
            vec!["demo_ex", "it_suite", "my_app", "perf_bench"]
        );

        let lib_only = parse_and_validate(&["--project", "p"]).unwrap();
        assert_eq!(
            selected_project_crate_names(&lib_only, &meta).unwrap(),
            vec!["my_app", "other_lib"]
        );

        let everything = parse_and_validate(&["--project", "p", "--all-targets"]).unwrap();
        assert_eq!(
            selected_project_crate_names(&everything, &meta).unwrap(),
            vec![
                "demo_ex",
                "it_suite",
                "my_app",
                "other_lib",
                "other_test",
                "perf_bench"
            ]
        );
    }

    #[test]
    fn tier60_caller_indexed_table_consumer_advisory_flags_exposed_and_loop_hot_only() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let ir_path = dir.path().join("tier60_table_advisory.ll");
        let ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

@lut = private constant [8 x i32] [
    i32 305419896, i32 -1455048749, i32 1513922161, i32 -559038737,
    i32 2271560481, i32 19088743, i32 -1985229329, i32 4275878552
]
@.ann_vm = private unnamed_addr constant [8 x i8] c"lyra:vm\00"
@llvm.global.annotations = appending global [1 x { ptr, ptr, ptr, i32, ptr }] [
    { ptr, ptr, ptr, i32, ptr } { ptr @vm_protected_consumer, ptr @.ann_vm, ptr @.ann_vm, i32 1, ptr null }
]

define i32 @exported_lut_consumer(i32 %x, i64 %idx) nounwind {
entry:
  %m = and i64 %idx, 7
  %p = getelementptr inbounds [8 x i32], ptr @lut, i64 0, i64 %m
  %v = load i32, ptr %p, align 4
  %r = xor i32 %x, %v
  %r2 = mul i32 %r, 2654435761
  ret i32 %r2
}

define internal i32 @hot_lut_loop(i32 %seed, i32 %n) noinline nounwind {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %seed, %entry ], [ %nacc, %loop ]
  %idx32 = and i32 %acc, 7
  %idx = zext i32 %idx32 to i64
  %p = getelementptr inbounds [8 x i32], ptr @lut, i64 0, i64 %idx
  %v = load i32, ptr %p, align 4
  %nacc = xor i32 %acc, %v
  %ni = add i32 %i, 1
  %c = icmp ult i32 %ni, %n
  br i1 %c, label %loop, label %done
done:
  ret i32 %nacc
}

define i32 @exported_wrapper(i32 %seed, i32 %n) nounwind {
entry:
  %r = call i32 @hot_lut_loop(i32 %seed, i32 %n)
  ret i32 %r
}

define i32 @vm_protected_consumer(i32 %x, i64 %idx) nounwind {
entry:
  %m = and i64 %idx, 7
  %p = getelementptr inbounds [8 x i32], ptr @lut, i64 0, i64 %m
  %v = load i32, ptr %p, align 4
  %r = xor i32 %x, %v
  ret i32 %r
}

define internal i32 @internal_cold_consumer(i32 %x, i64 %idx) nounwind {
entry:
  %m = and i64 %idx, 7
  %p = getelementptr inbounds [8 x i32], ptr @lut, i64 0, i64 %m
  %v = load i32, ptr %p, align 4
  %r = xor i32 %x, %v
  ret i32 %r
}

define i32 @opted_out_consumer(i32 %x, i64 %idx) #0 {
entry:
  %m = and i64 %idx, 7
  %p = getelementptr inbounds [8 x i32], ptr @lut, i64 0, i64 %m
  %v = load i32, ptr %p, align 4
  %r = xor i32 %x, %v
  ret i32 %r
}

attributes #0 = { nounwind "lyra.no_obfuscate" }
"#;
        fs::write(&ir_path, ir).unwrap();
        let report = build_multi_module_report(
            "ir",
            ir_path.display().to_string(),
            &[ModuleInput {
                label: "tier60_table_advisory.ll".to_string(),
                source: ir_path.display().to_string(),
                ir_path: ir_path.clone(),
            }],
            Vec::new(),
            42,
            4,
            "balanced",
            "vm-hardened",
        )
        .unwrap();
        let flagged: Vec<(&str, &str)> = report
            .advisories
            .iter()
            .map(|a| (a.code, a.function.as_str()))
            .collect();
        assert_eq!(
            flagged,
            vec![
                ("caller_indexed_table_consumer", "exported_lut_consumer"),
                ("caller_indexed_table_consumer", "hot_lut_loop"),
            ],
            "unexpected advisories: {flagged:?}"
        );
    }

    #[test]
    fn high_entropy_constants_ignores_gep_offsets_and_counts_phi_constants() {
        let ir = r#"
define i32 @gep_and_phi_mix(ptr %base, i1 %cond) nounwind {
entry:
  %p1 = getelementptr inbounds i8, ptr %base, i64 512
  %p2 = getelementptr inbounds i8, ptr %base, i64 1024
  %p3 = getelementptr inbounds i8, ptr %base, i64 2048
  %v1 = load i32, ptr %p1, align 4
  %v2 = load i32, ptr %p2, align 4
  %v3 = load i32, ptr %p3, align 4
  %sum = add i32 %v1, %v2
  %sum2 = add i32 %sum, %v3
  br i1 %cond, label %a, label %b

a:
  br label %join

b:
  br label %join

join:
  %price = phi i32 [ 1250, %a ], [ 1125, %b ]
  %out = add i32 %sum2, %price
  ret i32 %out
}
"#;
        let ctx = LLVMContext::create();
        let buf = inkwell::memory_buffer::MemoryBuffer::create_from_memory_range_copy(
            ir.as_bytes(),
            "gep_phi.ll",
        );
        let module = ctx.create_module_from_ir(buf).unwrap();
        let func = module.get_function("gep_and_phi_mix").unwrap();
        // Only 1250 and 1125 in the PHI are eligible constant-blind operands;
        // GEP byte offsets 512, 1024, 2048 must not inflate the count.
        assert_eq!(count_high_entropy_constants(func), 2);
    }

    #[test]
    fn inspect_reports_both_balanced_vm_and_vm_hardened_skip_reason_counts() {
        let mut ir = String::from(
            r#"
            define i32 @big_handler(i32 noundef %n) noinline {
            entry:
              br label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %next, %loop ]
              %next = add i32 %i, 1
              %cond = icmp slt i32 %next, %n
              br i1 %cond, label %loop, label %b0
            "#,
        );
        for i in 0..70 {
            let next = if i + 1 < 70 {
                format!("%b{}", i + 1)
            } else {
                "%exit".to_owned()
            };
            ir.push_str(&format!("b{i}:\n  br label {next}\n"));
        }
        ir.push_str(
            r#"exit:
              ret i32 %n
            }

            define i32 @small_leaf(i32 noundef %x) noinline {
            entry:
              %a = add i32 %x, 1
              %b = xor i32 %a, 2
              %c = mul i32 %b, 3
              ret i32 %c
            }
            "#,
        );

        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let ll_path = dir.path().join("sample.ll");
        fs::write(&ll_path, &ir).unwrap();
        let report = build_multi_module_report(
            "ir",
            ll_path.display().to_string(),
            &[ModuleInput {
                label: "sample".to_owned(),
                source: ll_path.display().to_string(),
                ir_path: ll_path.clone(),
            }],
            Vec::new(),
            42,
            4,
            "balanced",
            "vm-hardened",
        )
        .unwrap();

        assert_eq!(report.summary.total_defined_functions, 2);
        assert_eq!(report.summary.vm_hardened_eligible, 1);
        assert_eq!(report.summary.balanced_vm_eligible, 1);
        assert_eq!(report.skip_reason_counts.get("loop_function"), Some(&1));
        assert_eq!(
            report.vm_hardened_skip_reason_counts.get("block_budget"),
            Some(&1)
        );
        let text = report.render_text();
        assert!(
            text.contains("Skips  : loop_function=1 (balanced-vm)"),
            "{text}"
        );
        assert!(
            text.contains("Skips (vm-hardened): block_budget=1"),
            "{text}"
        );
    }

    #[test]
    fn tier72_inspect_resolves_vtable_hot_callees_and_warns_on_unresolved_indirect_hot_calls() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let ir_path = dir.path().join("tier72_vtable_inspect.ll");
        let ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

@vtable_stage = private unnamed_addr constant <{ [24 x i8], ptr }>
  <{ [24 x i8] zeroinitializer, ptr @hot_stage_apply }>, align 8

define internal i64 @hot_stage_apply(ptr %self, i64 %x) noinline nounwind {
entry:
  %a = xor i64 %x, 3735928559
  %b = add i64 %a, 7
  ret i64 %b
}

define i64 @run_resolved_vtable_loop(ptr %self, ptr %vt, i64 %n, i64 %seed) noinline nounwind {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i64 [ %seed, %entry ], [ %nacc, %loop ]
  %slot = getelementptr inbounds i8, ptr %vt, i64 24
  %fp = load ptr, ptr %slot, align 8
  %nacc = call i64 %fp(ptr %self, i64 %acc)
  %ni = add i64 %i, 1
  %cond = icmp ult i64 %ni, %n
  br i1 %cond, label %loop, label %done
done:
  ret i64 %nacc
}

define i64 @run_unresolved_callback_loop(ptr %cb, i64 %n, i64 %seed) noinline nounwind {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i64 [ %seed, %entry ], [ %nacc, %loop ]
  %nacc = call i64 %cb(i64 %acc)
  %ni = add i64 %i, 1
  %cond = icmp ult i64 %ni, %n
  br i1 %cond, label %loop, label %done
done:
  ret i64 %nacc
}

define void @anchor_vtable(ptr %out) nounwind {
entry:
  store ptr @vtable_stage, ptr %out, align 8
  ret void
}
"#;
        fs::write(&ir_path, ir).unwrap();
        let report = build_multi_module_report(
            "ir",
            ir_path.display().to_string(),
            &[ModuleInput {
                label: "tier72_vtable_inspect.ll".to_string(),
                source: ir_path.display().to_string(),
                ir_path: ir_path.clone(),
            }],
            Vec::new(),
            42,
            4,
            "balanced",
            "vm-hardened",
        )
        .unwrap();

        let stage = report
            .functions
            .iter()
            .find(|f| f.info.name == "hot_stage_apply")
            .unwrap();
        assert_eq!(stage.info.loop_kind, LoopKind::InHotLoopCallee);
        assert!(!stage.info.balanced_vm_eligible);

        let indirect_advisories: Vec<&str> = report
            .advisories
            .iter()
            .filter(|a| a.code == "hot_loop_indirect_call")
            .map(|a| a.function.as_str())
            .collect();
        assert_eq!(indirect_advisories, vec!["run_unresolved_callback_loop"]);
    }

    #[test]
    fn tier74_inspect_counts_small_and_narrow_constants_separately_from_tier3() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let ir_path = dir.path().join("tier74_small_consts.ll");
        let ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i32 @check_status(i32 %qty, i16 %code) noinline nounwind {
entry:
  %a = icmp eq i32 %qty, 1250
  %b = icmp ult i32 %qty, 9
  %c = icmp eq i16 %code, 400
  %d = icmp eq i16 %code, 401
  %e = icmp eq i32 %qty, 0
  %f = icmp eq i32 %qty, 1
  %g = icmp eq i32 %qty, -1
  %za = zext i1 %a to i32
  %zb = zext i1 %b to i32
  %zc = zext i1 %c to i32
  %zd = zext i1 %d to i32
  %ze = zext i1 %e to i32
  %zf = zext i1 %f to i32
  %zg = zext i1 %g to i32
  %s1 = add i32 %za, %zb
  %s2 = add i32 %s1, %zc
  %s3 = add i32 %s2, %zd
  %s4 = add i32 %s3, %ze
  %s5 = add i32 %s4, %zf
  %s6 = add i32 %s5, %zg
  ret i32 %s6
}
"#;
        fs::write(&ir_path, ir).unwrap();
        let report = build_multi_module_report(
            "ir",
            ir_path.display().to_string(),
            &[ModuleInput {
                label: "tier74_small_consts.ll".to_string(),
                source: ir_path.display().to_string(),
                ir_path: ir_path.clone(),
            }],
            Vec::new(),
            42,
            4,
            "balanced",
            "vm-hardened",
        )
        .unwrap();
        let row = report
            .functions
            .iter()
            .find(|f| f.info.name == "check_status")
            .unwrap();
        // 1250 is Tier-3; 9 (i32), 400 (i16), and 401 (i16) are small/narrow;
        // 0, 1, -1 are excluded as trivial.
        assert_eq!(row.high_entropy_constants, 1);
        assert_eq!(row.small_constants, 3);
        assert_eq!(report.summary.total_high_entropy_constants, 1);
        assert_eq!(report.summary.total_small_constants, 3);
    }

    #[test]
    fn tier98_pgo_profdata_parser_handles_llvm_show_proftext_and_kv_formats() {
        let show_txt = "\
Instrumentation level: IR  entry_first = 0
Counters:
  hot_loop_fn:
    Hash: 0x0000000000001234
    Counters: 3
    Function count: 10
    Block counts: [500000, 10]
  unit.c:cold_policy:
    Hash: 0x0000000000005678
    Counters: 2
    Function count: 2
    Block counts: [1]
Total functions: 2
Maximum function count: 500000
";
        let pgo =
            PgoProfile::from_counts(parse_pgo_text(show_txt), None, "show.txt".into()).unwrap();
        // Block counts promoted hot_loop_fn from entry count 10 -> 500000!
        assert_eq!(pgo.lookup("hot_loop_fn"), Some(500_000));
        assert!(pgo.is_hot(500_000));
        assert_eq!(pgo.lookup("cold_policy"), Some(2));
        assert!(!pgo.is_hot(2));

        let proftext = "alpha_fn\n123456\n2\n4\n8000\n\nbeta_fn\n987654\n1\n0\n";
        let pgo2 = PgoProfile::from_counts(parse_pgo_text(proftext), Some(50), "p.proftext".into())
            .unwrap();
        assert_eq!(pgo2.lookup("alpha_fn"), Some(8000));
        assert!(pgo2.is_hot(8000));
        assert_eq!(pgo2.lookup("beta_fn"), Some(0));
        assert!(!pgo2.is_hot(0));

        let kv = "# comment\nfast_path 90000\ncold_gate=3\n";
        let pgo3 = PgoProfile::from_counts(parse_pgo_text(kv), None, "kv.txt".into()).unwrap();
        assert_eq!(pgo3.lookup("fast_path"), Some(90_000));
        assert_eq!(pgo3.lookup("cold_gate"), Some(3));
    }

    #[test]
    fn tier98_inspect_profdata_demotes_pgo_hot_and_promotes_pgo_cold_in_starter_profile() {
        let ir = r#"
define i64 @hot_loopfree_callee(i64 noundef %x) nounwind {
entry:
  %a = xor i64 %x, 11400714819323198485
  %b = mul i64 %a, 7046029254386353131
  %c = add i64 %b, 123456789
  %d = xor i64 %c, %a
  ret i64 %d
}

define i64 @cold_loop_policy(i64 noundef %n, i64 noundef %key) nounwind {
entry:
  %ok = icmp eq i64 %key, 987654321012345
  br i1 %ok, label %loop, label %deny
loop:
  %i = phi i64 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i64 [ %key, %entry ], [ %nacc, %loop ]
  %nacc = xor i64 %acc, %i
  %ni = add i64 %i, 1
  %done = icmp uge i64 %ni, %n
  br i1 %done, label %exit, label %loop
exit:
  ret i64 %nacc
deny:
  ret i64 0
}
"#;
        let tmp = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let ll = tmp.path().join("pgo_sample.ll");
        fs::write(&ll, ir).unwrap();
        let pgo_file = tmp.path().join("counts.txt");
        fs::write(
            &pgo_file,
            "hot_loopfree_callee 5000000\ncold_loop_policy 2\n",
        )
        .unwrap();
        let pgo = load_pgo_profile(&pgo_file, None).unwrap();
        let report = build_multi_module_report_with_pgo(
            "ir",
            ll.display().to_string(),
            &[ModuleInput {
                label: "pgo_sample.ll".into(),
                source: ll.display().to_string(),
                ir_path: ll.clone(),
            }],
            Vec::new(),
            42,
            4,
            "balanced",
            "vm-hardened",
            Some(&pgo),
        )
        .unwrap();
        // Loop-free hot callee is empirically hot -> KEPT OUT of VM overrides!
        assert!(
            !report
                .recommended_vm_override_functions
                .contains(&"hot_loopfree_callee".to_string()),
            "PGO-hot loop-free callee must be demoted from VM override: {:?}",
            report.recommended_vm_override_functions
        );
        // Loop-bearing policy function is empirically cold -> PROMOTED into VM overrides!
        assert!(
            report
                .recommended_vm_override_functions
                .contains(&"cold_loop_policy".to_string()),
            "PGO-cold loop policy must be promoted into VM override: {:?}",
            report.recommended_vm_override_functions
        );
        let hot_row = report
            .functions
            .iter()
            .find(|f| f.info.name == "hot_loopfree_callee")
            .unwrap();
        assert_eq!(hot_row.pgo_count, Some(5_000_000));
        assert_eq!(hot_row.pgo_hot, Some(true));
        assert_eq!(hot_row.estimated_vm_cost_tier, "high (pgo-hot)");
        let cold_row = report
            .functions
            .iter()
            .find(|f| f.info.name == "cold_loop_policy")
            .unwrap();
        assert_eq!(cold_row.pgo_count, Some(2));
        assert_eq!(cold_row.pgo_hot, Some(false));
        assert_eq!(cold_row.estimated_vm_cost_tier, "low (pgo-cold)");
        assert_eq!(report.summary.pgo_matched_functions, Some(2));
        assert_eq!(report.summary.pgo_hot_functions, Some(1));

        // Reject --pgo-hot-threshold without --profdata.
        let bad = InspectArgs::try_parse_from([
            "lyra inspect",
            "--input",
            ll.to_str().unwrap(),
            "--pgo-hot-threshold",
            "100",
        ])
        .unwrap();
        assert!(validate_inspect_args(&bad).is_err());
    }
}
