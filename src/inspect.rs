// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Read-only LLVM IR / C / C++ function inspection and starter v2 profile
//! generation for `lyra inspect`.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use clap::Parser;
use inkwell::context::Context as LLVMContext;
use serde::Serialize;

use crate::clang;
use crate::ir::{self, Preset};
use crate::obfuscator::virtualization::{
    self, InspectedFunction, LoopKind, DEFAULT_MAX_FUNCTIONS, MAX_VM_FUNCTIONS_LIMIT,
};
use crate::profile;
use crate::workdir::WorkDir;

const MAX_PROFILE_NAME_BYTES: usize = 4096;

#[derive(Debug, Parser)]
#[command(
    name = "lyra inspect",
    about = "Inspect exact LLVM linkage names, loop/EH/VM eligibility, and generate a starter v2 profile"
)]
struct InspectArgs {
    /// Textual LLVM 23 IR file (.ll) to inspect (mutually exclusive with `-- <clang> ...`).
    #[arg(long, value_name = "FILE")]
    input: Option<PathBuf>,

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
struct FunctionRow {
    #[serde(flatten)]
    info: InspectedFunction,
    recommended_for_vm_override: bool,
}

#[derive(Debug, Clone, Serialize)]
struct InspectSummary {
    total_defined_functions: usize,
    vm_hardened_eligible: usize,
    balanced_vm_eligible: usize,
    loop_hot_functions: usize,
    bounded_small_loop_functions: usize,
    eh_functions: usize,
    no_obfuscate_functions: usize,
}

#[derive(Debug, Clone, Serialize)]
struct InspectReport {
    schema_version: u32,
    version: &'static str,
    input: String,
    target_triple: String,
    data_layout: String,
    vm_max_functions: usize,
    summary: InspectSummary,
    recommended_vm_override_functions: Vec<String>,
    functions: Vec<FunctionRow>,
    starter_profile: StarterProfile,
}

impl InspectReport {
    fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("lyra inspect (lyra-ir {})\n", self.version));
        out.push_str(&format!("Input  : {}\n", self.input));
        out.push_str(&format!(
            "Target : {}\n",
            if self.target_triple.is_empty() {
                "(unspecified)"
            } else {
                &self.target_triple
            }
        ));
        out.push_str(&format!(
            "Summary: {} defined ({} vm-hardened eligible, {} balanced-vm eligible, {} loop-hot, {} bounded-loop, {} EH, {} no_obfuscate)\n",
            self.summary.total_defined_functions,
            self.summary.vm_hardened_eligible,
            self.summary.balanced_vm_eligible,
            self.summary.loop_hot_functions,
            self.summary.bounded_small_loop_functions,
            self.summary.eh_functions,
            self.summary.no_obfuscate_functions,
        ));
        if self.functions.is_empty() {
            out.push_str("\n(no defined functions in module)\n");
            return out;
        }
        let name_width = self
            .functions
            .iter()
            .map(|row| row.info.name.len())
            .max()
            .unwrap_or(8)
            .clamp(8, 56);
        out.push('\n');
        out.push_str(&format!(
            "{:<width$}  {:>3}  {:>5}  {:<13}  {:<3}  {:>5}  {:<22}  {:<22}  Rec\n",
            "Function",
            "BBs",
            "Insts",
            "Loop",
            "EH",
            "Score",
            "vm-hardened",
            "balanced-vm",
            width = name_width,
        ));
        out.push_str(&"-".repeat(name_width + 87));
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
            let eh_str = if row.info.has_eh { "yes" } else { "no" };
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
            out.push_str(&format!(
                "{:<width$}  {:>3}  {:>5}  {:<13}  {:<3}  {:>5}  {:<22}  {:<22}  {}\n",
                row.info.name,
                row.info.basic_blocks,
                row.info.instructions,
                loop_str,
                eh_str,
                row.info.vm_priority_score,
                vmh_str,
                bvm_str,
                rec_str,
                width = name_width,
            ));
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

fn build_report(
    input_label: String,
    ir_path: &Path,
    seed: u64,
    vm_max_functions: usize,
    base_preset: &str,
    override_preset: &str,
) -> Result<InspectReport> {
    let context = LLVMContext::create();
    let module = ir::load_verified_ir_module(&context, ir_path)?;
    let target_triple = module.get_triple().as_str().to_string_lossy().into_owned();
    let data_layout = module
        .get_data_layout()
        .as_str()
        .to_string_lossy()
        .into_owned();

    let inspected = virtualization::inspect_module_functions(&module)?;

    // Rank balanced-vm eligible functions identically to `virtualization::apply`
    // (priority score descending, breaking ties by original module order).
    let mut ranked: Vec<&InspectedFunction> = inspected
        .iter()
        .filter(|f| f.balanced_vm_eligible && is_valid_profile_function_name(&f.name))
        .collect();
    ranked.sort_by(|a, b| {
        b.vm_priority_score
            .cmp(&a.vm_priority_score)
            .then_with(|| a.module_index.cmp(&b.module_index))
    });

    let mut recommended: Vec<String> = Vec::new();
    let mut rec_set: HashSet<String> = HashSet::new();
    for cand in ranked {
        if recommended.len() >= vm_max_functions {
            break;
        }
        if rec_set.insert(cand.name.clone()) {
            recommended.push(cand.name.clone());
        }
    }

    let summary = InspectSummary {
        total_defined_functions: inspected.len(),
        vm_hardened_eligible: inspected.iter().filter(|f| f.vm_hardened_eligible).count(),
        balanced_vm_eligible: inspected.iter().filter(|f| f.balanced_vm_eligible).count(),
        loop_hot_functions: inspected.iter().filter(|f| f.loop_kind.is_hot()).count(),
        bounded_small_loop_functions: inspected
            .iter()
            .filter(|f| f.loop_kind == LoopKind::BoundedSmall)
            .count(),
        eh_functions: inspected.iter().filter(|f| f.has_eh).count(),
        no_obfuscate_functions: inspected.iter().filter(|f| f.has_no_obfuscate).count(),
    };

    let functions: Vec<FunctionRow> = inspected
        .into_iter()
        .map(|info| {
            let rec = rec_set.contains(&info.name);
            FunctionRow {
                info,
                recommended_for_vm_override: rec,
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
        input: input_label,
        target_triple,
        data_layout,
        vm_max_functions,
        summary,
        recommended_vm_override_functions: recommended,
        functions,
        starter_profile,
    })
}

fn write_profile_atomic(
    output: &Path,
    input_source: &Path,
    profile_obj: &StarterProfile,
) -> Result<()> {
    ir::reject_alias(input_source, output)?;
    let mut json =
        serde_json::to_string_pretty(profile_obj).context("serialize starter v2 profile")?;
    json.push('\n');
    profile::parse_bytes(json.as_bytes()).context("validate generated starter v2 profile")?;

    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).context("create starter profile output directory")?;
    ir::reject_alias(input_source, output)?;
    let staging = WorkDir::create(parent, false)?;
    let staged = staging.path().join("profile.json");
    fs::write(&staged, json.as_bytes()).context("write staged starter profile")?;
    fs::rename(&staged, output).context("atomically publish starter profile")?;
    Ok(())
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

    ensure!(
        (1..=MAX_VM_FUNCTIONS_LIMIT).contains(&args.vm_max_functions),
        "--vm-max-functions must be between 1 and {MAX_VM_FUNCTIONS_LIMIT} (got {})",
        args.vm_max_functions
    );
    Preset::from_name(&args.base_preset)
        .with_context(|| format!("invalid --base-preset {:?}", args.base_preset))?;
    Preset::from_name(&args.override_preset)
        .with_context(|| format!("invalid --override-preset {:?}", args.override_preset))?;

    let has_input = args.input.is_some();
    let has_compiler = !args.compiler.is_empty();
    ensure!(
        has_input ^ has_compiler,
        "provide either `--input FILE.ll` or `-- <clang|clang++|clang-cl> <ARGS>` (not both)"
    );

    // Keep temporary Clang IR staging directory alive until inspection finishes.
    let _staging_guard: Option<WorkDir>;
    let (input_label, ir_path, alias_source) = if let Some(input) = &args.input {
        if let Some(profile_out) = &args.emit_profile {
            ir::reject_alias(input, profile_out)?;
        }
        _staging_guard = None;
        (input.display().to_string(), input.clone(), input.clone())
    } else {
        let staging = WorkDir::create(&std::env::temp_dir(), false)?;
        let staged_ll = staging.path().join("inspect.ll");
        let source = clang::emit_ir_for_inspect(&args.compiler, &staged_ll)?;
        if let Some(profile_out) = &args.emit_profile {
            ir::reject_alias(&source, profile_out)?;
        }
        _staging_guard = Some(staging);
        (source.display().to_string(), staged_ll, source)
    };

    let report = build_report(
        input_label,
        &ir_path,
        args.seed,
        args.vm_max_functions,
        &args.base_preset,
        &args.override_preset,
    )?;

    if let Some(profile_out) = &args.emit_profile {
        write_profile_atomic(profile_out, &alias_source, &report.starter_profile)?;
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.render_text());
        if let Some(profile_out) = &args.emit_profile {
            println!("Wrote starter v2 profile: {}", profile_out.display());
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

define i32 @opted_out(i32 %x) #0 {
entry:
  %a = xor i32 %x, 12345
  %b = mul i32 %a, 666066193
  %c = add i32 %b, 99
  ret i32 %c
}

attributes #0 = { nounwind "lyra.no_obfuscate" }
"#;

    #[test]
    fn inspect_classifies_functions_emits_valid_v2_profile_and_roundtrips() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let in_ll = work.path().join("sample.ll");
        let prof_json = work.path().join("starter.json");
        let out_ll = work.path().join("out.ll");
        fs::write(&in_ll, SAMPLE_IR).unwrap();

        let report = build_report(
            in_ll.display().to_string(),
            &in_ll,
            77,
            4,
            "balanced",
            "vm-hardened",
        )
        .unwrap();

        assert_eq!(report.schema_version, 1);
        assert_eq!(report.summary.total_defined_functions, 6);
        assert_eq!(report.summary.vm_hardened_eligible, 4);
        assert_eq!(report.summary.balanced_vm_eligible, 2);
        assert_eq!(report.summary.loop_hot_functions, 2);
        assert_eq!(report.summary.bounded_small_loop_functions, 1);
        assert_eq!(report.summary.eh_functions, 1);
        assert_eq!(report.summary.no_obfuscate_functions, 1);
        assert_eq!(report.recommended_vm_override_functions.len(), 2);
        assert!(report
            .recommended_vm_override_functions
            .contains(&"cold_auth_gate".to_string()));
        assert!(report
            .recommended_vm_override_functions
            .contains(&"bounded_handshake".to_string()));

        let text = report.render_text();
        assert!(text.contains("cold_auth_gate"));
        assert!(text.contains("bounded(<=4)"));
        assert!(text.contains("unbounded"));
        assert!(text.contains("in-hot-loop"));
        assert!(text.contains("eh_func"));
        assert!(text.contains("function_exclusion"));

        // Write starter profile and round-trip through PassOptions + ir::process_file!
        write_profile_atomic(&prof_json, &in_ll, &report.starter_profile).unwrap();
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
        // Recommended functions got virtualized; hot_cipher_loop stayed native.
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

        let report = build_report(
            only_hot.display().to_string(),
            &only_hot,
            42,
            4,
            "balanced",
            "vm-hardened",
        )
        .unwrap();
        assert!(report.recommended_vm_override_functions.is_empty());
        assert!(report.starter_profile.overrides.is_empty());

        let prof = work.path().join("empty_ov.json");
        write_profile_atomic(&prof, &only_hot, &report.starter_profile).unwrap();
        let parsed = profile::load(&prof).unwrap();
        assert_eq!(parsed.version, 2);
        assert!(parsed.overrides.is_empty());

        // Reject alias between --emit-profile and --input.
        assert!(write_profile_atomic(&only_hot, &only_hot, &report.starter_profile).is_err());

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
    }
}
