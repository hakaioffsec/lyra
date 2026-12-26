// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whole-program post-optimization merged-bitcode obfuscation (`--whole-program-lto`).
//!
//! Merges multiple translation units' LLVM bitcode in-process via LLVM 23.1.6's
//! module linker (`LLVMLinkModules2`), optionally internalizes non-exported
//! symbols while preserving entry points, external native-object references,
//! C++ RTTI/vtables, COMDATs, and `lyra:*` annotations, runs whole-program
//! `opt` *before* Lyra's pass pipeline (eliminating post-pass LTO erosion and
//! unlocking cross-TU `--function-merge`, `--indirect-call`, `--indirect-global`,
//! `--arg-encode`, and `--opaque-symbols`), and lowers once via the prepared
//! patched `llc`.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{ensure, Context, Result};
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::context::Context as LlvmContext;
use inkwell::memory_buffer::MemoryBuffer;
use inkwell::module::{Linkage, Module};
use inkwell::values::{AnyValue, AsValueRef, BasicValueEnum};
use llvm_sys::comdat::LLVMGetComdat;
use llvm_sys::core::LLVMGetDLLStorageClass;
use llvm_sys::LLVMDLLStorageClass;

use crate::ir;

#[derive(Debug, Clone)]
pub(super) struct MergeSummary {
    pub(super) target_triple: String,
    pub(super) merged_modules: usize,
    pub(super) internalized_functions: usize,
    pub(super) internalized_globals: usize,
    pub(super) protected_annotated_functions: usize,
}

/// Returns true if `path` is a regular file beginning with LLVM bitcode magic
/// (`BC\xc0\xde` or Darwin/bitcode wrapper `0xde 0xc0 0x17 0x0b`).
pub(super) fn is_bitcode_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).is_ok()
        && (magic == *b"BC\xc0\xde" || magic == [0xde, 0xc0, 0x17, 0x0b])
}

/// Returns true if the linker command builds a shared library or dynamically
/// exports all default-visibility symbols (where aggressive internalization
/// would break external ABI consumers or cross-dylib C++ RTTI).
pub(super) fn link_preserves_default_exports(link_args: &[String]) -> bool {
    let mut i = 0;
    while i < link_args.len() {
        let arg = link_args[i].as_str();
        let lower = arg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "-shared"
                | "--shared"
                | "-dylib"
                | "-dynamiclib"
                | "-bundle"
                | "/dll"
                | "-dll"
                | "-export_dynamic"
                | "--export-dynamic"
                | "-rdynamic"
                | "-exported_symbols_list"
                | "--dynamic-list"
                | "-export-dynamic-symbol"
        ) || lower.starts_with("/export:")
            || lower.starts_with("-export:")
            || lower.starts_with("/def:")
            || lower.starts_with("-def:")
            || lower.starts_with("--dynamic-list=")
            || lower.starts_with("--export-dynamic-symbol=")
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Extract any explicit `-e <sym>` / `--entry=<sym>` / `/entry:<sym>` symbol.
pub(super) fn extract_entry_symbols(link_args: &[String]) -> Vec<String> {
    let mut entries = Vec::new();
    let mut i = 0;
    while i < link_args.len() {
        let arg = link_args[i].as_str();
        let lower = arg.to_ascii_lowercase();
        if matches!(arg, "-e" | "--entry" | "-entry") && i + 1 < link_args.len() {
            entries.push(link_args[i + 1].clone());
            i += 2;
            continue;
        }
        if let Some(sym) = lower
            .strip_prefix("--entry=")
            .or_else(|| lower.strip_prefix("/entry:"))
            .or_else(|| lower.strip_prefix("-entry:"))
        {
            // Preserve original case from `arg` rather than `lower`.
            let orig = &arg[arg.len() - sym.len()..];
            if !orig.is_empty() {
                entries.push(orig.to_owned());
            }
        }
        i += 1;
    }
    entries
}

/// Scan non-bitcode native object/archive files on the link command using the
/// prepared SDK's `llvm-nm` to collect every undefined symbol referenced outside
/// the merged bitcode module so internalization never hides a live reference.
pub(super) fn collect_external_native_undefs(
    llvm_nm: &Path,
    native_inputs: &[PathBuf],
) -> Result<HashSet<String>> {
    let mut undefs = HashSet::new();
    for path in native_inputs {
        if !path.is_file() {
            continue;
        }
        let output = Command::new(llvm_nm)
            .args(["--undefined-only", "--just-symbol-name"])
            .arg(path)
            .output()
            .with_context(|| format!("run llvm-nm on native input {}", path.display()))?;
        if !output.status.success() {
            // Non-object linker inputs (e.g. linker scripts, .tbd, .def) are
            // skipped cleanly; if an input cannot be inspected by llvm-nm we
            // only need symbols from real object/archive inputs.
            continue;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let sym = line.trim();
            if sym.is_empty() || sym.ends_with(':') {
                continue;
            }
            undefs.insert(sym.to_owned());
            if let Some(stripped) = sym.strip_prefix('_') {
                undefs.insert(stripped.to_owned());
            }
        }
    }
    Ok(undefs)
}

/// Collect visible bitcode inputs and remaining native object/archive inputs
/// from a resolved linker argument vector.
pub(super) fn partition_link_inputs(
    link_args: &[String],
    planned_tu_objects: &HashSet<String>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut bitcode_inputs = Vec::new();
    let mut native_inputs = Vec::new();
    let mut skip_next = 0usize;
    for arg in link_args {
        if skip_next > 0 {
            skip_next -= 1;
            continue;
        }
        if arg == "-platform_version" {
            skip_next = 3;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-o" | "-L"
                | "-l"
                | "-rpath"
                | "-syslibroot"
                | "-arch"
                | "-install_name"
                | "-Map"
                | "-e"
                | "--entry"
                | "-object_path_lto"
                | "-lto_library"
                | "-plugin"
                | "-plugin-opt"
                | "--plugin-opt"
                | "-exported_symbols_list"
                | "-unexported_symbols_list"
                | "-filelist"
                | "-framework"
                | "-weak_framework"
                | "-F"
                | "-soname"
                | "-h"
                | "--dynamic-linker"
                | "-dynamic-linker"
                | "-z"
                | "-m"
                | "-T"
                | "--script"
                | "--version-script"
        ) {
            skip_next = 1;
            continue;
        }
        if arg.starts_with('-') || arg.starts_with('@') {
            continue;
        }
        if cfg!(windows) && arg.starts_with('/') && arg.contains(':') {
            continue;
        }
        if planned_tu_objects.contains(arg) {
            continue;
        }
        let path = PathBuf::from(arg);
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "o" | "obj" | "bc") && is_bitcode_file(&path) {
            bitcode_inputs.push(path);
        } else if matches!(ext.as_str(), "o" | "obj" | "a" | "lib") {
            native_inputs.push(path);
        }
    }
    (bitcode_inputs, native_inputs)
}

fn is_rtti_or_vtable_symbol(name: &str) -> bool {
    let bare = name.strip_prefix('_').unwrap_or(name);
    name.starts_with("_ZTI")
        || name.starts_with("_ZTS")
        || name.starts_with("_ZTV")
        || name.starts_with("__ZTI")
        || name.starts_with("__ZTS")
        || name.starts_with("__ZTV")
        || bare.starts_with("_ZTI")
        || bare.starts_with("_ZTS")
        || bare.starts_with("_ZTV")
        || name.starts_with("??_R")
        || name.starts_with("??_7")
}

fn is_preserved_symbol(name: &str, preserve: &HashSet<String>) -> bool {
    if matches!(
        name,
        "main"
            | "_main"
            | "wmain"
            | "_wmain"
            | "WinMain"
            | "_WinMain"
            | "wWinMain"
            | "_wWinMain"
            | "DllMain"
            | "_DllMain"
            | "NtProcessStartup"
            | "_start"
    ) {
        return true;
    }
    if preserve.contains(name) {
        return true;
    }
    if let Some(stripped) = name.strip_prefix('_') {
        if preserve.contains(stripped) {
            return true;
        }
    }
    false
}

/// Attach `noinline` to any function referenced by `@llvm.global.annotations`
/// with a `lyra:` annotation string so whole-program `opt` preserves the
/// annotated function boundary for Lyra's downstream passes.
fn protect_lyra_annotated_from_inlining<'ctx>(
    context: &'ctx LlvmContext,
    module: &Module<'ctx>,
) -> usize {
    let mut protected = 0usize;
    let Some(ann_gv) = module.get_global("llvm.global.annotations") else {
        return 0;
    };
    let Some(init) = ann_gv.get_initializer() else {
        return 0;
    };
    let BasicValueEnum::ArrayValue(arr) = init else {
        return 0;
    };
    let noinline_kind = Attribute::get_named_enum_kind_id("noinline");
    let noinline_attr = context.create_enum_attribute(noinline_kind, 0);
    // Walk textual representation of each annotation struct cleanly via
    // `@llvm.global.annotations` initializer operands to identify target
    // functions referencing a `lyra:` string global.
    let ann_text = arr.print_to_string().to_string();
    if !ann_text.contains("lyra") {
        // Check whether any referenced string global contains "lyra:".
        let mut has_lyra_ann = false;
        let mut g = module.get_first_global();
        while let Some(gv) = g {
            if let Some(gi) = gv.get_initializer() {
                if gi.print_to_string().to_string().contains("lyra:") {
                    has_lyra_ann = true;
                    break;
                }
            }
            g = gv.get_next_global();
        }
        if !has_lyra_ann {
            return 0;
        }
    }
    // Every function named directly inside `@llvm.global.annotations` receives
    // `noinline` prior to whole-program `opt` (when it is a definition without
    // `alwaysinline`).
    let mut f = module.get_first_function();
    while let Some(func) = f {
        if func.count_basic_blocks() > 0 {
            if let Ok(fname) = func.get_name().to_str() {
                let needle = format!("@{fname}");
                let quoted = format!("@\"{fname}\"");
                if (ann_text.contains(&needle) || ann_text.contains(&quoted))
                    && func
                        .get_enum_attribute(
                            AttributeLoc::Function,
                            Attribute::get_named_enum_kind_id("alwaysinline"),
                        )
                        .is_none()
                    && func
                        .get_enum_attribute(AttributeLoc::Function, noinline_kind)
                        .is_none()
                {
                    func.add_attribute(AttributeLoc::Function, noinline_attr);
                    protected += 1;
                }
                if ann_text.contains(&needle) || ann_text.contains(&quoted) {
                    // Prevent cross-TU `opt` from inlining large callees *into*
                    // an explicitly annotated function and exceeding its CFF/VM
                    // instruction budget.
                    for bb in func.get_basic_blocks() {
                        for inst in bb.get_instructions() {
                            if let Ok(cs) = inkwell::values::CallSiteValue::try_from(inst) {
                                cs.add_attribute(AttributeLoc::Function, noinline_attr);
                            }
                        }
                    }
                }
            }
        }
        f = func.get_next_function();
    }
    protected
}

fn load_module<'ctx>(context: &'ctx LlvmContext, path: &Path) -> Result<Module<'ctx>> {
    let bytes =
        fs::read(path).with_context(|| format!("read whole-program input {}", path.display()))?;
    let label = path.to_string_lossy();
    let buffer = MemoryBuffer::create_from_memory_range_copy(&bytes, &label);
    let module = if bytes.len() >= 4
        && (&bytes[..4] == b"BC\xc0\xde" || bytes[..4] == [0xde, 0xc0, 0x17, 0x0b])
    {
        Module::parse_bitcode_from_buffer(&buffer, context)
            .map_err(|e| anyhow::anyhow!("parse LLVM bitcode {}: {e}", path.display()))?
    } else {
        context
            .create_module_from_ir(buffer)
            .map_err(|e| anyhow::anyhow!("parse LLVM IR {}: {e}", path.display()))?
    };
    module
        .verify()
        .map_err(|e| anyhow::anyhow!("verify input module {}: {e}", path.display()))?;
    Ok(module)
}

/// Merge `inputs` in-process using LLVM 23.1.6's `LLVMLinkModules2`, protect
/// `lyra:*`-annotated functions from pre-obfuscation inlining, optionally
/// internalize non-exported symbols, verify, and write textual IR to `merged_out`.
pub(super) fn merge_bitcode_modules(
    inputs: &[PathBuf],
    merged_out: &Path,
    preserve_symbols: &HashSet<String>,
    internalize: bool,
) -> Result<MergeSummary> {
    ensure!(
        !inputs.is_empty(),
        "--whole-program-lto requires at least one LLVM bitcode/IR input"
    );
    let context = LlvmContext::create();
    let merged = load_module(&context, &inputs[0])?;
    let base_triple = merged.get_triple().as_str().to_string_lossy().into_owned();
    ensure!(
        !base_triple.is_empty(),
        "whole-program input {} lacks a target triple",
        inputs[0].display()
    );

    for next_path in &inputs[1..] {
        let next = load_module(&context, next_path)?;
        let next_triple = next.get_triple().as_str().to_string_lossy().into_owned();
        ensure!(
            next_triple == base_triple,
            "cannot merge mismatched target triples: {} ({base_triple}) vs {} ({next_triple})",
            inputs[0].display(),
            next_path.display()
        );
        merged.link_in_module(next).map_err(|e| {
            anyhow::anyhow!(
                "link whole-program module {} into {}: {e}",
                next_path.display(),
                inputs[0].display()
            )
        })?;
    }

    let protected_annotated = protect_lyra_annotated_from_inlining(&context, &merged);

    let mut internalized_functions = 0usize;
    let mut internalized_globals = 0usize;
    if internalize {
        let mut f = merged.get_first_function();
        while let Some(func) = f {
            if func.count_basic_blocks() > 0 && func.get_linkage() == Linkage::External {
                let name = func.get_name().to_str().unwrap_or("");
                let is_dllexport = unsafe {
                    LLVMGetDLLStorageClass(func.as_value_ref())
                        == LLVMDLLStorageClass::LLVMDLLExportStorageClass
                };
                if !name.is_empty()
                    && !name.starts_with("llvm.")
                    && !is_dllexport
                    && unsafe { LLVMGetComdat(func.as_value_ref()).is_null() }
                    && !is_rtti_or_vtable_symbol(name)
                    && !is_preserved_symbol(name, preserve_symbols)
                {
                    func.set_linkage(Linkage::Internal);
                    internalized_functions += 1;
                }
            }
            f = func.get_next_function();
        }

        let mut g = merged.get_first_global();
        while let Some(gv) = g {
            if gv.get_initializer().is_some() && gv.get_linkage() == Linkage::External {
                let name = gv.get_name().to_str().unwrap_or("");
                let is_dllexport = unsafe {
                    LLVMGetDLLStorageClass(gv.as_value_ref())
                        == LLVMDLLStorageClass::LLVMDLLExportStorageClass
                };
                if !name.is_empty()
                    && !name.starts_with("llvm.")
                    && !is_dllexport
                    && gv.get_comdat().is_none()
                    && !gv.is_thread_local()
                    && !gv.is_externally_initialized()
                    && !is_rtti_or_vtable_symbol(name)
                    && !is_preserved_symbol(name, preserve_symbols)
                {
                    gv.set_linkage(Linkage::Internal);
                    internalized_globals += 1;
                }
            }
            g = gv.get_next_global();
        }
    }

    merged
        .verify()
        .map_err(|e| anyhow::anyhow!("verify merged whole-program module: {e}"))?;
    merged
        .print_to_file(merged_out)
        .map_err(|e| anyhow::anyhow!("write merged whole-program IR: {e}"))?;

    Ok(MergeSummary {
        target_triple: base_triple,
        merged_modules: inputs.len(),
        internalized_functions,
        internalized_globals,
        protected_annotated_functions: protected_annotated,
    })
}

/// Derive the LLVM `opt` pipeline string matching the requested driver `-O*` level.
pub(super) fn opt_pipeline_for_level(opt_flag: &str) -> &'static str {
    match opt_flag {
        "-O0" => "verify",
        "-O1" | "-Og" => "default<O1>",
        "-O3" => "default<O3>",
        _ => "default<O2>",
    }
}

/// Infer `-O*` flag from Clang driver arguments for link-only whole-program LTO.
pub(super) fn infer_opt_level(driver_args: &[std::ffi::OsString]) -> &'static str {
    let mut level = "-O2";
    for arg in driver_args {
        if let Some(s) = arg.to_str() {
            match s {
                "-O0" | "/Od" => level = "-O0",
                "-O1" | "-Og" | "/O1" => level = "-O1",
                "-O2" | "-Os" | "-Oz" | "/O2" => level = "-O2",
                "-O3" => level = "-O3",
                _ => {}
            }
        }
    }
    level
}

/// Derive `llc` lowering flags for link-only bitcode whole-program LTO when no
/// `-cc1` frontend job was planned.
pub(super) fn derive_link_only_llc_args(
    triple: &str,
    opt_flag: &str,
    link_args: &[String],
) -> Vec<String> {
    let lower_triple = triple.to_ascii_lowercase();
    let is_windows = lower_triple.contains("windows");
    let explicit_static = link_args.iter().any(|a| a == "-static" || a == "-fno-pic");
    let relocation = if is_windows || explicit_static {
        "static"
    } else {
        "pic"
    };
    let llc_opt = match opt_flag {
        "-O0" => "-O0",
        "-O1" | "-Og" => "-O1",
        "-O3" => "-O3",
        _ => "-O2",
    };
    vec![
        "-filetype=obj".to_owned(),
        format!("-mtriple={triple}"),
        format!("-relocation-model={relocation}"),
        llc_opt.to_owned(),
        "--non-global-value-max-name-size=-1".to_owned(),
        "-function-sections".to_owned(),
        "-data-sections".to_owned(),
    ]
}

/// Rewrite a resolved linker argument vector for `--whole-program-lto`:
/// replaces the first consumed bitcode/TU slot with `whole_program_obj`, drops
/// the remaining consumed slots, updates the staged output path, and strips
/// LTO-only linker flags so the native linker does not re-run LTO after Lyra.
pub(super) fn rewrite_whole_program_link_args(
    link_args: &[String],
    consumed_inputs: &[String],
    whole_program_obj: &Path,
    staged_output: Option<&Path>,
) -> Result<Vec<String>> {
    let mut matched = vec![false; consumed_inputs.len()];
    let mut inserted_whole_obj = false;
    let mut rewritten = Vec::with_capacity(link_args.len() + 2);
    let mut i = 0;
    while i < link_args.len() {
        let arg = &link_args[i];
        let lower = arg.to_ascii_lowercase();

        // Strip LTO-only linker flags that no longer apply after whole-program
        // lowering to a single native object.
        if matches!(
            arg.as_str(),
            "-object_path_lto" | "-plugin-opt" | "--plugin-opt"
        ) {
            i += 2;
            continue;
        }
        if lower.starts_with("-plugin-opt=")
            || lower.starts_with("--plugin-opt=")
            || lower.starts_with("--lto-")
            || lower.starts_with("-lto-")
            || lower.starts_with("--lto=")
            || lower.starts_with("/lldlto")
            || lower.starts_with("-lldlto")
            || lower.starts_with("/opt:lldlto")
            || lower.starts_with("-opt:lldlto")
            || lower == "/ltcg"
            || lower == "-ltcg"
            || lower.starts_with("/ltcg:")
            || lower.starts_with("-ltcg:")
        {
            i += 1;
            continue;
        }

        if arg == "-o" && i + 1 < link_args.len() {
            rewritten.push(arg.clone());
            if let Some(staged) = staged_output {
                rewritten.push(staged.to_string_lossy().into_owned());
            } else {
                rewritten.push(link_args[i + 1].clone());
            }
            i += 2;
            continue;
        }
        if let Some((key, _)) = arg.split_once(':') {
            if (key.eq_ignore_ascii_case("/out") || key.eq_ignore_ascii_case("-out"))
                && staged_output.is_some()
            {
                rewritten.push(format!("{key}:{}", staged_output.unwrap().display()));
                i += 1;
                continue;
            }
        }

        if let Some(idx) = consumed_inputs
            .iter()
            .enumerate()
            .find(|(idx, item)| !matched[*idx] && *item == arg)
            .map(|(idx, _)| idx)
        {
            matched[idx] = true;
            if !inserted_whole_obj {
                rewritten.push(whole_program_obj.to_string_lossy().into_owned());
                inserted_whole_obj = true;
            }
            i += 1;
            continue;
        }

        rewritten.push(arg.clone());
        i += 1;
    }

    for (idx, hit) in matched.iter().enumerate() {
        ensure!(
            *hit,
            "whole-program input {} was not referenced by the linker job; refusing partial substitution",
            consumed_inputs[idx]
        );
    }
    ensure!(
        inserted_whole_obj,
        "whole-program object was not inserted into linker arguments"
    );
    Ok(rewritten)
}

/// Run the full post-opt whole-program transformation pipeline on `merged_ll`:
/// `opt -passes=default<O*>` (BEFORE Lyra) -> Lyra `ir::process_file` -> patched `llc`.
pub(super) fn run_post_opt_obfuscate_and_lower(
    opt_bin: &Path,
    llc_bin: &Path,
    merged_ll: &Path,
    post_opt_ll: &Path,
    transformed_ll: &Path,
    output_obj: &Path,
    opt_flag: &str,
    llc_args: &[String],
    passes: &ir::PassOptions,
    strip_debug: bool,
) -> Result<()> {
    let pipeline = opt_pipeline_for_level(opt_flag);
    let opt_status = Command::new(opt_bin)
        .args([
            "--non-global-value-max-name-size=-1",
            &format!("-passes={pipeline}"),
            "-S",
        ])
        .arg(merged_ll)
        .arg("-o")
        .arg(post_opt_ll)
        .status()
        .with_context(|| format!("launch prepared LLVM opt {}", opt_bin.display()))?;
    ensure!(
        opt_status.success(),
        "prepared LLVM opt whole-program optimization failed with {opt_status}"
    );

    ir::process_file(post_opt_ll, transformed_ll, passes, strip_debug)
        .context("transform post-opt whole-program LLVM IR")?;

    let llc_status = Command::new(llc_bin)
        .args(llc_args)
        .arg(transformed_ll)
        .arg("-o")
        .arg(output_obj)
        .status()
        .with_context(|| format!("launch patched LLVM llc {}", llc_bin.display()))?;
    ensure!(
        llc_status.success(),
        "patched LLVM llc whole-program lowering failed with {llc_status}"
    );
    ensure!(
        output_obj.is_file() && fs::metadata(output_obj)?.len() > 0,
        "patched LLVM llc produced no whole-program object file"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::PassOptions;

    #[test]
    fn tier100_whole_program_merge_internalizes_cross_tu_helpers_and_enables_cross_tu_merge() {
        let dir = crate::workdir::WorkDir::create(&std::env::temp_dir(), false).expect("workdir");
        let tu1 = dir.path().join("tu1.ll");
        let tu2 = dir.path().join("tu2.ll");
        let merged_ll = dir.path().join("merged.ll");
        let out_ll = dir.path().join("out.ll");

        // Two separate translation units defining identically-typed external
        // helpers plus a cross-TU global; neither can be merged or indirectly
        // called per-TU while external.
        fs::write(
            &tu1,
            r#"
target triple = "aarch64-unknown-linux-gnu"
target datalayout = "e-m:e-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128"

@cross_tu_key = global i64 42, align 8

define i64 @helper_alpha(i64 noundef %x) noinline {
entry:
  %k = load i64, ptr @cross_tu_key, align 8
  %a = xor i64 %x, %k
  %b = add i64 %a, 17
  %c = mul i64 %b, 3
  ret i64 %c
}
"#,
        )
        .unwrap();

        fs::write(
            &tu2,
            r#"
target triple = "aarch64-unknown-linux-gnu"
target datalayout = "e-m:e-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128"

declare i64 @helper_alpha(i64 noundef)

define i64 @helper_beta(i64 noundef %x) noinline {
entry:
  %a = mul i64 %x, 5
  %b = xor i64 %a, 99
  %c = add i64 %b, 7
  ret i64 %c
}

define i64 @extern_keep(i64 noundef %x) noinline {
entry:
  %r = add i64 %x, 1
  ret i64 %r
}

define i32 @main(i32 noundef %argc) {
entry:
  %x = sext i32 %argc to i64
  %r1 = call i64 @helper_alpha(i64 noundef %x)
  %r2 = call i64 @helper_beta(i64 noundef %r1)
  %r3 = call i64 @extern_keep(i64 noundef %r2)
  %t = trunc i64 %r3 to i32
  ret i32 %t
}
"#,
        )
        .unwrap();

        let mut preserve = HashSet::new();
        preserve.insert("extern_keep".to_owned());
        let summary =
            merge_bitcode_modules(&[tu1, tu2], &merged_ll, &preserve, true).expect("merge");
        assert_eq!(summary.merged_modules, 2);
        assert_eq!(summary.internalized_functions, 2); // helper_alpha & helper_beta
        assert_eq!(summary.internalized_globals, 1); // cross_tu_key

        let merged_text = fs::read_to_string(&merged_ll).unwrap();
        assert!(merged_text.contains("define internal i64 @helper_alpha"));
        assert!(merged_text.contains("define internal i64 @helper_beta"));
        assert!(merged_text.contains("define i64 @extern_keep"));
        assert!(merged_text.contains("define i32 @main"));
        assert!(merged_text.contains("@cross_tu_key = internal global"));

        // Now run Lyra's shared pass pipeline with cross-TU function merging,
        // indirect call, and indirect global enabled.
        let mut opts = PassOptions::default();
        opts.function_merge = true;
        opts.indirect_call = true;
        opts.indirect_global = true;
        ir::process_file(&merged_ll, &out_ll, &opts, false).expect("obfuscate merged");
        let out_text = fs::read_to_string(&out_ll).unwrap();
        // Both cross-TU helpers must be merged into a single dispatcher and
        // original dead definitions erased.
        assert!(
            !out_text.contains("define internal i64 @helper_alpha")
                && !out_text.contains("define internal i64 @helper_beta"),
            "expected cross-TU helper_alpha + helper_beta to be merged into one dispatcher:\n{out_text}"
        );
        assert!(
            out_text.contains("lyra.merge") || out_text.contains("switch i32"),
            "expected merged cross-TU switch dispatcher in output IR"
        );
    }

    #[test]
    fn tier100_whole_program_link_arg_rewrite_and_export_detection() {
        assert!(link_preserves_default_exports(&["-shared".to_owned()]));
        assert!(link_preserves_default_exports(&["-dylib".to_owned()]));
        assert!(link_preserves_default_exports(&["-dynamiclib".to_owned()]));
        assert!(link_preserves_default_exports(&["/DLL".to_owned()]));
        assert!(link_preserves_default_exports(&["-rdynamic".to_owned()]));
        assert!(!link_preserves_default_exports(&[
            "-o".to_owned(),
            "app".to_owned(),
            "a.o".to_owned(),
        ]));

        let link_args: Vec<String> = [
            "-o",
            "app",
            "-object_path_lto",
            "/tmp/lto_tmp",
            "-plugin-opt=O2",
            "tu1.bc.o",
            "tu2.bc.o",
            "driver.o",
            "-lc++",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let consumed = vec!["tu1.bc.o".to_owned(), "tu2.bc.o".to_owned()];
        let rewritten = rewrite_whole_program_link_args(
            &link_args,
            &consumed,
            Path::new("/tmp/work/whole_program.o"),
            Some(Path::new("/tmp/work/staged_app")),
        )
        .expect("rewrite");
        assert_eq!(
            rewritten,
            vec![
                "-o",
                "/tmp/work/staged_app",
                "/tmp/work/whole_program.o",
                "driver.o",
                "-lc++",
            ]
        );
    }
}
