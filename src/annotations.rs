// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Unified zero-trace IR annotation extractor for source-level Rust macros
//! (`lyra-macros`: `#[lyra::vm]`, `#[lyra::obfuscate(...)]`, `#[lyra::no_obfuscate]`,
//! etc.) and C/C++ macros (`include/lyra.h`: `LYRA_VM`, `LYRA_NO_OBFUSCATE`,
//! `LYRA_OBFUSCATE(...)`, etc.).

use anyhow::{bail, ensure, Result};
use inkwell::attributes::AttributeLoc;
use inkwell::module::Module;
use inkwell::values::{AsValueRef, FunctionValue};
use llvm_sys::prelude::{LLVMModuleRef, LLVMValueRef};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;

use crate::ir::{PassOptions, Preset};
use crate::obfuscator::virtualization::MAX_VM_FUNCTIONS_LIMIT;

pub(crate) const MAX_PAYLOAD_BYTES: usize = 1024;
pub(crate) const MAX_ANNOTATIONS_PER_FUNCTION: usize = 32;
pub(crate) const FORCE_VM_ATTR: &str = "lyra.vm.force";
pub(crate) const ANNOTATED_CONSTANT_BLIND_ATTR: &str = "lyra.cb.annotated";
const NO_OBFUSCATE_ATTR: &str = "lyra.no_obfuscate";

type AnnotationCallback = extern "C" fn(
    fn_ref: LLVMValueRef,
    payload: *const u8,
    payload_len: usize,
    source_kind: u32,
    ctx: *mut c_void,
);

unsafe extern "C" {
    fn lyra_extract_annotations(
        module: LLVMModuleRef,
        strip_markers: u32,
        callback: AnnotationCallback,
        ctx: *mut c_void,
    ) -> i32;
}

struct RawRecord {
    fn_ref: LLVMValueRef,
    payload: Vec<u8>,
}

extern "C" fn collect_raw_callback(
    fn_ref: LLVMValueRef,
    payload: *const u8,
    payload_len: usize,
    _source_kind: u32,
    ctx: *mut c_void,
) {
    if fn_ref.is_null() || ctx.is_null() {
        return;
    }
    let records = unsafe { &mut *(ctx as *mut Vec<RawRecord>) };
    let bytes = if payload.is_null() || payload_len == 0 {
        Vec::new()
    } else {
        let bounded = payload_len.min(MAX_PAYLOAD_BYTES + 1);
        unsafe { std::slice::from_raw_parts(payload, bounded) }.to_vec()
    };
    records.push(RawRecord {
        fn_ref,
        payload: bytes,
    });
}

/// Parsed and validated source annotations merged across all markers on a
/// single defined LLVM function.
#[derive(Debug, Clone)]
pub(crate) struct FunctionAnnotation {
    pub(crate) fn_ref: LLVMValueRef,
    pub(crate) name: String,
    pub(crate) raw_specs: Vec<String>,
    pub(crate) no_obfuscate: bool,
    pub(crate) forced_vm: bool,
    pub(crate) strict: bool,
    pub(crate) replace_base_preset: Option<Preset>,
    pub(crate) upgrade_preset: Option<Preset>,
    pub(crate) clear_vm_skip_loops: bool,
    pub(crate) added_passes: Vec<String>,
    pub(crate) vm_max_functions: Option<usize>,
}

impl FunctionAnnotation {
    pub(crate) fn has_pass_directives(&self) -> bool {
        !self.no_obfuscate
            && (self.replace_base_preset.is_some()
                || self.upgrade_preset.is_some()
                || !self.added_passes.is_empty()
                || self.forced_vm
                || self.vm_max_functions.is_some())
    }

    /// True only when this source annotation itself requests VM virtualization
    /// (via `vm`, `pass=virtualize`, or an explicit VM-bearing preset), not
    /// merely because an ambient CLI/profile base preset happens to enable VM.
    pub(crate) fn explicitly_requests_virtualize(&self) -> bool {
        self.forced_vm
            || self.added_passes.iter().any(|p| p == "virtualize")
            || self.replace_base_preset.is_some_and(|preset| {
                PassOptions::from_preset_for_layer(preset).is_ok_and(|opts| opts.virtualize)
            })
            || self.upgrade_preset.is_some_and(|preset| {
                PassOptions::from_preset_for_layer(preset).is_ok_and(|opts| opts.virtualize)
            })
    }

    /// True only when this source annotation itself requests control-flow
    /// flattening (via `flatten`, `pass=control-flow-flatten`, or an explicit
    /// flattening preset).
    pub(crate) fn explicitly_requests_flatten(&self) -> bool {
        self.added_passes
            .iter()
            .any(|p| p == "control-flow-flatten")
            || self.replace_base_preset.is_some_and(|preset| {
                PassOptions::from_preset_for_layer(preset)
                    .is_ok_and(|opts| opts.control_flow_flatten)
            })
    }

    /// Resolve effective per-function pass options relative to `base`.
    ///
    /// - Explicit preset-replacing annotations (`preset=...`) start from that
    ///   preset.
    /// - VM upgrade annotations (`vm=hardened`, `vm=balanced`) start from `base`
    ///   and add/upgrade all passes from that preset without stripping stronger
    ///   base non-VM passes (e.g. `max-nonlinear`'s `--arg-encode`, `--arg-pack`,
    ///   `--function-merge`, `--indirect-call`, `--indirect-branch`,
    ///   `--control-flow-flatten`, or `--mba-nonlinear`).
    /// - Additive annotations (`vm`, `vm=basic`, `pass=...`, shorthands) start
    ///   from `base` (excluding top-level `import-obfuscate`) and add/upgrade
    ///   the requested passes cleanly.
    pub(crate) fn resolve_pass_options(&self, base: &PassOptions) -> Result<PassOptions> {
        ensure!(
            !self.no_obfuscate,
            "cannot resolve pass options for no_obfuscate function `{}`",
            self.name
        );
        let mut opts = if let Some(preset) = self.replace_base_preset {
            PassOptions::from_preset_for_layer(preset)?
        } else {
            base.clone_for_annotation_layer()
        };
        if let Some(upgrade) = self.upgrade_preset {
            opts.upgrade_from_preset(upgrade)
                .map_err(|err| anyhow::anyhow!("function `{}` annotation: {err}", self.name))?;
        }
        opts.strict_annotations = base.strict_annotations || self.strict;

        if self.clear_vm_skip_loops {
            opts.vm_skip_loops = false;
        }
        for pass in &self.added_passes {
            opts.enable_layer_pass_with_upgrade(pass)
                .map_err(|err| anyhow::anyhow!("function `{}` annotation: {err}", self.name))?;
        }
        if let Some(max_fns) = self.vm_max_functions {
            opts.vm_max_functions = Some(max_fns);
        }
        opts.validate()
            .map_err(|err| anyhow::anyhow!("function `{}` annotation: {err}", self.name))?;
        Ok(opts)
    }
}

/// Extracted annotations across an LLVM module, preserving deterministic
/// function order.
#[derive(Debug, Default)]
pub(crate) struct ModuleAnnotations {
    pub(crate) by_fn: HashMap<LLVMValueRef, FunctionAnnotation>,
    pub(crate) order: Vec<LLVMValueRef>,
}

impl ModuleAnnotations {
    pub(crate) fn has_pass_overrides(&self) -> bool {
        self.by_fn
            .values()
            .any(FunctionAnnotation::has_pass_directives)
    }

    pub(crate) fn forced_vm_set(&self) -> HashSet<LLVMValueRef> {
        self.by_fn
            .values()
            .filter(|ann| ann.forced_vm && !ann.no_obfuscate)
            .map(|ann| ann.fn_ref)
            .collect()
    }
}

/// Extract all Lyra source annotations (both Rust inline-asm comment markers
/// and Clang `@llvm.global.annotations` entries) from `module`, scrub those
/// markers so downstream passes and final binaries see zero annotation trace,
/// validate every directive, and attach persistent `lyra.no_obfuscate` on
/// `no_obfuscate`-annotated functions.
pub(crate) fn extract_and_strip(module: &mut Module<'_>) -> Result<ModuleAnnotations> {
    let mut raw_records: Vec<RawRecord> = Vec::new();
    let rc = unsafe {
        lyra_extract_annotations(
            module.as_mut_ptr(),
            1,
            collect_raw_callback,
            (&mut raw_records as *mut Vec<RawRecord>).cast(),
        )
    };
    ensure!(rc == 0, "failed to extract Lyra source annotations from IR");

    if raw_records.is_empty() {
        return Ok(ModuleAnnotations::default());
    }

    let mut fn_by_ref: HashMap<LLVMValueRef, FunctionValue<'_>> = HashMap::new();
    for function in module.get_functions() {
        if function.count_basic_blocks() > 0 {
            fn_by_ref.insert(function.as_value_ref(), function);
        }
    }

    let mut parsed = ModuleAnnotations::default();
    let valid_passes = PassOptions::valid_override_pass_names();

    for rec in raw_records {
        let Some(&function) = fn_by_ref.get(&rec.fn_ref) else {
            continue;
        };
        let fn_name = function.get_name().to_string_lossy().into_owned();
        ensure!(
            !rec.payload.is_empty() && rec.payload.len() <= MAX_PAYLOAD_BYTES,
            "function `{fn_name}` has empty or oversized Lyra annotation (must be 1..={MAX_PAYLOAD_BYTES} bytes)"
        );
        let payload = std::str::from_utf8(&rec.payload)
            .map_err(|_| anyhow::anyhow!("function `{fn_name}` has non-UTF-8 Lyra annotation"))?;
        ensure!(
            payload.bytes().all(|b| b.is_ascii_graphic() || b == b' '),
            "function `{fn_name}` Lyra annotation contains invalid control or non-ASCII characters"
        );

        let entry = parsed.by_fn.entry(rec.fn_ref).or_insert_with(|| {
            parsed.order.push(rec.fn_ref);
            FunctionAnnotation {
                fn_ref: rec.fn_ref,
                name: fn_name.clone(),
                raw_specs: Vec::new(),
                no_obfuscate: false,
                forced_vm: false,
                strict: false,
                replace_base_preset: None,
                upgrade_preset: None,
                clear_vm_skip_loops: false,
                added_passes: Vec::new(),
                vm_max_functions: None,
            }
        });
        ensure!(
            entry.raw_specs.len() < MAX_ANNOTATIONS_PER_FUNCTION,
            "function `{fn_name}` exceeds maximum of {MAX_ANNOTATIONS_PER_FUNCTION} Lyra annotations"
        );
        entry.raw_specs.push(payload.to_owned());

        for raw_token in payload.split(',') {
            let token = raw_token.trim();
            ensure!(
                !token.is_empty(),
                "function `{fn_name}` has empty directive in Lyra annotation `{payload}`"
            );
            apply_directive(entry, token, &valid_passes)?;
        }
    }

    let context = module.get_context();
    for &fn_ref in &parsed.order {
        let ann = &parsed.by_fn[&fn_ref];
        if ann.no_obfuscate {
            ensure!(
                !ann.forced_vm
                    && ann.replace_base_preset.is_none()
                    && ann.upgrade_preset.is_none()
                    && ann.added_passes.is_empty()
                    && ann.vm_max_functions.is_none()
                    && !ann.strict,
                "function `{}` combines `no_obfuscate` with obfuscation annotations ({})",
                ann.name,
                ann.raw_specs.join("; ")
            );
            if let Some(&function) = fn_by_ref.get(&fn_ref) {
                if function
                    .get_string_attribute(AttributeLoc::Function, NO_OBFUSCATE_ATTR)
                    .is_none()
                {
                    function.add_attribute(
                        AttributeLoc::Function,
                        context.create_string_attribute(NO_OBFUSCATE_ATTR, ""),
                    );
                }
            }
        }
    }

    Ok(parsed)
}

fn push_unique_pass(passes: &mut Vec<String>, pass: &str) {
    if !passes.iter().any(|existing| existing == pass) {
        passes.push(pass.to_owned());
    }
}

fn set_preset(ann: &mut FunctionAnnotation, preset: Preset) -> Result<()> {
    if let Some(prev) = ann.replace_base_preset {
        ensure!(
            prev == preset,
            "function `{}` specifies conflicting presets in Lyra annotations",
            ann.name
        );
    }
    ann.replace_base_preset = Some(preset);
    Ok(())
}

fn apply_directive(
    ann: &mut FunctionAnnotation,
    token: &str,
    valid_passes: &HashSet<&'static str>,
) -> Result<()> {
    match token {
        "no_obfuscate" => {
            ann.no_obfuscate = true;
        }
        "strict" => {
            ann.strict = true;
        }
        "vm" => {
            ann.forced_vm = true;
            ann.clear_vm_skip_loops = true;
            for pass in [
                "virtualize",
                "vm-superinstructions",
                "vm-handler-diversify",
                "vm-handler-nonlinear",
                "vm-keyed-bytecode",
                "vm-opaque-dispatch",
                "vm-threaded-dispatch",
            ] {
                push_unique_pass(&mut ann.added_passes, pass);
            }
        }
        "vm=hardened" => {
            ann.forced_vm = true;
            ann.clear_vm_skip_loops = true;
            if let Some(prev) = ann.upgrade_preset {
                ensure!(
                    prev == Preset::VmHardened,
                    "function `{}` specifies conflicting VM presets in Lyra annotations",
                    ann.name
                );
            }
            ann.upgrade_preset = Some(Preset::VmHardened);
        }
        "vm=balanced" => {
            ann.forced_vm = true;
            ann.clear_vm_skip_loops = true;
            if let Some(prev) = ann.upgrade_preset {
                ensure!(
                    prev == Preset::BalancedVm,
                    "function `{}` specifies conflicting VM presets in Lyra annotations",
                    ann.name
                );
            }
            ann.upgrade_preset = Some(Preset::BalancedVm);
        }
        "vm=basic" => {
            ann.forced_vm = true;
            ann.clear_vm_skip_loops = true;
            push_unique_pass(&mut ann.added_passes, "virtualize");
        }
        _ if token.starts_with("preset=") => {
            let name = &token["preset=".len()..];
            let preset = Preset::from_name(name).map_err(|_| {
                anyhow::anyhow!(
                    "function `{}` has unknown preset `{name}` in Lyra annotation",
                    ann.name
                )
            })?;
            set_preset(ann, preset)?;
            if matches!(
                preset,
                Preset::VmHardened
                    | Preset::MaxAdvanced
                    | Preset::MaxNonlinear
                    | Preset::BalancedVm
            ) {
                ann.forced_vm = true;
            }
        }
        _ if token.starts_with("pass=") => {
            let pass = &token["pass=".len()..];
            ensure!(
                pass != "import-obfuscate",
                "function `{}` annotation: `import-obfuscate` must be configured at the CLI/profile top level",
                ann.name
            );
            ensure!(
                valid_passes.contains(pass),
                "function `{}` has unknown pass `{pass}` in Lyra annotation",
                ann.name
            );
            if pass == "virtualize" {
                ann.forced_vm = true;
            }
            // Keep latest ordering for mutually exclusive MBA/string families.
            ann.added_passes.retain(|existing| existing != pass);
            ann.added_passes.push(pass.to_owned());
        }
        _ if token.starts_with("vm_max_functions=") => {
            let raw = &token["vm_max_functions=".len()..];
            let parsed: usize = raw.parse().map_err(|_| {
                anyhow::anyhow!(
                    "function `{}` has invalid `vm_max_functions={raw}` in Lyra annotation",
                    ann.name
                )
            })?;
            ensure!(
                (1..=MAX_VM_FUNCTIONS_LIMIT).contains(&parsed),
                "function `{}` annotation: `vm_max_functions` must be between 1 and {MAX_VM_FUNCTIONS_LIMIT}",
                ann.name
            );
            if let Some(prev) = ann.vm_max_functions {
                ensure!(
                    prev == parsed,
                    "function `{}` specifies conflicting `vm_max_functions` values ({prev} vs {parsed})",
                    ann.name
                );
            }
            ann.vm_max_functions = Some(parsed);
        }
        other => {
            bail!(
                "function `{}` has unknown Lyra annotation directive `{other}`",
                ann.name
            );
        }
    }
    Ok(())
}

/// Temporarily attaches `"lyra.vm.force"` to explicitly forced-VM functions
/// during virtualization or read-only inspection, stripping it unconditionally
/// on drop so internal attributes never leak into transformed IR.
///
/// Tracks `LLVMModuleRef` + `HashSet<LLVMValueRef>` and walks live module
/// functions on drop so erasing internal VM callees during `--vm-shared-engine`
/// never dereferences a freed `Function` pointer.
pub(crate) struct ForceVmGuard {
    module: llvm_sys::prelude::LLVMModuleRef,
    added: HashSet<LLVMValueRef>,
}

impl ForceVmGuard {
    pub(crate) fn apply<'ctx>(module: &Module<'ctx>, forced: &HashSet<LLVMValueRef>) -> Self {
        let context = module.get_context();
        let mut added = HashSet::new();
        if forced.is_empty() {
            return Self {
                module: module.as_mut_ptr(),
                added,
            };
        }
        for function in module.get_functions() {
            if function.count_basic_blocks() == 0 {
                continue;
            }
            let fn_ref = function.as_value_ref();
            if forced.contains(&fn_ref)
                && function
                    .get_string_attribute(AttributeLoc::Function, FORCE_VM_ATTR)
                    .is_none()
            {
                function.add_attribute(
                    AttributeLoc::Function,
                    context.create_string_attribute(FORCE_VM_ATTR, ""),
                );
                added.insert(fn_ref);
            }
        }
        Self {
            module: module.as_mut_ptr(),
            added,
        }
    }
}

impl Drop for ForceVmGuard {
    fn drop(&mut self) {
        if self.added.is_empty() || self.module.is_null() {
            return;
        }
        unsafe {
            let mut cur = llvm_sys::core::LLVMGetFirstFunction(self.module);
            while !cur.is_null() {
                if self.added.contains(&cur) {
                    if let Some(f) = FunctionValue::new(cur) {
                        f.remove_string_attribute(AttributeLoc::Function, FORCE_VM_ATTR);
                    }
                }
                cur = llvm_sys::core::LLVMGetNextFunction(cur);
            }
        }
    }
}

/// RAII guard that temporarily tags explicitly source-annotated functions with
/// `lyra.cb.annotated` during `--constant-blind` so non-trivial narrow (`i8`/`i16`)
/// and small (`<= 0xff` / `-100..=-2`) literals receive Tier-3 per-function
/// priority without bloating unannotated functions or leaving trace attributes.
pub(crate) struct AnnotatedConstantBlindGuard<'ctx> {
    functions: Vec<FunctionValue<'ctx>>,
}

impl<'ctx> AnnotatedConstantBlindGuard<'ctx> {
    pub(crate) fn apply(module: &Module<'ctx>, annotated: &HashSet<LLVMValueRef>) -> Self {
        let context = module.get_context();
        let mut functions = Vec::new();
        for function in module.get_functions() {
            if function.count_basic_blocks() == 0 {
                continue;
            }
            if annotated.contains(&function.as_value_ref())
                && function
                    .get_string_attribute(AttributeLoc::Function, ANNOTATED_CONSTANT_BLIND_ATTR)
                    .is_none()
            {
                function.add_attribute(
                    AttributeLoc::Function,
                    context.create_string_attribute(ANNOTATED_CONSTANT_BLIND_ATTR, ""),
                );
                functions.push(function);
            }
        }
        Self { functions }
    }
}

impl Drop for AnnotatedConstantBlindGuard<'_> {
    fn drop(&mut self) {
        for function in &self.functions {
            function.remove_string_attribute(AttributeLoc::Function, ANNOTATED_CONSTANT_BLIND_ATTR);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{self, PassOptions, Preset};
    use crate::workdir::WorkDir;
    use inkwell::context::Context;
    use std::fs;

    fn run_ir(ir: &str, mut passes: PassOptions) -> Result<String> {
        let _ = passes.resolve_profile(Some(42))?;
        let dir = WorkDir::create(&std::env::temp_dir(), false)?;
        let input = dir.path().join("in.ll");
        let output = dir.path().join("out.ll");
        fs::write(&input, ir)?;
        ir::process_file(&input, &output, &passes, false)?;
        Ok(fs::read_to_string(&output)?)
    }

    #[test]
    fn rust_inline_asm_markers_strip_and_force_vm_small_and_loop_functions() {
        let ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i1 @small_vm(i32 %x) noinline {
entry:
  tail call void asm sideeffect "/* lyra.attr:vm */", ""()
  %c = icmp eq i32 %x, 305419896
  ret i1 %c
}

define i32 @loop_vm(i32 %n, i32 %seed) noinline {
entry:
  tail call void asm sideeffect "/* lyra.attr:vm */", ""()
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %inc, %loop ]
  %acc = phi i32 [ %seed, %entry ], [ %next, %loop ]
  %x = xor i32 %acc, 305419896
  %next = add i32 %x, %i
  %inc = add i32 %i, 1
  %cond = icmp ult i32 %inc, %n
  br i1 %cond, label %loop, label %done
done:
  ret i32 %next
}

define i32 @plain_loop(i32 %n, i32 %seed) noinline {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %inc, %loop ]
  %acc = phi i32 [ %seed, %entry ], [ %next, %loop ]
  %x = xor i32 %acc, 305419896
  %next = add i32 %x, %i
  %inc = add i32 %i, 1
  %cond = icmp ult i32 %inc, %n
  br i1 %cond, label %loop, label %done
done:
  ret i32 %next
}

define i32 @opted_out(i32 %a, i32 %b) noinline {
entry:
  tail call void asm sideeffect "/* lyra.attr:no_obfuscate */", ""()
  %x = xor i32 %a, %b
  %y = add i32 %x, 123456789
  %z = mul i32 %y, 7
  ret i32 %z
}
"#;
        let mut passes = PassOptions::default();
        passes.preset = Some(Preset::BalancedVm);
        let out = run_ir(ir, passes).expect("balanced-vm with Rust annotations should succeed");

        assert!(!out.contains("lyra.attr:"), "marker leaked into output IR");
        assert!(
            !out.contains(FORCE_VM_ATTR),
            "temporary lyra.vm.force attribute leaked into output IR"
        );

        let ctx = Context::create();
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let out_path = dir.path().join("check.ll");
        fs::write(&out_path, &out).unwrap();
        let module = ir::load_verified_ir_module(&ctx, &out_path).unwrap();

        let small_vm = module.get_function("small_vm").unwrap();
        assert!(
            small_vm
                .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                .is_some(),
            "2-instruction #[lyra::vm] function must be virtualized"
        );
        let loop_vm = module.get_function("loop_vm").unwrap();
        assert!(
            loop_vm
                .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                .is_some(),
            "loop #[lyra::vm] function must bypass --vm-skip-loops"
        );
        let plain_loop = module.get_function("plain_loop").unwrap();
        assert!(
            plain_loop
                .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                .is_none(),
            "un-annotated loop function must stay native under balanced-vm"
        );
        let opted_out = module.get_function("opted_out").unwrap();
        assert!(
            opted_out
                .get_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate")
                .is_some(),
            "#[lyra::no_obfuscate] must attach lyra.no_obfuscate"
        );
        assert!(opted_out
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_none());
    }

    #[test]
    fn clang_global_annotations_scrub_lyra_and_preserve_user_annotations() {
        let ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

@.str.vm = private unnamed_addr constant [24 x i8] c"lyra:vm=hardened,strict\00", section "llvm.metadata"
@.str.skip = private unnamed_addr constant [18 x i8] c"lyra:no_obfuscate\00", section "llvm.metadata"
@.str.decl = private unnamed_addr constant [8 x i8] c"lyra:vm\00", section "llvm.metadata"
@.str.user = private unnamed_addr constant [16 x i8] c"custom_user_tag\00", section "llvm.metadata"
@.str.file = private unnamed_addr constant [7 x i8] c"test.c\00", section "llvm.metadata"
@llvm.global.annotations = appending global [4 x { ptr, ptr, ptr, i32, ptr }] [
  { ptr, ptr, ptr, i32, ptr } { ptr @c_vm, ptr @.str.vm, ptr @.str.file, i32 4, ptr null },
  { ptr, ptr, ptr, i32, ptr } { ptr @c_skip, ptr @.str.skip, ptr @.str.file, i32 8, ptr null },
  { ptr, ptr, ptr, i32, ptr } { ptr @c_decl, ptr @.str.decl, ptr @.str.file, i32 10, ptr null },
  { ptr, ptr, ptr, i32, ptr } { ptr @c_user, ptr @.str.user, ptr @.str.file, i32 12, ptr null }
], section "llvm.metadata"

declare i32 @c_decl(i32)

define i32 @c_vm(i32 %a, i32 %b) noinline {
entry:
  %x = xor i32 %a, 305419896
  %y = add i32 %x, %b
  %z = mul i32 %y, 17
  ret i32 %z
}

define i32 @c_skip(i32 %a) noinline {
entry:
  %x = add i32 %a, 1
  ret i32 %x
}

define i32 @c_user(i32 %a) noinline {
entry:
  %x = add i32 %a, 2
  ret i32 %x
}
"#;
        // Run with NO CLI passes at all; LYRA_VM_HARDENED_STRICT alone activates VM on c_vm.
        let out = run_ir(ir, PassOptions::default()).expect(
            "Clang global annotations should transform annotated function with no CLI flags",
        );

        assert!(
            !out.contains("lyra:vm"),
            "lyra:vm string leaked into output IR"
        );
        assert!(
            !out.contains("lyra:no_obfuscate"),
            "lyra:no_obfuscate string leaked into output IR"
        );
        assert!(
            out.contains("custom_user_tag"),
            "non-Lyra user annotation must be preserved"
        );

        let ctx = Context::create();
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let out_path = dir.path().join("check_clang.ll");
        fs::write(&out_path, &out).unwrap();
        let module = ir::load_verified_ir_module(&ctx, &out_path).unwrap();

        assert!(module
            .get_function("c_vm")
            .unwrap()
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_some());
        assert!(module
            .get_function("c_skip")
            .unwrap()
            .get_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate")
            .is_some());
        assert!(module
            .get_function("c_user")
            .unwrap()
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_none());
    }

    #[test]
    fn strict_mode_enforces_unsupported_vm_and_cli_exclude_wins() {
        let make_supported_eh_ir = |payload: &str| {
            format!(
                r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

declare i32 @__gxx_personality_v0(...)
declare void @may_throw()

define i32 @eh_fn(i32 %x) noinline personality ptr @__gxx_personality_v0 {{
entry:
  tail call void asm sideeffect "/* lyra.attr:{payload} */", ""()
  invoke void @may_throw() to label %ok unwind label %lpad
ok:
  %r = xor i32 %x, 305419896
  ret i32 %r
lpad:
  %lp = landingpad {{ ptr, i32 }} cleanup
  resume {{ ptr, i32 }} %lp
}}
"#
            )
        };
        let make_unsupported_eh_ir = |payload: &str| {
            format!(
                r#"
target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-windows-msvc"

declare i32 @__CxxFrameHandler3(...)
declare void @may_throw()

define i32 @unsupported_eh_fn(i32 %x) noinline personality ptr @__CxxFrameHandler3 {{
entry:
  tail call void asm sideeffect "/* lyra.attr:{payload} */", ""()
  invoke void @may_throw() to label %ok unwind label %catch.dispatch
ok:
  %r = xor i32 %x, 305419896
  ret i32 %r
catch.dispatch:
  %cs = catchswitch within none [label %catch] unwind to caller
catch:
  %cp = catchpad within %cs [ptr null, i32 64, ptr null]
  invoke void @may_throw() [ "funclet"(token %cp) ] to label %c1 unwind label %nested.cleanup
c1:
  catchret from %cp to label %caught
nested.cleanup:
  %ncl = cleanuppad within %cp []
  cleanupret from %ncl unwind to caller
caught:
  ret i32 -1
}}
"#
            )
        };

        // Clean Itanium EH is now virtualizable under strict mode.
        let out_ita = run_ir(&make_supported_eh_ir("vm,strict"), PassOptions::default())
            .expect("strict VM annotation on supported Itanium EH function must succeed");
        assert!(!out_ita.contains("lyra.attr:"));
        assert!(out_ita.contains("\"lyra.vm\""));

        // Tier 48 EH-aware non-VM passes succeed under strict annotations on EH functions,
        // while non-EH-only passes (e.g. function-clone alone) still fail closed.
        let out_eh_bal = run_ir(
            &make_supported_eh_ir("preset=balanced,strict"),
            PassOptions::default(),
        )
        .expect(
            "strict balanced annotation on EH function must succeed via Tier 48 EH-aware passes",
        );
        assert!(!out_eh_bal.contains("lyra.attr:"));
        let err_eh_clone = run_ir(
            &make_supported_eh_ir("pass=function-clone,strict"),
            PassOptions::default(),
        )
        .expect_err("strict non-EH-only annotation on EH function must still fail closed");
        assert!(
            err_eh_clone.to_string().contains("strict annotation"),
            "unexpected error: {err_eh_clone}"
        );

        // Default non-strict mode warns and leaves unsupported catchswitch EH native.
        let out = run_ir(&make_unsupported_eh_ir("vm"), PassOptions::default()).expect(
            "non-strict annotation on unsupported EH function must fail closed without error",
        );
        assert!(!out.contains("lyra.attr:"));
        assert!(!out.contains("\"lyra.vm\""));

        // Per-function `strict` fails loudly on unsupported EH.
        let err = run_ir(&make_unsupported_eh_ir("vm,strict"), PassOptions::default())
            .expect_err("strict annotation on unsupported EH function must fail the build");
        assert!(
            err.to_string().contains("strict annotation")
                && err.to_string().contains("unsupported_eh_fn"),
            "unexpected error: {err}"
        );

        // CLI `--strict-annotations` enforces strictness on non-strict annotations.
        let mut strict_cli = PassOptions::default();
        strict_cli.strict_annotations = true;
        let err = run_ir(&make_unsupported_eh_ir("vm"), strict_cli)
            .expect_err("CLI --strict-annotations must fail on skipped annotated function");
        assert!(
            err.to_string().contains("strict annotation"),
            "unexpected error: {err}"
        );

        // CLI `--exclude-function` overrides source `strict` annotation cleanly.
        let mut excluded_cli = PassOptions::default();
        excluded_cli
            .exclude_function
            .push("unsupported_eh_fn".to_owned());
        let out_excl = run_ir(&make_unsupported_eh_ir("vm,strict"), excluded_cli)
            .expect("CLI --exclude-function must override source strict annotation");
        assert!(!out_excl.contains("lyra.attr:"));
    }

    #[test]
    fn stacked_mba_upgrade_and_invalid_annotation_rejection() {
        let ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i32 @upgraded(i32 %a, i32 %b) noinline {
entry:
  tail call void asm sideeffect "/* lyra.attr:pass=mba-nonlinear */", ""()
  tail call void asm sideeffect "/* lyra.attr:pass=control-flow-flatten,pass=flatten-keyed,pass=flatten-distributed */", ""()
  %c = icmp sgt i32 %a, %b
  br i1 %c, label %t, label %f
t:
  %x = add i32 %a, %b
  %y = xor i32 %x, 305419896
  br label %m
f:
  %u = sub i32 %b, %a
  %v = xor i32 %u, 19088743
  br label %m
m:
  %r = phi i32 [ %y, %t ], [ %v, %f ]
  ret i32 %r
}
"#;
        // Base preset balanced has mba-advanced; annotation upgrades cleanly to mba-nonlinear + flatten.
        let mut passes = PassOptions::default();
        passes.preset = Some(Preset::Balanced);
        let out = run_ir(ir, passes)
            .expect("stacked mba-nonlinear + flatten on balanced preset must succeed");
        assert!(!out.contains("lyra.attr:"));

        // Conflict: no_obfuscate + vm must be rejected before transformation.
        let bad_conflict = r#"
define i32 @bad(i32 %x) noinline {
entry:
  tail call void asm sideeffect "/* lyra.attr:no_obfuscate */", ""()
  tail call void asm sideeffect "/* lyra.attr:vm */", ""()
  ret i32 %x
}
"#;
        let err = run_ir(bad_conflict, PassOptions::default())
            .expect_err("no_obfuscate + vm conflict must fail");
        assert!(
            err.to_string().contains("no_obfuscate"),
            "unexpected: {err}"
        );

        // Disallowed per-function pass: import-obfuscate.
        let bad_import = r#"
define i32 @bad_imp(i32 %x) noinline {
entry:
  tail call void asm sideeffect "/* lyra.attr:pass=import-obfuscate */", ""()
  ret i32 %x
}
"#;
        let err = run_ir(bad_import, PassOptions::default())
            .expect_err("import-obfuscate per-function must fail");
        assert!(
            err.to_string().contains("import-obfuscate"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn forced_vm_scales_above_default_four_up_to_six_annotated_functions() {
        let mut ir = String::from(
            r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"
"#,
        );
        for i in 0..6 {
            ir.push_str(&format!(
                r#"
define i32 @forced_{i}(i32 %x) noinline {{
entry:
  tail call void asm sideeffect "/* lyra.attr:vm,strict */", ""()
  %a = xor i32 %x, {}
  ret i32 %a
}}
"#,
                305419896 + i * 17
            ));
        }
        let out = run_ir(&ir, PassOptions::default())
            .expect("6 strict #[lyra::vm] functions should all virtualize without explicit --vm-max-functions");
        let ctx = Context::create();
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let out_path = dir.path().join("six.ll");
        fs::write(&out_path, &out).unwrap();
        let module = ir::load_verified_ir_module(&ctx, &out_path).unwrap();
        for i in 0..6 {
            let f = module.get_function(&format!("forced_{i}")).unwrap();
            assert!(
                f.get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "forced_{i} must be virtualized"
            );
        }
    }

    #[test]
    fn non_vm_strict_annotation_layered_on_balanced_vm_does_not_fail_on_ambient_vm_skip() {
        let ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

@.str = private unnamed_addr constant [25 x i8] c"LYRA_STRICT_STACK_SECRET\00", align 1

declare i32 @strcmp(ptr nocapture readonly, ptr nocapture readonly) nounwind

define i32 @check_secret(ptr %p) noinline {
entry:
  tail call void asm sideeffect "/* lyra.attr:pass=string-enc,pass=string-stack,strict */", ""()
  %c = call i32 @strcmp(ptr %p, ptr @.str)
  ret i32 %c
}

define i32 @tiny_mba(i32 %x, i32 %y) noinline {
entry:
  tail call void asm sideeffect "/* lyra.attr:pass=mba-nonlinear,strict */", ""()
  %a = add i32 %x, %y
  ret i32 %a
}
"#;
        let mut opts = PassOptions::default();
        opts.preset = Some(Preset::BalancedVm);
        opts.strict_annotations = true;
        let out = run_ir(ir, opts)
            .expect("strict non-VM annotations must not fail when ambient balanced-vm skips VM");
        assert!(
            !out.contains("LYRA_STRICT_STACK_SECRET"),
            "plaintext secret must be stack-encrypted:\n{out}"
        );
        assert!(
            out.contains("store volatile i8 0"),
            "expected volatile stack wipe from string-stack:\n{out}"
        );
        let ctx = Context::create();
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let out_path = dir.path().join("layered.ll");
        fs::write(&out_path, &out).unwrap();
        let module = ir::load_verified_ir_module(&ctx, &out_path).unwrap();
        let tiny = module.get_function("tiny_mba").unwrap();
        assert!(
            tiny.get_string_attribute(AttributeLoc::Function, "lyra.vm")
                .is_none(),
            "2-instruction tiny_mba should be skipped by ambient auto-VM without failing strict mba=nonlinear"
        );
    }

    #[test]
    fn tier74_annotated_constant_blind_promotes_small_and_narrow_literals_and_strips_marker() {
        let ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i32 @annotated_small(i32 noundef %qty, i16 noundef %code) noinline nounwind {
entry:
  tail call void asm sideeffect "/* lyra.attr:pass=constant-blind */", ""()
  %m0 = and i32 %qty, 2147483647
  %m1 = xor i32 %m0, 65536
  %m2 = xor i32 %m1, 131072
  %m3 = xor i32 %m2, 262144
  %m4 = xor i32 %m3, 524288
  %m5 = xor i32 %m4, 1048576
  %m6 = xor i32 %m5, 2097152
  %m7 = xor i32 %m6, 4194304
  %c1 = icmp ult i32 %qty, 9
  %c2 = icmp eq i16 %code, 400
  %c3 = icmp eq i16 %code, 401
  %z1 = zext i1 %c1 to i32
  %z2 = zext i1 %c2 to i32
  %z3 = zext i1 %c3 to i32
  %s1 = add i32 %m7, %z1
  %s2 = add i32 %s1, %z2
  %s3 = add i32 %s2, %z3
  ret i32 %s3
}
"#;
        let out = run_ir(ir, PassOptions::default()).unwrap();
        assert!(
            !out.contains("lyra.cb.annotated"),
            "temporary marker leaked:\n{out}"
        );
        assert!(
            !out.contains("lyra.attr:"),
            "source annotation leaked:\n{out}"
        );
        for lit in ["i32 %qty, 9", "i16 %code, 400", "i16 %code, 401"] {
            assert!(
                !out.contains(lit),
                "annotated small/narrow literal `{lit}` left plaintext:\n{out}"
            );
        }
    }

    #[test]
    fn upgrade2_vm_hardened_annotation_retains_max_nonlinear_passes() {
        let base = PassOptions::from_preset_for_layer(Preset::MaxNonlinear).unwrap();
        assert!(base.arg_encode);
        assert!(base.arg_pack);
        assert!(base.function_merge);
        assert!(base.indirect_call);
        assert!(base.indirect_branch);
        assert!(base.control_flow_flatten);
        assert!(base.mba_nonlinear);

        let ann = FunctionAnnotation {
            fn_ref: std::ptr::null_mut(),
            name: "f".to_owned(),
            raw_specs: vec!["vm=hardened".to_owned()],
            no_obfuscate: false,
            forced_vm: true,
            strict: false,
            replace_base_preset: None,
            upgrade_preset: Some(Preset::VmHardened),
            clear_vm_skip_loops: true,
            added_passes: Vec::new(),
            vm_max_functions: None,
        };
        let eff = ann.resolve_pass_options(&base).unwrap();
        // Must retain every max-nonlinear pass rather than downgrading to vm-hardened!
        assert!(eff.virtualize);
        assert!(eff.vm_opaque_dispatch);
        assert!(eff.vm_threaded_dispatch);
        assert!(eff.arg_encode, "vm(hardened) must NOT strip --arg-encode");
        assert!(eff.arg_pack, "vm(hardened) must NOT strip --arg-pack");
        assert!(
            eff.function_merge,
            "vm(hardened) must NOT strip --function-merge"
        );
        assert!(
            eff.indirect_call,
            "vm(hardened) must NOT strip --indirect-call"
        );
        assert!(
            eff.indirect_branch,
            "vm(hardened) must NOT strip --indirect-branch"
        );
        assert!(
            eff.control_flow_flatten,
            "vm(hardened) must NOT strip --control-flow-flatten"
        );
        assert!(
            eff.mba_nonlinear,
            "vm(hardened) must NOT downgrade --mba-nonlinear to --mba-advanced"
        );
        assert!(!eff.mba_advanced, "mba_nonlinear must remain exclusive");

        // Explicit `preset=balanced` MUST still retain full replacement semantics.
        let explicit_ann = FunctionAnnotation {
            fn_ref: std::ptr::null_mut(),
            name: "g".to_owned(),
            raw_specs: vec!["preset=balanced".to_owned()],
            no_obfuscate: false,
            forced_vm: false,
            strict: false,
            replace_base_preset: Some(Preset::Balanced),
            upgrade_preset: None,
            clear_vm_skip_loops: false,
            added_passes: Vec::new(),
            vm_max_functions: None,
        };
        let replaced = explicit_ann.resolve_pass_options(&base).unwrap();
        assert!(!replaced.virtualize);
        assert!(!replaced.mba_nonlinear);
        assert!(replaced.mba_advanced);
    }
}
