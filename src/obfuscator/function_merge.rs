// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Bounded selective merging of compatible local (private/internal),
//! non-address-taken functions behind a seeded `switch i32` dispatcher.
//!
//! Only functions with identical calling conventions and supported scalar/AS0
//! pointer signatures (`i32`, `i64`, `float`, `double`, AS0 `ptr`, `void`
//! return, `<= 6` parameters, no ABI-modifying parameter/return attributes)
//! qualify. Startup/shutdown dependencies, `lyra.no_merge`, cloned functions,
//! VM/runtime bodies, COMDAT/external callers, and policy-excluded callers stay
//! untouched. Static entry allocas are hoisted to the merged entry block.
//! Merged dispatchers are marked `noinline` and `"lyra.merge"` so repeated
//! runs skip them while later CFG/MBA/constant passes can transform them and
//! blind selector tags at call sites.

use anyhow::{ensure, Result};
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::AsValueRef;
use llvm_sys::prelude::{LLVMModuleRef, LLVMValueRef};
use rand::RngExt;

use super::coverage::{self, Counts};
use super::{seed, util};

const REASONS: [&str; 10] = [
    "function_exclusion",
    "nonlocal_linkage",
    "startup_excluded",
    "unsafe_function",
    "unsupported_signature",
    "instruction_budget",
    "unsupported_use",
    "no_calls",
    "no_compatible_peer",
    "module_budget",
];

#[repr(C)]
#[derive(Default, Debug)]
struct MergeStats {
    considered: u64,
    eligible: u64,
    groups_created: u64,
    functions_merged: u64,
    calls_rewritten: u64,
    instructions_added: u64,
    heterogeneous_groups_created: u64,
    heterogeneous_functions_merged: u64,
    skipped: [u64; REASONS.len()],
}

unsafe extern "C" {
    fn lyra_merge_functions(
        module: LLVMModuleRef,
        seed: u64,
        excluded_ptr: *const LLVMValueRef,
        excluded_len: u64,
        enable_heterogeneous: u32,
        stats: *mut MergeStats,
    ) -> i32;
}

#[allow(dead_code)]
pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    apply_with_options(context, module, false)
}

pub fn apply_with_options<'ctx>(
    _context: &'ctx Context,
    module: &mut Module<'ctx>,
    heterogeneous: bool,
) -> Result<()> {
    tracing::debug!(
        target: "lyra::pass",
        pass = "function-merge",
        heterogeneous = heterogeneous,
        "applying pass"
    );
    let mut rng = seed::for_pass(
        if heterogeneous {
            "function_merge_heterogeneous"
        } else {
            "function_merge"
        },
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
    let result = transform_with_options(module, &mut rng, counts.as_mut(), heterogeneous);
    if let Some(counts) = counts.as_mut() {
        let extra = match &result {
            Ok(stats) => format!(
                "\"complete\":true,\"heterogeneous\":{},\"groups_created\":{},\"functions_merged\":{},\"heterogeneous_groups_created\":{},\"heterogeneous_functions_merged\":{},\"calls_rewritten\":{},\"instructions_added\":{},",
                heterogeneous,
                stats.groups_created,
                stats.functions_merged,
                stats.heterogeneous_groups_created,
                stats.heterogeneous_functions_merged,
                stats.calls_rewritten,
                stats.instructions_added,
            ),
            Err(_) => "\"complete\":false,".to_owned(),
        };
        counts.emit(
            "function-merge",
            "original_functions",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    let stats = result?;
    tracing::info!(
        target: "lyra::pass",
        heterogeneous = stats.heterogeneous_functions_merged,
        groups = stats.groups_created,
        calls = stats.calls_rewritten,
        "function-merge: merged {} function(s)",
        stats.functions_merged
    );
    Ok(())
}

#[cfg(test)]
fn transform(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
) -> Result<MergeStats> {
    transform_with_options(module, rng, counts, false)
}

fn transform_with_options(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
    heterogeneous: bool,
) -> Result<MergeStats> {
    let before_names: Vec<String> = if counts.is_some() {
        module
            .get_functions()
            .filter(|f| f.count_basic_blocks() != 0)
            .map(|f| f.get_name().to_string_lossy().into_owned())
            .collect()
    } else {
        Vec::new()
    };
    let excluded: Vec<LLVMValueRef> = module
        .get_functions()
        .filter(|function| {
            if function.count_basic_blocks() == 0 {
                return false;
            }
            // Upgrade 2C: allow thin shared-engine VM entry stubs (`lyra.vm.entry_stub`)
            // into multi-entry function merging while keeping standalone `lyra.vm`
            // interpreter bodies excluded.
            if function
                .get_string_attribute(
                    inkwell::attributes::AttributeLoc::Function,
                    "lyra.vm.entry_stub",
                )
                .is_some()
                && function
                    .get_string_attribute(
                        inkwell::attributes::AttributeLoc::Function,
                        "lyra.no_obfuscate",
                    )
                    .is_none()
            {
                return false;
            }
            util::should_skip_function_allowing_eh(function)
        })
        .map(|function| function.as_value_ref())
        .collect();
    let mut stats = MergeStats::default();
    let seed_value: u64 = rng.random();
    let status = unsafe {
        lyra_merge_functions(
            module.as_mut_ptr(),
            seed_value,
            if excluded.is_empty() {
                std::ptr::null()
            } else {
                excluded.as_ptr()
            },
            excluded.len() as u64,
            u32::from(heterogeneous),
            &mut stats as *mut MergeStats,
        )
    };
    if let Some(counts) = counts.as_deref_mut() {
        counts.considered += stats.considered as usize;
        counts.eligible += stats.eligible as usize;
        counts.transformed += stats.functions_merged as usize;
        if stats.functions_merged > 0 {
            let after_names: std::collections::HashSet<String> = module
                .get_functions()
                .filter(|f| f.count_basic_blocks() != 0)
                .map(|f| f.get_name().to_string_lossy().into_owned())
                .collect();
            for name in &before_names {
                if !after_names.contains(name) {
                    counts.record_function(name);
                }
            }
        }
        for (reason, count) in REASONS.iter().zip(stats.skipped) {
            counts.skip(reason, count as usize);
        }
        if status < 0 {
            counts.skip(
                "transformation_error",
                counts
                    .considered
                    .saturating_sub(counts.transformed + counts.skipped),
            );
        }
    }
    ensure!(
        status >= 0,
        "selective function merge failed invariant check"
    );
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("function-merge verification failed: {error}"))?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obfuscator::{
        constant_blinding, control_flow_flatten, indirect_branch, indirect_call, nonlinear_mba,
    };
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let buffer = MemoryBuffer::create_from_memory_range_copy(&bytes[..bytes.len() - 1], "test");
        context.create_module_from_ir(buffer).unwrap()
    }

    #[test]
    fn merges_compatible_private_helpers_including_recursion_and_allocas() {
        let ir = "\
            define internal i64 @helper_a(i64 noundef %x, i64 noundef %y) nounwind {\n\
            entry:\n\
              %slot = alloca i64, align 8\n\
              %s = add i64 %x, %y\n\
              store i64 %s, ptr %slot, align 8\n\
              %v = load i64, ptr %slot, align 8\n\
              %r = xor i64 %v, 19\n\
              ret i64 %r\n\
            }\n\
            define internal i64 @helper_b(i64 noundef %x, i64 noundef %y) nounwind {\n\
            entry:\n\
              %done = icmp eq i64 %y, 0\n\
              br i1 %done, label %base, label %step\n\
            base:\n\
              ret i64 %x\n\
            step:\n\
              %nx = add i64 %x, 3\n\
              %ny = sub i64 %y, 1\n\
              %rec = call i64 @helper_c(i64 %nx, i64 %ny)\n\
              ret i64 %rec\n\
            }\n\
            define internal i64 @helper_c(i64 noundef %x, i64 noundef %y) nounwind {\n\
            entry:\n\
              %done = icmp eq i64 %y, 0\n\
              br i1 %done, label %base, label %step\n\
            base:\n\
              %out = xor i64 %x, 7\n\
              ret i64 %out\n\
            step:\n\
              %nx = add i64 %x, 5\n\
              %ny = sub i64 %y, 1\n\
              %rec = call i64 @helper_b(i64 %nx, i64 %ny)\n\
              ret i64 %rec\n\
            }\n\
            define i64 @driver(i64 noundef %x, i64 noundef %y) {\n\
            entry:\n\
              %a = call i64 @helper_a(i64 %x, i64 %y)\n\
              %b = call i64 @helper_b(i64 %a, i64 4)\n\
              %c = call i64 @helper_c(i64 %b, i64 3)\n\
              ret i64 %c\n\
            }\n";

        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let mut counts = Counts::default();
        let stats = transform(
            &mut module,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(stats.groups_created, 1);
        assert_eq!(stats.functions_merged, 3);
        assert_eq!(stats.calls_rewritten, 5);
        assert_eq!(counts.transformed, 3);
        let printed = module.print_to_string().to_string();
        assert!(!printed.contains("define internal i64 @helper_a"));
        assert!(!printed.contains("define internal i64 @helper_b"));
        assert!(!printed.contains("define internal i64 @helper_c"));
        assert!(printed.contains("@lyra.merged.0"));
        assert!(printed.contains("\"lyra.merge\""));
        // Verify repeated run is a clean no-op (lyra.merge skips).
        let repeat = transform(&mut module, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(repeat.groups_created, 0);
        assert_eq!(repeat.functions_merged, 0);

        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = engine
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("driver")
                .unwrap();
            let sim_b = |mut x: u64, mut y: u64| {
                let mut turn_b = true;
                while y != 0 {
                    x = x.wrapping_add(if turn_b { 3 } else { 5 });
                    y -= 1;
                    turn_b = !turn_b;
                }
                if turn_b {
                    x
                } else {
                    x ^ 7
                }
            };
            let sim_c = |mut x: u64, mut y: u64| {
                let mut turn_b = false;
                while y != 0 {
                    x = x.wrapping_add(if turn_b { 3 } else { 5 });
                    y -= 1;
                    turn_b = !turn_b;
                }
                if turn_b {
                    x
                } else {
                    x ^ 7
                }
            };
            for (x, y) in [
                (0u64, 0u64),
                (11, 29),
                (u64::MAX, 1),
                (0x12345678, 0x9abcdef0),
            ] {
                let a = x.wrapping_add(y) ^ 19;
                let b = sim_b(a, 4);
                let c = sim_c(b, 3);
                assert_eq!(f.call(x, y), c);
            }
        }
    }

    #[test]
    fn negative_controls_and_protected_callers_stay_untouched() {
        let ir = "\
            @fn_table = internal constant [1 x ptr] [ptr @addr_taken]\n\
            @llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @ctor, ptr null }]\n\
            define internal void @ctor() {\n\
              %v = call i64 @startup_helper(i64 1, i64 2)\n\
              ret void\n\
            }\n\
            define internal i64 @startup_helper(i64 %x, i64 %y) {\n\
              %r = add i64 %x, %y\n\
              ret i64 %r\n\
            }\n\
            define internal i64 @addr_taken(i64 %x, i64 %y) {\n\
              %r = sub i64 %x, %y\n\
              ret i64 %r\n\
            }\n\
            define internal i64 @no_merge_fn(i64 %x, i64 %y) #0 {\n\
              %r = xor i64 %x, %y\n\
              ret i64 %r\n\
            }\n\
            define internal i64 @called_by_protected(i64 %x, i64 %y) {\n\
              %r = mul i64 %x, %y\n\
              ret i64 %r\n\
            }\n\
            define internal i64 @singleton_sig(i64 %x) {\n\
              %r = add i64 %x, 1\n\
              ret i64 %r\n\
            }\n\
            define i64 @protected_caller(i64 %x, i64 %y) #1 {\n\
              %r = call i64 @called_by_protected(i64 %x, i64 %y)\n\
              ret i64 %r\n\
            }\n\
            define i64 @driver(i64 %x, i64 %y) {\n\
              %a = call i64 @addr_taken(i64 %x, i64 %y)\n\
              %b = call i64 @no_merge_fn(i64 %a, i64 %y)\n\
              %c = call i64 @singleton_sig(i64 %b)\n\
              ret i64 %c\n\
            }\n\
            attributes #0 = { \"lyra.no_merge\" }\n\
            attributes #1 = { \"lyra.no_obfuscate\" }\n";

        let context = Context::create();
        let mut module = parse(&context, ir);
        let before = module.print_to_string();
        let mut counts = Counts::default();
        let stats = transform(
            &mut module,
            &mut StdRng::seed_from_u64(0),
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(stats.groups_created, 0);
        assert_eq!(stats.functions_merged, 0);
        assert_eq!(module.print_to_string(), before);
        assert!(
            counts
                .skip_reasons
                .get("startup_excluded")
                .copied()
                .unwrap_or(0)
                >= 2
        );
        assert!(
            counts
                .skip_reasons
                .get("unsupported_use")
                .copied()
                .unwrap_or(0)
                >= 2
        );
        assert_eq!(counts.skip_reasons.get("no_compatible_peer"), Some(&1));
    }

    #[test]
    fn merges_functions_with_debug_metadata_cleanly() {
        let ir = "\
            define internal i32 @dbg_a(i32 %x) !dbg !5 {\n\
              %r = add i32 %x, 11, !dbg !8\n\
              ret i32 %r, !dbg !8\n\
            }\n\
            define internal i32 @dbg_b(i32 %x) !dbg !9 {\n\
              %r = xor i32 %x, 23, !dbg !10\n\
              ret i32 %r, !dbg !10\n\
            }\n\
            define i32 @caller(i32 %x) !dbg !11 {\n\
              %a = call i32 @dbg_a(i32 %x), !dbg !12\n\
              %b = call i32 @dbg_b(i32 %a), !dbg !12\n\
              ret i32 %b, !dbg !12\n\
            }\n\
            !llvm.dbg.cu = !{!0}\n\
            !llvm.module.flags = !{!3, !4}\n\
            !0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)\n\
            !1 = !DIFile(filename: \"t.c\", directory: \"/tmp\")\n\
            !2 = !{}\n\
            !3 = !{i32 2, !\"Debug Info Version\", i32 3}\n\
            !4 = !{i32 2, !\"Dwarf Version\", i32 4}\n\
            !5 = distinct !DISubprogram(name: \"dbg_a\", scope: !1, file: !1, line: 1, type: !6, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0, retainedNodes: !2)\n\
            !6 = !DISubroutineType(types: !2)\n\
            !8 = !DILocation(line: 2, column: 3, scope: !5)\n\
            !9 = distinct !DISubprogram(name: \"dbg_b\", scope: !1, file: !1, line: 5, type: !6, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0, retainedNodes: !2)\n\
            !10 = !DILocation(line: 6, column: 3, scope: !9)\n\
            !11 = distinct !DISubprogram(name: \"caller\", scope: !1, file: !1, line: 9, type: !6, spFlags: DISPFlagDefinition, unit: !0, retainedNodes: !2)\n\
            !12 = !DILocation(line: 10, column: 3, scope: !11)\n";

        let context = Context::create();
        let mut module = parse(&context, ir);
        let stats = transform(&mut module, &mut StdRng::seed_from_u64(1), None).unwrap();
        assert_eq!(stats.groups_created, 1);
        assert_eq!(stats.functions_merged, 2);
        module.verify().unwrap();
    }

    #[test]
    fn seed_determinism_and_full_pipeline_composition() {
        let ir = "\
            define internal i64 @m1(i64 noundef %x, i64 noundef %y) nounwind {\n\
              %a = add i64 %x, %y\n\
              %b = xor i64 %a, 13\n\
              ret i64 %b\n\
            }\n\
            define internal i64 @m2(i64 noundef %x, i64 noundef %y) nounwind {\n\
              %a = sub i64 %x, %y\n\
              %b = or i64 %a, 5\n\
              ret i64 %b\n\
            }\n\
            define i64 @entry_fn(i64 noundef %x, i64 noundef %y) {\n\
              %a = call i64 @m1(i64 %x, i64 %y)\n\
              %b = call i64 @m2(i64 %a, i64 %y)\n\
              ret i64 %b\n\
            }\n";

        let run_ir = |seed| {
            let context = Context::create();
            let mut module = parse(&context, ir);
            transform(&mut module, &mut StdRng::seed_from_u64(seed), None).unwrap();
            module.print_to_string().to_string()
        };
        assert_eq!(run_ir(42), run_ir(42));
        assert_ne!(run_ir(42), run_ir(43));

        // Compose function-merge -> flatten -> indirect-branch -> indirect-call -> nonlinear-mba -> constant-blind.
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let stats = transform(&mut module, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(stats.groups_created, 1);
        control_flow_flatten::apply(&context, &mut module).unwrap();
        indirect_branch::apply(&context, &mut module).unwrap();
        indirect_call::apply(&context, &mut module).unwrap();
        nonlinear_mba::apply(&context, &mut module).unwrap();
        constant_blinding::apply(&context, &mut module).unwrap();
        module.verify().unwrap();
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = engine
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("entry_fn")
                .unwrap();
            for (x, y) in [
                (0u64, 0u64),
                (7, 19),
                (u64::MAX, 3),
                (0x123456789abcdef1, 0xfedcba9876543210),
            ] {
                let a = x.wrapping_add(y) ^ 13;
                let b = a.wrapping_sub(y) | 5;
                assert_eq!(f.call(x, y), b);
            }
        }
    }

    #[test]
    fn heterogeneous_merge_combines_distinct_param_lists_and_void_return_peers() {
        let ir = r#"
            define internal i32 @het_a(i32 %x, ptr %p) {
            entry:
                %old = load i32, ptr %p
                %sum = add i32 %old, %x
                store i32 %sum, ptr %p
                ret i32 %sum
            }
            define internal i32 @het_b(i64 %k, i32 %a, i32 %b) {
            entry:
                %lo = trunc i64 %k to i32
                %mix = xor i32 %lo, %a
                %out = add i32 %mix, %b
                ret i32 %out
            }
            define internal void @het_void(ptr %dst, double %scale) {
            entry:
                %v = fptosi double %scale to i32
                %cur = load i32, ptr %dst
                %next = add i32 %cur, %v
                store i32 %next, ptr %dst
                ret void
            }
            define internal i64 @het_pair_u64(i64 %x) {
            entry:
                %r = xor i64 %x, 305419896
                %o = add i64 %r, 7
                ret i64 %o
            }
            define i64 @driver(i32 %a, i32 %b, i64 %k, double %d) {
            entry:
                %slot = alloca i32, align 4
                store i32 10, ptr %slot
                %r1 = call i32 @het_a(i32 %a, ptr %slot)
                %r2 = call i32 @het_b(i64 %k, i32 %r1, i32 %b)
                call void @het_void(ptr %slot, double %d)
                %final = load i32, ptr %slot
                %mix = add i32 %r2, %final
                %z = zext i32 %mix to i64
                %r3 = call i64 @het_pair_u64(i64 %z)
                ret i64 %r3
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        // Homogeneous mode cannot merge any of these 4 distinct signatures.
        let mut homo = parse(&context, ir);
        let homo_stats =
            transform_with_options(&mut homo, &mut StdRng::seed_from_u64(42), None, false).unwrap();
        assert_eq!(homo_stats.groups_created, 0);

        for seed in [0u64, 1, 42] {
            let mut obf = parse(&context, ir);
            let stats =
                transform_with_options(&mut obf, &mut StdRng::seed_from_u64(seed), None, true)
                    .unwrap();
            assert_eq!(stats.heterogeneous_groups_created, 2);
            assert_eq!(stats.heterogeneous_functions_merged, 4);
            assert_eq!(stats.functions_merged, 4);
            assert!(obf.get_function("het_a").is_none());
            assert!(obf.get_function("het_b").is_none());
            assert!(obf.get_function("het_void").is_none());
            assert!(obf.get_function("het_pair_u64").is_none());
            obf.verify().unwrap();
            let obf_eng = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(i32, i32, i64, f64) -> i64;
                let p = plain_eng.get_function::<FnTy>("driver").unwrap();
                let o = obf_eng.get_function::<FnTy>("driver").unwrap();
                for (a, b, k, d) in [(0, 0, 0, 0.0), (5, 9, 0x12345, 3.0), (-7, 42, -99, 11.5)] {
                    assert_eq!(o.call(a, b, k, d), p.call(a, b, k, d));
                }
            }
        }
    }

    #[test]
    fn merges_itanium_eh_peers_with_invoke_callers_and_rejects_msvc_funclet_eh() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        let ita_ir = r#"
            declare i32 @__gxx_personality_v0(...)
            declare i32 @ext_step(i32)

            define internal i32 @eh_peer_a(i32 %x) personality ptr @__gxx_personality_v0 {
            entry:
              %r = invoke i32 @ext_step(i32 %x)
                      to label %ok unwind label %lp
            ok:
              %out = add i32 %r, 11
              ret i32 %out
            lp:
              %ex = landingpad { ptr, i32 } cleanup
              resume { ptr, i32 } %ex
            }

            define internal i32 @eh_peer_b(i32 %x) personality ptr @__gxx_personality_v0 {
            entry:
              %r = invoke i32 @ext_step(i32 %x)
                      to label %ok unwind label %lp
            ok:
              %out = xor i32 %r, 77
              ret i32 %out
            lp:
              %ex = landingpad { ptr, i32 } cleanup
              resume { ptr, i32 } %ex
            }

            define i32 @caller(i32 %x) personality ptr @__gxx_personality_v0 {
            entry:
              %a = invoke i32 @eh_peer_a(i32 %x)
                      to label %next unwind label %lp
            next:
              %b = call i32 @eh_peer_b(i32 %a)
              ret i32 %b
            lp:
              %ex = landingpad { ptr, i32 } cleanup
              resume { ptr, i32 } %ex
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ita_ir);
        let stats = transform_with_options(&mut module, &mut StdRng::seed_from_u64(42), None, true)
            .unwrap();
        assert_eq!(stats.groups_created, 1);
        assert_eq!(stats.functions_merged, 2);
        assert_eq!(stats.calls_rewritten, 2);
        assert!(module.get_function("eh_peer_a").is_none());
        assert!(module.get_function("eh_peer_b").is_none());
        module.verify().unwrap();
        let text = module.print_to_string().to_string();
        assert!(text.contains("lyra.merged.0"), "{text}");
        assert!(
            text.contains("personality ptr @__gxx_personality_v0"),
            "{text}"
        );
        assert!(text.contains("invoke i32 @lyra.merged.0("), "{text}");

        util::init_llvm_test_targets();
        for triple_str in ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"] {
            let triple = TargetTriple::create(triple_str);
            let tm = Target::from_triple(&triple)
                .unwrap()
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            module.set_triple(&triple);
            module.set_data_layout(&tm.get_target_data().get_data_layout());
            assert!(
                tm.write_to_memory_buffer(&module, FileType::Object)
                    .unwrap()
                    .as_slice()
                    .len()
                    > 64
            );
        }

        // Tier 83: Windows MSVC funclet EH peers (`@__CxxFrameHandler3` with
        // `invoke` + `cleanuppad`/`catchswitch`/`catchpad`/`catchret` + entry
        // static allocas + funclet-bundled calls inside a caller's cleanuppad)
        // merge cleanly and lower to both x86_64 and aarch64 Windows MSVC COFF.
        let msvc_ir = r#"
            declare i32 @__CxxFrameHandler3(...)
            declare i32 @ext_step(i32)
            declare void @ext_dtor(ptr)

            define internal i32 @win_a(i32 %x) personality ptr @__CxxFrameHandler3 {
            entry:
              %slot = alloca i32, align 4
              store i32 %x, ptr %slot, align 4
              %r = invoke i32 @ext_step(i32 %x)
                      to label %ok unwind label %cp
            ok:
              %v = load i32, ptr %slot, align 4
              %out = add i32 %r, %v
              ret i32 %out
            cp:
              %pad = cleanuppad within none []
              call void @ext_dtor(ptr %slot) [ "funclet"(token %pad) ]
              cleanupret from %pad unwind to caller
            }

            define internal i32 @win_b(i32 %x) personality ptr @__CxxFrameHandler3 {
            entry:
              %r = invoke i32 @ext_step(i32 %x)
                      to label %ok unwind label %cs
            ok:
              %out = add i32 %r, 9
              ret i32 %out
            cs:
              %sw = catchswitch within none [label %handler] unwind to caller
            handler:
              %cpad = catchpad within %sw [ptr null, i32 64, ptr null]
              catchret from %cpad to label %caught
            caught:
              ret i32 -1
            }

            define i32 @win_caller(i32 %x) personality ptr @__CxxFrameHandler3 {
            entry:
              %a = invoke i32 @win_a(i32 %x)
                      to label %next unwind label %caller_cp
            next:
              %b = call i32 @win_b(i32 %a)
              ret i32 %b
            caller_cp:
              %cp = cleanuppad within none []
              %ignored = call i32 @win_b(i32 %x) [ "funclet"(token %cp) ]
              cleanupret from %cp unwind to caller
            }
        "#;
        super::super::util::init_llvm_test_targets();
        for (triple_str, cpu, dl) in [
            (
                "x86_64-pc-windows-msvc",
                "x86-64",
                "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
            ),
            (
                "aarch64-pc-windows-msvc",
                "generic",
                "e-m:w-p:64:64-i32:32-i64:64-i128:128-n32:64-S128-Fn32",
            ),
        ] {
            let mut mmod = parse(&context, msvc_ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            mmod.set_triple(&triple);
            mmod.set_data_layout(&inkwell::targets::TargetData::create(dl).get_data_layout());
            let mstats =
                transform_with_options(&mut mmod, &mut StdRng::seed_from_u64(42), None, true)
                    .unwrap();
            assert_eq!(mstats.groups_created, 1);
            assert_eq!(mstats.functions_merged, 2);
            assert_eq!(mstats.calls_rewritten, 3);
            assert!(mmod.get_function("win_a").is_none());
            assert!(mmod.get_function("win_b").is_none());
            let mtext = mmod.print_to_string().to_string();
            assert!(
                mtext.contains("\"funclet\"(token %cp)"),
                "caller funclet operand bundle must survive merge:\n{mtext}"
            );
            mmod.verify().unwrap();
            let target = inkwell::targets::Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    cpu,
                    "",
                    OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::PIC,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            let obj = tm
                .write_to_memory_buffer(&mmod, inkwell::targets::FileType::Object)
                .unwrap();
            assert!(!obj.as_slice().is_empty());
        }

        // Unknown personalities and non-funclet operand bundles must stay fail-closed.
        let bad_bundle_ir = r#"
            declare i32 @__unknown_pers(...)
            define internal i32 @bad_a(i32 %x) personality ptr @__unknown_pers {
            entry:
              %r = add i32 %x, 1
              ret i32 %r
            }
            define internal i32 @bad_b(i32 %x) personality ptr @__unknown_pers {
            entry:
              %r = add i32 %x, 2
              ret i32 %r
            }
            define i32 @bad_caller(i32 %x) {
            entry:
              %a = call i32 @bad_a(i32 %x)
              %b = call i32 @bad_b(i32 %a) [ "deopt"(i32 0) ]
              ret i32 %b
            }
        "#;
        let mut bmod = parse(&context, bad_bundle_ir);
        let bstats =
            transform_with_options(&mut bmod, &mut StdRng::seed_from_u64(42), None, true).unwrap();
        assert_eq!(bstats.groups_created, 0);
        assert!(bmod.get_function("bad_a").is_some());
        assert!(bmod.get_function("bad_b").is_some());

        // Tier 75: unused Windows MSVC `@__CxxFrameHandler3` personality (zero
        // funclets, zero invokes — common on Rust MSVC crates) merges cleanly
        // and lowers to both x86_64 and aarch64 Windows MSVC COFF.
        let msvc_unused_ir = r#"
            declare i32 @__CxxFrameHandler3(...)

            define internal i32 @win_unused_a(i32 %x) personality ptr @__CxxFrameHandler3 {
            entry:
              %t = mul i32 %x, 3
              %out = add i32 %t, 5
              ret i32 %out
            }

            define internal i32 @win_unused_b(i32 %x) personality ptr @__CxxFrameHandler3 {
            entry:
              %t = xor i32 %x, 19
              %out = add i32 %t, 9
              ret i32 %out
            }

            define i32 @win_unused_caller(i32 %x) personality ptr @__CxxFrameHandler3 {
            entry:
              %a = call i32 @win_unused_a(i32 %x)
              %b = call i32 @win_unused_b(i32 %a)
              ret i32 %b
            }
        "#;
        super::super::util::init_llvm_test_targets();
        for (triple_str, cpu, dl) in [
            (
                "x86_64-pc-windows-msvc",
                "x86-64",
                "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
            ),
            (
                "aarch64-pc-windows-msvc",
                "generic",
                "e-m:w-p:64:64-i32:32-i64:64-i128:128-n32:64-S128-Fn32",
            ),
        ] {
            let mut umod = parse(&context, msvc_unused_ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            umod.set_triple(&triple);
            let tm = inkwell::targets::Target::from_triple(&triple)
                .unwrap()
                .create_target_machine(
                    &triple,
                    cpu,
                    "",
                    OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::Default,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            umod.set_data_layout(&inkwell::targets::TargetData::create(dl).get_data_layout());
            let ustats =
                transform_with_options(&mut umod, &mut StdRng::seed_from_u64(42), None, true)
                    .unwrap();
            assert_eq!(ustats.groups_created, 1);
            assert_eq!(ustats.functions_merged, 2);
            umod.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&umod, inkwell::targets::FileType::Object)
                .unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn upgrade2_function_merge_merges_vm_entry_stubs_while_skipping_standalone_vm_bodies() {
        let context = Context::create();
        let ir = r#"
define internal i64 @vm_stub_one(i64 %a, i64 %b) "lyra.vm" "lyra.vm.entry_stub" noinline {
entry:
  %t0 = mul i64 %a, 3
  %t1 = add i64 %t0, %b
  %t2 = xor i64 %t1, 17
  ret i64 %t2
}

define internal i64 @vm_stub_two(i64 %a, i64 %b) "lyra.vm" "lyra.vm.entry_stub" noinline {
entry:
  %t0 = mul i64 %a, 5
  %t1 = sub i64 %t0, %b
  %t2 = xor i64 %t1, 41
  ret i64 %t2
}

define internal i64 @heavy_vm_a(i64 %a, i64 %b) "lyra.vm" noinline {
entry:
  %r = add i64 %a, %b
  %r2 = xor i64 %r, 99
  ret i64 %r2
}

define internal i64 @heavy_vm_b(i64 %a, i64 %b) "lyra.vm" noinline {
entry:
  %r = sub i64 %a, %b
  %r2 = xor i64 %r, 77
  ret i64 %r2
}

define i64 @driver(i64 %x, i64 %y) {
entry:
  %s1 = call i64 @vm_stub_one(i64 %x, i64 %y)
  %s2 = call i64 @vm_stub_two(i64 %x, i64 %y)
  %h1 = call i64 @heavy_vm_a(i64 %x, i64 %y)
  %h2 = call i64 @heavy_vm_b(i64 %x, i64 %y)
  %a0 = add i64 %s1, %s2
  %a1 = xor i64 %h1, %h2
  %out = add i64 %a0, %a1
  ret i64 %out
}
"#;
        let orig = parse(&context, ir);
        super::super::util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        super::super::util::set_native_test_target(&obf);
        let stats =
            transform_with_options(&mut obf, &mut StdRng::seed_from_u64(42), None, true).unwrap();
        assert_eq!(
            stats.groups_created, 1,
            "expected exactly 1 merged stub group: {stats:?}"
        );
        assert_eq!(
            stats.functions_merged, 2,
            "expected both thin entry stubs merged: {stats:?}"
        );
        assert!(obf.get_function("vm_stub_one").is_none());
        assert!(obf.get_function("vm_stub_two").is_none());
        assert!(
            obf.get_function("heavy_vm_a").is_some(),
            "standalone lyra.vm body must NOT merge"
        );
        assert!(
            obf.get_function("heavy_vm_b").is_some(),
            "standalone lyra.vm body must NOT merge"
        );
        obf.verify().unwrap();

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let od = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(i64, i64) -> i64>("driver")
                .unwrap()
        };
        let pd = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(i64, i64) -> i64>("driver")
                .unwrap()
        };
        for &(x, y) in &[(0i64, 0i64), (7, 13), (-5, 42), (1000, -333)] {
            assert_eq!(unsafe { od.call(x, y) }, unsafe { pd.call(x, y) });
        }
    }
}
