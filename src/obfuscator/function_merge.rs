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
    skipped: [u64; REASONS.len()],
}

unsafe extern "C" {
    fn lyra_merge_functions(
        module: LLVMModuleRef,
        seed: u64,
        excluded_ptr: *const LLVMValueRef,
        excluded_len: u64,
        stats: *mut MergeStats,
    ) -> i32;
}

pub fn apply<'ctx>(_context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    println!("[*] Applying Selective Function Merge...");
    let mut rng = seed::for_pass(
        "function_merge",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::default);
    let result = transform(module, &mut rng, counts.as_mut());
    if let Some(counts) = counts.as_mut() {
        let extra = match &result {
            Ok(stats) => format!(
                "\"complete\":true,\"groups_created\":{},\"functions_merged\":{},\"calls_rewritten\":{},\"instructions_added\":{},",
                stats.groups_created,
                stats.functions_merged,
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
    println!(
        "        Merged {} function(s) into {} dispatcher(s), rewrote {} call(s)",
        stats.functions_merged, stats.groups_created, stats.calls_rewritten
    );
    Ok(())
}

fn transform(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
) -> Result<MergeStats> {
    let excluded: Vec<LLVMValueRef> = module
        .get_functions()
        .filter(|function| {
            function.count_basic_blocks() != 0 && util::should_skip_function(function)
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
            &mut stats as *mut MergeStats,
        )
    };
    if let Some(counts) = counts.as_deref_mut() {
        counts.considered += stats.considered as usize;
        counts.eligible += stats.eligible as usize;
        counts.transformed += stats.functions_merged as usize;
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
}
