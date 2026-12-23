// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Bounded intra-function block duplication: clones eligible multi-predecessor
//! merge blocks, partitions incoming CFG edges deterministically across the
//! original and duplicated copy, repairs PHIs while preserving strict SSA
//! dominance, and optionally diversifies up to two proven-defined integer
//! operations inside each duplicated copy using the shared fixed-identity MBA
//! catalog (without adding freeze, external RNG calls, or shared state).

use anyhow::{ensure, Result};
use inkwell::basic_block::BasicBlock;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::{AsValueRef, BasicValueEnum, FunctionValue, Operand};
use llvm_sys::prelude::{LLVMBasicBlockRef, LLVMValueRef};
use rand::RngExt;

use super::coverage::{self, Counts};
use super::{mba, seed, util};

const MAX_PER_FUNCTION: usize = 4;
const MAX_PER_MODULE: usize = 32;
const MAX_ADDED_INSTRUCTIONS: usize = 1024;
const MAX_DIVERSIFY_PER_COPY: usize = 2;
const MAX_SUBSTITUTION_GROWTH: usize = 5;

const REASONS: [&str; 12] = [
    "unsafe_function",
    "entry_block",
    "already_duplicated",
    "unreachable_block",
    "single_predecessor",
    "unsupported_predecessor",
    "unsupported_terminator",
    "unsupported_instruction",
    "block_size",
    "escape_dominance",
    "function_budget",
    "module_budget",
];

// Mirrored by BlockDupStats in block_duplicate.cpp.
#[repr(C)]
#[derive(Default)]
struct BlockDupStats {
    eligible: u64,
    duplicated: u64,
    edges_redirected: u64,
    instructions_cloned: u64,
    skipped: [u64; REASONS.len()],
}

unsafe extern "C" {
    fn lyra_duplicate_blocks(
        function: LLVMValueRef,
        seed: u64,
        max_per_function: u32,
        remaining_module_blocks: u32,
        remaining_module_insns: u32,
        out_cloned_blocks: *mut LLVMBasicBlockRef,
        out_cloned_count: *mut u32,
        stats: *mut BlockDupStats,
    ) -> i32;
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct Summary {
    blocks_duplicated: usize,
    edges_redirected: usize,
    diversified_copies: usize,
    instructions_added: usize,
}

pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "block-duplicate", "applying pass");
    let mut rng = seed::for_pass(
        "block_duplicate",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
    let result = transform(context, module, &mut rng, counts.as_mut());
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
            counts.skip(
                "transformation_error",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        let extra = match &result {
            Ok(summary) => format!(
                "\"complete\":true,\"blocks_duplicated\":{},\"edges_redirected\":{},\"diversified_copies\":{},\"instructions_added\":{},",
                summary.blocks_duplicated,
                summary.edges_redirected,
                summary.diversified_copies,
                summary.instructions_added,
            ),
            Err(_) => "\"complete\":false,".to_owned(),
        };
        counts.emit(
            "block-duplicate",
            "basic_blocks",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    let summary = result?;
    tracing::info!(
        target: "lyra::pass",
        edges = summary.edges_redirected,
        diversified = summary.diversified_copies,
        added = summary.instructions_added,
        "block-duplicate: duplicated {} block(s)",
        summary.blocks_duplicated
    );
    Ok(())
}

fn block_instruction_count(block: BasicBlock<'_>) -> usize {
    block.get_instructions().count()
}

fn diversify_cloned_block<'ctx>(
    context: &'ctx Context,
    function: FunctionValue<'ctx>,
    cloned: BasicBlock<'ctx>,
    builder: &inkwell::builder::Builder<'ctx>,
    rng: &mut impl RngExt,
    remaining_insns: usize,
) -> Result<(bool, usize)> {
    if remaining_insns < MAX_SUBSTITUTION_GROWTH {
        return Ok((false, 0));
    }
    // Reuse the shared proven-defined scalar integer MBA proof; never add freeze
    // or rewrite unproven operands.
    let mut targets = mba::collect_targets(context, &function, None);
    targets.retain(|inst| {
        inst.get_parent() == Some(cloned)
            && inst.get_first_use().is_some()
            && matches!(
                (inst.get_operand(0), inst.get_operand(1)),
                (
                    Some(Operand::Value(BasicValueEnum::IntValue(lhs))),
                    Some(Operand::Value(BasicValueEnum::IntValue(rhs)))
                ) if !(lhs.is_constant_int() && rhs.is_constant_int())
            )
    });
    if targets.is_empty() {
        return Ok((false, 0));
    }
    // Deterministic Fisher-Yates shuffle over proven-defined candidates in cloned.
    for i in (1..targets.len()).rev() {
        let j = rng.random_range(0..=i);
        targets.swap(i, j);
    }
    let mut added = 0usize;
    let mut rewrites = 0usize;
    for inst in targets {
        if rewrites >= MAX_DIVERSIFY_PER_COPY || added + MAX_SUBSTITUTION_GROWTH > remaining_insns {
            break;
        }
        let before = block_instruction_count(cloned);
        if mba::substitute(builder, inst, rng)? {
            let after = block_instruction_count(cloned);
            if after > before {
                added += after - before;
                rewrites += 1;
            }
        }
    }
    Ok((rewrites > 0, added))
}

fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
) -> Result<Summary> {
    let builder = context.create_builder();
    let mut summary = Summary::default();
    for function in module.get_functions() {
        let blocks = function.count_basic_blocks() as usize;
        if blocks == 0 {
            continue;
        }
        if let Some(counts) = counts.as_deref_mut() {
            counts.considered += blocks;
        }
        if util::should_skip_function_allowing_eh(&function) {
            if let Some(counts) = counts.as_deref_mut() {
                counts.skip("function_exclusion", blocks);
            }
            continue;
        }
        let rem_blocks = MAX_PER_MODULE.saturating_sub(summary.blocks_duplicated);
        let rem_insns = MAX_ADDED_INSTRUCTIONS.saturating_sub(summary.instructions_added);
        let mut cloned_raw = [std::ptr::null_mut(); MAX_PER_FUNCTION];
        let mut cloned_count = 0u32;
        let mut stats = BlockDupStats::default();
        let rc = unsafe {
            lyra_duplicate_blocks(
                function.as_value_ref(),
                rng.random(),
                MAX_PER_FUNCTION as u32,
                rem_blocks as u32,
                rem_insns as u32,
                cloned_raw.as_mut_ptr(),
                &mut cloned_count,
                &mut stats,
            )
        };
        ensure!(
            rc >= 0 && (rc as usize) <= MAX_PER_FUNCTION && cloned_count == rc as u32,
            "block-duplicate bridge failed in {}",
            function.get_name().to_string_lossy()
        );
        if let Some(counts) = counts.as_deref_mut() {
            counts.eligible += stats.eligible as usize;
            counts.transformed += stats.duplicated as usize;
            if stats.duplicated > 0 {
                counts.record_function(&function.get_name().to_string_lossy());
            }
            for (reason, skipped) in REASONS.iter().zip(stats.skipped) {
                counts.skip(reason, skipped as usize);
            }
        }
        summary.blocks_duplicated += stats.duplicated as usize;
        summary.edges_redirected += stats.edges_redirected as usize;
        summary.instructions_added += stats.instructions_cloned as usize;

        for &raw_bb in &cloned_raw[..cloned_count as usize] {
            let Some(cloned) = (unsafe { BasicBlock::new(raw_bb) }) else {
                continue;
            };
            let rem = MAX_ADDED_INSTRUCTIONS.saturating_sub(summary.instructions_added);
            let (diversified, growth) =
                diversify_cloned_block(context, function, cloned, &builder, rng, rem)?;
            if diversified {
                summary.diversified_copies += 1;
                summary.instructions_added += growth;
            }
        }
    }
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("block-duplicate verification failed: {error}"))?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "block-duplicate-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    #[test]
    fn duplicates_merge_blocks_preserves_phis_volatiles_floats_and_rejects_escapes() {
        let ir = r#"
            define i64 @merge_ret_volatile(i64 noundef %x, i64 noundef %y, i1 %flag, ptr %slot) noinline {
            entry:
              br i1 %flag, label %left, label %right
            left:
              %lv = add i64 %x, 11
              br label %merge
            right:
              %rv = xor i64 %y, 29
              br label %merge
            merge:
              %p = phi i64 [ %lv, %left ], [ %rv, %right ]
              %a = add i64 %p, %x
              %b = xor i64 %a, %y
              %c = mul i64 %b, 3
              %d = add i64 %c, 17
              store volatile i64 %d, ptr %slot, align 8
              ret i64 %d
            }

            define i64 @switch_three_preds_succ_phi(i32 noundef %sel, i64 noundef %x, i64 noundef %y) noinline {
            entry:
              switch i32 %sel, label %p2 [
                i32 0, label %p0
                i32 1, label %p1
              ]
            p0:
              %v0 = add i64 %x, 5
              br label %join
            p1:
              %v1 = add i64 %y, 9
              br label %join
            p2:
              %v2 = xor i64 %x, %y
              br label %join
            join:
              %m = phi i64 [ %v0, %p0 ], [ %v1, %p1 ], [ %v2, %p2 ]
              %t0 = xor i64 %m, 41
              %t1 = add i64 %t0, %x
              %t2 = mul i64 %t1, 7
              %t3 = sub i64 %t2, %y
              br label %exit
            exit:
              %out = phi i64 [ %t3, %join ]
              %final = add i64 %out, 100
              ret i64 %final
            }

            define double @float_merge(double %a, double %b, i1 %flag) noinline {
            entry:
              br i1 %flag, label %f0, label %f1
            f0:
              %x0 = fadd double %a, 1.5
              br label %fmerge
            f1:
              %x1 = fsub double %b, 2.25
              br label %fmerge
            fmerge:
              %m = phi double [ %x0, %f0 ], [ %x1, %f1 ]
              %k0 = fmul double %m, 2.0
              %k1 = fadd double %k0, %a
              %k2 = fsub double %k1, %b
              %k3 = fadd double %k2, 0.5
              ret double %k3
            }

            ; Negative control: value defined in %merge escapes to non-PHI use in %after.
            define i64 @escape_dominance_rejected(i64 noundef %x, i1 %flag) noinline {
            entry:
              br i1 %flag, label %a, label %b
            a:
              br label %merge
            b:
              br label %merge
            merge:
              %v0 = add i64 %x, 1
              %v1 = xor i64 %v0, 2
              %v2 = mul i64 %v1, 3
              %v3 = add i64 %v2, 4
              br label %after
            after:
              %u = add i64 %v3, 99
              ret i64 %u
            }
        "#;

        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            for seed in [0_u64, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, ir);
                super::super::util::set_native_test_target(&module);
                let orig_blocks: usize = module
                    .get_functions()
                    .map(|f| f.count_basic_blocks() as usize)
                    .sum();
                let mut counts = Counts::default();
                let summary = transform(
                    &context,
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts),
                )
                .unwrap();
                assert_eq!(summary.blocks_duplicated, 3);
                assert!(summary.edges_redirected >= 3);
                assert!(summary.diversified_copies >= 1);
                assert_eq!(counts.considered, orig_blocks);
                assert_eq!(counts.transformed, 3);
                assert_eq!(counts.considered, counts.transformed + counts.skipped);
                assert_eq!(counts.skip_reasons.get("escape_dominance"), Some(&1));

                // Re-running on already-duplicated IR must be a clean idempotent no-op.
                let mut counts2 = Counts::default();
                let summary2 = transform(
                    &context,
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts2),
                )
                .unwrap();
                assert_eq!(summary2.blocks_duplicated, 0);
                assert_eq!(counts2.considered, counts2.transformed + counts2.skipped);
                assert!(
                    counts2
                        .skip_reasons
                        .get("already_duplicated")
                        .copied()
                        .unwrap_or(0)
                        >= 6
                );

                let engine = module.create_jit_execution_engine(level).unwrap();
                unsafe {
                    let f1 = engine
                        .get_function::<unsafe extern "C" fn(i64, i64, bool, *mut i64) -> i64>(
                            "merge_ret_volatile",
                        )
                        .unwrap();
                    let mut slot = 0_i64;
                    let exp_t = ((((10_i64 + 11) + 10) ^ 4) * 3) + 17;
                    assert_eq!(f1.call(10, 4, true, &mut slot), exp_t);
                    assert_eq!(slot, exp_t);
                    let exp_f = ((((4_i64 ^ 29) + 10) ^ 4) * 3) + 17;
                    assert_eq!(f1.call(10, 4, false, &mut slot), exp_f);
                    assert_eq!(slot, exp_f);

                    let f2 = engine
                        .get_function::<unsafe extern "C" fn(i32, i64, i64) -> i64>(
                            "switch_three_preds_succ_phi",
                        )
                        .unwrap();
                    for (sel, m) in [(0, 10 + 5), (1, 4 + 9), (2, 10 ^ 4)] {
                        let exp = ((((m ^ 41) + 10) * 7) - 4) + 100;
                        assert_eq!(f2.call(sel, 10, 4), exp);
                    }

                    let f3 = engine
                        .get_function::<unsafe extern "C" fn(f64, f64, bool) -> f64>("float_merge")
                        .unwrap();
                    assert_eq!(
                        f3.call(2.0, 3.0, true).to_bits(),
                        ((((2.0 + 1.5) * 2.0) + 2.0) - 3.0 + 0.5_f64).to_bits()
                    );
                    assert_eq!(
                        f3.call(2.0, 3.0, false).to_bits(),
                        ((((3.0 - 2.25) * 2.0) + 2.0) - 3.0 + 0.5_f64).to_bits()
                    );

                    let f4 = engine
                        .get_function::<unsafe extern "C" fn(i64, bool) -> i64>(
                            "escape_dominance_rejected",
                        )
                        .unwrap();
                    assert_eq!(f4.call(7, true), ((((7 + 1) ^ 2) * 3) + 4) + 99);
                    assert_eq!(f4.call(7, false), ((((7 + 1) ^ 2) * 3) + 4) + 99);
                }
            }
        }
    }

    #[test]
    fn composes_with_flatten_indirect_branch_nonlinear_mba_and_constant_blinding() {
        let ir = r#"
            define i64 @compose_target(i64 noundef %x, i64 noundef %y, i1 %flag) noinline {
            entry:
              br i1 %flag, label %a, label %b
            a:
              %va = add i64 %x, 31
              br label %merge
            b:
              %vb = sub i64 %y, 19
              br label %merge
            merge:
              %m = phi i64 [ %va, %a ], [ %vb, %b ]
              %r0 = add i64 %m, %x
              %r1 = xor i64 %r0, %y
              %r2 = mul i64 %r1, 5
              %r3 = add i64 %r2, 77
              ret i64 %r3
            }
        "#;
        for seed in [0_u64, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            super::super::util::set_native_test_target(&module);
            let mut rng = StdRng::seed_from_u64(seed);
            let summary = transform(&context, &mut module, &mut rng, None).unwrap();
            assert_eq!(summary.blocks_duplicated, 1);
            super::super::shuffle_blocks::apply(&context, &mut module).unwrap();
            super::super::indirect_branch::apply(&context, &mut module).unwrap();
            super::super::nonlinear_mba::apply(&context, &mut module).unwrap();
            super::super::constant_blinding::apply(&context, &mut module).unwrap();
            module.verify().unwrap();

            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let f = engine
                    .get_function::<unsafe extern "C" fn(i64, i64, bool) -> i64>("compose_target")
                    .unwrap();
                let exp_t = ((((11_i64 + 31) + 11) ^ 6) * 5) + 77;
                let exp_f = ((((6_i64 - 19) + 11) ^ 6) * 5) + 77;
                assert_eq!(f.call(11, 6, true), exp_t);
                assert_eq!(f.call(11, 6, false), exp_f);
            }
        }
    }

    #[test]
    fn tier53_duplicates_entry_color_merges_in_itanium_and_msvc_eh_functions() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let itanium_ir = r#"
            declare i32 @__gxx_personality_v0(...)
            define i64 @safe_op(i64 %x) noinline {
                %r = add i64 %x, 9
                ret i64 %r
            }
            define i64 @itanium_eh_dup(i64 noundef %x, i64 noundef %y, i1 %flag) personality ptr @__gxx_personality_v0 {
            entry:
                %base = invoke i64 @safe_op(i64 %x) to label %branch unwind label %lpad
            branch:
                br i1 %flag, label %left, label %right
            left:
                %lv = add i64 %base, 11
                br label %merge
            right:
                %rv = xor i64 %y, 29
                br label %merge
            merge:
                %p = phi i64 [ %lv, %left ], [ %rv, %right ]
                %a = add i64 %p, %base
                %b = xor i64 %a, %y
                %c = mul i64 %b, 3
                %d = add i64 %c, 17
                ret i64 %d
            lpad:
                %lp = landingpad { ptr, i32 } cleanup
                resume { ptr, i32 } %lp
            }
        "#;
        let context = Context::create();
        let mut imod = parse(&context, itanium_ir);
        util::set_native_test_target(&imod);
        let summary = transform(&context, &mut imod, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(summary.blocks_duplicated, 1);
        imod.verify().unwrap();
        let eng = imod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = eng
                .get_function::<unsafe extern "C" fn(i64, i64, bool) -> i64>("itanium_eh_dup")
                .unwrap();
            let base = 10_i64 + 9;
            assert_eq!(f.call(10, 4, true), ((((base + 11) + base) ^ 4) * 3) + 17);
            assert_eq!(f.call(10, 4, false), ((((4_i64 ^ 29) + base) ^ 4) * 3) + 17);
        }

        // Windows MSVC EH: entry-color merge duplicates; funclet merge stays untouched.
        let msvc_ir = r#"
            declare i32 @__CxxFrameHandler3(...)
            declare void @may_throw()
            declare void @dtor(i64) nounwind
            define i64 @msvc_eh_dup(i64 noundef %x, i64 noundef %y, i1 %flag) personality ptr @__CxxFrameHandler3 {
            entry:
                invoke void @may_throw() to label %branch unwind label %cs
            branch:
                br i1 %flag, label %left, label %right
            left:
                %lv = add i64 %x, 11
                br label %merge
            right:
                %rv = xor i64 %y, 29
                br label %merge
            merge:
                %p = phi i64 [ %lv, %left ], [ %rv, %right ]
                %a = add i64 %p, %x
                %b = xor i64 %a, %y
                %c = mul i64 %b, 3
                %d = add i64 %c, 17
                ret i64 %d
            cs:
                %sw = catchswitch within none [label %cp] unwind to caller
            cp:
                %pad = catchpad within %sw [ptr null, i32 64, ptr null]
                br i1 %flag, label %fa, label %fb
            fa:
                br label %fmerge
            fb:
                br label %fmerge
            fmerge:
                %fp = phi i64 [ %x, %fa ], [ %y, %fb ]
                %f0 = add i64 %fp, 1
                %f1 = xor i64 %f0, 2
                %f2 = mul i64 %f1, 5
                call void @dtor(i64 %f2) [ "funclet"(token %pad) ]
                catchret from %pad to label %after
            after:
                ret i64 0
            }
        "#;
        util::init_llvm_test_targets();
        let mut mmod = parse(&context, msvc_ir);
        let triple = TargetTriple::create("x86_64-pc-windows-msvc");
        let tm = Target::from_triple(&triple)
            .unwrap()
            .create_target_machine(
                &triple,
                "x86-64",
                "",
                OptimizationLevel::Aggressive,
                RelocMode::Default,
                CodeModel::Default,
            )
            .unwrap();
        mmod.set_triple(&triple);
        mmod.set_data_layout(&tm.get_target_data().get_data_layout());
        let summary = transform(&context, &mut mmod, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(summary.blocks_duplicated, 1);
        mmod.verify().unwrap();
        let mtext = mmod.print_to_string().to_string();
        assert!(mtext.contains("merge.lyra.dup"), "{mtext}");
        assert!(!mtext.contains("fmerge.lyra.dup"), "{mtext}");
        assert!(
            tm.write_to_memory_buffer(&mmod, FileType::Object)
                .unwrap()
                .as_slice()
                .len()
                > 64
        );
    }

    #[test]
    fn tier53_duplicates_with_lyra_value_barriers_while_rejecting_real_inline_asm() {
        use inkwell::values::AnyValue;
        let ir = r#"
            define i64 @dup_with_barrier(i64 noundef %x, i64 noundef %y, i1 %flag) {
            entry:
                %bx = call i64 asm "", "=r,0"(i64 %x) nounwind willreturn memory(none)
                br i1 %flag, label %a, label %b
            a:
                %va = add i64 %bx, 31
                br label %merge
            b:
                %vb = sub i64 %y, 19
                br label %merge
            merge:
                %m = phi i64 [ %va, %a ], [ %vb, %b ]
                %mb = call i64 asm "", "=r,0"(i64 %m) nounwind willreturn memory(none)
                %r0 = add i64 %mb, %bx
                %r1 = xor i64 %r0, %y
                %r2 = mul i64 %r1, 5
                ret i64 %r2
            }

            define i64 @dup_with_real_asm(i64 noundef %x, i64 noundef %y, i1 %flag) {
            entry:
                call void asm sideeffect "nop", ""()
                br i1 %flag, label %a, label %b
            a:
                %va = add i64 %x, 31
                br label %merge
            b:
                %vb = sub i64 %y, 19
                br label %merge
            merge:
                %m = phi i64 [ %va, %a ], [ %vb, %b ]
                %r0 = add i64 %m, %x
                %r1 = xor i64 %r0, %y
                %r2 = mul i64 %r1, 5
                ret i64 %r2
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let real_before = module
            .get_function("dup_with_real_asm")
            .unwrap()
            .print_to_string();
        let summary =
            transform(&context, &mut module, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(summary.blocks_duplicated, 1);
        assert_eq!(
            module
                .get_function("dup_with_real_asm")
                .unwrap()
                .print_to_string(),
            real_before
        );
        module.verify().unwrap();
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = engine
                .get_function::<unsafe extern "C" fn(i64, i64, bool) -> i64>("dup_with_barrier")
                .unwrap();
            assert_eq!(f.call(11, 6, true), (((11 + 31) + 11) ^ 6) * 5);
            assert_eq!(f.call(11, 6, false), (((6 - 19) + 11) ^ 6) * 5);
        }
    }
}
