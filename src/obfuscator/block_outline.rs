// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Bounded outlining of original, acyclic, call-free computation. LLVM's
//! CodeExtractor owns the SSA/PHI and live-out stack-slot rewrite. The native
//! shim rejects frame-sensitive functions and unsupported boundary types; it
//! never adds freeze or parameter promises such as noundef. A helper is a
//! surviving call boundary, not a claim that its computation becomes secret.

use anyhow::{ensure, Result};
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::AsValueRef;
use llvm_sys::prelude::LLVMValueRef;
use rand::RngExt;

use super::coverage::{self, Counts};
use super::seed;
use super::util::should_skip_function_allowing_eh;

const REASONS: [&str; 11] = [
    "unsafe_function",
    "entry_block",
    "unreachable_block",
    "cyclic_block",
    "unsupported_terminator",
    "unsupported_region_instruction",
    "region_too_small",
    "unsupported_boundary_type",
    "boundary_budget",
    "extractor_ineligible",
    "selection_budget",
];

// Mirrored by OutlineStats in block_outline.cpp; fixed-width integers avoid a
// host size_t/usize dependency in the only native ABI exposed by this pass.
#[repr(C)]
#[derive(Default)]
struct OutlineStats {
    eligible: u64,
    outlined_blocks: u64,
    multi_block_regions: u64,
    skipped: [u64; REASONS.len()],
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct OutlineSummary {
    regions_outlined: usize,
    multi_block_regions: usize,
    outlined_blocks: usize,
}

unsafe extern "C" {
    fn lyra_outline_function(function: LLVMValueRef, seed: u64, stats: *mut OutlineStats) -> i32;
}

pub fn apply<'ctx>(_context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "block-outline", "applying pass");
    let mut rng = seed::for_pass(
        "block_outline",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
    let mut summary = OutlineSummary::default();
    let result = transform_with_summary(module, &mut rng, counts.as_mut(), &mut summary);
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
            counts.skip(
                "transformation_error",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        let extra = format!(
            "\"complete\":{},\"regions_outlined\":{},\"multi_block_regions\":{},\"outlined_blocks\":{},",
            result.is_ok(),
            summary.regions_outlined,
            summary.multi_block_regions,
            summary.outlined_blocks,
        );
        counts.emit(
            "block-outline",
            "basic_blocks",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    let transformed = result?;
    tracing::info!(
        target: "lyra::pass",
        regions = summary.regions_outlined,
        "block-outline: outlined {transformed} basic block(s)"
    );
    Ok(())
}

#[cfg(test)]
fn transform(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
) -> Result<usize> {
    let mut summary = OutlineSummary::default();
    transform_with_summary(module, rng, counts, &mut summary)
}

fn transform_with_summary(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
    summary: &mut OutlineSummary,
) -> Result<usize> {
    // Extraction appends helpers but never erases originals. Capture the
    // original end once and each next pointer before extraction: no module-size
    // snapshot allocation and no recursively outlined generated helpers.
    let last_original = module.get_last_function();
    let mut current = module.get_first_function();
    let mut transformed = 0;
    while let Some(function) = current {
        let next = function.get_next_function();
        let blocks = function.count_basic_blocks() as usize;
        if let Some(counts) = counts.as_deref_mut() {
            counts.considered += blocks;
        }
        if should_skip_function_allowing_eh(&function) {
            if let Some(counts) = counts.as_deref_mut() {
                counts.skip("function_exclusion", blocks);
            }
        } else {
            let mut stats = OutlineStats::default();
            let stats_ptr = if counts.is_some() {
                &mut stats as *mut OutlineStats
            } else {
                std::ptr::null_mut()
            };
            // The module/context outlive the call; no Rust instruction/block
            // wrappers survive the native SSA mutation. A failure is fatal,
            // never reported as a successful unobfuscated fallback.
            let result =
                unsafe { lyra_outline_function(function.as_value_ref(), rng.random(), stats_ptr) };
            ensure!(
                (0..=4).contains(&result),
                "block-outline extraction failed in {}",
                function.get_name().to_string_lossy()
            );
            let outlined_blocks = result as usize;
            if let Some(counts) = counts.as_deref_mut() {
                counts.eligible += stats.eligible as usize;
                for (reason, skipped) in REASONS.iter().zip(stats.skipped) {
                    counts.skip(reason, skipped as usize);
                }
                counts.transformed += outlined_blocks;
                if outlined_blocks > 0 {
                    counts.record_function(&function.get_name().to_string_lossy());
                }
            }
            if outlined_blocks > 0 {
                summary.regions_outlined += 1;
                summary.outlined_blocks += outlined_blocks;
                if outlined_blocks > 1 {
                    summary.multi_block_regions += 1;
                }
            }
            transformed += outlined_blocks;
        }
        if Some(function) == last_original {
            break;
        }
        current = next;
    }
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("block-outline verification failed: {error}"))?;
    Ok(transformed)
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
                "block-outline-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    #[test]
    fn native_phi_memory_boundaries_recursion_and_exclusions() {
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            for seed in [0, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, include_str!("../../tests/block_outlining.ir"));
                super::super::util::set_native_test_target(&module);
                // Establish that the fixture itself runs on this host before
                // attributing a native failure to the outlining pass.
                {
                    let baseline = module.clone();
                    let engine = baseline.create_jit_execution_engine(level).unwrap();
                    unsafe {
                        let main = engine
                            .get_function::<unsafe extern "C" fn() -> i32>("main")
                            .unwrap();
                        assert_eq!(main.call(), 0, "untransformed native fixture");
                    }
                }
                let original_blocks: usize = module
                    .get_functions()
                    .map(|f| f.count_basic_blocks() as usize)
                    .sum();
                let mut counts = Counts::default();
                assert_eq!(
                    transform(
                        &mut module,
                        &mut StdRng::seed_from_u64(seed),
                        Some(&mut counts),
                    )
                    .unwrap(),
                    5
                );
                // Bounds apply to originals, including cyclic/unreachable and
                // excluded-function blocks, never the helper's new CFG.
                assert_eq!(counts.considered, original_blocks);
                assert_eq!(counts.considered, counts.transformed + counts.skipped);
                assert_eq!(counts.eligible, 5);
                assert_eq!(counts.skip_reasons.get("cyclic_block"), Some(&3));
                let engine = module.create_jit_execution_engine(level).unwrap();
                unsafe {
                    let main = engine
                        .get_function::<unsafe extern "C" fn() -> i32>("main")
                        .unwrap();
                    assert_eq!(main.call(), 0, "seed {seed}, level {level:?}");
                    let memory = engine
                        .get_function::<unsafe extern "C" fn(i32, i32, bool, *mut i32) -> i64>(
                            "phi_memory",
                        )
                        .unwrap();
                    for initial in [i32::MIN, -10, 0, 10, i32::MAX] {
                        for input in [i32::MIN, -3, 0, i32::MAX] {
                            for mode in [0, 1, 2] {
                                for side in [false, true] {
                                    let mut cell = initial;
                                    let result = memory.call(input, mode, side, &mut cell);
                                    if mode == 2 {
                                        assert_eq!(result, if side { -111 } else { -222 });
                                        assert_eq!(cell, initial);
                                    } else {
                                        let sum =
                                            initial.wrapping_add(if mode == 0 { input } else { 7 });
                                        let mixed = sum ^ 85;
                                        assert_eq!(cell, mixed.wrapping_add(3));
                                        assert_eq!(
                                            result,
                                            if side {
                                                i64::from(mixed & 255) + 11
                                            } else {
                                                i64::from(sum)
                                            }
                                        );
                                    }
                                }
                            }
                        }
                    }
                    let floating = engine
                        .get_function::<unsafe extern "C" fn(f32, f64) -> f64>("floating")
                        .unwrap();
                    for (a, b) in [
                        (-0.0, -0.0),
                        (f32::MIN_POSITIVE, -1.0),
                        (f32::MAX, 0.5),
                        (f32::INFINITY, 3.0),
                        (f32::NEG_INFINITY, 2.0),
                    ] {
                        let expected = (((f64::from(a) * 2.0 + b) - 3.0) / 2.0 + 4.0) * 0.5 - 1.0;
                        assert_eq!(floating.call(a, b).to_bits(), expected.to_bits());
                    }
                    assert!(floating.call(f32::NAN, 0.0).is_nan());
                }
            }
        }
    }

    #[test]
    fn poison_live_in_can_be_masked_without_new_ub() {
        let ir = r#"
            define i32 @masked(i32 %x, i1 %choose) {
            entry:
                %maybe = add nsw i32 %x, 1
                br label %work
            work:
                %safe = select i1 %choose, i32 %maybe, i32 5
                %a = add i32 %safe, 1
                %b = add i32 %a, 2
                %c = add i32 %b, 3
                %d = add i32 %c, 4
                %e = add i32 %d, 5
                %f = add i32 %e, 6
                %r = add i32 %f, 7
                br label %done
            done:
                ret i32 %r
            }
            define i32 @masked_undef() {
                %r = call i32 @masked(i32 undef, i1 false)
                ret i32 %r
            }
        "#;
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            super::super::util::set_native_test_target(&module);
            assert_eq!(
                transform(&mut module, &mut StdRng::seed_from_u64(7), None).unwrap(),
                1
            );
            let engine = module.create_jit_execution_engine(level).unwrap();
            unsafe {
                let masked = engine
                    .get_function::<unsafe extern "C" fn(i32, bool) -> i32>("masked")
                    .unwrap();
                assert_eq!(masked.call(i32::MAX, false), 33);
                assert_eq!(masked.call(41, true), 70);
                let undef = engine
                    .get_function::<unsafe extern "C" fn() -> i32>("masked_undef")
                    .unwrap();
                assert_eq!(undef.call(), 33);
            }
        }
    }

    #[test]
    fn only_one_original_region_is_selected_per_function() {
        let ir = r#"
            define i32 @two_regions(i32 %x, ptr %p) {
            entry:
                br label %first
            first:
                %a1 = add i32 %x, 1
                %a2 = mul i32 %a1, 3
                %a3 = xor i32 %a2, 7
                %a4 = add i32 %a3, 5
                %a5 = xor i32 %a4, 11
                %a6 = sub i32 %a5, 2
                store volatile i32 %a6, ptr %p
                %a7 = add i32 %a6, 13
                br label %second
            second:
                %b1 = load volatile i32, ptr %p
                %b2 = add i32 %a7, %b1
                %b3 = xor i32 %b2, 17
                %b4 = sub i32 %b3, 19
                %b5 = mul i32 %b4, 23
                %b6 = add i32 %b5, 29
                store volatile i32 %b6, ptr %p
                %b7 = xor i32 %b6, 31
                br label %done
            done:
                ret i32 %b7
            }
        "#;
        for seed in [0, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            super::super::util::set_native_test_target(&module);
            let mut counts = Counts::default();
            assert_eq!(
                transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts)
                )
                .unwrap(),
                1
            );
            assert_eq!(
                (
                    counts.considered,
                    counts.eligible,
                    counts.transformed,
                    counts.skipped
                ),
                (4, 2, 1, 3)
            );
            assert_eq!(counts.skip_reasons.get("selection_budget"), Some(&1));
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let run = engine
                    .get_function::<unsafe extern "C" fn(i32, *mut i32) -> i32>("two_regions")
                    .unwrap();
                for x in [i32::MIN, -1, 0, 17, i32::MAX] {
                    let a = ((x.wrapping_add(1).wrapping_mul(3) ^ 7).wrapping_add(5) ^ 11)
                        .wrapping_sub(2);
                    let b = ((a.wrapping_add(13).wrapping_add(a) ^ 17).wrapping_sub(19))
                        .wrapping_mul(23)
                        .wrapping_add(29);
                    let mut cell = 0;
                    assert_eq!(run.call(x, &mut cell), b ^ 31);
                    assert_eq!(cell, b);
                }
            }
        }
    }

    #[test]
    fn byval_copy_keeps_caller_storage_and_aliasing() {
        let ir = r#"
            define internal i64 @copy(ptr byval(i64) align 8 %p) {
            entry:
                br label %work
            work:
                %v = load volatile i64, ptr %p, align 8
                %a = add i64 %v, 1
                %b = add i64 %a, 2
                %c = add i64 %b, 3
                %d = add i64 %c, 4
                %e = add i64 %d, 5
                store volatile i64 %e, ptr %p, align 8
                %r = xor i64 %e, 31
                br label %done
            done:
                ret i64 %r
            }
            define i64 @observe(i64 %x) {
                %p = alloca i64, align 8
                store i64 %x, ptr %p, align 8
                %r = call i64 @copy(ptr byval(i64) align 8 %p)
                %unchanged = load volatile i64, ptr %p, align 8
                %answer = xor i64 %r, %unchanged
                ret i64 %answer
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        super::super::util::set_native_test_target(&module);
        assert_eq!(
            transform(&mut module, &mut StdRng::seed_from_u64(42), None).unwrap(),
            1
        );
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let observe = engine
                .get_function::<unsafe extern "C" fn(i64) -> i64>("observe")
                .unwrap();
            for x in [i64::MIN, -17, 0, i64::MAX] {
                assert_eq!(observe.call(x), (x.wrapping_add(15) ^ 31) ^ x);
            }
        }
    }

    #[test]
    fn rejects_unbounded_boundaries_and_sensitive_functions() {
        let ir = r#"
            declare i32 @twice() returns_twice
            declare ptr @llvm.coro.noop()
            define i32 @inputs(i32 %a, i32 %b, i32 %c, i32 %d, i32 %e, i32 %f, i32 %g) {
            entry:
                br label %work
            work:
                %v1 = add i32 %a, %b
                %v2 = add i32 %v1, %c
                %v3 = add i32 %v2, %d
                %v4 = add i32 %v3, %e
                %v5 = add i32 %v4, %f
                %v6 = add i32 %v5, %g
                %v7 = xor i32 %v6, 17
                %v8 = mul i32 %v7, 3
                br label %done
            done:
                ret i32 %v8
            }
            define i32 @outputs(i32 %x) {
            entry:
                br label %work
            work:
                %a = add i32 %x, 1
                %b = mul i32 %a, 3
                %c = xor i32 %b, 7
                %d = add i32 %c, 5
                %e = xor i32 %d, 11
                %f = sub i32 %e, 2
                %g = add i32 %f, 13
                %h = mul i32 %g, 17
                br label %done
            done:
                %i = add i32 %f, %g
                %r = add i32 %i, %h
                ret i32 %r
            }
        "#;
        // Each generated region has eight real scalar instructions and one
        // output; only the boundary/function property under test disqualifies it.
        let work = r#"
            work:
                %a = add i32 %x, 1
                %b = mul i32 %a, 3
                %c = xor i32 %b, 7
                %d = add i32 %c, 5
                %e = xor i32 %d, 11
                %f = sub i32 %e, 2
                %g = add i32 %f, 13
                %h = mul i32 %g, 17
                br label %done
            done:
                ret i32 %h
        "#;
        let mut ir = ir.to_owned();
        for (name, signature, attributes, entry) in [
            ("returns_twice", "i32 %x", "", "%call = call i32 @twice()"),
            (
                "coroutine",
                "i32 %x",
                "",
                "%handle = call ptr @llvm.coro.noop()",
            ),
            ("gc", "i32 %x", "gc \"statepoint-example\"", ""),
            ("variadic", "i32 %x, ...", "", ""),
            ("convergent", "i32 %x", "convergent", ""),
        ] {
            ir.push_str(&format!(
                "define i32 @{name}({signature}) {attributes} {{\nentry:\n{entry}\nbr label %work\n{work}\n}}\n"
            ));
        }
        for (name, ty) in [
            ("fixed_vector", "<2 x i32>"),
            ("scalable_vector", "<vscale x 2 x i32>"),
        ] {
            ir.push_str(&format!(
                "define i32 @{name}({ty} %v) {{\nentry:\nbr label %work\nwork:\n%x = extractelement {ty} %v, i32 0\n{}\n}}\n",
                work.strip_prefix("\n            work:").unwrap()
            ));
        }
        ir.push_str(&format!(
            "define i32 @dead(i32 %x) {{\nentry:\nret i32 0\n{work}\n}}\n"
        ));
        let context = Context::create();
        let mut module = parse(&context, &ir);
        let mut counts = Counts::default();
        assert_eq!(
            transform(
                &mut module,
                &mut StdRng::seed_from_u64(0),
                Some(&mut counts)
            )
            .unwrap(),
            0
        );
        assert_eq!(counts.considered, counts.skipped);
        assert_eq!(counts.skip_reasons.get("boundary_budget"), Some(&2));
        assert_eq!(
            counts.skip_reasons.get("unsupported_boundary_type"),
            Some(&2)
        );
        assert_eq!(counts.skip_reasons.get("unreachable_block"), Some(&2));
        assert_eq!(counts.skip_reasons.get("function_exclusion"), Some(&3));
    }

    #[test]
    fn outlines_bounded_multi_block_diamonds_and_two_exit_regions() {
        let ir = r#"
            define i64 @diamond_four_blocks(i64 %x, i64 %y, i1 %flag, ptr %slot) noinline {
            entry:
              %t = add i64 %x, 1
              br label %hdr
            hdr:
              %h0 = xor i64 %t, 17
              %h1 = add i64 %h0, %y
              br i1 %flag, label %then, label %else
            then:
              %a0 = mul i64 %h1, 3
              %a1 = xor i64 %a0, 91
              %a2 = add i64 %a1, %x
              store volatile i64 %a2, ptr %slot, align 8
              br label %merge
            else:
              %b0 = mul i64 %h1, 5
              %b1 = sub i64 %b0, 29
              %b2 = xor i64 %b1, %y
              br label %merge
            merge:
              %m0 = phi i64 [ %a2, %then ], [ %b2, %else ]
              %m1 = add i64 %m0, 11
              br label %done
            done:
              %res = xor i64 %m1, 7
              ret i64 %res
            }

            define i64 @two_exit_region(i64 %x, i64 %y, i1 %fast) noinline {
            entry:
              br label %step1
            step1:
              %s0 = add i64 %x, 13
              %s1 = mul i64 %s0, 7
              %s2 = xor i64 %s1, %y
              %s3 = add i64 %s2, 5
              br i1 %fast, label %exit_fast, label %step2
            step2:
              %u0 = mul i64 %s3, 11
              %u1 = xor i64 %u0, %x
              %u2 = add i64 %u1, 19
              %u3 = sub i64 %u2, %y
              br label %exit_slow
            exit_fast:
              %ef = add i64 %s3, 100
              ret i64 %ef
            exit_slow:
              %es = add i64 %u3, 200
              ret i64 %es
            }

            define i64 @cyclic_diamond_rejected(i64 %n, i1 %flag) noinline {
            entry:
              br label %loop
            loop:
              %i = phi i64 [ 0, %entry ], [ %next, %latch ]
              %acc = phi i64 [ 1, %entry ], [ %m, %latch ]
              br i1 %flag, label %t, label %e
            t:
              %ta = add i64 %acc, 3
              %tb = xor i64 %ta, %i
              %tc = mul i64 %tb, 5
              br label %latch
            e:
              %ea = add i64 %acc, 7
              %eb = xor i64 %ea, %i
              %ec = mul i64 %eb, 9
              br label %latch
            latch:
              %m = phi i64 [ %tc, %t ], [ %ec, %e ]
              %next = add i64 %i, 1
              %done = icmp uge i64 %next, %n
              br i1 %done, label %exit, label %loop
            exit:
              ret i64 %m
            }
        "#;
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            for seed in [0_u64, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, ir);
                super::super::util::set_native_test_target(&module);
                let original_blocks: usize = module
                    .get_functions()
                    .map(|f| f.count_basic_blocks() as usize)
                    .sum();
                let mut counts = Counts::default();
                let mut summary = OutlineSummary::default();
                let outlined = transform_with_summary(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts),
                    &mut summary,
                )
                .unwrap();
                assert_eq!(outlined, 6);
                assert_eq!(summary.regions_outlined, 2);
                assert_eq!(summary.multi_block_regions, 2);
                assert_eq!(summary.outlined_blocks, 6);
                assert_eq!(counts.considered, original_blocks);
                assert_eq!(counts.transformed, 6);
                assert_eq!(counts.considered, counts.transformed + counts.skipped);
                assert_eq!(counts.skip_reasons.get("cyclic_block"), Some(&4));

                let helpers: Vec<_> = module
                    .get_functions()
                    .filter(|f| f.get_name().to_string_lossy().contains("lyra_outline"))
                    .collect();
                assert_eq!(helpers.len(), 2);
                assert!(helpers.iter().all(|h| h.count_basic_blocks() >= 2));

                let engine = module.create_jit_execution_engine(level).unwrap();
                unsafe {
                    let diamond = engine
                        .get_function::<unsafe extern "C" fn(i64, i64, bool, *mut i64) -> i64>(
                            "diamond_four_blocks",
                        )
                        .unwrap();
                    let mut slot = 0x1234_i64;
                    let h1_t = ((10_i64 + 1) ^ 17) + 4;
                    let a2 = ((h1_t * 3) ^ 91) + 10;
                    assert_eq!(diamond.call(10, 4, true, &mut slot), (a2 + 11) ^ 7);
                    assert_eq!(slot, a2);
                    slot = 0x5678;
                    let h1_f = ((10_i64 + 1) ^ 17) + 4;
                    let b2 = ((h1_f * 5) - 29) ^ 4;
                    assert_eq!(diamond.call(10, 4, false, &mut slot), (b2 + 11) ^ 7);
                    assert_eq!(slot, 0x5678);

                    let two_exit = engine
                        .get_function::<unsafe extern "C" fn(i64, i64, bool) -> i64>(
                            "two_exit_region",
                        )
                        .unwrap();
                    let s3 = (((7_i64 + 13) * 7) ^ 3) + 5;
                    assert_eq!(two_exit.call(7, 3, true), s3 + 100);
                    let u3 = (((s3 * 11) ^ 7) + 19) - 3;
                    assert_eq!(two_exit.call(7, 3, false), u3 + 200);

                    let cyc = engine
                        .get_function::<unsafe extern "C" fn(i64, bool) -> i64>(
                            "cyclic_diamond_rejected",
                        )
                        .unwrap();
                    let mut acc = 1_i64;
                    for i in 0..5_i64 {
                        acc = ((acc + 3) ^ i) * 5;
                    }
                    assert_eq!(cyc.call(5, true), acc);
                }
            }
        }
    }

    #[test]
    fn multi_block_region_respects_size_cap_and_single_block_precedence() {
        let ir = r#"
            define i32 @single_wins(i32 %x) noinline {
            entry:
              br i1 true, label %small_a, label %big_single
            small_a:
              %s0 = add i32 %x, 1
              %s1 = add i32 %s0, 2
              %s2 = add i32 %s1, 3
              %s3 = add i32 %s2, 4
              br label %small_b
            small_b:
              %s4 = add i32 %s3, 5
              %s5 = add i32 %s4, 6
              %s6 = add i32 %s5, 7
              %s7 = add i32 %s6, 8
              br label %exit
            big_single:
              %b0 = add i32 %x, 1
              %b1 = add i32 %b0, 2
              %b2 = add i32 %b1, 3
              %b3 = add i32 %b2, 4
              %b4 = add i32 %b3, 5
              %b5 = add i32 %b4, 6
              %b6 = add i32 %b5, 7
              %b7 = add i32 %b6, 8
              br label %exit
            exit:
              %r = phi i32 [ %s7, %small_b ], [ %b7, %big_single ]
              ret i32 %r
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        let mut counts = Counts::default();
        let mut summary = OutlineSummary::default();
        let outlined = transform_with_summary(
            &mut module,
            &mut StdRng::seed_from_u64(0),
            Some(&mut counts),
            &mut summary,
        )
        .unwrap();
        assert_eq!(outlined, 1);
        assert_eq!(summary.regions_outlined, 1);
        assert_eq!(summary.multi_block_regions, 0);
        assert_eq!(counts.considered, counts.transformed + counts.skipped);
    }

    #[test]
    fn tier45_outlines_pure_blocks_in_itanium_and_msvc_eh_while_skipping_ehpads() {
        let ita_ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

declare i32 @__gxx_personality_v0(...)
declare i32 @may_throw(i32)

define i32 @itanium_eh_outline(i32 %x) noinline personality ptr @__gxx_personality_v0 {
entry:
  %v = invoke i32 @may_throw(i32 %x) to label %pure_work unwind label %lpad
pure_work:
  %a = add i32 %v, 1
  %b = mul i32 %a, 3
  %c = xor i32 %b, 7
  %d = add i32 %c, 5
  %e = xor i32 %d, 11
  %f = sub i32 %e, 2
  %g = add i32 %f, 13
  %h = mul i32 %g, 17
  br label %done
done:
  ret i32 %h
lpad:
  %lp = landingpad { ptr, i32 } cleanup
  %p0 = add i32 %x, 1
  %p1 = mul i32 %p0, 3
  %p2 = xor i32 %p1, 7
  %p3 = add i32 %p2, 5
  %p4 = xor i32 %p3, 11
  %p5 = sub i32 %p4, 2
  %p6 = add i32 %p5, 13
  %p7 = mul i32 %p6, 17
  resume { ptr, i32 } %lp
}
"#;
        let msvc_ir = r#"
target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-windows-msvc"

declare i32 @__CxxFrameHandler3(...)
declare i32 @may_throw(i32)
declare void @dtor(ptr)

define i32 @msvc_seh_outline(i32 %x) noinline personality ptr @__CxxFrameHandler3 {
entry:
  %slot = alloca i32, align 4
  store i32 %x, ptr %slot, align 4
  %v = invoke i32 @may_throw(i32 %x) to label %pure_work unwind label %ehcleanup
pure_work:
  %a = add i32 %v, 1
  %b = mul i32 %a, 3
  %c = xor i32 %b, 7
  %d = add i32 %c, 5
  %e = xor i32 %d, 11
  %f = sub i32 %e, 2
  %g = add i32 %f, 13
  %h = mul i32 %g, 17
  br label %done
done:
  call void @dtor(ptr %slot)
  ret i32 %h
ehcleanup:
  %cp = cleanuppad within none []
  %k0 = load i32, ptr %slot, align 4
  %k1 = add i32 %k0, 1
  %k2 = mul i32 %k1, 3
  %k3 = xor i32 %k2, 7
  %k4 = add i32 %k3, 5
  %k5 = xor i32 %k4, 11
  %k6 = sub i32 %k5, 2
  %k7 = add i32 %k6, 13
  store i32 %k7, ptr %slot, align 4
  call void @dtor(ptr %slot) [ "funclet"(token %cp) ]
  cleanupret from %cp unwind to caller
}
"#;
        let context = Context::create();
        for (label, ir, triple) in [
            ("itanium", ita_ir, "x86_64-unknown-linux-gnu"),
            ("msvc", msvc_ir, "x86_64-pc-windows-msvc"),
        ] {
            let mut module = parse(&context, ir);
            let mut counts = Counts::default();
            let outlined = transform(
                &mut module,
                &mut StdRng::seed_from_u64(45),
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(outlined, 1, "{label} should outline pure_work only");
            assert_eq!(
                counts.skip_reasons.get("unsupported_region_instruction"),
                Some(&1),
                "{label} must skip the EHPad block: {:?}",
                counts.skip_reasons
            );
            let helpers: Vec<_> = module
                .get_functions()
                .filter(|f| f.get_name().to_string_lossy().contains("lyra_outline"))
                .collect();
            assert_eq!(helpers.len(), 1, "{label} must emit 1 helper");
            assert!(
                helpers[0].get_personality_function().is_none(),
                "{label} outlined pure helper must not inherit personality"
            );
            assert!(module.verify().is_ok(), "{label} module must verify");

            super::super::util::init_llvm_test_targets();
            let tt = inkwell::targets::TargetTriple::create(triple);
            let target = inkwell::targets::Target::from_triple(&tt).unwrap();
            let tm = target
                .create_target_machine(
                    &tt,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::PIC,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            let obj = tm
                .write_to_memory_buffer(&module, inkwell::targets::FileType::Object)
                .unwrap();
            assert!(
                !obj.as_slice().is_empty(),
                "{label} object must be non-empty"
            );
        }
    }
}
