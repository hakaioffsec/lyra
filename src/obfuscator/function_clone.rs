// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Two live representations of selected local leaf functions: the original and
//! one clone with a forced, proven-defined integer MBA substitution. This works
//! without enabling the separate MBA pass. LLVM owns cloning/remapping; only
//! ordinary direct callee operands are redirected, preserving the original ABI.
//! No new loads, globals, freeze, or argument promises are introduced. Backend
//! simplification/linker folding can still remove diversification.

use anyhow::{ensure, Result};
use inkwell::context::Context;
use inkwell::module::{Linkage, Module};
use inkwell::values::{AsValueRef, BasicValueEnum, FunctionValue, InstructionValue, Operand};
use llvm_sys::prelude::LLVMValueRef;
use rand::RngExt;

use super::coverage::{self, Counts};
use super::{mba, seed, util};

const MAX_FUNCTIONS: usize = 4;
const MAX_FUNCTION_INSTRUCTIONS: usize = 128;
const MAX_ADDED_INSTRUCTIONS: usize = 512;
// The largest shared MBA identity replaces one instruction with six.
const MAX_SUBSTITUTION_GROWTH: usize = 5;
const REASONS: [&str; 4] = [
    "nonlocal_linkage",
    "unsafe_function",
    "address_taken_or_unsupported_callsite",
    "insufficient_calls",
];

unsafe extern "C" {
    fn lyra_clone_function(
        original: LLVMValueRef,
        target: LLVMValueRef,
        mapped: *mut LLVMValueRef,
        reason: *mut u32,
    ) -> LLVMValueRef;
    fn lyra_redirect_clone(original: LLVMValueRef, clone: LLVMValueRef, parity: u32) -> u64;
}

#[derive(Default)]
struct Stats {
    functions: usize,
    calls: u64,
    instructions: usize,
}

pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "function-clone", "applying pass");
    let mut rng = seed::for_pass(
        "function_clone",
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
            Ok(stats) => format!(
                "\"complete\":true,\"clones_created\":{},\"calls_redirected\":{},\"instructions_added\":{},",
                stats.functions, stats.calls, stats.instructions
            ),
            Err(_) => "\"complete\":false,".to_owned(),
        };
        counts.emit(
            "function-clone",
            "original_functions",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    let stats = result?;
    tracing::info!(
        target: "lyra::pass",
        calls = stats.calls,
        added = stats.instructions,
        "function-clone: cloned {} function(s)",
        stats.functions
    );
    Ok(())
}

fn instruction_count(function: FunctionValue<'_>) -> usize {
    function
        .get_basic_block_iter()
        .flat_map(|block| block.get_instructions())
        .count()
}

fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
) -> Result<Stats> {
    let builder = context.create_builder();
    let mut stats = Stats::default();
    // New clones are appended. Save the original end and each next pointer so
    // no generated function becomes another candidate in this invocation.
    let last_original = module.get_last_function();
    let mut current = module.get_first_function();
    while let Some(function) = current {
        let next = function.get_next_function();
        if function.count_basic_blocks() != 0 {
            if let Some(counts) = counts.as_deref_mut() {
                counts.considered += 1;
            }
            let reason = if util::should_skip_function_allowing_eh(&function) {
                Some("function_exclusion")
            } else if !matches!(function.get_linkage(), Linkage::Internal | Linkage::Private) {
                Some("nonlocal_linkage")
            } else if stats.functions == MAX_FUNCTIONS {
                Some("module_budget")
            } else {
                clone_one(
                    context,
                    function,
                    &builder,
                    rng,
                    &mut stats,
                    counts.as_deref_mut(),
                )?
            };
            if let (Some(reason), Some(counts)) = (reason, counts.as_deref_mut()) {
                counts.skip(reason, 1);
            }
        }
        if Some(function) == last_original {
            break;
        }
        current = next;
    }
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("function-clone verification failed: {error}"))?;
    Ok(stats)
}

fn clone_one<'ctx>(
    context: &'ctx Context,
    function: FunctionValue<'ctx>,
    builder: &inkwell::builder::Builder<'ctx>,
    rng: &mut impl RngExt,
    stats: &mut Stats,
    counts: Option<&mut Counts>,
) -> Result<Option<&'static str>> {
    let size = function
        .get_basic_block_iter()
        .flat_map(|block| block.get_instructions())
        .take(MAX_FUNCTION_INSTRUCTIONS + 1)
        .count();
    if size > MAX_FUNCTION_INSTRUCTIONS {
        return Ok(Some("function_size"));
    }
    if stats.instructions + size + MAX_SUBSTITUTION_GROWTH > MAX_ADDED_INSTRUCTIONS {
        return Ok(Some("module_budget"));
    }
    // Reuse exactly the standalone MBA proof, including poison/undef handling.
    // Dead and wholly constant operations cannot supply useful diversification.
    let mut targets = mba::collect_targets(context, &function, None);
    targets.retain(|inst| {
        inst.get_first_use().is_some()
            && matches!(
                (inst.get_operand(0), inst.get_operand(1)),
                (
                    Some(Operand::Value(BasicValueEnum::IntValue(lhs))),
                    Some(Operand::Value(BasicValueEnum::IntValue(rhs)))
                ) if !(lhs.is_constant_int() && rhs.is_constant_int())
            )
    });
    if targets.is_empty() {
        return Ok(Some("no_diversification"));
    }
    let target = targets[rng.random_range(0..targets.len())];
    let mut mapped = std::ptr::null_mut();
    let mut reason = 0;
    // The shim validates all uses before creating a clone. It leaves the
    // original and its callers untouched until diversification has succeeded.
    let raw = unsafe {
        lyra_clone_function(
            function.as_value_ref(),
            target.as_value_ref(),
            &mut mapped,
            &mut reason,
        )
    };
    if raw.is_null() {
        ensure!(
            (1..=REASONS.len() as u32).contains(&reason),
            "function-clone bridge failed in {} (reason {reason})",
            function.get_name().to_string_lossy()
        );
        return Ok(Some(REASONS[reason as usize - 1]));
    }
    ensure!(
        reason == 0 && !mapped.is_null(),
        "invalid function-clone mapping"
    );
    let clone =
        unsafe { FunctionValue::new(raw) }.ok_or_else(|| anyhow::anyhow!("invalid clone"))?;
    let before = instruction_count(clone);
    let changed = mba::substitute(builder, unsafe { InstructionValue::new(mapped) }, rng)?;
    let added = instruction_count(clone);
    if !changed || added <= before {
        // Constant folding can collapse an identity at construction time. Do
        // not retain, redirect to, or count such an unchanged/degenerate clone.
        builder.clear_insertion_position();
        unsafe { clone.delete() };
        return Ok(Some("diversification_declined"));
    }
    ensure!(
        added <= size + MAX_SUBSTITUTION_GROWTH,
        "function-clone substitution exceeded its growth bound"
    );
    let calls = unsafe {
        lyra_redirect_clone(
            function.as_value_ref(),
            clone.as_value_ref(),
            rng.random_range(0..2),
        )
    };
    ensure!(
        calls > 0 && calls != u64::MAX,
        "function-clone call redirection failed"
    );
    stats.functions += 1;
    stats.calls += calls;
    stats.instructions += added;
    if let Some(counts) = counts {
        counts.eligible += 1;
        counts.transformed += 1;
        counts.record_function(&function.get_name().to_string_lossy());
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::AnyValue;
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "function-clone-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    fn clone_target(function: FunctionValue<'_>) -> LLVMValueRef {
        let call = function
            .get_first_basic_block()
            .unwrap()
            .get_first_instruction()
            .unwrap();
        unsafe { llvm_sys::core::LLVMGetCalledValue(call.as_value_ref()) }
    }

    #[test]
    fn native_clones_preserve_wrapping_abi_phi_and_memory() {
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            for seed in [0, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, include_str!("../../tests/function_cloning.ir"));
                util::set_native_test_target(&module);
                let baseline = module.clone();
                let reference = baseline.create_jit_execution_engine(level).unwrap();
                let mut counts = Counts::default();
                let stats = transform(
                    &context,
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts),
                )
                .unwrap();
                assert_eq!(stats.functions, 1);
                assert_eq!(stats.calls, 1);
                assert_eq!(counts.transformed, 1);
                assert_eq!(counts.considered, counts.transformed + counts.skipped);
                let original = module.get_function("mix").unwrap();
                let clone = module.get_function("mix.lyra_clone").unwrap();
                assert!(instruction_count(clone) > instruction_count(original));
                let left = clone_target(module.get_function("left").unwrap());
                let right = clone_target(module.get_function("right").unwrap());
                assert_ne!(left, right, "both variants must have live call sites");
                assert!(
                    [left, right].contains(&original.as_value_ref())
                        && [left, right].contains(&clone.as_value_ref())
                );
                let engine = module.create_jit_execution_engine(level).unwrap();
                unsafe {
                    type Oracle = unsafe extern "C" fn() -> i32;
                    assert_eq!(reference.get_function::<Oracle>("main").unwrap().call(), 0);
                    assert_eq!(engine.get_function::<Oracle>("main").unwrap().call(), 0);
                    type Call = unsafe extern "C" fn(i8, i8, *mut i32) -> i8;
                    for name in ["left", "right"] {
                        let plain = reference.get_function::<Call>(name).unwrap();
                        let obfuscated = engine.get_function::<Call>(name).unwrap();
                        for a in [i8::MIN, -1, 0, 1, i8::MAX] {
                            for b in [i8::MIN, -7, 0, 2, i8::MAX] {
                                for initial in [i32::MIN, 0, i32::MAX] {
                                    let expected = a.wrapping_add(b) ^ 90;
                                    let memory =
                                        initial.wrapping_add(i32::from(expected as u8) * 3 + 17);
                                    let mut plain_cell = initial;
                                    let mut clone_cell = initial;
                                    assert_eq!(plain.call(a, b, &mut plain_cell), expected);
                                    assert_eq!(obfuscated.call(a, b, &mut clone_cell), expected);
                                    assert_eq!((plain_cell, clone_cell), (memory, memory));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn native_clones_diversify_reordered_ssa_and_phi_consumers() {
        // Only the XOR is a diversification candidate. An unreached consumer
        // therefore prevents cloning altogether, rather than choosing a producer.
        for (body, negative_one) in [
            (
                "entry:\n br label %producer\n\
                 consumer:\n %result = xor i64 %value, 90\n ret i64 %result\n\
                 producer:\n %value = mul i64 %x, 3\n br label %consumer",
                0xffffffffffffffa7u64,
            ),
            (
                "entry:\n %negative = icmp slt i64 %x, 0\n\
                 br i1 %negative, label %left, label %right\n\
                 consumer:\n %value = phi i64 [ %a, %left ], [ %b, %right ]\n\
                 %result = xor i64 %value, 90\n ret i64 %result\n\
                 left:\n %a = mul i64 %x, 5\n br label %consumer\n\
                 right:\n %b = mul i64 %x, 3\n br label %consumer",
                0xffffffffffffffa1u64,
            ),
        ] {
            for seed in [0, 1, 42] {
                let context = Context::create();
                let mut module = parse(
                    &context,
                    &format!(
                        "define private i64 @reordered(i64 noundef %x) noinline {{\n{body}\n}}\n\
                         define i64 @left(i64 %x) {{\n\
                         %r = call i64 @reordered(i64 %x)\n ret i64 %r\n}}\n\
                         define i64 @right(i64 %x) {{\n\
                         %r = call i64 @reordered(i64 %x)\n ret i64 %r\n}}"
                    ),
                );
                util::set_native_test_target(&module);
                let mut counts = Counts::default();
                let stats = transform(
                    &context,
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts),
                )
                .unwrap();
                assert_eq!(stats.functions, 1, "seed {seed}");
                assert_eq!(stats.calls, 1);
                assert_eq!(counts.transformed, 1);
                assert_eq!(counts.considered, counts.transformed + counts.skipped);
                let original = module.get_function("reordered").unwrap();
                let clone = module.get_function("reordered.lyra_clone").unwrap();
                let left = clone_target(module.get_function("left").unwrap());
                let right = clone_target(module.get_function("right").unwrap());
                assert_ne!(left, right);
                assert!(
                    [left, right].contains(&original.as_value_ref())
                        && [left, right].contains(&clone.as_value_ref()),
                    "both the original and diversified consumer must have live callers"
                );
                module.verify().unwrap();
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                type Call = unsafe extern "C" fn(u64) -> u64;
                for name in ["left", "right"] {
                    let call = unsafe { engine.get_function::<Call>(name).unwrap() };
                    for (input, expected) in [
                        (0, 0x5a),
                        (1, 0x59),
                        (2, 0x5c),
                        (0x7fffffffffffffff, 0x7fffffffffffffa7),
                        (0x8000000000000000, 0x800000000000005a),
                        (0xffffffffffffffff, negative_one),
                    ] {
                        assert_eq!(
                            unsafe { call.call(input) },
                            expected,
                            "{name}, input {input:#x}, seed {seed}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn leaves_address_taken_recursive_and_sensitive_calls_unchanged() {
        for (extra, attributes, body, first_call, reason) in [
            (
                "@address = global ptr @candidate",
                "",
                "%r = add i32 %a, %b\nret i32 %r",
                "%x = call i32 @candidate(i32 %a, i32 %b)",
                "address_taken_or_unsupported_callsite",
            ),
            (
                "",
                "",
                "%v = add i32 %a, %b\n%r = call i32 @candidate(i32 %v, i32 %b)\nret i32 %r",
                "%x = call i32 @candidate(i32 %a, i32 %b)",
                "unsafe_function",
            ),
            (
                "",
                "section \".text.lyra.preinit\"",
                "%r = add i32 %a, %b\nret i32 %r",
                "%x = call i32 @candidate(i32 %a, i32 %b)",
                "unsafe_function",
            ),
            (
                "",
                "",
                "%r = add i32 %a, %b\nret i32 %r",
                "%x = call i32 @candidate(i32 %a, i32 %b) [ \"deopt\"(i32 %a) ]",
                "address_taken_or_unsupported_callsite",
            ),
        ] {
            let ir = format!(
                "{extra}\n\
                 define internal i32 @candidate(i32 noundef %a, i32 noundef %b) {attributes} {{\n\
                 entry:\n{body}\n}}\n\
                 define i32 @caller(i32 %a, i32 %b) {{\nentry:\n{first_call}\n\
                 %y = call i32 @candidate(i32 %b, i32 %a)\n\
                 %r = add i32 %x, %y\nret i32 %r\n}}\n"
            );
            let context = Context::create();
            let mut module = parse(&context, &ir);
            let before = module.print_to_string();
            let mut counts = Counts::default();
            let stats = transform(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(0),
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(stats.functions, 0);
            assert_eq!(counts.skip_reasons.get(reason), Some(&1), "{reason}");
            // No call target, ABI, metadata, or function-identity change is
            // permitted for an excluded candidate.
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn coalesced_callers_do_not_gain_private_clone_dependencies() {
        for (linkage, group) in [
            ("linkonce", ""),
            ("linkonce_odr", ""),
            ("weak", ""),
            ("weak_odr", ""),
            ("available_externally", ""),
            ("", "comdat($exact)"),
            ("", "comdat($sized)"),
        ] {
            let context = Context::create();
            let mut module = parse(
                &context,
                &format!(
                    "$exact = comdat exactmatch\n$sized = comdat samesize\n\
                     define internal i32 @candidate(i32 noundef %a, i32 noundef %b) {{\n\
                     %r = add i32 %a, %b\nret i32 %r\n}}\n\
                     define {linkage} i32 @coalesced(i32 %a, i32 %b) {group} {{\n\
                     %r = call i32 @candidate(i32 %a, i32 %b) alwaysinline\nret i32 %r\n}}\n\
                     define i32 @ordinary(i32 %a, i32 %b) {{\n\
                     %r = call i32 @candidate(i32 %a, i32 %b)\nret i32 %r\n}}\n"
                ),
            );
            let before = module.print_to_string();
            let stats =
                transform(&context, &mut module, &mut StdRng::seed_from_u64(42), None).unwrap();
            assert_eq!(stats.functions, 0);
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn function_policy_rejects_whole_clone_candidates_with_excluded_callers() {
        fn snapshot(module: &Module<'_>, function: FunctionValue<'_>) -> Vec<String> {
            let module_ir = module.print_to_string().to_string();
            let attributes: std::collections::HashMap<_, _> = module_ir
                .lines()
                .filter_map(|line| line.strip_prefix("attributes ")?.split_once(" = "))
                .collect();
            function
                .print_to_string()
                .to_string()
                .split_whitespace()
                .map(|token| attributes.get(token).copied().unwrap_or(token).to_owned())
                .collect()
        }

        let mut ir = String::new();
        for (candidate, attributes, callers) in [
            (
                "protected",
                "\"lyra.no_obfuscate\"",
                [("protected_left", ""), ("protected_right", "")],
            ),
            (
                "shared",
                "",
                [("excluded", "\"lyra.no_obfuscate\""), ("ordinary", "")],
            ),
            ("selected", "", [("left", ""), ("right", "")]),
        ] {
            ir.push_str(&format!(
                "define internal i32 @{candidate}(i32 noundef %a, i32 noundef %b) {attributes} {{\n\
                 %r = add i32 %a, %b\nret i32 %r\n}}\n"
            ));
            for (caller, attributes) in callers {
                ir.push_str(&format!(
                    "define i32 @{caller}(i32 %a, i32 %b) {attributes} {{\n\
                     %r = call i32 @{candidate}(i32 %a, i32 %b) alwaysinline\nret i32 %r\n}}\n"
                ));
            }
        }
        for seed in [0, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, &ir);
            util::set_native_test_target(&module);
            let unchanged: Vec<_> = [
                "protected",
                "protected_left",
                "protected_right",
                "shared",
                "excluded",
                "ordinary",
            ]
            .into_iter()
            .map(|name| {
                let function = module.get_function(name).unwrap();
                (function, snapshot(&module, function))
            })
            .collect();
            let stats = transform(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                None,
            )
            .unwrap();
            assert_eq!((stats.functions, stats.calls), (1, 1));
            for (function, before) in unchanged {
                assert_eq!(snapshot(&module, function), before);
            }
            assert!(module.get_function("protected.lyra_clone").is_none());
            assert!(module.get_function("shared.lyra_clone").is_none());
            let clone = module.get_function("selected.lyra_clone").unwrap();
            let targets = [
                clone_target(module.get_function("left").unwrap()),
                clone_target(module.get_function("right").unwrap()),
            ];
            assert_ne!(targets[0], targets[1]);
            assert!(targets.contains(&clone.as_value_ref()));
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::None)
                .unwrap();
            unsafe {
                type Call = unsafe extern "C" fn(u32, u32) -> u32;
                for name in [
                    "protected_left",
                    "protected_right",
                    "excluded",
                    "ordinary",
                    "left",
                    "right",
                ] {
                    let function = engine.get_function::<Call>(name).unwrap();
                    for a in [0u32, 17, u32::MAX] {
                        for b in [0u32, 42, u32::MAX] {
                            assert_eq!(function.call(a, b), a.wrapping_add(b), "{name}");
                        }
                    }
                }
            }
        }
    }

    fn budget_fixture(operations: usize) -> String {
        let mut ir = String::new();
        for index in 0..6 {
            ir.push_str(&format!(
                "define internal i32 @f{index}(i32 noundef %a, i32 noundef %b) alwaysinline {{\n\
                 entry:\n%v0 = add i32 %a, %b\n"
            ));
            for operation in 1..operations {
                ir.push_str(&format!(
                    "%v{operation} = xor i32 %v{}, %b\n",
                    operation - 1
                ));
            }
            ir.push_str(&format!("ret i32 %v{}\n}}\n", operations - 1));
        }
        ir.push_str("define i32 @caller(i32 %a, i32 %b) {\nentry:\n");
        for index in 0..6 {
            ir.push_str(&format!(
                "%a{index} = call i32 @f{index}(i32 %a, i32 %b) alwaysinline\n\
                 %b{index} = call i32 @f{index}(i32 %b, i32 %a) alwaysinline\n"
            ));
        }
        ir.push_str("ret i32 %b5\n}\n");
        ir
    }

    #[test]
    fn cloning_is_deterministic_bounded_and_does_not_reclone_helpers() {
        for (operations, expected) in [(8, 4), (127, 3), (128, 0)] {
            let context = Context::create();
            let ir = budget_fixture(operations);
            let mut module = parse(&context, &ir);
            let mut repeat = parse(&context, &ir);
            let before: usize = module.get_functions().map(instruction_count).sum();
            let stats =
                transform(&context, &mut module, &mut StdRng::seed_from_u64(42), None).unwrap();
            transform(&context, &mut repeat, &mut StdRng::seed_from_u64(42), None).unwrap();
            assert_eq!(stats.functions, expected);
            assert_eq!(stats.calls, expected as u64);
            assert!(stats.instructions <= MAX_ADDED_INSTRUCTIONS);
            let after: usize = module.get_functions().map(instruction_count).sum();
            assert_eq!(after - before, stats.instructions);
            assert_eq!(module.print_to_string(), repeat.print_to_string());
            if expected > 0 {
                let noinline = inkwell::attributes::Attribute::get_named_enum_kind_id("noinline");
                let alwaysinline =
                    inkwell::attributes::Attribute::get_named_enum_kind_id("alwaysinline");
                for name in ["f0", "f0.lyra_clone"] {
                    let function = module.get_function(name).unwrap();
                    assert!(function
                        .get_enum_attribute(inkwell::attributes::AttributeLoc::Function, noinline)
                        .is_some());
                    assert!(function
                        .get_enum_attribute(
                            inkwell::attributes::AttributeLoc::Function,
                            alwaysinline
                        )
                        .is_none());
                }
            }
        }
    }

    #[test]
    fn unproven_operands_do_not_gain_freeze_or_clones() {
        let context = Context::create();
        let ir = budget_fixture(8).replace("noundef ", "");
        let mut module = parse(&context, &ir);
        let before = module.print_to_string();
        let mut counts = Counts::default();
        let stats = transform(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(0),
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(stats.functions, 0);
        assert_eq!(counts.skip_reasons.get("no_diversification"), Some(&6));
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn tier66_clones_unused_personality_leaf_with_invoke_callers() {
        let context = Context::create();
        let ir = r#"
            declare i32 @rust_eh_personality(...)

            ; Call-free leaf with unused frontend personality (common in rustc IR).
            define internal i32 @leaf_with_pers(i32 noundef %a, i32 noundef %b) personality ptr @rust_eh_personality {
            entry:
                %x = add i32 %a, %b
                %y = xor i32 %x, %a
                ret i32 %y
            }

            define i32 @driver(i32 noundef %a, i32 noundef %b) personality ptr @rust_eh_personality {
            entry:
                %r1 = call i32 @leaf_with_pers(i32 noundef %a, i32 noundef %b)
                %r2 = invoke i32 @leaf_with_pers(i32 noundef %b, i32 noundef %a)
                    to label %ok unwind label %lpad
            ok:
                %sum = add i32 %r1, %r2
                ret i32 %sum
            lpad:
                %lp = landingpad { ptr, i32 } cleanup
                resume { ptr, i32 } %lp
            }
        "#;
        let mut module = parse(&context, ir);
        let stats = transform(&context, &mut module, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(stats.functions, 1);
        assert_eq!(stats.calls, 1);
        assert!(module.get_function("leaf_with_pers.lyra_clone").is_some());
        module.verify().unwrap();
    }
}
