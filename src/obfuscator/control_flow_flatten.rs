// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Bounded whole-function dispatcher flattening. LLVM's stack-demotion utilities
//! preserve cross-block SSA values and PHIs before edges are redirected. Each
//! invocation owns its state/spill slots; no globals, volatile operations, or
//! freeze instructions are introduced. Unsupported functions stay intact.

use anyhow::{ensure, Result};
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::AsValueRef;
use llvm_sys::prelude::LLVMValueRef;
use rand::RngExt;

use super::coverage::{self, Counts};
use super::{seed, util};

const MAX_FUNCTIONS: usize = 4;
const REASONS: [&str; 9] = [
    "unsafe_function",
    "block_budget",
    "instruction_budget",
    "unsupported_terminator",
    "unreachable_block",
    "unsupported_value",
    "spill_budget",
    "no_control_flow",
    "growth_budget",
];

// Fixed-width layout shared with control_flow_flatten.cpp.
#[repr(C)]
#[derive(Default)]
struct FlattenStats {
    reason: u64,
    blocks: u64,
    spill_slots: u64,
    instructions_added: u64,
}

unsafe extern "C" {
    fn lyra_flatten_function(function: LLVMValueRef, seed: u64, stats: *mut FlattenStats) -> i32;
}

#[derive(Default)]
struct Stats {
    functions: usize,
    blocks: u64,
    spill_slots: u64,
    instructions_added: u64,
}

pub fn apply<'ctx>(_context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    println!("[*] Applying Control-Flow Flattening...");
    let mut rng = seed::for_pass(
        "control_flow_flatten",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::default);
    let result = transform(module, &mut rng, counts.as_mut());
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
            counts.skip(
                "transformation_error",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        let extra = match &result {
            Ok(stats) => format!(
                "\"complete\":true,\"blocks_dispatched\":{},\"spill_slots\":{},\"instructions_added\":{},",
                stats.blocks, stats.spill_slots, stats.instructions_added
            ),
            Err(_) => "\"complete\":false,".to_owned(),
        };
        counts.emit(
            "control-flow-flatten",
            "functions",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    let stats = result?;
    println!(
        "        Flattened {} function(s), dispatched {} blocks, added {} spill slots and {} IR instructions",
        stats.functions, stats.blocks, stats.spill_slots, stats.instructions_added
    );
    Ok(())
}

fn transform(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
) -> Result<Stats> {
    let mut total = Stats::default();
    // Flattening adds blocks, never functions. No module-sized snapshot needed.
    for function in module.get_functions() {
        if function.count_basic_blocks() == 0 {
            continue;
        }
        if let Some(counts) = counts.as_deref_mut() {
            counts.considered += 1;
        }
        let skip = if util::should_skip_function(&function) {
            Some("function_exclusion")
        } else if total.functions == MAX_FUNCTIONS {
            Some("module_budget")
        } else {
            let mut stats = FlattenStats::default();
            // No instruction/block wrappers survive native SSA/CFG mutation.
            let status =
                unsafe { lyra_flatten_function(function.as_value_ref(), rng.random(), &mut stats) };
            ensure!(
                status == 0 || status == 1,
                "control-flow-flatten failed in {}",
                function.get_name().to_string_lossy()
            );
            if status == 0 {
                ensure!(
                    (1..=REASONS.len() as u64).contains(&stats.reason),
                    "invalid control-flow-flatten skip reason"
                );
                Some(REASONS[stats.reason as usize - 1])
            } else {
                ensure!(
                    stats.reason == 0
                        && (3..=64).contains(&stats.blocks)
                        && stats.spill_slots <= 32
                        && stats.instructions_added <= 512,
                    "control-flow-flatten bridge exceeded its bounds"
                );
                total.functions += 1;
                total.blocks += stats.blocks;
                total.spill_slots += stats.spill_slots;
                total.instructions_added += stats.instructions_added;
                if let Some(counts) = counts.as_deref_mut() {
                    counts.eligible += 1;
                    counts.transformed += 1;
                }
                None
            }
        };
        if let (Some(reason), Some(counts)) = (skip, counts.as_deref_mut()) {
            counts.skip(reason, 1);
        }
    }
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("control-flow-flatten verification failed: {error}"))?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::InstructionOpcode;
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "control-flow-flatten-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    fn opcode_count(module: &Module<'_>, opcode: InstructionOpcode) -> usize {
        module
            .get_functions()
            .flat_map(|function| function.get_basic_block_iter())
            .flat_map(|block| block.get_instructions())
            .filter(|inst| inst.get_opcode() == opcode)
            .count()
    }

    #[test]
    fn native_loop_phi_diamond_memory_and_float_results() {
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            for seed in [0, 1, 42] {
                let context = Context::create();
                let mut module = parse(
                    &context,
                    include_str!("../../tests/control_flow_flattening.ir"),
                );
                util::set_native_test_target(&module);
                let baseline = module.clone();
                let reference = baseline.create_jit_execution_engine(level).unwrap();
                let globals = module.get_globals().count();
                let mut counts = Counts::default();
                let stats = transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts),
                )
                .unwrap();
                assert_eq!(stats.functions, 3);
                assert_eq!(counts.considered, counts.transformed + counts.skipped);
                assert_eq!(counts.transformed, 3);
                assert_eq!(
                    module.get_globals().count(),
                    globals,
                    "state must not be global"
                );
                assert_eq!(opcode_count(&module, InstructionOpcode::Switch), 3);
                assert_eq!(opcode_count(&module, InstructionOpcode::Phi), 0);
                assert_eq!(opcode_count(&module, InstructionOpcode::Freeze), 0);
                assert_eq!(opcode_count(&module, InstructionOpcode::AtomicRMW), 1);
                let engine = module.create_jit_execution_engine(level).unwrap();
                unsafe {
                    type Main = unsafe extern "C" fn() -> i32;
                    assert_eq!(reference.get_function::<Main>("main").unwrap().call(), 0);
                    assert_eq!(engine.get_function::<Main>("main").unwrap().call(), 0);
                    type Loop = unsafe extern "C" fn(i32) -> i32;
                    let plain_loop = reference.get_function::<Loop>("loop_phi").unwrap();
                    let flat_loop = engine.get_function::<Loop>("loop_phi").unwrap();
                    for n in [-3, 0, 1, 2, 3, 7, 32, 1000] {
                        let expected: i32 = (0..n).map(|i| if i % 2 == 0 { 1 } else { 2 }).sum();
                        assert_eq!(plain_loop.call(n), expected);
                        assert_eq!(flat_loop.call(n), expected);
                    }
                    type Diamond =
                        unsafe extern "C" fn(bool, i32, *mut i32, *mut i32, *mut i32) -> i32;
                    let plain_diamond = reference.get_function::<Diamond>("diamond").unwrap();
                    let flat_diamond = engine.get_function::<Diamond>("diamond").unwrap();
                    for choose in [false, true] {
                        for x in [i32::MIN, -20, 0, 3, i32::MAX] {
                            for initial in [i32::MIN, 10, i32::MAX] {
                                let base = x.wrapping_add(17);
                                let value = if choose {
                                    base.wrapping_add(5)
                                } else {
                                    base ^ 90
                                };
                                for call in [&plain_diamond, &flat_diamond] {
                                    let (mut left, mut right, mut count) = (5, 7, initial);
                                    assert_eq!(
                                        call.call(choose, x, &mut left, &mut right, &mut count),
                                        initial.wrapping_add(value)
                                    );
                                    assert_eq!(
                                        (left, right),
                                        if choose { (value, 7) } else { (5, value) }
                                    );
                                    assert_eq!(count, initial.wrapping_add(1));
                                }
                            }
                        }
                    }
                    type Floating = unsafe extern "C" fn(bool, f64, f64) -> f64;
                    let plain_float = reference.get_function::<Floating>("floating").unwrap();
                    let flat_float = engine.get_function::<Floating>("floating").unwrap();
                    for choose in [false, true] {
                        for (a, b) in [
                            (-0.0, 1.0),
                            (-0.0, -0.0),
                            (1.5, 2.25),
                            (f64::MIN_POSITIVE, -f64::MIN_POSITIVE),
                            (f64::MAX, 0.5),
                            (f64::INFINITY, f64::NEG_INFINITY),
                            (f64::NAN, 1.0),
                        ] {
                            let expected = if choose { a + b } else { a * b };
                            for actual in [
                                plain_float.call(choose, a, b),
                                flat_float.call(choose, a, b),
                            ] {
                                if expected.is_nan() {
                                    assert!(actual.is_nan());
                                } else {
                                    assert_eq!(actual.to_bits(), expected.to_bits());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn recursive_calls_keep_per_invocation_dispatch_state() {
        let ir = r#"
            define i32 @recurse(i32 %n) noinline {
            entry:
                %stop = icmp sle i32 %n, 0
                br i1 %stop, label %base, label %work
            base:
                ret i32 0
            work:
                %next = sub i32 %n, 1
                %previous = call i32 @recurse(i32 %next)
                %sum = add i32 %previous, %n
                br label %exit
            exit:
                ret i32 %sum
            }
        "#;
        for seed in [0, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            assert_eq!(
                transform(&mut module, &mut StdRng::seed_from_u64(seed), None)
                    .unwrap()
                    .functions,
                1
            );
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let call = engine
                    .get_function::<unsafe extern "C" fn(i32) -> i32>("recurse")
                    .unwrap();
                for n in [0, 1, 2, 7, 20] {
                    assert_eq!(call.call(n), n * (n + 1) / 2);
                }
            }
        }
    }

    fn diamond(name: &str, attributes: &str, entry: &str) -> String {
        format!(
            "define i32 @{name}(i32 %x) {attributes} {{\nentry:\n{entry}\n\
             %c = icmp sgt i32 %x, 0\nbr i1 %c, label %yes, label %no\n\
             yes:\n%a = add i32 %x, 3\nbr label %join\n\
             no:\n%b = xor i32 %x, 7\nbr label %join\n\
             join:\n%r = phi i32 [ %a, %yes ], [ %b, %no ]\nret i32 %r\n}}\n"
        )
    }

    #[test]
    fn unsupported_cfg_and_frame_contracts_stay_intact() {
        let plain = diamond("candidate", "", "");
        let mut inputs = vec![
            "@address = global ptr blockaddress(@candidate, %yes)\n".to_owned() + &plain,
            diamond("candidate", "section \".text.lyra.preinit\"", ""),
            diamond("candidate", "", "%dynamic = alloca i8, i32 %x"),
            diamond("candidate", "", "") + "\n",
            "declare ptr @llvm.returnaddress(i32 immarg)\n".to_owned()
                + &diamond(
                    "candidate",
                    "",
                    "%frame = call ptr @llvm.returnaddress(i32 0)",
                ),
        ];
        inputs[3] = plain.replace(
            "br i1 %c, label %yes, label %no",
            "switch i32 %x, label %no [ i32 0, label %yes ]",
        );
        inputs.push(plain.replace("yes:\n", "dead:\nret i32 42\nyes:\n"));
        inputs.push(plain.replace("i32 %x)", "i32 %x, ...)"));
        for ir in inputs {
            let context = Context::create();
            let mut module = parse(&context, &ir);
            let before = module.print_to_string();
            let mut counts = Counts::default();
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(0),
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(stats.functions, 0);
            assert_eq!(counts.considered, counts.skipped);
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn state_ids_are_seeded_and_function_growth_is_bounded() {
        let source: String = (0..6).map(|i| diamond(&format!("f{i}"), "", "")).collect();
        let context = Context::create();
        let mut module = parse(&context, &source);
        let mut repeat = parse(&context, &source);
        let mut other_seed = parse(&context, &source);
        let mut counts = Counts::default();
        let stats = transform(
            &mut module,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
        )
        .unwrap();
        transform(&mut repeat, &mut StdRng::seed_from_u64(42), None).unwrap();
        transform(&mut other_seed, &mut StdRng::seed_from_u64(43), None).unwrap();
        assert_eq!(stats.functions, MAX_FUNCTIONS);
        assert_eq!(
            opcode_count(&module, InstructionOpcode::Switch),
            MAX_FUNCTIONS
        );
        assert_eq!(counts.skip_reasons.get("module_budget"), Some(&2));
        assert!(stats.instructions_added <= 2048);
        assert!(stats.spill_slots <= 4 * 32);
        assert_eq!(module.print_to_string(), repeat.print_to_string());
        assert_ne!(module.print_to_string(), other_seed.print_to_string());
    }

    #[test]
    fn spill_and_instruction_budgets_reject_before_mutation() {
        let mut phis = String::new();
        for i in 0..33 {
            phis.push_str(&format!(
                "%p{i} = phi i32 [ {i}, %yes ], [ {}, %no ]\n",
                i + 1
            ));
        }
        phis.push_str("%s0 = add i32 %p0, %p1\n");
        for i in 2..33 {
            phis.push_str(&format!("%s{} = add i32 %s{}, %p{i}\n", i - 1, i - 2));
        }
        let spill_source = diamond("candidate", "", "").replace(
            "%r = phi i32 [ %a, %yes ], [ %b, %no ]\nret i32 %r",
            &(phis + "ret i32 %s31"),
        );
        let instructions: String = (0..257)
            .map(|i| format!("%v{i} = add i32 %x, {i}\n"))
            .collect();
        let large_source = diamond("candidate", "", &instructions);
        for (source, reason) in [
            (spill_source, "spill_budget"),
            (large_source, "instruction_budget"),
        ] {
            let context = Context::create();
            let mut module = parse(&context, &source);
            let before = module.print_to_string();
            let mut counts = Counts::default();
            assert_eq!(
                transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(0),
                    Some(&mut counts)
                )
                .unwrap()
                .functions,
                0
            );
            assert_eq!(counts.skip_reasons.get(reason), Some(&1));
            assert_eq!(module.print_to_string(), before);
        }
    }
}
