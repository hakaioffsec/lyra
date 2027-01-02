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
use std::collections::HashMap;

use super::coverage::{self, Counts};
use super::{seed, util};

pub(crate) const MARKER: &str = "lyra.flatten";

const MAX_FUNCTIONS: usize = 4;
const REASONS: [&str; 13] = [
    "unsafe_function",
    "block_budget",
    "instruction_budget",
    "unsupported_terminator",
    "unreachable_block",
    "unsupported_value",
    "spill_budget",
    "no_control_flow",
    "growth_budget",
    "switch_budget",
    "unsupported_switch",
    "already_flattened",
    "unsupported_target",
];

// Fixed-width layout shared with control_flow_flatten.cpp.
#[repr(C)]
#[derive(Default)]
struct FlattenStats {
    reason: u64,
    blocks: u64,
    spill_slots: u64,
    instructions_added: u64,
    source_switches: u64,
    source_switch_cases: u64,
    keyed_transitions: u64,
    dispatchers: u64,
}

unsafe extern "C" {
    fn lyra_flatten_function(
        function: LLVMValueRef,
        seed: u64,
        keyed: bool,
        distributed: bool,
        defined_vals: *const LLVMValueRef,
        num_defined_vals: usize,
        stats: *mut FlattenStats,
    ) -> i32;
}

#[derive(Default)]
struct Stats {
    functions: usize,
    blocks: u64,
    spill_slots: u64,
    instructions_added: u64,
    source_switches: u64,
    source_switch_cases: u64,
    keyed_functions: usize,
    keyed_transitions: u64,
    dispatchers: u64,
}

#[cfg(test)]
pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    apply_with_options(context, module, false, false)
}

pub fn apply_with_options<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    keyed: bool,
    distributed: bool,
) -> Result<()> {
    let _ = apply_with_report(context, module, keyed, distributed)?;
    Ok(())
}

pub(crate) fn apply_with_report<'ctx>(
    _context: &'ctx Context,
    module: &mut Module<'ctx>,
    keyed: bool,
    distributed: bool,
) -> Result<HashMap<LLVMValueRef, Option<&'static str>>> {
    tracing::debug!(target: "lyra::pass", pass = "control-flow-flatten", keyed = keyed, distributed = distributed, "applying pass");
    let mut rng = seed::for_pass(
        "control_flow_flatten",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::default);
    let mut outcomes = HashMap::new();
    let result = transform_with_all_options(
        module,
        &mut rng,
        keyed,
        distributed,
        counts.as_mut(),
        Some(&mut outcomes),
    );
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
            counts.skip(
                "transformation_error",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        let transformed_names: Vec<String> = module
            .get_functions()
            .filter(|f| outcomes.get(&f.as_value_ref()).is_some_and(Option::is_none))
            .map(|f| f.get_name().to_string_lossy().into_owned())
            .collect();
        let extra = match &result {
            Ok(stats) => format!(
                "\"complete\":true,\"blocks_dispatched\":{},\"spill_slots\":{},\"instructions_added\":{},\"source_switches\":{},\"source_switch_cases\":{},\"keyed_functions\":{},\"keyed_transitions\":{},\"dispatchers\":{},\"transformed_functions\":{},",
                stats.blocks,
                stats.spill_slots,
                stats.instructions_added,
                stats.source_switches,
                stats.source_switch_cases,
                stats.keyed_functions,
                stats.keyed_transitions,
                stats.dispatchers,
                coverage::json_string_array(&transformed_names),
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
    tracing::info!(
        target: "lyra::pass",
        blocks = stats.blocks,
        dispatchers = stats.dispatchers,
        spills = stats.spill_slots,
        ir_added = stats.instructions_added,
        "control-flow-flatten: flattened {} function(s)",
        stats.functions
    );
    Ok(outcomes)
}

#[cfg(test)]
fn transform(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
) -> Result<Stats> {
    transform_with_all_options(module, rng, false, false, counts, None)
}

#[cfg(test)]
fn transform_with_options(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    keyed: bool,
    counts: Option<&mut Counts>,
) -> Result<Stats> {
    transform_with_all_options(module, rng, keyed, false, counts, None)
}

fn transform_with_all_options(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    keyed: bool,
    distributed: bool,
    mut counts: Option<&mut Counts>,
    mut outcomes: Option<&mut HashMap<LLVMValueRef, Option<&'static str>>>,
) -> Result<Stats> {
    let mut total = Stats::default();
    let max_growth = if keyed { 1024 } else { 512 };
    // Flattening adds blocks, never functions. No module-sized snapshot needed.
    for function in module.get_functions() {
        if function.count_basic_blocks() == 0 {
            continue;
        }
        if let Some(counts) = counts.as_deref_mut() {
            counts.considered += 1;
        }
        let skip = if util::should_skip_function_allowing_eh(&function) {
            Some("function_exclusion")
        } else if total.functions == MAX_FUNCTIONS {
            Some("module_budget")
        } else {
            let defined_refs: Vec<LLVMValueRef> =
                super::mba::compute_defined_ints_for_fn(&function)
                    .into_iter()
                    .map(|v| v.as_value_ref())
                    .collect();
            let mut stats = FlattenStats::default();
            // No instruction/block wrappers survive native SSA/CFG mutation.
            let status = unsafe {
                lyra_flatten_function(
                    function.as_value_ref(),
                    rng.random(),
                    keyed,
                    distributed,
                    defined_refs.as_ptr(),
                    defined_refs.len(),
                    &mut stats,
                )
            };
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
                        && stats.instructions_added <= max_growth
                        && stats.source_switches <= 8
                        && stats.source_switch_cases <= 16 * stats.source_switches
                        && (!keyed || stats.keyed_transitions > 0)
                        && (keyed || stats.keyed_transitions == 0)
                        && if distributed {
                            (2..=3).contains(&stats.dispatchers)
                        } else {
                            stats.dispatchers == 1
                        },
                    "control-flow-flatten bridge exceeded its bounds"
                );
                total.functions += 1;
                total.blocks += stats.blocks;
                total.spill_slots += stats.spill_slots;
                total.instructions_added += stats.instructions_added;
                total.source_switches += stats.source_switches;
                total.source_switch_cases += stats.source_switch_cases;
                total.dispatchers += stats.dispatchers;
                if keyed {
                    total.keyed_functions += 1;
                    total.keyed_transitions += stats.keyed_transitions;
                }
                if let Some(counts) = counts.as_deref_mut() {
                    counts.eligible += 1;
                    counts.transformed += 1;
                }
                None
            }
        };
        if let Some(out) = outcomes.as_deref_mut() {
            out.insert(function.as_value_ref(), skip);
        }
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
            "%wide = zext i32 %x to i65\nswitch i65 %wide, label %no [ i65 0, label %yes ]",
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

    fn switch_diamond(name: &str, cases: usize) -> String {
        let cases: String = (0..cases)
            .map(|value| format!("i64 {value}, label %yes\n"))
            .collect();
        format!(
            "define i32 @{name}(i64 %x) {{\nentry:\n\
             switch i64 %x, label %no [ {cases} ]\n\
             yes:\nbr label %join\nno:\nbr label %join\n\
             join:\n%r = phi i32 [11, %yes], [22, %no]\nret i32 %r\n}}\n"
        )
    }

    fn default_switch_chain(switches: usize) -> String {
        let mut source = "define i32 @candidate(i1 %choose, i8 %x) {\nentry:\n\
                          br i1 %choose, label %s0, label %exit\n"
            .to_owned();
        for i in 0..switches {
            let next = if i + 1 == switches {
                "exit".to_owned()
            } else {
                format!("s{}", i + 1)
            };
            source.push_str(&format!("s{i}:\nswitch i8 %x, label %{next} []\n"));
        }
        source.push_str("exit:\nret i32 9\n}\n");
        source
    }

    #[test]
    fn native_switch_defaults_duplicates_loops_widths_and_effects() {
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            for seed in [0, 1, 42] {
                let context = Context::create();
                let mut module = parse(
                    &context,
                    include_str!("../../tests/control_flow_flattening_switch.ir"),
                );
                util::set_native_test_target(&module);
                let baseline = module.clone();
                let reference = baseline.create_jit_execution_engine(level).unwrap();
                let globals = module.get_globals().count();
                let stats = transform(&mut module, &mut StdRng::seed_from_u64(seed), None).unwrap();
                assert_eq!(
                    (
                        stats.functions,
                        stats.source_switches,
                        stats.source_switch_cases
                    ),
                    (4, 6, 26)
                );
                assert_eq!(module.get_globals().count(), globals);
                assert_eq!(opcode_count(&module, InstructionOpcode::Switch), 4);
                assert_eq!(opcode_count(&module, InstructionOpcode::Phi), 0);
                assert_eq!(opcode_count(&module, InstructionOpcode::Freeze), 0);
                let engine = module.create_jit_execution_engine(level).unwrap();
                unsafe {
                    type Main = unsafe extern "C" fn() -> i32;
                    assert_eq!(reference.get_function::<Main>("main").unwrap().call(), 0);
                    assert_eq!(engine.get_function::<Main>("main").unwrap().call(), 0);
                }
            }
        }
    }

    #[test]
    fn switch_limits_seeded_ids_and_repeat_application() {
        let context = Context::create();
        let source: String = (0..4)
            .map(|i| switch_diamond(&format!("f{i}"), 16))
            .collect();
        let mut module = parse(&context, &source);
        let mut repeat = parse(&context, &source);
        let stats = transform(&mut module, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(
            (
                stats.functions,
                stats.source_switches,
                stats.source_switch_cases
            ),
            (4, 4, 64)
        );
        assert!(
            stats.blocks <= 4 * 64
                && stats.spill_slots <= 4 * 32
                && stats.instructions_added <= 2048
        );
        transform(&mut repeat, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(module.print_to_string(), repeat.print_to_string());
        let before = module.print_to_string();
        let mut counts = Counts::default();
        let stats = transform(
            &mut module,
            &mut StdRng::seed_from_u64(1),
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(stats.functions, 0);
        assert_eq!(counts.skip_reasons.get("already_flattened"), Some(&4));
        assert_eq!(module.print_to_string(), before);

        let mut boundary = parse(&context, &default_switch_chain(8));
        let stats = transform(&mut boundary, &mut StdRng::seed_from_u64(0), None).unwrap();
        assert_eq!(
            (
                stats.functions,
                stats.source_switches,
                stats.source_switch_cases
            ),
            (1, 8, 0)
        );
    }

    #[test]
    fn unsupported_switches_and_expanded_cfg_budgets_leave_whole_functions_intact() {
        let context = Context::create();
        let small = switch_diamond("candidate", 1);
        let mut dispatcher_overflow = "define i32 @candidate(i64 %x) {\n".to_owned();
        for (label, default, case) in [
            ("entry", "a", "b"),
            ("a", "b", "c"),
            ("b", "c", "a"),
            ("c", "exit", "a"),
        ] {
            dispatcher_overflow.push_str(&format!("{label}:\nswitch i64 %x, label %{default} [\n"));
            for i in 0..16 {
                dispatcher_overflow.push_str(&format!("i64 {i}, label %{case}\n"));
            }
            dispatcher_overflow.push_str("]\n");
        }
        dispatcher_overflow.push_str("exit:\nret i32 0\n}\n");

        // 32 demotion spills are allowed, but their incoming copies/uses plus
        // switch edge splitting exceed the existing 512-instruction growth cap.
        let mut growth = "define i32 @candidate(i1 %choose, i8 %x) {\nentry:\n\
                          br i1 %choose, label %yes, label %no\nyes:\n\
                          switch i8 %x, label %join [\n"
            .to_owned();
        for i in 0..16 {
            growth.push_str(&format!("i8 {i}, label %join\n"));
        }
        growth.push_str("]\nno:\nswitch i8 %x, label %join []\njoin:\n");
        for i in 0..16 {
            let incoming = vec![format!("[{i}, %yes]"); 17].join(", ");
            growth.push_str(&format!("%p{i} = phi i32 {incoming}, [{}, %no]\n", i + 1));
        }
        growth.push_str("br label %exit\nexit:\n%u0 = add i32 %p0, %p1\n");
        for i in 1..200 {
            growth.push_str(&format!("%u{i} = add i32 %u{}, %p{}\n", i - 1, i % 16));
        }
        growth.push_str("ret i32 %u199\n}\n");

        for (source, reason) in [
            (switch_diamond("candidate", 17), "switch_budget"),
            (default_switch_chain(9), "switch_budget"),
            (small.replace("i64", "i65"), "unsupported_switch"),
            (
                small.replace("switch i64 %x", "switch i64 undef"),
                "unsupported_switch",
            ),
            (
                small.replace("switch i64 %x", "switch i64 poison"),
                "unsupported_switch",
            ),
            (
                small.replace("]\nyes:", "], !annotation !0\nyes:") + "!0 = !{!\"keep\"}\n",
                "unsupported_switch",
            ),
            (dispatcher_overflow, "block_budget"),
            (growth, "growth_budget"),
        ] {
            let mut module = parse(&context, &source);
            let before = module.print_to_string();
            let mut counts = Counts::default();
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(42),
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(
                (
                    stats.functions,
                    stats.source_switches,
                    stats.source_switch_cases
                ),
                (0, 0, 0),
                "{reason}"
            );
            assert_eq!(
                counts.skip_reasons.get(reason),
                Some(&1),
                "{reason}: {:?}",
                counts.skip_reasons
            );
            assert_eq!(module.print_to_string(), before, "{reason}");
        }
    }

    #[test]
    fn switch_debug_locations_survive_but_debug_records_reject() {
        let source = r#"
            define i32 @candidate(i32 %x) !dbg !4 {
            entry:
                switch i32 %x, label %no [i32 0, label %yes], !dbg !7, !prof !8
            yes: br label %join, !dbg !7
            no: br label %join, !dbg !7
            join: ret i32 1, !dbg !7
            }
            !llvm.dbg.cu = !{!0}
            !llvm.module.flags = !{!1}
            !0 = distinct !DICompileUnit(language: DW_LANG_C, file: !2, producer: "lyra-test", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
            !1 = !{i32 2, !"Debug Info Version", i32 3}
            !2 = !DIFile(filename: "switch.c", directory: ".")
            !3 = !DISubroutineType(types: !5)
            !4 = distinct !DISubprogram(name: "candidate", scope: !2, file: !2, line: 1, type: !3, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
            !5 = !{!6, !6}
            !6 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
            !7 = !DILocation(line: 2, column: 1, scope: !4)
            !8 = !{!"branch_weights", !"expected", i32 1, i32 9}
            !9 = !DILocalVariable(name: "x", arg: 1, scope: !4, file: !2, line: 1, type: !6)
        "#;
        let context = Context::create();
        let mut module = parse(&context, source);
        let entry = module
            .get_function("candidate")
            .unwrap()
            .get_first_basic_block()
            .unwrap();
        let debug = entry
            .get_terminator()
            .unwrap()
            .get_metadata(context.get_kind_id("dbg"))
            .unwrap();
        assert_eq!(
            transform(&mut module, &mut StdRng::seed_from_u64(0), None)
                .unwrap()
                .functions,
            1
        );
        assert_eq!(
            entry
                .get_terminator()
                .unwrap()
                .get_metadata(context.get_kind_id("dbg")),
            Some(debug)
        );
        // Old edge weights do not describe the new state-store/dispatcher edge.
        assert!(entry
            .get_terminator()
            .unwrap()
            .get_metadata(context.get_kind_id("prof"))
            .is_none());
        let with_record = source.replace(
            "entry:",
            "entry:\n #dbg_value(i32 %x, !9, !DIExpression(), !7)",
        );
        let mut module = parse(&context, &with_record);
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
        assert_eq!(counts.skip_reasons.get("unsupported_switch"), Some(&1));
        assert_eq!(module.print_to_string(), before);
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

    #[test]
    fn keyed_flattening_preserves_loops_switches_and_rejects_unsupported_targets() {
        // Verify keyed mode skips unsupported triples without mutating IR.
        {
            let context = Context::create();
            let mut module = parse(
                &context,
                include_str!("../../tests/control_flow_flattening.ir"),
            );
            module.set_triple(&inkwell::targets::TargetTriple::create(
                "riscv64-unknown-linux-gnu",
            ));
            let before = module.print_to_string();
            let mut counts = Counts::default();
            let stats = transform_with_options(
                &mut module,
                &mut StdRng::seed_from_u64(0),
                true,
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(stats.functions, 0);
            assert_eq!(stats.keyed_functions, 0);
            assert_eq!(stats.keyed_transitions, 0);
            assert_eq!(counts.skip_reasons.get("unsupported_target"), Some(&5));
            assert_eq!(module.print_to_string(), before);
        }
        // Verify keyed mode preserves native JIT results across loops/PHIs/switches.
        for seed in [0, 1, 42] {
            let context = Context::create();
            let mut module = parse(
                &context,
                include_str!("../../tests/control_flow_flattening.ir"),
            );
            util::set_native_test_target(&module);
            let baseline = module.clone();
            let reference = baseline
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let globals = module.get_globals().count();
            let mut counts = Counts::default();
            let stats = transform_with_options(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                true,
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(stats.functions, 3);
            assert_eq!(stats.keyed_functions, 3);
            assert!(stats.keyed_transitions >= 9);
            assert_eq!(module.get_globals().count(), globals);
            let ir = module.print_to_string().to_string();
            assert!(ir.contains("lyra.flatten.key"));
            assert!(ir.contains("lyra.flatten.opaque"));
            assert!(ir.contains("lyra.flatten.next.enc"));
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let ref_loop = reference
                    .get_function::<unsafe extern "C" fn(i32, i32) -> i32>("loop_phi")
                    .unwrap();
                let obf_loop = engine
                    .get_function::<unsafe extern "C" fn(i32, i32) -> i32>("loop_phi")
                    .unwrap();
                for a in [-5, 0, 1, 7, 15] {
                    for b in [-3, 0, 4, 11] {
                        assert_eq!(obf_loop.call(a, b), ref_loop.call(a, b));
                    }
                }
            }
        }
    }

    #[test]
    fn safe_intrinsics_and_small_aggregates_flatten_with_native_equivalence() {
        let ir = r#"
            declare i32 @llvm.bswap.i32(i32)
            declare i32 @llvm.ctlz.i32(i32, i1 immarg)
            declare i32 @llvm.cttz.i32(i32, i1 immarg)
            declare i32 @llvm.fshl.i32(i32, i32, i32)
            declare i32 @llvm.sadd.sat.i32(i32, i32)
            declare void @llvm.memcpy.p0.p0.i64(ptr noalias writeonly, ptr noalias readonly, i64, i1 immarg)
            declare void @llvm.memset.p0.i64(ptr writeonly, i8, i64, i1 immarg)

            define i32 @bit_and_sat(i32 %x, i32 %y) {
            entry:
                %c = icmp sgt i32 %x, %y
                br i1 %c, label %hi, label %lo
            hi:
                %sw = call i32 @llvm.bswap.i32(i32 %x)
                %rot = call i32 @llvm.fshl.i32(i32 %sw, i32 %y, i32 7)
                %lz = call i32 @llvm.ctlz.i32(i32 %rot, i1 false)
                %h = call i32 @llvm.sadd.sat.i32(i32 %rot, i32 %lz)
                br label %join
            lo:
                %tz = call i32 @llvm.cttz.i32(i32 %y, i1 false)
                %l = call i32 @llvm.sadd.sat.i32(i32 %x, i32 %tz)
                br label %join
            join:
                %r = phi i32 [ %h, %hi ], [ %l, %lo ]
                ret i32 %r
            }

            define i32 @mem_transfer(i1 %copy, ptr %dst, ptr %src) {
            entry:
                br i1 %copy, label %do_copy, label %do_fill
            do_copy:
                call void @llvm.memcpy.p0.p0.i64(ptr %dst, ptr %src, i64 8, i1 false)
                br label %done
            do_fill:
                call void @llvm.memset.p0.i64(ptr %dst, i8 90, i64 8, i1 false)
                br label %done
            done:
                %v = load i8, ptr %dst, align 1
                %z = zext i8 %v to i32
                ret i32 %z
            }

            define i64 @slice_pair_spill(i1 %choose, ptr %a, ptr %b, i64 %n) {
            entry:
                br i1 %choose, label %left, label %right
            left:
                %s0 = insertvalue { ptr, i64 } poison, ptr %a, 0
                %s1 = insertvalue { ptr, i64 } %s0, i64 %n, 1
                br label %join
            right:
                %n2 = add i64 %n, 1
                %t0 = insertvalue { ptr, i64 } poison, ptr %b, 0
                %t1 = insertvalue { ptr, i64 } %t0, i64 %n2, 1
                br label %join
            join:
                %agg = phi { ptr, i64 } [ %s1, %left ], [ %t1, %right ]
                %p = extractvalue { ptr, i64 } %agg, 0
                %len = extractvalue { ptr, i64 } %agg, 1
                %first = load i64, ptr %p, align 8
                %sum = add i64 %first, %len
                ret i64 %sum
            }
        "#;
        for keyed in [false, true] {
            for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
                for seed in [0, 1, 42] {
                    let context = Context::create();
                    let mut module = parse(&context, ir);
                    util::set_native_test_target(&module);
                    let baseline = module.clone();
                    let reference = baseline.create_jit_execution_engine(level).unwrap();
                    let stats = transform_with_options(
                        &mut module,
                        &mut StdRng::seed_from_u64(seed),
                        keyed,
                        None,
                    )
                    .unwrap();
                    assert_eq!(stats.functions, 3);
                    assert_eq!(opcode_count(&module, InstructionOpcode::Switch), 3);
                    assert_eq!(opcode_count(&module, InstructionOpcode::Phi), 0);
                    let engine = module.create_jit_execution_engine(level).unwrap();
                    unsafe {
                        type BitFn = unsafe extern "C" fn(i32, i32) -> i32;
                        let ref_bit = reference.get_function::<BitFn>("bit_and_sat").unwrap();
                        let obf_bit = engine.get_function::<BitFn>("bit_and_sat").unwrap();
                        for (x, y) in [
                            (0, 0),
                            (1, 0),
                            (i32::MAX, 100),
                            (i32::MIN, -100),
                            (0x12345678, 0x00ff00ff),
                        ] {
                            assert_eq!(obf_bit.call(x, y), ref_bit.call(x, y));
                        }
                        type MemFn = unsafe extern "C" fn(bool, *mut u8, *const u8) -> i32;
                        let ref_mem = reference.get_function::<MemFn>("mem_transfer").unwrap();
                        let obf_mem = engine.get_function::<MemFn>("mem_transfer").unwrap();
                        let src = [11u8, 22, 33, 44, 55, 66, 77, 88];
                        for copy in [false, true] {
                            let mut dst_ref = [0u8; 8];
                            let mut dst_obf = [0u8; 8];
                            assert_eq!(
                                obf_mem.call(copy, dst_obf.as_mut_ptr(), src.as_ptr()),
                                ref_mem.call(copy, dst_ref.as_mut_ptr(), src.as_ptr())
                            );
                            assert_eq!(dst_obf, dst_ref);
                        }
                        type SliceFn =
                            unsafe extern "C" fn(bool, *const i64, *const i64, i64) -> i64;
                        let ref_slice = reference
                            .get_function::<SliceFn>("slice_pair_spill")
                            .unwrap();
                        let obf_slice = engine.get_function::<SliceFn>("slice_pair_spill").unwrap();
                        let a = 1000i64;
                        let b = 2000i64;
                        for choose in [false, true] {
                            for n in [0i64, 7, -13] {
                                assert_eq!(
                                    obf_slice.call(choose, &a, &b, n),
                                    ref_slice.call(choose, &a, &b, n)
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn frame_intrinsics_and_oversized_or_empty_aggregates_stay_intact() {
        let context = Context::create();
        let lifetime = r#"
            declare void @llvm.lifetime.start.p0(ptr nocapture)
            define i32 @candidate(i32 %x) {
            entry:
                %slot = alloca i32, align 4
                call void @llvm.lifetime.start.p0(ptr %slot)
                %c = icmp sgt i32 %x, 0
                br i1 %c, label %yes, label %no
            yes:
                store i32 %x, ptr %slot
                br label %join
            no:
                store i32 7, ptr %slot
                br label %join
            join:
                %r = load i32, ptr %slot
                ret i32 %r
            }
        "#;
        let stacksave = r#"
            declare ptr @llvm.stacksave.p0()
            define i32 @candidate(i32 %x) {
            entry:
                %sp = call ptr @llvm.stacksave.p0()
                %c = icmp sgt i32 %x, 0
                br i1 %c, label %yes, label %no
            yes:
                br label %join
            no:
                br label %join
            join:
                %r = phi i32 [ %x, %yes ], [ 1, %no ]
                ret i32 %r
            }
        "#;
        let oversized_agg = r#"
            define i64 @candidate(i1 %c, i64 %x) {
            entry:
                br i1 %c, label %yes, label %no
            yes:
                %a0 = insertvalue { i64, i64, i64 } zeroinitializer, i64 %x, 0
                br label %join
            no:
                %b0 = insertvalue { i64, i64, i64 } zeroinitializer, i64 7, 1
                br label %join
            join:
                %agg = phi { i64, i64, i64 } [ %a0, %yes ], [ %b0, %no ]
                %r = extractvalue { i64, i64, i64 } %agg, 0
                ret i64 %r
            }
        "#;
        let empty_agg = r#"
            define i32 @candidate(i1 %c) {
            entry:
                br i1 %c, label %yes, label %no
            yes:
                br label %join
            no:
                br label %join
            join:
                %agg = phi {} [ zeroinitializer, %yes ], [ zeroinitializer, %no ]
                ret i32 1
            }
        "#;
        for (source, expected_reason) in [
            (lifetime, "unsafe_function"),
            (stacksave, "unsafe_function"),
            (oversized_agg, "unsupported_value"),
            (empty_agg, "unsupported_value"),
        ] {
            let mut module = parse(&context, source);
            util::set_native_test_target(&module);
            let before = module.print_to_string();
            let mut counts = Counts::default();
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(0),
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(stats.functions, 0, "{expected_reason}");
            assert_eq!(
                counts.skip_reasons.get(expected_reason),
                Some(&1),
                "{expected_reason}: {:?}",
                counts.skip_reasons
            );
            assert_eq!(module.print_to_string(), before, "{expected_reason}");
        }
    }

    #[test]
    fn distributed_keyed_flattening_creates_chained_dispatchers_and_preserves_semantics() {
        let context = Context::create();
        let ir = r#"
            define i32 @dist_loop(i32 %n, i32 %seed) {
            entry:
                %ok = icmp sgt i32 %n, 0
                br i1 %ok, label %loop, label %early
            early:
                %e = xor i32 %seed, 19
                br label %exit
            loop:
                %i = phi i32 [ 0, %entry ], [ %next_i, %latch ]
                %acc = phi i32 [ %seed, %entry ], [ %next_acc, %latch ]
                %m = and i32 %i, 3
                switch i32 %m, label %case_d [
                    i32 0, label %case_0
                    i32 1, label %case_1
                    i32 2, label %case_2
                ]
            case_0:
                %v0 = add i32 %acc, 7
                br label %latch
            case_1:
                %v1 = xor i32 %acc, 13
                br label %latch
            case_2:
                %v2 = mul i32 %acc, 3
                br label %latch
            case_d:
                %vd = sub i32 %acc, 5
                br label %latch
            latch:
                %next_acc = phi i32 [ %v0, %case_0 ], [ %v1, %case_1 ], [ %v2, %case_2 ], [ %vd, %case_d ]
                %next_i = add i32 %i, 1
                %done = icmp eq i32 %next_i, %n
                br i1 %done, label %exit, label %loop
            exit:
                %res = phi i32 [ %e, %early ], [ %next_acc, %latch ]
                ret i32 %res
            }
        "#;
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        for seed in [0u64, 1, 42] {
            let mut obf = parse(&context, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_all_options(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                true,
                true,
                None,
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert_eq!(stats.dispatchers, 3);
            let text = obf.print_to_string().to_string();
            assert!(text.contains("lyra.flatten.dispatch.0"));
            assert!(text.contains("lyra.flatten.dispatch.1"));
            assert!(text.contains("lyra.flatten.dispatch.2"));
            let obf_eng = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(i32, i32) -> i32;
                let p = plain_eng.get_function::<FnTy>("dist_loop").unwrap();
                let o = obf_eng.get_function::<FnTy>("dist_loop").unwrap();
                for (n, s) in [(-1, 5), (0, 11), (1, 3), (5, 17), (16, -9)] {
                    assert_eq!(o.call(n, s), p.call(n, s));
                }
            }
        }
    }

    #[test]
    fn tier57_flattens_unused_personality_itanium_eh_and_msvc_eh_entry_color() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        use inkwell::values::AnyValue;
        let ir = r#"
            declare i32 @__gxx_personality_v0(...)
            declare i32 @__CxxFrameHandler3(...)
            declare i32 @llvm.eh.typeid.for.p0(ptr)
            declare void @raii_dtor(ptr)
            @ti_int = external constant ptr

            define i32 @safe_step(i32 %x) noinline {
                %r = mul i32 %x, 3
                ret i32 %r
            }

            define i32 @unused_personality(i32 %x) personality ptr @__gxx_personality_v0 {
            entry:
                %c = icmp sgt i32 %x, 0
                br i1 %c, label %yes, label %no
            yes:
                %a = add i32 %x, 5
                br label %join
            no:
                %b = xor i32 %x, 9
                br label %join
            join:
                %r = phi i32 [ %a, %yes ], [ %b, %no ]
                ret i32 %r
            }

            define i32 @itanium_eh_flat(i32 %x, i1 %flag) personality ptr @__gxx_personality_v0 {
            entry:
                %e = invoke i32 @safe_step(i32 %x) to label %branch unwind label %lpad
            branch:
                br i1 %flag, label %yes, label %no
            yes:
                %y = invoke i32 @safe_step(i32 %e) to label %join unwind label %lpad
            no:
                %n = add i32 %e, 7
                br label %join
            join:
                %r = phi i32 [ %y, %yes ], [ %n, %no ]
                ret i32 %r
            lpad:
                %lp = landingpad { ptr, i32 }
                        cleanup
                        catch ptr @ti_int
                %sel = extractvalue { ptr, i32 } %lp, 1
                %tid = call i32 @llvm.eh.typeid.for.p0(ptr @ti_int)
                %hit = icmp eq i32 %sel, %tid
                br i1 %hit, label %caught, label %rethrow
            caught:
                ret i32 -1
            rethrow:
                resume { ptr, i32 } %lp
            }

            define i32 @msvc_eh_entry_flat(i32 %x) personality ptr @__CxxFrameHandler3 {
            entry:
                %slot = alloca i32, align 4
                store i32 %x, ptr %slot, align 4
                %v = invoke i32 @safe_step(i32 %x) to label %ok unwind label %cln
            ok:
                %c = icmp sgt i32 %v, 0
                br i1 %c, label %p, label %q
            p:
                %pv = add i32 %v, 11
                br label %end
            q:
                %qv = xor i32 %v, 23
                br label %end
            end:
                %r = phi i32 [ %pv, %p ], [ %qv, %q ], [ %cv, %cp_join ]
                ret i32 %r
            cln:
                %cpad = cleanuppad within none []
                call void @raii_dtor(ptr %slot) [ "funclet"(token %cpad) ]
                cleanupret from %cpad unwind label %cs
            cs:
                %sw = catchswitch within none [label %cp] unwind to caller
            cp:
                %pad = catchpad within %sw [ptr null, i32 64, ptr null]
                %flag = icmp slt i32 %x, 0
                br i1 %flag, label %cp_neg, label %cp_pos
            cp_neg:
                br label %cp_join
            cp_pos:
                br label %cp_join
            cp_join:
                %cv = phi i32 [ -7, %cp_neg ], [ -3, %cp_pos ]
                catchret from %pad to label %end
            }

            define i32 @msvc_eh_no_personality_fail_closed(i32 %x) {
            entry:
                %c = icmp sgt i32 %x, 0
                br i1 %c, label %a, label %b
            a:
                br label %done
            b:
                br label %done
            done:
                %r = phi i32 [ 1, %a ], [ 2, %b ]
                ret i32 %r
            }
        "#;
        let context = Context::create();
        for (keyed, distributed) in [(false, false), (true, false), (true, true)] {
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let mut counts = Counts::default();
            let stats = transform_with_all_options(
                &mut module,
                &mut StdRng::seed_from_u64(42),
                keyed,
                distributed,
                Some(&mut counts),
                None,
            )
            .unwrap();
            assert_eq!(
                stats.functions, 4,
                "keyed={keyed} distributed={distributed}"
            );
            module.verify().unwrap();
            let itanium_ir = module
                .get_function("itanium_eh_flat")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(itanium_ir.contains("lyra.flatten.invoke.cont"));
            assert!(itanium_ir.contains("landingpad"));

            let msvc_ir = module
                .get_function("msvc_eh_entry_flat")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                msvc_ir.contains("lyra.flatten.dispatch")
                    && msvc_ir.contains("lyra.flatten.invoke.cont")
                    && msvc_ir.contains("cleanuppad within none")
                    && msvc_ir.contains("catchswitch within none")
                    && msvc_ir.contains("catchpad within %sw")
                    && msvc_ir.contains("catchret from %pad")
                    && msvc_ir.contains("%cv = phi i32"),
                "Windows MSVC EH must flatten entry color while preserving funclets & funclet-internal PHIs:\n{msvc_ir}"
            );

            // Remove Windows MSVC EH stub before Mach-O/ELF MCJIT execution.
            unsafe {
                llvm_sys::core::LLVMDeleteFunction(
                    module
                        .get_function("msvc_eh_entry_flat")
                        .unwrap()
                        .as_value_ref(),
                );
            }
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let u = engine
                    .get_function::<unsafe extern "C" fn(i32) -> i32>("unused_personality")
                    .unwrap();
                assert_eq!(u.call(4), 9);
                assert_eq!(u.call(-2), -2 ^ 9);

                let f = engine
                    .get_function::<unsafe extern "C" fn(i32, bool) -> i32>("itanium_eh_flat")
                    .unwrap();
                for x in [-5, 0, 1, 7, 19] {
                    assert_eq!(f.call(x, true), x * 9);
                    assert_eq!(f.call(x, false), x * 3 + 7);
                }
            }
        }

        // Verify cross-target COFF x86-64 and ARM64 Windows MSVC lowering of flattened MSVC EH.
        util::init_llvm_test_targets();
        let msvc_only_ir = r#"
            declare i32 @__CxxFrameHandler3(...)
            declare void @raii_dtor(ptr)
            declare i32 @safe_step(i32)

            define i32 @msvc_eh_entry_flat(i32 %x) personality ptr @__CxxFrameHandler3 {
            entry:
                %slot = alloca i32, align 4
                store i32 %x, ptr %slot, align 4
                %v = invoke i32 @safe_step(i32 %x) to label %ok unwind label %cln
            ok:
                %c = icmp sgt i32 %v, 0
                br i1 %c, label %p, label %q
            p:
                %pv = add i32 %v, 11
                br label %end
            q:
                %qv = xor i32 %v, 23
                br label %end
            end:
                %r = phi i32 [ %pv, %p ], [ %qv, %q ], [ %cv, %cp_join ]
                ret i32 %r
            cln:
                %cpad = cleanuppad within none []
                call void @raii_dtor(ptr %slot) [ "funclet"(token %cpad) ]
                cleanupret from %cpad unwind label %cs
            cs:
                %sw = catchswitch within none [label %cp] unwind to caller
            cp:
                %pad = catchpad within %sw [ptr null, i32 64, ptr null]
                %flag = icmp slt i32 %x, 0
                br i1 %flag, label %cp_neg, label %cp_pos
            cp_neg:
                br label %cp_join
            cp_pos:
                br label %cp_join
            cp_join:
                %cv = phi i32 [ -7, %cp_neg ], [ -3, %cp_pos ]
                catchret from %pad to label %end
            }
        "#;
        for (triple_str, cpu) in [
            ("x86_64-pc-windows-msvc", "x86-64"),
            ("aarch64-pc-windows-msvc", "generic"),
        ] {
            let mut m = parse(&context, msvc_only_ir);
            let triple = TargetTriple::create(triple_str);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    cpu,
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st = transform_with_all_options(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                true,
                true,
                None,
                None,
            )
            .unwrap();
            assert_eq!(st.functions, 1, "triple={triple_str}");
            m.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(
                !obj.as_slice().is_empty(),
                "empty COFF object for {triple_str}"
            );
        }
    }

    #[test]
    fn tier53_flattens_with_lyra_value_barriers_while_rejecting_real_inline_asm() {
        use inkwell::values::AnyValue;
        let ir = r#"
            define i32 @with_barrier(i32 noundef %x, i1 %flag) {
            entry:
                %bar = call i32 asm "", "=r,0"(i32 %x) nounwind willreturn memory(none)
                br i1 %flag, label %yes, label %no
            yes:
                %a = add i32 %bar, 13
                br label %join
            no:
                %b = xor i32 %bar, 29
                br label %join
            join:
                %r = phi i32 [ %a, %yes ], [ %b, %no ]
                ret i32 %r
            }

            define i32 @with_real_asm(i32 noundef %x, i1 %flag) {
            entry:
                call void asm sideeffect "nop", ""()
                br i1 %flag, label %yes, label %no
            yes:
                %a = add i32 %x, 13
                br label %join
            no:
                %b = xor i32 %x, 29
                br label %join
            join:
                %r = phi i32 [ %a, %yes ], [ %b, %no ]
                ret i32 %r
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let real_before = module
            .get_function("with_real_asm")
            .unwrap()
            .print_to_string();
        let mut counts = Counts::default();
        let stats = transform_with_all_options(
            &mut module,
            &mut StdRng::seed_from_u64(42),
            true,
            true,
            Some(&mut counts),
            None,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        assert_eq!(counts.skip_reasons.get("unsafe_function"), Some(&1));
        assert_eq!(
            module
                .get_function("with_real_asm")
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
                .get_function::<unsafe extern "C" fn(i32, bool) -> i32>("with_barrier")
                .unwrap();
            assert_eq!(f.call(100, true), 113);
            assert_eq!(f.call(100, false), 100 ^ 29);
        }
    }

    #[test]
    fn tier83_keyed_flattening_nonlinear_ks_and_condition_coupled_key_lower_all_targets() {
        let ir = r#"
            define i32 @keyed_policy(i32 noundef %x, i32 noundef %y) {
            entry:
              %c1 = icmp sgt i32 %x, 10
              br i1 %c1, label %a, label %b
            a:
              %c2 = icmp slt i32 %y, 5
              br i1 %c2, label %c, label %d
            b:
              %v1 = xor i32 %x, %y
              br label %exit
            c:
              %v2 = add i32 %x, %y
              br label %exit
            d:
              %v3 = sub i32 %x, %y
              br label %exit
            exit:
              %r = phi i32 [ %v1, %b ], [ %v2, %c ], [ %v3, %d ]
              ret i32 %r
            }
        "#;
        let context = Context::create();
        for seed in [0u64, 1, 42] {
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let stats = transform_with_all_options(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                true,
                true,
                None,
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert_eq!(stats.keyed_functions, 1);
            assert!(stats.keyed_transitions >= 5);
            let text = module.print_to_string().to_string();
            assert!(
                text.contains("lyra.flatten.ks.sq"),
                "missing KS square:\n{text}"
            );
            assert!(
                text.contains("lyra.flatten.k.opaque"),
                "missing cond-coupled key barrier:\n{text}"
            );
            assert!(
                !text.contains("@llvm.trap"),
                "Tier 96 scalar keyed_policy must use silent data-bound return, not @llvm.trap:\n{text}"
            );
            assert!(
                text.contains("lyra.flatten.inv_b"),
                "missing silent integrity barrier in lyra.flatten.invalid:\n{text}"
            );
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let f = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(i32, i32) -> i32>("keyed_policy")
                    .unwrap()
            };
            for (x, y) in [(11i32, 4i32), (11, 5), (10, 4), (-5, 9), (100, -3)] {
                let expected = if x > 10 {
                    if y < 5 {
                        x.wrapping_add(y)
                    } else {
                        x.wrapping_sub(y)
                    }
                } else {
                    x ^ y
                };
                assert_eq!(unsafe { f.call(x, y) }, expected);
            }
        }
        util::init_llvm_test_targets();
        for (triple_str, cpu, dl) in [
            (
                "x86_64-unknown-linux-gnu",
                "x86-64",
                "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
            ),
            (
                "aarch64-apple-darwin",
                "apple-m1",
                "e-m:o-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-n32:64-S128-Fn32",
            ),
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
            let mut module = parse(&context, ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            module.set_triple(&triple);
            module.set_data_layout(&inkwell::targets::TargetData::create(dl).get_data_layout());
            transform_with_all_options(
                &mut module,
                &mut StdRng::seed_from_u64(42),
                true,
                true,
                None,
                None,
            )
            .unwrap();
            module.verify().unwrap();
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
                .write_to_memory_buffer(&module, inkwell::targets::FileType::Object)
                .unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn tier92_keyed_flatten_mixes_noundef_args_and_distinct_block_salts() {
        let ir = r#"
define i64 @t92_keyed_dyn(i64 noundef %x, i32 noundef %y) noinline {
entry:
  %c0 = icmp ugt i64 %x, 50
  br i1 %c0, label %hi, label %lo

hi:
  %c1 = icmp sgt i32 %y, 0
  br i1 %c1, label %hi_pos, label %hi_neg

hi_pos:
  %ext1 = sext i32 %y to i64
  %r1 = add i64 %x, %ext1
  br label %done

hi_neg:
  %ext2 = sext i32 %y to i64
  %r2 = sub i64 %x, %ext2
  br label %done

lo:
  %m = mul i64 %x, 3
  %r3 = xor i64 %m, 77
  br label %done

done:
  %res = phi i64 [ %r1, %hi_pos ], [ %r2, %hi_neg ], [ %r3, %lo ]
  ret i64 %res
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let mut obf = parse(&context, ir);
        super::super::util::set_native_test_target(&plain);
        super::super::util::set_native_test_target(&obf);
        let stats = transform_with_all_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            true,
            true,
            None,
            None,
        )
        .unwrap();
        assert_eq!(stats.keyed_functions, 1);
        obf.verify().unwrap();
        let text = obf.print_to_string().to_string();
        assert!(
            text.contains("lyra.flatten.key.arg"),
            "missing Tier 92 invocation-dynamic arg mixing in --flatten-keyed:\n{text}"
        );
        // Verify distinct per-block key-roll XOR constants across transitions.
        let block_salts: std::collections::HashSet<&str> = text
            .lines()
            .filter(|l| l.contains("lyra.flatten.k.base") || l.contains("lyra.flatten.k.next"))
            .filter_map(|l| l.split(", !").next().and_then(|s| s.rsplit(", ").next()))
            .collect();
        assert!(
            block_salts.len() >= 3,
            "expected distinct per-block key salts, got {block_salts:?}"
        );
        let p_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let o_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let pf = unsafe {
            p_eng
                .get_function::<unsafe extern "C" fn(u64, i32) -> u64>("t92_keyed_dyn")
                .unwrap()
        };
        let of = unsafe {
            o_eng
                .get_function::<unsafe extern "C" fn(u64, i32) -> u64>("t92_keyed_dyn")
                .unwrap()
        };
        for (x, y) in [
            (0u64, 0i32),
            (50, 5),
            (51, 5),
            (51, -7),
            (999, 123),
            (u64::MAX, -1),
        ] {
            assert_eq!(unsafe { of.call(x, y) }, unsafe { pf.call(x, y) });
        }
    }

    #[test]
    fn tier96_flatten_keyed_silent_scalar_and_fail_closed_pointer_returns() {
        use inkwell::values::AnyValue;
        let ir = r#"
            define void @k_void(i32 noundef %a, ptr %out) {
            entry:
              %c = icmp sgt i32 %a, 5
              br i1 %c, label %t, label %f
            t:
              %v1 = add i32 %a, 11
              store i32 %v1, ptr %out, align 4
              br label %exit
            f:
              %v2 = sub i32 %a, 7
              store i32 %v2, ptr %out, align 4
              br label %exit
            exit:
              ret void
            }

            define double @k_double(i32 noundef %a, double %x) {
            entry:
              %c = icmp sgt i32 %a, 0
              br i1 %c, label %t, label %f
            t:
              %v1 = fadd double %x, 1.5
              br label %exit
            f:
              %v2 = fsub double %x, 2.25
              br label %exit
            exit:
              %r = phi double [ %v1, %t ], [ %v2, %f ]
              ret double %r
            }

            define ptr @k_ptr(i32 noundef %a, ptr %p1, ptr %p2) {
            entry:
              %c = icmp eq i32 %a, 0
              br i1 %c, label %t, label %f
            t:
              br label %exit
            f:
              br label %exit
            exit:
              %r = phi ptr [ %p1, %t ], [ %p2, %f ]
              ret ptr %r
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let stats = transform_with_all_options(
            &mut module,
            &mut StdRng::seed_from_u64(42),
            true,
            true,
            None,
            None,
        )
        .unwrap();
        assert_eq!(stats.keyed_functions, 3);
        let void_ir = module
            .get_function("k_void")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !void_ir.contains("@llvm.trap"),
            "k_void should be silent:\n{void_ir}"
        );
        let dbl_ir = module
            .get_function("k_double")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !dbl_ir.contains("@llvm.trap"),
            "k_double should be silent:\n{dbl_ir}"
        );
        assert!(
            dbl_ir.contains("lyra.flatten.inv_b"),
            "k_double missing silent barrier:\n{dbl_ir}"
        );
        let ptr_ir = module
            .get_function("k_ptr")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            ptr_ir.contains("@llvm.trap"),
            "k_ptr must remain fail-closed:\n{ptr_ir}"
        );
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let f_dbl = unsafe {
            engine
                .get_function::<unsafe extern "C" fn(i32, f64) -> f64>("k_double")
                .unwrap()
        };
        assert_eq!(unsafe { f_dbl.call(1, 3.0) }, 4.5);
        assert_eq!(unsafe { f_dbl.call(-1, 3.0) }, 0.75);
    }

    #[test]
    fn flatten_keyed_and_distributed_cross_block_pred_history_entanglement_execute_exactly() {
        let ir = r#"
define i64 @cff_pred_history_loop(i64 noundef %a, i32 noundef %n, i32 noundef %mode) {
entry:
  %m = and i32 %mode, 3
  switch i32 %m, label %s3 [
    i32 0, label %s0
    i32 1, label %s1
    i32 2, label %s2
  ]
s0:
  %k0 = xor i64 %a, 11400714819323198485
  br label %loop
s1:
  %k1 = add i64 %a, 6364136223846793005
  br label %loop
s2:
  %k2 = mul i64 %a, 2862933555777941757
  br label %loop
s3:
  %k3 = sub i64 %a, 1442695040888963407
  br label %loop
loop:
  %i = phi i32 [ 0, %s0 ], [ 0, %s1 ], [ 0, %s2 ], [ 0, %s3 ], [ %in, %latch ]
  %acc = phi i64 [ %k0, %s0 ], [ %k1, %s1 ], [ %k2, %s2 ], [ %k3, %s3 ], [ %accn, %latch ]
  %odd = and i64 %acc, 1
  %is_odd = icmp ne i64 %odd, 0
  br i1 %is_odd, label %branch_t, label %branch_f
branch_t:
  %t1 = mul i64 %acc, 3
  %t2 = xor i64 %t1, 305419896
  br label %latch
branch_f:
  %f1 = lshr i64 %acc, 1
  %f2 = add i64 %f1, 1737075661
  br label %latch
latch:
  %accn = phi i64 [ %t2, %branch_t ], [ %f2, %branch_f ]
  %in = add i32 %i, 1
  %done = icmp sge i32 %in, %n
  br i1 %done, label %exit, label %loop
exit:
  ret i64 %accn
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let p_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type OracleFn = unsafe extern "C" fn(u64, i32, i32) -> u64;
        let pf = unsafe { p_eng.get_function::<OracleFn>("cff_pred_history_loop") }.unwrap();

        for &(seed, distributed) in &[(0u64, false), (42u64, false), (42u64, true)] {
            let mut obf = parse(&context, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_all_options(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                true,
                distributed,
                None,
                None,
            )
            .unwrap();
            assert_eq!(stats.keyed_functions, 1);
            if distributed {
                assert!(
                    stats.dispatchers >= 2,
                    "expected >=2 dispatchers in distributed mode"
                );
            }
            obf.verify().unwrap();
            let text = obf.print_to_string().to_string();
            assert!(
                text.contains("lyra.flatten.pred")
                    && text.contains("lyra.flatten.pmask")
                    && text.contains("lyra.flatten.p.next")
                    && text.contains("lyra.flatten.inv_mp"),
                "expected cross-block pipelined path-history state in --flatten-keyed (seed={seed}, dist={distributed}):\n{text}"
            );
            let o_eng = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let of = unsafe { o_eng.get_function::<OracleFn>("cff_pred_history_loop") }.unwrap();
            for &(a, n, mode) in &[
                (0u64, 1i32, 0i32),
                (1, 7, 1),
                (0x1234_5678_9abc_def0, 12, 2),
                (u64::MAX, 9, 3),
                (0xdead_beef_cafe_babe, 15, 7),
            ] {
                assert_eq!(
                    unsafe { of.call(a, n, mode) },
                    unsafe { pf.call(a, n, mode) },
                    "cff_pred_history_loop mismatch seed={seed}"
                );
            }
        }
    }

    #[test]
    fn target_l_cff_preserves_noundef_on_defined_spills_and_omits_unproven() {
        let ir = "\
            define i64 @defined_bounded_loop(i64 noundef %x, i64 noundef %steps) {\n\
            entry:\n\
              %m = and i64 %steps, 7\n\
              %lim = add nuw nsw i64 %m, 2\n\
              br label %loop\n\
            loop:\n\
              %i = phi i64 [ 0, %entry ], [ %next, %latch ]\n\
              %s = phi i64 [ %x, %entry ], [ %s2, %latch ]\n\
              %odd = and i64 %s, 1\n\
              %c = icmp eq i64 %odd, 0\n\
              br i1 %c, label %even, label %odd_b\n\
            even:\n\
              %se = mul i64 %s, 6364136223846793005\n\
              br label %latch\n\
            odd_b:\n\
              %so = xor i64 %s, 2685821657736338717\n\
              br label %latch\n\
            latch:\n\
              %s2 = phi i64 [ %se, %even ], [ %so, %odd_b ]\n\
              %next = add nuw nsw i64 %i, 1\n\
              %done = icmp eq i64 %next, %lim\n\
              br i1 %done, label %exit, label %loop\n\
            exit:\n\
              ret i64 %s2\n\
            }\n\
            define i64 @unproven_arg_branch(i64 %x, i64 noundef %sel) {\n\
            entry:\n\
              %c = icmp eq i64 %sel, 0\n\
              br i1 %c, label %b1, label %b2\n\
            b1:\n\
              %u1 = xor i64 %x, 12345\n\
              br label %join\n\
            b2:\n\
              %u2 = add i64 %x, 67890\n\
              br label %join\n\
            join:\n\
              %r = phi i64 [ %u1, %b1 ], [ %u2, %b2 ]\n\
              ret i64 %r\n\
            }\n";
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let stats = transform(&mut module, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(stats.functions, 2);
        module.verify().unwrap();

        let noundef_md = context.get_kind_id("noundef");
        let f_def = module.get_function("defined_bounded_loop").unwrap();
        assert!(
            f_def
                .get_string_attribute(
                    inkwell::attributes::AttributeLoc::Function,
                    "lyra.flatten.cold"
                )
                .is_some(),
            "small-bounded flattened loop should carry lyra.flatten.cold"
        );
        let def_noundef_loads = f_def
            .get_basic_block_iter()
            .flat_map(|bb| bb.get_instructions())
            .filter(|i| {
                i.get_opcode() == inkwell::values::InstructionOpcode::Load
                    && i.get_metadata(noundef_md).is_some()
            })
            .count();
        assert!(
            def_noundef_loads > 0,
            "defined_bounded_loop spill reloads should preserve !noundef"
        );

        let f_unp = module.get_function("unproven_arg_branch").unwrap();
        let unp_noundef_loads = f_unp
            .get_basic_block_iter()
            .flat_map(|bb| bb.get_instructions())
            .filter(|i| {
                i.get_opcode() == inkwell::values::InstructionOpcode::Load
                    && i.get_metadata(noundef_md).is_some()
            })
            .count();
        assert_eq!(
            unp_noundef_loads, 0,
            "unproven_arg_branch must not attach !noundef to unproven spill reloads"
        );
    }
}
