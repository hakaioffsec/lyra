// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pure arithmetic guards for existing conditional branches, not bogus CFGs.
//!
//! For a defined w-bit parameter, z = (x xor salt) & (2^(w/2)-1). Therefore
//! z*z < 2^w: the square is an ordinary unsigned square, not a wrapped product.
//! Its remainder modulo 3, 5, or 7 cannot be a quadratic non-residue of that
//! prime. Comparing against a non-residue yields a known true/false predicate.
//! Combine it with the original condition using AND true / OR false. The old
//! condition is used once, so its undef/poison behavior is not strengthened.
//!
//! No branch targets, PHIs, ABI, metadata, memory effects, or call sites change.
//! There are no added globals, volatile accesses, traps, calls, or freeze.
//! Recognizing the arithmetic invariant recovers the original condition.

use anyhow::{ensure, Result};
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::builder::Builder;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::{
    AsValueRef, BasicValueEnum, InstructionOpcode, InstructionValue, IntValue, Operand,
};
use inkwell::IntPredicate;
use rand::{seq::SliceRandom, RngExt};

use super::coverage::{self, Counts};
use super::{seed, util};

const FUNCTION_LIMIT: usize = 4;
const MODULE_LIMIT: usize = 32;
const MAX_NEW: usize = 6;
const NON_RESIDUES: [(u64, u64); 6] = [(3, 2), (5, 2), (5, 3), (7, 3), (7, 5), (7, 6)];

#[derive(Clone, Copy)]
struct Site<'ctx> {
    branch: InstructionValue<'ctx>,
    condition: IntValue<'ctx>,
}

#[derive(Clone, Copy)]
struct Recipe {
    salt: u64,
    modulus: u64,
    non_residue: u64,
    known_true: bool,
}

impl Recipe {
    fn sample(rng: &mut impl RngExt) -> Self {
        let (modulus, non_residue) = NON_RESIDUES[rng.random_range(0..NON_RESIDUES.len())];
        Self {
            // Keep the mixed input nontrivial even after truncation to i8.
            salt: rng.random::<u64>() | 1,
            modulus,
            non_residue,
            known_true: rng.random(),
        }
    }
}

#[derive(Default)]
struct Stats {
    functions: usize,
    guards: usize,
    true_predicates: usize,
    false_predicates: usize,
    instructions_added: usize,
}

pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    println!("[*] Applying Opaque Predicates...");
    let mut rng = seed::for_pass(
        "opaque_predicates",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::default);
    let result = transform(context, module, &mut rng, counts.as_mut());
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
            counts.skip(
                "pass_aborted",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        let extra = match &result {
            Ok(stats) => format!(
                "\"complete\":true,\"true_predicates\":{},\"false_predicates\":{},\"instructions_added\":{},",
                stats.true_predicates, stats.false_predicates, stats.instructions_added
            ),
            Err(_) => "\"complete\":false,".to_owned(),
        };
        counts.emit(
            "opaque-predicates",
            "conditional_branches",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    let stats = result?;
    println!(
        "        Guarded {} branch(es) in {} function(s), added {} IR instruction(s)",
        stats.guards, stats.functions, stats.instructions_added
    );
    Ok(())
}

fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
) -> Result<Stats> {
    let builder = context.create_builder();
    let noundef = Attribute::get_named_enum_kind_id("noundef");
    let exclusions = [
        "naked",
        "returns_twice",
        "convergent",
        "presplitcoroutine",
        "optnone",
    ]
    .map(Attribute::get_named_enum_kind_id);
    let mut stats = Stats::default();
    for function in module.get_functions() {
        let excluded = util::should_skip_function(&function)
            || exclusions.iter().any(|&kind| {
                function
                    .get_enum_attribute(AttributeLoc::Function, kind)
                    .is_some()
            })
            || function
                .get_string_attribute(AttributeLoc::Function, "thunk")
                .is_some();
        let mut sites = Vec::new();
        for block in function.get_basic_block_iter() {
            let Some(branch) = block.get_terminator() else {
                continue;
            };
            if branch.get_opcode() != InstructionOpcode::CondBr {
                continue;
            }
            if let Some(counts) = counts.as_deref_mut() {
                counts.considered += 1;
            }
            let reason = if excluded {
                Some("function_exclusion")
            } else if stats.guards == MODULE_LIMIT {
                Some("module_budget")
            } else {
                match (
                    branch.get_operand(0),
                    branch.get_operand(1),
                    branch.get_operand(2),
                ) {
                    (
                        Some(Operand::Value(BasicValueEnum::IntValue(condition))),
                        Some(Operand::Block(yes)),
                        Some(Operand::Block(no)),
                    ) if condition.get_type().get_bit_width() == 1 => {
                        if condition.is_const() {
                            Some("constant_condition")
                        } else if yes == no {
                            Some("identical_successors")
                        } else {
                            sites.push(Site { branch, condition });
                            None
                        }
                    }
                    _ => Some("unsupported_branch_shape"),
                }
            };
            if let (Some(reason), Some(counts)) = (reason, counts.as_deref_mut()) {
                counts.skip(reason, 1);
            }
        }
        if sites.is_empty() {
            continue;
        }
        // Parameters dominate every site. A noundef argument is sufficient proof
        // without relying on loads, ranges, control-dependent facts, or freeze.
        let inputs: Vec<IntValue<'ctx>> = function
            .get_param_iter()
            .enumerate()
            .filter_map(|(index, value)| {
                let BasicValueEnum::IntValue(value) = value else {
                    return None;
                };
                (matches!(value.get_type().get_bit_width(), 8 | 16 | 32 | 64)
                    && function
                        .get_enum_attribute(AttributeLoc::Param(index as u32), noundef)
                        .is_some())
                .then_some(value)
            })
            .collect();
        if inputs.is_empty() {
            if let Some(counts) = counts.as_deref_mut() {
                counts.skip("no_defined_integer_parameter", sites.len());
            }
            continue;
        }
        if let Some(counts) = counts.as_deref_mut() {
            counts.eligible += sites.len();
        }
        sites.shuffle(rng);
        let mut guarded = 0;
        for site in sites {
            let reason = if guarded == FUNCTION_LIMIT {
                Some("function_budget")
            } else if stats.guards == MODULE_LIMIT {
                Some("module_budget")
            } else {
                let input = inputs[rng.random_range(0..inputs.len())];
                let recipe = Recipe::sample(rng);
                let added = guard_branch(&builder, site, input, recipe)?;
                if added == 0 {
                    Some("predicate_folded")
                } else {
                    guarded += 1;
                    stats.guards += 1;
                    stats.instructions_added += added;
                    stats.true_predicates += usize::from(recipe.known_true);
                    stats.false_predicates += usize::from(!recipe.known_true);
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.transformed += 1;
                    }
                    None
                }
            };
            if let (Some(reason), Some(counts)) = (reason, counts.as_deref_mut()) {
                counts.skip(reason, 1);
            }
        }
        stats.functions += usize::from(guarded != 0);
    }
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("opaque-predicates verification failed: {error}"))?;
    Ok(stats)
}

fn guard_branch<'ctx>(
    builder: &Builder<'ctx>,
    site: Site<'ctx>,
    input: IntValue<'ctx>,
    recipe: Recipe,
) -> Result<usize> {
    let ty = input.get_type();
    let width = ty.get_bit_width();
    ensure!(
        matches!(width, 8 | 16 | 32 | 64),
        "unsupported opaque predicate input width"
    );
    let previous = site.branch.get_previous_instruction();
    builder.position_before(&site.branch);
    let mixed = builder.build_xor(input, ty.const_int(recipe.salt, false), "")?;
    let bounded = builder.build_and(mixed, ty.const_int((1u64 << (width / 2)) - 1, false), "")?;
    // No overflow flags: bounding is the proof that modular multiplication here
    // equals the mathematical square required by the quadratic-residue theorem.
    let square = builder.build_int_mul(bounded, bounded, "")?;
    let residue =
        builder.build_int_unsigned_rem(square, ty.const_int(recipe.modulus, false), "")?;
    let predicate = builder.build_int_compare(
        if recipe.known_true {
            IntPredicate::NE
        } else {
            IntPredicate::EQ
        },
        residue,
        ty.const_int(recipe.non_residue, false),
        "",
    )?;
    let guarded = if recipe.known_true {
        builder.build_and(site.condition, predicate, "")?
    } else {
        builder.build_or(site.condition, predicate, "")?
    };
    let mut inserted = [None; MAX_NEW];
    let mut added = 0;
    let mut current = site.branch.get_previous_instruction();
    while current != previous {
        let instruction =
            current.ok_or_else(|| anyhow::anyhow!("lost opaque predicate insertion boundary"))?;
        ensure!(
            added < MAX_NEW,
            "opaque predicate instruction budget exceeded"
        );
        inserted[added] = Some(instruction);
        added += 1;
        current = instruction.get_previous_instruction();
    }
    if guarded == site.condition {
        for instruction in inserted[..added].iter().flatten() {
            unsafe { llvm_sys::core::LLVMInstructionEraseFromParent(instruction.as_value_ref()) };
        }
        return Ok(0);
    }
    ensure!(added != 0, "opaque predicate did not create a condition");
    // Keep the original instruction and both successor operands, including its
    // branch weights, loop metadata, debug location, and PHI predecessor edges.
    ensure!(
        site.branch.set_operand(0, guarded),
        "cannot install opaque predicate condition"
    );
    builder.clear_insertion_position();
    Ok(added)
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
                "opaque-predicates-test",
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

    fn instruction_count(module: &Module<'_>) -> usize {
        module
            .get_functions()
            .flat_map(|function| function.get_basic_block_iter())
            .map(|block| block.get_instructions().count())
            .sum()
    }

    #[test]
    fn residue_recipes_and_square_bounds_are_valid() {
        for (prime, forbidden) in NON_RESIDUES {
            assert!(prime > 1 && forbidden < prime);
            for residue in 0..prime {
                assert_ne!(residue * residue % prime, forbidden);
            }
        }
        for width in [8, 16, 32, 64] {
            let bound = (1u128 << (width / 2)) - 1;
            assert!(bound * bound < (1u128 << width));
        }
    }

    #[test]
    fn native_all_recipes_preserve_both_branch_outcomes_and_metadata() {
        let mut ir = String::new();
        let mut recipes = Vec::new();
        for width in [8, 16, 32, 64] {
            for (modulus, non_residue) in NON_RESIDUES {
                for known_true in [false, true] {
                    let name = format!("guard{}", recipes.len());
                    let narrow = if width == 64 {
                        String::new()
                    } else {
                        format!("%input = trunc i64 %raw to i{width}\n")
                    };
                    ir.push_str(&format!(
                        "define i64 @{name}(i64 noundef %raw, i1 %condition) {{\n\
                         entry:\n{narrow}br i1 %condition, label %yes, label %no, !prof !0\n\
                         yes:\nret i64 11\nno:\nret i64 29\n}}\n"
                    ));
                    recipes.push((
                        name,
                        width,
                        Recipe {
                            salt: 0x9e3779b97f4a7c15,
                            modulus,
                            non_residue,
                            known_true,
                        },
                    ));
                }
            }
        }
        ir.push_str("!0 = !{!\"branch_weights\", i32 80, i32 20}\n");
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let module = parse(&context, &ir);
            util::set_native_test_target(&module);
            let baseline = module.clone();
            let reference = baseline.create_jit_execution_engine(level).unwrap();
            let builder = context.create_builder();
            let profile_kind = context.get_kind_id("prof");
            for (name, width, recipe) in &recipes {
                let function = module.get_function(name).unwrap();
                let entry = function.get_first_basic_block().unwrap();
                let branch = entry.get_terminator().unwrap();
                let condition = function.get_nth_param(1).unwrap().into_int_value();
                let input = if *width == 64 {
                    function.get_first_param().unwrap().into_int_value()
                } else {
                    unsafe { IntValue::new(entry.get_first_instruction().unwrap().as_value_ref()) }
                };
                let yes = branch.get_operand(1);
                let no = branch.get_operand(2);
                let metadata = branch.get_metadata(profile_kind);
                let added =
                    guard_branch(&builder, Site { branch, condition }, input, *recipe).unwrap();
                assert!((1..=MAX_NEW).contains(&added));
                assert_eq!(branch.get_operand(1), yes);
                assert_eq!(branch.get_operand(2), no);
                assert_eq!(branch.get_metadata(profile_kind), metadata);
            }
            module.verify().unwrap();
            let engine = module.create_jit_execution_engine(level).unwrap();
            for (name, width, _) in &recipes {
                type Call = unsafe extern "C" fn(u64, bool) -> u64;
                let original = unsafe { reference.get_function::<Call>(name).unwrap() };
                let guarded = unsafe { engine.get_function::<Call>(name).unwrap() };
                let mask = u64::MAX >> (64 - width);
                let values: Vec<u64> = if *width <= 16 {
                    (0..=mask).collect()
                } else {
                    vec![
                        0,
                        1,
                        mask >> 1,
                        (mask >> 1) + 1,
                        mask - 1,
                        mask,
                        0xAAAAAAAAAAAAAAAA & mask,
                        0x5555555555555555 & mask,
                    ]
                };
                for input in values {
                    for condition in [false, true] {
                        let expected = if condition { 11 } else { 29 };
                        unsafe {
                            assert_eq!(original.call(input, condition), expected);
                            assert_eq!(
                                guarded.call(input, condition),
                                expected,
                                "{name}, input={input}, condition={condition}, {level:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn native_fixture_preserves_phi_abi_memory_and_call_effects() {
        for seed in [0, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, include_str!("../../tests/opaque_predicates.ir"));
            util::set_native_test_target(&module);
            let baseline = module.clone();
            let reference = baseline
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let globals = module.get_globals().count();
            let opcodes = [
                InstructionOpcode::Phi,
                InstructionOpcode::Call,
                InstructionOpcode::Load,
                InstructionOpcode::Store,
                InstructionOpcode::AtomicRMW,
                InstructionOpcode::Alloca,
                InstructionOpcode::Freeze,
            ];
            let before = opcodes.map(|opcode| opcode_count(&module, opcode));
            let mut counts = Counts::default();
            let stats = transform(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(stats.guards, 4);
            assert_eq!(stats.true_predicates + stats.false_predicates, 4);
            assert_eq!(counts.considered, counts.transformed + counts.skipped);
            assert_eq!(module.get_globals().count(), globals);
            assert_eq!(opcodes.map(|opcode| opcode_count(&module, opcode)), before);
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type Main = unsafe extern "C" fn() -> i32;
                assert_eq!(reference.get_function::<Main>("main").unwrap().call(), 0);
                assert_eq!(engine.get_function::<Main>("main").unwrap().call(), 0);
            }
        }
    }

    fn simple_function(parameter: &str, attributes: &str, condition: &str, no: &str) -> String {
        format!(
            "define i32 @candidate({parameter}, i1 %condition) {attributes} {{\n\
             entry:\nbr i1 {condition}, label %yes, label %{no}\n\
             yes:\nret i32 11\nno:\nret i32 29\n}}\n"
        )
    }

    #[test]
    fn unsupported_inputs_and_trivial_branches_stay_intact() {
        for ir in [
            simple_function("i32 %x", "", "%condition", "no"),
            simple_function("ptr noundef %x", "", "%condition", "no"),
            simple_function("i4 noundef %x", "", "%condition", "no"),
            simple_function("i128 noundef %x", "", "%condition", "no"),
            simple_function("i32 noundef %x", "optnone noinline", "%condition", "no"),
            simple_function("i32 noundef %x", "convergent", "%condition", "no"),
            simple_function("i32 noundef %x", "", "true", "no"),
            simple_function("i32 noundef %x", "", "undef", "no"),
            simple_function("i32 noundef %x", "", "poison", "no"),
            simple_function("i32 noundef %x", "", "%condition", "yes"),
        ] {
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
            assert_eq!(stats.guards, 0);
            assert_eq!(counts.considered, counts.skipped);
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn seeded_site_selection_obeys_function_and_module_budgets() {
        let mut ir = String::new();
        for function in 0..10 {
            ir.push_str(&format!("define i32 @f{function}(i32 noundef %x"));
            for site in 0..6 {
                ir.push_str(&format!(", i1 %c{site}"));
            }
            ir.push_str(") {\n");
            for site in 0..6 {
                ir.push_str(&format!(
                    "b{site}:\nbr i1 %c{site}, label %b{}, label %exit{site}\n",
                    site + 1
                ));
            }
            ir.push_str("b6:\nret i32 42\n");
            for site in 0..6 {
                ir.push_str(&format!("exit{site}:\nret i32 {site}\n"));
            }
            ir.push_str("}\n");
        }
        let context = Context::create();
        let mut module = parse(&context, &ir);
        let mut repeat = parse(&context, &ir);
        let mut other_seed = parse(&context, &ir);
        let before = instruction_count(&module);
        let mut counts = Counts::default();
        let stats = transform(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
        )
        .unwrap();
        transform(&context, &mut repeat, &mut StdRng::seed_from_u64(42), None).unwrap();
        transform(
            &context,
            &mut other_seed,
            &mut StdRng::seed_from_u64(43),
            None,
        )
        .unwrap();
        assert_eq!(counts.considered, 60);
        assert_eq!(counts.considered, counts.transformed + counts.skipped);
        assert_eq!(stats.guards, MODULE_LIMIT);
        assert!(counts.skip_reasons["function_budget"] > 0);
        assert!(counts.skip_reasons["module_budget"] > 0);
        assert!(stats.instructions_added <= MODULE_LIMIT * MAX_NEW);
        assert_eq!(
            instruction_count(&module) - before,
            stats.instructions_added
        );
        for function in module.get_functions() {
            let after: usize = function
                .get_basic_block_iter()
                .map(|block| block.get_instructions().count())
                .sum();
            assert!(after - 13 <= FUNCTION_LIMIT * MAX_NEW);
        }
        assert_eq!(module.print_to_string(), repeat.print_to_string());
        assert_ne!(module.print_to_string(), other_seed.print_to_string());
    }
}
