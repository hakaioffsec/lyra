// Copyright (c) 2025 Hakai Offensive Security.
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the
// Free Software Foundation, either version 3 or (at your option) any later
// version. See LICENSE and the generated-output permission in LICENSE-EXCEPTION.md.
//
// Shuffle Blocks pass (A2).
//
// What it does
// ------------
// For each eligible function, shuffles the *textual* order of its basic
// blocks while preserving control-flow semantics. The entry block always
// stays first (LLVM requires it); every other block is permuted by a
// seeded RNG.
//
// Why this works
// --------------
// LLVM IR always has explicit terminators (unconditional `br`, `br i1`,
// `switch`, `indirectbr`, `ret`, `unreachable`, `invoke`). There is no
// implicit fallthrough between textually adjacent blocks like there is
// in machine code. PHI-node operands are block-identity-based, not
// position-based, so reordering doesn't touch them.
//
// Final-code effects depend on LLVM's backend layout decisions. A textual
// permutation is not a guarantee of different bytes or failed function matching;
// measure the linked artifacts rather than inferring protection from moved blocks.

use anyhow::{ensure, Result};
use inkwell::basic_block::BasicBlock;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::FunctionValue;
use llvm_sys::prelude::LLVMModuleRef;
use rand::seq::SliceRandom;
use rand::{Rng, RngExt};

use crate::obfuscator::coverage::{self, Counts};
use crate::obfuscator::seed;
use crate::obfuscator::util::should_skip_function_allowing_eh;

/// Functions with fewer than this many basic blocks are left alone.
/// Shuffle only has meaning when there are at least two non-entry blocks
/// to permute.
const MIN_BLOCKS: usize = 3;

#[repr(C)]
#[derive(Default)]
struct ShuffleLayoutStats {
    functions_reordered: u64,
    instructions_reordered: u64,
    runs_reordered: u64,
}

unsafe extern "C" {
    fn lyra_shuffle_layout(module: LLVMModuleRef, seed: u64, stats: *mut ShuffleLayoutStats)
        -> i32;
}

#[cfg(test)]
pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    apply_with_options(context, module, false)
}

pub fn apply_with_options<'ctx>(
    _context: &'ctx Context,
    module: &mut Module<'ctx>,
    layout: bool,
) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "shuffle-blocks", layout = layout, "applying pass");

    let mut rng = seed::for_pass(
        "shuffle_blocks",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
    let (total_functions, total_blocks_moved) = transform(module, &mut rng, counts.as_mut());
    let mut layout_stats = ShuffleLayoutStats::default();
    if layout {
        let status =
            unsafe { lyra_shuffle_layout(module.as_mut_ptr(), rng.random(), &mut layout_stats) };
        ensure!(status == 0, "shuffle-layout bridge failed");
        module
            .verify()
            .map_err(|error| anyhow::anyhow!("shuffle-layout verification failed: {error}"))?;
    }

    tracing::info!(
        target: "lyra::pass",
        functions = total_functions,
        reordered = layout_stats.instructions_reordered,
        "shuffle-blocks: shuffled {} block(s)",
        total_blocks_moved
    );
    if let Some(counts) = counts {
        let extra = format!(
            "\"functions_reordered\":{},\"instructions_reordered\":{},\"runs_reordered\":{},",
            layout_stats.functions_reordered,
            layout_stats.instructions_reordered,
            layout_stats.runs_reordered
        );
        counts.emit(
            "shuffle-blocks",
            "functions_with_bodies",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    Ok(())
}

fn transform(
    module: &Module<'_>,
    rng: &mut impl Rng,
    mut counts: Option<&mut Counts>,
) -> (usize, usize) {
    let mut total_functions = 0usize;
    let mut total_blocks_moved = 0usize;
    let functions: Vec<_> = module.get_functions().collect();
    for function in functions {
        if let Some(counts) = counts.as_deref_mut() {
            if function.count_basic_blocks() != 0 {
                counts.considered += 1;
            }
        }
        if should_skip_function_allowing_eh(&function) {
            if let Some(counts) = counts.as_deref_mut() {
                if function.count_basic_blocks() != 0 {
                    counts.skip("function_exclusion", 1);
                }
            }
            continue;
        }

        let moved = shuffle_function_blocks(&function, rng);
        if let Some(counts) = counts.as_deref_mut() {
            if function.count_basic_blocks() < MIN_BLOCKS as u32 {
                counts.skip("fewer_than_three_blocks", 1);
            } else {
                counts.eligible += 1;
                if moved == 0 {
                    counts.skip("identity_permutation", 1);
                } else {
                    counts.transformed += 1;
                    counts.record_function(&function.get_name().to_string_lossy());
                }
            }
        }
        if moved > 0 {
            total_functions += 1;
            total_blocks_moved += moved;
        }
    }
    (total_functions, total_blocks_moved)
}

/// Permute the non-entry basic blocks of `function`. Returns the number
/// of blocks that ended up in a different textual position.
fn shuffle_function_blocks<'ctx>(function: &FunctionValue<'ctx>, rng: &mut impl Rng) -> usize {
    let blocks: Vec<BasicBlock<'ctx>> = function.get_basic_blocks();
    if blocks.len() < MIN_BLOCKS {
        return 0;
    }

    // The entry block must remain first. `get_first_basic_block()` gives
    // us that block; everything else is shufflable.
    let Some(entry) = function.get_first_basic_block() else {
        return 0;
    };

    let mut others: Vec<BasicBlock<'ctx>> = blocks.into_iter().filter(|b| *b != entry).collect();

    // Capture the original order so we can count how many positions
    // actually changed (Fisher-Yates can by chance produce the original
    // order on small sets; reporting the real delta is more honest).
    let original = others.clone();

    others.shuffle(rng);

    // Lay the shuffled order out after `entry` in sequence:
    //   entry -> others[0] -> others[1] -> ... -> others[n-1]
    //
    // `move_after(prev)` places `self` immediately after `prev`. Iterating
    // from the first shuffled block forward keeps `prev` correct because
    // we're building the final layout left-to-right.
    let mut prev = entry;
    for bb in &others {
        // `move_after` on a BB that's already right after `prev` is a
        // no-op inside LLVM, so we don't need to special-case it.
        let _ = bb.move_after(prev);
        prev = *bb;
    }

    // Count position changes.
    others
        .iter()
        .zip(original.iter())
        .filter(|(a, b)| a != b)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::AnyValue;
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn function_policy_keeps_excluded_layout_and_shuffles_selected_neighbors() {
        let mut ir = String::new();
        for (name, attributes) in [("protected", "\"lyra.no_obfuscate\""), ("selected", "")] {
            ir.push_str(&format!(
                "define i32 @{name}(i32 %x) {attributes} {{\n\
                 entry:\n%c = icmp ult i32 %x, 5\nbr i1 %c, label %yes, label %no\n\
                 yes:\n%a = add i32 %x, 10\nbr label %end\n\
                 no:\n%b = sub i32 %x, 10\nbr label %end\n\
                 end:\n%r = phi i32 [%a, %yes], [%b, %no]\nret i32 %r\n}}\n"
            ));
        }
        let mut changed = false;
        for seed in [0, 1, 42] {
            let context = Context::create();
            let module = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    ir.as_bytes(),
                    "shuffle-policy",
                ))
                .unwrap();
            super::super::util::set_native_test_target(&module);
            let protected = module.get_function("protected").unwrap();
            let selected = module.get_function("selected").unwrap();
            let protected_before = protected.print_to_string();
            let selected_before = selected.print_to_string();
            let mut counts = Counts::default();
            let (functions, _) =
                transform(&module, &mut StdRng::seed_from_u64(seed), Some(&mut counts));
            module.verify().unwrap();
            assert_eq!(protected.print_to_string(), protected_before);
            assert_eq!(counts.skip_reasons.get("function_exclusion"), Some(&1));
            assert_eq!(
                functions,
                usize::from(selected.print_to_string() != selected_before)
            );
            changed |= functions == 1;
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::None)
                .unwrap();
            unsafe {
                type Probe = unsafe extern "C" fn(u32) -> u32;
                for name in ["protected", "selected"] {
                    let function = engine.get_function::<Probe>(name).unwrap();
                    for x in [0u32, 4, 5, 42, u32::MAX] {
                        let expected = if x < 5 {
                            x.wrapping_add(10)
                        } else {
                            x.wrapping_sub(10)
                        };
                        assert_eq!(function.call(x), expected);
                    }
                }
            }
        }
        assert!(changed, "selected layouts must actually be permuted");
    }

    #[test]
    fn layout_modifier_reorders_functions_and_pure_instruction_dags_safely() {
        let ir = r#"
            define i32 @protected_fn(i32 %x) "lyra.no_obfuscate" {
              %r = add i32 %x, 1
              ret i32 %r
            }
            define i32 @dag_a(i32 %x, i32 %y, i32 %z) {
              %a1 = add i32 %x, 11
              %b1 = xor i32 %y, 23
              %c1 = mul i32 %z, 7
              %d1 = sub i32 %x, %y
              %a2 = xor i32 %a1, %c1
              %b2 = add i32 %b1, %d1
              %r = add i32 %a2, %b2
              ret i32 %r
            }
            define i32 @dag_b(i32 %x, i32 %y) {
              %p = add i32 %x, 5
              %q = xor i32 %y, 9
              %r = mul i32 %p, %q
              ret i32 %r
            }
            define i32 @dag_c(i32 %x, i32 %y) {
              %p = sub i32 %x, 3
              %q = or i32 %y, 17
              %r = xor i32 %p, %q
              ret i32 %r
            }
            define i32 @dag_d(i32 %x, i32 %y) {
              %p = shl i32 %x, 2
              %q = and i32 %y, 255
              %r = add i32 %p, %q
              ret i32 %r
            }
        "#;
        let context = Context::create();
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                ir.as_bytes(),
                "shuffle-layout-test",
            ))
            .unwrap();
        super::super::util::set_native_test_target(&module);
        let baseline = module.clone();
        let protected_before = module
            .get_function("protected_fn")
            .unwrap()
            .print_to_string();
        let mut stats = ShuffleLayoutStats::default();
        let status = unsafe { lyra_shuffle_layout(module.as_mut_ptr(), 42, &mut stats) };
        assert_eq!(status, 0);
        module.verify().unwrap();
        assert!(stats.functions_reordered >= 2);
        assert!(stats.instructions_reordered >= 4);
        assert!(stats.runs_reordered >= 1);
        assert_eq!(
            module
                .get_function("protected_fn")
                .unwrap()
                .print_to_string(),
            protected_before
        );
        // Protected function stays in slot 0.
        assert_eq!(
            module
                .get_first_function()
                .unwrap()
                .get_name()
                .to_str()
                .unwrap(),
            "protected_fn"
        );
        let reference = baseline
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let r_a = reference
                .get_function::<unsafe extern "C" fn(i32, i32, i32) -> i32>("dag_a")
                .unwrap();
            let o_a = engine
                .get_function::<unsafe extern "C" fn(i32, i32, i32) -> i32>("dag_a")
                .unwrap();
            for x in [-7, 0, 13, 999] {
                for y in [-3, 1, 42] {
                    assert_eq!(o_a.call(x, y, x ^ y), r_a.call(x, y, x ^ y));
                }
            }
        }
    }

    #[test]
    fn shuffle_layout_avoids_identity_function_permutation_for_every_seed() {
        let ir = r#"
define i32 @fn_a(i32 %x) {
  %r = add i32 %x, 1
  ret i32 %r
}
define i32 @fn_b(i32 %x) {
  %r = add i32 %x, 2
  ret i32 %r
}
"#;
        let context = Context::create();
        for seed in 0u64..64 {
            let module = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    ir.as_bytes(),
                    "shuffle-layout-non-identity",
                ))
                .unwrap();
            let mut stats = ShuffleLayoutStats::default();
            let status = unsafe { lyra_shuffle_layout(module.as_mut_ptr(), seed, &mut stats) };
            assert_eq!(status, 0);
            module.verify().unwrap();
            assert_eq!(
                stats.functions_reordered, 2,
                "seed {seed} produced identity function order"
            );
            assert_eq!(
                module
                    .get_first_function()
                    .unwrap()
                    .get_name()
                    .to_str()
                    .unwrap(),
                "fn_b",
                "seed {seed} kept fn_a first"
            );
        }
    }

    #[test]
    fn shuffles_non_entry_blocks_in_eh_functions_preserving_entry() {
        let ir = r#"
            declare i32 @__gxx_personality_v0(...)
            declare void @may_throw()
            define i32 @eh_blocks(i32 %x) personality ptr @__gxx_personality_v0 {
            entry:
                invoke void @may_throw() to label %ok unwind label %lpad
            ok:
                %c = icmp ult i32 %x, 10
                br i1 %c, label %a, label %b
            a:
                ret i32 1
            b:
                ret i32 2
            lpad:
                %ex = landingpad { ptr, i32 } cleanup
                resume { ptr, i32 } %ex
            }
        "#;
        let context = Context::create();
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                ir.as_bytes(),
                "eh-shuffle",
            ))
            .unwrap();
        let (fns, moved) = transform(&module, &mut StdRng::seed_from_u64(42), None);
        assert_eq!(fns, 1);
        assert!(moved > 0);
        let f = module.get_function("eh_blocks").unwrap();
        assert_eq!(
            f.get_first_basic_block()
                .unwrap()
                .get_name()
                .to_str()
                .unwrap(),
            "entry"
        );
        module.verify().unwrap();
    }
}
