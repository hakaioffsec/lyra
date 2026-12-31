// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
// Internal switch lowering for the indirect-branch stage, not a separate pass.

use anyhow::{Context as _, Result};
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::basic_block::BasicBlock;
use inkwell::context::Context;
use inkwell::module::{Linkage, Module};
use inkwell::values::{
    AsValueRef, BasicValueEnum, FunctionValue, InstructionOpcode, InstructionValue, IntValue,
    MetadataValue, Operand,
};
use inkwell::{AddressSpace, IntPredicate};
use llvm_sys::core::*;
use rand::{seq::SliceRandom, RngExt};

use std::collections::HashSet;

use crate::obfuscator::{
    coverage::Counts,
    integer_decoder::{self, Decoder, Exclusions, TFunctionU32},
    seed,
    util::{should_skip_function_allowing_eh, windows_eh_entry_blocks},
};

const MAX_CASES: usize = 16;
const MAX_FUNCTION_SWITCHES: usize = 8;
const MAX_MODULE_SWITCHES: usize = 32;

#[derive(Default)]
pub(super) struct Stats {
    pub functions: usize,
    pub considered: usize,
    pub transformed: usize,
    pub dispatched: usize,
    pub cases: usize,
    pub instructions_added: usize,
    pub table_entries: usize,
}

struct Plan<'ctx> {
    selector: IntValue<'ctx>,
    cases: Vec<IntValue<'ctx>>,
    // Keep edge order AND multiplicity. Deduplicating this list would invalidate
    // PHIs when default/cases or several case values share the same successor.
    destinations: Vec<BasicBlock<'ctx>>,
    profile: Option<MetadataValue<'ctx>>,
    debug: Option<MetadataValue<'ctx>>,
}

fn metadata_string(value: llvm_sys::prelude::LLVMValueRef, expected: &[u8]) -> bool {
    unsafe {
        if value.is_null() || LLVMIsAMDString(value).is_null() {
            return false;
        }
        let mut length = 0;
        let text = LLVMGetMDString(value, &mut length);
        !text.is_null()
            && std::slice::from_raw_parts(text.cast::<u8>(), length as usize) == expected
    }
}

fn branch_weights(metadata: MetadataValue<'_>, successors: usize) -> bool {
    unsafe {
        let raw = metadata.as_value_ref();
        let count = LLVMGetMDNodeNumOperands(raw) as usize;
        if count != successors + 1 && count != successors + 2 {
            return false;
        }
        let mut operands = vec![std::ptr::null_mut(); count];
        LLVMGetMDNodeOperands(raw, operands.as_mut_ptr());
        if !metadata_string(operands[0], b"branch_weights") {
            return false;
        }
        let first_weight = if count == successors + 2 {
            if !metadata_string(operands[1], b"expected") {
                return false;
            }
            2
        } else {
            1
        };
        operands[first_weight..].iter().all(|&value| {
            !value.is_null()
                && !LLVMIsAConstantInt(value).is_null()
                && LLVMGetIntTypeWidth(LLVMTypeOf(value)) == 32
        })
    }
}

fn plan<'ctx>(
    context: &'ctx Context,
    function: FunctionValue<'ctx>,
    block: BasicBlock<'ctx>,
    term: InstructionValue<'ctx>,
    win_entry_blocks: Option<&HashSet<usize>>,
) -> std::result::Result<Plan<'ctx>, &'static str> {
    if let Some(allowed) = win_entry_blocks {
        if !allowed.contains(&(block.as_mut_ptr() as usize)) {
            return Err("switch_eh_funclet");
        }
    }
    let operands = term.get_num_operands() as usize;
    if operands < 2 {
        return Err("switch_shape");
    }
    // LLVM 23 stores case constants separately from the successor operands.
    let case_count = operands - 2;
    if case_count > MAX_CASES {
        return Err("switch_case_limit");
    }
    let Some(Operand::Value(BasicValueEnum::IntValue(selector))) = term.get_operand(0) else {
        return Err("switch_shape");
    };
    if !(1..=64).contains(&selector.get_type().get_bit_width()) {
        return Err("switch_width");
    }
    unsafe {
        if LLVMIsUndef(selector.as_value_ref()) != 0 || LLVMIsPoison(selector.as_value_ref()) != 0 {
            return Err("switch_undefined_selector");
        }
        if !LLVMGetFirstDbgRecord(term.as_value_ref()).is_null() {
            // Debug records are not ordinary instruction metadata. Leave the
            // switch intact rather than silently changing their placement.
            return Err("switch_debug_records");
        }
    }
    let profile_kind = context.get_kind_id("prof");
    let debug_kind = context.get_kind_id("dbg");
    let flatten_kind = context.get_kind_id(super::super::control_flow_flatten::MARKER);
    unsafe {
        let mut count = 0;
        let entries =
            LLVMInstructionGetAllMetadataOtherThanDebugLoc(term.as_value_ref(), &mut count);
        // LLVM 23's C API enumerates dbg too, despite the historical name.
        let supported = (0..count).all(|index| {
            let kind = LLVMValueMetadataEntriesGetKind(entries, index as u32);
            kind == profile_kind || kind == debug_kind || kind == flatten_kind
        });
        if !entries.is_null() {
            LLVMDisposeValueMetadataEntries(entries);
        }
        if !supported {
            return Err("switch_metadata");
        }
    }
    let profile = term.get_metadata(profile_kind);
    if profile.is_some_and(|node| !branch_weights(node, case_count + 1)) {
        return Err("switch_metadata");
    }
    let mut destinations = Vec::with_capacity(case_count + 1);
    let mut cases = Vec::with_capacity(case_count);
    for edge in 0..=case_count {
        let Some(Operand::Block(destination)) = term.get_operand((edge + 1) as u32) else {
            return Err("switch_shape");
        };
        if Some(destination) == function.get_first_basic_block()
            || destination.get_parent() != Some(function)
            || super::is_eh_pad(destination)
            || win_entry_blocks
                .is_some_and(|allowed| !allowed.contains(&(destination.as_mut_ptr() as usize)))
        {
            return Err("switch_destination");
        }
        destinations.push(destination);
        if edge != 0 {
            let raw = unsafe { LLVMGetSwitchCaseValue(term.as_value_ref(), edge as u32) };
            if raw.is_null() || unsafe { LLVMIsAConstantInt(raw).is_null() } {
                return Err("switch_shape");
            }
            let value = unsafe { IntValue::new(raw) };
            if value.get_type() != selector.get_type() {
                return Err("switch_shape");
            }
            cases.push(value);
        }
    }
    Ok(Plan {
        selector,
        cases,
        destinations,
        profile,
        debug: term.get_metadata(debug_kind),
    })
}

fn rewrite<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    function: FunctionValue<'ctx>,
    old: InstructionValue<'ctx>,
    plan: &Plan<'ctx>,
    rng: &mut impl RngExt,
    serial: usize,
    mut decoder: Option<&mut Decoder<'ctx>>,
    disp_pool: Option<&mut Vec<super::BranchDispatcher<'ctx>>>,
    disp_cursor: &mut usize,
) -> Result<(usize, bool)> {
    let mut order: Vec<_> = (0..plan.destinations.len()).collect();
    order.shuffle(rng);
    let mut slots = vec![0u32; order.len()];
    let mut addresses = Vec::with_capacity(order.len());
    for (slot, &edge) in order.iter().enumerate() {
        slots[edge] = slot as u32;
        addresses.push(
            unsafe { plan.destinations[edge].get_address() }
                .context("switch destination has no block address")?,
        );
    }
    let pointer = context.ptr_type(AddressSpace::default());
    let i32_type = context.i32_type();
    let table_type = pointer.array_type(addresses.len() as u32);
    let name = super::sanitize_global_name(&format!(
        "lyra_ib_switch.{}.{}",
        function.get_name().to_str().unwrap_or("fn"),
        serial
    ));
    let table = module.add_global(table_type, None, &name);
    table.set_linkage(Linkage::Private);
    table.set_constant(true);
    table.set_initializer(&pointer.const_array(&addresses));
    let previous = old.get_previous_instruction();
    let builder = context.create_builder();
    builder.position_before(&old);
    let ib_kind = context.get_kind_id(super::MARKER);
    let synth_icmp_kind = context.get_kind_id("lyra.synthetic_icmp");
    let ib_md = context.metadata_node(&[]);
    let is_flatten_switch = old
        .get_metadata(context.get_kind_id(super::super::control_flow_flatten::MARKER))
        .is_some();
    let mark_ib = |val: inkwell::values::IntValue<'ctx>| {
        if let Some(inst) = val.as_instruction() {
            let _ = inst.set_metadata(ib_md, ib_kind);
        }
    };
    let mut used_dispatcher = false;
    let constructed = (|| -> Result<()> {
        let target = if let (Some(dec), Some(pool)) = (decoder.as_deref_mut(), disp_pool) {
            let disp = super::pick_or_create_dispatcher(
                context,
                module,
                pool,
                disp_cursor,
                rng,
                ib_kind,
                synth_icmp_kind,
            )?;
            let salt = rng.random::<u32>() | 1;
            let encoded = |slot: u32| {
                i32_type.const_int(
                    u64::from((disp.tf.encode(slot) ^ disp.key_mix) ^ salt),
                    false,
                )
            };
            let mut selected = encoded(slots[0]);
            for (index, &value) in plan.cases.iter().enumerate() {
                let matches = builder.build_int_compare(
                    IntPredicate::EQ,
                    plan.selector,
                    value,
                    "ibs_match",
                )?;
                if is_flatten_switch {
                    mark_ib(matches);
                }
                selected = builder
                    .build_select(matches, encoded(slots[index + 1]), selected, "ibs_select")?
                    .into_int_value();
                mark_ib(selected);
            }
            let unmask =
                dec.emit_barrier_at(&builder, i32_type.const_int(u64::from(salt), false))?;
            used_dispatcher = true;
            disp.build_call(
                &builder,
                table.as_pointer_value(),
                selected,
                unmask,
                i32_type.const_int(addresses.len() as u64, false),
                i32_type.const_int(u64::from(slots[0]), false),
                "ibs_address",
            )?
            .into_pointer_value()
        } else {
            let index = if let Some(dec) = decoder.as_deref_mut() {
                let tf = TFunctionU32::random(rng);
                let encoded = |slot: u32| i32_type.const_int(u64::from(tf.encode(slot)), false);
                let mut selected = encoded(slots[0]);
                for (index, &value) in plan.cases.iter().enumerate() {
                    let matches = builder.build_int_compare(
                        IntPredicate::EQ,
                        plan.selector,
                        value,
                        "ibs_match",
                    )?;
                    if is_flatten_switch {
                        mark_ib(matches);
                    }
                    selected = builder
                        .build_select(matches, encoded(slots[index + 1]), selected, "ibs_select")?
                        .into_int_value();
                    mark_ib(selected);
                }
                dec.emit_tfunc_u32_decode_at(&builder, selected, tf)?
            } else {
                let offset = rng.random_range(1..=200u32);
                let biased =
                    |slot: u32| i32_type.const_int(u64::from(slot.wrapping_sub(offset)), false);
                let mut selected = biased(slots[0]);
                for (index, &value) in plan.cases.iter().enumerate() {
                    let matches = builder.build_int_compare(
                        IntPredicate::EQ,
                        plan.selector,
                        value,
                        "ibs_match",
                    )?;
                    if is_flatten_switch {
                        mark_ib(matches);
                    }
                    selected = builder
                        .build_select(matches, biased(slots[index + 1]), selected, "ibs_select")?
                        .into_int_value();
                    mark_ib(selected);
                }
                let idx = builder.build_int_add(
                    selected,
                    i32_type.const_int(u64::from(offset), false),
                    "ibs_index",
                )?;
                mark_ib(idx);
                idx
            };
            let address =
                super::build_table_gep(&builder, table_type, table.as_pointer_value(), index)?;
            builder
                .build_load(pointer, address, "ibs_address")?
                .into_pointer_value()
        };
        let replacement = builder.build_indirect_branch(target, &plan.destinations)?;
        if let Some(profile) = plan.profile {
            replacement.set_metadata(profile, context.get_kind_id("prof"))?;
        }
        if let Some(debug) = plan.debug {
            replacement.set_metadata(debug, context.get_kind_id("dbg"))?;
        }
        replacement.set_metadata(
            context.metadata_node(&[]),
            context.get_kind_id("lyra.ib.switch"),
        )?;
        Ok(())
    })();
    if let Err(error) = constructed {
        // The original terminator still exists. Erase only instructions inserted
        // immediately before it, in reverse dependency order, and its new table.
        while let Some(instruction) = old.get_previous_instruction() {
            if Some(instruction) == previous {
                break;
            }
            super::delete_instruction(instruction);
        }
        unsafe {
            LLVMDeleteGlobal(table.as_value_ref());
        }
        return Err(error.context("building indirect switch dispatch"));
    }
    let mut inserted = 0;
    let mut cursor = old.get_previous_instruction();
    while cursor != previous {
        let instruction = cursor.context("lost switch insertion boundary")?;
        inserted += 1;
        cursor = instruction.get_previous_instruction();
    }
    super::delete_instruction(old);
    Ok((inserted - 1, used_dispatcher))
}

#[cfg(test)]
pub(super) fn apply<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    functions: &[FunctionValue<'ctx>],
    counts: Option<&mut Counts>,
) -> Result<Stats> {
    apply_with_pool(context, module, functions, counts, None)
}

pub(super) fn apply_with_pool<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    functions: &[FunctionValue<'ctx>],
    mut counts: Option<&mut Counts>,
    mut disp_pool: Option<&mut Vec<super::BranchDispatcher<'ctx>>>,
) -> Result<Stats> {
    let marker = context.get_kind_id("lyra.ib.switch");
    let retained = |function: &FunctionValue<'ctx>| {
        function
            .get_basic_block_iter()
            .filter_map(|block| block.get_terminator())
            .filter(|term| term.get_metadata(marker).is_some())
            .count()
    };
    let mut module_used: usize = functions.iter().map(retained).sum();
    let unsafe_attributes = [
        "naked",
        "returns_twice",
        "convergent",
        "presplitcoroutine",
        "optnone",
    ]
    .map(Attribute::get_named_enum_kind_id);
    let mut rng = None;
    let mut stats = Stats::default();
    let target_barrier_ok = integer_decoder::supported_target(module);
    let exclusions = Exclusions::new();
    let mut decoder = target_barrier_ok.then(|| {
        Decoder::new(
            context,
            context.get_kind_id("lyra.ib.switch.index"),
            c"ibs_opaque",
            "ibs_index",
        )
    });
    for &function in functions {
        let mut function_used = retained(&function);
        let excluded = should_skip_function_allowing_eh(&function)
            || unsafe_attributes.iter().any(|&kind| {
                function
                    .get_enum_attribute(AttributeLoc::Function, kind)
                    .is_some()
            })
            || unsafe { LLVMGetPointerAddressSpace(LLVMTypeOf(function.as_value_ref())) != 0 };
        let win_entry_blocks = if excluded {
            None
        } else {
            windows_eh_entry_blocks(&function)
        };
        let fn_can_barrier = target_barrier_ok && exclusions.reason_allowing_eh(function).is_none();
        let fn_allows_dispatcher = disp_pool.is_some()
            && fn_can_barrier
            && function
                .get_enum_attribute(
                    AttributeLoc::Function,
                    Attribute::get_named_enum_kind_id("memory"),
                )
                .is_none()
            && function
                .get_enum_attribute(
                    AttributeLoc::Function,
                    Attribute::get_named_enum_kind_id("readnone"),
                )
                .is_none()
            && function
                .get_enum_attribute(
                    AttributeLoc::Function,
                    Attribute::get_named_enum_kind_id("optnone"),
                )
                .is_none();
        let hot_loop_blocks = if fn_allows_dispatcher {
            crate::obfuscator::advanced_mba::collect_hot_loop_blocks(&function)
        } else {
            HashSet::new()
        };
        let mut disp_cursor = 0usize;
        let mut changed = false;
        // No blocks are added or removed, so this traversal cannot revisit new
        // instructions or invalidate the block iterator.
        for block in function.get_basic_block_iter() {
            let Some(term) = block.get_terminator() else {
                continue;
            };
            if term.get_opcode() != InstructionOpcode::Switch {
                continue;
            }
            stats.considered += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.considered += 1;
            }
            let planned = if excluded {
                Err("switch_function_exclusion")
            } else {
                plan(context, function, block, term, win_entry_blocks.as_ref())
            };
            let plan = match planned {
                Ok(plan) => plan,
                Err(reason) => {
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.skip(reason, 1);
                    }
                    continue;
                }
            };
            if let Some(counts) = counts.as_deref_mut() {
                counts.eligible += 1;
            }
            let budget = if function_used >= MAX_FUNCTION_SWITCHES {
                Some("switch_function_budget")
            } else if module_used >= MAX_MODULE_SWITCHES {
                Some("switch_module_budget")
            } else {
                None
            };
            if let Some(reason) = budget {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.skip(reason, 1);
                }
                continue;
            }
            let rng = rng.get_or_insert_with(|| {
                seed::for_pass(
                    "indirect_switch",
                    module.get_name().to_str().unwrap_or("module"),
                    module.get_source_file_name().to_str().unwrap_or(""),
                )
            });
            let use_disp =
                fn_allows_dispatcher && !hot_loop_blocks.contains(&(block.as_mut_ptr() as usize));
            let (added, used_disp) = rewrite(
                context,
                module,
                function,
                term,
                &plan,
                rng,
                module_used,
                if fn_can_barrier {
                    decoder.as_mut()
                } else {
                    None
                },
                if use_disp {
                    disp_pool.as_deref_mut()
                } else {
                    None
                },
                &mut disp_cursor,
            )?;
            stats.instructions_added += added;
            if used_disp {
                stats.dispatched += 1;
            }
            stats.cases += plan.cases.len();
            stats.table_entries += plan.destinations.len();
            stats.transformed += 1;
            function_used += 1;
            module_used += 1;
            changed = true;
            if let Some(counts) = counts.as_deref_mut() {
                counts.transformed += 1;
            }
        }
        if changed {
            super::drop_gep_nuw_flags(&function);
            stats.functions += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.record_function(&function.get_name().to_string_lossy());
            }
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::{memory_buffer::MemoryBuffer, OptimizationLevel};

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "indirect-switch-test",
            ))
            .unwrap();
        crate::obfuscator::util::set_native_test_target(&module);
        module.verify().unwrap();
        module
    }

    fn run<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> (Stats, Counts) {
        let functions: Vec<_> = module.get_functions().collect();
        let mut counts = Counts::default();
        let stats = apply(context, module, &functions, Some(&mut counts)).unwrap();
        module.verify().unwrap();
        (stats, counts)
    }

    unsafe extern "C" fn selector_once(value: i32, calls: *mut u32) -> i32 {
        *calls = (*calls).wrapping_add(1);
        value
    }

    #[test]
    fn switch_edges_phi_values_and_profiles_survive_with_native_semantics() {
        let context = Context::create();
        let mut module = parse(&context, include_str!("../../tests/indirect_switch.ir"));
        let mut sites = Vec::new();
        let mut phis = Vec::new();
        for function in module.get_functions() {
            for block in function.get_basic_block_iter() {
                for instruction in block.get_instructions() {
                    if instruction.get_opcode() == InstructionOpcode::Phi {
                        let raw = instruction.as_value_ref();
                        let values: Vec<_> = unsafe {
                            (0..LLVMCountIncoming(raw))
                                .map(|index| {
                                    (
                                        LLVMGetIncomingValue(raw, index),
                                        LLVMGetIncomingBlock(raw, index),
                                    )
                                })
                                .collect()
                        };
                        phis.push((instruction, values));
                    }
                }
                let Some(term) = block.get_terminator() else {
                    continue;
                };
                if term.get_opcode() == InstructionOpcode::Switch
                    && !matches!(
                        function.get_name().to_str().unwrap(),
                        "switch_wide128" | "switch_overlimit"
                    )
                {
                    let destinations: Vec<_> = unsafe {
                        (0..LLVMGetNumSuccessors(term.as_value_ref()))
                            .map(|index| LLVMGetSuccessor(term.as_value_ref(), index))
                            .collect()
                    };
                    sites.push((
                        block,
                        destinations,
                        term.get_metadata(context.get_kind_id("prof")),
                    ));
                }
            }
        }
        let (stats, counts) = run(&context, &mut module);
        assert_eq!(
            (
                stats.considered,
                stats.transformed,
                stats.cases,
                stats.table_entries
            ),
            (10, 8, 35, 43)
        );
        assert!(stats.instructions_added <= 2 * 35 + 6 * 8);
        assert_eq!(
            (
                counts.considered,
                counts.eligible,
                counts.transformed,
                counts.skipped
            ),
            (10, 8, 8, 2)
        );
        assert_eq!(counts.skip_reasons.get("switch_width"), Some(&1));
        assert_eq!(counts.skip_reasons.get("switch_case_limit"), Some(&1));
        for (block, destinations, profile) in sites {
            let term = block.get_terminator().unwrap();
            assert_eq!(term.get_opcode(), InstructionOpcode::IndirectBr);
            let actual: Vec<_> = unsafe {
                (0..LLVMGetNumSuccessors(term.as_value_ref()))
                    .map(|index| LLVMGetSuccessor(term.as_value_ref(), index))
                    .collect()
            };
            assert_eq!(actual, destinations);
            assert_eq!(term.get_metadata(context.get_kind_id("prof")), profile);
        }
        for (phi, values) in phis {
            let raw = phi.as_value_ref();
            let actual: Vec<_> = unsafe {
                (0..LLVMCountIncoming(raw))
                    .map(|index| {
                        (
                            LLVMGetIncomingValue(raw, index),
                            LLVMGetIncomingBlock(raw, index),
                        )
                    })
                    .collect()
            };
            assert_eq!(actual, values);
        }
        let globals: Vec<_> = module.get_globals().collect();
        assert_eq!(globals.len(), 8);
        assert!(globals
            .iter()
            .all(|global| global.is_constant() && global.get_linkage() == Linkage::Private));
        let selector = module.get_function("switch_selector_once").unwrap();
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        engine.add_global_mapping(&selector, selector_once as *const () as usize);
        let duplicates = unsafe {
            engine
                .get_function::<unsafe extern "C" fn(i32, *mut i32) -> i32>("switch_duplicates")
                .unwrap()
        };
        for input in -512..512 {
            let mut state = i32::MAX - 1;
            let side = (input as u32 & 255) == 7;
            let expected_state = if side { state.wrapping_add(5) } else { state };
            let expected = if side {
                expected_state.wrapping_add(70)
            } else {
                11
            };
            assert_eq!(unsafe { duplicates.call(input, &mut state) }, expected);
            assert_eq!(state, expected_state);
        }
        let loop_fn = unsafe {
            engine
                .get_function::<unsafe extern "C" fn(i32, *mut i32) -> i64>("switch_loop")
                .unwrap()
        };
        for limit in [-1, 0, 1, 2, 3, 31, 128, 4096] {
            let mut state = i32::MAX - 1;
            let n = limit.max(0);
            assert_eq!(
                unsafe { loop_fn.call(limit, &mut state) },
                i64::from(n) * i64::from(n + 1) / 2
            );
            assert_eq!(state, (i32::MAX - 1).wrapping_add(n * 3));
        }
        let once = unsafe {
            engine
                .get_function::<unsafe extern "C" fn(i32, *mut u32) -> i32>("switch_i16")
                .unwrap()
        };
        for (input, expected) in [(0, 501), (32768, 502), (-1, 503), (65536, 501), (7, 599)] {
            let mut calls = 41;
            assert_eq!(unsafe { once.call(input, &mut calls) }, expected);
            assert_eq!(calls, 42);
        }
    }

    fn chain(name: &str, sites: usize) -> String {
        let mut ir = format!("define void @{name}(i32 %x) {{\n");
        for index in 0..sites {
            ir += &format!(
                "b{index}:\n switch i32 %x, label %b{} [i32 0, label %b{}]\n",
                index + 1,
                index + 1
            );
        }
        ir += &format!("b{sites}:\n ret void\n}}\n");
        ir
    }

    #[test]
    fn function_and_module_budgets_are_cumulative_without_partial_sites() {
        for (source, expected, reason) in [
            (chain("many", 10), 8, "switch_function_budget"),
            (
                (0..5)
                    .map(|index| chain(&format!("f{index}"), 8))
                    .collect::<String>(),
                32,
                "switch_module_budget",
            ),
        ] {
            let context = Context::create();
            let mut module = parse(&context, &source);
            let (stats, counts) = run(&context, &mut module);
            assert_eq!(stats.transformed, expected);
            assert_eq!(stats.table_entries, expected * 2);
            assert_eq!(
                counts.skip_reasons.get(reason),
                Some(&(stats.considered - expected))
            );
            let before = module.print_to_string().to_string();
            let (again, counts) = run(&context, &mut module);
            assert_eq!(again.transformed, 0);
            assert!(counts.skip_reasons.contains_key(reason));
            assert_eq!(module.print_to_string().to_string(), before);
        }
    }

    #[test]
    fn unsupported_switches_stay_intact_without_tables() {
        let mut inputs = Vec::new();
        for attribute in [
            "naked",
            "returns_twice",
            "convergent",
            "presplitcoroutine",
            "noinline optnone",
            "\"lyra.vm\"",
            "\"lyra.runtime\"",
        ] {
            inputs.push((format!("define i32 @f() {attribute} {{ entry: switch i32 0, label %a [i32 1, label %b] a: ret i32 1 b: ret i32 2 }}"), "switch_function_exclusion"));
        }
        for selector in ["undef", "poison"] {
            inputs.push((format!("define i32 @f() {{ entry: switch i32 {selector}, label %a [i32 1, label %b] a: ret i32 1 b: ret i32 2 }}"), "switch_undefined_selector"));
        }
        inputs.push(("define i32 @f(i32 %x) { entry: switch i32 %x, label %a [i32 1, label %b], !custom !0 a: ret i32 1 b: ret i32 2 } !0 = !{i32 7}".to_owned(), "switch_metadata"));
        for (ir, reason) in inputs {
            let context = Context::create();
            let mut module = parse(&context, &ir);
            let before = module.print_to_string().to_string();
            let (stats, counts) = run(&context, &mut module);
            assert_eq!(stats.transformed, 0, "{reason}");
            assert_eq!(counts.skip_reasons.get(reason), Some(&1));
            assert_eq!(module.print_to_string().to_string(), before);
        }
    }

    const DEBUG_SWITCH: &str = r#"
        define i32 @debug_switch(i32 %x) !dbg !4 {
        entry:
            switch i32 %x, label %a [i32 0, label %b], !dbg !7, !prof !8
        a: ret i32 1, !dbg !7
        b: ret i32 2, !dbg !7
        }
        !llvm.dbg.cu = !{!0}
        !llvm.module.flags = !{!1}
        !0 = distinct !DICompileUnit(language: DW_LANG_C, file: !2, producer: "lyra-test", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
        !1 = !{i32 2, !"Debug Info Version", i32 3}
        !2 = !DIFile(filename: "switch.c", directory: ".")
        !3 = !DISubroutineType(types: !5)
        !4 = distinct !DISubprogram(name: "debug_switch", scope: !2, file: !2, line: 1, type: !3, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
        !5 = !{!6, !6}
        !6 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
        !7 = !DILocation(line: 2, column: 1, scope: !4)
        !8 = !{!"branch_weights", !"expected", i32 1, i32 9}
        !9 = !DILocalVariable(name: "x", arg: 1, scope: !4, file: !2, line: 1, type: !6)
    "#;

    #[test]
    fn debug_locations_and_expected_weights_survive_but_debug_records_skip() {
        let context = Context::create();
        let mut module = parse(&context, DEBUG_SWITCH);
        let block = module
            .get_function("debug_switch")
            .unwrap()
            .get_first_basic_block()
            .unwrap();
        let old = block.get_terminator().unwrap();
        let debug = old.get_metadata(context.get_kind_id("dbg")).unwrap();
        let profile = old.get_metadata(context.get_kind_id("prof")).unwrap();
        let (stats, counts) = run(&context, &mut module);
        assert_eq!(stats.transformed, 1, "{:?}", counts.skip_reasons);
        let term = block.get_terminator().unwrap();
        assert_eq!(term.get_metadata(context.get_kind_id("dbg")), Some(debug));
        assert_eq!(
            term.get_metadata(context.get_kind_id("prof")),
            Some(profile)
        );

        let with_record = DEBUG_SWITCH.replace(
            "entry:",
            "entry:\n #dbg_value(i32 %x, !9, !DIExpression(), !7)",
        );
        let mut module = parse(&context, &with_record);
        let before = module.print_to_string().to_string();
        let (stats, counts) = run(&context, &mut module);
        assert_eq!(stats.transformed, 0);
        assert_eq!(counts.skip_reasons.get("switch_debug_records"), Some(&1));
        assert_eq!(module.print_to_string().to_string(), before);
    }

    #[test]
    fn flattened_dispatch_switch_rewrites_and_marks_synthetic_matches() {
        let ir = r#"
            define i32 @flat_dispatch(i32 %state) {
            entry:
                switch i32 %state, label %def [i32 1001, label %a i32 2002, label %b], !lyra.flatten !0
            a:
                ret i32 1
            b:
                ret i32 2
            def:
                ret i32 0
            }
            !0 = !{}
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        let (stats, counts) = run(&context, &mut module);
        assert_eq!(stats.transformed, 1, "{:?}", counts.skip_reasons);
        let printed = module.print_to_string().to_string();
        assert!(printed.contains("indirectbr"), "{printed}");
        assert!(
            printed
                .lines()
                .filter(|line| line.contains("ibs_match"))
                .all(|line| line.contains("!lyra.ib.index")),
            "expected flattened dispatch case matches to carry synthetic !lyra.ib.index:\n{printed}"
        );
    }
}
