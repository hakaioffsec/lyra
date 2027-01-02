// Copyright (c) 2025 Hakai Offensive Security.
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the
// Free Software Foundation, either version 3 or (at your option) any later
// version. See LICENSE and the generated-output permission in LICENSE-EXCEPTION.md.
//
// Mixed Boolean-Arithmetic (MBA) integer substitution pass.
//
// What it does
// ------------
// Replaces integer arithmetic and bitwise instructions (add, sub, xor,
// and, or) with algebraically equivalent expressions that mix boolean
// (bitwise) and arithmetic operations. Each operation has three MBA
// identities; one is chosen at random per instruction.
//
// Floating-point instructions are left unchanged. Real-number identities can
// change IEEE 754 rounding, overflow, subnormals, signed zero, and NaNs even
// without fast-math flags.
//
// Two rounds can transform instructions emitted by the preceding round. The
// 60 % per-round selection gate controls growth; effectiveness against a given
// analysis tool still requires measurement.
//
// Integer MBA identities
// ----------------------
// ADD:  (x^y) + 2(x&y)          |  (x|y) + (x&y)          |  2(x|y) - (x^y)
// SUB:  (x^y) - 2(~x&y)        |  (x&~y) - (~x&y)        |  ~(~x + y)
// XOR:  (x|y) - (x&y)          |  (x+y) - 2(x&y)         |  (x|y) & ~(x&y)
// AND:  (x+y) - (x|y)          |  ~(~x | ~y)              |  (x|y) - (x^y)
// OR:   (x+y) - (x&y)          |  (x^y) + (x&y)           |  (x&~y) + y
//
// Eligibility and semantics
// -------------------------
// Scalar widths above one bit only, with conservatively proven-defined
// operands. Duplicating undef-derived values invalidates some identities.
// No new freeze instructions are introduced: LLVM 22.1.8's optimized backend
// miscompiles a retained freeze(undef) counterexample. Unproven values remain
// unchanged. Identities use modular arithmetic; source poison-producing flags
// are not copied to intermediates that may wrap on otherwise defined inputs.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::basic_block::BasicBlock;
use inkwell::builder::Builder;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::{
    AsValueRef, BasicValueEnum, FunctionValue, InstructionOpcode, InstructionValue, IntValue,
    Operand,
};
use inkwell::IntPredicate;
use rand::RngExt;

use crate::obfuscator::coverage::{self, Counts};
use crate::obfuscator::seed;
use crate::obfuscator::util::should_skip_function_allowing_eh;

const ROUNDS: usize = 2;
const PROBABILITY: f64 = 0.6;

pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "mba", "applying pass");

    let mut rng = seed::for_pass(
        "mba",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );

    let mut total_fns = 0usize;
    let mut total_subs = 0usize;
    let mut rounds = coverage::enabled()
        .then(|| std::array::from_fn::<_, ROUNDS, _>(|_| Counts::with_function_tracking()));

    let functions: Vec<FunctionValue<'ctx>> = module.get_functions().collect();
    for function in functions {
        if should_skip_function_allowing_eh(&function) {
            // Excluded originals belong only to round zero; later rounds never visit them.
            if let Some(rounds) = rounds.as_mut() {
                for block in function.get_basic_blocks() {
                    for inst in block.get_instructions() {
                        if is_candidate_opcode(inst.get_opcode()) {
                            rounds[0].considered += 1;
                            rounds[0].skip("function_exclusion", 1);
                        }
                    }
                }
            }
            continue;
        }
        let count = match transform_function(context, &function, &mut rng, rounds.as_mut()) {
            Ok(count) => count,
            Err(error) => {
                if let Some(rounds) = rounds.as_mut() {
                    for round in rounds.iter_mut() {
                        round.skip(
                            "pass_aborted",
                            round.considered - round.transformed - round.skipped,
                        );
                    }
                    emit_coverage(module, rounds, false);
                }
                return Err(error);
            }
        };
        if count > 0 {
            total_fns += 1;
            total_subs += count;
            if let Some(rounds) = rounds.as_mut() {
                rounds[0].record_function(&function.get_name().to_string_lossy());
            }
        }
    }

    tracing::info!(
        target: "lyra::pass",
        functions = total_fns,
        rounds = ROUNDS,
        "mba: applied {} substitution(s)",
        total_subs
    );
    if let Some(rounds) = rounds {
        emit_coverage(module, &rounds, true);
    }
    Ok(())
}

fn emit_coverage(module: &Module<'_>, rounds: &[Counts; ROUNDS], complete: bool) {
    let mut total = Counts::default();
    for round in rounds {
        total.merge(round);
    }
    let extra = format!(
        "\"complete\":{},\"rounds\":[{},{}],",
        complete,
        rounds[0].json(),
        rounds[1].json()
    );
    total.emit(
        "mba",
        "candidate_instruction_visits",
        module.get_name().to_str().unwrap_or("module"),
        &extra,
    );
}

fn transform_function<'ctx>(
    context: &'ctx Context,
    function: &FunctionValue<'ctx>,
    rng: &mut impl RngExt,
    mut rounds: Option<&mut [Counts; ROUNDS]>,
) -> Result<usize> {
    let builder = context.create_builder();
    let mut total = 0;

    for round in 0..ROUNDS {
        let mut counts = rounds.as_mut().map(|rounds| &mut rounds[round]);
        let targets = collect_targets(context, function, counts.as_deref_mut());
        if targets.is_empty() {
            break;
        }
        for inst in targets {
            if rng.random::<f64>() > PROBABILITY {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.skip("random_gate", 1);
                }
                continue;
            }
            if substitute(&builder, inst, rng)? {
                total += 1;
                if let Some(counts) = counts.as_deref_mut() {
                    counts.transformed += 1;
                }
            } else if let Some(counts) = counts.as_deref_mut() {
                counts.skip("substitution_declined", 1);
            }
        }
    }

    Ok(total)
}

pub(super) fn compute_defined_ints<'ctx>(
    context: &'ctx Context,
    function: &FunctionValue<'ctx>,
) -> HashSet<IntValue<'ctx>> {
    compute_defined_ints_with_md(context.get_kind_id("noundef"), function)
}

pub(super) fn compute_defined_ints_for_fn<'ctx>(
    function: &FunctionValue<'ctx>,
) -> HashSet<IntValue<'ctx>> {
    let noundef_metadata = unsafe {
        let ctx =
            llvm_sys::core::LLVMGetTypeContext(llvm_sys::core::LLVMTypeOf(function.as_value_ref()));
        llvm_sys::core::LLVMGetMDKindIDInContext(ctx, c"noundef".as_ptr(), 7)
    };
    compute_defined_ints_with_md(noundef_metadata, function)
}

fn compute_defined_ints_with_md<'ctx>(
    noundef_metadata: u32,
    function: &FunctionValue<'ctx>,
) -> HashSet<IntValue<'ctx>> {
    // Compute eligibility before mutating IR via a sound greatest-fixed-point
    // (GFP) pruning worklist over scalar integer instructions. A set S of
    // values closed under poison-free dataflow (with non-undef/non-poison
    // roots: `ConstantInt`, `noundef` params, `!noundef` loads, `noundef`
    // calls) is provably defined at every dynamic step by strong induction on
    // execution time — handling loop PHI cycles cleanly while strictly pruning
    // any cycle fed by `undef`, `poison`, or unproven producers.
    let noundef_attr = Attribute::get_named_enum_kind_id("noundef");
    let opaque_synth_md = unsafe {
        let ctx =
            llvm_sys::core::LLVMGetTypeContext(llvm_sys::core::LLVMTypeOf(function.as_value_ref()));
        llvm_sys::core::LLVMGetMDKindIDInContext(ctx, c"lyra.opaque_synthetic".as_ptr(), 21)
    };
    let umax = compute_umax_bounds(function);
    let safe_loop_incs = collect_safe_bounded_loop_incs(function, &umax, opaque_synth_md);

    let mut defined = HashSet::new();
    for (index, parameter) in function.get_param_iter().enumerate() {
        if let BasicValueEnum::IntValue(value) = parameter {
            if function
                .get_enum_attribute(AttributeLoc::Param(index as u32), noundef_attr)
                .is_some()
            {
                defined.insert(value);
            }
        }
    }

    let mut all_int_insts = Vec::new();
    for block in function.get_basic_block_iter() {
        for inst in block.get_instructions() {
            let raw = inst.as_value_ref();
            let is_int = unsafe {
                llvm_sys::core::LLVMGetTypeKind(llvm_sys::core::LLVMTypeOf(raw))
                    == llvm_sys::LLVMTypeKind::LLVMIntegerTypeKind
            };
            if is_int {
                let value = unsafe { IntValue::new(raw) };
                defined.insert(value);
                all_int_insts.push(inst);
            }
        }
    }

    let mut prune_worklist = Vec::new();
    for inst in all_int_insts {
        if !result_is_defined(
            inst,
            &defined,
            noundef_attr,
            noundef_metadata,
            &umax,
            &safe_loop_incs,
        ) {
            let value = unsafe { IntValue::new(inst.as_value_ref()) };
            if defined.remove(&value) {
                prune_worklist.push(inst);
            }
        }
    }

    while let Some(removed) = prune_worklist.pop() {
        let mut next_use = removed.get_first_use();
        while let Some(usage) = next_use {
            next_use = usage.get_next_use();
            // AnyValueEnum classifies integer instructions as IntValue and
            // cannot represent token users. Check LLVM's type/class directly.
            let raw_user = unsafe { llvm_sys::core::LLVMGetUser(usage.as_mut_ptr()) };
            let integer_instruction = unsafe {
                llvm_sys::core::LLVMGetTypeKind(llvm_sys::core::LLVMTypeOf(raw_user))
                    == llvm_sys::LLVMTypeKind::LLVMIntegerTypeKind
                    && !llvm_sys::core::LLVMIsAInstruction(raw_user).is_null()
            };
            if !integer_instruction {
                continue;
            }
            let user = unsafe { InstructionValue::new(raw_user) };
            let value = unsafe { IntValue::new(raw_user) };
            if defined.contains(&value)
                && !result_is_defined(
                    user,
                    &defined,
                    noundef_attr,
                    noundef_metadata,
                    &umax,
                    &safe_loop_incs,
                )
            {
                defined.remove(&value);
                prune_worklist.push(user);
            }
        }
    }
    defined
}

fn int_umax<'ctx>(val: IntValue<'ctx>, umax: &HashMap<IntValue<'ctx>, u128>) -> Option<u128> {
    if let Some(c) = val.get_zero_extended_constant() {
        return Some(u128::from(c));
    }
    umax.get(&val).copied()
}

fn width_umax(width: u32) -> Option<u128> {
    if (1..=64).contains(&width) {
        Some((1u128 << width) - 1)
    } else {
        None
    }
}

fn compute_umax_bounds<'ctx>(function: &FunctionValue<'ctx>) -> HashMap<IntValue<'ctx>, u128> {
    let mut umax: HashMap<IntValue<'ctx>, u128> = HashMap::new();
    for _ in 0..8 {
        let mut changed = false;
        for block in function.get_basic_block_iter() {
            for inst in block.get_instructions() {
                let raw = inst.as_value_ref();
                if unsafe { llvm_sys::core::LLVMGetTypeKind(llvm_sys::core::LLVMTypeOf(raw)) }
                    != llvm_sys::LLVMTypeKind::LLVMIntegerTypeKind
                {
                    continue;
                }
                let val = unsafe { IntValue::new(raw) };
                let width = val.get_type().get_bit_width();
                let Some(tmax) = width_umax(width) else {
                    continue;
                };
                let bound = match inst.get_opcode() {
                    InstructionOpcode::And => match (inst.get_operand(0), inst.get_operand(1)) {
                        (
                            Some(Operand::Value(BasicValueEnum::IntValue(a))),
                            Some(Operand::Value(BasicValueEnum::IntValue(b))),
                        ) => match (int_umax(a, &umax), int_umax(b, &umax)) {
                            (Some(ua), Some(ub)) => Some(ua.min(ub)),
                            (Some(ua), None) => Some(ua),
                            (None, Some(ub)) => Some(ub),
                            (None, None) => None,
                        },
                        _ => None,
                    },
                    InstructionOpcode::LShr => {
                        if unsafe { llvm_sys::core::LLVMGetExact(raw) } != 0 {
                            None
                        } else if let (
                            Some(Operand::Value(BasicValueEnum::IntValue(lhs))),
                            Some(Operand::Value(BasicValueEnum::IntValue(rhs))),
                        ) = (inst.get_operand(0), inst.get_operand(1))
                        {
                            rhs.get_zero_extended_constant()
                                .filter(|&k| k < u64::from(width))
                                .map(|k| int_umax(lhs, &umax).unwrap_or(tmax) >> k)
                        } else {
                            None
                        }
                    }
                    InstructionOpcode::ZExt => {
                        if let Some(Operand::Value(BasicValueEnum::IntValue(src))) =
                            inst.get_operand(0)
                        {
                            let src_w = src.get_type().get_bit_width();
                            let src_max = int_umax(src, &umax).or_else(|| width_umax(src_w));
                            let nneg = unsafe { llvm_sys::core::LLVMGetNNeg(raw) } != 0;
                            if nneg {
                                src_max.filter(|&m| src_w > 1 && m < (1u128 << (src_w - 1)))
                            } else {
                                src_max
                            }
                        } else {
                            None
                        }
                    }
                    InstructionOpcode::Add => {
                        if let (
                            Some(Operand::Value(BasicValueEnum::IntValue(a))),
                            Some(Operand::Value(BasicValueEnum::IntValue(b))),
                        ) = (inst.get_operand(0), inst.get_operand(1))
                        {
                            match (int_umax(a, &umax), int_umax(b, &umax)) {
                                (Some(ua), Some(ub)) if ua + ub <= tmax => Some(ua + ub),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    }
                    InstructionOpcode::Select => {
                        if let (
                            Some(Operand::Value(BasicValueEnum::IntValue(t))),
                            Some(Operand::Value(BasicValueEnum::IntValue(f))),
                        ) = (inst.get_operand(1), inst.get_operand(2))
                        {
                            match (int_umax(t, &umax), int_umax(f, &umax)) {
                                (Some(ut), Some(uf)) => Some(ut.max(uf)),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    }
                    InstructionOpcode::Phi => {
                        let mut max_in: Option<u128> = None;
                        let mut all_ok = inst.get_num_operands() > 0;
                        for op in inst.get_operands() {
                            if let Some(Operand::Value(BasicValueEnum::IntValue(v))) = op {
                                if let Some(uv) = int_umax(v, &umax) {
                                    max_in = Some(max_in.map_or(uv, |m| m.max(uv)));
                                } else {
                                    all_ok = false;
                                    break;
                                }
                            } else {
                                all_ok = false;
                                break;
                            }
                        }
                        if all_ok {
                            max_in
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(b) = bound {
                    let entry = umax.entry(val);
                    match entry {
                        std::collections::hash_map::Entry::Vacant(e) => {
                            e.insert(b);
                            changed = true;
                        }
                        std::collections::hash_map::Entry::Occupied(mut e) if b < *e.get() => {
                            *e.get_mut() = b;
                            changed = true;
                        }
                        _ => {}
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    umax
}

/// Identifies 0-based +1 loop counter increments `inc = add [nuw] [nsw] phi, 1`
/// whose latch exit comparison guarantees `phi <= limit` where `limit` has a
/// provable upper bound `umax(limit) + 1 <= iW::MAX`, so neither `nuw` nor
/// `nsw` can ever overflow as long as `limit` is defined.
fn collect_safe_bounded_loop_incs<'ctx>(
    function: &FunctionValue<'ctx>,
    umax: &HashMap<IntValue<'ctx>, u128>,
    opaque_synth_md: u32,
) -> HashMap<InstructionValue<'ctx>, IntValue<'ctx>> {
    let mut safe = HashMap::new();
    for header in function.get_basic_block_iter() {
        for inst in header.get_instructions() {
            if inst.get_opcode() != InstructionOpcode::Phi {
                break;
            }
            let raw_phi = inst.as_value_ref();
            if unsafe { llvm_sys::core::LLVMGetTypeKind(llvm_sys::core::LLVMTypeOf(raw_phi)) }
                != llvm_sys::LLVMTypeKind::LLVMIntegerTypeKind
            {
                continue;
            }
            let phi_val = unsafe { IntValue::new(raw_phi) };
            let width = phi_val.get_type().get_bit_width();
            if !(2..=64).contains(&width) {
                continue;
            }
            let signed_max = (1u128 << (width - 1)) - 1;
            let n_in = unsafe { llvm_sys::core::LLVMCountIncoming(raw_phi) };
            if n_in != 2 {
                continue;
            }
            let mut init_zero_seen = false;
            let mut back_inc: Option<(InstructionValue<'ctx>, BasicBlock<'ctx>)> = None;
            for i in 0..n_in {
                let v_ref = unsafe { llvm_sys::core::LLVMGetIncomingValue(raw_phi, i) };
                let bb_ref = unsafe { llvm_sys::core::LLVMGetIncomingBlock(raw_phi, i) };
                let bb = unsafe { BasicBlock::new(bb_ref) }.unwrap();
                let iv = unsafe { IntValue::new(v_ref) };
                if iv.get_zero_extended_constant() == Some(0) && bb != header {
                    init_zero_seen = true;
                } else if !unsafe { llvm_sys::core::LLVMIsAInstruction(v_ref) }.is_null() {
                    let cand = unsafe { InstructionValue::new(v_ref) };
                    if cand.get_opcode() == InstructionOpcode::Add {
                        let is_phi_plus_1 = match (cand.get_operand(0), cand.get_operand(1)) {
                            (
                                Some(Operand::Value(BasicValueEnum::IntValue(a))),
                                Some(Operand::Value(BasicValueEnum::IntValue(b))),
                            ) => {
                                (a == phi_val && b.get_zero_extended_constant() == Some(1))
                                    || (b == phi_val && a.get_zero_extended_constant() == Some(1))
                            }
                            _ => false,
                        };
                        if is_phi_plus_1 {
                            back_inc = Some((cand, bb));
                        }
                    }
                }
            }
            let (true, Some((inc_inst, latch))) = (init_zero_seen, back_inc) else {
                continue;
            };
            let inc_val = unsafe { IntValue::new(inc_inst.as_value_ref()) };
            let Some(term) = latch.get_terminator() else {
                continue;
            };
            let term_raw = term.as_value_ref();
            if unsafe { llvm_sys::core::LLVMIsACondBrInst(term_raw) }.is_null() {
                continue;
            }
            let s0_ref = unsafe { llvm_sys::core::LLVMGetSuccessor(term_raw, 0) };
            let s1_ref = unsafe { llvm_sys::core::LLVMGetSuccessor(term_raw, 1) };
            let header_ref = header.as_mut_ptr();
            let true_continues = s0_ref == header_ref;
            let false_continues = s1_ref == header_ref;
            if true_continues == false_continues {
                continue;
            }
            let mut cond_ref = unsafe { llvm_sys::core::LLVMGetCondition(term_raw) };
            for _ in 0..4 {
                if unsafe { llvm_sys::core::LLVMIsAInstruction(cond_ref) }.is_null() {
                    break;
                }
                let ci = unsafe { InstructionValue::new(cond_ref) };
                if matches!(
                    ci.get_opcode(),
                    InstructionOpcode::And | InstructionOpcode::Or
                ) && ci.get_metadata(opaque_synth_md).is_some()
                {
                    if let Some(Operand::Value(BasicValueEnum::IntValue(op0))) = ci.get_operand(0) {
                        cond_ref = op0.as_value_ref();
                        continue;
                    }
                }
                break;
            }
            if unsafe { llvm_sys::core::LLVMIsAICmpInst(cond_ref) }.is_null() {
                continue;
            }
            let icmp = unsafe { InstructionValue::new(cond_ref) };
            let Some(mut pred) = icmp.get_icmp_predicate() else {
                continue;
            };
            let (
                Some(Operand::Value(BasicValueEnum::IntValue(lhs))),
                Some(Operand::Value(BasicValueEnum::IntValue(rhs))),
            ) = (icmp.get_operand(0), icmp.get_operand(1))
            else {
                continue;
            };
            let (cmp_next, limit) = if lhs == phi_val {
                (false, rhs)
            } else if rhs == phi_val {
                pred = swap_icmp_pred(pred);
                (false, lhs)
            } else if lhs == inc_val {
                (true, rhs)
            } else if rhs == inc_val {
                pred = swap_icmp_pred(pred);
                (true, lhs)
            } else {
                continue;
            };
            let valid_guard = if !cmp_next {
                matches!(
                    (pred, true_continues),
                    (IntPredicate::EQ, false)
                        | (IntPredicate::NE, true)
                        | (IntPredicate::ULT, true)
                        | (IntPredicate::UGE, false)
                )
            } else {
                matches!(
                    (pred, true_continues),
                    (IntPredicate::ULT, true)
                        | (IntPredicate::ULE, true)
                        | (IntPredicate::UGE, false)
                        | (IntPredicate::UGT, false)
                ) || (matches!(
                    (pred, true_continues),
                    (IntPredicate::EQ, false) | (IntPredicate::NE, true)
                ) && is_provably_nonzero_int(limit, umax, 0))
            };
            if !valid_guard {
                continue;
            }
            if let Some(ub) = int_umax(limit, umax) {
                if ub < signed_max {
                    safe.insert(inc_inst, limit);
                }
            }
        }
    }
    safe
}

fn is_provably_nonzero_int<'ctx>(
    val: IntValue<'ctx>,
    umax: &HashMap<IntValue<'ctx>, u128>,
    depth: u32,
) -> bool {
    if depth > 6 {
        return false;
    }
    if let Some(c) = val.get_zero_extended_constant() {
        return c != 0;
    }
    let raw = val.as_value_ref();
    if unsafe { llvm_sys::core::LLVMIsAInstruction(raw) }.is_null() {
        return false;
    }
    let inst = unsafe { InstructionValue::new(raw) };
    let Some(tmax) = width_umax(val.get_type().get_bit_width()) else {
        return false;
    };
    match inst.get_opcode() {
        InstructionOpcode::Or => match (inst.get_operand(0), inst.get_operand(1)) {
            (
                Some(Operand::Value(BasicValueEnum::IntValue(a))),
                Some(Operand::Value(BasicValueEnum::IntValue(b))),
            ) => {
                is_provably_nonzero_int(a, umax, depth + 1)
                    || is_provably_nonzero_int(b, umax, depth + 1)
            }
            _ => false,
        },
        InstructionOpcode::Add => match (inst.get_operand(0), inst.get_operand(1)) {
            (
                Some(Operand::Value(BasicValueEnum::IntValue(a))),
                Some(Operand::Value(BasicValueEnum::IntValue(b))),
            ) => match (int_umax(a, umax), int_umax(b, umax)) {
                (Some(ua), Some(ub)) if ua + ub <= tmax => {
                    is_provably_nonzero_int(a, umax, depth + 1)
                        || is_provably_nonzero_int(b, umax, depth + 1)
                }
                _ => false,
            },
            _ => false,
        },
        InstructionOpcode::ZExt => match inst.get_operand(0) {
            Some(Operand::Value(BasicValueEnum::IntValue(src))) => {
                is_provably_nonzero_int(src, umax, depth + 1)
            }
            _ => false,
        },
        _ => false,
    }
}

fn known_zero_low_bits<'ctx>(val: IntValue<'ctx>) -> u32 {
    let width = val.get_type().get_bit_width();
    if width == 0 || width > 64 {
        return 0;
    }
    if let Some(c) = val.get_zero_extended_constant() {
        return if c == 0 {
            width
        } else {
            c.trailing_zeros().min(width)
        };
    }
    let raw = val.as_value_ref();
    if unsafe { llvm_sys::core::LLVMIsAInstruction(raw) }.is_null() {
        return 0;
    }
    let inst = unsafe { InstructionValue::new(raw) };
    match inst.get_opcode() {
        InstructionOpcode::Shl => match inst.get_operand(1) {
            Some(Operand::Value(BasicValueEnum::IntValue(amt))) => amt
                .get_zero_extended_constant()
                .filter(|&k| k < u64::from(width))
                .map_or(0, |k| k as u32),
            _ => 0,
        },
        InstructionOpcode::Mul | InstructionOpcode::And => {
            match (inst.get_operand(0), inst.get_operand(1)) {
                (
                    Some(Operand::Value(BasicValueEnum::IntValue(a))),
                    Some(Operand::Value(BasicValueEnum::IntValue(b))),
                ) => {
                    let tz_const = |v: IntValue<'ctx>| {
                        v.get_zero_extended_constant().map_or(0, |c| {
                            if c == 0 {
                                width
                            } else {
                                c.trailing_zeros().min(width)
                            }
                        })
                    };
                    tz_const(a).max(tz_const(b))
                }
                _ => 0,
            }
        }
        _ => 0,
    }
}

fn swap_icmp_pred(pred: IntPredicate) -> IntPredicate {
    match pred {
        IntPredicate::EQ => IntPredicate::EQ,
        IntPredicate::NE => IntPredicate::NE,
        IntPredicate::UGT => IntPredicate::ULT,
        IntPredicate::UGE => IntPredicate::ULE,
        IntPredicate::ULT => IntPredicate::UGT,
        IntPredicate::ULE => IntPredicate::UGE,
        IntPredicate::SGT => IntPredicate::SLT,
        IntPredicate::SGE => IntPredicate::SLE,
        IntPredicate::SLT => IntPredicate::SGT,
        IntPredicate::SLE => IntPredicate::SGE,
    }
}

fn poison_free_intrinsic_call<'ctx>(
    inst: InstructionValue<'ctx>,
    defined: &HashSet<IntValue<'ctx>>,
) -> bool {
    let raw = inst.as_value_ref();
    let called = unsafe { llvm_sys::core::LLVMGetCalledValue(raw) };
    if called.is_null() || unsafe { llvm_sys::core::LLVMIsAFunction(called) }.is_null() {
        return false;
    }
    if unsafe { llvm_sys::core::LLVMGetIntrinsicID(called) } == 0 {
        return false;
    }
    let Some(callee) = (unsafe { FunctionValue::new(called) }) else {
        return false;
    };
    let Ok(name) = callee.get_name().to_str() else {
        return false;
    };
    let total_ops = inst.get_num_operands();
    if total_ops < 2 {
        return false;
    }
    let num_args = total_ops - 1;
    let all_int_args_defined = |expected: u32| -> bool {
        if num_args != expected {
            return false;
        }
        (0..expected).all(|idx| {
            matches!(
                inst.get_operand(idx),
                Some(Operand::Value(BasicValueEnum::IntValue(v))) if value_is_defined(v, defined)
            )
        })
    };
    if name.starts_with("llvm.fshl.") || name.starts_with("llvm.fshr.") {
        return all_int_args_defined(3);
    }
    if name.starts_with("llvm.bswap.")
        || name.starts_with("llvm.bitreverse.")
        || name.starts_with("llvm.ctpop.")
    {
        return all_int_args_defined(1);
    }
    if name.starts_with("llvm.smin.")
        || name.starts_with("llvm.smax.")
        || name.starts_with("llvm.umin.")
        || name.starts_with("llvm.umax.")
        || name.starts_with("llvm.scmp.")
        || name.starts_with("llvm.ucmp.")
        || name.starts_with("llvm.uadd.sat.")
        || name.starts_with("llvm.usub.sat.")
        || name.starts_with("llvm.sadd.sat.")
        || name.starts_with("llvm.ssub.sat.")
    {
        return all_int_args_defined(2);
    }
    if name.starts_with("llvm.ctlz.")
        || name.starts_with("llvm.cttz.")
        || name.starts_with("llvm.abs.")
    {
        if num_args != 2 {
            return false;
        }
        let arg0_ok = matches!(
            inst.get_operand(0),
            Some(Operand::Value(BasicValueEnum::IntValue(v))) if value_is_defined(v, defined)
        );
        let arg1_zero = matches!(
            inst.get_operand(1),
            Some(Operand::Value(BasicValueEnum::IntValue(flag)))
                if flag.get_zero_extended_constant() == Some(0)
        );
        return arg0_ok && arg1_zero;
    }
    false
}

pub(super) fn collect_targets<'ctx>(
    context: &'ctx Context,
    function: &FunctionValue<'ctx>,
    mut counts: Option<&mut Counts>,
) -> Vec<InstructionValue<'ctx>> {
    let defined = compute_defined_ints(context, function);

    let mut out = Vec::new();
    for block in function.get_basic_block_iter() {
        for inst in block.get_instructions() {
            if !is_candidate_opcode(inst.get_opcode()) {
                continue;
            }
            if let Some(counts) = counts.as_deref_mut() {
                counts.considered += 1;
            }
            let (
                Some(Operand::Value(BasicValueEnum::IntValue(lhs))),
                Some(Operand::Value(BasicValueEnum::IntValue(rhs))),
            ) = (inst.get_operand(0), inst.get_operand(1))
            else {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.skip("unsupported_type", 1);
                }
                continue;
            };
            if lhs.get_type().get_bit_width() > 1
                && value_is_defined(lhs, &defined)
                && value_is_defined(rhs, &defined)
            {
                out.push(inst);
                if let Some(counts) = counts.as_deref_mut() {
                    counts.eligible += 1;
                }
            } else if let Some(counts) = counts.as_deref_mut() {
                counts.skip(
                    if lhs.get_type().get_bit_width() <= 1 {
                        "i1"
                    } else {
                        "unproven_operands"
                    },
                    1,
                );
            }
        }
    }
    out
}

pub(super) fn is_candidate_opcode(opcode: InstructionOpcode) -> bool {
    matches!(
        opcode,
        InstructionOpcode::Add
            | InstructionOpcode::Sub
            | InstructionOpcode::Xor
            | InstructionOpcode::And
            | InstructionOpcode::Or
    )
}

pub(super) fn value_is_defined<'ctx>(
    value: IntValue<'ctx>,
    defined: &HashSet<IntValue<'ctx>>,
) -> bool {
    value.is_constant_int() || defined.contains(&value)
}

fn result_is_defined<'ctx>(
    inst: InstructionValue<'ctx>,
    defined: &HashSet<IntValue<'ctx>>,
    noundef_attr: u32,
    noundef_metadata: u32,
    umax: &HashMap<IntValue<'ctx>, u128>,
    safe_loop_incs: &HashMap<InstructionValue<'ctx>, IntValue<'ctx>>,
) -> bool {
    let raw = inst.as_value_ref();
    if unsafe { llvm_sys::core::LLVMGetTypeKind(llvm_sys::core::LLVMTypeOf(raw)) }
        != llvm_sys::LLVMTypeKind::LLVMIntegerTypeKind
    {
        return false;
    }
    let cannot_introduce_poison = match inst.get_opcode() {
        InstructionOpcode::Load => return inst.get_metadata(noundef_metadata).is_some(),
        InstructionOpcode::Call => {
            if unsafe {
                !llvm_sys::core::LLVMGetCallSiteEnumAttribute(
                    raw,
                    llvm_sys::LLVMAttributeReturnIndex,
                    noundef_attr,
                )
                .is_null()
            } {
                return true;
            }
            return poison_free_intrinsic_call(inst, defined);
        }
        InstructionOpcode::Invoke => {
            return unsafe {
                !llvm_sys::core::LLVMGetCallSiteEnumAttribute(
                    raw,
                    llvm_sys::LLVMAttributeReturnIndex,
                    noundef_attr,
                )
                .is_null()
            };
        }
        InstructionOpcode::Add => {
            let nsw = unsafe { llvm_sys::core::LLVMGetNSW(raw) } != 0;
            let nuw = unsafe { llvm_sys::core::LLVMGetNUW(raw) } != 0;
            if !nsw && !nuw {
                true
            } else if let Some(&limit) = safe_loop_incs.get(&inst) {
                value_is_defined(limit, defined)
            } else if let (
                Some(Operand::Value(BasicValueEnum::IntValue(a))),
                Some(Operand::Value(BasicValueEnum::IntValue(b))),
            ) = (inst.get_operand(0), inst.get_operand(1))
            {
                let width = a.get_type().get_bit_width();
                match (int_umax(a, umax), int_umax(b, umax), width_umax(width)) {
                    (Some(ua), Some(ub), Some(tmax)) => {
                        let sum_ok_u = !nuw || ua + ub <= tmax;
                        let sum_ok_s = !nsw || (width > 1 && ua + ub <= ((1u128 << (width - 1)) - 1));
                        sum_ok_u && sum_ok_s
                    }
                    _ => false,
                }
            } else {
                false
            }
        }
        InstructionOpcode::Sub | InstructionOpcode::Mul | InstructionOpcode::Trunc => unsafe {
            llvm_sys::core::LLVMGetNSW(raw) == 0 && llvm_sys::core::LLVMGetNUW(raw) == 0
        },
        InstructionOpcode::Or => {
            if unsafe { llvm_sys::core::LLVMGetIsDisjoint(raw) } == 0 {
                true
            } else if let (
                Some(Operand::Value(BasicValueEnum::IntValue(a))),
                Some(Operand::Value(BasicValueEnum::IntValue(b))),
            ) = (inst.get_operand(0), inst.get_operand(1))
            {
                let disjoint_pair = |hi: IntValue<'ctx>, lo: IntValue<'ctx>| -> bool {
                    let tz = known_zero_low_bits(hi);
                    tz > 0
                        && int_umax(lo, umax).is_some_and(|ub| {
                            if tz >= 64 {
                                ub == 0
                            } else {
                                ub < (1u128 << tz)
                            }
                        })
                };
                disjoint_pair(a, b) || disjoint_pair(b, a)
            } else {
                false
            }
        }
        InstructionOpcode::ZExt => {
            if unsafe { llvm_sys::core::LLVMGetNNeg(raw) } == 0 {
                true
            } else if let Some(Operand::Value(BasicValueEnum::IntValue(src))) = inst.get_operand(0)
            {
                let src_w = src.get_type().get_bit_width();
                src_w > 1
                    && int_umax(src, umax).is_some_and(|m| m < (1u128 << (src_w - 1)))
            } else {
                false
            }
        }
        InstructionOpcode::ICmp => unsafe { llvm_sys::core::LLVMGetICmpSameSign(raw) == 0 },
        InstructionOpcode::Shl => {
            let Some(Operand::Value(BasicValueEnum::IntValue(amount))) = inst.get_operand(1)
            else {
                return false;
            };
            let width = amount.get_type().get_bit_width();
            amount
                .get_zero_extended_constant()
                .is_some_and(|k| k < u64::from(width))
                && unsafe {
                    llvm_sys::core::LLVMGetNSW(raw) == 0 && llvm_sys::core::LLVMGetNUW(raw) == 0
                }
        }
        InstructionOpcode::LShr | InstructionOpcode::AShr => {
            let Some(Operand::Value(BasicValueEnum::IntValue(amount))) = inst.get_operand(1)
            else {
                return false;
            };
            let width = amount.get_type().get_bit_width();
            amount
                .get_zero_extended_constant()
                .is_some_and(|k| k < u64::from(width))
                && unsafe { llvm_sys::core::LLVMGetExact(raw) == 0 }
        }
        InstructionOpcode::And
        | InstructionOpcode::Xor
        | InstructionOpcode::SExt
        | InstructionOpcode::Select
        | InstructionOpcode::Phi
        // Do not use freeze of an unknown value as proof: LLVM 22.1.8's
        // optimized backend miscompiles some freeze(undef) MBA expansions.
        | InstructionOpcode::Freeze => true,
        _ => false,
    };
    cannot_introduce_poison
        && inst.get_operands().all(|operand| {
            matches!(
                operand,
                Some(Operand::Value(BasicValueEnum::IntValue(value)))
                    if value_is_defined(value, defined)
            )
        })
}

pub(super) fn substitute<'ctx>(
    builder: &Builder<'ctx>,
    inst: InstructionValue<'ctx>,
    rng: &mut impl RngExt,
) -> Result<bool> {
    let opcode = inst.get_opcode();
    let Some(parent) = inst.get_parent() else {
        return Ok(false);
    };

    builder.position_at(parent, &inst);

    let variant = rng.random::<u32>() % 3;

    match opcode {
        InstructionOpcode::Add
        | InstructionOpcode::Sub
        | InstructionOpcode::Xor
        | InstructionOpcode::And
        | InstructionOpcode::Or => {
            let Some(Operand::Value(BasicValueEnum::IntValue(lhs))) = inst.get_operand(0) else {
                return Ok(false);
            };
            let Some(Operand::Value(BasicValueEnum::IntValue(rhs))) = inst.get_operand(1) else {
                return Ok(false);
            };
            // Do not propagate nsw/nuw/disjoint onto intermediate operations:
            // they may wrap even when the original instruction is defined.
            let result = match opcode {
                InstructionOpcode::Add => mba_add(builder, lhs, rhs, variant),
                InstructionOpcode::Sub => mba_sub(builder, lhs, rhs, variant),
                InstructionOpcode::Xor => mba_xor(builder, lhs, rhs, variant),
                InstructionOpcode::And => mba_and(builder, lhs, rhs, variant),
                InstructionOpcode::Or => mba_or(builder, lhs, rhs, variant),
                _ => return Ok(false),
            }?;
            unsafe {
                llvm_sys::core::LLVMReplaceAllUsesWith(inst.as_value_ref(), result.as_value_ref());
                llvm_sys::core::LLVMInstructionEraseFromParent(inst.as_value_ref());
            }
        }
        _ => return Ok(false),
    }

    Ok(true)
}

// ===== Substitution functions =====

/// add(x, y)
fn mba_add<'ctx>(
    b: &Builder<'ctx>,
    x: IntValue<'ctx>,
    y: IntValue<'ctx>,
    variant: u32,
) -> Result<IntValue<'ctx>> {
    let one = x.get_type().const_int(1, false);
    match variant % 3 {
        // (x ^ y) + 2*(x & y)
        0 => {
            let t1 = b.build_xor(x, y, "mba").map_err(bld)?;
            let t2 = b.build_and(x, y, "mba").map_err(bld)?;
            let t3 = b.build_left_shift(t2, one, "mba").map_err(bld)?;
            b.build_int_add(t1, t3, "mba").map_err(bld)
        }
        // (x | y) + (x & y)
        1 => {
            let t1 = b.build_or(x, y, "mba").map_err(bld)?;
            let t2 = b.build_and(x, y, "mba").map_err(bld)?;
            b.build_int_add(t1, t2, "mba").map_err(bld)
        }
        // 2*(x | y) - (x ^ y)
        _ => {
            let t1 = b.build_or(x, y, "mba").map_err(bld)?;
            let t2 = b.build_left_shift(t1, one, "mba").map_err(bld)?;
            let t3 = b.build_xor(x, y, "mba").map_err(bld)?;
            b.build_int_sub(t2, t3, "mba").map_err(bld)
        }
    }
}

/// sub(x, y)
fn mba_sub<'ctx>(
    b: &Builder<'ctx>,
    x: IntValue<'ctx>,
    y: IntValue<'ctx>,
    variant: u32,
) -> Result<IntValue<'ctx>> {
    let one = x.get_type().const_int(1, false);
    match variant % 3 {
        // (x ^ y) - 2*(~x & y)
        0 => {
            let t1 = b.build_xor(x, y, "mba").map_err(bld)?;
            let t2 = b.build_not(x, "mba").map_err(bld)?;
            let t3 = b.build_and(t2, y, "mba").map_err(bld)?;
            let t4 = b.build_left_shift(t3, one, "mba").map_err(bld)?;
            b.build_int_sub(t1, t4, "mba").map_err(bld)
        }
        // (x & ~y) - (~x & y)
        1 => {
            let t1 = b.build_not(y, "mba").map_err(bld)?;
            let t2 = b.build_and(x, t1, "mba").map_err(bld)?;
            let t3 = b.build_not(x, "mba").map_err(bld)?;
            let t4 = b.build_and(t3, y, "mba").map_err(bld)?;
            b.build_int_sub(t2, t4, "mba").map_err(bld)
        }
        // ~(~x + y)
        _ => {
            let t1 = b.build_not(x, "mba").map_err(bld)?;
            let t2 = b.build_int_add(t1, y, "mba").map_err(bld)?;
            b.build_not(t2, "mba").map_err(bld)
        }
    }
}

/// xor(x, y)
fn mba_xor<'ctx>(
    b: &Builder<'ctx>,
    x: IntValue<'ctx>,
    y: IntValue<'ctx>,
    variant: u32,
) -> Result<IntValue<'ctx>> {
    let one = x.get_type().const_int(1, false);
    match variant % 3 {
        // (x | y) - (x & y)
        0 => {
            let t1 = b.build_or(x, y, "mba").map_err(bld)?;
            let t2 = b.build_and(x, y, "mba").map_err(bld)?;
            b.build_int_sub(t1, t2, "mba").map_err(bld)
        }
        // (x + y) - 2*(x & y)
        1 => {
            let t1 = b.build_int_add(x, y, "mba").map_err(bld)?;
            let t2 = b.build_and(x, y, "mba").map_err(bld)?;
            let t3 = b.build_left_shift(t2, one, "mba").map_err(bld)?;
            b.build_int_sub(t1, t3, "mba").map_err(bld)
        }
        // (x | y) & ~(x & y)
        _ => {
            let t1 = b.build_or(x, y, "mba").map_err(bld)?;
            let t2 = b.build_and(x, y, "mba").map_err(bld)?;
            let t3 = b.build_not(t2, "mba").map_err(bld)?;
            b.build_and(t1, t3, "mba").map_err(bld)
        }
    }
}

/// and(x, y)
fn mba_and<'ctx>(
    b: &Builder<'ctx>,
    x: IntValue<'ctx>,
    y: IntValue<'ctx>,
    variant: u32,
) -> Result<IntValue<'ctx>> {
    match variant % 3 {
        // (x + y) - (x | y)
        0 => {
            let t1 = b.build_int_add(x, y, "mba").map_err(bld)?;
            let t2 = b.build_or(x, y, "mba").map_err(bld)?;
            b.build_int_sub(t1, t2, "mba").map_err(bld)
        }
        // ~(~x | ~y)
        1 => {
            let t1 = b.build_not(x, "mba").map_err(bld)?;
            let t2 = b.build_not(y, "mba").map_err(bld)?;
            let t3 = b.build_or(t1, t2, "mba").map_err(bld)?;
            b.build_not(t3, "mba").map_err(bld)
        }
        // (x | y) - (x ^ y)
        _ => {
            let t1 = b.build_or(x, y, "mba").map_err(bld)?;
            let t2 = b.build_xor(x, y, "mba").map_err(bld)?;
            b.build_int_sub(t1, t2, "mba").map_err(bld)
        }
    }
}

/// or(x, y)
fn mba_or<'ctx>(
    b: &Builder<'ctx>,
    x: IntValue<'ctx>,
    y: IntValue<'ctx>,
    variant: u32,
) -> Result<IntValue<'ctx>> {
    match variant % 3 {
        // (x + y) - (x & y)
        0 => {
            let t1 = b.build_int_add(x, y, "mba").map_err(bld)?;
            let t2 = b.build_and(x, y, "mba").map_err(bld)?;
            b.build_int_sub(t1, t2, "mba").map_err(bld)
        }
        // (x ^ y) + (x & y)
        1 => {
            let t1 = b.build_xor(x, y, "mba").map_err(bld)?;
            let t2 = b.build_and(x, y, "mba").map_err(bld)?;
            b.build_int_add(t1, t2, "mba").map_err(bld)
        }
        // (x & ~y) + y
        _ => {
            let t1 = b.build_not(y, "mba").map_err(bld)?;
            let t2 = b.build_and(x, t1, "mba").map_err(bld)?;
            b.build_int_add(t2, y, "mba").map_err(bld)
        }
    }
}

fn bld(e: impl std::fmt::Debug) -> anyhow::Error {
    anyhow::anyhow!("MBA builder: {e:?}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    fn parse_module<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes, "mba-test",
            ))
            .unwrap()
    }

    #[test]
    fn definedness_worklist_is_independent_of_block_layout() {
        let entry = "define i64 @flow(i64 noundef %x) {
            entry:
                %condition = icmp ult i64 %x, 10
                br i1 %condition, label %left, label %right
        ";
        let left = "left:
                %left_value = sub i64 %x, 3
                br label %join
        ";
        let right = "right:
                %right_value = add i64 %x, 7
                br label %join
        ";
        let join = "join:
                %value = phi i64 [ %left_value, %left ], [ %right_value, %right ]
                %result = xor i64 %value, 1515870810
                %chained = add i64 %result, %x
                ret i64 %chained
        ";
        let layouts = [
            (
                [left, right, join],
                ["left_value", "right_value", "result", "chained"],
            ),
            (
                [join, right, left],
                ["result", "chained", "right_value", "left_value"],
            ),
            (
                [right, join, left],
                ["right_value", "result", "chained", "left_value"],
            ),
        ];
        for (blocks, expected) in layouts {
            let context = Context::create();
            let module = parse_module(&context, &format!("{entry}{} }}", blocks.concat()));
            module.verify().unwrap();
            let original = module.print_to_string();
            let function = module.get_function("flow").unwrap();
            let mut counts = Counts::default();
            let targets = collect_targets(&context, &function, Some(&mut counts));
            let names: Vec<_> = targets
                .iter()
                .map(|instruction| instruction.get_name().unwrap().to_str().unwrap())
                .collect();
            assert_eq!(names, expected);
            assert_eq!(counts.considered, 4);
            assert_eq!(counts.eligible, 4);
            assert_eq!(counts.skipped, 0);
            assert_eq!(module.print_to_string(), original);
        }
    }

    #[test]
    fn definedness_worklist_keeps_unproven_producers_excluded() {
        let ir = "
            define i64 @unknown_load(ptr %p) {
                %value = load i64, ptr %p
                %frozen = freeze i64 %value
                %result = add i64 %frozen, 1
                ret i64 %result
            }
            define i64 @flags(i64 noundef %x) {
                %flagged = add nsw i64 %x, 1
                %result = xor i64 %flagged, 42
                ret i64 %result
            }
            define i64 @cycle(i64 noundef %limit) {
            entry:
                br label %loop
            loop:
                %value = phi i64 [ 0, %entry ], [ %next, %loop ]
                %next = add i64 %value, 1
                %condition = icmp ult i64 %next, %limit
                br i1 %condition, label %loop, label %exit
            exit:
                ret i64 %next
            }
            define i64 @undef_cycle(i64 noundef %limit) {
            entry:
                br label %loop
            loop:
                %value = phi i64 [ undef, %entry ], [ %next, %loop ]
                %next = add i64 %value, 1
                %condition = icmp ult i64 %next, %limit
                br i1 %condition, label %loop, label %exit
            exit:
                ret i64 %next
            }
            define i64 @unproven_arg_cycle(i64 %start, i64 noundef %limit) {
            entry:
                br label %loop
            loop:
                %value = phi i64 [ %start, %entry ], [ %next, %loop ]
                %next = add i64 %value, 1
                %condition = icmp ult i64 %next, %limit
                br i1 %condition, label %loop, label %exit
            exit:
                ret i64 %next
            }
            define i64 @unknown_constants(i64 noundef %x) {
                %undefined = xor i64 undef, %x
                %poisoned = or i64 poison, 42
                ret i64 %x
            }
            define i64 @known_load(ptr %p) {
            entry:
                br label %producer
            consumer:
                %result = xor i64 %value, 13
                ret i64 %result
            producer:
                %value = load i64, ptr %p, !noundef !0
                br label %consumer
            }
            !0 = !{}
        ";
        let context = Context::create();
        let module = parse_module(&context, ir);
        module.verify().unwrap();
        let cases: [(&str, &[&str]); 7] = [
            ("unknown_load", &[]),
            ("flags", &["flagged"]),
            ("cycle", &["next"]),
            ("undef_cycle", &[]),
            ("unproven_arg_cycle", &[]),
            ("unknown_constants", &[]),
            ("known_load", &["result"]),
        ];
        for (name, expected) in cases {
            let function = module.get_function(name).unwrap();
            let targets = collect_targets(&context, &function, None);
            let names: Vec<_> = targets
                .iter()
                .map(|instruction| instruction.get_name().unwrap().to_str().unwrap())
                .collect();
            assert_eq!(names, expected, "{name}");
        }
    }

    #[test]
    fn definedness_worklist_ignores_non_integer_users() {
        let ir = "
            declare i64 @consume(i64)
            declare token @llvm.experimental.gc.statepoint.p0(
                i64 immarg, i32 immarg, ptr, i32 immarg, i32 immarg, ...)
            define i64 @token_user(i64 noundef %x) gc \"statepoint-example\" {
                %first = add i64 %x, 1
                %second = xor i64 %first, 42
                %state = call token (i64, i32, ptr, i32, i32, ...)
                    @llvm.experimental.gc.statepoint.p0(
                        i64 0, i32 0, ptr elementtype(i64 (i64)) @consume, i32 1, i32 0,
                        i64 %second, i32 0, i32 0)
                ret i64 %second
            }
        ";
        let context = Context::create();
        let module = parse_module(&context, ir);
        module.verify().unwrap();
        let original = module.print_to_string();
        let function = module.get_function("token_user").unwrap();
        let mut counts = Counts::default();
        let targets = collect_targets(&context, &function, Some(&mut counts));
        let names: Vec<_> = targets
            .iter()
            .map(|instruction| instruction.get_name().unwrap().to_str().unwrap())
            .collect();
        assert_eq!(names, ["first", "second"]);
        assert_eq!(counts.considered, 2);
        assert_eq!(counts.eligible, 2);
        assert_eq!(counts.skipped, 0);
        assert_eq!(module.print_to_string(), original);
    }

    #[test]
    fn undef_operands_preserve_defined_bits() {
        // The select also covers undef flowing through SSA, not just literal
        // undef operands. Each source result is defined for either condition.
        let ir = "
            define i64 @masked(i64 %input) {
                %r = and i8 undef, 0
                %wide = zext i8 %r to i64
                ret i64 %wide
            }
            define i64 @filled(i64 %input) {
                %r = or i8 undef, -1
                %wide = zext i8 %r to i64
                ret i64 %wide
            }
            define i64 @selected(i64 %input) {
                %cond = trunc i64 %input to i1
                %value = select i1 %cond, i8 undef, i8 0
                %r = or i8 %value, -1
                %wide = zext i8 %r to i64
                ret i64 %wide
            }
            define i64 @frozen(i64 %input) {
                %value = freeze i8 undef
                %r = or i8 %value, -1
                %wide = zext i8 %r to i64
                ret i64 %wide
            }
        ";
        for seed in 0..16 {
            let context = Context::create();
            let module = parse_module(&context, ir);
            let mut rng = StdRng::seed_from_u64(seed);
            for function in module.get_functions() {
                transform_function(&context, &function, &mut rng, None).unwrap();
            }
            module.verify().unwrap();
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            for (name, expected) in [
                ("masked", 0),
                ("filled", 255),
                ("selected", 255),
                ("frozen", 255),
            ] {
                let function = unsafe {
                    engine
                        .get_function::<unsafe extern "C" fn(u64) -> u64>(name)
                        .unwrap()
                };
                for input in [0, 1] {
                    assert_eq!(
                        unsafe { function.call(input) },
                        expected,
                        "{name}({input}), seed {seed}\n{}",
                        module.print_to_string()
                    );
                }
            }
        }
    }

    #[test]
    fn integer_results_match_modular_arithmetic() {
        let widths = [1, 2, 3, 4, 8, 16, 32, 64, 128];
        let operations = ["add", "sub", "xor", "and", "or"];
        let mut ir = String::new();
        for bits in widths {
            for operation in operations {
                // Pointer arguments avoid platform-dependent i128/narrow integer
                // calling conventions. The caller supplies initialized integers,
                // expressed by !noundef on the loads; arithmetic keeps its width.
                let (inputs, result) = if bits == 128 {
                    (String::new(), String::new())
                } else {
                    (
                        format!(
                            "%a = trunc i128 %raw_a to i{bits}\n\
                             %b = trunc i128 %raw_b to i{bits}\n"
                        ),
                        format!("%wide = zext i{bits} %r to i128\n"),
                    )
                };
                let (a, b, r) = if bits == 128 {
                    ("raw_a", "raw_b", "r")
                } else {
                    ("a", "b", "wide")
                };
                ir.push_str(&format!(
                    "define void @{operation}_{bits}(ptr %lhs, ptr %rhs, ptr %out) {{\n\
                     %raw_a = load i128, ptr %lhs, align 1, !noundef !0\n\
                     %raw_b = load i128, ptr %rhs, align 1, !noundef !0\n\
                     {inputs}\
                     %r = {operation} i{bits} %{a}, %{b}\n\
                     {result}\
                     store i128 %{r}, ptr %out, align 1\n\
                     ret void\n}}\n"
                ));
            }
        }
        ir.push_str("!0 = !{}\n");
        for seed in [0, 1, 42] {
            let context = Context::create();
            let module = parse_module(&context, &ir);
            let mut rng = StdRng::seed_from_u64(seed);
            for function in module.get_functions() {
                transform_function(&context, &function, &mut rng, None).unwrap();
            }
            module.verify().unwrap();
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            for bits in widths {
                let mask = u128::MAX >> (128 - bits);
                let values: Vec<u128> = if bits <= 8 {
                    (0..=mask).collect()
                } else {
                    vec![
                        0,
                        1,
                        2,
                        mask >> 1,
                        (mask >> 1) + 1,
                        mask - 1,
                        mask,
                        0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA & mask,
                        0x55555555555555555555555555555555 & mask,
                    ]
                };
                for operation in operations {
                    let function = unsafe {
                        engine
                            .get_function::<unsafe extern "C" fn(
                                *const u128,
                                *const u128,
                                *mut u128,
                            )>(&format!("{operation}_{bits}"))
                            .unwrap()
                    };
                    for &a in &values {
                        for &b in &values {
                            let expected = match operation {
                                "add" => a.wrapping_add(b),
                                "sub" => a.wrapping_sub(b),
                                "xor" => a ^ b,
                                "and" => a & b,
                                "or" => a | b,
                                _ => unreachable!(),
                            } & mask;
                            let mut actual = 0;
                            unsafe { function.call(&a, &b, &mut actual) };
                            assert_eq!(
                                actual, expected,
                                "{operation} i{bits} ({a}, {b}), seed {seed}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn arx_rotations_shifts_and_bounded_loop_phis_are_proven_defined() {
        let ir = r#"
            declare i64 @llvm.fshl.i64(i64, i64, i64)
            declare i64 @llvm.fshr.i64(i64, i64, i64)
            declare i64 @llvm.bswap.i64(i64)
            declare i64 @llvm.ctlz.i64(i64, i1 immarg)

            define i64 @arx_defined(i64 noundef %x, i64 noundef %y) {
            entry:
                %a = xor i64 %x, -7046029254386353131
                %r1 = call i64 @llvm.fshl.i64(i64 %a, i64 %a, i64 13)
                %b = add i64 %r1, %y
                %s1 = lshr i64 %b, 29
                %s2 = shl i64 %a, 7
                %bs = call i64 @llvm.bswap.i64(i64 %s2)
                %cz = call i64 @llvm.ctlz.i64(i64 %bs, i1 false)
                %mix = xor i64 %s1, %cz
                %out = add i64 %mix, 5871781006564002453
                ret i64 %out
            }

            define i64 @bounded_crc_loop(i64 noundef %seed, i64 noundef %steps) {
            entry:
                %m = and i64 %steps, 7
                %lim = add nuw nsw i64 %m, 1
                %s0 = xor i64 %seed, -2960836687051489901
                %l0 = lshr i64 %seed, 17
                %lane0 = or i64 %l0, 1
                br label %loop
            loop:
                %acc = phi i64 [ %s0, %entry ], [ %acc_n, %loop ]
                %i = phi i64 [ 0, %entry ], [ %i_n, %loop ]
                %lane = phi i64 [ %lane0, %entry ], [ %lane_n, %loop ]
                %mul = mul i64 %i, -7046029254386353131
                %k = xor i64 %mul, %lane
                %rot = call i64 @llvm.fshl.i64(i64 %k, i64 %k, i64 11)
                %acc_n = add i64 %rot, 6364136223846793005
                %lane_n = xor i64 %acc_n, 1442695040888963407
                %i_n = add nuw nsw i64 %i, 1
                %done = icmp eq i64 %i, %lim
                br i1 %done, label %exit, label %loop
            exit:
                %res = xor i64 %acc_n, %lane_n
                ret i64 %res
            }

            define i64 @poison_shifts_and_flags_excluded(i64 noundef %x) {
            entry:
                %ex = lshr exact i64 %x, 3
                %bad1 = xor i64 %ex, 111
                %oob = shl i64 %x, 64
                %bad2 = xor i64 %oob, 222
                %czp = call i64 @llvm.ctlz.i64(i64 %x, i1 true)
                %bad3 = add i64 %czp, 333
                %r0 = add i64 %bad1, %bad2
                %r1 = add i64 %r0, %bad3
                ret i64 %r1
            }
        "#;
        let ctx = Context::create();
        let m = parse_module(&ctx, ir);
        m.verify().unwrap();

        let arx_names: Vec<_> =
            collect_targets(&ctx, &m.get_function("arx_defined").unwrap(), None)
                .into_iter()
                .map(|i| i.get_name().unwrap().to_str().unwrap().to_string())
                .collect();
        assert_eq!(arx_names, ["a", "b", "mix", "out"]);

        let loop_names: Vec<_> =
            collect_targets(&ctx, &m.get_function("bounded_crc_loop").unwrap(), None)
                .into_iter()
                .map(|i| i.get_name().unwrap().to_str().unwrap().to_string())
                .collect();
        for expected in [
            "m", "lim", "s0", "lane0", "k", "acc_n", "lane_n", "i_n", "res",
        ] {
            assert!(
                loop_names.iter().any(|n| n == expected),
                "expected `{expected}` in bounded_crc_loop MBA targets: {loop_names:?}"
            );
        }

        let bad_names: Vec<_> = collect_targets(
            &ctx,
            &m.get_function("poison_shifts_and_flags_excluded").unwrap(),
            None,
        )
        .into_iter()
        .map(|i| i.get_name().unwrap().to_str().unwrap().to_string())
        .collect();
        assert!(
            bad_names.is_empty(),
            "exact/oob shifts and poison ctlz must stay excluded: {bad_names:?}"
        );
    }
}
