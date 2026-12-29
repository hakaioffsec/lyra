// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Seeded linear MBA synthesis, not extra rounds of the fixed identity catalog.
//!
//! Index the Boolean input rows by 2*x_bit + y_bit. The four minterms with truth
//! masks 1, 2, 4, 8 form a basis. Choose three other Boolean functions and small
//! nonzero signed coefficients, then solve the four residual coefficients so
//! each row equals the original operation: add=[0,1,1,2], sub=[0,-1,1,0], etc.
//! Multiplying each row equality by its bit weight and summing proves equality
//! for complete words modulo 2^width, including carries/borrows. No SMT solver or
//! floating-point algebra is involved. Linear MBA simplifiers can recover it.
//!
//! The existing MBA defined-operand proof is mandatory: duplication of undef
//! values is not ordinary integer algebra. No freeze, flags promising no-wrap,
//! globals, or volatile operations are introduced. Original candidates are
//! visited once; generated expressions are not recursively expanded.

use anyhow::{ensure, Result};
use inkwell::builder::Builder;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::{
    AsValueRef, BasicValue, BasicValueEnum, FunctionValue, InstructionOpcode, InstructionValue,
    IntValue, Operand,
};
use llvm_sys::prelude::{LLVMBasicBlockRef, LLVMModuleRef, LLVMValueRef};
use rand::{seq::SliceRandom, RngExt};
use std::collections::HashSet;

use super::coverage::{self, Counts};
use super::{mba, seed, util};

unsafe extern "C" {
    fn lyra_collect_function_hot_loop_blocks(
        fn_ref: LLVMValueRef,
        out: *mut LLVMBasicBlockRef,
        max_out: u32,
    ) -> u32;
    fn lyra_mark_hot_loop_callees(module: LLVMModuleRef) -> u32;
    fn lyra_unmark_hot_loop_callees(module: LLVMModuleRef);
    fn lyra_collect_module_hot_loop_callees(
        module: LLVMModuleRef,
        out: *mut LLVMValueRef,
        max_out: u32,
    ) -> u32;
}

/// RAII guard that snapshots transitive hot-loop callees on the intact call
/// graph (before `--indirect-call` replaces direct calls with table loads) and
/// unconditionally removes temporary `"lyra.hot_loop_callee"` attributes on drop.
pub(crate) struct HotLoopCalleeGuard {
    module: LLVMModuleRef,
}

impl HotLoopCalleeGuard {
    pub(crate) fn mark(module: &Module<'_>) -> Self {
        let raw = module.as_mut_ptr();
        unsafe {
            lyra_mark_hot_loop_callees(raw);
        }
        Self { module: raw }
    }

    pub(crate) fn refresh(&self) {
        unsafe {
            lyra_mark_hot_loop_callees(self.module);
        }
    }
}

impl Drop for HotLoopCalleeGuard {
    fn drop(&mut self) {
        unsafe {
            lyra_unmark_hot_loop_callees(self.module);
        }
    }
}

/// Nesting-safe hot-loop snapshot guard for standalone `virtualize` calls:
/// snapshots pre-existing `lyra.hot_loop_callee` / `lyra.pf.hot_callee` marks
/// (such as from an outer `ir.rs` guard), runs `lyra_mark_hot_loop_callees`
/// on the intact pre-VM call graph, and on drop removes only marks it added.
pub(crate) struct ScopedHotLoopCalleeGuard {
    module: LLVMModuleRef,
    pre_hot: HashSet<LLVMValueRef>,
    pre_pf: HashSet<LLVMValueRef>,
}

impl ScopedHotLoopCalleeGuard {
    pub(crate) fn mark(module: &Module<'_>) -> Self {
        let mut pre_hot = HashSet::new();
        let mut pre_pf = HashSet::new();
        for f in module.get_functions() {
            let r = f.as_value_ref();
            if f.get_string_attribute(
                inkwell::attributes::AttributeLoc::Function,
                "lyra.hot_loop_callee",
            )
            .is_some()
            {
                pre_hot.insert(r);
            }
            if f.get_string_attribute(
                inkwell::attributes::AttributeLoc::Function,
                "lyra.pf.hot_callee",
            )
            .is_some()
            {
                pre_pf.insert(r);
            }
        }
        let raw = module.as_mut_ptr();
        unsafe {
            lyra_mark_hot_loop_callees(raw);
        }
        Self {
            module: raw,
            pre_hot,
            pre_pf,
        }
    }
}

impl Drop for ScopedHotLoopCalleeGuard {
    fn drop(&mut self) {
        const HOT_ATTR: &[u8] = b"lyra.hot_loop_callee";
        const PF_ATTR: &[u8] = b"lyra.pf.hot_callee";
        unsafe {
            let mut cur = llvm_sys::core::LLVMGetFirstFunction(self.module);
            while !cur.is_null() {
                if !self.pre_hot.contains(&cur) {
                    llvm_sys::core::LLVMRemoveStringAttributeAtIndex(
                        cur,
                        llvm_sys::LLVMAttributeFunctionIndex,
                        HOT_ATTR.as_ptr().cast(),
                        HOT_ATTR.len() as u32,
                    );
                }
                if !self.pre_pf.contains(&cur) {
                    llvm_sys::core::LLVMRemoveStringAttributeAtIndex(
                        cur,
                        llvm_sys::LLVMAttributeFunctionIndex,
                        PF_ATTR.as_ptr().cast(),
                        PF_ATTR.len() as u32,
                    );
                }
                cur = llvm_sys::core::LLVMGetNextFunction(cur);
            }
        }
    }
}

pub(crate) fn collect_hot_loop_callees(module: &Module<'_>) -> HashSet<usize> {
    let raw = module.as_mut_ptr();
    let total = unsafe { lyra_collect_module_hot_loop_callees(raw, std::ptr::null_mut(), 0) };
    if total == 0 {
        return HashSet::new();
    }
    let mut fns = vec![std::ptr::null_mut(); total as usize];
    let written = unsafe { lyra_collect_module_hot_loop_callees(raw, fns.as_mut_ptr(), total) };
    fns.into_iter()
        .take(written as usize)
        .filter(|f| !f.is_null())
        .map(|f| f as usize)
        .collect()
}

pub(crate) fn collect_hot_loop_blocks(function: &FunctionValue<'_>) -> HashSet<usize> {
    let fn_ref = function.as_value_ref();
    let total = unsafe { lyra_collect_function_hot_loop_blocks(fn_ref, std::ptr::null_mut(), 0) };
    if total == 0 {
        return HashSet::new();
    }
    let mut blocks = vec![std::ptr::null_mut(); total as usize];
    let written =
        unsafe { lyra_collect_function_hot_loop_blocks(fn_ref, blocks.as_mut_ptr(), total) };
    blocks
        .into_iter()
        .take(written as usize)
        .filter(|bb| !bb.is_null())
        .map(|bb| bb as usize)
        .collect()
}

pub(crate) fn inst_in_hot_loop(inst: InstructionValue<'_>, hot_blocks: &HashSet<usize>) -> bool {
    if hot_blocks.is_empty() {
        return false;
    }
    inst.get_parent()
        .is_some_and(|bb| hot_blocks.contains(&(bb.as_mut_ptr() as usize)))
}

const MAX_REWRITES: usize = 8;
const FUNCTION_GROWTH: usize = 160;
const MODULE_GROWTH: usize = 1024;
// At most 12 cached Boolean instructions + 7 coefficient multiplications + 6
// additions are needed. Reserve 32 new instructions (31 net) conservatively.
const MAX_NEW: usize = 32;
const RESERVATION: usize = MAX_NEW - 1;
const FREE_MASKS: [u8; 10] = [3, 5, 6, 7, 9, 10, 11, 12, 13, 14];
// Basis masks excluding x^y (6) and ~(x^y) (9) so split high-entropy XOR
// constants ((x ^ k) ^ c2) never recombine back to x ^ C in native decompilers.
const FREE_MASKS_NO_XOR: [u8; 8] = [3, 5, 7, 10, 11, 12, 13, 14];
const COEFFICIENTS: [i64; 14] = [-7, -6, -5, -4, -3, -2, -1, 1, 2, 3, 4, 5, 6, 7];

#[derive(Default)]
struct Stats {
    functions: usize,
    rewritten: usize,
    instructions_added: usize,
}

pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "mba-advanced", "applying pass");
    let mut rng = seed::for_pass(
        "mba_advanced",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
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
                "\"complete\":true,\"mode\":\"generated_linear\",\"functions\":{},\"instructions_added\":{},",
                stats.functions, stats.instructions_added
            ),
            Err(_) => "\"complete\":false,\"mode\":\"generated_linear\",".to_owned(),
        };
        counts.emit(
            "mba-advanced",
            "candidate_instructions",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    let stats = result?;
    tracing::info!(
        target: "lyra::pass",
        functions = stats.functions,
        ir_added = stats.instructions_added,
        "mba-advanced: generated {} expression(s)",
        stats.rewritten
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
    let hot_callees = collect_hot_loop_callees(module);
    let mut stats = Stats::default();
    for function in module.get_functions() {
        let exclusion = if util::should_skip_function_allowing_eh(&function) {
            Some("function_exclusion")
        } else if stats.instructions_added + RESERVATION > MODULE_GROWTH {
            Some("module_budget")
        } else {
            None
        };
        if let Some(reason) = exclusion {
            if let Some(counts) = counts.as_deref_mut() {
                for block in function.get_basic_block_iter() {
                    for inst in block.get_instructions() {
                        if mba::is_candidate_opcode(inst.get_opcode()) {
                            counts.considered += 1;
                            counts.skip(reason, 1);
                        }
                    }
                }
            }
            continue;
        }
        let targets = mba::collect_targets(context, &function, counts.as_deref_mut());
        let is_hot_callee = hot_callees.contains(&(function.as_value_ref() as usize));
        let hot_blocks = if targets.is_empty() || is_hot_callee {
            HashSet::new()
        } else {
            collect_hot_loop_blocks(&function)
        };
        let mut user_hi_const_cold = Vec::new();
        let mut user_hi_const_hot = Vec::new();
        let mut pass_hi_const = Vec::new();
        let mut other = Vec::new();
        for inst in targets {
            let in_hot = is_hot_callee || inst_in_hot_loop(inst, &hot_blocks);
            if integer_operands(inst)
                .is_ok_and(|(lhs, rhs)| has_high_entropy_const_operand(lhs, rhs))
            {
                if is_synthetic_pass_inst(context, inst) {
                    if in_hot {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip("hot_loop", 1);
                        }
                    } else {
                        pass_hi_const.push(inst);
                    }
                } else if in_hot {
                    user_hi_const_hot.push(inst);
                } else {
                    user_hi_const_cold.push(inst);
                }
            } else if in_hot {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.skip("hot_loop", 1);
                }
            } else {
                other.push(inst);
            }
        }
        user_hi_const_cold.shuffle(rng);
        user_hi_const_hot.shuffle(rng);
        pass_hi_const.shuffle(rng);
        other.shuffle(rng);
        user_hi_const_cold.extend(user_hi_const_hot);
        user_hi_const_cold.extend(pass_hi_const);
        user_hi_const_cold.extend(other);
        let targets = user_hi_const_cold;
        let mut function_growth = 0;
        let mut rewritten = 0;
        for inst in targets {
            let reason = if rewritten == MAX_REWRITES
                || function_growth + RESERVATION > FUNCTION_GROWTH
            {
                Some("function_budget")
            } else if stats.instructions_added + RESERVATION > MODULE_GROWTH {
                Some("module_budget")
            } else if inst.get_first_use().is_none() {
                Some("dead_instruction")
            } else {
                let (lhs, rhs) = integer_operands(inst)?;
                if lhs.is_constant_int() && rhs.is_constant_int() {
                    Some("constant_operands")
                } else if let Some(growth) = substitute(context, &builder, inst, lhs, rhs, rng)? {
                    function_growth += growth;
                    stats.instructions_added += growth;
                    rewritten += 1;
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.transformed += 1;
                    }
                    None
                } else {
                    Some("substitution_declined")
                }
            };
            if let (Some(reason), Some(counts)) = (reason, counts.as_deref_mut()) {
                counts.skip(reason, 1);
            }
        }
        stats.rewritten += rewritten;
        if rewritten != 0 {
            stats.functions += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.record_function(&function.get_name().to_string_lossy());
            }
        }
    }
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("advanced MBA verification failed: {error}"))?;
    Ok(stats)
}

fn integer_operands(inst: InstructionValue<'_>) -> Result<(IntValue<'_>, IntValue<'_>)> {
    match (inst.get_operand(0), inst.get_operand(1)) {
        (
            Some(Operand::Value(BasicValueEnum::IntValue(lhs))),
            Some(Operand::Value(BasicValueEnum::IntValue(rhs))),
        ) => Ok((lhs, rhs)),
        _ => anyhow::bail!("advanced MBA received unsupported operands"),
    }
}

pub(crate) fn has_high_entropy_const_operand(lhs: IntValue<'_>, rhs: IntValue<'_>) -> bool {
    let width = lhs.get_type().get_bit_width();
    if !matches!(width, 32 | 64) {
        return false;
    }
    matches!(
        (
            lhs.get_zero_extended_constant(),
            rhs.get_zero_extended_constant(),
        ),
        (None, Some(bits)) | (Some(bits), None)
            if super::constant_blinding::is_high_entropy_literal(width, bits)
    )
}

pub(super) fn is_synthetic_pass_inst(context: &Context, inst: InstructionValue<'_>) -> bool {
    inst.get_metadata(context.get_kind_id(super::array_encoding::MARKER))
        .is_some()
        || inst
            .get_metadata(context.get_kind_id(super::gep_offset::MARKER))
            .is_some()
        || inst
            .get_metadata(context.get_kind_id(super::indirect_global::MARKER))
            .is_some()
        || inst
            .get_metadata(context.get_kind_id(super::opaque_predicates::COUPLED_MARKER))
            .is_some()
        || inst
            .get_metadata(context.get_kind_id(super::opaque_predicates::SYNTHETIC_MARKER))
            .is_some()
        || inst
            .get_metadata(context.get_kind_id(super::arg_encode::MARKER))
            .is_some()
        || inst
            .get_metadata(context.get_kind_id(super::control_flow_flatten::MARKER))
            .is_some()
        || inst
            .get_metadata(context.get_kind_id(super::indirect_branch::MARKER))
            .is_some()
        || inst
            .get_metadata(context.get_kind_id("lyra.ib.switch.index"))
            .is_some()
        || inst
            .get_metadata(context.get_kind_id("lyra.ic.index"))
            .is_some()
}

fn synthesize(
    opcode: InstructionOpcode,
    avoid_xor_recombine: bool,
    rng: &mut impl RngExt,
) -> [i64; 16] {
    let mut residual = match opcode {
        InstructionOpcode::Add => [0, 1, 1, 2],
        InstructionOpcode::Sub => [0, -1, 1, 0],
        InstructionOpcode::Xor => [0, 1, 1, 0],
        InstructionOpcode::And => [0, 0, 0, 1],
        InstructionOpcode::Or => [0, 1, 1, 1],
        _ => unreachable!("MBA eligibility restricts the opcode"),
    };
    let mut coefficients = [0; 16];
    let chosen: [u8; 3] = if avoid_xor_recombine {
        let mut masks = FREE_MASKS_NO_XOR;
        masks.shuffle(rng);
        [masks[0], masks[1], masks[2]]
    } else {
        let mut masks = FREE_MASKS;
        masks.shuffle(rng);
        [masks[0], masks[1], masks[2]]
    };
    for &mask in &chosen {
        let coefficient = COEFFICIENTS[rng.random_range(0..COEFFICIENTS.len())];
        coefficients[mask as usize] = coefficient;
        for (row, value) in residual.iter_mut().enumerate() {
            *value -= coefficient * i64::from((mask >> row) & 1);
        }
    }
    for (row, coefficient) in residual.into_iter().enumerate() {
        coefficients[1 << row] = coefficient;
    }
    coefficients
}

// Each truth mask is materialized at most once per replacement. Values x/y are
// free; other used masks each add one instruction after their dependencies.
// The cache is a fixed stack array, not a map.
fn boolean<'ctx>(
    mask: u8,
    builder: &Builder<'ctx>,
    cache: &mut [Option<IntValue<'ctx>>; 16],
) -> Result<IntValue<'ctx>> {
    if let Some(value) = cache[mask as usize] {
        return Ok(value);
    }
    let (left, right, opcode) = match mask {
        1 => (14, None, InstructionOpcode::Xor),
        2 => (3, Some(10), InstructionOpcode::And),
        3 => (12, None, InstructionOpcode::Xor),
        4 => (12, Some(5), InstructionOpcode::And),
        5 => (10, None, InstructionOpcode::Xor),
        6 => (12, Some(10), InstructionOpcode::Xor),
        7 => (8, None, InstructionOpcode::Xor),
        8 => (12, Some(10), InstructionOpcode::And),
        9 => (6, None, InstructionOpcode::Xor),
        11 => (3, Some(10), InstructionOpcode::Or),
        13 => (12, Some(5), InstructionOpcode::Or),
        14 => (12, Some(10), InstructionOpcode::Or),
        _ => unreachable!("leaf Boolean values are cached"),
    };
    let lhs = boolean(left, builder, cache)?;
    let value = if let Some(right) = right {
        let rhs = boolean(right, builder, cache)?;
        match opcode {
            InstructionOpcode::And => builder.build_and(lhs, rhs, ""),
            InstructionOpcode::Or => builder.build_or(lhs, rhs, ""),
            InstructionOpcode::Xor => builder.build_xor(lhs, rhs, ""),
            _ => unreachable!(),
        }?
    } else {
        builder.build_not(lhs, "")?
    };
    cache[mask as usize] = Some(value);
    Ok(value)
}

pub(crate) fn split_high_entropy_constant<'ctx>(
    builder: &Builder<'ctx>,
    opcode: InstructionOpcode,
    lhs: IntValue<'ctx>,
    rhs: IntValue<'ctx>,
    rng: &mut impl RngExt,
) -> Result<Option<(IntValue<'ctx>, IntValue<'ctx>, InstructionValue<'ctx>)>> {
    if !matches!(
        opcode,
        InstructionOpcode::Xor | InstructionOpcode::Add | InstructionOpcode::Sub
    ) {
        return Ok(None);
    }
    let ty = lhs.get_type();
    let width = ty.get_bit_width();
    if !matches!(width, 32 | 64) {
        return Ok(None);
    }
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let (const_on_rhs, dyn_val, c_bits) = match (
        lhs.get_zero_extended_constant(),
        rhs.get_zero_extended_constant(),
    ) {
        (None, Some(bits)) if super::constant_blinding::is_high_entropy_literal(width, bits) => {
            (true, lhs, bits & mask)
        }
        (Some(bits), None) if super::constant_blinding::is_high_entropy_literal(width, bits) => {
            (false, rhs, bits & mask)
        }
        _ => return Ok(None),
    };
    let compute_c2 = |k: u64| -> u64 {
        match opcode {
            InstructionOpcode::Xor => (c_bits ^ k) & mask,
            InstructionOpcode::Add => c_bits.wrapping_sub(k) & mask,
            InstructionOpcode::Sub => c_bits.wrapping_add(k) & mask,
            _ => unreachable!(),
        }
    };
    let mut k = 0u64;
    let mut c2 = 0u64;
    for _ in 0..16 {
        let cand = rng.random::<u64>() & mask;
        let rem = compute_c2(cand);
        if super::constant_blinding::is_high_entropy_literal(width, cand)
            && super::constant_blinding::is_high_entropy_literal(width, rem)
        {
            k = cand;
            c2 = rem;
            break;
        }
    }
    if k == 0 {
        k = (c_bits ^ 0x5a5a_5a5a_a5a5_a5a5u64) & mask;
        c2 = compute_c2(k);
    }
    let k_val = ty.const_int(k, false);
    let c2_val = ty.const_int(c2, false);
    let masked = match opcode {
        InstructionOpcode::Xor => builder.build_xor(dyn_val, k_val, "")?,
        InstructionOpcode::Add | InstructionOpcode::Sub => {
            builder.build_int_add(dyn_val, k_val, "")?
        }
        _ => unreachable!(),
    };
    let Some(pre_inst) = masked.as_instruction_value() else {
        return Ok(None);
    };
    let (new_lhs, new_rhs) = if const_on_rhs {
        (masked, c2_val)
    } else {
        (c2_val, masked)
    };
    Ok(Some((new_lhs, new_rhs, pre_inst)))
}

fn substitute<'ctx>(
    context: &'ctx Context,
    builder: &Builder<'ctx>,
    inst: InstructionValue<'ctx>,
    lhs: IntValue<'ctx>,
    rhs: IntValue<'ctx>,
    rng: &mut impl RngExt,
) -> Result<Option<usize>> {
    let ty = lhs.get_type();
    let width = ty.get_bit_width();
    let previous = inst.get_previous_instruction();
    builder.position_before(&inst);
    let (mba_lhs, mba_rhs, pre_mask_inst) =
        match split_high_entropy_constant(builder, inst.get_opcode(), lhs, rhs, rng)? {
            Some((nl, nr, pre)) => (nl, nr, Some(pre)),
            None => (lhs, rhs, None),
        };
    let avoid_xor_recombine =
        pre_mask_inst.is_some() && inst.get_opcode() == InstructionOpcode::Xor;
    let coefficients = synthesize(inst.get_opcode(), avoid_xor_recombine, rng);
    let mut masks = [0u8; 7];
    let mut terms = 0;
    for (mask, &coefficient) in coefficients.iter().enumerate() {
        // Normalize zero coefficients modulo the operand width before building
        // anything. In particular, nonzero integer coefficients can vanish at i2.
        if coefficient != 0 && !(width < 64 && (coefficient as u64 & ((1u64 << width) - 1)) == 0) {
            ensure!(terms < masks.len(), "advanced MBA term bound exceeded");
            masks[terms] = mask as u8;
            terms += 1;
        }
    }
    masks[..terms].shuffle(rng);
    let mut cache = [None; 16];
    cache[10] = Some(mba_rhs);
    cache[12] = Some(mba_lhs);
    let mut sum = None;
    for &mask in &masks[..terms] {
        let value = boolean(mask, builder, &mut cache)?;
        let coefficient = coefficients[mask as usize];
        let unit =
            coefficient == 1 || (width < 64 && (coefficient as u64 & ((1u64 << width) - 1)) == 1);
        let term = if unit {
            value
        } else {
            // Sign-extension is essential for negative coefficients at widths >64.
            builder.build_int_mul(value, ty.const_int(coefficient as u64, true), "")?
        };
        sum = Some(if let Some(sum) = sum {
            builder.build_int_add(sum, term, "")?
        } else {
            term
        });
    }
    let sum = sum.ok_or_else(|| anyhow::anyhow!("empty advanced MBA expression"))?;
    let mut inserted = [None; MAX_NEW];
    let mut count = 0;
    let mut current = inst.get_previous_instruction();
    while current != previous {
        let instruction =
            current.ok_or_else(|| anyhow::anyhow!("lost advanced MBA insertion boundary"))?;
        ensure!(count < MAX_NEW, "advanced MBA expansion exceeded its bound");
        inserted[count] = Some(instruction);
        count += 1;
        current = instruction.get_previous_instruction();
    }
    let min_count = if pre_mask_inst.is_some() { 2 } else { 1 };
    if count <= min_count || !inserted[..count].contains(&sum.as_instruction_value()) {
        // Builder folding can make a generated expression trivial. Remove the
        // temporary DAG in reverse insertion order, leaving the original intact.
        for instruction in inserted[..count].iter().flatten() {
            unsafe { llvm_sys::core::LLVMInstructionEraseFromParent(instruction.as_value_ref()) };
        }
        return Ok(None);
    }
    if let Some(pre) = pre_mask_inst {
        let coeff_kind = context.get_kind_id(super::nonlinear_mba::COEFF_MARKER);
        let coeff_md = context.metadata_node(&[]);
        for instruction in inserted[..count].iter().flatten() {
            if *instruction != pre {
                let _ = instruction.set_metadata(coeff_md, coeff_kind);
            }
        }
    }
    unsafe {
        llvm_sys::core::LLVMReplaceAllUsesWith(inst.as_value_ref(), sum.as_value_ref());
        llvm_sys::core::LLVMInstructionEraseFromParent(inst.as_value_ref());
    }
    builder.clear_insertion_position();
    Ok(Some(count - 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    const OPERATIONS: [(&str, InstructionOpcode); 5] = [
        ("add", InstructionOpcode::Add),
        ("sub", InstructionOpcode::Sub),
        ("xor", InstructionOpcode::Xor),
        ("and", InstructionOpcode::And),
        ("or", InstructionOpcode::Or),
    ];

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "advanced-mba-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    fn expected(op: &str, a: u128, b: u128) -> u128 {
        match op {
            "add" => a.wrapping_add(b),
            "sub" => a.wrapping_sub(b),
            "xor" => a ^ b,
            "and" => a & b,
            "or" => a | b,
            _ => unreachable!(),
        }
    }

    #[test]
    fn generated_coefficients_satisfy_every_boolean_row() {
        for seed in 0..128 {
            let mut rng = StdRng::seed_from_u64(seed);
            for (name, opcode) in OPERATIONS {
                for avoid_xor in [false, true] {
                    let coefficients = synthesize(opcode, avoid_xor, &mut rng);
                    if avoid_xor {
                        assert_eq!(coefficients[6], 0, "{name} seed {seed}");
                        assert_eq!(coefficients[9], 0, "{name} seed {seed}");
                    }
                    for x in 0..=1 {
                        for y in 0..=1 {
                            let row = 2 * x + y;
                            let actual: i64 = coefficients
                                .iter()
                                .enumerate()
                                .map(|(mask, coefficient)| coefficient * ((mask >> row) & 1) as i64)
                                .sum();
                            let oracle = if name == "sub" {
                                x as i64 - y as i64
                            } else {
                                expected(name, x as u128, y as u128) as i64
                            };
                            assert_eq!(
                                actual, oracle,
                                "{name}, avoid_xor={avoid_xor}, row {row}, seed {seed}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn native_reordered_ssa_and_phi_consumers_are_rewritten() {
        // Multiplication is proven defined but is not an MBA candidate. Thus
        // the sole rewrite must be the consumer preceding its producer(s).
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
                    &format!("define i64 @reordered(i64 noundef %x) {{\n{body}\n}}"),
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
                assert_eq!(stats.rewritten, 1, "seed {seed}");
                assert_eq!(counts.considered, 1);
                assert_eq!(counts.transformed, 1);
                assert_eq!(counts.skipped, 0);
                module.verify().unwrap();
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                type Call = unsafe extern "C" fn(u64) -> u64;
                let call = unsafe { engine.get_function::<Call>("reordered").unwrap() };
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
                        "input {input:#x}, seed {seed}"
                    );
                }
            }
        }
    }

    #[test]
    fn native_generated_mba_matches_modular_arithmetic_across_widths() {
        let widths = [2, 3, 4, 8, 16, 32, 64, 128];
        let mut ir = String::new();
        for bits in widths {
            for (name, _) in OPERATIONS {
                // Pointer I/O avoids narrow/i128 host calling-convention assumptions.
                let (inputs, output, lhs, rhs, result) = if bits == 128 {
                    (String::new(), String::new(), "raw_a", "raw_b", "r")
                } else {
                    (
                        format!("%a = trunc i128 %raw_a to i{bits}\n%b = trunc i128 %raw_b to i{bits}\n"),
                        format!("%wide = zext i{bits} %r to i128\n"),
                        "a", "b", "wide",
                    )
                };
                ir.push_str(&format!(
                    "define void @{name}_{bits}(ptr %lhs, ptr %rhs, ptr %out) {{\n\
                     %raw_a = load i128, ptr %lhs, align 1, !noundef !0\n\
                     %raw_b = load i128, ptr %rhs, align 1, !noundef !0\n\
                     {inputs}%r = {name} i{bits} %{lhs}, %{rhs}\n{output}\
                     store i128 %{result}, ptr %out, align 1\nret void\n}}\n"
                ));
            }
        }
        ir.push_str("!0 = !{}\n");
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            for seed in [0, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, &ir);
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
                assert_eq!(stats.rewritten, widths.len() * OPERATIONS.len());
                assert_eq!(counts.considered, counts.transformed + counts.skipped);
                assert_eq!(counts.skipped, 0);
                let engine = module.create_jit_execution_engine(level).unwrap();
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
                    for (name, _) in OPERATIONS {
                        type Call = unsafe extern "C" fn(*const u128, *const u128, *mut u128);
                        let name_with_width = format!("{name}_{bits}");
                        let plain =
                            unsafe { reference.get_function::<Call>(&name_with_width).unwrap() };
                        let obfuscated =
                            unsafe { engine.get_function::<Call>(&name_with_width).unwrap() };
                        for &a in &values {
                            for &b in &values {
                                let oracle = expected(name, a, b) & mask;
                                let (mut original, mut actual) = (0, 0);
                                unsafe {
                                    plain.call(&a, &b, &mut original);
                                    obfuscated.call(&a, &b, &mut actual);
                                }
                                assert_eq!(original, oracle);
                                assert_eq!(
                                    actual, oracle,
                                    "{name} i{bits}({a}, {b}), seed {seed}, {level:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn unproven_poison_float_vector_and_boolean_inputs_stay_intact() {
        let ir = r#"
            define i64 @masked() {
                %r = and i8 undef, 0
                %wide = zext i8 %r to i64
                ret i64 %wide
            }
            define i64 @filled() {
                %r = or i8 undef, -1
                %wide = zext i8 %r to i64
                ret i64 %wide
            }
            define i64 @frozen() {
                %a = freeze i8 undef
                %r = or i8 %a, -1
                %wide = zext i8 %r to i64
                ret i64 %wide
            }
            define i64 @unproven(i64 %x) {
                %r = add i64 %x, 1
                ret i64 %r
            }
            define i64 @poisoned() {
                %r = add i64 poison, 1
                ret i64 %r
            }
            define double @floating(double %x, double %y) {
                %r = fadd double %x, %y
                ret double %r
            }
            define <2 x i32> @vector(<2 x i32> noundef %x, <2 x i32> noundef %y) {
                %r = add <2 x i32> %x, %y
                ret <2 x i32> %r
            }
            define i1 @boolean(i1 noundef %x, i1 noundef %y) {
                %r = xor i1 %x, %y
                ret i1 %r
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let before = module.print_to_string();
        let mut counts = Counts::default();
        let stats = transform(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(stats.rewritten, 0);
        assert_eq!(counts.considered, counts.skipped);
        assert_eq!(module.print_to_string(), before);
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            for (name, oracle) in [("masked", 0), ("filled", 255), ("frozen", 255)] {
                assert_eq!(
                    engine
                        .get_function::<unsafe extern "C" fn() -> u64>(name)
                        .unwrap()
                        .call(),
                    oracle
                );
            }
            let floating = engine
                .get_function::<unsafe extern "C" fn(f64, f64) -> f64>("floating")
                .unwrap();
            assert_eq!(floating.call(-0.0, -0.0).to_bits(), (-0.0f64).to_bits());
            assert_eq!(floating.call(1.5, 2.25).to_bits(), 3.75f64.to_bits());
            assert!(floating.call(f64::NAN, 0.0).is_nan());
        }
    }

    fn instruction_count(module: &Module<'_>) -> usize {
        module
            .get_functions()
            .flat_map(|function| function.get_basic_block_iter())
            .flat_map(|block| block.get_instructions())
            .count()
    }

    #[test]
    fn deterministic_single_visit_growth_budgets() {
        let mut ir = String::new();
        for function in 0..40 {
            ir.push_str(&format!(
                "define i64 @f{function}(i64 noundef %x, i64 noundef %y) {{\n\
                 %v0 = add i64 %x, %y\n"
            ));
            for instruction in 1..16 {
                ir.push_str(&format!(
                    "%v{instruction} = xor i64 %v{}, %y\n",
                    instruction - 1
                ));
            }
            ir.push_str("ret i64 %v15\n}\n");
        }
        let context = Context::create();
        let mut module = parse(&context, &ir);
        let mut repeat = parse(&context, &ir);
        let mut different = parse(&context, &ir);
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
            &mut different,
            &mut StdRng::seed_from_u64(43),
            None,
        )
        .unwrap();
        assert_eq!(
            counts.considered,
            40 * 16,
            "generated instructions must not become new candidates"
        );
        assert_eq!(counts.considered, counts.transformed + counts.skipped);
        assert!(stats.rewritten > 0 && stats.rewritten <= 40 * MAX_REWRITES);
        assert!(stats.instructions_added <= MODULE_GROWTH);
        assert_eq!(
            instruction_count(&module) - before,
            stats.instructions_added
        );
        assert!(counts.skip_reasons["function_budget"] > 0);
        assert!(counts.skip_reasons["module_budget"] > 0);
        for function in module.get_functions() {
            let after: usize = function
                .get_basic_block_iter()
                .map(|block| block.get_instructions().count())
                .sum();
            assert!(after - 17 <= FUNCTION_GROWTH);
        }
        assert_eq!(module.print_to_string(), repeat.print_to_string());
        assert_ne!(module.print_to_string(), different.print_to_string());
    }

    #[test]
    fn high_entropy_constants_split_cleanly_and_preserve_constant_blinding_budget() {
        let ir = r#"
            define i32 @mix_consts(i32 noundef %x, i32 noundef %y) {
                %a = xor i32 %x, 1662111840
                %b = add i32 %a, -2059682297
                %c = sub i32 %b, 1828229037
                %d = sub i32 1382586861, %c
                %e = xor i32 %d, %y
                %f = add i32 %e, 531190675
                %g = xor i32 %f, -1618955117
                ret i32 %g
            }
            define i64 @mix_consts64(i64 noundef %x) {
                %a = xor i64 %x, 7094818852499832419
                %b = sub i64 -3819410105021120785, %a
                %c = add i64 %b, 1234567890123456789
                ret i64 %c
            }
        "#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for (use_nonlinear, opt) in [
            (false, OptimizationLevel::None),
            (false, OptimizationLevel::Aggressive),
            (true, OptimizationLevel::Aggressive),
        ] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            if use_nonlinear {
                super::super::nonlinear_mba::apply(&context, &mut obf_mod).unwrap();
            } else {
                transform(&context, &mut obf_mod, &mut StdRng::seed_from_u64(42), None).unwrap();
            }
            super::super::constant_blinding::apply(&context, &mut obf_mod).unwrap();
            assert!(obf_mod.verify().is_ok());

            let ir_text = obf_mod.print_to_string().to_string();
            for lit in [
                "1662111840",
                "-2059682297",
                "1828229037",
                "1382586861",
                "531190675",
                "-1618955117",
                "7094818852499832419",
                "-3819410105021120785",
                "1234567890123456789",
            ] {
                assert!(
                    !ir_text.contains(lit),
                    "high-entropy literal {lit} leaked (nonlinear={use_nonlinear}):\n{ir_text}"
                );
            }

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type Fn32 = unsafe extern "C" fn(u32, u32) -> u32;
                type Fn64 = unsafe extern "C" fn(u64) -> u64;
                let ref32 = plain_engine.get_function::<Fn32>("mix_consts").unwrap();
                let obf32 = obf_engine.get_function::<Fn32>("mix_consts").unwrap();
                let ref64 = plain_engine.get_function::<Fn64>("mix_consts64").unwrap();
                let obf64 = obf_engine.get_function::<Fn64>("mix_consts64").unwrap();
                for &(x, y) in &[
                    (0u32, 0u32),
                    (1, u32::MAX),
                    (0xdead_beef, 0xcafe_babe),
                    (0x8000_0000, 0x7fff_ffff),
                ] {
                    assert_eq!(obf32.call(x, y), ref32.call(x, y));
                }
                for &x in &[0u64, 1, u64::MAX, 0x0123_4567_89ab_cdef] {
                    assert_eq!(obf64.call(x), ref64.call(x));
                }
            }
        }
    }

    #[test]
    fn user_high_entropy_constants_outrank_synthetic_pass_ops_and_avoid_xor_recombine() {
        let ir = r#"
            define i32 @packed_user_consts(i32 noundef %x, i32 noundef %y) {
                %s0 = xor i32 %x, 305419896, !lyra.arg_encode !0
                %s1 = xor i32 %y, 1985229328, !lyra.arg_encode !0
                %s2 = xor i32 %s0, 2271560481, !lyra.array_encode !0
                %s3 = add i32 %s1, 1432778632, !lyra.array_encode !0
                %s4 = xor i32 %s2, 16909060, !lyra.opaque_coupled !0
                %s5 = xor i32 %s3, 84281096, !lyra.gep_offset !0
                %u0 = xor i32 %s4, 1992598505
                %u1 = xor i32 %s5, 1285425747
                %u2 = xor i32 %u0, 1387696359
                %u3 = add i32 %u1, %u2
                ret i32 %u3
            }
            !0 = !{}
        "#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_eng = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        for use_nonlinear in [false, true] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            if use_nonlinear {
                super::super::nonlinear_mba::apply(&context, &mut obf_mod).unwrap();
            } else {
                transform(&context, &mut obf_mod, &mut StdRng::seed_from_u64(42), None).unwrap();
            }
            obf_mod.verify().unwrap();
            let text = obf_mod.print_to_string().to_string();
            for lit in ["1992598505", "1285425747", "1387696359"] {
                assert!(
                    !text.contains(lit),
                    "user literal {lit} should outrank synthetic pass ops (nonlinear={use_nonlinear})"
                );
            }
            let obf_eng = obf_mod
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type Fn32 = unsafe extern "C" fn(u32, u32) -> u32;
                let r = plain_eng
                    .get_function::<Fn32>("packed_user_consts")
                    .unwrap();
                let o = obf_eng.get_function::<Fn32>("packed_user_consts").unwrap();
                for &(a, b) in &[
                    (0u32, 0u32),
                    (1, 2),
                    (0xdead_beef, 0x1234_5678),
                    (u32::MAX, 7),
                ] {
                    assert_eq!(o.call(a, b), r.call(a, b));
                }
            }
        }
    }

    #[test]
    fn transforms_itanium_and_windows_msvc_eh_functions() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        util::init_llvm_test_targets();
        let itanium_ir = r#"
            declare i32 @__gxx_personality_v0(...)
            define internal i32 @id(i32 noundef %x) nounwind { ret i32 %x }
            define i32 @eh_mix(i32 noundef %a, i32 noundef %b) personality ptr @__gxx_personality_v0 {
            entry:
                %v = invoke noundef i32 @id(i32 noundef %a) to label %ok unwind label %lpad
            ok:
                %r = xor i32 %v, %b
                %s = add i32 %r, 123456789
                ret i32 %s
            lpad:
                %ex = landingpad { ptr, i32 } cleanup
                resume { ptr, i32 } %ex
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, itanium_ir);
        util::set_native_test_target(&plain);
        let mut obf = parse(&context, itanium_ir);
        util::set_native_test_target(&obf);
        let stats = transform(&context, &mut obf, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert!(
            stats.rewritten > 0,
            "expected MBA rewrites in Itanium EH fn"
        );
        obf.verify().unwrap();
        let pe = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let oe = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type F = unsafe extern "C" fn(u32, u32) -> u32;
            let rf = pe.get_function::<F>("eh_mix").unwrap();
            let of = oe.get_function::<F>("eh_mix").unwrap();
            for (a, b) in [(0u32, 0u32), (17, 99), (0xdead_beef, 0x1234_5678)] {
                assert_eq!(of.call(a, b), rf.call(a, b));
            }
        }

        let msvc_ir = r#"
            target triple = "x86_64-pc-windows-msvc"
            target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
            declare i32 @__CxxFrameHandler3(...)
            declare i32 @may_throw(i32)
            define i32 @win_eh_mix(i32 noundef %a, i32 noundef %b) personality ptr @__CxxFrameHandler3 {
            entry:
                %v = invoke noundef i32 @may_throw(i32 %a) to label %ok unwind label %dispatch
            ok:
                %r = xor i32 %v, %b
                %s = add i32 %r, 123456789
                br label %exit
            dispatch:
                %cs = catchswitch within none [label %catch] unwind to caller
            catch:
                %cp = catchpad within %cs [ptr null, i32 64, ptr null]
                %c = add i32 %a, %b
                catchret from %cp to label %exit
            exit:
                %ans = phi i32 [ %s, %ok ], [ %c, %catch ]
                ret i32 %ans
            }
        "#;
        let mut win = parse(&context, msvc_ir);
        let wstats = transform(&context, &mut win, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert!(wstats.rewritten > 0, "expected MBA rewrites in MSVC EH fn");
        win.verify().unwrap();
        let triple = TargetTriple::create("x86_64-pc-windows-msvc");
        let tm = Target::from_triple(&triple)
            .unwrap()
            .create_target_machine(
                &triple,
                "generic",
                "",
                OptimizationLevel::Aggressive,
                RelocMode::Default,
                CodeModel::Default,
            )
            .unwrap();
        assert!(
            tm.write_to_memory_buffer(&win, FileType::Object)
                .unwrap()
                .as_slice()
                .len()
                > 64
        );
    }

    #[test]
    fn tier61_hot_loop_throttles_low_entropy_mba_while_preserving_high_entropy_and_small_loops() {
        use inkwell::values::AnyValue;
        let ir = r#"
            define i32 @hot_low_only(i32 noundef %n, i32 noundef %seed) {
            entry:
              %slot = alloca i32, align 4
              store i32 %seed, ptr %slot, align 4
              %z = icmp eq i32 %n, 0
              br i1 %z, label %exit, label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %next, %loop ]
              %cur = load i32, ptr %slot, align 4, !noundef !0
              %acc1 = xor i32 %cur, %seed
              %acc2 = add i32 %acc1, 7
              %acc3 = sub i32 %acc2, 3
              store i32 %acc3, ptr %slot, align 4
              %next = add i32 %i, 1
              %done = icmp eq i32 %next, %n
              br i1 %done, label %exit, label %loop
            exit:
              %out = load i32, ptr %slot, align 4, !noundef !0
              ret i32 %out
            }

            define i32 @hot_with_magic(i32 noundef %n, i32 noundef %seed) {
            entry:
              %slot = alloca i32, align 4
              store i32 %seed, ptr %slot, align 4
              %z = icmp eq i32 %n, 0
              br i1 %z, label %exit, label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %next, %loop ]
              %cur = load i32, ptr %slot, align 4, !noundef !0
              %acc1 = xor i32 %cur, 1662111840
              %acc2 = add i32 %acc1, 1
              store i32 %acc2, ptr %slot, align 4
              %next = add i32 %i, 1
              %done = icmp eq i32 %next, %n
              br i1 %done, label %exit, label %loop
            exit:
              %out = load i32, ptr %slot, align 4, !noundef !0
              ret i32 %out
            }

            define i32 @small_bounded(i32 noundef %seed) {
            entry:
              %slot = alloca i32, align 4
              store i32 %seed, ptr %slot, align 4
              br label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %next, %loop ]
              %cur = load i32, ptr %slot, align 4, !noundef !0
              %acc1 = xor i32 %cur, %seed
              %acc2 = add i32 %acc1, 7
              store i32 %acc2, ptr %slot, align 4
              %next = add i32 %i, 1
              %done = icmp eq i32 %next, 4
              br i1 %done, label %exit, label %loop
            exit:
              %out = load i32, ptr %slot, align 4, !noundef !0
              ret i32 %out
            }
            !0 = !{}
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for use_nonlinear in [false, true] {
            let mut obf = parse(&context, ir);
            util::set_native_test_target(&obf);
            let mut counts = Counts::default();
            if use_nonlinear {
                super::super::nonlinear_mba::apply(&context, &mut obf).unwrap();
            } else {
                transform(
                    &context,
                    &mut obf,
                    &mut StdRng::seed_from_u64(42),
                    Some(&mut counts),
                )
                .unwrap();
                assert_eq!(counts.considered, counts.transformed + counts.skipped);
                assert!(
                    counts.skip_reasons.get("hot_loop").copied().unwrap_or(0) >= 3,
                    "expected hot_loop skips: {:?}",
                    counts.skip_reasons
                );
            }
            obf.verify().unwrap();

            // hot_low_only's hot loop block must stay untouched (0 MBA/cubic-icmp expansion inside the hot loop).
            let loop_insts = |m: &Module<'_>, name: &str| -> usize {
                m.get_function(name)
                    .unwrap()
                    .get_basic_block_iter()
                    .find(|b| b.get_name().to_str() == Ok("loop"))
                    .unwrap()
                    .get_instructions()
                    .count()
            };
            assert_eq!(
                loop_insts(&obf, "hot_low_only"),
                loop_insts(&plain, "hot_low_only"),
                "hot loop low-entropy ops must not be expanded (nonlinear={use_nonlinear})"
            );

            // hot_with_magic must still hide its high-entropy user constant.
            let hot_magic_ir = obf
                .get_function("hot_with_magic")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                !hot_magic_ir.contains("1662111840"),
                "user high-entropy constant inside hot loop must still be hidden (nonlinear={use_nonlinear}):\n{hot_magic_ir}"
            );

            // small_bounded (4 trips <= 16) must still be MBA-rewritten.
            let small_before = plain
                .get_function("small_bounded")
                .unwrap()
                .get_basic_block_iter()
                .map(|b| b.get_instructions().count())
                .sum::<usize>();
            let small_after = obf
                .get_function("small_bounded")
                .unwrap()
                .get_basic_block_iter()
                .map(|b| b.get_instructions().count())
                .sum::<usize>();
            assert!(
                small_after > small_before,
                "small constant-bounded loop must still receive MBA (nonlinear={use_nonlinear})"
            );

            let obf_eng = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type F2 = unsafe extern "C" fn(u32, u32) -> u32;
                type F1 = unsafe extern "C" fn(u32) -> u32;
                for name in ["hot_low_only", "hot_with_magic"] {
                    let rf = plain_eng.get_function::<F2>(name).unwrap();
                    let of = obf_eng.get_function::<F2>(name).unwrap();
                    for (n, s) in [(0u32, 11u32), (1, 0xdead_beef), (17, 0x1234_5678)] {
                        assert_eq!(of.call(n, s), rf.call(n, s), "{name}({n}, {s})");
                    }
                }
                let rf = plain_eng.get_function::<F1>("small_bounded").unwrap();
                let of = obf_eng.get_function::<F1>("small_bounded").unwrap();
                for s in [0u32, 1, 0xdead_beef, u32::MAX] {
                    assert_eq!(of.call(s), rf.call(s), "small_bounded({s})");
                }
            }
        }
    }
}
