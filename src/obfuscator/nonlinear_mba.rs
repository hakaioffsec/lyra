// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Seeded nonlinear polynomial MBA synthesis as a third mutually exclusive mode
//! of the penultimate MBA stage.
//!
//! For each eligible proven-defined scalar integer binary operation `op(x, y)` of
//! width `w` in `8..=64`:
//! 1. Synthesize a seeded 2-variable linear MBA expression `E(x, y) = sum c_i B_i(x, y)`
//!    equivalent to `op(x, y)` modulo `2^w`, split into two non-empty partial sums
//!    `u` and `v` (`u + v == op(x, y) mod 2^w`) so `op(x, y)` is never materialized.
//! 2. Pick a seeded quadratic permutation polynomial `P(t) = a2*t^2 + a1*t + a0`
//!    modulo `2^w` with `a1` odd and `a2 = c * 2^ceil(w/3)` (`c` odd), so
//!    `a2 != 0` and `a2^3 == 0 (mod 2^w)`.
//! 3. Evaluate `z = P(u + v) = ((a2*u + a1)*u + a0) + ((a2*v + 2*a2*u + a1)*v)`
//!    directly from `u` and `v`.
//! 4. Invert `z` with the exact cubic inverse polynomial
//!    `Q(z) = ((q3*z + q2)*z + q1)*z + q0 (mod 2^w)` derived from Lagrange
//!    inversion (`t = r - d*r^2 + 2*d^2*r^3` where `r = a1^-1 * (z - a0)` and
//!    `d = a1^-1 * a2`, exact because `d^3 == 0 (mod 2^w)`). For all `w` in
//!    `8..=64`, `1 + 2*ceil(w/3) < w`, guaranteeing `q3 != 0`.
//!
//! Reuses the conservative MBA defined-operand proof: no `freeze`, no poison
//! flags, no globals, no volatile operations, no floating-point or vector ops.
//! Original candidates are visited once; generated instructions are not
//! recursively rewritten. Polynomial/algebraic simplifiers may still recover
//! the expression; native retention and cost require measurement.

use anyhow::{ensure, Result};
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::builder::Builder;
use inkwell::context::Context;
use inkwell::module::{Linkage, Module};
use inkwell::values::{
    AsValueRef, BasicValue, BasicValueEnum, InstructionOpcode, InstructionValue, IntValue, Operand,
    PointerValue,
};
use inkwell::{AddressSpace, IntPredicate};
use rand::{seq::SliceRandom, RngExt};

use super::coverage::{self, Counts};
use super::integer_decoder::{self, Decoder, Exclusions};
use super::{mba, seed, util};

const MIN_WIDTH: u32 = 8;
const MAX_WIDTH: u32 = 64;
pub(crate) const COEFF_MARKER: &str = "lyra.mba_coeff";

const MAX_REWRITES: usize = 8;
const MAX_HI_CONST_REWRITES: usize = 12;
const MAX_ICMP_REWRITES: usize = 4;
const MAX_ORDERED_ICMP_REWRITES: usize = 4;
const MAX_IMPLICIT_FLOW_FNS: usize = 8;
const FUNCTION_GROWTH: usize = 580;
const MODULE_GROWTH: usize = 4800;
// Worst case per site:
// - up to 7 mixed-width barriered cast-masking ops OR 5 2-share ops
// - up to 12 cached Boolean instructions
// - up to 6 nonzero linear terms -> up to 6 muls + 4 adds (for two non-empty sums u, v)
// - 10 instructions for P(u + v)
// - 6 instructions for cubic Horner Q(z)
// Total <= 48 new instructions replacing 1 original (net +47).
const MAX_NEW: usize = 48;
const RESERVATION: usize = MAX_NEW - 1;
// Worst case per cubic permutation icmp eq/ne site: 6 Horner ops per dynamic
// operand (up to 12) + 1 replacement icmp replacing 1 original => net +12.
const ICMP_RESERVATION: usize = 12;
// Worst case per ordered-range borrow-MBA site: 2 barrier ops for blinded
// threshold + 1 sign-flip xor + 9 borrow-MBA ops + 1 invert xor + 1 trunc
// replacing 1 icmp => net +13 (reserve 14).
const ORDERED_ICMP_RESERVATION: usize = 14;
const FREE_MASKS: [u8; 10] = [3, 5, 6, 7, 9, 10, 11, 12, 13, 14];
const FREE_MASKS_NO_XOR: [u8; 8] = [3, 5, 7, 10, 11, 12, 13, 14];
const COEFFICIENTS: [i64; 14] = [-7, -6, -5, -4, -3, -2, -1, 1, 2, 3, 4, 5, 6, 7];

#[derive(Default)]
struct Stats {
    functions: usize,
    rewritten: usize,
    instructions_added: usize,
    degree2_encodes: usize,
    degree3_inverses: usize,
    masked_dataflow_sites: usize,
    mixed_width_sites: usize,
    implicit_flow_args: usize,
    icmp_cubic_encoded: usize,
    icmp_ordered_encoded: usize,
    icmp_instructions_added: usize,
}

#[derive(Debug, Clone, Copy)]
struct CubicPerm {
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
}

#[derive(Debug, Clone, Copy)]
struct PolyPair {
    a0: u64,
    a1: u64,
    a2: u64,
    two_a2: u64,
    q0: u64,
    q1: u64,
    q2: u64,
    q3: u64,
}

pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "mba-nonlinear", "applying pass");
    let mut rng = seed::for_pass(
        "mba_nonlinear",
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
                "\"complete\":true,\"mode\":\"generated_nonlinear_poly\",\"functions\":{},\"instructions_added\":{},\"icmp_instructions_added\":{},\"degree2_encodes\":{},\"degree3_inverses\":{},\"masked_dataflow_sites\":{},\"mixed_width_sites\":{},\"implicit_flow_args\":{},\"icmp_cubic_encoded\":{},\"icmp_ordered_encoded\":{},",
                stats.functions,
                stats.instructions_added + stats.icmp_instructions_added,
                stats.icmp_instructions_added,
                stats.degree2_encodes,
                stats.degree3_inverses,
                stats.masked_dataflow_sites,
                stats.mixed_width_sites,
                stats.implicit_flow_args,
                stats.icmp_cubic_encoded,
                stats.icmp_ordered_encoded,
            ),
            Err(_) => "\"complete\":false,\"mode\":\"generated_nonlinear_poly\",".to_owned(),
        };
        counts.emit(
            "mba-nonlinear",
            "candidate_instructions",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    let stats = result?;
    tracing::info!(
        target: "lyra::pass",
        cubic_icmp = stats.icmp_cubic_encoded,
        ordered_icmp = stats.icmp_ordered_encoded,
        functions = stats.functions,
        added = stats.instructions_added + stats.icmp_instructions_added,
        "mba-nonlinear: generated {} expression(s)",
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
    let coeff_marker = context.get_kind_id(COEFF_MARKER);
    let target_supports_barrier = integer_decoder::supported_target(module);
    let mut ord_decoder = target_supports_barrier
        .then(|| Decoder::new(context, coeff_marker, c"mba.ord.op", "mba.ord.dec"));
    let barrier_exclusions = Exclusions::new();
    let hot_callees = super::advanced_mba::collect_hot_loop_callees(module);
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
        // Collect eligible scalar equality and ordered-range comparisons before
        // rewriting binary ops so newly synthesized MBA instructions are never
        // re-processed.
        let mut icmp_targets = collect_icmp_targets(context, &function);
        let mut ord_icmp_targets = collect_ordered_icmp_targets(context, &function);
        let targets = mba::collect_targets(context, &function, counts.as_deref_mut());
        let is_hot_callee = hot_callees.contains(&(function.as_value_ref() as usize));
        let mul_const_targets = if is_hot_callee {
            Vec::new()
        } else {
            collect_const_mul_targets(context, &function, counts.as_deref_mut())
        };
        let hot_blocks = if is_hot_callee
            || (targets.is_empty()
                && mul_const_targets.is_empty()
                && icmp_targets.is_empty()
                && ord_icmp_targets.is_empty())
        {
            std::collections::HashSet::new()
        } else {
            super::advanced_mba::collect_hot_loop_blocks(&function)
        };
        if is_hot_callee {
            icmp_targets.clear();
            ord_icmp_targets.clear();
        } else if !hot_blocks.is_empty() {
            icmp_targets.retain(|inst| !super::advanced_mba::inst_in_hot_loop(*inst, &hot_blocks));
            ord_icmp_targets
                .retain(|inst| !super::advanced_mba::inst_in_hot_loop(*inst, &hot_blocks));
        }
        let mut user_hi_const_cold = Vec::new();
        let mut user_hi_const_hot = Vec::new();
        let mut pass_hi_const = Vec::new();
        let mut other = Vec::new();
        for inst in targets.into_iter().chain(mul_const_targets) {
            let in_hot = is_hot_callee || super::advanced_mba::inst_in_hot_loop(inst, &hot_blocks);
            if integer_operands(inst).is_ok_and(|(lhs, rhs)| {
                super::advanced_mba::has_high_entropy_const_operand(lhs, rhs)
            }) {
                if super::advanced_mba::is_synthetic_pass_inst(context, inst) {
                    if in_hot {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip("hot_loop", 1);
                        }
                    } else {
                        pass_hi_const.push(inst);
                    }
                } else if in_hot {
                    if inst.get_opcode() == InstructionOpcode::Mul {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip("hot_loop", 1);
                        }
                    } else {
                        user_hi_const_hot.push(inst);
                    }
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
        let cold_hi_const_count = user_hi_const_cold.len();
        user_hi_const_cold.extend(user_hi_const_hot);
        user_hi_const_cold.extend(pass_hi_const);
        user_hi_const_cold.extend(other);
        let targets = user_hi_const_cold;
        let can_mask_barrier =
            target_supports_barrier && barrier_exclusions.reason_allowing_eh(function).is_none();
        let mut dyn_mask_cache: Option<Option<IntValue<'ctx>>> = None;
        let mut function_growth = 0;
        let mut rewritten = 0;
        for (idx, inst) in targets.into_iter().enumerate() {
            let max_rewrites = if idx < cold_hi_const_count {
                MAX_HI_CONST_REWRITES
            } else {
                MAX_REWRITES
            };
            let reason =
                if rewritten >= max_rewrites || function_growth + RESERVATION > FUNCTION_GROWTH {
                    Some("function_budget")
                } else if stats.instructions_added + stats.icmp_instructions_added + RESERVATION
                    > MODULE_GROWTH
                {
                    Some("module_budget")
                } else if inst.get_first_use().is_none() {
                    Some("dead_instruction")
                } else {
                    let (lhs, rhs) = integer_operands(inst)?;
                    let width = lhs.get_type().get_bit_width();
                    if !(MIN_WIDTH..=MAX_WIDTH).contains(&width) {
                        Some("unsupported_width")
                    } else if lhs.is_constant_int() && rhs.is_constant_int() {
                        Some("constant_operands")
                    } else {
                        let is_cold = !is_hot_callee
                            && !super::advanced_mba::inst_in_hot_loop(inst, &hot_blocks);
                        let has_mixed_cast = is_cold
                            && can_mask_barrier
                            && matches!(
                                inst.get_opcode(),
                                InstructionOpcode::Add
                                    | InstructionOpcode::Sub
                                    | InstructionOpcode::Xor
                                    | InstructionOpcode::And
                                    | InstructionOpcode::Or
                            )
                            && !super::advanced_mba::is_synthetic_pass_inst(context, inst)
                            && (extract_mixed_width_cast(lhs, coeff_marker).is_some()
                                || extract_mixed_width_cast(rhs, coeff_marker).is_some());
                        let want_dyn_mask = (is_cold
                            && matches!(
                                inst.get_opcode(),
                                InstructionOpcode::Add
                                    | InstructionOpcode::Sub
                                    | InstructionOpcode::Xor
                                    | InstructionOpcode::Mul
                            )
                            && super::advanced_mba::has_high_entropy_const_operand(lhs, rhs)
                            && !super::advanced_mba::is_synthetic_pass_inst(context, inst))
                            || has_mixed_cast;
                        let dyn_mask = if want_dyn_mask {
                            let cached = match dyn_mask_cache {
                                Some(v) => v,
                                None => {
                                    let (m_opt, entry_added) = emit_entry_dynamic_mask(
                                        context,
                                        &builder,
                                        &function,
                                        can_mask_barrier,
                                        rng,
                                    )?;
                                    function_growth += entry_added;
                                    stats.instructions_added += entry_added;
                                    dyn_mask_cache = Some(m_opt);
                                    m_opt
                                }
                            };
                            cached
                        } else {
                            None
                        };
                        if let Some((growth, used_masked, used_mixed)) = substitute(
                            context,
                            &builder,
                            inst,
                            lhs,
                            rhs,
                            dyn_mask,
                            can_mask_barrier && has_mixed_cast,
                            rng,
                        )? {
                            function_growth += growth;
                            stats.instructions_added += growth;
                            stats.degree2_encodes += 1;
                            stats.degree3_inverses += 1;
                            if used_masked {
                                stats.masked_dataflow_sites += 1;
                            }
                            if used_mixed {
                                stats.mixed_width_sites += 1;
                            }
                            rewritten += 1;
                            if let Some(counts) = counts.as_deref_mut() {
                                counts.transformed += 1;
                            }
                            None
                        } else {
                            Some("substitution_declined")
                        }
                    }
                };
            if let (Some(reason), Some(counts)) = (reason, counts.as_deref_mut()) {
                counts.skip(reason, 1);
            }
        }
        let mut icmp_rewritten = 0;
        if !icmp_targets.is_empty() {
            let mut icmp_list = icmp_targets;
            icmp_list.shuffle(rng);
            for inst in icmp_list {
                if icmp_rewritten == MAX_ICMP_REWRITES
                    || function_growth + ICMP_RESERVATION > FUNCTION_GROWTH
                    || stats.instructions_added + stats.icmp_instructions_added + ICMP_RESERVATION
                        > MODULE_GROWTH
                {
                    break;
                }
                if inst.get_first_use().is_none() {
                    continue;
                }
                if let Some(growth) = substitute_icmp(context, &builder, inst, rng)? {
                    function_growth += growth;
                    stats.icmp_instructions_added += growth;
                    stats.icmp_cubic_encoded += 1;
                    icmp_rewritten += 1;
                }
            }
        }
        if !ord_icmp_targets.is_empty() {
            let allow_barrier_fn = target_supports_barrier
                && barrier_exclusions.reason_allowing_eh(function).is_none();
            let win_entry_blocks = if allow_barrier_fn {
                util::windows_eh_entry_blocks(&function)
            } else {
                None
            };
            let mut ord_rewritten = 0;
            ord_icmp_targets.shuffle(rng);
            for inst in ord_icmp_targets {
                if ord_rewritten == MAX_ORDERED_ICMP_REWRITES
                    || function_growth + ORDERED_ICMP_RESERVATION > FUNCTION_GROWTH
                    || stats.instructions_added
                        + stats.icmp_instructions_added
                        + ORDERED_ICMP_RESERVATION
                        > MODULE_GROWTH
                {
                    break;
                }
                if inst.get_first_use().is_none() {
                    continue;
                }
                let block_can_barrier = allow_barrier_fn
                    && win_entry_blocks.as_ref().is_none_or(|allowed| {
                        inst.get_parent()
                            .is_some_and(|bb| allowed.contains(&(bb.as_mut_ptr() as usize)))
                    });
                let dec_ref = if block_can_barrier {
                    ord_decoder.as_mut()
                } else {
                    None
                };
                if let Some(growth) =
                    substitute_ordered_icmp(context, &builder, inst, dec_ref, rng)?
                {
                    function_growth += growth;
                    stats.icmp_instructions_added += growth;
                    stats.icmp_ordered_encoded += 1;
                    icmp_rewritten += 1;
                    ord_rewritten += 1;
                }
            }
        }
        stats.rewritten += rewritten;
        if rewritten != 0 || icmp_rewritten != 0 {
            if can_mask_barrier
                && !is_hot_callee
                && stats.implicit_flow_args < MAX_IMPLICIT_FLOW_FNS
            {
                if emit_cold_implicit_flow_arg(context, module, &builder, &function, rng)? {
                    stats.implicit_flow_args += 1;
                }
            }
            stats.functions += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.record_function(&function.get_name().to_string_lossy());
            }
        }
    }
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("nonlinear MBA verification failed: {error}"))?;
    Ok(stats)
}

/// Target B: Bounded cold-entry anti-dynamic-taint implicit-flow propagation
/// for cold non-VM functions under `--mba-nonlinear`. Reconstructs the low
/// nibble (2 x 2-bit crumbs) of the first used `noundef` scalar `i32`/`i64`
/// parameter via seeded non-identity mod-4 permuted private `indirectbr`
/// `.rodata` tables whose arms carry zero data-flow use of the low bits
/// (combining only an entry-barriered nonlinear salt derived from a distinct
/// `noundef` parameter or upper bits `>= 8` + blinded arm constants).
fn emit_cold_implicit_flow_arg<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    builder: &Builder<'ctx>,
    function: &inkwell::values::FunctionValue<'ctx>,
    rng: &mut impl RngExt,
) -> Result<bool> {
    if function.get_type().is_var_arg() || util::has_windows_eh_pads(function) {
        return Ok(false);
    }
    for attr_name in [
        "memory",
        "readnone",
        "optnone",
        "speculatable",
        "naked",
        "returns_twice",
        "convergent",
    ] {
        let kind = Attribute::get_named_enum_kind_id(attr_name);
        if function
            .get_enum_attribute(AttributeLoc::Function, kind)
            .is_some()
        {
            return Ok(false);
        }
    }
    let Some(old_entry) = function.get_first_basic_block() else {
        return Ok(false);
    };
    if old_entry
        .get_first_instruction()
        .is_some_and(|i| i.get_opcode() == InstructionOpcode::Phi)
    {
        return Ok(false);
    }
    // Check that no instruction in the function is a `musttail` call, and that
    // leading allocas in `old_entry` are strictly static (constant-size).
    let mut static_allocas = Vec::new();
    let mut in_leading_allocas = true;
    for inst in old_entry.get_instructions() {
        if inst.get_opcode() == InstructionOpcode::Alloca {
            if in_leading_allocas {
                let is_const_size = inst.get_operand(0).is_some_and(|op| {
                    matches!(op, Operand::Value(BasicValueEnum::IntValue(iv)) if iv.is_constant_int())
                });
                if !is_const_size {
                    return Ok(false);
                }
                static_allocas.push(inst);
            }
        } else {
            in_leading_allocas = false;
        }
    }
    for bb in function.get_basic_block_iter() {
        for inst in bb.get_instructions() {
            if inst.get_opcode() == InstructionOpcode::Call {
                let tail_kind = unsafe { llvm_sys::core::LLVMGetTailCallKind(inst.as_value_ref()) };
                if tail_kind == llvm_sys::LLVMTailCallKind::LLVMTailCallKindMustTail {
                    return Ok(false);
                }
            }
        }
    }

    let noundef_attr = Attribute::get_named_enum_kind_id("noundef");
    let mut noundef_ints: Vec<(u32, IntValue<'ctx>)> = Vec::new();
    for (idx, param) in function.get_param_iter().enumerate() {
        if let BasicValueEnum::IntValue(iv) = param {
            let bw = iv.get_type().get_bit_width();
            if (8..=64).contains(&bw)
                && function
                    .get_enum_attribute(AttributeLoc::Param(idx as u32), noundef_attr)
                    .is_some()
            {
                noundef_ints.push((idx as u32, iv));
            }
        }
    }
    // Pick the first used 32/64-bit `noundef` scalar integer parameter.
    let Some(&(param_idx, param)) = noundef_ints
        .iter()
        .find(|(_, iv)| matches!(iv.get_type().get_bit_width(), 32 | 64))
    else {
        return Ok(false);
    };

    // Collect every existing instruction operand that references `param`
    // BEFORE emitting the implicit-flow entry blocks.
    let param_raw = param.as_value_ref();
    let mut param_uses: Vec<(InstructionValue<'ctx>, u32)> = Vec::new();
    for bb in function.get_basic_block_iter() {
        for inst in bb.get_instructions() {
            for op_idx in 0..inst.get_num_operands() {
                let raw_op = unsafe { llvm_sys::core::LLVMGetOperand(inst.as_value_ref(), op_idx) };
                if raw_op == param_raw {
                    if inst.get_opcode() == InstructionOpcode::Alloca {
                        return Ok(false);
                    }
                    param_uses.push((inst, op_idx));
                }
            }
        }
    }
    if param_uses.is_empty() {
        return Ok(false);
    }

    let ty = param.get_type();
    let width = ty.get_bit_width();
    let wmask = width_mask(width);
    let ptr_ty = context.ptr_type(AddressSpace::default());
    let i32_ty = context.i32_type();
    let coeff_kind = context.get_kind_id(COEFF_MARKER);
    let coeff_md = context.metadata_node(&[]);
    let mark = |v: IntValue<'ctx>| {
        if let Some(iv) = v.as_instruction_value() {
            let _ = iv.set_metadata(coeff_md, coeff_kind);
        }
    };

    let new_entry = context.prepend_basic_block(old_entry, "if.entry");
    builder.position_at_end(new_entry);
    // Keep all leading static allocas in the function's entry block.
    for alloca in static_allocas {
        unsafe {
            llvm_sys::core::LLVMInstructionRemoveFromParent(alloca.as_value_ref());
            llvm_sys::core::LLVMInsertIntoBuilder(builder.as_mut_ptr(), alloca.as_value_ref());
        }
    }

    let mut dec = Decoder::new(context, coeff_kind, c"if.bar", "if.b");
    // Derive an invocation-dynamic salt with ZERO data-flow from `param`'s
    // low 4 bits: prefer a distinct `noundef` scalar parameter, otherwise
    // shift `param` right by 8 bits so bits 0..7 are completely discarded.
    let salt_raw = if let Some(&(_, other)) = noundef_ints.iter().find(|(i, _)| *i != param_idx) {
        let ow = other.get_type().get_bit_width();
        if ow < width {
            let z = builder.build_int_z_extend(other, ty, "if.salt.z")?;
            mark(z);
            z
        } else if ow > width {
            let t = builder.build_int_truncate(other, ty, "if.salt.t")?;
            mark(t);
            t
        } else {
            other
        }
    } else {
        let hi = builder.build_right_shift(param, ty.const_int(8, false), false, "if.salt.hi")?;
        mark(hi);
        hi
    };
    let s_mul = ty.const_int((rng.random::<u64>() | 1) & wmask, false);
    let s_add = ty.const_int((rng.random::<u64>() | 1) & wmask, false);
    let salt_m = builder.build_int_mul(salt_raw, s_mul, "if.salt.m")?;
    mark(salt_m);
    let salt_mix = builder.build_int_add(salt_m, s_add, "if.salt.a")?;
    mark(salt_mix);
    let salt_ty = dec.emit_barrier_at(builder, salt_mix)?;

    // Build two seeded non-identity mod-4 permuted 4-way `indirectbr` crumbs
    // reconstructing bits [0..2) and [2..4) with zero data-flow inside arms.
    let tbl_ty = ptr_ty.array_type(4);
    let tbl_tag: u64 = rng.random();
    let mut prop_crumb = |shift_bits: u32| -> Result<IntValue<'ctx>> {
        let mut odd_m = (rng.random::<u64>() | 1) & wmask;
        if odd_m == 1 {
            odd_m = 3 & wmask;
        }
        let base_salt = (rng.random::<u64>() | 1) & wmask;
        let mut sh_r = 5u32 + (rng.random::<u32>() % (width - 7));
        if sh_r == 16 {
            sh_r = 17;
        }
        let odd2: u64 = if (rng.random::<u8>() & 1) != 0 { 3 } else { 1 };
        let mut add2: u64 = u64::from(rng.random::<u8>() & 3);
        if odd2 == 1 && add2 == 0 {
            add2 = 1 + u64::from(rng.random::<u8>() % 3);
        }

        let shifted = if shift_bits == 0 {
            param
        } else {
            let s = builder.build_right_shift(
                param,
                ty.const_int(u64::from(shift_bits), false),
                false,
                "if.sh",
            )?;
            mark(s);
            s
        };
        let crumb = builder.build_and(shifted, ty.const_int(3, false), "if.c")?;
        mark(crumb);
        let perm_m = builder.build_int_mul(crumb, ty.const_int(odd2, false), "if.pm")?;
        mark(perm_m);
        let perm_a = builder.build_int_add(perm_m, ty.const_int(add2, false), "if.pa")?;
        mark(perm_a);
        let perm_c = builder.build_and(perm_a, ty.const_int(3, false), "if.perm")?;
        mark(perm_c);
        let idx32 = if width > 32 {
            let t = builder.build_int_truncate(perm_c, i32_ty, "if.idx")?;
            mark(t);
            t
        } else {
            perm_c
        };

        let mut arms = Vec::with_capacity(4);
        let mut arm_addrs: [Option<PointerValue<'ctx>>; 4] = [None; 4];
        for j in 0u64..4 {
            let arm = context.prepend_basic_block(old_entry, "if.arm");
            let addr = unsafe { arm.get_address() }
                .ok_or_else(|| anyhow::anyhow!("implicit-flow arm block address unavailable"))?;
            let slot = ((j * odd2 + add2) & 3) as usize;
            arm_addrs[slot] = Some(addr);
            arms.push(arm);
        }
        let join_bb = context.prepend_basic_block(old_entry, "if.join");
        let addrs_arr: [PointerValue<'ctx>; 4] = [
            arm_addrs[0].unwrap(),
            arm_addrs[1].unwrap(),
            arm_addrs[2].unwrap(),
            arm_addrs[3].unwrap(),
        ];
        let tbl_init = ptr_ty.const_array(&addrs_arr);
        let tbl_name = format!("lyra_if_tbl.{tbl_tag:016x}.{shift_bits}");
        let tbl_gv = module.add_global(tbl_ty, None, &tbl_name);
        tbl_gv.set_linkage(Linkage::Private);
        tbl_gv.set_initializer(&tbl_init);
        tbl_gv.set_constant(true);
        tbl_gv.set_unnamed_addr(true);

        let gep = unsafe {
            builder.build_in_bounds_gep(
                tbl_ty,
                tbl_gv.as_pointer_value(),
                &[i32_ty.const_zero(), idx32],
                "if.ap",
            )?
        };
        let target = builder.build_load(ptr_ty, gep, "if.tgt")?;
        builder.build_indirect_branch(target, &arms)?;

        builder.position_at_end(join_bb);
        let phi = builder.build_phi(ty, "if.phi")?;

        let sh_r_v = ty.const_int(u64::from(sh_r), false);
        let odd_m_v = ty.const_int(odd_m, false);
        for (j, &arm) in arms.iter().enumerate() {
            builder.position_at_end(arm);
            let sr = builder.build_right_shift(salt_ty, sh_r_v, false, "if.sr")?;
            mark(sr);
            let xr = builder.build_xor(salt_ty, sr, "if.xr")?;
            mark(xr);
            let nl = builder.build_int_mul(xr, odd_m_v, "if.nl")?;
            mark(nl);
            let arm_const = (base_salt ^ ((j as u64) << shift_bits)) & wmask;
            let cval = dec.emit_barrier_at(builder, ty.const_int(arm_const, false))?;
            let arm_out = builder.build_xor(nl, cval, "if.out")?;
            mark(arm_out);
            phi.add_incoming(&[(&arm_out, arm)]);
            builder.build_unconditional_branch(join_bb)?;
        }

        builder.position_at_end(join_bb);
        let sr_j = builder.build_right_shift(salt_ty, sh_r_v, false, "if.jsr")?;
        mark(sr_j);
        let xr_j = builder.build_xor(salt_ty, sr_j, "if.jxr")?;
        mark(xr_j);
        let nl_j = builder.build_int_mul(xr_j, odd_m_v, "if.jnl")?;
        mark(nl_j);
        let unm_base = dec.emit_barrier_at(builder, ty.const_int(base_salt, false))?;
        let unm_raw = builder.build_xor(nl_j, unm_base, "if.unm")?;
        mark(unm_raw);
        let unm = dec.emit_barrier_at(builder, unm_raw)?;
        let crumb_val =
            builder.build_xor(phi.as_basic_value().into_int_value(), unm, "if.crumb")?;
        mark(crumb_val);
        Ok(crumb_val)
    };

    let lo_c = prop_crumb(0)?;
    let hi_c = prop_crumb(2)?;
    let imp_nib = builder.build_or(lo_c, hi_c, "if.nib")?;
    mark(imp_nib);
    let hi_bits = builder.build_and(param, ty.const_int((!0xFu64) & wmask, false), "if.hi")?;
    mark(hi_bits);
    let reconstructed = builder.build_or(hi_bits, imp_nib, "if.arg")?;
    mark(reconstructed);
    builder.build_unconditional_branch(old_entry)?;
    builder.clear_insertion_position();

    let rec_raw = reconstructed.as_value_ref();
    for (inst, op_idx) in param_uses {
        unsafe {
            llvm_sys::core::LLVMSetOperand(inst.as_value_ref(), op_idx, rec_raw);
        }
    }
    Ok(true)
}

fn integer_operands(inst: InstructionValue<'_>) -> Result<(IntValue<'_>, IntValue<'_>)> {
    match (inst.get_operand(0), inst.get_operand(1)) {
        (
            Some(Operand::Value(BasicValueEnum::IntValue(lhs))),
            Some(Operand::Value(BasicValueEnum::IntValue(rhs))),
        ) => Ok((lhs, rhs)),
        _ => anyhow::bail!("nonlinear MBA received unsupported operands"),
    }
}

#[inline]
fn width_mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

#[inline]
fn mod_mul(a: u64, b: u64, mask: u64) -> u64 {
    a.wrapping_mul(b) & mask
}

#[inline]
fn mod_add(a: u64, b: u64, mask: u64) -> u64 {
    a.wrapping_add(b) & mask
}

#[inline]
fn mod_sub(a: u64, b: u64, mask: u64) -> u64 {
    a.wrapping_sub(b) & mask
}

#[inline]
fn mod_neg(a: u64, mask: u64) -> u64 {
    0u64.wrapping_sub(a) & mask
}

/// Exact multiplicative inverse modulo 2^width for any odd `a` and `width <= 64`.
fn inv_mod(a: u64, mask: u64) -> u64 {
    debug_assert_eq!(a & 1, 1);
    let mut x = 1u64;
    for _ in 0..6 {
        x = mod_mul(x, mod_sub(2, mod_mul(a, x, mask), mask), mask);
    }
    debug_assert_eq!(mod_mul(a, x, mask), 1);
    x
}

fn make_poly_pair(width: u32, rng: &mut impl RngExt) -> PolyPair {
    debug_assert!((MIN_WIDTH..=MAX_WIDTH).contains(&width));
    let mask = width_mask(width);
    let shift = width.div_ceil(3);
    let a0 = rng.random::<u64>() & mask;
    let a1 = (rng.random::<u64>() | 1) & mask;
    let c = (rng.random::<u64>() | 1) & mask;
    let a2 = (c.wrapping_shl(shift)) & mask;
    let two_a2 = mod_add(a2, a2, mask);

    debug_assert_ne!(a2, 0);
    debug_assert_eq!(mod_mul(mod_mul(a2, a2, mask), a2, mask), 0);

    let b1 = inv_mod(a1, mask);
    let d = mod_mul(b1, a2, mask);
    let d2 = mod_mul(d, d, mask);
    let b1_2 = mod_mul(b1, b1, mask);
    let b1_3 = mod_mul(b1_2, b1, mask);
    let a0_2 = mod_mul(a0, a0, mask);
    let a0_3 = mod_mul(a0_2, a0, mask);

    let d_b1_2 = mod_mul(d, b1_2, mask);
    let d2_b1_3 = mod_mul(d2, b1_3, mask);

    // Q(z) = q3*z^3 + q2*z^2 + q1*z + q0, exact inverse of P(t) = a2*t^2 + a1*t + a0.
    let q3 = mod_mul(2, d2_b1_3, mask);
    let q2 = mod_sub(
        mod_neg(d_b1_2, mask),
        mod_mul(6, mod_mul(d2_b1_3, a0, mask), mask),
        mask,
    );
    let q1 = mod_add(
        mod_add(b1, mod_mul(2, mod_mul(d_b1_2, a0, mask), mask), mask),
        mod_mul(6, mod_mul(d2_b1_3, a0_2, mask), mask),
        mask,
    );
    let q0 = mod_sub(
        mod_sub(
            mod_neg(mod_mul(b1, a0, mask), mask),
            mod_mul(d_b1_2, a0_2, mask),
            mask,
        ),
        mod_mul(2, mod_mul(d2_b1_3, a0_3, mask), mask),
        mask,
    );

    debug_assert_ne!(q3, 0);

    PolyPair {
        a0,
        a1,
        a2,
        two_a2,
        q0,
        q1,
        q2,
        q3,
    }
}

/// Rivest degree-3 permutation polynomial modulo 2^w:
/// `P(x) = a3*x^3 + a2*x^2 + a1*x + a0` with `a1` odd and `a2, a3` even
/// (both nonzero). For all `x, y`, `P(x) - P(y) = (x - y) * odd`, so
/// `P(x) == P(y) (mod 2^w)` if and only if `x == y (mod 2^w)`.
fn make_cubic_perm(width: u32, rng: &mut impl RngExt) -> CubicPerm {
    debug_assert!((MIN_WIDTH..=MAX_WIDTH).contains(&width));
    let mask = width_mask(width);
    let a0 = rng.random::<u64>() & mask;
    let a1 = (rng.random::<u64>() | 1) & mask;
    let mut a2 = (rng.random::<u64>() << 1) & mask;
    if a2 == 0 {
        a2 = 2 & mask;
    }
    let mut a3 = (rng.random::<u64>() << 1) & mask;
    if a3 == 0 {
        a3 = 2 & mask;
    }
    CubicPerm { a0, a1, a2, a3 }
}

fn eval_cubic_perm(x: u64, perm: CubicPerm, mask: u64) -> u64 {
    let t1 = mod_add(mod_mul(perm.a3, x, mask), perm.a2, mask);
    let t2 = mod_add(mod_mul(t1, x, mask), perm.a1, mask);
    mod_add(mod_mul(t2, x, mask), perm.a0, mask)
}

fn collect_icmp_targets<'ctx>(
    context: &'ctx Context,
    function: &inkwell::values::FunctionValue<'ctx>,
) -> Vec<InstructionValue<'ctx>> {
    let defined = mba::compute_defined_ints(context, function);
    let mut out = Vec::new();
    for block in function.get_basic_block_iter() {
        for inst in block.get_instructions() {
            if inst.get_opcode() != InstructionOpcode::ICmp {
                continue;
            }
            if !matches!(
                inst.get_icmp_predicate(),
                Some(IntPredicate::EQ | IntPredicate::NE)
            ) {
                continue;
            }
            let (
                Some(Operand::Value(BasicValueEnum::IntValue(lhs))),
                Some(Operand::Value(BasicValueEnum::IntValue(rhs))),
            ) = (inst.get_operand(0), inst.get_operand(1))
            else {
                continue;
            };
            let width = lhs.get_type().get_bit_width();
            if !(MIN_WIDTH..=MAX_WIDTH).contains(&width) {
                continue;
            }
            if lhs.is_constant_int() && rhs.is_constant_int() {
                continue;
            }
            if mba::value_is_defined(lhs, &defined) && mba::value_is_defined(rhs, &defined) {
                out.push(inst);
            }
        }
    }
    out
}

fn build_cubic_horner<'ctx>(
    context: &'ctx Context,
    builder: &Builder<'ctx>,
    x: IntValue<'ctx>,
    perm: CubicPerm,
) -> Result<(IntValue<'ctx>, usize)> {
    let ty = x.get_type();
    if let Some(c) = x.get_zero_extended_constant() {
        let mask = width_mask(ty.get_bit_width());
        return Ok((ty.const_int(eval_cubic_perm(c, perm, mask), false), 0));
    }
    let coeff_kind = context.get_kind_id(COEFF_MARKER);
    let coeff_md = context.metadata_node(&[]);
    let mark_coeff = |val: IntValue<'ctx>| {
        if let Some(inst) = val.as_instruction_value() {
            let _ = inst.set_metadata(coeff_md, coeff_kind);
        }
    };
    let a3 = ty.const_int(perm.a3, false);
    let a2 = ty.const_int(perm.a2, false);
    let a1 = ty.const_int(perm.a1, false);
    let a0 = ty.const_int(perm.a0, false);
    let t0 = builder.build_int_mul(x, a3, "")?;
    mark_coeff(t0);
    let t1 = builder.build_int_add(t0, a2, "")?;
    mark_coeff(t1);
    let t2 = builder.build_int_mul(t1, x, "")?;
    let t3 = builder.build_int_add(t2, a1, "")?;
    mark_coeff(t3);
    let t4 = builder.build_int_mul(t3, x, "")?;
    let t5 = builder.build_int_add(t4, a0, "")?;
    mark_coeff(t5);
    Ok((t5, 6))
}

fn substitute_icmp<'ctx>(
    context: &'ctx Context,
    builder: &Builder<'ctx>,
    inst: InstructionValue<'ctx>,
    rng: &mut impl RngExt,
) -> Result<Option<usize>> {
    let Some(pred) = inst.get_icmp_predicate() else {
        return Ok(None);
    };
    if !matches!(pred, IntPredicate::EQ | IntPredicate::NE) {
        return Ok(None);
    }
    let (lhs, rhs) = integer_operands(inst)?;
    let width = lhs.get_type().get_bit_width();
    if !(MIN_WIDTH..=MAX_WIDTH).contains(&width) {
        return Ok(None);
    }
    let mask = width_mask(width);
    let is_contiguous_ones = |v: u64| -> bool {
        if v == 0 {
            return false;
        }
        let low = v & v.wrapping_neg();
        let shifted = v.wrapping_add(low);
        (shifted & shifted.wrapping_sub(1)) == 0
    };
    let is_trivial_const = |v: IntValue<'ctx>| -> bool {
        v.get_zero_extended_constant().is_some_and(|raw| {
            let x = raw & mask;
            let neg = x.wrapping_neg() & mask;
            let inv = (!x) & mask;
            if x <= 255
                || neg <= 255
                || is_contiguous_ones(x)
                || is_contiguous_ones(inv)
                || is_contiguous_ones(neg)
            {
                return true;
            }
            width == 64
                && (((x >> 56) != 0 && (x & 0x00ff_ffff_ffff_ff00) == 0)
                    || ((neg >> 56) != 0 && (neg & 0x00ff_ffff_ffff_ff00) == 0))
        })
    };
    let synthetic_kind = context.get_kind_id("lyra.synthetic_icmp");
    let mark_synthetic = inst.get_metadata(synthetic_kind).is_some()
        || is_trivial_const(lhs)
        || is_trivial_const(rhs);
    let perm = make_cubic_perm(width, rng);
    builder.position_before(&inst);
    let (p_lhs, added_lhs) = build_cubic_horner(context, builder, lhs, perm)?;
    let (p_rhs, added_rhs) = build_cubic_horner(context, builder, rhs, perm)?;
    let cmp = builder.build_int_compare(pred, p_lhs, p_rhs, "")?;
    if mark_synthetic {
        if let Some(cmp_inst) = cmp.as_instruction_value() {
            let md = context.metadata_node(&[]);
            let _ = cmp_inst.set_metadata(md, synthetic_kind);
        }
    }
    let added = added_lhs + added_rhs;
    unsafe {
        llvm_sys::core::LLVMReplaceAllUsesWith(inst.as_value_ref(), cmp.as_value_ref());
    }
    inst.erase_from_basic_block();
    Ok(Some(added))
}

fn collect_ordered_icmp_targets<'ctx>(
    context: &'ctx Context,
    function: &inkwell::values::FunctionValue<'ctx>,
) -> Vec<InstructionValue<'ctx>> {
    let defined = mba::compute_defined_ints(context, function);
    let synth_kind = context.get_kind_id("lyra.synthetic_icmp");
    let coeff_kind = context.get_kind_id(COEFF_MARKER);
    let mut out = Vec::new();
    for block in function.get_basic_block_iter() {
        for inst in block.get_instructions() {
            if inst.get_opcode() != InstructionOpcode::ICmp {
                continue;
            }
            if !matches!(
                inst.get_icmp_predicate(),
                Some(
                    IntPredicate::ULT
                        | IntPredicate::ULE
                        | IntPredicate::UGT
                        | IntPredicate::UGE
                        | IntPredicate::SLT
                        | IntPredicate::SLE
                        | IntPredicate::SGT
                        | IntPredicate::SGE
                )
            ) {
                continue;
            }
            if inst.get_metadata(synth_kind).is_some()
                || inst.get_metadata(coeff_kind).is_some()
                || super::advanced_mba::is_synthetic_pass_inst(context, inst)
            {
                continue;
            }
            let (
                Some(Operand::Value(BasicValueEnum::IntValue(lhs))),
                Some(Operand::Value(BasicValueEnum::IntValue(rhs))),
            ) = (inst.get_operand(0), inst.get_operand(1))
            else {
                continue;
            };
            let width = lhs.get_type().get_bit_width();
            if !(MIN_WIDTH..=MAX_WIDTH).contains(&width) {
                continue;
            }
            let lhs_c = lhs.get_zero_extended_constant();
            let rhs_c = rhs.get_zero_extended_constant();
            // Tier 77 + Tier 81: Rewrite proven-defined ordered comparisons
            // with either a nonzero threshold constant (`x < C`) OR two
            // dynamic operands (`a < b`, e.g. policy/bounds checks after
            // constant blinding or table loads), skipping trivial zero checks
            // (`x <s 0` / `x >=u 0`) and constant-folded comparisons.
            let mask = width_mask(width);
            let eligible_operands = match (lhs_c, rhs_c) {
                (Some(c), None) | (None, Some(c)) => (c & mask) != 0,
                (None, None) => true,
                (Some(_), Some(_)) => false,
            };
            if !eligible_operands {
                continue;
            }
            if mba::value_is_defined(lhs, &defined) && mba::value_is_defined(rhs, &defined) {
                out.push(inst);
            }
        }
    }
    out
}

/// Replaces a proven-defined ordered integer threshold comparison
/// (`ult`/`ule`/`ugt`/`uge`/`slt`/`sle`/`sgt`/`sge`) with an exact,
/// overflow-safe `W`-bit unsigned borrow-out MBA expression:
///
///   `a <u b  <==>  msb((~a & b) | ((~a | b) & ((a ^ b) - 2*(~a & b))))`
///
/// Signed predicates fold `SIGN_BIT = 1 << (W - 1)` into both operands (into
/// the constant at compile time, and via `xor` on the dynamic operand). When a
/// tied-register `Decoder` is permitted for the target/block (`W in {8,16,32,64}`),
/// the threshold constant is materialized across a pure `=r,0` register barrier
/// so LLVM `opt -O3` and static decompilers cannot recover bare `cmp $C, %reg`.
fn substitute_ordered_icmp<'ctx>(
    context: &'ctx Context,
    builder: &Builder<'ctx>,
    inst: InstructionValue<'ctx>,
    mut decoder: Option<&mut Decoder<'ctx>>,
    rng: &mut impl RngExt,
) -> Result<Option<usize>> {
    let Some(pred) = inst.get_icmp_predicate() else {
        return Ok(None);
    };
    let (is_signed, swap, invert) = match pred {
        IntPredicate::ULT => (false, false, false),
        IntPredicate::UGE => (false, false, true),
        IntPredicate::UGT => (false, true, false),
        IntPredicate::ULE => (false, true, true),
        IntPredicate::SLT => (true, false, false),
        IntPredicate::SGE => (true, false, true),
        IntPredicate::SGT => (true, true, false),
        IntPredicate::SLE => (true, true, true),
        _ => return Ok(None),
    };
    let (lhs, rhs) = integer_operands(inst)?;
    let ty = lhs.get_type();
    let width = ty.get_bit_width();
    if !(MIN_WIDTH..=MAX_WIDTH).contains(&width) {
        return Ok(None);
    }
    let mask = width_mask(width);
    let sign_bit = 1u64 << (width - 1);
    let coeff_kind = context.get_kind_id(COEFF_MARKER);
    let coeff_md = context.metadata_node(&[]);
    let mark = |val: IntValue<'ctx>| {
        if let Some(iv) = val.as_instruction_value() {
            let _ = iv.set_metadata(coeff_md, coeff_kind);
        }
    };

    let (raw_a, raw_b) = if swap { (rhs, lhs) } else { (lhs, rhs) };
    let can_decode = matches!(width, 8 | 16 | 32 | 64) && decoder.is_some();
    let mut added = 0usize;
    builder.position_before(&inst);

    let mut prep_operand = |op: IntValue<'ctx>| -> Result<IntValue<'ctx>> {
        if let Some(raw_c) = op.get_zero_extended_constant() {
            let bits = (if is_signed { raw_c ^ sign_bit } else { raw_c }) & mask;
            if can_decode {
                if let Some(dec) = decoder.as_deref_mut() {
                    let dec_val = dec.emit(inst, ty, bits, rng)?;
                    added += 2;
                    // Re-position builder after Decoder::emit (which uses its own builder).
                    builder.position_before(&inst);
                    return Ok(dec_val);
                }
            }
            return Ok(ty.const_int(bits, false));
        }
        if is_signed {
            let flipped = builder.build_xor(op, ty.const_int(sign_bit, false), "mba.ord.s")?;
            mark(flipped);
            added += 1;
            Ok(flipped)
        } else {
            Ok(op)
        }
    };

    let a = prep_operand(raw_a)?;
    let b = prep_operand(raw_b)?;

    let all_ones = ty.const_int(mask, false);
    let na = builder.build_xor(a, all_ones, "mba.ord.na")?;
    mark(na);
    let nba = builder.build_and(na, b, "mba.ord.nba")?;
    mark(nba);
    let axb = builder.build_xor(a, b, "mba.ord.axb")?;
    mark(axb);
    let nba2 = builder.build_left_shift(nba, ty.const_int(1, false), "mba.ord.nba2")?;
    mark(nba2);
    let diff = builder.build_int_sub(axb, nba2, "mba.ord.diff")?;
    mark(diff);
    let naob = builder.build_or(na, b, "mba.ord.naob")?;
    mark(naob);
    let andd = builder.build_and(naob, diff, "mba.ord.andd")?;
    mark(andd);
    let braw = builder.build_or(nba, andd, "mba.ord.braw")?;
    mark(braw);
    let bbit = builder.build_right_shift(
        braw,
        ty.const_int(u64::from(width - 1), false),
        false,
        "mba.ord.bit",
    )?;
    mark(bbit);
    added += 9;

    let final_w = if invert {
        let inv = builder.build_xor(bbit, ty.const_int(1, false), "mba.ord.inv")?;
        mark(inv);
        added += 1;
        inv
    } else {
        bbit
    };
    let res = builder.build_int_truncate(final_w, context.bool_type(), "mba.ord.res")?;
    mark(res);
    // Replaces the original `icmp` instruction, so net added is `added`.
    unsafe {
        llvm_sys::core::LLVMReplaceAllUsesWith(inst.as_value_ref(), res.as_value_ref());
    }
    inst.erase_from_basic_block();
    Ok(Some(added))
}

fn synthesize_linear(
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
    let chosen: [u8; 2] = if avoid_xor_recombine {
        let mut masks = FREE_MASKS_NO_XOR;
        masks.shuffle(rng);
        [masks[0], masks[1]]
    } else {
        let mut masks = FREE_MASKS;
        masks.shuffle(rng);
        [masks[0], masks[1]]
    };
    // Two free masks + four minterm basis rows => at most 6 nonzero terms.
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

fn build_partial_sum<'ctx>(
    builder: &Builder<'ctx>,
    cache: &mut [Option<IntValue<'ctx>>; 16],
    masks: &[u8],
    coefficients: &[i64; 16],
    width: u32,
    ty: inkwell::types::IntType<'ctx>,
) -> Result<IntValue<'ctx>> {
    let mut sum = None;
    let mask_bits = width_mask(width);
    for &mask in masks {
        let value = boolean(mask, builder, cache)?;
        let coefficient = coefficients[mask as usize];
        let unit = (coefficient as u64 & mask_bits) == 1;
        let term = if unit {
            value
        } else {
            builder.build_int_mul(value, ty.const_int(coefficient as u64, true), "")?
        };
        sum = Some(if let Some(sum) = sum {
            builder.build_int_add(sum, term, "")?
        } else {
            term
        });
    }
    sum.ok_or_else(|| anyhow::anyhow!("empty nonlinear MBA partial sum"))
}

/// Tier 97B: Collects cold proven-defined scalar `mul` instructions with a
/// high-entropy 32/64-bit constant operand so non-VM branchless kernels hide
/// multiplication constants behind 2-share invocation-dynamic nonlinear MBA.
fn collect_const_mul_targets<'ctx>(
    context: &'ctx Context,
    function: &inkwell::values::FunctionValue<'ctx>,
    mut counts: Option<&mut Counts>,
) -> Vec<InstructionValue<'ctx>> {
    let defined = mba::compute_defined_ints(context, function);
    let coeff_kind = context.get_kind_id(COEFF_MARKER);
    let mut out = Vec::new();
    for block in function.get_basic_block_iter() {
        for inst in block.get_instructions() {
            if inst.get_opcode() != InstructionOpcode::Mul {
                continue;
            }
            if inst.get_metadata(coeff_kind).is_some()
                || super::advanced_mba::is_synthetic_pass_inst(context, inst)
            {
                continue;
            }
            let (
                Some(Operand::Value(BasicValueEnum::IntValue(lhs))),
                Some(Operand::Value(BasicValueEnum::IntValue(rhs))),
            ) = (inst.get_operand(0), inst.get_operand(1))
            else {
                continue;
            };
            if !super::advanced_mba::has_high_entropy_const_operand(lhs, rhs) {
                continue;
            }
            if mba::value_is_defined(lhs, &defined) && mba::value_is_defined(rhs, &defined) {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.considered += 1;
                    counts.eligible += 1;
                }
                out.push(inst);
            }
        }
    }
    out
}

/// Tier 97B: Emits a single pure invocation-dynamic 64-bit share mask in the
/// function's entry block derived from `noundef` scalar integer parameter(s).
/// Strictly `memory(none)`, `nounwind`, `willreturn`, zero `freeze`, zero
/// globals; returns `(None, 0)` if no `noundef` scalar integer parameter exists.
fn emit_entry_dynamic_mask<'ctx>(
    context: &'ctx Context,
    builder: &Builder<'ctx>,
    function: &inkwell::values::FunctionValue<'ctx>,
    allow_barrier: bool,
    rng: &mut impl RngExt,
) -> Result<(Option<IntValue<'ctx>>, usize)> {
    let noundef_attr = Attribute::get_named_enum_kind_id("noundef");
    let mut params = Vec::new();
    for (idx, param) in function.get_param_iter().enumerate() {
        if params.len() >= 2 {
            break;
        }
        if let BasicValueEnum::IntValue(iv) = param {
            let bw = iv.get_type().get_bit_width();
            if (8..=64).contains(&bw)
                && function
                    .get_enum_attribute(AttributeLoc::Param(idx as u32), noundef_attr)
                    .is_some()
            {
                params.push(iv);
            }
        }
    }
    let Some(first_param) = params.first().copied() else {
        return Ok((None, 0));
    };
    let Some(entry) = function.get_first_basic_block() else {
        return Ok((None, 0));
    };
    // Insert right after leading static allocas so entry static-alloca order
    // remains intact for LLVM Reg2Mem and Windows MSVC EH.
    let mut insert_pt = entry.get_first_instruction();
    while let Some(cur) = insert_pt {
        if cur.get_opcode() == InstructionOpcode::Alloca {
            insert_pt = cur.get_next_instruction();
        } else {
            break;
        }
    }
    match insert_pt {
        Some(ip) => builder.position_before(&ip),
        None => builder.position_at_end(entry),
    }

    let i64_ty = context.i64_type();
    let coeff_kind = context.get_kind_id(COEFF_MARKER);
    let coeff_md = context.metadata_node(&[]);
    let mut added = 0usize;
    let mut mark = |v: IntValue<'ctx>| {
        if let Some(iv) = v.as_instruction_value() {
            let _ = iv.set_metadata(coeff_md, coeff_kind);
            added += 1;
        }
    };
    let p0 = if first_param.get_type().get_bit_width() < 64 {
        let z = builder.build_int_z_extend(first_param, i64_ty, "dm.p0")?;
        mark(z);
        z
    } else {
        first_param
    };
    let mixed = if let Some(&second_param) = params.get(1) {
        let p1 = if second_param.get_type().get_bit_width() < 64 {
            let z = builder.build_int_z_extend(second_param, i64_ty, "dm.p1")?;
            mark(z);
            z
        } else {
            second_param
        };
        let s1 = i64_ty.const_int(rng.random::<u64>() | 1, false);
        let mul1 = builder.build_int_mul(p1, s1, "dm.m1")?;
        mark(mul1);
        let x = builder.build_xor(p0, mul1, "dm.x")?;
        mark(x);
        x
    } else {
        let s0 = i64_ty.const_int(rng.random::<u64>() | 1, false);
        let x = builder.build_xor(p0, s0, "dm.x")?;
        mark(x);
        x
    };
    let odd = builder.build_or(mixed, i64_ty.const_int(1, false), "dm.o")?;
    mark(odd);
    let sq = builder.build_int_mul(mixed, odd, "dm.sq")?;
    mark(sq);
    let hi = builder.build_right_shift(sq, i64_ty.const_int(17, false), false, "dm.hi")?;
    mark(hi);
    let mut mask = builder.build_xor(sq, hi, "dm.m")?;
    mark(mask);
    if allow_barrier {
        let mut dec = Decoder::new(context, coeff_kind, c"dm.bar", "dm.b");
        mask = dec.emit_barrier_at(builder, mask)?;
        added += 1;
    }
    builder.clear_insertion_position();
    Ok((Some(mask), added))
}

/// Compact 1-free-mask linear MBA for `Add` / `Xor` (bit-0 == 0 masks only, so
/// `~(x|y)` is never emitted and total 2-share masked site growth stays <= 38).
/// For `Xor`, excludes mask 6 (`x ^ y`) and unit coefficient `c == 1` across
/// both `Add` and `Xor` so LLVM InstCombine cannot fold `t0 ^ t1`,
/// `(t0 | t1) - (t0 & t1)`, `(t0 | t1) + (t0 & t1)`, or
/// `(t0 ^ t1) + 2*(t0 & t1)` back to plaintext `x op C`.
fn synthesize_linear_compact(opcode: InstructionOpcode, rng: &mut impl RngExt) -> [i64; 16] {
    let base: [i64; 4] = match opcode {
        InstructionOpcode::Add => [0, 1, 1, 2],
        InstructionOpcode::Xor => [0, 1, 1, 0],
        _ => unreachable!("compact linear MBA only targets Add/Xor"),
    };
    const COMPACT_FREE_ADD: [u8; 4] = [6, 10, 12, 14];
    const COMPACT_FREE_XOR: [u8; 3] = [10, 12, 14];
    let free_masks: &[u8] = if opcode == InstructionOpcode::Xor {
        &COMPACT_FREE_XOR
    } else {
        &COMPACT_FREE_ADD
    };
    for _ in 0..32 {
        let mut residual = base;
        let mut coefficients = [0i64; 16];
        let mask = free_masks[rng.random_range(0..free_masks.len())];
        let c = COEFFICIENTS[rng.random_range(0..COEFFICIENTS.len())];
        if c == 1 {
            continue;
        }
        coefficients[mask as usize] = c;
        for (row, value) in residual.iter_mut().enumerate() {
            *value -= c * i64::from((mask >> row) & 1);
        }
        for (row, coefficient) in residual.into_iter().enumerate() {
            coefficients[1 << row] = coefficient;
        }
        let nonzero = coefficients.iter().filter(|&&v| v != 0).count();
        if (3..=4).contains(&nonzero) {
            return coefficients;
        }
    }
    // Deterministic fallback: 2*(x^y) + 2*(x&y) - (x&~y) - (~x&y) for Add,
    // or 2*(x|y) - 2*(x&y) - (x&~y) - (~x&y) for Xor.
    let mut fallback = [0i64; 16];
    if opcode == InstructionOpcode::Add {
        fallback[6] = 2;
        fallback[2] = -1;
        fallback[4] = -1;
        fallback[8] = 2;
    } else {
        fallback[14] = 2;
        fallback[2] = -1;
        fallback[4] = -1;
        fallback[8] = -2;
    }
    fallback
}

/// Target C: Recognize a non-synthetic `zext`/`sext`/`trunc` operand whose
/// source is a non-constant integer of a distinct width in `8..=64` so
/// `--mba-nonlinear` can mask across the width transition (breaking GAMBA's
/// mixed-width simplification cliff on non-VM cold sub-DAGs).
fn extract_mixed_width_cast<'ctx>(
    val: IntValue<'ctx>,
    coeff_kind: u32,
) -> Option<(InstructionOpcode, IntValue<'ctx>)> {
    let cast_inst = val.as_instruction_value()?;
    let opc = cast_inst.get_opcode();
    if !matches!(
        opc,
        InstructionOpcode::ZExt | InstructionOpcode::SExt | InstructionOpcode::Trunc
    ) {
        return None;
    }
    if cast_inst.get_metadata(coeff_kind).is_some() {
        return None;
    }
    let Operand::Value(BasicValueEnum::IntValue(src)) = cast_inst.get_operand(0)? else {
        return None;
    };
    if src.is_constant_int() {
        return None;
    }
    let src_w = src.get_type().get_bit_width();
    let dst_w = val.get_type().get_bit_width();
    if !(MIN_WIDTH..=MAX_WIDTH).contains(&src_w) || src_w == dst_w {
        return None;
    }
    Some((opc, src))
}

/// Emit a pure `memory(none)` barriered masked width transition equivalent to
/// `opc(src -> dst_ty)` using invocation-dynamic `m64`:
/// - `zext(src ^ m_s) ^ zext(m_s) == zext(src)`
/// - `sext(src ^ m_s) ^ sext(m_s) == sext(src)` (sign-bit distributes under XOR)
/// - `trunc(bar(src ^ m_s)) ^ trunc(m_s) == trunc(src)`
fn emit_masked_width_cast<'ctx>(
    context: &'ctx Context,
    builder: &Builder<'ctx>,
    opc: InstructionOpcode,
    src: IntValue<'ctx>,
    dst_ty: inkwell::types::IntType<'ctx>,
    m64: IntValue<'ctx>,
    coeff_kind: u32,
    rng: &mut impl RngExt,
) -> Result<IntValue<'ctx>> {
    let src_ty = src.get_type();
    let src_w = src_ty.get_bit_width();
    let src_mask = width_mask(src_w);
    let coeff_md = context.metadata_node(&[]);
    let mark = |v: IntValue<'ctx>| {
        if let Some(iv) = v.as_instruction_value() {
            let _ = iv.set_metadata(coeff_md, coeff_kind);
        }
    };
    let m_src_raw = if src_w < 64 {
        let t = builder.build_int_truncate(m64, src_ty, "mw.ms")?;
        mark(t);
        t
    } else {
        m64
    };
    let salt = src_ty.const_int((rng.random::<u64>() | 1) & src_mask, false);
    let m_src = builder.build_xor(m_src_raw, salt, "mw.m")?;
    mark(m_src);
    let masked_src = builder.build_xor(src, m_src, "mw.xs")?;
    mark(masked_src);
    let mut dec = Decoder::new(context, coeff_kind, c"mw.bar", "mw.b");
    let (cast_masked, cast_m) = match opc {
        InstructionOpcode::ZExt => {
            let cm = builder.build_int_z_extend(masked_src, dst_ty, "mw.zm")?;
            mark(cm);
            let cm_bar = dec.emit_barrier_at(builder, cm)?;
            let km = builder.build_int_z_extend(m_src, dst_ty, "mw.zk")?;
            mark(km);
            (cm_bar, km)
        }
        InstructionOpcode::SExt => {
            let cm = builder.build_int_s_extend(masked_src, dst_ty, "mw.sm")?;
            mark(cm);
            let cm_bar = dec.emit_barrier_at(builder, cm)?;
            let km = builder.build_int_s_extend(m_src, dst_ty, "mw.sk")?;
            mark(km);
            (cm_bar, km)
        }
        InstructionOpcode::Trunc => {
            let ms_bar = dec.emit_barrier_at(builder, masked_src)?;
            let cm = builder.build_int_truncate(ms_bar, dst_ty, "mw.tm")?;
            mark(cm);
            let km = builder.build_int_truncate(m_src, dst_ty, "mw.tk")?;
            mark(km);
            (cm, km)
        }
        _ => unreachable!(),
    };
    let out = builder.build_xor(cast_masked, cast_m, "mw.out")?;
    mark(out);
    Ok(out)
}

fn substitute<'ctx>(
    context: &'ctx Context,
    builder: &Builder<'ctx>,
    inst: InstructionValue<'ctx>,
    lhs: IntValue<'ctx>,
    rhs: IntValue<'ctx>,
    dyn_mask: Option<IntValue<'ctx>>,
    allow_mixed_width: bool,
    rng: &mut impl RngExt,
) -> Result<Option<(usize, bool, bool)>> {
    let ty = lhs.get_type();
    let width = ty.get_bit_width();
    let mask_bits = width_mask(width);
    let orig_opcode = inst.get_opcode();
    let use_2share = dyn_mask.is_some()
        && matches!(
            orig_opcode,
            InstructionOpcode::Add
                | InstructionOpcode::Sub
                | InstructionOpcode::Xor
                | InstructionOpcode::Mul
        )
        && super::advanced_mba::has_high_entropy_const_operand(lhs, rhs);
    if orig_opcode == InstructionOpcode::Mul && !use_2share {
        return Ok(None);
    }
    let mba_opcode = if use_2share {
        if orig_opcode == InstructionOpcode::Xor {
            InstructionOpcode::Xor
        } else {
            InstructionOpcode::Add
        }
    } else {
        orig_opcode
    };
    let avoid_xor_recombine = !use_2share
        && orig_opcode == InstructionOpcode::Xor
        && super::advanced_mba::has_high_entropy_const_operand(lhs, rhs);
    let coefficients = if use_2share {
        synthesize_linear_compact(mba_opcode, rng)
    } else {
        synthesize_linear(mba_opcode, avoid_xor_recombine, rng)
    };
    let mut masks = [0u8; 6];
    let mut terms = 0;
    for (mask, &coefficient) in coefficients.iter().enumerate() {
        if coefficient != 0 && (coefficient as u64 & mask_bits) != 0 {
            ensure!(terms < masks.len(), "nonlinear MBA term bound exceeded");
            masks[terms] = mask as u8;
            terms += 1;
        }
    }
    if terms < 2 {
        return Ok(None);
    }
    masks[..terms].shuffle(rng);
    let split = rng.random_range(1..terms);
    let poly = make_poly_pair(width, rng);

    let previous = inst.get_previous_instruction();
    builder.position_before(&inst);
    let coeff_kind_pre = context.get_kind_id(COEFF_MARKER);
    let mut used_mixed_width = false;
    let (mba_lhs, mba_rhs, pre_mask_inst) = if let (true, Some(m64)) = (use_2share, dyn_mask) {
        let m = if width < 64 {
            builder.build_int_truncate(m64, ty, "")?
        } else {
            m64
        };
        let (x, c_bits, const_on_lhs) = match (
            lhs.get_zero_extended_constant(),
            rhs.get_zero_extended_constant(),
        ) {
            (None, Some(c)) => (lhs, c & mask_bits, false),
            (Some(c), None) => (rhs, c & mask_bits, true),
            _ => return Ok(None),
        };
        let (t0, t1) = match orig_opcode {
            InstructionOpcode::Xor => {
                let mut k = rng.random::<u64>() & mask_bits;
                if k == 0 || k == mask_bits || k == c_bits || k == (c_bits ^ mask_bits) {
                    k = (c_bits ^ 0x5A5A_A5A5_3C3C_C3C3u64) & mask_bits;
                }
                let xm = builder.build_xor(x, m, "")?;
                let t0 =
                    builder.build_xor(xm, ty.const_int((c_bits ^ k) & mask_bits, false), "")?;
                let t1 = builder.build_xor(m, ty.const_int(k, false), "")?;
                (t0, t1)
            }
            InstructionOpcode::Add => {
                let c1 = (rng.random::<u64>() | 1) & mask_bits;
                let c2 = c_bits.wrapping_sub(c1) & mask_bits;
                let xm = builder.build_int_add(x, m, "")?;
                let t0 = builder.build_int_add(xm, ty.const_int(c1, false), "")?;
                let t1 = builder.build_int_sub(ty.const_int(c2, false), m, "")?;
                (t0, t1)
            }
            InstructionOpcode::Sub => {
                let c1 = (rng.random::<u64>() | 1) & mask_bits;
                if !const_on_lhs {
                    // x - C == x + (-C)
                    let neg_c = c_bits.wrapping_neg() & mask_bits;
                    let c2 = neg_c.wrapping_sub(c1) & mask_bits;
                    let xm = builder.build_int_add(x, m, "")?;
                    let t0 = builder.build_int_add(xm, ty.const_int(c1, false), "")?;
                    let t1 = builder.build_int_sub(ty.const_int(c2, false), m, "")?;
                    (t0, t1)
                } else {
                    // C - x == ((C1 + M) - x) + (C2 - M)
                    let c2 = c_bits.wrapping_sub(c1) & mask_bits;
                    let c1m = builder.build_int_add(ty.const_int(c1, false), m, "")?;
                    let t0 = builder.build_int_sub(c1m, x, "")?;
                    let t1 = builder.build_int_sub(ty.const_int(c2, false), m, "")?;
                    (t0, t1)
                }
            }
            InstructionOpcode::Mul => {
                let mut c1 = (rng.random::<u64>() | 1) & mask_bits;
                if c1 == c_bits || c1 == 0 {
                    c1 = (c_bits ^ 0x3737_5959_7B7B_9D9Du64 | 1) & mask_bits;
                }
                let c2 = c_bits.wrapping_sub(c1) & mask_bits;
                let xm = builder.build_int_add(x, m, "")?;
                let t0 = builder.build_int_mul(xm, ty.const_int(c1, false), "")?;
                let xc2 = builder.build_int_mul(x, ty.const_int(c2, false), "")?;
                let mc1 = builder.build_int_mul(m, ty.const_int(c1, false), "")?;
                let t1 = builder.build_int_sub(xc2, mc1, "")?;
                (t0, t1)
            }
            _ => unreachable!(),
        };
        (t0, t1, None)
    } else if let (true, Some(m64)) = (allow_mixed_width, dyn_mask) {
        let mut nl = lhs;
        let mut nr = rhs;
        if let Some((opc, src)) = extract_mixed_width_cast(lhs, coeff_kind_pre) {
            nl = emit_masked_width_cast(context, builder, opc, src, ty, m64, coeff_kind_pre, rng)?;
            used_mixed_width = true;
        } else if let Some((opc, src)) = extract_mixed_width_cast(rhs, coeff_kind_pre) {
            nr = emit_masked_width_cast(context, builder, opc, src, ty, m64, coeff_kind_pre, rng)?;
            used_mixed_width = true;
        }
        match super::advanced_mba::split_high_entropy_constant(builder, orig_opcode, nl, nr, rng)? {
            Some((sl, sr, pre)) => (sl, sr, Some(pre)),
            None => (nl, nr, None),
        }
    } else {
        match super::advanced_mba::split_high_entropy_constant(builder, orig_opcode, lhs, rhs, rng)?
        {
            Some((nl, nr, pre)) => (nl, nr, Some(pre)),
            None => (lhs, rhs, None),
        }
    };
    let mut cache = [None; 16];
    cache[10] = Some(mba_rhs);
    cache[12] = Some(mba_lhs);

    let u = build_partial_sum(
        builder,
        &mut cache,
        &masks[..split],
        &coefficients,
        width,
        ty,
    )?;
    let v = build_partial_sum(
        builder,
        &mut cache,
        &masks[split..terms],
        &coefficients,
        width,
        ty,
    )?;

    let c_a0 = ty.const_int(poly.a0, false);
    let c_a1 = ty.const_int(poly.a1, false);
    let c_a2 = ty.const_int(poly.a2, false);
    let c_two_a2 = ty.const_int(poly.two_a2, false);
    let c_q0 = ty.const_int(poly.q0, false);
    let c_q1 = ty.const_int(poly.q1, false);
    let c_q2 = ty.const_int(poly.q2, false);
    let c_q3 = ty.const_int(poly.q3, false);

    let coeff_kind = context.get_kind_id(COEFF_MARKER);
    let coeff_md = context.metadata_node(&[]);
    let mark_coeff = |val: IntValue<'ctx>| {
        if let Some(inst) = val.as_instruction_value() {
            let _ = inst.set_metadata(coeff_md, coeff_kind);
        }
    };

    // z = P(u + v) = ((a2*u + a1)*u + a0) + ((a2*v + 2*a2*u + a1)*v)
    let p1a = builder.build_int_mul(u, c_a2, "")?;
    mark_coeff(p1a);
    let p1b = builder.build_int_add(p1a, c_a1, "")?;
    mark_coeff(p1b);
    let p1c = builder.build_int_mul(p1b, u, "")?;
    let p1 = builder.build_int_add(p1c, c_a0, "")?;
    mark_coeff(p1);

    let p2a = builder.build_int_mul(v, c_a2, "")?;
    mark_coeff(p2a);
    let p2b = builder.build_int_mul(u, c_two_a2, "")?;
    mark_coeff(p2b);
    let p2c = builder.build_int_add(p2a, p2b, "")?;
    let p2d = builder.build_int_add(p2c, c_a1, "")?;
    mark_coeff(p2d);
    let p2 = builder.build_int_mul(p2d, v, "")?;

    let z = builder.build_int_add(p1, p2, "")?;

    // Q(z) = ((q3*z + q2)*z + q1)*z + q0
    let qa = builder.build_int_mul(z, c_q3, "")?;
    mark_coeff(qa);
    let qb = builder.build_int_add(qa, c_q2, "")?;
    mark_coeff(qb);
    let qc = builder.build_int_mul(qb, z, "")?;
    let qd = builder.build_int_add(qc, c_q1, "")?;
    mark_coeff(qd);
    let qe = builder.build_int_mul(qd, z, "")?;
    let result = builder.build_int_add(qe, c_q0, "")?;
    mark_coeff(result);

    let mut inserted = [None; MAX_NEW];
    let mut count = 0;
    let mut current = inst.get_previous_instruction();
    while current != previous {
        let instruction =
            current.ok_or_else(|| anyhow::anyhow!("lost nonlinear MBA insertion boundary"))?;
        ensure!(
            count < MAX_NEW,
            "nonlinear MBA expansion exceeded its bound"
        );
        inserted[count] = Some(instruction);
        count += 1;
        current = instruction.get_previous_instruction();
    }
    let min_count = if pre_mask_inst.is_some() { 2 } else { 1 };
    if count <= min_count || !inserted[..count].contains(&result.as_instruction_value()) {
        for instruction in inserted[..count].iter().flatten() {
            unsafe { llvm_sys::core::LLVMInstructionEraseFromParent(instruction.as_value_ref()) };
        }
        return Ok(None);
    }
    if use_2share {
        for instruction in inserted[..count].iter().flatten() {
            let _ = instruction.set_metadata(coeff_md, coeff_kind);
        }
    } else if let Some(pre) = pre_mask_inst {
        for instruction in inserted[..count].iter().flatten() {
            if *instruction != pre {
                let _ = instruction.set_metadata(coeff_md, coeff_kind);
            }
        }
    }
    unsafe {
        llvm_sys::core::LLVMReplaceAllUsesWith(inst.as_value_ref(), result.as_value_ref());
        llvm_sys::core::LLVMInstructionEraseFromParent(inst.as_value_ref());
    }
    builder.clear_insertion_position();
    Ok(Some((count - 1, use_2share, used_mixed_width)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obfuscator::constant_blinding;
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
        let buffer = MemoryBuffer::create_from_memory_range_copy(&bytes[..bytes.len() - 1], "test");
        context.create_module_from_ir(buffer).unwrap()
    }

    fn eval_poly(poly: PolyPair, t: u64, mask: u64) -> (u64, u64) {
        let z = mod_add(
            mod_mul(mod_add(mod_mul(t, poly.a2, mask), poly.a1, mask), t, mask),
            poly.a0,
            mask,
        );
        let q = mod_add(
            mod_mul(
                mod_add(
                    mod_mul(mod_add(mod_mul(z, poly.q3, mask), poly.q2, mask), z, mask),
                    poly.q1,
                    mask,
                ),
                z,
                mask,
            ),
            poly.q0,
            mask,
        );
        (z, q)
    }

    #[test]
    fn polynomial_inverse_identity_holds_across_all_supported_widths() {
        for seed in [0u64, 1, 42, 1337] {
            let mut rng = StdRng::seed_from_u64(seed);
            for width in [8u32, 9, 12, 16, 24, 32, 48, 63, 64] {
                let mask = width_mask(width);
                let poly = make_poly_pair(width, &mut rng);
                assert_ne!(poly.a2, 0, "width={width}");
                assert_ne!(poly.q3, 0, "width={width}");
                if width == 8 {
                    for t in 0..=255u64 {
                        let (_, q) = eval_poly(poly, t, mask);
                        assert_eq!(q, t, "seed={seed} w=8 t={t}");
                    }
                } else {
                    for t in [
                        0u64,
                        1,
                        2,
                        mask,
                        mask - 1,
                        1u64 << (width - 1),
                        (1u64 << (width - 1)) - 1,
                        0x1234_5678_9abc_def1 & mask,
                        0xfedc_ba98_7654_3210 & mask,
                        0x5555_5555_5555_5555 & mask,
                        0xaaaa_aaaa_aaaa_aaaa & mask,
                    ] {
                        let (_, q) = eval_poly(poly, t, mask);
                        assert_eq!(q, t, "seed={seed} w={width} t={t:#x}");
                    }
                }
            }
        }
    }

    #[test]
    fn nonlinear_mba_executes_identically_across_ops_and_widths() {
        for (name, _) in OPERATIONS {
            let ir = format!(
                "\
                define i64 @op64(i64 noundef %x, i64 noundef %y) {{\n\
                entry:\n\
                  %r = {name} i64 %x, %y\n\
                  ret i64 %r\n\
                }}\n\
                define i32 @op32(i32 noundef %x, i32 noundef %y) {{\n\
                entry:\n\
                  %r = {name} i32 %x, %y\n\
                  ret i32 %r\n\
                }}\n\
                define i32 @op16(i32 noundef %x, i32 noundef %y) {{\n\
                entry:\n\
                  %tx = trunc i32 %x to i16\n\
                  %ty = trunc i32 %y to i16\n\
                  %r = {name} i16 %tx, %ty\n\
                  %z = zext i16 %r to i32\n\
                  ret i32 %z\n\
                }}\n\
                define i32 @op8(i32 noundef %x, i32 noundef %y) {{\n\
                entry:\n\
                  %tx = trunc i32 %x to i8\n\
                  %ty = trunc i32 %y to i8\n\
                  %r = {name} i8 %tx, %ty\n\
                  %z = zext i8 %r to i32\n\
                  ret i32 %z\n\
                }}\n\
                define i32 @op24(i32 noundef %x, i32 noundef %y) {{\n\
                entry:\n\
                  %tx = trunc i32 %x to i24\n\
                  %ty = trunc i32 %y to i24\n\
                  %r = {name} i24 %tx, %ty\n\
                  %z = zext i24 %r to i32\n\
                  ret i32 %z\n\
                }}\n"
            );
            for seed in [0u64, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, &ir);
                util::set_native_test_target(&module);
                let mut counts = Counts::default();
                let stats = transform(
                    &context,
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts),
                )
                .unwrap();
                assert_eq!(stats.functions, 5);
                assert_eq!(stats.rewritten, 5);
                assert_eq!(stats.degree2_encodes, 5);
                assert_eq!(stats.degree3_inverses, 5);
                assert_eq!(counts.transformed, 5);
                assert_eq!(counts.skipped, 0);
                let printed = module.print_to_string().to_string();
                assert!(!printed.contains("freeze"));
                assert!(!printed.contains("volatile"));
                assert!(
                    printed.contains("mul i64"),
                    "missing polynomial mul:\n{printed}"
                );

                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    let f64_fn = engine
                        .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("op64")
                        .unwrap();
                    let f32_fn = engine
                        .get_function::<unsafe extern "C" fn(u32, u32) -> u32>("op32")
                        .unwrap();
                    let f16_fn = engine
                        .get_function::<unsafe extern "C" fn(u32, u32) -> u32>("op16")
                        .unwrap();
                    let f8_fn = engine
                        .get_function::<unsafe extern "C" fn(u32, u32) -> u32>("op8")
                        .unwrap();
                    let f24_fn = engine
                        .get_function::<unsafe extern "C" fn(u32, u32) -> u32>("op24")
                        .unwrap();
                    let eval64 = |a: u64, b: u64| match name {
                        "add" => a.wrapping_add(b),
                        "sub" => a.wrapping_sub(b),
                        "xor" => a ^ b,
                        "and" => a & b,
                        "or" => a | b,
                        _ => unreachable!(),
                    };
                    for (a, b) in [
                        (0u64, 0u64),
                        (1, 0),
                        (0, 1),
                        (u64::MAX, 1),
                        (i64::MIN as u64, i64::MAX as u64),
                        (0x1234_5678_9abc_def1, 0xfedc_ba98_7654_3210),
                        (0x8000_0000_8000_0000, 0x7fff_ffff_7fff_ffff),
                    ] {
                        assert_eq!(f64_fn.call(a, b), eval64(a, b));
                        assert_eq!(
                            f32_fn.call(a as u32, b as u32),
                            eval64(a as u32 as u64, b as u32 as u64) as u32
                        );
                        assert_eq!(
                            f16_fn.call(a as u32, b as u32),
                            (eval64(a & 0xffff, b & 0xffff) & 0xffff) as u32
                        );
                        assert_eq!(
                            f8_fn.call(a as u32, b as u32),
                            (eval64(a & 0xff, b & 0xff) & 0xff) as u32
                        );
                        let expected24 = eval64(a & 0x00ff_ffff, b & 0x00ff_ffff) & 0x00ff_ffff;
                        assert_eq!(f24_fn.call(a as u32, b as u32), expected24 as u32);
                    }
                }
            }
        }
    }

    #[test]
    fn unsupported_widths_types_unproven_operands_and_excluded_functions_stay_intact() {
        let ir = "\
            define i1 @narrow_i1(i1 noundef %a, i1 noundef %b) {\n\
              %r = xor i1 %a, %b\n\
              ret i1 %r\n\
            }\n\
            define i7 @narrow_i7(i7 noundef %a, i7 noundef %b) {\n\
              %r = add i7 %a, %b\n\
              ret i7 %r\n\
            }\n\
            define i128 @wide_i128(i128 noundef %a, i128 noundef %b) {\n\
              %r = add i128 %a, %b\n\
              ret i128 %r\n\
            }\n\
            define i32 @unproven(i32 %a, i32 %b) {\n\
              %r = add i32 %a, %b\n\
              ret i32 %r\n\
            }\n\
            define i32 @const_only() {\n\
              %r = add i32 7, 11\n\
              ret i32 %r\n\
            }\n\
            define <2 x i32> @vec_ops(<2 x i32> noundef %a, <2 x i32> noundef %b) {\n\
              %r = add <2 x i32> %a, %b\n\
              ret <2 x i32> %r\n\
            }\n\
            define double @fp_ops(double noundef %a, double noundef %b) {\n\
              %r = fadd double %a, %b\n\
              ret double %r\n\
            }\n\
            define i32 @vm_excluded(i32 noundef %a, i32 noundef %b) #0 {\n\
              %r = add i32 %a, %b\n\
              ret i32 %r\n\
            }\n\
            attributes #0 = { \"lyra.vm\" }\n";
        let context = Context::create();
        let mut module = parse(&context, ir);
        let before = module.print_to_string();
        let mut counts = Counts::default();
        let stats = transform(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(stats.functions, 0);
        assert_eq!(stats.rewritten, 0);
        assert_eq!(stats.instructions_added, 0);
        assert_eq!(counts.transformed, 0);
        assert_eq!(counts.skip_reasons.get("i1"), Some(&1));
        assert_eq!(counts.skip_reasons.get("unsupported_width"), Some(&2));
        assert_eq!(counts.skip_reasons.get("unproven_operands"), Some(&1));
        assert_eq!(counts.skip_reasons.get("constant_operands"), Some(&1));
        assert_eq!(counts.skip_reasons.get("unsupported_type"), Some(&1));
        assert_eq!(counts.skip_reasons.get("function_exclusion"), Some(&1));
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn budgets_and_seed_determinism_are_enforced() {
        let mut body = String::from("define i64 @many(i64 noundef %x, i64 noundef %y) {\nentry:\n");
        let mut prev = "%x".to_owned();
        for i in 0..20 {
            let next = format!("%v{i}");
            body.push_str(&format!("  {next} = add i64 {prev}, %y\n"));
            prev = next;
        }
        body.push_str(&format!("  ret i64 {prev}\n}}\n"));

        let run = |seed| {
            let context = Context::create();
            let mut module = parse(&context, &body);
            let mut counts = Counts::default();
            let stats = transform(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts),
            )
            .unwrap();
            assert!(stats.rewritten > 0 && stats.rewritten <= MAX_REWRITES);
            assert!(stats.instructions_added <= FUNCTION_GROWTH);
            assert!(
                counts
                    .skip_reasons
                    .get("function_budget")
                    .copied()
                    .unwrap_or(0)
                    > 0
            );
            module.print_to_string().to_string()
        };
        assert_eq!(run(7), run(7));
        assert_ne!(run(7), run(8));
    }

    #[test]
    fn nonlinear_mba_composes_with_constant_blinding_and_preserves_semantics() {
        let ir = "\
            define i64 @compose(i64 noundef %x, i64 noundef %y) {\n\
            entry:\n\
              %a = add i64 %x, %y\n\
              %b = xor i64 %a, %y\n\
              %c = sub i64 %b, %x\n\
              ret i64 %c\n\
            }\n";
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let stats = transform(&context, &mut module, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(stats.rewritten, 3);
        constant_blinding::apply(&context, &mut module).unwrap();
        module.verify().unwrap();
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = engine
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("compose")
                .unwrap();
            for (x, y) in [
                (0u64, 0u64),
                (17, 29),
                (u64::MAX, 42),
                (0x123456789abcdef1, 0xfedcba9876543210),
            ] {
                let expected = x.wrapping_add(y) ^ y;
                let expected = expected.wrapping_sub(x);
                assert_eq!(f.call(x, y), expected);
            }
        }
    }

    #[test]
    fn cubic_perm_is_bijection_and_rewrites_icmp_eq_ne_hiding_literal_targets() {
        // Exhaustively verify bijectivity over all 256 values of i8 for multiple seeds.
        for seed in [0u64, 1, 42, 999] {
            let mut rng = StdRng::seed_from_u64(seed);
            let perm = make_cubic_perm(8, &mut rng);
            let mut seen = [false; 256];
            for x in 0u64..256 {
                let y = eval_cubic_perm(x, perm, 0xff);
                assert!(!seen[y as usize], "collision at seed={seed} x={x} y={y}");
                seen[y as usize] = true;
            }
        }

        let ir = "\
            define i32 @check_eq_const(i32 noundef %x) {\n\
            entry:\n\
              %c = icmp eq i32 %x, 2083629541\n\
              %r = zext i1 %c to i32\n\
              ret i32 %r\n\
            }\n\
            define i32 @check_ne_dyn(i64 noundef %a, i64 noundef %b) {\n\
            entry:\n\
              %c = icmp ne i64 %a, %b\n\
              %r = zext i1 %c to i32\n\
              ret i32 %r\n\
            }\n\
            define i32 @skip_ult_and_unproven(i32 noundef %x, i32 %u) {\n\
            entry:\n\
              %c1 = icmp ult i32 %x, 999\n\
              %c2 = icmp eq i32 %u, 12345\n\
              %both = and i1 %c1, %c2\n\
              %r = zext i1 %both to i32\n\
              ret i32 %r\n\
            }\n";
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let stats = transform(&context, &mut module, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(stats.icmp_cubic_encoded, 2);
        assert_eq!(stats.icmp_ordered_encoded, 1);
        let text = module.print_to_string().to_string();
        assert!(
            !text.contains("2083629541"),
            "literal comparison target 0x7c31a9e5 should be folded into P(target): {text}"
        );
        assert!(!text.contains("icmp ult i32 %x, 999"));
        assert!(text.contains("icmp eq i32 %u, 12345"));

        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let eq_fn = engine
                .get_function::<unsafe extern "C" fn(u32) -> u32>("check_eq_const")
                .unwrap();
            let ne_fn = engine
                .get_function::<unsafe extern "C" fn(u64, u64) -> u32>("check_ne_dyn")
                .unwrap();
            for x in [0u32, 1, 2083629540, 2083629541, 2083629542, u32::MAX] {
                assert_eq!(eq_fn.call(x), u32::from(x == 2083629541));
            }
            for (a, b) in [
                (0u64, 0u64),
                (0, 1),
                (0x565d6505a2078ef1, 0x565d6505a2078ef1),
                (0x565d6505a2078ef1, 0x565d6505a2078ef0),
                (u64::MAX, u64::MAX),
            ] {
                assert_eq!(ne_fn.call(a, b), u32::from(a != b));
            }
        }
    }

    #[test]
    fn transforms_itanium_and_windows_msvc_eh_functions() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        util::init_llvm_test_targets();
        let ir = r#"
            target triple = "x86_64-pc-windows-msvc"
            target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
            declare i32 @__CxxFrameHandler3(...)
            declare i32 @may_throw(i32)
            define i32 @win_nl(i32 noundef %a, i32 noundef %b) personality ptr @__CxxFrameHandler3 {
            entry:
                %v = invoke noundef i32 @may_throw(i32 %a) to label %ok unwind label %dispatch
            ok:
                %r = xor i32 %v, %b
                %eq = icmp eq i32 %r, 2083629541
                %z = zext i1 %eq to i32
                br label %exit
            dispatch:
                %cs = catchswitch within none [label %catch] unwind to caller
            catch:
                %cp = catchpad within %cs [ptr null, i32 64, ptr null]
                %c = add i32 %a, %b
                catchret from %cp to label %exit
            exit:
                %ans = phi i32 [ %z, %ok ], [ %c, %catch ]
                ret i32 %ans
            }
        "#;
        let context = Context::create();
        let mut win = parse(&context, ir);
        let stats = transform(&context, &mut win, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert!(stats.rewritten > 0 && stats.icmp_cubic_encoded == 1);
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
    fn coverage_records_transformed_functions_and_total_added_with_cubic_icmp() {
        let ir = r#"
            define i32 @checksum_gate(i32 noundef %a, i32 noundef %b) noinline {
            entry:
              %mix = xor i32 %a, %b
              %eq = icmp eq i32 %mix, 305419896
              %res = select i1 %eq, i32 1, i32 0
              ret i32 %res
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        let mut counts = Counts::with_function_tracking();
        let stats = transform(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
        )
        .unwrap();
        module.verify().unwrap();
        assert_eq!(stats.functions, 1);
        assert!(stats.rewritten > 0);
        assert_eq!(stats.icmp_cubic_encoded, 1);
        assert!(stats.icmp_instructions_added > 0);
        assert!(counts.transformed_functions.contains("checksum_gate"));
        let total_added = stats.instructions_added + stats.icmp_instructions_added;
        assert!(total_added > stats.instructions_added);

        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = engine
                .get_function::<unsafe extern "C" fn(i32, i32) -> i32>("checksum_gate")
                .unwrap();
            assert_eq!(f.call(0x1234_5678, 0), 1);
            assert_eq!(f.call(0x1234_5670, 0x8), 1);
            assert_eq!(f.call(0x1234_5670, 0x9), 0);
        }
    }

    #[test]
    fn tier77_ordered_icmp_borrow_mba_preserves_all_8_predicates_and_hides_thresholds() {
        let ir = r#"
            define zeroext i8 @ord_i8_all(i8 noundef zeroext %x) noinline nounwind {
            entry:
              %c0 = icmp ult i8 %x, 9
              %c1 = icmp ule i8 %x, 99
              %c2 = icmp ugt i8 %x, 200
              %c3 = icmp uge i8 %x, 128
              %z0 = zext i1 %c0 to i8
              %z1 = zext i1 %c1 to i8
              %z2 = zext i1 %c2 to i8
              %z3 = zext i1 %c3 to i8
              %s1 = shl i8 %z1, 1
              %s2 = shl i8 %z2, 2
              %s3 = shl i8 %z3, 3
              %o0 = or i8 %z0, %s1
              %o1 = or i8 %o0, %s2
              %o2 = or i8 %o1, %s3
              ret i8 %o2
            }

            define i32 @ord_i32_signed(i32 noundef %x) noinline nounwind {
            entry:
              %c0 = icmp slt i32 %x, -12345
              %c1 = icmp sle i32 %x, 99
              %c2 = icmp sgt i32 %x, 10000
              %c3 = icmp sge i32 %x, 1
              %z0 = zext i1 %c0 to i32
              %z1 = zext i1 %c1 to i32
              %z2 = zext i1 %c2 to i32
              %z3 = zext i1 %c3 to i32
              %s1 = shl i32 %z1, 1
              %s2 = shl i32 %z2, 2
              %s3 = shl i32 %z3, 3
              %o0 = or i32 %z0, %s1
              %o1 = or i32 %o0, %s2
              %o2 = or i32 %o1, %s3
              ret i32 %o2
            }

            define i64 @ord_i64_policy(i64 noundef %units) noinline nounwind {
            entry:
              %gt_max = icmp ugt i64 %units, 10000
              br i1 %gt_max, label %reject, label %check9
            check9:
              %le9 = icmp ule i64 %units, 9
              br i1 %le9, label %t1, label %check99
            check99:
              %le99 = icmp ule i64 %units, 99
              %rate = select i1 %le99, i64 1125, i64 1000
              ret i64 %rate
            t1:
              ret i64 1250
            reject:
              ret i64 0
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let mut counts = Counts::with_function_tracking();
        let stats = transform(
            &context,
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
        )
        .unwrap();
        obf.verify().unwrap();
        assert_eq!(stats.icmp_ordered_encoded, 11);
        let text = obf.print_to_string().to_string();
        for bad in [
            "icmp ult", "icmp ule", "icmp ugt", "icmp uge", "icmp slt", "icmp sle", "icmp sgt",
            "icmp sge", "10000", "-12345",
        ] {
            assert!(
                !text.contains(bad),
                "ordered borrow-MBA must eliminate `{bad}`:\n{text}"
            );
        }
        assert!(text.contains("mba.ord.diff") && text.contains("mba.ord.op"));

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let p8 = plain_eng
                .get_function::<unsafe extern "C" fn(u8) -> u8>("ord_i8_all")
                .unwrap();
            let o8 = obf_eng
                .get_function::<unsafe extern "C" fn(u8) -> u8>("ord_i8_all")
                .unwrap();
            for x in 0u8..=255 {
                assert_eq!(o8.call(x), p8.call(x), "i8 x={x}");
            }

            let p32 = plain_eng
                .get_function::<unsafe extern "C" fn(i32) -> i32>("ord_i32_signed")
                .unwrap();
            let o32 = obf_eng
                .get_function::<unsafe extern "C" fn(i32) -> i32>("ord_i32_signed")
                .unwrap();
            for &x in &[
                i32::MIN,
                i32::MIN + 1,
                -12346,
                -12345,
                -12344,
                -1,
                0,
                1,
                2,
                98,
                99,
                100,
                9999,
                10000,
                10001,
                i32::MAX - 1,
                i32::MAX,
            ] {
                assert_eq!(o32.call(x), p32.call(x), "i32 x={x}");
            }

            let p64 = plain_eng
                .get_function::<unsafe extern "C" fn(u64) -> u64>("ord_i64_policy")
                .unwrap();
            let o64 = obf_eng
                .get_function::<unsafe extern "C" fn(u64) -> u64>("ord_i64_policy")
                .unwrap();
            for &u in &[
                0u64,
                1,
                8,
                9,
                10,
                98,
                99,
                100,
                9999,
                10000,
                10001,
                1u64 << 63,
                u64::MAX,
            ] {
                assert_eq!(o64.call(u), p64.call(u), "i64 u={u}");
            }
        }

        // Cross-target COFF lowering check (including Windows MSVC x64 & ARM64).
        use inkwell::targets::{
            CodeModel, FileType, InitializationConfig, RelocMode, Target, TargetTriple,
        };
        Target::initialize_all(&InitializationConfig::default());
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            let tt = TargetTriple::create(triple);
            m.set_triple(&tt);
            let target = Target::from_triple(&tt).unwrap();
            let tm = target
                .create_target_machine(
                    &tt,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st = transform(&context, &mut m, &mut StdRng::seed_from_u64(42), None).unwrap();
            assert_eq!(st.icmp_ordered_encoded, 11, "triple={triple}");
            m.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "empty obj for {triple}");
        }
    }

    #[test]
    fn tier81_var_var_ordered_icmp_borrow_mba_preserves_semantics_across_targets() {
        let context = Context::create();
        let ir = r#"
define i32 @var_ord_signed_i32(i32 noundef %a, i32 noundef %b) noinline {
entry:
  %c_lt = icmp slt i32 %a, %b
  %c_le = icmp sle i32 %a, %b
  %c_gt = icmp sgt i32 %a, %b
  %c_ge = icmp sge i32 %a, %b
  %b0 = zext i1 %c_lt to i32
  %b1 = shl i32 (zext i1 %c_le to i32), 1
  %b2 = shl i32 (zext i1 %c_gt to i32), 2
  %b3 = shl i32 (zext i1 %c_ge to i32), 3
  %r0 = or i32 %b0, %b1
  %r1 = or i32 %b2, %b3
  %r = or i32 %r0, %r1
  ret i32 %r
}

define i64 @var_ord_unsigned_i64(i64 noundef %a, i64 noundef %b) noinline {
entry:
  %c_lt = icmp ult i64 %a, %b
  %c_le = icmp ule i64 %a, %b
  %c_gt = icmp ugt i64 %a, %b
  %c_ge = icmp uge i64 %a, %b
  %b0 = zext i1 %c_lt to i64
  %b1 = zext i1 %c_le to i64
  %b2 = zext i1 %c_gt to i64
  %b3 = zext i1 %c_ge to i64
  %s1 = shl i64 %b1, 1
  %s2 = shl i64 %b2, 2
  %s3 = shl i64 %b3, 3
  %r0 = or i64 %b0, %s1
  %r1 = or i64 %s2, %s3
  %r = or i64 %r0, %r1
  ret i64 %r
}
"#;
        // Fix valid LLVM IR (no inline zext expression inside shl)
        let ir = ir
            .replace(
                "%b1 = shl i32 (zext i1 %c_le to i32), 1\n  %b2 = shl i32 (zext i1 %c_gt to i32), 2\n  %b3 = shl i32 (zext i1 %c_ge to i32), 3",
                "%z1 = zext i1 %c_le to i32\n  %z2 = zext i1 %c_gt to i32\n  %z3 = zext i1 %c_ge to i32\n  %b1 = shl i32 %z1, 1\n  %b2 = shl i32 %z2, 2\n  %b3 = shl i32 %z3, 3",
            );
        for seed in [0u64, 1, 42] {
            let plain = parse(&context, &ir);
            let mut obf = parse(&context, &ir);
            super::super::util::set_native_test_target(&plain);
            super::super::util::set_native_test_target(&obf);
            let st = transform(&context, &mut obf, &mut StdRng::seed_from_u64(seed), None).unwrap();
            assert_eq!(st.icmp_ordered_encoded, 8, "seed={seed}");
            obf.verify().unwrap();
            let text = obf.print_to_string().to_string();
            assert!(
                !text.contains("icmp slt")
                    && !text.contains("icmp sle")
                    && !text.contains("icmp sgt")
                    && !text.contains("icmp sge")
                    && !text.contains("icmp ult")
                    && !text.contains("icmp ule")
                    && !text.contains("icmp ugt")
                    && !text.contains("icmp uge"),
                "expected all 8 var-vs-var ordered icmps rewritten (seed={seed}):\n{text}"
            );

            let pe = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let oe = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let p32 = unsafe {
                pe.get_function::<unsafe extern "C" fn(i32, i32) -> i32>("var_ord_signed_i32")
                    .unwrap()
            };
            let o32 = unsafe {
                oe.get_function::<unsafe extern "C" fn(i32, i32) -> i32>("var_ord_signed_i32")
                    .unwrap()
            };
            let p64 = unsafe {
                pe.get_function::<unsafe extern "C" fn(u64, u64) -> u64>("var_ord_unsigned_i64")
                    .unwrap()
            };
            let o64 = unsafe {
                oe.get_function::<unsafe extern "C" fn(u64, u64) -> u64>("var_ord_unsigned_i64")
                    .unwrap()
            };
            let svals = [
                i32::MIN,
                i32::MIN + 1,
                -100,
                -1,
                0,
                1,
                100,
                i32::MAX - 1,
                i32::MAX,
            ];
            for &a in &svals {
                for &b in &svals {
                    unsafe {
                        assert_eq!(o32.call(a, b), p32.call(a, b), "i32 ({a}, {b})");
                    }
                }
            }
            let uvals = [
                0u64,
                1,
                9,
                100,
                1u64 << 63,
                (1u64 << 63) - 1,
                u64::MAX - 1,
                u64::MAX,
            ];
            for &a in &uvals {
                for &b in &uvals {
                    unsafe {
                        assert_eq!(o64.call(a, b), p64.call(a, b), "u64 ({a}, {b})");
                    }
                }
            }
        }

        // Cross-target COFF lowering check (including Windows MSVC x64 & ARM64).
        use inkwell::targets::{
            CodeModel, FileType, InitializationConfig, RelocMode, Target, TargetTriple,
        };
        Target::initialize_all(&InitializationConfig::default());
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, &ir);
            let tt = TargetTriple::create(triple);
            m.set_triple(&tt);
            let target = Target::from_triple(&tt).unwrap();
            let tm = target
                .create_target_machine(
                    &tt,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st = transform(&context, &mut m, &mut StdRng::seed_from_u64(42), None).unwrap();
            assert_eq!(st.icmp_ordered_encoded, 8, "triple={triple}");
            m.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "empty obj for {triple}");
        }
    }

    #[test]
    fn tier97_nonlinear_mba_2share_dynamic_masking_hides_add_sub_xor_mul_constants() {
        let ir = r#"
            define i64 @arx_kernel(i64 noundef %x, i64 noundef %y) {
            entry:
              %a0 = xor i64 %x, -7046029254386353131
              %b0 = add i64 %y, -4658895280553007687
              %s0 = sub i64 %a0, 5871781006564002453
              %s1 = sub i64 2685821657736338717, %b0
              %m0 = mul i64 %s0, -7723592293110705685
              %m1 = mul i64 %s1, -4658895280553007687
              %r = xor i64 %m0, %m1
              ret i64 %r
            }

            define i32 @arx32(i32 noundef %x) {
            entry:
              %a = add i32 %x, 1942070601
              %b = mul i32 %a, -1640531527
              %c = xor i32 %b, -2048144777
              ret i32 %c
            }
        "#;
        let context = Context::create();
        for seed in [0u64, 1, 42] {
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let mut counts = Counts::default();
            let stats = transform(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts),
            )
            .unwrap();
            assert!(
                stats.masked_dataflow_sites >= 9,
                "seed={seed}: expected >=9 masked sites, got {}",
                stats.masked_dataflow_sites
            );
            assert_eq!(counts.considered, counts.transformed + counts.skipped);
            let text = module.print_to_string().to_string();
            for secret in [
                "-7046029254386353131",
                "-4658895280553007687",
                "5871781006564002453",
                "2685821657736338717",
                "-7723592293110705685",
                "1942070601",
                "-1640531527",
                "-2048144777",
            ] {
                assert!(
                    !text.contains(secret),
                    "seed={seed}: raw secret {secret} leaked in IR!"
                );
            }
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let f64_fn = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("arx_kernel")
                    .unwrap()
            };
            for (x, y) in [
                (0u64, 0u64),
                (1, 2),
                (0x1234_5678_9abc_def0, 0x0fed_cba9_8765_4321),
                (u64::MAX, 0xdead_beef_cafe_babe),
            ] {
                let a0 = x ^ 0x9e37_79b9_7f4a_7c15u64;
                let b0 = y.wrapping_add(0xbf58_476d_1ce4_e5b9u64);
                let s0 = a0.wrapping_sub(0x517c_c1b7_2722_0a95u64);
                let s1 = 0x2545_f491_4f6c_dd1du64.wrapping_sub(b0);
                let m0 = s0.wrapping_mul(0x94d0_49bb_1331_11ebu64);
                let m1 = s1.wrapping_mul(0xbf58_476d_1ce4_e5b9u64);
                assert_eq!(unsafe { f64_fn.call(x, y) }, m0 ^ m1, "seed={seed}");
            }
            let f32_fn = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(u32) -> u32>("arx32")
                    .unwrap()
            };
            for x in [0u32, 1, 42, 0x1357_9bdf, u32::MAX] {
                let a = x.wrapping_add(0x73c1_a549);
                let b = a.wrapping_mul(0x9e37_79b9);
                let c = b ^ 0x85eb_ca77;
                assert_eq!(unsafe { f32_fn.call(x) }, c, "seed={seed}");
            }
        }
    }

    #[test]
    fn target_b_cold_non_vm_implicit_flow_arg_propagation_executes_and_cross_lowers() {
        use inkwell::values::AnyValue;
        let ir = r#"
            define i64 @cold_policy_if(i64 noundef %a, i64 noundef %b) {
            entry:
              %slot = alloca i64, align 8
              %x = xor i64 %a, -7046029254386353131
              store i64 %x, ptr %slot, align 8
              %lv = load i64, ptr %slot, align 8
              %y = add i64 %lv, %b
              %c = icmp ugt i64 %y, 100
              br i1 %c, label %hi, label %lo
            hi:
              %r1 = mul i64 %y, 6364136223846793005
              br label %done
            lo:
              %r2 = xor i64 %y, 2685821657736338717
              br label %done
            done:
              %res = phi i64 [ %r1, %hi ], [ %r2, %lo ]
              ret i64 %res
            }

            define i32 @pure_mem_none_skipped(i32 noundef %x) memory(none) {
            entry:
              %a = add i32 %x, 1942070601
              ret i32 %a
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let fp = unsafe {
            plain_ee
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("cold_policy_if")
                .unwrap()
        };

        for seed in [0u64, 42] {
            let mut obf = parse(&context, ir);
            util::set_native_test_target(&obf);
            let stats =
                transform(&context, &mut obf, &mut StdRng::seed_from_u64(seed), None).unwrap();
            assert_eq!(
                stats.implicit_flow_args, 1,
                "only cold_policy_if (not memory(none) pure_mem_none_skipped) should get implicit-flow propagation"
            );
            let cold_ir = obf
                .get_function("cold_policy_if")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                cold_ir.contains("indirectbr")
                    && cold_ir.contains("if.perm")
                    && cold_ir.contains("if.nib")
                    && cold_ir.contains("if.phi"),
                "expected permuted 4-way implicit-flow crumb dispatch in cold_policy_if:\n{cold_ir}"
            );
            let pure_ir = obf
                .get_function("pure_mem_none_skipped")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                !pure_ir.contains("indirectbr"),
                "memory(none) function must not get .rodata indirectbr table:\n{pure_ir}"
            );
            // Verify opaque_symbols scrubs all lyra_if_tbl.* globals and if.* blocks.
            {
                let mut clean = obf.clone();
                super::super::opaque_symbols::apply(&context, &mut clean).unwrap();
                clean.verify().unwrap();
                let clean_ir = clean.print_to_string().to_string();
                assert!(!clean_ir.contains("lyra_if_tbl"));
            }
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo = unsafe {
                obf_ee
                    .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("cold_policy_if")
                    .unwrap()
            };
            // Sweep all 16 low-nibble values to verify every permuted crumb arm.
            for nib in 0u64..16 {
                let a = 0x1234_5678_9abc_de00u64 | nib;
                let b = 0xfedc_ba98_7654_3210u64.wrapping_add(nib.wrapping_mul(17));
                assert_eq!(
                    unsafe { fo.call(a, b) },
                    unsafe { fp.call(a, b) },
                    "implicit-flow parity mismatch seed={seed} nib={nib}"
                );
            }
        }

        // Cross-target lowering across all 5 CI triples.
        util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = inkwell::targets::Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::PIC,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let stats = transform(&context, &mut m, &mut StdRng::seed_from_u64(77), None).unwrap();
            assert_eq!(stats.implicit_flow_args, 1, "triple={triple_str}");
            let obj = tm
                .write_to_memory_buffer(&m, inkwell::targets::FileType::Object)
                .unwrap_or_else(|e| panic!("lowering failed on {triple_str}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty obj on {triple_str}");
        }
    }

    #[test]
    fn target_c_mixed_width_masked_mba_subdags_execute_exactly() {
        let ir = r#"
            define i64 @mixed_width_mba(i8 noundef %a, i16 noundef %b, i64 noundef %c) {
            entry:
              %za = zext i8 %a to i64
              %sb = sext i16 %b to i64
              %t0 = add i64 %za, %c
              %t1 = xor i64 %t0, %sb
              %tc = trunc i64 %t1 to i32
              %c32 = trunc i64 %c to i32
              %t2 = sub i32 %tc, %c32
              %z2 = zext i32 %t2 to i64
              %res = xor i64 %t1, %z2
              ret i64 %res
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type MixFn = unsafe extern "C" fn(u8, i16, u64) -> u64;
        let fp = unsafe { plain_ee.get_function::<MixFn>("mixed_width_mba") }.unwrap();

        for seed in [0u64, 1, 42] {
            let mut obf = parse(&context, ir);
            util::set_native_test_target(&obf);
            let stats =
                transform(&context, &mut obf, &mut StdRng::seed_from_u64(seed), None).unwrap();
            assert!(
                stats.mixed_width_sites >= 3,
                "seed={seed}: expected >=3 mixed-width masked MBA sites, got {}",
                stats.mixed_width_sites
            );
            let text = obf.print_to_string().to_string();
            assert!(
                text.contains("mw.zm") && text.contains("mw.sm") && text.contains("mw.tm"),
                "seed={seed}: expected zext/sext/trunc masked width transitions:\n{text}"
            );
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo = unsafe { obf_ee.get_function::<MixFn>("mixed_width_mba") }.unwrap();
            for &(a, b, c) in &[
                (0u8, 0i16, 0u64),
                (0xFF, -1i16, u64::MAX),
                (0x80, i16::MIN, 0x1234_5678_9abc_def0),
                (0x7F, i16::MAX, 0xdead_beef_cafe_babe),
                (42, -1337, 0x0102_0304_0506_0708),
            ] {
                assert_eq!(
                    unsafe { fo.call(a, b, c) },
                    unsafe { fp.call(a, b, c) },
                    "mixed_width_mba mismatch seed={seed} a={a} b={b} c={c:#x}"
                );
            }
        }
    }
}
