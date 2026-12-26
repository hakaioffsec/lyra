// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pure arithmetic guards for existing conditional branches, not bogus CFGs.
//!
//! Default mode (`--opaque-predicates`): for a defined w-bit parameter,
//! `z = (x xor salt) & (2^(w/2)-1)`. Therefore `z*z < 2^w`: the square is an
//! ordinary unsigned square, not a wrapped product. Its remainder modulo 3, 5,
//! or 7 cannot be a quadratic non-residue of that prime.
//!
//! Data/state-coupled mode (`--opaque-predicates-coupled`): on supported
//! targets (`x86_64`, `aarch64`, `arm64`), derives a per-invocation entry
//! state `a = barrier((v * odd_a + c_0) ^ k) ^ k * odd_a^-1` from live
//! `noundef` integer parameter(s) `v` using a pure `memory(none)` tied-register
//! barrier (`a == v + K mod 2^w`), then guards branches with seeded affine,
//! MBA-difference, or quadratic identities coupling `a` and `v` mod `2^w`.
//!
//! Combine the known-true/false predicate with the original condition using
//! AND true / OR false. The old condition is used once, so its undef/poison
//! behavior is not strengthened.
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
    AsValueRef, BasicValueEnum, FunctionValue, InstructionOpcode, InstructionValue, IntValue,
    Operand,
};
use inkwell::IntPredicate;
use rand::{seq::SliceRandom, RngExt};

use super::coverage::{self, Counts};
use super::integer_decoder::{self, Decoder, Exclusions};
use super::{seed, util};

pub(super) const COUPLED_MARKER: &str = "lyra.opaque_coupled";
pub(super) const SYNTHETIC_MARKER: &str = "lyra.opaque_synthetic";

const FUNCTION_LIMIT: usize = 4;
const MODULE_LIMIT: usize = 32;
const MAX_NEW: usize = 6;
const COUPLED_ENTRY_MAX_NEW: usize = 8;
const COUPLED_SITE_MAX_NEW: usize = 8;
const NON_RESIDUES: [(u64, u64); 74] = [
    (3, 2),
    (5, 2),
    (5, 3),
    (7, 3),
    (7, 5),
    (7, 6),
    (11, 2),
    (11, 6),
    (11, 7),
    (11, 8),
    (11, 10),
    (13, 2),
    (13, 5),
    (13, 6),
    (13, 7),
    (13, 8),
    (13, 11),
    (17, 3),
    (17, 5),
    (17, 6),
    (17, 7),
    (17, 10),
    (17, 11),
    (17, 12),
    (17, 14),
    (19, 2),
    (19, 3),
    (19, 8),
    (19, 10),
    (19, 12),
    (19, 13),
    (19, 14),
    (19, 15),
    (19, 18),
    (23, 5),
    (23, 7),
    (23, 10),
    (23, 11),
    (23, 14),
    (23, 15),
    (23, 17),
    (23, 19),
    (23, 20),
    (23, 21),
    (23, 22),
    (29, 2),
    (29, 3),
    (29, 8),
    (29, 10),
    (29, 11),
    (29, 12),
    (29, 14),
    (29, 15),
    (29, 17),
    (29, 18),
    (29, 19),
    (29, 21),
    (29, 26),
    (29, 27),
    (31, 3),
    (31, 6),
    (31, 11),
    (31, 12),
    (31, 13),
    (31, 15),
    (31, 17),
    (31, 21),
    (31, 22),
    (31, 23),
    (31, 24),
    (31, 26),
    (31, 27),
    (31, 29),
    (31, 30),
];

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CoupledFamily {
    Affine,
    MbaDiff,
    Quadratic,
}

#[derive(Clone, Copy)]
struct CoupledState<'ctx> {
    live: IntValue<'ctx>,
    shadow: IntValue<'ctx>,
    offset: u64,
    width: u32,
}

#[derive(Clone, Copy)]
struct CoupledRecipe {
    family: CoupledFamily,
    param_a: u64,
    param_b: u64,
    known_true: bool,
}

fn width_mask(width: u32) -> u64 {
    u64::MAX >> (64 - width)
}

fn mod_inv_u64(a: u64) -> u64 {
    debug_assert_eq!(a & 1, 1);
    let mut inv = a;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(inv)));
    }
    inv
}

fn sample_nonzero(rng: &mut impl RngExt, mask: u64, avoid: u64) -> u64 {
    let mut v = rng.random::<u64>() & mask;
    while v == 0 || v == (avoid & mask) {
        v = v.wrapping_add(1) & mask;
    }
    v
}

fn sample_odd_nontrivial(rng: &mut impl RngExt, mask: u64) -> u64 {
    let mut v = (rng.random::<u64>() | 1) & mask;
    if v <= 1 {
        v = 3 & mask;
    }
    v
}

impl CoupledRecipe {
    fn sample(rng: &mut impl RngExt, width: u32, offset: u64) -> Self {
        let mask = width_mask(width);
        let family = match rng.random_range(0..3) {
            0 => CoupledFamily::Affine,
            1 => CoupledFamily::MbaDiff,
            _ => CoupledFamily::Quadratic,
        };
        let (param_a, param_b) = match family {
            CoupledFamily::Affine => {
                let u = sample_odd_nontrivial(rng, mask);
                let avoid = offset.wrapping_mul(u) & mask;
                let bias = sample_nonzero(rng, mask, avoid);
                (u, bias)
            }
            CoupledFamily::MbaDiff => {
                let target = sample_nonzero(rng, mask, offset);
                (target, 0)
            }
            CoupledFamily::Quadratic => {
                let neg_offset = 0u64.wrapping_sub(offset) & mask;
                let c1 = sample_nonzero(rng, mask, neg_offset);
                (c1, 0)
            }
        };
        Self {
            family,
            param_a,
            param_b,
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
    coupled_entry_states: usize,
    affine_coupled: usize,
    mba_diff_coupled: usize,
    quadratic_coupled: usize,
}

#[cfg(test)]
pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    apply_with_options(context, module, false)
}

pub fn apply_with_options<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    coupled: bool,
) -> Result<()> {
    tracing::debug!(
        target: "lyra::pass",
        pass = "opaque-predicates",
        coupled = coupled,
        "applying pass"
    );
    let mut rng = seed::for_pass(
        if coupled {
            "opaque_predicates_coupled"
        } else {
            "opaque_predicates"
        },
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
    let result = transform_with_options(context, module, &mut rng, counts.as_mut(), coupled);
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
            counts.skip(
                "pass_aborted",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        let extra = match &result {
            Ok(stats) => {
                if coupled {
                    format!(
                        "\"complete\":true,\"coupled\":true,\"true_predicates\":{},\"false_predicates\":{},\"instructions_added\":{},\"coupled_entry_states\":{},\"affine_coupled\":{},\"mba_diff_coupled\":{},\"quadratic_coupled\":{},",
                        stats.true_predicates,
                        stats.false_predicates,
                        stats.instructions_added,
                        stats.coupled_entry_states,
                        stats.affine_coupled,
                        stats.mba_diff_coupled,
                        stats.quadratic_coupled,
                    )
                } else {
                    format!(
                        "\"complete\":true,\"true_predicates\":{},\"false_predicates\":{},\"instructions_added\":{},",
                        stats.true_predicates, stats.false_predicates, stats.instructions_added
                    )
                }
            }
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
    tracing::info!(
        target: "lyra::pass",
        functions = stats.functions,
        added = stats.instructions_added,
        "opaque-predicates: guarded {} branch(es)",
        stats.guards
    );
    Ok(())
}

#[cfg(test)]
fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
) -> Result<Stats> {
    transform_with_options(context, module, rng, counts, false)
}

fn transform_with_options<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
    coupled: bool,
) -> Result<Stats> {
    let builder = context.create_builder();
    let noundef = Attribute::get_named_enum_kind_id("noundef");
    let supported = !coupled || integer_decoder::supported_target(module);
    let coupled_exclusions = Exclusions::new();
    let coupled_marker = context.get_kind_id(COUPLED_MARKER);
    let mut decoder = Decoder::new(
        context,
        coupled_marker,
        c"opaque.coupled.state",
        "opaque.coupled.decode",
    );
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
        let exclusion_reason = if !supported {
            Some("unsupported_target")
        } else if coupled {
            coupled_exclusions.reason_allowing_eh(function)
        } else if util::should_skip_function_allowing_eh(&function)
            || exclusions.iter().any(|&kind| {
                function
                    .get_enum_attribute(AttributeLoc::Function, kind)
                    .is_some()
            })
            || function
                .get_string_attribute(AttributeLoc::Function, "thunk")
                .is_some()
        {
            Some("function_exclusion")
        } else {
            None
        };
        let win_entry_blocks = if exclusion_reason.is_none() {
            util::windows_eh_entry_blocks(&function)
        } else {
            None
        };
        let mut sites = Vec::new();
        for block in function.get_basic_block_iter() {
            let win_block_excluded = win_entry_blocks
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(&(block.as_mut_ptr() as usize)));
            let Some(branch) = block.get_terminator() else {
                continue;
            };
            if branch.get_opcode() != InstructionOpcode::CondBr {
                continue;
            }
            if let Some(counts) = counts.as_deref_mut() {
                counts.considered += 1;
            }
            let reason = if let Some(reason) = exclusion_reason {
                Some(reason)
            } else if win_block_excluded {
                Some("eh_funclet")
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
        let mut coupled_state: Option<CoupledState<'ctx>> = None;
        let mut guarded = 0;
        for site in sites {
            let reason = if guarded == FUNCTION_LIMIT {
                Some("function_budget")
            } else if stats.guards == MODULE_LIMIT {
                Some("module_budget")
            } else if coupled {
                let state = match coupled_state {
                    Some(state) => state,
                    None => {
                        let (state, entry_added) = emit_coupled_entry_state(
                            &builder,
                            &mut decoder,
                            function,
                            &inputs,
                            rng,
                        )?;
                        stats.instructions_added += entry_added;
                        stats.coupled_entry_states += 1;
                        coupled_state = Some(state);
                        state
                    }
                };
                let recipe = CoupledRecipe::sample(rng, state.width, state.offset);
                let added = guard_branch_coupled(&builder, site, state, recipe)?;
                if added == 0 {
                    Some("predicate_folded")
                } else {
                    guarded += 1;
                    stats.guards += 1;
                    stats.instructions_added += added;
                    stats.true_predicates += usize::from(recipe.known_true);
                    stats.false_predicates += usize::from(!recipe.known_true);
                    match recipe.family {
                        CoupledFamily::Affine => stats.affine_coupled += 1,
                        CoupledFamily::MbaDiff => stats.mba_diff_coupled += 1,
                        CoupledFamily::Quadratic => stats.quadratic_coupled += 1,
                    }
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.transformed += 1;
                    }
                    None
                }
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
        if guarded != 0 {
            stats.functions += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.record_function(&function.get_name().to_string_lossy());
            }
        }
    }
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("opaque-predicates verification failed: {error}"))?;
    Ok(stats)
}

fn emit_coupled_entry_state<'ctx>(
    builder: &Builder<'ctx>,
    decoder: &mut Decoder<'ctx>,
    function: FunctionValue<'ctx>,
    inputs: &[IntValue<'ctx>],
    rng: &mut impl RngExt,
) -> Result<(CoupledState<'ctx>, usize)> {
    let entry = function
        .get_first_basic_block()
        .ok_or_else(|| anyhow::anyhow!("guarded function has no entry block"))?;
    let anchor = entry
        .get_terminator()
        .ok_or_else(|| anyhow::anyhow!("guarded function entry block has no terminator"))?;
    let previous = anchor.get_previous_instruction();

    let primary_idx = rng.random_range(0..inputs.len());
    let primary = inputs[primary_idx];
    let ty = primary.get_type();
    let width = ty.get_bit_width();
    ensure!(
        matches!(width, 8 | 16 | 32 | 64),
        "unsupported coupled opaque predicate input width"
    );
    let mask = width_mask(width);

    builder.position_before(&anchor);
    let live = if inputs.len() >= 2 {
        let mut second_idx = rng.random_range(0..(inputs.len() - 1));
        if second_idx >= primary_idx {
            second_idx += 1;
        }
        let second = inputs[second_idx];
        let second_w = second.get_type().get_bit_width();
        let coerced = if second_w == width {
            second
        } else if second_w < width {
            builder.build_int_z_extend(second, ty, "")?
        } else {
            builder.build_int_truncate(second, ty, "")?
        };
        builder.build_xor(primary, coerced, "")?
    } else {
        primary
    };

    let odd_a = sample_odd_nontrivial(rng, mask);
    let odd_a_inv = mod_inv_u64(odd_a) & mask;
    let c_0 = sample_nonzero(rng, mask, 0);
    let offset = c_0.wrapping_mul(odd_a_inv) & mask;
    let key = sample_nonzero(rng, mask, 0);

    let prod = builder.build_int_mul(live, ty.const_int(odd_a, false), "")?;
    let aff = builder.build_int_add(prod, ty.const_int(c_0, false), "")?;
    let enc = builder.build_xor(aff, ty.const_int(key, false), "")?;
    let decoded = decoder.emit_value(anchor, enc, key)?;
    builder.position_before(&anchor);
    let shadow = builder.build_int_mul(decoded, ty.const_int(odd_a_inv, false), "")?;

    let ctx = ty.get_context();
    let synth_kind = ctx.get_kind_id(SYNTHETIC_MARKER);
    let synth_md = ctx.metadata_node(&[]);
    let mut added = 0;
    let mut current = anchor.get_previous_instruction();
    while current != previous {
        let instruction =
            current.ok_or_else(|| anyhow::anyhow!("lost coupled entry insertion boundary"))?;
        ensure!(
            added < COUPLED_ENTRY_MAX_NEW,
            "coupled opaque entry instruction budget exceeded"
        );
        let _ = instruction.set_metadata(synth_md, synth_kind);
        added += 1;
        current = instruction.get_previous_instruction();
    }
    builder.clear_insertion_position();
    Ok((
        CoupledState {
            live,
            shadow,
            offset,
            width,
        },
        added,
    ))
}

fn guard_branch_coupled<'ctx>(
    builder: &Builder<'ctx>,
    site: Site<'ctx>,
    state: CoupledState<'ctx>,
    recipe: CoupledRecipe,
) -> Result<usize> {
    let ty = state.live.get_type();
    let width = state.width;
    let mask = width_mask(width);
    ensure!(
        matches!(width, 8 | 16 | 32 | 64),
        "unsupported coupled opaque predicate input width"
    );
    let previous = site.branch.get_previous_instruction();
    builder.position_before(&site.branch);
    let cmp_pred = if recipe.known_true {
        IntPredicate::EQ
    } else {
        IntPredicate::NE
    };
    let predicate = match recipe.family {
        CoupledFamily::Affine => {
            let u = recipe.param_a & mask;
            let bias = recipe.param_b & mask;
            let c_lhs = bias.wrapping_sub(state.offset.wrapping_mul(u)) & mask;
            let l0 = builder.build_int_mul(state.shadow, ty.const_int(u, false), "")?;
            let lhs = builder.build_int_add(l0, ty.const_int(c_lhs, false), "")?;
            let r0 = builder.build_int_mul(state.live, ty.const_int(u, false), "")?;
            let rhs = builder.build_int_add(r0, ty.const_int(bias, false), "")?;
            builder.build_int_compare(cmp_pred, lhs, rhs, "")?
        }
        CoupledFamily::MbaDiff => {
            let target = recipe.param_a & mask;
            let c_shift = target.wrapping_sub(state.offset) & mask;
            let a_shifted =
                builder.build_int_add(state.shadow, ty.const_int(c_shift, false), "")?;
            let xor_ab = builder.build_xor(a_shifted, state.live, "")?;
            let not_a = builder.build_xor(a_shifted, ty.const_all_ones(), "")?;
            let not_a_and_b = builder.build_and(not_a, state.live, "")?;
            let twice = builder.build_left_shift(not_a_and_b, ty.const_int(1, false), "")?;
            let diff = builder.build_int_sub(xor_ab, twice, "")?;
            builder.build_int_compare(cmp_pred, diff, ty.const_int(target, false), "")?
        }
        CoupledFamily::Quadratic => {
            let c1 = recipe.param_a & mask;
            let c2 = c1.wrapping_add(state.offset.wrapping_mul(2)) & mask;
            let c3 = state.offset.wrapping_mul(state.offset.wrapping_add(c1)) & mask;
            let a_plus = builder.build_int_add(state.shadow, ty.const_int(c1, false), "")?;
            let lhs = builder.build_int_mul(state.shadow, a_plus, "")?;
            let v_plus = builder.build_int_add(state.live, ty.const_int(c2, false), "")?;
            let v_quad = builder.build_int_mul(state.live, v_plus, "")?;
            let rhs = builder.build_int_add(v_quad, ty.const_int(c3, false), "")?;
            builder.build_int_compare(cmp_pred, lhs, rhs, "")?
        }
    };
    if let Some(cmp_inst) = predicate.as_instruction() {
        let ctx = ty.get_context();
        let kind = ctx.get_kind_id("lyra.synthetic_icmp");
        let _ = cmp_inst.set_metadata(ctx.metadata_node(&[]), kind);
    }
    let guarded = if recipe.known_true {
        builder.build_and(site.condition, predicate, "")?
    } else {
        builder.build_or(site.condition, predicate, "")?
    };
    let mut inserted = [None; COUPLED_SITE_MAX_NEW];
    let mut added = 0;
    let mut current = site.branch.get_previous_instruction();
    while current != previous {
        let instruction = current
            .ok_or_else(|| anyhow::anyhow!("lost coupled opaque predicate insertion boundary"))?;
        ensure!(
            added < COUPLED_SITE_MAX_NEW,
            "coupled opaque predicate instruction budget exceeded"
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
    ensure!(
        added != 0,
        "coupled opaque predicate did not create a condition"
    );
    {
        let ctx = ty.get_context();
        let synth_kind = ctx.get_kind_id(SYNTHETIC_MARKER);
        let synth_md = ctx.metadata_node(&[]);
        for instruction in inserted[..added].iter().flatten() {
            let _ = instruction.set_metadata(synth_md, synth_kind);
        }
    }
    ensure!(
        site.branch.set_operand(0, guarded),
        "cannot install coupled opaque predicate condition"
    );
    builder.clear_insertion_position();
    Ok(added)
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
    if let Some(cmp_inst) = predicate.as_instruction() {
        let ctx = ty.get_context();
        let kind = ctx.get_kind_id("lyra.synthetic_icmp");
        let _ = cmp_inst.set_metadata(ctx.metadata_node(&[]), kind);
    }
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
    {
        let ctx = ty.get_context();
        let synth_kind = ctx.get_kind_id(SYNTHETIC_MARKER);
        let synth_md = ctx.metadata_node(&[]);
        for instruction in inserted[..added].iter().flatten() {
            let _ = instruction.set_metadata(synth_md, synth_kind);
        }
    }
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

    #[test]
    fn coupled_all_families_and_widths_preserve_outcomes_and_metadata() {
        let mut ir = String::new();
        let mut specs = Vec::new();
        for width in [8u32, 16, 32, 64] {
            for family in [
                CoupledFamily::Affine,
                CoupledFamily::MbaDiff,
                CoupledFamily::Quadratic,
            ] {
                for known_true in [false, true] {
                    let name = format!("coupled_{}", specs.len());
                    let narrow = if width == 64 {
                        String::new()
                    } else {
                        format!("%input = trunc i64 %raw to i{width}\n")
                    };
                    let param_ty = format!("i{width}");
                    ir.push_str(&format!(
                        "define i64 @{name}({param_ty} noundef %p0, i64 noundef %raw, i1 %condition) {{\n\
                         entry:\n{narrow}br i1 %condition, label %yes, label %no, !prof !0\n\
                         yes:\nret i64 17\nno:\nret i64 43\n}}\n"
                    ));
                    specs.push((name, width, family, known_true));
                }
            }
        }
        ir.push_str("!0 = !{!\"branch_weights\", i32 70, i32 30}\n");
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let module = parse(&context, &ir);
            util::set_native_test_target(&module);
            let baseline = module.clone();
            let reference = baseline.create_jit_execution_engine(level).unwrap();
            let builder = context.create_builder();
            let marker = context.get_kind_id(COUPLED_MARKER);
            let mut decoder = Decoder::new(
                &context,
                marker,
                c"opaque.coupled.state",
                "opaque.coupled.decode",
            );
            let profile_kind = context.get_kind_id("prof");
            let mut rng = StdRng::seed_from_u64(1337);
            for (name, width, family, known_true) in &specs {
                let function = module.get_function(name).unwrap();
                let entry = function.get_first_basic_block().unwrap();
                let branch = entry.get_terminator().unwrap();
                let p0 = function.get_nth_param(0).unwrap().into_int_value();
                let condition = function.get_nth_param(2).unwrap().into_int_value();
                let yes = branch.get_operand(1);
                let no = branch.get_operand(2);
                let metadata = branch.get_metadata(profile_kind);
                let (state, entry_added) =
                    emit_coupled_entry_state(&builder, &mut decoder, function, &[p0], &mut rng)
                        .unwrap();
                assert!((1..=COUPLED_ENTRY_MAX_NEW).contains(&entry_added));
                let mask = width_mask(*width);
                let mut recipe = CoupledRecipe::sample(&mut rng, *width, state.offset);
                recipe.family = *family;
                recipe.known_true = *known_true;
                match family {
                    CoupledFamily::Affine => {
                        let u = sample_odd_nontrivial(&mut rng, mask);
                        let avoid = state.offset.wrapping_mul(u) & mask;
                        recipe.param_a = u;
                        recipe.param_b = sample_nonzero(&mut rng, mask, avoid);
                    }
                    CoupledFamily::MbaDiff => {
                        recipe.param_a = sample_nonzero(&mut rng, mask, state.offset);
                        recipe.param_b = 0;
                    }
                    CoupledFamily::Quadratic => {
                        let neg = 0u64.wrapping_sub(state.offset) & mask;
                        recipe.param_a = sample_nonzero(&mut rng, mask, neg);
                        recipe.param_b = 0;
                    }
                }
                let added =
                    guard_branch_coupled(&builder, Site { branch, condition }, state, recipe)
                        .unwrap();
                assert!((1..=COUPLED_SITE_MAX_NEW).contains(&added));
                assert_eq!(branch.get_operand(1), yes);
                assert_eq!(branch.get_operand(2), no);
                assert_eq!(branch.get_metadata(profile_kind), metadata);
            }
            module.verify().unwrap();
            let engine = module.create_jit_execution_engine(level).unwrap();
            for (name, width, family, known_true) in &specs {
                let mask = width_mask(*width);
                let values: Vec<u64> = if *width == 8 {
                    (0..=255).collect()
                } else if *width == 16 {
                    (0..=255)
                        .chain([0x0100, 0x7FFF, 0x8000, 0xAAAA, 0x5555, 0xFFFE, 0xFFFF])
                        .collect()
                } else {
                    vec![
                        0,
                        1,
                        2,
                        mask >> 1,
                        (mask >> 1) + 1,
                        mask - 1,
                        mask,
                        0xAAAAAAAAAAAAAAAA & mask,
                        0x5555555555555555 & mask,
                        0xDEADBEEFCAFEBABE & mask,
                    ]
                };
                for input in values {
                    for condition in [false, true] {
                        let expected = if condition { 17 } else { 43 };
                        let (orig, actual) = unsafe {
                            match *width {
                                8 => {
                                    type Call = unsafe extern "C" fn(u8, u64, bool) -> u64;
                                    (
                                        reference.get_function::<Call>(name).unwrap().call(
                                            input as u8,
                                            input,
                                            condition,
                                        ),
                                        engine.get_function::<Call>(name).unwrap().call(
                                            input as u8,
                                            input,
                                            condition,
                                        ),
                                    )
                                }
                                16 => {
                                    type Call = unsafe extern "C" fn(u16, u64, bool) -> u64;
                                    (
                                        reference.get_function::<Call>(name).unwrap().call(
                                            input as u16,
                                            input,
                                            condition,
                                        ),
                                        engine.get_function::<Call>(name).unwrap().call(
                                            input as u16,
                                            input,
                                            condition,
                                        ),
                                    )
                                }
                                32 => {
                                    type Call = unsafe extern "C" fn(u32, u64, bool) -> u64;
                                    (
                                        reference.get_function::<Call>(name).unwrap().call(
                                            input as u32,
                                            input,
                                            condition,
                                        ),
                                        engine.get_function::<Call>(name).unwrap().call(
                                            input as u32,
                                            input,
                                            condition,
                                        ),
                                    )
                                }
                                _ => {
                                    type Call = unsafe extern "C" fn(u64, u64, bool) -> u64;
                                    (
                                        reference
                                            .get_function::<Call>(name)
                                            .unwrap()
                                            .call(input, input, condition),
                                        engine
                                            .get_function::<Call>(name)
                                            .unwrap()
                                            .call(input, input, condition),
                                    )
                                }
                            }
                        };
                        assert_eq!(orig, expected);
                        assert_eq!(
                            actual, expected,
                            "{name} w={width} {family:?} known_true={known_true} input={input:#x} cond={condition} {level:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn coupled_native_fixture_preserves_effects_and_uses_multi_param_and_families() {
        let mut total_affine = 0;
        let mut total_mba = 0;
        let mut total_quad = 0;
        for seed in [0u64, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, include_str!("../../tests/opaque_predicates.ir"));
            util::set_native_test_target(&module);
            let baseline = module.clone();
            let reference = baseline
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let globals = module.get_globals().count();
            let memory_ops = [
                InstructionOpcode::Phi,
                InstructionOpcode::Load,
                InstructionOpcode::Store,
                InstructionOpcode::AtomicRMW,
                InstructionOpcode::Alloca,
                InstructionOpcode::Freeze,
            ];
            let before = memory_ops.map(|opcode| opcode_count(&module, opcode));
            let mut counts = Counts::default();
            let stats = transform_with_options(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts),
                true,
            )
            .unwrap();
            assert_eq!(stats.guards, 4);
            assert_eq!(stats.coupled_entry_states, stats.functions);
            assert_eq!(
                stats.affine_coupled + stats.mba_diff_coupled + stats.quadratic_coupled,
                stats.guards
            );
            total_affine += stats.affine_coupled;
            total_mba += stats.mba_diff_coupled;
            total_quad += stats.quadratic_coupled;
            assert_eq!(counts.considered, counts.transformed + counts.skipped);
            assert_eq!(module.get_globals().count(), globals);
            assert_eq!(
                memory_ops.map(|opcode| opcode_count(&module, opcode)),
                before
            );
            assert_eq!(
                opcode_count(&module, InstructionOpcode::URem),
                0,
                "coupled mode must not emit textbook quadratic-residue urem"
            );
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type Main = unsafe extern "C" fn() -> i32;
                assert_eq!(reference.get_function::<Main>("main").unwrap().call(), 0);
                assert_eq!(engine.get_function::<Main>("main").unwrap().call(), 0);
            }
        }
        assert!(total_affine > 0 && total_mba > 0 && total_quad > 0);
    }

    #[test]
    fn coupled_rejects_unsupported_target_and_musttail_cleanly() {
        let ir = "target triple = \"riscv64-unknown-linux-gnu\"\n\
                  define i32 @f(i32 noundef %x, i1 %c) {\n\
                  entry:\n  br i1 %c, label %a, label %b\n\
                  a:\n  ret i32 1\n\
                  b:\n  ret i32 2\n}\n";
        let context = Context::create();
        let mut module = parse(&context, ir);
        let before = module.print_to_string();
        let mut counts = Counts::default();
        let stats = transform_with_options(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(0),
            Some(&mut counts),
            true,
        )
        .unwrap();
        assert_eq!(stats.guards, 0);
        assert_eq!(counts.skip_reasons.get("unsupported_target"), Some(&1));
        assert_eq!(module.print_to_string(), before);

        let mt_ir = "define i32 @callee(i32 noundef %x, i1 %c) { ret i32 %x }\n\
                     define i32 @caller(i32 noundef %x, i1 %c) {\n\
                     entry:\n  br i1 %c, label %a, label %b\n\
                     a:\n  %r = musttail call i32 @callee(i32 noundef %x, i1 %c)\n  ret i32 %r\n\
                     b:\n  ret i32 0\n}\n";
        let mut mt_module = parse(&context, mt_ir);
        util::set_native_test_target(&mt_module);
        let mt_before = mt_module.print_to_string();
        let mut mt_counts = Counts::default();
        let mt_stats = transform_with_options(
            &context,
            &mut mt_module,
            &mut StdRng::seed_from_u64(0),
            Some(&mut mt_counts),
            true,
        )
        .unwrap();
        assert_eq!(mt_stats.guards, 0);
        assert_eq!(mt_counts.skip_reasons.get("musttail"), Some(&1));
        assert_eq!(mt_module.print_to_string(), mt_before);
    }

    #[test]
    fn coupled_composes_with_constant_blinding_without_reblinding_marker() {
        let context = Context::create();
        let mut module = parse(&context, include_str!("../../tests/opaque_predicates.ir"));
        util::set_native_test_target(&module);
        transform_with_options(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
        )
        .unwrap();
        super::super::constant_blinding::apply(&context, &mut module).unwrap();
        module.verify().unwrap();
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Main = unsafe extern "C" fn() -> i32;
            assert_eq!(engine.get_function::<Main>("main").unwrap().call(), 0);
        }
    }

    #[test]
    fn guards_itanium_and_windows_msvc_entry_color_branches_while_skipping_funclets() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        util::init_llvm_test_targets();
        let msvc_ir = r#"
            target triple = "x86_64-pc-windows-msvc"
            target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
            declare i32 @__CxxFrameHandler3(...)
            declare i32 @may_throw(i32)
            define i32 @win_op(i32 noundef %x) personality ptr @__CxxFrameHandler3 {
            entry:
                %v = invoke i32 @may_throw(i32 %x) to label %ok unwind label %dispatch
            ok:
                %c0 = icmp ult i32 %v, 10
                br i1 %c0, label %hi, label %lo
            hi:
                br label %exit
            lo:
                br label %exit
            dispatch:
                %cs = catchswitch within none [label %catch] unwind to caller
            catch:
                %cp = catchpad within %cs [ptr null, i32 64, ptr null]
                %fc = icmp eq i32 %x, 5
                br i1 %fc, label %cf1, label %cf2
            cf1:
                catchret from %cp to label %exit
            cf2:
                catchret from %cp to label %exit
            exit:
                %res = phi i32 [ 1, %hi ], [ 2, %lo ], [ 3, %cf1 ], [ 4, %cf2 ]
                ret i32 %res
            }
        "#;
        let context = Context::create();
        for coupled in [false, true] {
            let mut m = parse(&context, msvc_ir);
            let mut counts = Counts::default();
            let stats = transform_with_options(
                &context,
                &mut m,
                &mut StdRng::seed_from_u64(42),
                Some(&mut counts),
                coupled,
            )
            .unwrap();
            assert_eq!(stats.guards, 1, "coupled={coupled}");
            assert_eq!(counts.skip_reasons.get("eh_funclet"), Some(&1));
            m.verify().unwrap();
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
                tm.write_to_memory_buffer(&m, FileType::Object)
                    .unwrap()
                    .as_slice()
                    .len()
                    > 64
            );
        }
    }
}
