// Copyright (c) 2025 Hakai Offensive Security.
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the
// Free Software Foundation, either version 3 or (at your option) any later
// version. See LICENSE and the generated-output permission in LICENSE-EXCEPTION.md.
//
// Indirect Branch pass (S1).
//
// What it does
// ------------
// Rewrites direct `br` and bounded `switch` terminators inside eligible functions
// so destinations go through block-address dispatch tables:
//
//   @lyra_ib_tbl_<fn> = private constant [N x ptr] [
//       ptr blockaddress(@<fn>, %b1),
//       ptr blockaddress(@<fn>, %b2),
//       ...
//   ]
//
//   ; unconditional br %X  becomes:
//   %gep  = getelementptr inbounds [N x ptr], ptr @lyra_ib_tbl_<fn>,
//                                   i32 0, i32 <X_idx>
//   %addr = load ptr, ptr %gep
//   indirectbr ptr %addr, [ label %X ]
//
//   ; conditional br i1 %c, %T, %F  becomes:
//   %idx  = select i1 %c, i32 <T_idx>, i32 <F_idx>
//   %gep  = getelementptr inbounds [N x ptr], ptr @lyra_ib_tbl_<fn>,
//                                   i32 0, i32 %idx
//   %addr = load ptr, ptr %gep
//   indirectbr ptr %addr, [ label %T, label %F ]
//
// The entry block is excluded from the table because LLVM forbids
// `blockaddress` on entry blocks. No `br` ever targets the entry block
// in well-formed IR, so we never need to index it.
//
// Analysis impact and limits
// --------------------------
// Indirect transfers can impede automatic CFG recovery, but the tables and
// runtime index computations remain available to analysis. Native measurements
// and decompiler observations must be scoped to the workload, engine and settings.
//
//   * Bounded switches use separate per-site tables and compare/select indices.
//     Successor order/multiplicity, PHIs and supported debug/profile metadata stay intact.
//   * Conditional branches use offset-biased select operands with a
//     runtime add, giving the MBA pass an instruction to transform.
//   * Unconditional branches use a volatile-loaded key + icmp + select
//     with offset-biased operands (same shape as conditional branches).
//     LLVM can't resolve the volatile load's value, so the select
//     stays runtime-dependent and the indirectbr stays indirect.
//   * Functions with exception-handling pads are skipped via
//     `should_skip_function`.
//   * GEPs of a rewritten function lose `nuw`: LLVM 22 and earlier rebase a
//     GEP onto a sibling from an `indirectbr` block and keep the flag, which
//     makes the rebased GEP poison (`drop_gep_nuw_flags`).

#[path = "indirect_switch.rs"]
mod switches;

use anyhow::{Context as _, Result};
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::basic_block::BasicBlock;
use inkwell::context::Context;
use inkwell::module::{Linkage, Module};
use inkwell::values::{
    AsValueRef, BasicValueEnum, FunctionValue, InstructionOpcode, InstructionValue, IntValue,
    Operand, PointerValue,
};
use inkwell::{AddressSpace, IntPredicate};
use rand::{seq::SliceRandom, RngExt};
use std::collections::HashMap;

use crate::obfuscator::coverage::{self, Counts};
use crate::obfuscator::integer_decoder::{self, Decoder, Exclusions, TFunctionU32};
use crate::obfuscator::seed;
use crate::obfuscator::util::{should_skip_function_allowing_eh, windows_eh_entry_blocks};

pub(crate) const MARKER: &str = "lyra.ib.index";

pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "indirect-branch", "applying pass");

    let mut rng = seed::for_pass(
        "indirect_branch",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );

    let mut total_fns = 0usize;
    let mut total_uncond = 0usize;
    let mut total_cond = 0usize;
    let mut total_dispatched = 0usize;
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
    let mut disp_pool: Vec<BranchDispatcher<'ctx>> = Vec::new();

    let functions: Vec<FunctionValue<'ctx>> = module.get_functions().collect();
    for function in &functions {
        if should_skip_function_allowing_eh(function) {
            if let Some(counts) = counts.as_mut() {
                for block in function.get_basic_blocks() {
                    if block
                        .get_terminator()
                        .is_some_and(|term| is_direct_branch(&term))
                    {
                        counts.considered += 1;
                        counts.skip("function_exclusion", 1);
                    }
                }
            }
            continue;
        }

        match transform_function_with_pool(
            context,
            module,
            function,
            &mut rng,
            counts.as_mut(),
            Some(&mut disp_pool),
        ) {
            Ok(Some(stats)) => {
                total_fns += 1;
                total_uncond += stats.uncond;
                total_cond += stats.cond;
                total_dispatched += stats.dispatched;
                if let Some(counts) = counts.as_mut() {
                    counts.record_function(&function.get_name().to_string_lossy());
                }
            }
            Ok(None) => {} // nothing to do
            Err(e) => {
                if let Some(counts) = counts.as_mut() {
                    // Keep successful rewrites if a later LLVM builder operation failed.
                    counts.skip(
                        "transformation_error",
                        counts.considered - counts.transformed - counts.skipped,
                    );
                }
                tracing::debug!(
                    target: "lyra::pass",
                    function = function.get_name().to_str().unwrap_or("?"),
                    reason = %e,
                    "indirect-branch: skipping function"
                );
            }
        }
    }
    let switch_stats = switches::apply_with_pool(
        context,
        module,
        &functions,
        counts.as_mut(),
        Some(&mut disp_pool),
    )?;
    total_dispatched += switch_stats.dispatched;

    tracing::info!(
        target: "lyra::pass",
        uncond = total_uncond,
        cond = total_cond,
        dispatched = total_dispatched,
        switches = switch_stats.transformed,
        br_fns = total_fns,
        sw_fns = switch_stats.functions,
        "indirect-branch: rewrote {} branch(es)",
        total_uncond + total_cond
    );
    if let Some(counts) = counts {
        counts.emit(
            "indirect-branch",
            "branch_terminators",
            module.get_name().to_str().unwrap_or("module"),
            &format!(
                "\"dispatched_branches\":{},\"switches_considered\":{},\"switches_transformed\":{},\"switch_cases\":{},\"switch_instructions_added\":{},\"switch_table_entries\":{},",
                total_dispatched, switch_stats.considered, switch_stats.transformed, switch_stats.cases,
                switch_stats.instructions_added, switch_stats.table_entries,
            ),
        );
    }
    Ok(())
}

#[derive(Default)]
struct Stats {
    uncond: usize,
    cond: usize,
    dispatched: usize,
}

const MAX_BRANCH_DISPATCHERS: usize = 4;
const MAX_DISPATCHED_UNCOND_PER_FN: usize = 12;

/// Target D: CFI/unwind-safe polymorphic IR branch-target resolver (`internal
/// fastcc noinline nounwind willreturn "lyra.runtime"`). Decodes a per-helper
/// salted polymorphic `TFunctionU32` slot across 4 distinct permuted argument
/// orders and returns the target `blockaddress` cleanly via `ret` (zero
/// return-address mutation — Intel CET, ARM64 PAC/BTI, DWARF, and SEH safe).
#[derive(Clone, Copy)]
pub(super) struct BranchDispatcher<'ctx> {
    pub(super) func: FunctionValue<'ctx>,
    pub(super) tf: TFunctionU32,
    pub(super) arg_perm: u8,
    pub(super) key_mix: u32,
}

impl<'ctx> BranchDispatcher<'ctx> {
    pub(super) fn build_call(
        &self,
        builder: &inkwell::builder::Builder<'ctx>,
        tbl: PointerValue<'ctx>,
        sel: IntValue<'ctx>,
        unmask: IntValue<'ctx>,
        n_blocks: IntValue<'ctx>,
        decoy_idx: IntValue<'ctx>,
        name: &str,
    ) -> Result<inkwell::values::BasicValueEnum<'ctx>> {
        let args: [inkwell::values::BasicMetadataValueEnum<'ctx>; 5] = match self.arg_perm % 4 {
            0 => [
                tbl.into(),
                sel.into(),
                unmask.into(),
                n_blocks.into(),
                decoy_idx.into(),
            ],
            1 => [
                sel.into(),
                tbl.into(),
                n_blocks.into(),
                unmask.into(),
                decoy_idx.into(),
            ],
            2 => [
                unmask.into(),
                decoy_idx.into(),
                tbl.into(),
                sel.into(),
                n_blocks.into(),
            ],
            _ => [
                n_blocks.into(),
                unmask.into(),
                sel.into(),
                decoy_idx.into(),
                tbl.into(),
            ],
        };
        let call = builder
            .build_call(self.func, &args, name)
            .map_err(|e| anyhow::anyhow!("build_call branch dispatcher: {e:?}"))?;
        call.set_call_convention(llvm_sys::LLVMCallConv::LLVMFastCallConv as u32);
        call.try_as_basic_value()
            .basic()
            .context("branch dispatcher returned void")
    }
}

pub(super) fn pick_or_create_dispatcher<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    pool: &mut Vec<BranchDispatcher<'ctx>>,
    cursor: &mut usize,
    rng: &mut impl RngExt,
    ib_kind: u32,
    synth_icmp_kind: u32,
) -> Result<BranchDispatcher<'ctx>> {
    if pool.is_empty() || (pool.len() < MAX_BRANCH_DISPATCHERS && *cursor >= pool.len()) {
        let used_variants: Vec<u8> = pool.iter().map(|d| d.tf.variant).collect();
        let arg_perm = (pool.len() % 4) as u8;
        let helper = create_branch_dispatcher(
            context,
            module,
            rng,
            ib_kind,
            synth_icmp_kind,
            &used_variants,
            arg_perm,
        )?;
        pool.push(helper);
    }
    let disp = pool[*cursor % pool.len()];
    *cursor += 1;
    Ok(disp)
}

fn create_branch_dispatcher<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    ib_kind: u32,
    synth_icmp_kind: u32,
    avoid_variants: &[u8],
    arg_perm: u8,
) -> Result<BranchDispatcher<'ctx>> {
    let mut tf = TFunctionU32::random(rng);
    if !avoid_variants.is_empty() {
        for _ in 0..16 {
            if !avoid_variants.contains(&tf.variant) {
                break;
            }
            tf = TFunctionU32::random(rng);
        }
    }
    let key_mix: u32 = rng.random::<u32>() | 1;
    let ptr_ty = context.ptr_type(AddressSpace::default());
    let i32_ty = context.i32_type();
    let (param_tys, tbl_idx, sel_idx, unmask_idx, n_idx, decoy_idx) = match arg_perm % 4 {
        0 => (
            [
                ptr_ty.into(),
                i32_ty.into(),
                i32_ty.into(),
                i32_ty.into(),
                i32_ty.into(),
            ],
            0u32,
            1u32,
            2u32,
            3u32,
            4u32,
        ),
        1 => (
            [
                i32_ty.into(),
                ptr_ty.into(),
                i32_ty.into(),
                i32_ty.into(),
                i32_ty.into(),
            ],
            1u32,
            0u32,
            3u32,
            2u32,
            4u32,
        ),
        2 => (
            [
                i32_ty.into(),
                i32_ty.into(),
                ptr_ty.into(),
                i32_ty.into(),
                i32_ty.into(),
            ],
            2u32,
            3u32,
            0u32,
            4u32,
            1u32,
        ),
        _ => (
            [
                i32_ty.into(),
                i32_ty.into(),
                i32_ty.into(),
                i32_ty.into(),
                ptr_ty.into(),
            ],
            4u32,
            2u32,
            1u32,
            0u32,
            3u32,
        ),
    };
    let fn_ty = ptr_ty.fn_type(&param_tys, false);
    let suffix: u32 = rng.random();
    let name = format!("__lyra_ib_disp_{suffix:08x}");
    let func = module.add_function(&name, fn_ty, Some(Linkage::Internal));
    func.set_call_conventions(llvm_sys::LLVMCallConv::LLVMFastCallConv as u32);
    for attr in ["noinline", "nounwind", "willreturn"] {
        let kind = Attribute::get_named_enum_kind_id(attr);
        func.add_attribute(
            AttributeLoc::Function,
            context.create_enum_attribute(kind, 0),
        );
    }
    func.add_attribute(
        AttributeLoc::Function,
        context.create_string_attribute("lyra.runtime", ""),
    );
    let ro_kind = Attribute::get_named_enum_kind_id("readonly");
    func.add_attribute(
        AttributeLoc::Param(tbl_idx),
        context.create_enum_attribute(ro_kind, 0),
    );

    let entry = context.append_basic_block(func, "ib_disp_entry");
    let b = context.create_builder();
    b.position_at_end(entry);
    let tbl_ptr = func
        .get_nth_param(tbl_idx)
        .context("missing dispatcher tbl param")?
        .into_pointer_value();
    let sel_v = func
        .get_nth_param(sel_idx)
        .context("missing dispatcher sel param")?
        .into_int_value();
    let unmask_v = func
        .get_nth_param(unmask_idx)
        .context("missing dispatcher unmask param")?
        .into_int_value();
    let n_blocks_v = func
        .get_nth_param(n_idx)
        .context("missing dispatcher n_blocks param")?
        .into_int_value();
    let decoy_idx_v = func
        .get_nth_param(decoy_idx)
        .context("missing dispatcher decoy_idx param")?
        .into_int_value();

    let ib_md = context.metadata_node(&[]);
    let mark = |val: IntValue<'ctx>| {
        if let Some(inst) = val.as_instruction() {
            let _ = inst.set_metadata(ib_md, ib_kind);
        }
    };
    let enc0 = b
        .build_xor(sel_v, unmask_v, "ib_enc0")
        .map_err(|e| anyhow::anyhow!("build_xor: {e:?}"))?;
    mark(enc0);
    let enc = b
        .build_xor(enc0, i32_ty.const_int(u64::from(key_mix), false), "ib_enc")
        .map_err(|e| anyhow::anyhow!("build_xor key_mix: {e:?}"))?;
    mark(enc);
    let mut dec = Decoder::new(context, ib_kind, c"ib_opaque", "ib_idx");
    let decoded = dec.emit_tfunc_u32_decode_at(&b, enc, tf)?;
    let is_oob = b
        .build_int_compare(IntPredicate::UGE, decoded, n_blocks_v, "ib_oob")
        .map_err(|e| anyhow::anyhow!("build_int_compare: {e:?}"))?;
    mark(is_oob);
    if let Some(inst) = is_oob.as_instruction() {
        let _ = inst.set_metadata(ib_md, synth_icmp_kind);
    }
    let safe_idx = b
        .build_select(is_oob, decoy_idx_v, decoded, "ib_safe")
        .map_err(|e| anyhow::anyhow!("build_select: {e:?}"))?
        .into_int_value();
    mark(safe_idx);
    let gep = unsafe { b.build_in_bounds_gep(ptr_ty, tbl_ptr, &[safe_idx], "ib_gep") }
        .map_err(|e| anyhow::anyhow!("build_in_bounds_gep: {e:?}"))?;
    let addr = b
        .build_load(ptr_ty, gep, "ib_addr")
        .map_err(|e| anyhow::anyhow!("build_load: {e:?}"))?;
    b.build_return(Some(&addr))
        .map_err(|e| anyhow::anyhow!("build_return: {e:?}"))?;
    Ok(BranchDispatcher {
        func,
        tf,
        arg_perm: arg_perm % 4,
        key_mix,
    })
}

#[cfg(test)]
fn transform_function<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    function: &FunctionValue<'ctx>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
) -> Result<Option<Stats>> {
    let mut local_pool = Vec::new();
    transform_function_with_pool(
        context,
        module,
        function,
        rng,
        counts,
        Some(&mut local_pool),
    )
}

fn transform_function_with_pool<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    function: &FunctionValue<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
    mut disp_pool: Option<&mut Vec<BranchDispatcher<'ctx>>>,
) -> Result<Option<Stats>> {
    // This is the unchanged legacy `br` path. The switch path runs afterward
    // with its own tables and seed stream.
    let mut uncond_brs: Vec<(BasicBlock<'ctx>, InstructionValue<'ctx>, BasicBlock<'ctx>)> =
        Vec::new();
    let mut cond_brs: Vec<(
        BasicBlock<'ctx>,
        InstructionValue<'ctx>,
        IntValue<'ctx>,
        BasicBlock<'ctx>,
        BasicBlock<'ctx>,
    )> = Vec::new();

    // For Windows MSVC EH functions, restrict both rewritten terminators and
    // indexable targets to entry-only-colored non-EHPad blocks so WinEHPrepare
    // never sees cross-funclet indirectbr/blockaddress edges. For Itanium EH,
    // `win_entry_blocks` is `None` and only EH pads are excluded as targets.
    let win_entry_blocks = windows_eh_entry_blocks(function);

    for bb in function.get_basic_blocks() {
        let Some(term) = bb.get_terminator() else {
            continue;
        };
        if !is_direct_branch(&term) {
            continue;
        }
        if let Some(counts) = counts.as_deref_mut() {
            counts.considered += 1;
        }
        if let Some(allowed) = &win_entry_blocks {
            if !allowed.contains(&bb_key(bb)) {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.skip("eh_funclet", 1);
                }
                continue;
            }
        }
        let num = term.get_num_operands();
        match num {
            1 => {
                // unconditional: 1 operand = destination BasicBlock
                let Some(Operand::Block(dest)) = term.get_operand(0) else {
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.skip("unsupported_branch_shape", 1);
                    }
                    continue;
                };
                if is_eh_pad(dest)
                    || win_entry_blocks
                        .as_ref()
                        .is_some_and(|allowed| !allowed.contains(&bb_key(dest)))
                {
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.skip("destination_not_indexable", 1);
                    }
                    continue;
                }
                uncond_brs.push((bb, term, dest));
            }
            3 => {
                // conditional: LLVM 23 stores operands as [cond, true_dest, false_dest]
                let Some(Operand::Value(BasicValueEnum::IntValue(cond_iv))) = term.get_operand(0)
                else {
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.skip("unsupported_branch_shape", 1);
                    }
                    continue;
                };
                let Some(Operand::Block(true_dest)) = term.get_operand(1) else {
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.skip("unsupported_branch_shape", 1);
                    }
                    continue;
                };
                let Some(Operand::Block(false_dest)) = term.get_operand(2) else {
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.skip("unsupported_branch_shape", 1);
                    }
                    continue;
                };
                if is_eh_pad(true_dest)
                    || is_eh_pad(false_dest)
                    || win_entry_blocks.as_ref().is_some_and(|allowed| {
                        !allowed.contains(&bb_key(true_dest))
                            || !allowed.contains(&bb_key(false_dest))
                    })
                {
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.skip("destination_not_indexable", 1);
                    }
                    continue;
                }
                cond_brs.push((bb, term, cond_iv, true_dest, false_dest));
            }
            _ => {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.skip("unsupported_branch_shape", 1);
                }
            }
        }
    }

    if uncond_brs.is_empty() && cond_brs.is_empty() {
        return Ok(None);
    }

    // Collect only non-entry, non-EHPad blocks actually targeted by at least
    // one rewritten `br` terminator (and entry-color-only blocks for Windows
    // MSVC EH). Excluding unreferenced `invoke`/`switch`/cold blocks compacts
    // `@lyra_ib_tbl.<fn>` in `.data.rel.ro` and reduces PIE startup relocations
    // without changing branch coverage.
    let mut referenced_targets: std::collections::HashSet<usize> =
        std::collections::HashSet::with_capacity(uncond_brs.len() + cond_brs.len() * 2);
    for (_, _, dest) in &uncond_brs {
        referenced_targets.insert(bb_key(*dest));
    }
    for (_, _, _, true_dest, false_dest) in &cond_brs {
        referenced_targets.insert(bb_key(*true_dest));
        referenced_targets.insert(bb_key(*false_dest));
    }
    let entry = function.get_first_basic_block();
    let mut indexable: Vec<BasicBlock<'ctx>> = function
        .get_basic_blocks()
        .into_iter()
        .filter(|b| {
            Some(*b) != entry
                && !is_eh_pad(*b)
                && referenced_targets.contains(&bb_key(*b))
                && win_entry_blocks
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(&bb_key(*b)))
        })
        .collect();
    if indexable.is_empty() {
        if let Some(counts) = counts.as_deref_mut() {
            counts.skip("no_indexable_blocks", uncond_brs.len() + cond_brs.len());
        }
        return Ok(None);
    }

    let exclusions = Exclusions::new();
    let can_barrier = integer_decoder::supported_target(module)
        && exclusions.reason_allowing_eh(*function).is_none();

    let ib_kind = context.get_kind_id(MARKER);
    let decoy_bb = if can_barrier && (!uncond_brs.is_empty() || !cond_brs.is_empty()) {
        let bb = context.append_basic_block(*function, "ib_decoy");
        let trap_builder = context.create_builder();
        trap_builder.position_at_end(bb);
        if !emit_silent_decoy_return(context, &trap_builder, *function, ib_kind, rng)? {
            let trap_fn = get_or_declare_trap(context, module);
            trap_builder
                .build_call(trap_fn, &[], "")
                .map_err(|e| anyhow::anyhow!("build_call trap: {e:?}"))?;
            trap_builder
                .build_unreachable()
                .map_err(|e| anyhow::anyhow!("build_unreachable: {e:?}"))?;
        }
        indexable.push(bb);
        Some(bb)
    } else {
        None
    };

    indexable.shuffle(rng);

    let mut idx_of: HashMap<usize, u32> = HashMap::new();
    for (i, b) in indexable.iter().enumerate() {
        // `BasicBlock`'s PartialEq uses the raw pointer; we key by that.
        idx_of.insert(bb_key(*b), i as u32);
    }
    if let Some(counts) = counts.as_deref_mut() {
        for (_, _, dest) in &uncond_brs {
            if idx_of.contains_key(&bb_key(*dest)) {
                counts.eligible += 1;
            } else {
                counts.skip("destination_not_indexable", 1);
            }
        }
        for (_, _, _, true_dest, false_dest) in &cond_brs {
            if idx_of.contains_key(&bb_key(*true_dest)) && idx_of.contains_key(&bb_key(*false_dest))
            {
                counts.eligible += 1;
            } else {
                counts.skip("destination_not_indexable", 1);
            }
        }
    }

    // Build the block-address table. `BasicBlock::get_address` is `unsafe`
    // because taking the address of the entry block is UB; we've filtered.
    let ptr_ty = context.ptr_type(AddressSpace::default());
    let i32_ty = context.i32_type();
    let table_ty = ptr_ty.array_type(indexable.len() as u32);

    let addrs: Vec<PointerValue<'ctx>> = indexable
        .iter()
        .map(|b| unsafe { b.get_address() })
        .collect::<Option<Vec<_>>>()
        .context("BasicBlock::get_address returned None (unexpected for non-entry block)")?;
    let addr_vals: Vec<BasicValueEnum<'ctx>> = addrs
        .iter()
        .copied()
        .map(BasicValueEnum::PointerValue)
        .collect();
    let table_init = const_array_of_pointers(&ptr_ty, &addr_vals);

    // Generate a stable, unique table name per function.
    let fn_name = function.get_name().to_str().unwrap_or("fn");
    let table_name = sanitize_global_name(&format!("lyra_ib_tbl.{}", fn_name));

    let table_gv = module.add_global(table_ty, None, &table_name);
    table_gv.set_linkage(Linkage::Private);
    table_gv.set_initializer(&table_init);
    table_gv.set_constant(true);

    let ib_kind = context.get_kind_id(MARKER);
    let synth_icmp_kind = context.get_kind_id("lyra.synthetic_icmp");
    let ib_md = context.metadata_node(&[]);
    let mark_ib = |val: IntValue<'ctx>| {
        if let Some(inst) = val.as_instruction() {
            let _ = inst.set_metadata(ib_md, ib_kind);
        }
    };
    let mut decoder = can_barrier.then(|| Decoder::new(context, ib_kind, c"ib_opaque", "ib_idx"));

    // Fallback per-function volatile key global when register barriers are
    // unavailable (unsupported target triple or excluded function attributes).
    let fallback_key = if !can_barrier && !uncond_brs.is_empty() {
        let key: u32 = rng.random();
        let key_name = sanitize_global_name(&format!("lyra_ib_key.{}", fn_name));
        let key_gv = module.add_global(i32_ty, None, &key_name);
        key_gv.set_linkage(Linkage::Private);
        key_gv.set_initializer(&i32_ty.const_int(key as u64, false));
        Some((key, key_gv))
    } else {
        None
    };

    let builder = context.create_builder();

    let mut stats = Stats::default();
    let n_blocks = indexable.len() as u32;

    // Collect hot-loop blocks once so cold conditional AND unconditional
    // branches (including flattened CFF transitions) can route through the
    // polymorphic CFI/unwind-safe `@__lyra_ib_disp_*` pool while hot loops
    // and hot-loop entries stay inline with zero call/ret overhead.
    let hot_loop_blocks = if can_barrier && (!uncond_brs.is_empty() || !cond_brs.is_empty()) {
        crate::obfuscator::advanced_mba::collect_hot_loop_blocks(function)
    } else {
        std::collections::HashSet::new()
    };
    let fn_allows_dispatcher = disp_pool.is_some()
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
    let is_flattened_fn = function
        .get_string_attribute(AttributeLoc::Function, "lyra.flatten")
        .is_some();
    let mut disp_cursor = 0usize;
    let mut dispatched_uncond = 0usize;

    // Rewrite unconditional branches. Plain non-flattened unconditional
    // branches keep compact 2-op XOR decoding; cold flattened CFF transitions
    // route through the polymorphic 4-variant CFI/unwind-safe dispatcher pool.
    for (parent_bb, old_term, dest) in uncond_brs {
        let Some(&idx) = idx_of.get(&bb_key(dest)) else {
            continue;
        };

        delete_instruction(old_term);

        builder.position_at_end(parent_bb);

        let use_uncond_disp = is_flattened_fn
            && fn_allows_dispatcher
            && can_barrier
            && decoy_bb.is_some()
            && dispatched_uncond < MAX_DISPATCHED_UNCOND_PER_FN
            && !hot_loop_blocks.contains(&bb_key(parent_bb))
            && !hot_loop_blocks.contains(&bb_key(dest));

        if let (true, Some(dec), Some(decoy), Some(pool)) = (
            use_uncond_disp,
            decoder.as_mut(),
            decoy_bb,
            disp_pool.as_deref_mut(),
        ) {
            let disp = pick_or_create_dispatcher(
                context,
                module,
                pool,
                &mut disp_cursor,
                rng,
                ib_kind,
                synth_icmp_kind,
            )?;
            let decoy_idx = idx_of[&bb_key(decoy)];
            let salt = rng.random::<u32>() | 1;
            let raw = disp.tf.encode(idx) ^ disp.key_mix;
            let sel = i32_ty.const_int(u64::from(raw ^ salt), false);
            let unmask = dec.emit_barrier_at(&builder, i32_ty.const_int(u64::from(salt), false))?;
            let addr = disp.build_call(
                &builder,
                table_gv.as_pointer_value(),
                sel,
                unmask,
                i32_ty.const_int(u64::from(n_blocks), false),
                i32_ty.const_int(u64::from(decoy_idx), false),
                "ib_addr",
            )?;
            builder
                .build_indirect_branch(addr, &[dest, decoy])
                .map_err(|e| anyhow::anyhow!("build_indirect_branch: {e:?}"))?;
            stats.dispatched += 1;
            dispatched_uncond += 1;
        } else if let (Some(dec), Some(decoy)) = (decoder.as_mut(), decoy_bb) {
            let mut key: u32 = rng.random();
            if key == 0 {
                key = 0x9e37_79b9;
            }
            let encoded = i32_ty.const_int(u64::from(idx ^ key), false);
            let idx_val = dec.emit_xor_u32_decode_at(&builder, encoded, key)?;
            let gep = build_table_gep(&builder, table_ty, table_gv.as_pointer_value(), idx_val)?;
            let addr = builder
                .build_load(ptr_ty, gep, "ib_addr")
                .map_err(|e| anyhow::anyhow!("build_load: {e:?}"))?;
            builder
                .build_indirect_branch(addr, &[dest, decoy])
                .map_err(|e| anyhow::anyhow!("build_indirect_branch: {e:?}"))?;
        } else {
            let (key, key_gv) = fallback_key.context("missing fallback indirect-branch key")?;
            let key_load = builder
                .build_load(i32_ty, key_gv.as_pointer_value(), "ib_key")
                .map_err(|e| anyhow::anyhow!("build_load key: {e:?}"))?;
            unsafe {
                llvm_sys::core::LLVMSetVolatile(key_load.as_value_ref(), 1);
            }
            let key_const = i32_ty.const_int(key as u64, false);
            let cond = builder
                .build_int_compare(
                    IntPredicate::EQ,
                    key_load.into_int_value(),
                    key_const,
                    "ib_cond",
                )
                .map_err(|e| anyhow::anyhow!("build_int_compare: {e:?}"))?;
            if let Some(cond_inst) = cond.as_instruction() {
                let kind = context.get_kind_id("lyra.synthetic_icmp");
                let _ = cond_inst.set_metadata(context.metadata_node(&[]), kind);
            }

            let offset = (rng.random::<u32>() % 200).wrapping_add(1);
            let decoy_idx = if n_blocks > 1 {
                let mut d = rng.random::<u32>() % n_blocks;
                if d == idx {
                    d = (d + 1) % n_blocks;
                }
                d
            } else {
                idx.wrapping_add(1)
            };

            let real_biased = i32_ty.const_int(idx.wrapping_sub(offset) as u64, false);
            let decoy_biased = i32_ty.const_int(decoy_idx.wrapping_sub(offset) as u64, false);
            let offset_val = i32_ty.const_int(offset as u64, false);
            let selected = builder
                .build_select(cond, real_biased, decoy_biased, "ib_sel")
                .map_err(|e| anyhow::anyhow!("build_select: {e:?}"))?
                .into_int_value();
            mark_ib(selected);
            let idx_val = builder
                .build_int_add(selected, offset_val, "ib_idx")
                .map_err(|e| anyhow::anyhow!("build_int_add: {e:?}"))?;
            mark_ib(idx_val);

            let gep = build_table_gep(&builder, table_ty, table_gv.as_pointer_value(), idx_val)?;
            let addr = builder
                .build_load(ptr_ty, gep, "ib_addr")
                .map_err(|e| anyhow::anyhow!("build_load: {e:?}"))?;
            builder
                .build_indirect_branch(addr, &[dest])
                .map_err(|e| anyhow::anyhow!("build_indirect_branch: {e:?}"))?;
        }
        stats.uncond += 1;
        if let Some(counts) = counts.as_deref_mut() {
            counts.transformed += 1;
        }
    }

    // Rewrite conditional branches.
    for (parent_bb, old_term, cond_iv, true_dest, false_dest) in cond_brs {
        let Some(&t_idx) = idx_of.get(&bb_key(true_dest)) else {
            continue;
        };
        let Some(&f_idx) = idx_of.get(&bb_key(false_dest)) else {
            continue;
        };

        delete_instruction(old_term);

        builder.position_at_end(parent_bb);
        let use_dispatcher = fn_allows_dispatcher
            && can_barrier
            && decoy_bb.is_some()
            && !hot_loop_blocks.contains(&bb_key(parent_bb));

        if let (true, Some(dec), Some(decoy), Some(pool)) = (
            use_dispatcher,
            decoder.as_mut(),
            decoy_bb,
            disp_pool.as_deref_mut(),
        ) {
            let disp = pick_or_create_dispatcher(
                context,
                module,
                pool,
                &mut disp_cursor,
                rng,
                ib_kind,
                synth_icmp_kind,
            )?;
            let tf = disp.tf;
            let decoy_idx = idx_of[&bb_key(decoy)];
            let t_raw = tf.encode(t_idx) ^ disp.key_mix;
            let f_raw = tf.encode(f_idx) ^ disp.key_mix;
            let (salt_t, salt_f) = loop {
                let st = rng.random::<u32>() | 1;
                let sf = rng.random::<u32>() | 1;
                if st == sf {
                    continue;
                }
                if tf.decode((t_raw ^ st ^ sf) ^ disp.key_mix) >= n_blocks
                    && tf.decode((f_raw ^ sf ^ st) ^ disp.key_mix) >= n_blocks
                {
                    break (st, sf);
                }
            };
            let t_enc = i32_ty.const_int(u64::from(t_raw ^ salt_t), false);
            let f_enc = i32_ty.const_int(u64::from(f_raw ^ salt_f), false);
            let selected = builder
                .build_select(cond_iv, t_enc, f_enc, "ib_sel")
                .map_err(|e| anyhow::anyhow!("build_select: {e:?}"))?
                .into_int_value();
            mark_ib(selected);

            let cond_ext = builder
                .build_int_z_extend(cond_iv, i32_ty, "ib_cext")
                .map_err(|e| anyhow::anyhow!("build_int_z_extend: {e:?}"))?;
            mark_ib(cond_ext);
            let salt_diff = i32_ty.const_int(u64::from(salt_t.wrapping_sub(salt_f)), false);
            let scaled = builder
                .build_int_mul(cond_ext, salt_diff, "ib_cscale")
                .map_err(|e| anyhow::anyhow!("build_int_mul: {e:?}"))?;
            mark_ib(scaled);
            let unmask_raw = builder
                .build_int_add(
                    scaled,
                    i32_ty.const_int(u64::from(salt_f), false),
                    "ib_cmask",
                )
                .map_err(|e| anyhow::anyhow!("build_int_add: {e:?}"))?;
            mark_ib(unmask_raw);
            let unmask = dec.emit_barrier_at(&builder, unmask_raw)?;

            let addr = disp.build_call(
                &builder,
                table_gv.as_pointer_value(),
                selected,
                unmask,
                i32_ty.const_int(u64::from(n_blocks), false),
                i32_ty.const_int(u64::from(decoy_idx), false),
                "ib_addr",
            )?;
            builder
                .build_indirect_branch(addr, &[true_dest, false_dest, decoy])
                .map_err(|e| anyhow::anyhow!("build_indirect_branch: {e:?}"))?;
            stats.cond += 1;
            stats.dispatched += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.transformed += 1;
            }
            continue;
        }

        let (idx_val, include_decoy) = if let (Some(dec), Some(decoy)) =
            (decoder.as_mut(), decoy_bb)
        {
            let decoy_idx = idx_of[&bb_key(decoy)];
            let tf = TFunctionU32::random(rng);
            let t_raw = tf.encode(t_idx);
            let f_raw = tf.encode(f_idx);
            // Pick distinct nonzero salts so flipping either the `select`
            // (`ib_sel`) or the arithmetic unmask path produces a guaranteed
            // out-of-bounds decoded index that traps via `ib_decoy`.
            let (salt_t, salt_f) = loop {
                let st = rng.random::<u32>() | 1;
                let sf = rng.random::<u32>() | 1;
                if st == sf {
                    continue;
                }
                if tf.decode(t_raw ^ st ^ sf) >= n_blocks && tf.decode(f_raw ^ sf ^ st) >= n_blocks
                {
                    break (st, sf);
                }
            };
            let t_enc = i32_ty.const_int(u64::from(t_raw ^ salt_t), false);
            let f_enc = i32_ty.const_int(u64::from(f_raw ^ salt_f), false);
            let selected = builder
                .build_select(cond_iv, t_enc, f_enc, "ib_sel")
                .map_err(|e| anyhow::anyhow!("build_select: {e:?}"))?
                .into_int_value();
            mark_ib(selected);

            // Independent arithmetic condition unmask across a register barrier
            // so LLVM cannot CSE/merge it with `ib_sel`.
            let cond_ext = builder
                .build_int_z_extend(cond_iv, i32_ty, "ib_cext")
                .map_err(|e| anyhow::anyhow!("build_int_z_extend: {e:?}"))?;
            mark_ib(cond_ext);
            let salt_diff = i32_ty.const_int(u64::from(salt_t.wrapping_sub(salt_f)), false);
            let scaled = builder
                .build_int_mul(cond_ext, salt_diff, "ib_cscale")
                .map_err(|e| anyhow::anyhow!("build_int_mul: {e:?}"))?;
            mark_ib(scaled);
            let unmask_raw = builder
                .build_int_add(
                    scaled,
                    i32_ty.const_int(u64::from(salt_f), false),
                    "ib_cmask",
                )
                .map_err(|e| anyhow::anyhow!("build_int_add: {e:?}"))?;
            mark_ib(unmask_raw);
            let unmask = dec.emit_barrier_at(&builder, unmask_raw)?;
            let encoded = builder
                .build_xor(selected, unmask, "ib_enc")
                .map_err(|e| anyhow::anyhow!("build_xor: {e:?}"))?;
            mark_ib(encoded);

            let decoded = dec.emit_tfunc_u32_decode_at(&builder, encoded, tf)?;
            let is_oob = builder
                .build_int_compare(
                    IntPredicate::UGE,
                    decoded,
                    i32_ty.const_int(u64::from(n_blocks), false),
                    "ib_oob",
                )
                .map_err(|e| anyhow::anyhow!("build_int_compare: {e:?}"))?;
            mark_ib(is_oob);
            if let Some(inst) = is_oob.as_instruction() {
                let _ = inst.set_metadata(ib_md, synth_icmp_kind);
            }
            let safe_idx = builder
                .build_select(
                    is_oob,
                    i32_ty.const_int(u64::from(decoy_idx), false),
                    decoded,
                    "ib_safe",
                )
                .map_err(|e| anyhow::anyhow!("build_select: {e:?}"))?
                .into_int_value();
            mark_ib(safe_idx);
            (safe_idx, true)
        } else {
            let offset = (rng.random::<u32>() % 200).wrapping_add(1);
            let t_biased = i32_ty.const_int(t_idx.wrapping_sub(offset) as u64, false);
            let f_biased = i32_ty.const_int(f_idx.wrapping_sub(offset) as u64, false);
            let offset_val = i32_ty.const_int(offset as u64, false);
            let selected = builder
                .build_select(cond_iv, t_biased, f_biased, "ib_sel")
                .map_err(|e| anyhow::anyhow!("build_select: {e:?}"))?
                .into_int_value();
            mark_ib(selected);
            let idx = builder
                .build_int_add(selected, offset_val, "ib_idx")
                .map_err(|e| anyhow::anyhow!("build_int_add: {e:?}"))?;
            mark_ib(idx);
            (idx, false)
        };

        let gep = build_table_gep(&builder, table_ty, table_gv.as_pointer_value(), idx_val)?;
        let addr = builder
            .build_load(ptr_ty, gep, "ib_addr")
            .map_err(|e| anyhow::anyhow!("build_load: {e:?}"))?;
        if let (true, Some(decoy)) = (include_decoy, decoy_bb) {
            builder
                .build_indirect_branch(addr, &[true_dest, false_dest, decoy])
                .map_err(|e| anyhow::anyhow!("build_indirect_branch: {e:?}"))?;
        } else {
            builder
                .build_indirect_branch(addr, &[true_dest, false_dest])
                .map_err(|e| anyhow::anyhow!("build_indirect_branch: {e:?}"))?;
        }
        stats.cond += 1;
        if let Some(counts) = counts.as_deref_mut() {
            counts.transformed += 1;
        }
    }

    if stats.uncond + stats.cond > 0 {
        drop_gep_nuw_flags(function);
    }
    Ok(Some(stats))
}

/// Returns whether `ret_ty` is safe for silent data-bound decoy perturbation
/// (`void`, `i1..=i128`, `f32`, `f64`, or flat scalar-only struct/array <= 8
/// elements). Pointer and non-scalar returns stay fail-closed via `@llvm.trap()`.
fn is_silent_decoy_ret_type(ret_ty: Option<inkwell::types::BasicTypeEnum<'_>>) -> bool {
    use inkwell::types::{AsTypeRef, BasicTypeEnum};
    let is_scalar = |t: BasicTypeEnum<'_>| match t {
        BasicTypeEnum::IntType(it) => (1..=128).contains(&it.get_bit_width()),
        BasicTypeEnum::FloatType(ft) => {
            let k = unsafe { llvm_sys::core::LLVMGetTypeKind(ft.as_type_ref()) };
            matches!(
                k,
                llvm_sys::LLVMTypeKind::LLVMFloatTypeKind
                    | llvm_sys::LLVMTypeKind::LLVMDoubleTypeKind
            )
        }
        _ => false,
    };
    match ret_ty {
        None => true,
        Some(t) if is_scalar(t) => true,
        Some(BasicTypeEnum::StructType(st)) => {
            !st.is_opaque()
                && st.count_fields() > 0
                && st.count_fields() <= 8
                && st.get_field_types().into_iter().all(is_scalar)
        }
        Some(BasicTypeEnum::ArrayType(at)) => {
            at.len() > 0 && at.len() <= 8 && is_scalar(at.get_element_type())
        }
        _ => false,
    }
}

/// Tier 96: Emits a silent, data-bound corrupted return in `ib_decoy` for
/// scalar/void/flat-aggregate return functions (eliminating `@llvm.trap()`
/// crash-oracle landmarks on non-VM indirect-branched functions). Returns
/// `Ok(false)` for pointer/non-scalar returns so the caller emits `@llvm.trap()`.
fn emit_silent_decoy_return<'ctx>(
    context: &'ctx Context,
    builder: &inkwell::builder::Builder<'ctx>,
    function: FunctionValue<'ctx>,
    ib_kind: u32,
    rng: &mut impl RngExt,
) -> Result<bool> {
    use inkwell::types::{AsTypeRef, BasicTypeEnum};
    let ret_ty = function.get_type().get_return_type();
    if !is_silent_decoy_ret_type(ret_ty) {
        return Ok(false);
    }
    let Some(rty) = ret_ty else {
        builder
            .build_return(None)
            .map_err(|e| anyhow::anyhow!("build_return void: {e:?}"))?;
        return Ok(true);
    };
    let i32_ty = context.i32_type();
    let i64_ty = context.i64_type();
    let ib_md = context.metadata_node(&[]);
    let mark = |val: IntValue<'ctx>| {
        if let Some(inst) = val.as_instruction() {
            let _ = inst.set_metadata(ib_md, ib_kind);
        }
    };
    let salt: u32 = rng.random::<u32>() | 1;
    let noundef_attr = Attribute::get_named_enum_kind_id("noundef");
    let mut seed_val = i32_ty.const_int(u64::from(salt), false);
    for (idx, p) in function.get_param_iter().enumerate() {
        if let inkwell::values::BasicValueEnum::IntValue(iv) = p {
            let bw = iv.get_type().get_bit_width();
            if (8..=64).contains(&bw)
                && function
                    .get_enum_attribute(AttributeLoc::Param(idx as u32), noundef_attr)
                    .is_some()
            {
                let p32 = if bw == 32 {
                    iv
                } else if bw < 32 {
                    let z = builder
                        .build_int_z_extend(iv, i32_ty, "ib_dc_z")
                        .map_err(|e| anyhow::anyhow!("zext: {e:?}"))?;
                    mark(z);
                    z
                } else {
                    let t = builder
                        .build_int_truncate(iv, i32_ty, "ib_dc_t")
                        .map_err(|e| anyhow::anyhow!("trunc: {e:?}"))?;
                    mark(t);
                    t
                };
                let x = builder
                    .build_xor(p32, seed_val, "ib_dc_x")
                    .map_err(|e| anyhow::anyhow!("xor: {e:?}"))?;
                mark(x);
                seed_val = x;
                break;
            }
        }
    }
    let mut dec = Decoder::new(context, ib_kind, c"ib_dc_bar", "ib_dc_n");
    let noise32 = dec.emit_barrier_at(builder, seed_val)?;

    let build_scalar = |ty: BasicTypeEnum<'ctx>,
                        step_salt: u32|
     -> Result<inkwell::values::BasicValueEnum<'ctx>> {
        let base32 = if step_salt == 0 {
            noise32
        } else {
            let x = builder
                .build_xor(
                    noise32,
                    i32_ty.const_int(u64::from(step_salt), false),
                    "ib_dc_e",
                )
                .map_err(|e| anyhow::anyhow!("xor: {e:?}"))?;
            mark(x);
            x
        };
        match ty {
            BasicTypeEnum::IntType(it) => {
                let w = it.get_bit_width();
                let v = if w == 32 {
                    base32
                } else if w < 32 {
                    let t = builder
                        .build_int_truncate(base32, it, "ib_dc_tr")
                        .map_err(|e| anyhow::anyhow!("trunc: {e:?}"))?;
                    mark(t);
                    t
                } else {
                    let z = builder
                        .build_int_z_extend(base32, it, "ib_dc_ze")
                        .map_err(|e| anyhow::anyhow!("zext: {e:?}"))?;
                    mark(z);
                    let mut acc = z;
                    let mut shift = 32u32;
                    while shift < w {
                        let sh = builder
                            .build_left_shift(z, it.const_int(u64::from(shift), false), "ib_dc_sh")
                            .map_err(|e| anyhow::anyhow!("shl: {e:?}"))?;
                        mark(sh);
                        acc = builder
                            .build_xor(acc, sh, "ib_dc_or")
                            .map_err(|e| anyhow::anyhow!("xor: {e:?}"))?;
                        mark(acc);
                        shift += 32;
                    }
                    acc
                };
                Ok(v.into())
            }
            BasicTypeEnum::FloatType(ft) => {
                let k = unsafe { llvm_sys::core::LLVMGetTypeKind(ft.as_type_ref()) };
                if k == llvm_sys::LLVMTypeKind::LLVMFloatTypeKind {
                    let m = builder
                        .build_and(base32, i32_ty.const_int(0x3FFF_FFFF, false), "ib_dc_fm")
                        .map_err(|e| anyhow::anyhow!("and: {e:?}"))?;
                    mark(m);
                    let b = builder
                        .build_or(m, i32_ty.const_int(0x3F80_0000, false), "ib_dc_fb")
                        .map_err(|e| anyhow::anyhow!("or: {e:?}"))?;
                    mark(b);
                    let f = builder
                        .build_bit_cast(b, ft, "ib_dc_f")
                        .map_err(|e| anyhow::anyhow!("bitcast: {e:?}"))?;
                    Ok(f)
                } else {
                    let z64 = builder
                        .build_int_z_extend(base32, i64_ty, "ib_dc_d64")
                        .map_err(|e| anyhow::anyhow!("zext: {e:?}"))?;
                    mark(z64);
                    let hi = builder
                        .build_left_shift(z64, i64_ty.const_int(32, false), "ib_dc_dhi")
                        .map_err(|e| anyhow::anyhow!("shl: {e:?}"))?;
                    mark(hi);
                    let raw = builder
                        .build_or(hi, z64, "ib_dc_dr")
                        .map_err(|e| anyhow::anyhow!("or: {e:?}"))?;
                    mark(raw);
                    let m = builder
                        .build_and(
                            raw,
                            i64_ty.const_int(0x3FFF_FFFF_FFFF_FFFF, false),
                            "ib_dc_dm",
                        )
                        .map_err(|e| anyhow::anyhow!("and: {e:?}"))?;
                    mark(m);
                    let b = builder
                        .build_or(
                            m,
                            i64_ty.const_int(0x3FF0_0000_0000_0000, false),
                            "ib_dc_db",
                        )
                        .map_err(|e| anyhow::anyhow!("or: {e:?}"))?;
                    mark(b);
                    let d = builder
                        .build_bit_cast(b, ft, "ib_dc_d")
                        .map_err(|e| anyhow::anyhow!("bitcast: {e:?}"))?;
                    Ok(d)
                }
            }
            _ => unreachable!("is_silent_decoy_ret_type filtered non-scalars"),
        }
    };

    let ret_val: inkwell::values::BasicValueEnum<'ctx> = match rty {
        BasicTypeEnum::StructType(st) => {
            let mut agg = st.get_poison();
            for (i, fty) in st.get_field_types().into_iter().enumerate() {
                let s = if i == 0 { 0 } else { rng.random::<u32>() | 1 };
                let el = build_scalar(fty, s)?;
                agg = builder
                    .build_insert_value(agg, el, i as u32, "ib_dc_ins")
                    .map_err(|e| anyhow::anyhow!("insertvalue: {e:?}"))?
                    .into_struct_value();
            }
            agg.into()
        }
        BasicTypeEnum::ArrayType(at) => {
            let mut agg = at.get_poison();
            let ety = at.get_element_type();
            for i in 0..at.len() {
                let s = if i == 0 { 0 } else { rng.random::<u32>() | 1 };
                let el = build_scalar(ety, s)?;
                agg = builder
                    .build_insert_value(agg, el, i, "ib_dc_ins")
                    .map_err(|e| anyhow::anyhow!("insertvalue: {e:?}"))?
                    .into_array_value();
            }
            agg.into()
        }
        other => build_scalar(other, 0)?,
    };
    builder
        .build_return(Some(&ret_val))
        .map_err(|e| anyhow::anyhow!("build_return: {e:?}"))?;
    Ok(true)
}

/// Get or declare `@llvm.trap()` for the unreachable decoy target of barriered
/// indirect branches on pointer/non-scalar return functions.
fn get_or_declare_trap<'ctx>(context: &'ctx Context, module: &Module<'ctx>) -> FunctionValue<'ctx> {
    if let Some(existing) = module.get_function("llvm.trap") {
        return existing;
    }
    let fn_ty = context.void_type().fn_type(&[], false);
    let func = module.add_function("llvm.trap", fn_ty, None);
    for attr in ["cold", "noreturn", "nounwind"] {
        let kind = Attribute::get_named_enum_kind_id(attr);
        func.add_attribute(
            AttributeLoc::Function,
            context.create_enum_attribute(kind, 0),
        );
    }
    func
}

/// Build `getelementptr inbounds [N x ptr], ptr %table, i32 0, i32 %idx`.
fn build_table_gep<'ctx>(
    builder: &inkwell::builder::Builder<'ctx>,
    table_ty: inkwell::types::ArrayType<'ctx>,
    table_ptr: PointerValue<'ctx>,
    idx: IntValue<'ctx>,
) -> Result<PointerValue<'ctx>> {
    let i32_ty = idx.get_type();
    let zero = i32_ty.const_zero();
    unsafe {
        builder
            .build_in_bounds_gep(table_ty, table_ptr, &[zero, idx], "ib_gep")
            .map_err(|e| anyhow::anyhow!("build_in_bounds_gep: {e:?}"))
    }
}

/// Remove `nuw` from every GEP in `function`, keeping `inbounds` and `nusw`.
///
/// Once this pass ends a block with `indirectbr`, LLVM 22 and earlier rebase
/// a GEP that shares its base onto a sibling GEP from that block, and keep
/// the flag on the result (`CodeGenPrepare::tryUnmergingGEPsAcrossIndirectBr`,
/// llvm/llvm-project#193487):
///
///   %next = getelementptr inbounds nuw i8, ptr %cur, i64 232
///   indirectbr ...
///   %p = getelementptr inbounds nuw i8, ptr %cur, i64 231
///     -> getelementptr inbounds nuw i8, ptr %next, i64 -1
///
/// `nuw` reads the offset as unsigned, so `%next + (2^64 - 1)` avoids
/// wrapping only when `%next` is null: the rebased GEP is poison for every
/// real slot and instruction selection folds the load to the absolute address
/// -1. Without `nuw` the rebase is exact. Upstream drops the flag on a
/// negative index from LLVM 23; this keeps every consumer LLVM correct.
fn drop_gep_nuw_flags(function: &FunctionValue<'_>) {
    for gep in function
        .get_basic_blocks()
        .into_iter()
        .flat_map(|block| block.get_instructions())
        .filter(|inst| inst.get_opcode() == InstructionOpcode::GetElementPtr)
    {
        unsafe {
            use llvm_sys::core::{LLVMGEPGetNoWrapFlags, LLVMGEPSetNoWrapFlags};
            use llvm_sys::LLVMGEPFlagNUW;
            let raw = gep.as_value_ref();
            LLVMGEPSetNoWrapFlags(raw, LLVMGEPGetNoWrapFlags(raw) & !LLVMGEPFlagNUW);
        }
    }
}

/// True when `bb` begins with an exception-handling pad (`landingpad`,
/// `catchpad`, `cleanuppad`, or `catchswitch`). EH pads cannot be targets of
/// `indirectbr` and must never appear in a `blockaddress` table.
pub(super) fn is_eh_pad(bb: BasicBlock<'_>) -> bool {
    for inst in bb.get_instructions() {
        let opc = inst.get_opcode();
        if opc == InstructionOpcode::Phi {
            continue;
        }
        return matches!(
            opc,
            InstructionOpcode::LandingPad
                | InstructionOpcode::CatchPad
                | InstructionOpcode::CleanupPad
                | InstructionOpcode::CatchSwitch
        );
    }
    false
}

/// A direct `br`, conditional or unconditional; LLVM 23 splits the opcode.
fn is_direct_branch(term: &InstructionValue<'_>) -> bool {
    matches!(
        term.get_opcode(),
        InstructionOpcode::UncondBr | InstructionOpcode::CondBr
    )
}

/// Produce a stable, key-usable integer for a `BasicBlock` identity.
/// `BasicBlock`'s `PartialEq` uses the raw pointer, so the pointer value
/// works as a HashMap key.
fn bb_key(b: BasicBlock<'_>) -> usize {
    b.as_mut_ptr() as usize
}

/// Delete an instruction from its parent block.
fn delete_instruction(inst: InstructionValue<'_>) {
    unsafe {
        use llvm_sys::core::LLVMInstructionEraseFromParent;
        LLVMInstructionEraseFromParent(inst.as_value_ref());
    }
}

/// Build a `constant [N x ptr]` from a slice of pointer-typed
/// `BasicValueEnum`s. Exists because inkwell's `ArrayValue::const_array`
/// is typed on the element type; we construct via the lower-level LLVM-C
/// API to avoid having to juggle IntValue/PointerValue variants through
/// a single typed constructor.
fn const_array_of_pointers<'ctx>(
    ptr_ty: &inkwell::types::PointerType<'ctx>,
    values: &[BasicValueEnum<'ctx>],
) -> inkwell::values::ArrayValue<'ctx> {
    let elts: Vec<PointerValue<'ctx>> = values
        .iter()
        .map(|v| match v {
            BasicValueEnum::PointerValue(p) => *p,
            _ => unreachable!("non-pointer element in indirect-branch table"),
        })
        .collect();
    ptr_ty.const_array(&elts)
}

/// LLVM global names can contain most ASCII but a few characters (spaces,
/// quotes, etc.) need to be escaped. Rust mangled names are usually
/// clean, but if the crate is weird we replace noisy bytes with `_`.
fn sanitize_global_name(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '$' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn indirect_branches_preserve_volatile_loops_recursion_and_tail_calls() {
        let ir = "
            define i64 @loop_volatile(i32 noundef %limit, ptr %state) {
            entry:
                %start = load volatile i32, ptr %state, align 4
                %empty = icmp eq i32 %limit, 0
                br i1 %empty, label %fast, label %setup
            fast:
                %initial = zext i32 %start to i64
                ret i64 %initial
            setup:
                br label %header
            header:
                %index = phi i32 [ 0, %setup ], [ %next_index, %latch ]
                %sum = phi i64 [ 0, %setup ], [ %next_sum, %latch ]
                %more = icmp ult i32 %index, %limit
                br i1 %more, label %body, label %done
            body:
                %value = load volatile i32, ptr %state, align 4
                %next_value = add i32 %value, 1
                store volatile i32 %next_value, ptr %state, align 4
                %wide = zext i32 %value to i64
                %bit = and i32 %value, 1
                %even = icmp eq i32 %bit, 0
                br i1 %even, label %add, label %xor
            add:
                %added = add i64 %sum, %wide
                br label %latch
            xor:
                %xored = xor i64 %sum, %wide
                br label %latch
            latch:
                %next_sum = phi i64 [ %added, %add ], [ %xored, %xor ]
                %next_index = add i32 %index, 1
                br label %header
            done:
                %final = load volatile i32, ptr %state, align 4
                %final_wide = zext i32 %final to i64
                %result = add i64 %sum, %final_wide
                ret i64 %result
            }
            define i64 @recursive_sum(i32 noundef %n) {
            entry:
                %base = icmp eq i32 %n, 0
                br i1 %base, label %done, label %recurse
            done:
                ret i64 0
            recurse:
                %smaller = sub i32 %n, 1
                %nested = call i64 @recursive_sum(i32 %smaller)
                br label %join
            join:
                %wide = zext i32 %n to i64
                %result = add i64 %nested, %wide
                ret i64 %result
            }
            define i32 @direct_entry(i32 noundef %n) {
            entry:
                br label %body
            body:
                %result = add i32 %n, 3
                br label %done
            done:
                ret i32 %result
            }
            define i32 @tail_target(i32 noundef %n) {
                %result = add i32 %n, 7
                ret i32 %result
            }
            define i32 @tail_entry(i32 noundef %n) {
            entry:
                %result = musttail call i32 @tail_target(i32 %n)
                ret i32 %result
            dead:
                br label %dead_exit
            dead_exit:
                ret i32 99
            }
        ";
        for seed in [0, 1, 42] {
            let context = Context::create();
            let mut bytes = ir.as_bytes().to_vec();
            bytes.push(0);
            let mut module = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    &bytes, "ib-test",
                ))
                .unwrap();
            module.verify().unwrap();
            let mut rng = StdRng::seed_from_u64(seed);
            let functions: Vec<_> = module.get_functions().collect();
            for function in functions {
                transform_function(&context, &mut module, &function, &mut rng, None).unwrap();
            }
            module.verify().unwrap();
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let loop_fn = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(u32, *mut u32) -> u64>("loop_volatile")
                    .unwrap()
            };
            for initial in [0u32, 1, 37, u32::MAX - 1, u32::MAX] {
                for limit in [0, 1, 2, 3, 31, 128] {
                    let mut state = initial;
                    // Repeated calls verify updates to caller-owned state too.
                    for _ in 0..3 {
                        let mut expected_state = state;
                        let mut sum = 0u64;
                        for _ in 0..limit {
                            sum = if expected_state & 1 == 0 {
                                sum.wrapping_add(u64::from(expected_state))
                            } else {
                                sum ^ u64::from(expected_state)
                            };
                            expected_state = expected_state.wrapping_add(1);
                        }
                        let actual = unsafe { loop_fn.call(limit, &mut state) };
                        assert_eq!(actual, sum.wrapping_add(u64::from(expected_state)));
                        assert_eq!(state, expected_state);
                    }
                }
            }
            let recursive = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(u32) -> u64>("recursive_sum")
                    .unwrap()
            };
            for n in [0, 1, 2, 7, 24] {
                assert_eq!(
                    unsafe { recursive.call(n) },
                    u64::from(n) * u64::from(n + 1) / 2
                );
            }
            let direct = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(u32) -> u32>("direct_entry")
                    .unwrap()
            };
            for n in [0u32, 1, u32::MAX - 2, u32::MAX] {
                assert_eq!(unsafe { direct.call(n) }, n.wrapping_add(3));
            }
            let tail = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(u32) -> u32>("tail_entry")
                    .unwrap()
            };
            for n in [0u32, 1, u32::MAX - 6, u32::MAX] {
                assert_eq!(unsafe { tail.call(n) }, n.wrapping_add(7));
            }
        }
    }

    /// A slot loop advances `%cur` by 232 and a successor block reads `%cur +
    /// 231`. Once this pass ends the loop header with an `indirectbr`, LLVM 22
    /// and earlier rebase the second GEP onto the first as `%next + -1`
    /// (`CodeGenPrepare::tryUnmergingGEPsAcrossIndirectBr`) and keep its `nuw`.
    /// `nuw` reads the offset as unsigned, so the rebased GEP is poison for
    /// every non-null base and the load is selected as one from the absolute
    /// address -1 (llvm/llvm-project#193487).
    #[test]
    fn indirect_branches_keep_rebased_nuw_gep_loads_register_relative() {
        use inkwell::targets::{
            CodeModel, FileType, InitializationConfig, RelocMode, Target, TargetTriple,
        };

        let ir = r#"
            @slot_key = global i32 42

            define i8 @slot_byte(ptr %slots) {
            entry:
                br label %header
            header:
                %cur = phi ptr [ %slots, %entry ], [ %next, %latch ]
                %next = getelementptr inbounds nuw i8, ptr %cur, i64 232
                %key = load volatile i32, ptr @slot_key
                %hit = icmp eq i32 %key, 42
                br i1 %hit, label %mid, label %latch
            latch:
                %done = icmp eq ptr %next, null
                br i1 %done, label %spin, label %header
            spin:
                br label %spin
            mid:
                br i1 %hit, label %found, label %latch
            found:
                %byte_ptr = getelementptr inbounds nuw i8, ptr %cur, i64 231
                %byte = load i8, ptr %byte_ptr
                ret i8 %byte
            }
        "#;
        fn transformed<'ctx>(context: &'ctx Context, ir: &str, seed: u64) -> Module<'ctx> {
            let mut bytes = ir.as_bytes().to_vec();
            bytes.push(0);
            let mut module = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    &bytes,
                    "ib-gep-test",
                ))
                .unwrap();
            let mut rng = StdRng::seed_from_u64(seed);
            let function = module.get_function("slot_byte").unwrap();
            transform_function(&context, &mut module, &function, &mut rng, None).unwrap();
            module.verify().unwrap();
            module
        }

        for seed in [0, 1, 42] {
            // Every memory operand of the x86-64 code needs a base register.
            let context = Context::create();
            let module = transformed(&context, ir, seed);
            Target::initialize_x86(&InitializationConfig::default());
            let triple = TargetTriple::create("x86_64-unknown-linux-gnu");
            let target = Target::from_triple(&triple).unwrap();
            let machine = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            module.set_triple(&triple);
            module.set_data_layout(&machine.get_target_data().get_data_layout());
            let assembly = machine
                .write_to_memory_buffer(&module, FileType::Assembly)
                .unwrap();
            let assembly = String::from_utf8(assembly.as_slice().to_vec()).unwrap();
            let absolute = absolute_memory_operands(&assembly);
            assert!(
                absolute.is_empty(),
                "seed {seed}: x86-64 code addresses memory absolutely: {absolute:#?}"
            );

            // Natively, the transformed function still answers slots[231].
            let context = Context::create();
            let module = transformed(&context, ir, seed);
            Target::initialize_native(&InitializationConfig::default()).unwrap();
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let slot_byte = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(*mut u8) -> u8>("slot_byte")
                    .unwrap()
            };
            let mut slots = [0u8; 232];
            slots[231] = 0x5a;
            assert_eq!(unsafe { slot_byte.call(slots.as_mut_ptr()) }, 0x5a);
        }
    }

    #[test]
    fn barriered_affine_indices_and_decoy_survive_native_jit() {
        let ir = "
            define i64 @barrier_loop(i32 noundef %limit, i64 noundef %seed) memory(none) {
            entry:
                br label %header
            header:
                %i = phi i32 [ 0, %entry ], [ %next_i, %latch ]
                %acc = phi i64 [ %seed, %entry ], [ %next_acc, %latch ]
                %more = icmp ult i32 %i, %limit
                br i1 %more, label %body, label %done
            body:
                %bit = and i32 %i, 1
                %even = icmp eq i32 %bit, 0
                br i1 %even, label %add, label %xor
            add:
                %z = zext i32 %i to i64
                %a = add i64 %acc, %z
                br label %latch
            xor:
                %z2 = zext i32 %i to i64
                %x = xor i64 %acc, %z2
                br label %latch
            latch:
                %next_acc = phi i64 [ %a, %add ], [ %x, %xor ]
                %next_i = add i32 %i, 1
                br label %header
            done:
                ret i64 %acc
            }
        ";
        for seed in [0u64, 1, 42] {
            let context = Context::create();
            let mut bytes = ir.as_bytes().to_vec();
            bytes.push(0);
            let mut module = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    &bytes,
                    "ib-barrier-test",
                ))
                .unwrap();
            crate::obfuscator::util::set_native_test_target(&module);
            module.verify().unwrap();
            let mut rng = StdRng::seed_from_u64(seed);
            let func = module.get_function("barrier_loop").unwrap();
            let stats = transform_function(&context, &mut module, &func, &mut rng, None)
                .unwrap()
                .unwrap();
            assert_eq!((stats.uncond, stats.cond), (4, 2));
            module.verify().unwrap();
            let text = module.print_to_string().to_string();
            assert!(
                text.contains("ib_opaque"),
                "missing register barrier: {text}"
            );
            assert!(text.contains("ib_decoy"), "missing decoy block: {text}");
            assert!(
                !text.contains("@llvm.trap"),
                "Tier 96 scalar ib_decoy must use silent return, not @llvm.trap: {text}"
            );
            assert!(
                text.contains("ib_dc_bar"),
                "missing silent decoy barrier: {text}"
            );
            assert!(
                !text.contains("lyra_ib_key"),
                "barrier path should not emit volatile key global: {text}"
            );
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let f = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(u32, u64) -> u64>("barrier_loop")
                    .unwrap()
            };
            for limit in [0u32, 1, 2, 7, 64] {
                for init in [0u64, 0x1234_5678_9abc_def0, u64::MAX] {
                    let mut expected = init;
                    for i in 0..limit {
                        if i & 1 == 0 {
                            expected = expected.wrapping_add(u64::from(i));
                        } else {
                            expected ^= u64::from(i);
                        }
                    }
                    assert_eq!(unsafe { f.call(limit, init) }, expected);
                }
            }
        }
    }

    /// Instructions of an assembly listing whose memory operand is a bare
    /// displacement: no base, index or `%rip`.
    fn absolute_memory_operands(assembly: &str) -> Vec<String> {
        fn displacement(operand: &str) -> bool {
            let unsigned = operand.strip_prefix('-').unwrap_or(operand);
            unsigned.parse::<u64>().is_ok()
                || unsigned
                    .strip_prefix("0x")
                    .is_some_and(|digits| u64::from_str_radix(digits, 16).is_ok())
        }
        assembly
            .lines()
            .filter_map(|line| line.strip_prefix('\t'))
            .filter(|line| !line.starts_with('.'))
            .filter_map(|line| line.split_once('\t'))
            .filter(|(mnemonic, _)| {
                !mnemonic.starts_with('j')
                    && !mnemonic.starts_with("call")
                    && !mnemonic.starts_with("movabs")
            })
            .flat_map(|(mnemonic, operands)| {
                operands
                    .split(',')
                    .map(move |operand| (mnemonic, operand.trim()))
            })
            .filter(|(_, operand)| {
                !operand.starts_with('$') && !operand.contains('(') && displacement(operand)
            })
            .map(|(mnemonic, operand)| format!("{mnemonic} {operand}"))
            .collect()
    }

    #[test]
    fn tier53_eh_aware_indirect_branch_and_switch_preserve_itanium_and_msvc_funclets() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let itanium_ir = r#"
            declare i32 @__gxx_personality_v0(...)
            define i32 @no_throw_helper(i32 %x) noinline {
                %r = add i32 %x, 5
                ret i32 %r
            }
            define i32 @itanium_eh_ib(i32 %x, i32 %sel) personality ptr @__gxx_personality_v0 {
            entry:
                %v = invoke i32 @no_throw_helper(i32 %x) to label %cont unwind label %lpad
            cont:
                switch i32 %sel, label %def [
                    i32 0, label %c0
                    i32 1, label %c1
                ]
            c0:
                %a = add i32 %v, 11
                br label %join
            c1:
                %b = xor i32 %v, 29
                br label %join
            def:
                %d = sub i32 %v, 3
                br label %join
            join:
                %out = phi i32 [ %a, %c0 ], [ %b, %c1 ], [ %d, %def ]
                ret i32 %out
            lpad:
                %lp = landingpad { ptr, i32 } cleanup
                br label %lpad_resume
            lpad_resume:
                resume { ptr, i32 } %lp
            }
        "#;
        let context = Context::create();
        let mut bytes = itanium_ir.as_bytes().to_vec();
        bytes.push(0);
        let mut module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "ib-eh-itanium",
            ))
            .unwrap();
        crate::obfuscator::util::set_native_test_target(&module);
        apply(&context, &mut module).unwrap();
        module.verify().unwrap();
        let ir_text = module.print_to_string().to_string();
        assert!(ir_text.contains("indirectbr"), "{ir_text}");
        assert!(ir_text.contains("lyra_ib_switch"), "{ir_text}");
        assert!(
            !ir_text.contains("blockaddress(@itanium_eh_ib, %lpad)"),
            "landingpad must never enter blockaddress table:\n{ir_text}"
        );
        let eng = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type FnTy = unsafe extern "C" fn(i32, i32) -> i32;
            let f = eng.get_function::<FnTy>("itanium_eh_ib").unwrap();
            assert_eq!(f.call(10, 0), 26);
            assert_eq!(f.call(10, 1), 15 ^ 29);
            assert_eq!(f.call(10, 9), 12);
        }

        // Windows MSVC EH: entry-color branches/switches rewrite while funclet
        // branches stay direct, and module lowers cleanly to COFF x86-64.
        let msvc_ir = r#"
            declare i32 @__CxxFrameHandler3(...)
            declare void @may_throw()
            declare void @dtor(i32) nounwind
            define i32 @msvc_eh_ib(i32 %x, i32 %sel) personality ptr @__CxxFrameHandler3 {
            entry:
                %c = icmp sgt i32 %x, 0
                br i1 %c, label %pos, label %neg
            pos:
                invoke void @may_throw() to label %after unwind label %cs
            neg:
                br label %after
            after:
                %v = phi i32 [ %x, %pos ], [ 7, %neg ]
                switch i32 %sel, label %sdef [
                    i32 0, label %s0
                    i32 1, label %s1
                ]
            s0:
                ret i32 %v
            s1:
                %r1 = add i32 %v, 19
                ret i32 %r1
            sdef:
                %rd = xor i32 %v, 3
                ret i32 %rd
            cs:
                %sw = catchswitch within none [label %cp] unwind to caller
            cp:
                %pad = catchpad within %sw [ptr null, i32 64, ptr null]
                %fc = icmp eq i32 %sel, 0
                br i1 %fc, label %cp_a, label %cp_b
            cp_a:
                call void @dtor(i32 1) [ "funclet"(token %pad) ]
                catchret from %pad to label %caught_exit
            cp_b:
                call void @dtor(i32 2) [ "funclet"(token %pad) ]
                catchret from %pad to label %caught_exit
            caught_exit:
                ret i32 -1
            }
        "#;
        crate::obfuscator::util::init_llvm_test_targets();
        let mut mbytes = msvc_ir.as_bytes().to_vec();
        mbytes.push(0);
        let mut mmod = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &mbytes,
                "ib-eh-msvc",
            ))
            .unwrap();
        let triple = TargetTriple::create("x86_64-pc-windows-msvc");
        let tm = Target::from_triple(&triple)
            .unwrap()
            .create_target_machine(
                &triple,
                "x86-64",
                "",
                OptimizationLevel::Aggressive,
                RelocMode::Default,
                CodeModel::Default,
            )
            .unwrap();
        mmod.set_triple(&triple);
        mmod.set_data_layout(&tm.get_target_data().get_data_layout());
        apply(&context, &mut mmod).unwrap();
        mmod.verify().unwrap();
        let mtext = mmod.print_to_string().to_string();
        assert!(mtext.contains("indirectbr"), "{mtext}");
        assert!(mtext.contains("lyra_ib_switch"), "{mtext}");
        assert!(!mtext.contains("blockaddress(@msvc_eh_ib, %cp"), "{mtext}");
        assert!(
            mtext.contains("br i1 %fc, label %cp_a, label %cp_b"),
            "funclet internal branch must remain direct:\n{mtext}"
        );
        assert!(
            tm.write_to_memory_buffer(&mmod, FileType::Object)
                .unwrap()
                .as_slice()
                .len()
                > 64
        );
    }

    #[test]
    fn target_only_table_compaction_and_compact_uncond_xor_decode_preserve_semantics() {
        let ir = r#"
            declare i32 @may_throw(i32)
            declare i32 @__gxx_personality_v0(...)

            define i32 @compact_tbl_fn(i32 noundef %x) personality ptr @__gxx_personality_v0 {
            entry:
              %v = invoke i32 @may_throw(i32 %x)
                      to label %invoke_only unwind label %lpad
            invoke_only:
              switch i32 %v, label %sw_def [
                i32 0, label %sw_a
                i32 1, label %sw_b
              ]
            sw_a:
              %a = add i32 %x, 10
              br label %join
            sw_b:
              %b = add i32 %x, 20
              br label %join
            sw_def:
              %d = add i32 %x, 30
              br label %join
            join:
              %res = phi i32 [ %a, %sw_a ], [ %b, %sw_b ], [ %d, %sw_def ]
              ret i32 %res
            lpad:
              %lp = landingpad { ptr, i32 } cleanup
              resume { ptr, i32 } %lp
            }
        "#;
        let context = Context::create();
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let mut module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "ib-compact",
            ))
            .unwrap();
        crate::obfuscator::util::set_native_test_target(&module);
        let func = module.get_function("compact_tbl_fn").unwrap();
        let mut rng = StdRng::seed_from_u64(42);
        let stats = transform_function(&context, &mut module, &func, &mut rng, None)
            .unwrap()
            .unwrap();
        assert_eq!((stats.uncond, stats.cond), (3, 0));
        module.verify().unwrap();
        let text = module.print_to_string().to_string();
        // Only `%join` (+ `ib_decoy`) belongs in `@lyra_ib_tbl.compact_tbl_fn`:
        // `%invoke_only`, `%sw_a`, `%sw_b`, `%sw_def`, and `%lpad` are never
        // targeted by any rewritten `br`.
        assert!(
            text.contains("@lyra_ib_tbl.compact_tbl_fn = private constant [2 x ptr]"),
            "{text}"
        );
        for excluded_bb in ["%invoke_only", "%sw_a", "%sw_b", "%sw_def", "%lpad"] {
            assert!(
                !text.contains(&format!("blockaddress(@compact_tbl_fn, {excluded_bb})")),
                "non-br target {excluded_bb} must not bloat lyra_ib_tbl:\n{text}"
            );
        }
        // Unconditional branches use compact 2-op barrier+XOR without `mul`.
        assert!(text.contains("ib_opaque"), "{text}");
        assert!(
            !text.contains("mul i32"),
            "uncond br should use 2-op xor decode:\n{text}"
        );
    }

    #[test]
    fn tier83_tfunction_conditional_indirect_branch_guards_and_lowers_all_targets() {
        let mut rng = StdRng::seed_from_u64(42);
        for _ in 0..8 {
            let tf = TFunctionU32::random(&mut rng);
            for slot in [0u32, 1, 2, 7, 15, 31, 63, 255, 0x1234_5678, u32::MAX] {
                let enc = tf.encode(slot);
                assert_eq!(tf.decode(enc), slot);
            }
        }
        let ir = r#"
            define i32 @cond_guard(i32 noundef %x, i32 noundef %y) {
            entry:
              %c = icmp sgt i32 %x, %y
              br i1 %c, label %hi, label %lo
            hi:
              %a = add i32 %x, 11
              br label %done
            lo:
              %b = sub i32 %y, 7
              br label %done
            done:
              %r = phi i32 [ %a, %hi ], [ %b, %lo ]
              ret i32 %r
            }
        "#;
        let context = Context::create();
        for seed in [0u64, 1, 42] {
            let mut bytes = ir.as_bytes().to_vec();
            bytes.push(0);
            let mut module = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    &bytes,
                    "t83-ib-cond",
                ))
                .unwrap();
            crate::obfuscator::util::set_native_test_target(&module);
            let func = module.get_function("cond_guard").unwrap();
            let stats = transform_function(
                &context,
                &mut module,
                &func,
                &mut StdRng::seed_from_u64(seed),
                None,
            )
            .unwrap()
            .unwrap();
            assert_eq!((stats.uncond, stats.cond), (2, 1));
            module.verify().unwrap();
            let text = module.print_to_string().to_string();
            assert!(text.contains("idx_sq"), "missing TFunction square:\n{text}");
            assert!(text.contains("idx_mix"), "missing TFunction OR:\n{text}");
            assert!(
                text.contains("ib_oob"),
                "missing anti-concolic OOB check:\n{text}"
            );
            assert!(
                text.contains("ib_safe"),
                "missing anti-concolic decoy select:\n{text}"
            );
            assert!(
                text.contains("ib_decoy"),
                "missing trap decoy block:\n{text}"
            );
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let f = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(i32, i32) -> i32>("cond_guard")
                    .unwrap()
            };
            for (x, y) in [(10, 3), (3, 10), (0, 0), (-5, -10), (i32::MIN, i32::MAX)] {
                let expected = if x > y {
                    x.wrapping_add(11)
                } else {
                    y.wrapping_sub(7)
                };
                assert_eq!(unsafe { f.call(x, y) }, expected);
            }
        }
        crate::obfuscator::util::init_llvm_test_targets();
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
            let mut bytes = ir.as_bytes().to_vec();
            bytes.push(0);
            let mut module = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    &bytes,
                    "t83-ib-obj",
                ))
                .unwrap();
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            module.set_triple(&triple);
            module.set_data_layout(&inkwell::targets::TargetData::create(dl).get_data_layout());
            let func = module.get_function("cond_guard").unwrap();
            transform_function(
                &context,
                &mut module,
                &func,
                &mut StdRng::seed_from_u64(42),
                None,
            )
            .unwrap()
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
    fn tier95_cfi_safe_ir_branch_dispatcher_routes_cold_branches_and_keeps_hot_loops_inline() {
        use inkwell::values::AnyValue;
        let ir = r#"
            define i32 @cold_multi(i32 noundef %a, i32 noundef %b) {
            entry:
              %c1 = icmp sgt i32 %a, %b
              br i1 %c1, label %t1, label %f1
            t1:
              %c2 = icmp slt i32 %a, 100
              br i1 %c2, label %t2, label %f2
            t2:
              %r1 = add i32 %a, %b
              ret i32 %r1
            f2:
              %r2 = sub i32 %a, %b
              ret i32 %r2
            f1:
              %r3 = xor i32 %a, %b
              ret i32 %r3
            }

            define i32 @hot_loop_inline(i32 noundef %n) {
            entry:
              br label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
              %acc = phi i32 [ 1, %entry ], [ %nacc, %loop ]
              %nacc = add i32 %acc, %i
              %ni = add i32 %i, 1
              %done = icmp sge i32 %ni, %n
              br i1 %done, label %exit, label %loop
            exit:
              ret i32 %nacc
            }
        "#;
        let context = Context::create();
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let mut module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "t95-ib-disp",
            ))
            .unwrap();
        crate::obfuscator::util::set_native_test_target(&module);
        apply(&context, &mut module).unwrap();
        module.verify().unwrap();

        let text = module.print_to_string().to_string();
        assert!(
            text.contains("define internal fastcc ptr @__lyra_ib_disp_"),
            "expected CFI/unwind-safe IR branch dispatcher helper:\n{text}"
        );
        let cold_ir = module
            .get_function("cold_multi")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            cold_ir.contains("call fastcc ptr @__lyra_ib_disp_"),
            "cold conditional branches must route through IR branch dispatcher:\n{cold_ir}"
        );
        let loop_ir = module
            .get_function("hot_loop_inline")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !loop_ir.contains("__lyra_ib_disp_"),
            "hot-loop branches must stay inline with zero call overhead:\n{loop_ir}"
        );

        // Verify opaque_symbols cleanly renames the dispatcher helper.
        crate::obfuscator::opaque_symbols::apply(&context, &mut module).unwrap();
        module.verify().unwrap();
        let renamed_text = module.print_to_string().to_string();
        assert!(
            !renamed_text.contains("__lyra_ib_disp_"),
            "opaque-symbols must neutralize __lyra_ib_disp_:\n{renamed_text}"
        );

        // Verify MCJIT exact execution parity.
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let f_cold = unsafe {
            engine
                .get_function::<unsafe extern "C" fn(i32, i32) -> i32>("cold_multi")
                .unwrap()
        };
        for (a, b) in [(50i32, 10i32), (150, 10), (5, 10), (-3, -3)] {
            let exp = if a > b {
                if a < 100 {
                    a.wrapping_add(b)
                } else {
                    a.wrapping_sub(b)
                }
            } else {
                a ^ b
            };
            assert_eq!(unsafe { f_cold.call(a, b) }, exp);
        }
        let f_loop = unsafe {
            engine
                .get_function::<unsafe extern "C" fn(i32) -> i32>("hot_loop_inline")
                .unwrap()
        };
        assert_eq!(unsafe { f_loop.call(10) }, 1 + 45);
    }

    #[test]
    fn target_d_flattened_uncond_and_switch_route_through_4_variant_polymorphic_dispatchers() {
        use inkwell::values::AnyValue;
        let ir = r#"
            define i32 @flattened_dispatch_target(i32 noundef %a, i32 noundef %b, i32 noundef %sel) {
            entry:
              %m = and i32 %sel, 3
              switch i32 %m, label %s3 [
                i32 0, label %s0
                i32 1, label %s1
                i32 2, label %s2
              ]
            s0:
              %v0 = add i32 %a, %b
              %c0 = icmp sgt i32 %v0, 10
              br i1 %c0, label %hi0, label %lo0
            hi0:
              %h0 = mul i32 %v0, 3
              br label %done
            lo0:
              %l0 = xor i32 %v0, 77
              br label %done
            s1:
              %v1 = sub i32 %a, %b
              br label %done
            s2:
              %v2 = xor i32 %a, %b
              br label %done
            s3:
              %v3 = mul i32 %a, 5
              br label %done
            done:
              %r = phi i32 [ %h0, %hi0 ], [ %l0, %lo0 ], [ %v1, %s1 ], [ %v2, %s2 ], [ %v3, %s3 ]
              ret i32 %r
            }
        "#;
        let context = Context::create();
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let plain = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes, "td-plain",
            ))
            .unwrap();
        crate::obfuscator::util::set_native_test_target(&plain);
        let mut obf = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes, "td-obf",
            ))
            .unwrap();
        crate::obfuscator::util::set_native_test_target(&obf);

        // Run --flatten-keyed --flatten-distributed BEFORE --indirect-branch so all
        // remaining transitions are unconditional branches + dispatcher switches.
        crate::obfuscator::control_flow_flatten::apply_with_options(&context, &mut obf, true, true)
            .unwrap();
        apply(&context, &mut obf).unwrap();
        obf.verify().unwrap();

        let text = obf.print_to_string().to_string();
        let disp_defs: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("define internal fastcc ptr @__lyra_ib_disp_"))
            .collect();
        assert!(
            disp_defs.len() >= 3,
            "expected >=3 polymorphic permuted-arg __lyra_ib_disp_ helpers on flattened function, got {}:\n{disp_defs:#?}",
            disp_defs.len()
        );
        // Verify distinct parameter type signatures (argument permutations!).
        let unique_sigs: std::collections::HashSet<&str> = disp_defs
            .iter()
            .filter_map(|l| l.split('(').nth(1))
            .collect();
        assert!(
            unique_sigs.len() >= 3,
            "expected distinct permuted ABI parameter signatures across dispatcher helpers: {unique_sigs:#?}"
        );

        let fn_ir = obf
            .get_function("flattened_dispatch_target")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            fn_ir.matches("call fastcc ptr @__lyra_ib_disp_").count() >= 5,
            "expected cold flattened uncond branches and switches routed through branch dispatchers:\n{fn_ir}"
        );

        // Verify opaque_symbols scrubs all dispatcher names.
        crate::obfuscator::opaque_symbols::apply(&context, &mut obf).unwrap();
        obf.verify().unwrap();
        assert!(!obf
            .print_to_string()
            .to_string()
            .contains("__lyra_ib_disp_"));

        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_ee = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type TargetFn = unsafe extern "C" fn(i32, i32, i32) -> i32;
        let fp = unsafe { plain_ee.get_function::<TargetFn>("flattened_dispatch_target") }.unwrap();
        let fo = unsafe { obf_ee.get_function::<TargetFn>("flattened_dispatch_target") }.unwrap();
        for &(a, b, sel) in &[
            (0, 0, 0),
            (20, 5, 0),
            (-5, 3, 0),
            (17, 9, 1),
            (42, -99, 2),
            (123, 456, 3),
            (-1000, 777, 7),
        ] {
            assert_eq!(
                unsafe { fo.call(a, b, sel) },
                unsafe { fp.call(a, b, sel) },
                "flattened_dispatch_target mismatch ({a},{b},{sel})"
            );
        }

        // Cross-target object lowering across all 5 CI triples.
        crate::obfuscator::util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    &bytes, "td-xtgt",
                ))
                .unwrap();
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
            crate::obfuscator::control_flow_flatten::apply_with_options(
                &context, &mut m, true, true,
            )
            .unwrap();
            apply(&context, &mut m).unwrap();
            m.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&m, inkwell::targets::FileType::Object)
                .unwrap_or_else(|e| panic!("lowering failed on {triple_str}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty obj on {triple_str}");
        }
    }
}
