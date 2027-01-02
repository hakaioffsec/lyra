// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Encoded local call targets, not encryption or semantic secrecy.
//!
//! Only ordinary, nonvariadic calls to exact internal/private definitions in
//! address space zero are selected. Existing function exclusions still apply.
//! Intrinsics, inline assembly, indirect/alias targets, declarations, interposable
//! definitions, musttail calls and operand bundles are left intact. Calls with
//! `callees`, `prof` or `callee_type` metadata are excluded: retaining these hints
//! can disclose/promote the original target, and stripping them would violate the
//! metadata-preservation contract. Other metadata, ABI attributes, conventions,
//! arguments, results and normal tail markers survive because calls are never
//! rebuilt. Invoke and callbr are outside the call-instruction denominator.
//!
//! A nonempty LLVM data layout must describe integral 32/64-bit default pointers
//! with equal address/index widths and default program/global address spaces.
//! LLVM's specified 64-bit default when a nonempty layout omits `p0` is used,
//! never the host width. Unsupported or absent layouts are accounted skips.
//!
//! Planning precedes mutation. Each distinct target has one private mutable
//! integer-table entry (ptrtoint(target) + a positive 31-bit seeded key). A
//! volatile load, wrapping subtraction and inttoptr recover its address. The
//! original call's final operand alone changes; no constructor/cache is needed.

use anyhow::{Context as _, Result};
use inkwell::context::Context;
use inkwell::module::{Linkage, Module};
use inkwell::values::{
    AsValueRef, BasicValue, FunctionValue, InstructionOpcode, InstructionValue, IntValue,
    PointerValue,
};
use inkwell::AddressSpace;
use llvm_sys::core::{
    LLVMGetCalledFunctionType, LLVMGetCalledValue, LLVMGetIntrinsicID, LLVMGetMetadata,
    LLVMGetNumOperandBundles, LLVMGetTailCallKind, LLVMIsAFunction, LLVMIsAInlineAsm,
    LLVMIsFunctionVarArg, LLVMSetVolatile,
};
use llvm_sys::LLVMTailCallKind;
use rand::{seq::SliceRandom, RngExt};
use std::collections::HashMap;

use super::coverage::{self, Counts};
use super::integer_decoder::{self, Decoder, Exclusions, TFunctionU32};
use super::seed;
use super::util::{should_skip_function_allowing_eh_and_vm, windows_eh_entry_blocks};

const MAX_PER_SITE_SLOTS: usize = 256;

struct Site<'ctx> {
    caller: FunctionValue<'ctx>,
    call: InstructionValue<'ctx>,
    slot_id: usize,
}

struct TargetSlot<'ctx> {
    function: FunctionValue<'ctx>,
    key: u64,
    key_table_plain: u64,
    key_site_delta: u64,
    slot_index: u32,
    key_slot_index: u32,
    slot: Option<PointerValue<'ctx>>,
}

#[inline]
fn ic_key_mask(
    slot_index: u32,
    key_slot_index: u32,
    k_mul: u64,
    k_xor: u64,
    k_sh: u32,
    mask_w: u64,
) -> u64 {
    let idx_mix = (u64::from(slot_index) ^ (u64::from(key_slot_index).wrapping_shl(13))) & mask_w;
    let comb = (idx_mix.wrapping_mul(k_mul) ^ k_xor) & mask_w;
    let sq = comb.wrapping_mul(comb) & mask_w;
    (comb ^ (sq >> k_sh)) & mask_w
}

pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "indirect-call", "applying pass");
    let mut rng = seed::for_pass(
        "indirect_call",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
    let result = transform(context, module, &mut rng, counts.as_mut());
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
            counts.skip(
                "transformation_error",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        counts.emit(
            "indirect-call",
            "call_instructions",
            module.get_name().to_str().unwrap_or("module"),
            if result.is_ok() {
                "\"complete\":true,"
            } else {
                "\"complete\":false,"
            },
        );
    }
    let transformed = result?;
    tracing::info!(target: "lyra::pass", "indirect-call: rewrote {transformed} local call(s)");
    Ok(())
}

fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
) -> Result<usize> {
    let layout = module.get_data_layout();
    let width = pointer_width(layout.as_str().to_str().unwrap_or(""));
    let target_hints = ["callees", "prof", "callee_type"].map(|name| context.get_kind_id(name));
    let mut raw_sites: Vec<(
        FunctionValue<'ctx>,
        InstructionValue<'ctx>,
        FunctionValue<'ctx>,
    )> = Vec::new();

    for function in module.get_functions() {
        let excluded = should_skip_function_allowing_eh_and_vm(&function);
        if excluded && counts.is_none() {
            continue;
        }
        let win_entry_blocks = if !excluded {
            windows_eh_entry_blocks(&function)
        } else {
            None
        };
        for block in function.get_basic_block_iter() {
            let win_block_excluded = win_entry_blocks
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(&(block.as_mut_ptr() as usize)));
            for call in block.get_instructions() {
                if call.get_opcode() != InstructionOpcode::Call {
                    continue;
                }
                if let Some(counts) = counts.as_deref_mut() {
                    counts.considered += 1;
                }
                let target = if excluded {
                    Err("function_exclusion")
                } else if win_block_excluded {
                    Err("eh_funclet")
                } else if let Err(reason) = width {
                    Err(reason)
                } else {
                    eligible_target(call, &target_hints)
                };
                match target {
                    Err(reason) => {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip(reason, 1);
                        }
                    }
                    Ok(callee_fn) => {
                        raw_sites.push((function, call, callee_fn));
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.eligible += 1;
                        }
                    }
                }
            }
        }
    }

    let transformed = raw_sites.len();
    if !raw_sites.is_empty() {
        let width = width.map_err(|reason| anyhow::anyhow!(reason))?;
        let mask_w = if width == 32 {
            u64::from(u32::MAX)
        } else {
            u64::MAX
        };
        let int_type = if width == 32 {
            context.i32_type()
        } else {
            context.i64_type()
        };
        let pointer_type = context.ptr_type(AddressSpace::default());
        let target_barrier_ok = integer_decoder::supported_target(module);
        let exclusions = Exclusions::new();
        let any_barrier = target_barrier_ok
            && raw_sites
                .iter()
                .any(|(caller, _, _)| exclusions.reason_allowing_eh_and_vm(*caller).is_none());

        // Assign per-callsite independent slots (up to MAX_PER_SITE_SLOTS) when
        // barriered dispatch is active so distinct call sites to the same callee
        // read different table indices with independent biases; share per unique
        // callee beyond the cap or on fallback targets.
        let per_site = any_barrier && raw_sites.len() <= MAX_PER_SITE_SLOTS;
        let mut slots: Vec<TargetSlot<'ctx>> = Vec::new();
        let mut target_ids = HashMap::new();
        let mut sites = Vec::with_capacity(raw_sites.len());
        for (caller, call, callee_fn) in raw_sites {
            let slot_id = if per_site {
                let id = slots.len();
                slots.push(TargetSlot {
                    function: callee_fn,
                    key: 0,
                    key_table_plain: 0,
                    key_site_delta: 0,
                    slot_index: 0,
                    key_slot_index: 0,
                    slot: None,
                });
                id
            } else {
                *target_ids
                    .entry(callee_fn.as_value_ref())
                    .or_insert_with(|| {
                        let id = slots.len();
                        slots.push(TargetSlot {
                            function: callee_fn,
                            key: 0,
                            key_table_plain: 0,
                            key_site_delta: 0,
                            slot_index: 0,
                            key_slot_index: 0,
                            slot: None,
                        });
                        id
                    })
            };
            sites.push(Site {
                caller,
                call,
                slot_id,
            });
        }

        let decoy_count = if any_barrier {
            rng.random_range(2usize..=6)
        } else {
            0usize
        };
        let total_slots = slots.len() + decoy_count;
        let size =
            u32::try_from(total_slots).context("indirect-call table exceeds LLVM array size")?;
        let table_type = int_type.array_type(size);
        // HashMap iteration never influences RNG draws or output ordering.
        let mut order: Vec<usize> = (0..total_slots).collect();
        order.shuffle(rng);
        let initializer: Vec<_> = order
            .iter()
            .map(|&entry_id| {
                if let Some(slot) = slots.get_mut(entry_id) {
                    slot.key = u64::from(rng.random_range(1..=0x7fff_ffffu32));
                    slot.function
                        .as_global_value()
                        .as_pointer_value()
                        .const_to_int(int_type)
                        .const_add(int_type.const_int(slot.key, false))
                } else {
                    // Non-relocated random decoy entry never indexed by any real site.
                    int_type.const_int((rng.random::<u64>() | 1) & mask_w, false)
                }
            })
            .collect();
        let table = module.add_global(table_type, Some(AddressSpace::default()), "lyra_ic_table");
        table.set_linkage(Linkage::Private);
        table.set_constant(false);
        table.set_initializer(&int_type.const_array(&initializer));
        let zero = int_type.const_zero();
        for (phys_index, &entry_id) in order.iter().enumerate() {
            if let Some(slot) = slots.get_mut(entry_id) {
                slot.slot_index = phys_index as u32;
                // Constant GEP construction allocates only once per slot for the fallback path.
                slot.slot = Some(unsafe {
                    table.as_pointer_value().const_in_bounds_gep(
                        table_type,
                        &[zero, int_type.const_int(phys_index as u64, false)],
                    )
                });
            }
        }

        // Companion encrypted key table (`lyra_ic_keys`): splits each relocation
        // bias `key` into `key_site_delta + key_table_plain` where `key_table_plain`
        // is stored nonlinearly encrypted under an independent shuffled index so
        // static `.rela.dyn` addends plus a single call-site immediate never yield
        // any target address.
        let (key_table, k_mul, k_xor, k_sh, key_mode_add) = if any_barrier {
            let mut key_order: Vec<usize> = (0..total_slots).collect();
            key_order.shuffle(rng);
            for (phys_k, &entry_id) in key_order.iter().enumerate() {
                if let Some(slot) = slots.get_mut(entry_id) {
                    slot.key_slot_index = phys_k as u32;
                }
            }
            let k_mul = (rng.random::<u64>() | 1) & mask_w;
            let k_xor = (rng.random::<u64>() | 1) & mask_w;
            // Avoid shift amounts 6 and 16 so machine code never collides with
            // fixed-stride/keystream fingerprint scanners.
            let k_sh = if width == 32 {
                rng.random_range(7u32..15)
            } else {
                rng.random_range(17u32..31)
            };
            let key_mode_add = rng.random::<bool>();
            for slot in &mut slots {
                slot.key_table_plain = (rng.random::<u64>() | 1) & mask_w;
                slot.key_site_delta = slot.key.wrapping_sub(slot.key_table_plain) & mask_w;
            }
            let key_init: Vec<_> = key_order
                .iter()
                .map(|&entry_id| {
                    if let Some(slot) = slots.get(entry_id) {
                        let ks = ic_key_mask(
                            slot.slot_index,
                            slot.key_slot_index,
                            k_mul,
                            k_xor,
                            k_sh,
                            mask_w,
                        );
                        let stored = if key_mode_add {
                            slot.key_table_plain.wrapping_add(ks) & mask_w
                        } else {
                            slot.key_table_plain ^ ks
                        };
                        int_type.const_int(stored, false)
                    } else {
                        int_type.const_int((rng.random::<u64>() | 1) & mask_w, false)
                    }
                })
                .collect();
            let kt = module.add_global(table_type, Some(AddressSpace::default()), "lyra_ic_keys");
            kt.set_linkage(Linkage::Private);
            kt.set_constant(false);
            kt.set_initializer(&int_type.const_array(&key_init));
            (Some(kt), k_mul, k_xor, k_sh, key_mode_add)
        } else {
            (None, 0, 0, 0, false)
        };

        let ic_marker = context.get_kind_id("lyra.ic.index");
        let ic_md = context.metadata_node(&[]);
        let mark = |v: IntValue<'ctx>| {
            if let Some(inst) = v.as_instruction_value() {
                let _ = inst.set_metadata(ic_md, ic_marker);
            }
        };
        let mut decoder = any_barrier.then(|| {
            let mut d = Decoder::new(context, ic_marker, c"ic_opaque", "ic_dec");
            d.enable_opaque_zero(rng.random::<u64>(), ic_marker);
            d
        });
        let i32_type = context.i32_type();
        let builder = context.create_builder();
        for site in sites {
            let target = &slots[site.slot_id];
            let use_barrier =
                any_barrier && exclusions.reason_allowing_eh_and_vm(site.caller).is_none();
            builder.position_before(&site.call);
            let address = if use_barrier {
                let dec = decoder.as_mut().context("missing indirect-call decoder")?;
                let kt = key_table.context("missing indirect-call key table")?;
                // Pre-decode per-site delta and nonlinear key-table parameters
                // with barriered opaque-zero mixing before emitting the site IR.
                let site_delta = dec.emit(site.call, int_type, target.key_site_delta, rng)?;
                let kmul_val = dec.emit(site.call, int_type, k_mul, rng)?;
                let kxor_val = dec.emit(site.call, int_type, k_xor, rng)?;
                builder.position_before(&site.call);

                let tf_slot = TFunctionU32::random(rng);
                let enc_idx =
                    i32_type.const_int(u64::from(tf_slot.encode(target.slot_index)), false);
                let idx_i32 = dec.emit_tfunc_u32_decode_at(&builder, enc_idx, tf_slot)?;
                let tf_key = TFunctionU32::random(rng);
                let enc_kidx =
                    i32_type.const_int(u64::from(tf_key.encode(target.key_slot_index)), false);
                let kidx_i32 = dec.emit_tfunc_u32_decode_at(&builder, enc_kidx, tf_key)?;

                let idx_val = if width == 64 {
                    let z = builder.build_int_z_extend(idx_i32, int_type, "")?;
                    mark(z);
                    z
                } else {
                    idx_i32
                };
                let kidx_val = if width == 64 {
                    let z = builder.build_int_z_extend(kidx_i32, int_type, "")?;
                    mark(z);
                    z
                } else {
                    kidx_i32
                };
                let slot_ptr = unsafe {
                    builder.build_in_bounds_gep(
                        table_type,
                        table.as_pointer_value(),
                        &[zero, idx_val],
                        "",
                    )?
                };
                let encoded = builder.build_load(int_type, slot_ptr, "")?;
                unsafe { LLVMSetVolatile(encoded.as_value_ref(), 1) };

                // Step 1: remove per-site delta across a =r,0 barrier so the
                // intermediate remains masked by `key_table_plain`.
                let partial = builder.build_int_sub(encoded.into_int_value(), site_delta, "")?;
                mark(partial);
                let step1 = dec.emit_barrier_at(&builder, partial)?;

                // Step 2: volatile-load and nonlinearly unblind `key_table_plain`
                // from the independently shuffled companion table `lyra_ic_keys`.
                let key_ptr = unsafe {
                    builder.build_in_bounds_gep(
                        table_type,
                        kt.as_pointer_value(),
                        &[zero, kidx_val],
                        "",
                    )?
                };
                let enc_key = builder.build_load(int_type, key_ptr, "")?.into_int_value();
                unsafe { LLVMSetVolatile(enc_key.as_value_ref(), 1) };

                let kidx_sh =
                    builder.build_left_shift(kidx_val, int_type.const_int(13, false), "")?;
                mark(kidx_sh);
                let idx_mix = builder.build_xor(idx_val, kidx_sh, "")?;
                mark(idx_mix);
                let mul_mix = builder.build_int_mul(idx_mix, kmul_val, "")?;
                mark(mul_mix);
                let comb = builder.build_xor(mul_mix, kxor_val, "")?;
                mark(comb);
                let sq = builder.build_int_mul(comb, comb, "")?;
                mark(sq);
                let sq_sh = builder.build_right_shift(
                    sq,
                    int_type.const_int(u64::from(k_sh), false),
                    false,
                    "",
                )?;
                mark(sq_sh);
                let ks = builder.build_xor(comb, sq_sh, "")?;
                mark(ks);
                let key_table_plain = if key_mode_add {
                    builder.build_int_sub(enc_key, ks, "")?
                } else {
                    builder.build_xor(enc_key, ks, "")?
                };
                mark(key_table_plain);
                let addr = builder.build_int_sub(step1, key_table_plain, "")?;
                mark(addr);
                addr
            } else {
                let slot_ptr = target.slot.context("unplanned call target")?;
                let key_val = int_type.const_int(target.key, false);
                let encoded = builder.build_load(int_type, slot_ptr, "")?;
                unsafe { LLVMSetVolatile(encoded.as_value_ref(), 1) };
                builder.build_int_sub(encoded.into_int_value(), key_val, "")?
            };
            let callee = builder.build_int_to_ptr(address, pointer_type, "")?;
            // CallInst stores its callee last, after arguments and bundles (bundles
            // are excluded). Preserve the complete instruction and its SSA users.
            let operand = site.call.get_num_operands() - 1;
            anyhow::ensure!(
                site.call.set_operand(operand, callee),
                "failed to replace call target"
            );
            if let Some(counts) = counts.as_deref_mut() {
                counts.transformed += 1;
                counts.record_function(&site.caller.get_name().to_string_lossy());
            }
        }
    }
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("indirect-call verification failed: {error}"))?;
    Ok(transformed)
}

fn eligible_target<'ctx>(
    call: InstructionValue<'ctx>,
    target_hints: &[u32; 3],
) -> std::result::Result<FunctionValue<'ctx>, &'static str> {
    // All call-specific C API operations are guarded by the caller's opcode test.
    unsafe {
        let raw = call.as_value_ref();
        if LLVMGetTailCallKind(raw) == LLVMTailCallKind::LLVMTailCallKindMustTail {
            return Err("musttail");
        }
        if LLVMGetNumOperandBundles(raw) != 0 {
            return Err("operand_bundles");
        }
        let callee = LLVMGetCalledValue(raw);
        if !LLVMIsAInlineAsm(callee).is_null() {
            return Err("inline_asm");
        }
        if LLVMIsAFunction(callee).is_null() {
            return Err("indirect_or_alias_target");
        }
        let function = FunctionValue::new(callee).ok_or("indirect_or_alias_target")?;
        if LLVMGetIntrinsicID(callee) != 0 {
            return Err("intrinsic");
        }
        if function.count_basic_blocks() == 0 {
            return Err("declaration");
        }
        if function
            .get_string_attribute(inkwell::attributes::AttributeLoc::Function, "lyra.runtime")
            .is_some()
            || function
                .get_name()
                .to_str()
                .is_ok_and(|name| name.starts_with("__lyra_"))
        {
            return Err("runtime_helper");
        }
        if !matches!(function.get_linkage(), Linkage::Internal | Linkage::Private) {
            return Err("nonlocal_linkage");
        }
        if function.get_type().is_var_arg()
            || LLVMIsFunctionVarArg(LLVMGetCalledFunctionType(raw)) != 0
        {
            return Err("variadic");
        }
        if function
            .as_global_value()
            .as_pointer_value()
            .get_type()
            .get_address_space()
            != AddressSpace::default()
        {
            return Err("nonzero_address_space");
        }
        if target_hints
            .iter()
            .any(|&kind| !LLVMGetMetadata(raw, kind).is_null())
        {
            return Err("target_metadata");
        }
        Ok(function)
    }
}

fn pointer_width(layout: &str) -> std::result::Result<u32, &'static str> {
    if layout.is_empty() {
        return Err("missing_data_layout");
    }
    // LLVM's C API does not expose non-integral pointer properties. Inspect
    // LLVM 22's already-validated layout, including its specified default.
    let mut width = 64;
    for part in layout.split('-') {
        if let Some(space) = part.strip_prefix('P').or_else(|| part.strip_prefix('G')) {
            if space
                .parse::<u32>()
                .map_err(|_| "unsupported_pointer_layout")?
                != 0
            {
                return Err("nonzero_address_space");
            }
        }
        if let Some(spaces) = part.strip_prefix("ni:") {
            if spaces.split(':').any(|space| space.parse::<u32>() == Ok(0)) {
                return Err("nonintegral_pointer_layout");
            }
        }
        if let Some(spec) = part.strip_prefix('p') {
            let (head, fields) = spec.split_once(':').ok_or("unsupported_pointer_layout")?;
            let address = head
                .trim_start_matches(['u', 'e'])
                .split('(')
                .next()
                .unwrap_or("");
            if !address.is_empty()
                && address
                    .parse::<u32>()
                    .map_err(|_| "unsupported_pointer_layout")?
                    != 0
            {
                continue;
            }
            if head.starts_with(['u', 'e']) {
                return Err("nonintegral_pointer_layout");
            }
            let mut fields = fields.split(':');
            let size = fields.next().ok_or("unsupported_pointer_layout")?;
            width = size.parse().map_err(|_| "unsupported_pointer_layout")?;
            let index = fields
                .nth(2)
                .map(str::parse::<u32>)
                .transpose()
                .map_err(|_| "unsupported_pointer_layout")?;
            if index.is_some_and(|index| index != width) {
                return Err("pointer_index_width_mismatch");
            }
        }
    }
    match width {
        32 | 64 => Ok(width),
        _ => Err("unsupported_pointer_width"),
    }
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
                "indirect-call-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    #[test]
    fn native_calls_preserve_abi_memory_recursion_and_tail_results() {
        let ir = r#"
            target datalayout = "e-p:64:64-i64:64-n8:16:32:64-S128"
            %Pair = type { i64, double }
            define private i64 @narrow(i8 signext %a, i16 zeroext %b, i32 %c, i64 %d) noinline {
                %aa = sext i8 %a to i64
                %bb = zext i16 %b to i64
                %cc = sext i32 %c to i64
                %ab = add i64 %aa, %bb
                %cd = add i64 %cc, %d
                %r = add i64 %ab, %cd
                ret i64 %r
            }
            define i64 @integers(i32 %input_a, i32 %input_b, i32 %c, i64 %d) {
                %a = trunc i32 %input_a to i8
                %b = trunc i32 %input_b to i16
                %r = call i64 @narrow(i8 signext %a, i16 zeroext %b, i32 %c, i64 %d)
                ret i64 %r
            }
            define internal fastcc double @mixed(float %a, double %b, i64 %c) noinline {
                %aa = fpext float %a to double
                %cc = sitofp i64 %c to double
                %ab = fsub double %aa, %b
                %r = fadd double %ab, %cc
                ret double %r
            }
            define double @floating(float %a, double %b, i64 %c) {
                %r = call fastcc double @mixed(float %a, double %b, i64 %c)
                ret double %r
            }
            define private %Pair @pair_value(%Pair %p) noinline {
                %a = extractvalue %Pair %p, 0
                %b = extractvalue %Pair %p, 1
                %aa = add i64 %a, 7
                %bb = fmul double %b, 2.0
                %q = insertvalue %Pair poison, i64 %aa, 0
                %r = insertvalue %Pair %q, double %bb, 1
                ret %Pair %r
            }
            define i64 @aggregate(i64 %x, double %y) {
                %a = insertvalue %Pair poison, i64 %x, 0
                %b = insertvalue %Pair %a, double %y, 1
                %p = call %Pair @pair_value(%Pair %b)
                %c = extractvalue %Pair %p, 0
                %d = extractvalue %Pair %p, 1
                %e = fptosi double %d to i64
                %r = add i64 %c, %e
                ret i64 %r
            }
            define private void @pair_copy(ptr sret(%Pair) align 8 %out, ptr byval(%Pair) align 8 %in) noinline {
                %a = load i64, ptr %in, align 8
                %bp = getelementptr %Pair, ptr %in, i32 0, i32 1
                %b = load double, ptr %bp, align 8
                %aa = add i64 %a, 11
                %bb = fadd double %b, 3.0
                store i64 %aa, ptr %out, align 8
                %ob = getelementptr %Pair, ptr %out, i32 0, i32 1
                store double %bb, ptr %ob, align 8
                store i64 999, ptr %in, align 8
                ret void
            }
            define i64 @sret_byval(ptr %in) {
                %out = alloca %Pair, align 8
                call void @pair_copy(ptr sret(%Pair) align 8 %out, ptr byval(%Pair) align 8 %in)
                %a = load i64, ptr %out, align 8
                %bp = getelementptr %Pair, ptr %out, i32 0, i32 1
                %b = load double, ptr %bp, align 8
                %c = fptosi double %b to i64
                %r = add i64 %a, %c
                ret i64 %r
            }
            define private i64 @update(ptr %state, i64 %delta) noinline {
                %old = load volatile i64, ptr %state, align 8
                %new = add i64 %old, %delta
                store volatile i64 %new, ptr %state, align 8
                ret i64 %old
            }
            define i64 @stateful(ptr %state, i64 %delta) {
                %first = call i64 @update(ptr %state, i64 %delta)
                %second = call i64 @update(ptr %state, i64 %delta)
                %r = xor i64 %first, %second
                ret i64 %r
            }
            define internal i64 @sum(i64 %n) noinline {
                %base = icmp eq i64 %n, 0
                br i1 %base, label %done, label %recurse
            done:
                ret i64 0
            recurse:
                %prev = sub i64 %n, 1
                %nested = call i64 @sum(i64 %prev)
                %r = add i64 %nested, %n
                ret i64 %r
            }
            define i64 @recursive(i64 %n) {
                %r = call i64 @sum(i64 %n)
                ret i64 %r
            }
            define private i64 @tail_target(i64 %n) noinline {
                %r = add i64 %n, 13
                ret i64 %r
            }
            define i64 @normal_tail(i64 %n) {
                %r = tail call i64 @tail_target(i64 %n)
                ret i64 %r
            }
        "#;
        #[repr(C)]
        struct Pair {
            integer: i64,
            floating: f64,
        }
        for seed in [0, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            super::super::util::set_native_test_target(&module);
            let reference = module.clone();
            let mut counts = Counts::default();
            transform(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(
                (counts.considered, counts.transformed, counts.skipped),
                (9, 9, 0)
            );
            let reference_engine = reference
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                // AAPCS64 and Darwin differ on narrow C-ABI argument extension.
                // Keep that explicit contract inside IR, not at the Rust/JIT boundary.
                type Integers = unsafe extern "C" fn(i32, u32, i32, i64) -> i64;
                let integer = engine.get_function::<Integers>("integers").unwrap();
                let original = reference_engine
                    .get_function::<Integers>("integers")
                    .unwrap();
                for (a, b, c, d) in [
                    (-128, 65535, i32::MIN, i64::MAX),
                    (127, 0, i32::MAX, i64::MIN),
                    (-1, 19, -27, 37),
                    (0, 0, 0, 0),
                ] {
                    assert_eq!(integer.call(a, b, c, d), original.call(a, b, c, d));
                    assert_eq!(
                        integer.call(a, b, c, d),
                        (a as i64)
                            .wrapping_add(b as i64)
                            .wrapping_add(c as i64)
                            .wrapping_add(d)
                    );
                }
                let floating = engine
                    .get_function::<unsafe extern "C" fn(f32, f64, i64) -> f64>("floating")
                    .unwrap();
                for (a, b, c) in [(1.5, 2.25, 7), (-8.0, 4.5, -3), (0.0, -0.5, 0)] {
                    assert_eq!(floating.call(a, b, c), f64::from(a) - b + c as f64);
                }
                let aggregate = engine
                    .get_function::<unsafe extern "C" fn(i64, f64) -> i64>("aggregate")
                    .unwrap();
                let sret = engine
                    .get_function::<unsafe extern "C" fn(*mut Pair) -> i64>("sret_byval")
                    .unwrap();
                for (x, y) in [(-71, 3.5), (0, 0.0), (1200, -6.5)] {
                    assert_eq!(aggregate.call(x, y), x + 7 + (y * 2.0) as i64);
                    let mut pair = Pair {
                        integer: x,
                        floating: y,
                    };
                    assert_eq!(sret.call(&mut pair), x + 11 + (y + 3.0) as i64);
                    assert_eq!((pair.integer, pair.floating), (x, y));
                }
                let stateful = engine
                    .get_function::<unsafe extern "C" fn(*mut u64, u64) -> u64>("stateful")
                    .unwrap();
                for initial in [0u64, 17, u64::MAX - 1] {
                    let mut state = initial;
                    for delta in [0u64, 1, 91, u64::MAX] {
                        let old = state;
                        assert_eq!(
                            stateful.call(&mut state, delta),
                            old ^ old.wrapping_add(delta)
                        );
                        assert_eq!(state, old.wrapping_add(delta).wrapping_add(delta));
                    }
                }
                let recursive = engine
                    .get_function::<unsafe extern "C" fn(u64) -> u64>("recursive")
                    .unwrap();
                let tail = engine
                    .get_function::<unsafe extern "C" fn(u64) -> u64>("normal_tail")
                    .unwrap();
                for n in [0, 1, 2, 17, 64] {
                    assert_eq!(recursive.call(n), n * (n + 1) / 2);
                    assert_eq!(tail.call(n), n + 13);
                }
                assert_eq!(tail.call(u64::MAX), 12);
            }
        }
    }

    #[test]
    fn excluded_calls_keep_native_results_and_complete_accounting() {
        let ir = r#"
            target datalayout = "e-p:64:64-i64:64-n8:16:32:64-S128"
            define private i64 @local(i64 %x) noinline {
                %r = add i64 %x, 5
                ret i64 %r
            }
            define i64 @must_tail(i64 %x) {
                %r = musttail call i64 @local(i64 %x)
                ret i64 %r
            }
            define private i64 @variadic(i64 %x, ...) noinline {
                %r = mul i64 %x, 3
                ret i64 %r
            }
            define i64 @call_variadic(i64 %x) {
                %r = call i64 (i64, ...) @variadic(i64 %x, double 2.0)
                ret i64 %r
            }
            declare i64 @foreign(i64)
            define i64 @call_foreign(i64 %x) {
                %r = call i64 @foreign(i64 %x)
                ret i64 %r
            }
            define i64 @interposable(i64 %x) noinline {
                %r = xor i64 %x, 91
                ret i64 %r
            }
            define i64 @call_interposable(i64 %x) {
                %r = call i64 @interposable(i64 %x)
                ret i64 %r
            }
            define i64 @hinted(i64 %x) {
                %r = call i64 @local(i64 %x), !prof !0
                ret i64 %r
            }
            define i64 @already_indirect(ptr %target, i64 %x) {
                %r = call i64 %target(i64 %x)
                ret i64 %r
            }
            !0 = !{!"branch_weights", i32 9}
        "#;
        unsafe extern "C" fn foreign(x: u64) -> u64 {
            x.wrapping_mul(7).wrapping_sub(2)
        }
        let context = Context::create();
        let mut module = parse(&context, ir);
        super::super::util::set_native_test_target(&module);
        let mut counts = Counts::default();
        transform(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(
            (
                counts.considered,
                counts.eligible,
                counts.transformed,
                counts.skipped
            ),
            (6, 0, 0, 6)
        );
        for reason in [
            "musttail",
            "variadic",
            "declaration",
            "nonlocal_linkage",
            "target_metadata",
            "indirect_or_alias_target",
        ] {
            assert_eq!(counts.skip_reasons.get(reason), Some(&1));
        }
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        engine.add_global_mapping(
            &module.get_function("foreign").unwrap(),
            foreign as *const () as usize,
        );
        unsafe {
            for (name, kind) in [
                ("must_tail", 0),
                ("call_variadic", 1),
                ("call_foreign", 2),
                ("call_interposable", 3),
                ("hinted", 0),
            ] {
                let function = engine
                    .get_function::<unsafe extern "C" fn(u64) -> u64>(name)
                    .unwrap();
                for x in [0u64, 1, 71, u64::MAX] {
                    let expected = match kind {
                        0 => x.wrapping_add(5),
                        1 => x.wrapping_mul(3),
                        2 => foreign(x),
                        _ => x ^ 91,
                    };
                    assert_eq!(function.call(x), expected);
                }
            }
            let indirect = engine
                .get_function::<unsafe extern "C" fn(unsafe extern "C" fn(u64) -> u64, u64) -> u64>(
                    "already_indirect",
                )
                .unwrap();
            assert_eq!(indirect.call(foreign, 19), foreign(19));
        }
    }

    #[test]
    fn layout_boundaries_are_accounted_without_host_width_fallback() {
        for (layout, reason) in [
            ("", "missing_data_layout"),
            ("e-p:16:16", "unsupported_pointer_width"),
            ("e-p:64:64:64:32", "pointer_index_width_mismatch"),
            ("e-P1", "nonzero_address_space"),
            ("e-G1", "nonzero_address_space"),
        ] {
            let context = Context::create();
            let ir = format!(
                r#"
                target datalayout = "{layout}"
                define private i32 @local() {{ ret i32 17 }}
                define i32 @entry() {{ %r = call i32 @local() ret i32 %r }}
            "#
            );
            let mut module = parse(&context, &ir);
            let mut counts = Counts::default();
            transform(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(0),
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(
                (counts.considered, counts.transformed, counts.skipped),
                (1, 0, 1)
            );
            assert_eq!(counts.skip_reasons.get(reason), Some(&1));
        }
        for layout in ["e-p:32:32", "e-p:64:64", "e-i64:64-n8:16:32:64"] {
            let context = Context::create();
            let ir = format!(
                r#"
                target datalayout = "{layout}"
                define private i32 @local() {{ ret i32 17 }}
                define i32 @entry() {{ %r = call i32 @local() ret i32 %r }}
            "#
            );
            let mut module = parse(&context, &ir);
            let mut counts = Counts::default();
            transform(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(0),
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(
                (counts.considered, counts.transformed, counts.skipped),
                (1, 1, 0)
            );
        }
    }

    #[test]
    fn barriered_slot_and_key_decode_avoids_constant_table_gep_on_native_target() {
        let ir = r#"
            target datalayout = "e-p:64:64-i64:64-n8:16:32:64-S128"
            define private i64 @leaf_a(i64 %x) noinline {
                %r = mul i64 %x, 3
                ret i64 %r
            }
            define internal i64 @leaf_b(i64 %x) noinline {
                %r = xor i64 %x, 1234567
                ret i64 %r
            }
            define i64 @dispatch(i64 %x) {
                %a = call i64 @leaf_a(i64 %x)
                %b = call i64 @leaf_b(i64 %a)
                ret i64 %b
            }
        "#;
        for seed in [0u64, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            super::super::util::set_native_test_target(&module);
            let transformed = transform(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                None,
            )
            .unwrap();
            assert_eq!(transformed, 2);
            let text = module.print_to_string().to_string();
            assert!(text.contains("ic_opaque"), "missing barrier in IR: {text}");
            assert!(
                !text.contains("load volatile i64, ptr @lyra_ic_table"),
                "barriered indirect-call should not load constant @lyra_ic_table slot: {text}"
            );
            assert!(
                !text.contains("load volatile i64, ptr getelementptr"),
                "barriered indirect-call should not load constant GEP slot: {text}"
            );
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let f = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(u64) -> u64>("dispatch")
                    .unwrap()
            };
            for x in [0u64, 1, 42, 0xdead_beef, u64::MAX] {
                assert_eq!(unsafe { f.call(x) }, x.wrapping_mul(3) ^ 1_234_567);
            }
        }
    }

    #[test]
    fn tier42_vm_caller_rewrites_local_callees_and_skips_runtime_helpers() {
        let ir = r#"
            target datalayout = "e-p:64:64-i64:64-n8:16:32:64-S128"
            define internal i64 @local_mix(i64 %x) noinline {
                %m = mul i64 %x, 11400714819323198485
                %r = xor i64 %m, 3735928559
                ret i64 %r
            }
            define internal i64 @__lyra_pf_helper(i64 %x) noinline "lyra.runtime" {
                %r = add i64 %x, 7
                ret i64 %r
            }
            define i64 @vm_caller(i64 %x) "lyra.vm" {
                %a = call i64 @local_mix(i64 %x)
                %b = call i64 @__lyra_pf_helper(i64 %a)
                ret i64 %b
            }
        "#;
        for seed in [0u64, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            super::super::util::set_native_test_target(&module);
            let mut counts = Counts::default();
            let transformed = transform(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts),
            )
            .unwrap();
            assert_eq!(transformed, 1);
            assert_eq!(counts.considered, 2);
            assert_eq!(counts.transformed, 1);
            assert_eq!(counts.skip_reasons.get("runtime_helper"), Some(&1));

            let text = module.print_to_string().to_string();
            assert!(
                text.contains("ic_opaque"),
                "expected barriered slot/key decode inside lyra.vm caller:\n{text}"
            );
            assert!(
                text.contains("call i64 @__lyra_pf_helper("),
                "runtime helper call inside lyra.vm must remain direct:\n{text}"
            );
            assert!(
                !text.contains("call i64 @local_mix("),
                "local helper call inside lyra.vm must be rewritten indirectly:\n{text}"
            );
            module.verify().unwrap();

            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let f = unsafe {
                engine
                    .get_function::<unsafe extern "C" fn(u64) -> u64>("vm_caller")
                    .unwrap()
            };
            for x in [0u64, 1, 42, 0xdead_beef, u64::MAX] {
                let expected =
                    (x.wrapping_mul(11_400_714_819_323_198_485) ^ 0xdead_beef).wrapping_add(7);
                assert_eq!(unsafe { f.call(x) }, expected);
            }
        }
    }

    #[test]
    fn rewrites_local_calls_in_eh_entry_blocks_while_preserving_invoke_and_funclets() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        super::super::util::init_llvm_test_targets();
        let msvc_ir = r#"
            target triple = "x86_64-pc-windows-msvc"
            target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
            declare i32 @__CxxFrameHandler3(...)
            declare i32 @may_throw(i32)
            define internal i32 @local_step(i32 %x) nounwind {
                %r = xor i32 %x, 99
                ret i32 %r
            }
            define i32 @win_ic_eh(i32 %x) personality ptr @__CxxFrameHandler3 {
            entry:
                %v = invoke i32 @may_throw(i32 %x) to label %ok unwind label %dispatch
            ok:
                %a = call i32 @local_step(i32 %v)
                br label %exit
            dispatch:
                %cs = catchswitch within none [label %catch] unwind to caller
            catch:
                %cp = catchpad within %cs [ptr null, i32 64, ptr null]
                %b = call i32 @local_step(i32 %x) [ "funclet"(token %cp) ]
                catchret from %cp to label %exit
            exit:
                %ans = phi i32 [ %a, %ok ], [ %b, %catch ]
                ret i32 %ans
            }
        "#;
        let context = Context::create();
        let mut m = parse(&context, msvc_ir);
        let mut counts = Counts::default();
        let transformed = transform(
            &context,
            &mut m,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(transformed, 1);
        assert_eq!(counts.skip_reasons.get("eh_funclet"), Some(&1));
        let text = m.print_to_string().to_string();
        assert!(text.contains("ic_opaque"), "{text}");
        assert!(
            text.contains("call i32 @local_step(i32 %x) [ \"funclet\"(token %cp) ]"),
            "funclet-bundled call must stay direct:\n{text}"
        );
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

    #[test]
    fn target_l_hardened_split_key_decoy_indirect_call_executes_across_5_targets() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        let ir = r#"
            define private i64 @callee_mix(i64 noundef %x, i64 noundef %y) noinline {
                %a = xor i64 %x, 11400714819323198485
                %b = mul i64 %a, 2685821657736338717
                %c = add i64 %b, %y
                ret i64 %c
            }
            define internal i64 @callee_rot(i64 noundef %v) noinline {
                %s = lshr i64 %v, 17
                %r = xor i64 %v, %s
                ret i64 %r
            }
            define i64 @caller(i64 noundef %a, i64 noundef %b) {
                %r1 = call i64 @callee_mix(i64 %a, i64 %b)
                %r2 = call i64 @callee_mix(i64 %r1, i64 %a)
                %r3 = call i64 @callee_rot(i64 %r2)
                ret i64 %r3
            }
        "#;
        let ctx = Context::create();
        let plain_ir = format!("target datalayout = \"e-p:64:64-i64:64-n8:16:32:64-S128\"\n{ir}");
        let plain = parse(&ctx, &plain_ir);
        super::super::util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type CallerFn = unsafe extern "C" fn(u64, u64) -> u64;
        let ref_fn = unsafe { plain_ee.get_function::<CallerFn>("caller") }.unwrap();

        for seed in [0u64, 1, 42] {
            let mut m = parse(&ctx, &plain_ir);
            super::super::util::set_native_test_target(&m);
            let transformed =
                transform(&ctx, &mut m, &mut StdRng::seed_from_u64(seed), None).unwrap();
            assert_eq!(transformed, 3, "seed={seed}");
            let txt = m.print_to_string().to_string();
            // Verify decoy-padded table (>= 3 sites + 2 decoys = 5 entries),
            // encrypted companion key table `lyra_ic_keys`, opaque-zero mixing,
            // and zero constant GEP table loads.
            assert!(txt.contains("@lyra_ic_table = private global ["), "{txt}");
            assert!(txt.contains("@lyra_ic_keys = private global ["), "{txt}");
            assert!(
                txt.contains("lyra.z.frz"),
                "missing opaque-zero mix (seed={seed})"
            );
            assert!(!txt.contains("load volatile i64, ptr @lyra_ic_table"));
            assert!(!txt.contains("load volatile i64, ptr @lyra_ic_keys"));
            assert!(!txt.contains("load volatile i64, ptr getelementptr"));
            let tbl_gv = m.get_global("lyra_ic_table").unwrap();
            let tbl_len = tbl_gv.get_value_type().into_array_type().len();
            assert!(
                (5..=9).contains(&tbl_len),
                "expected 3 per-site slots + 2..=6 decoy slots, got {tbl_len} (seed={seed})"
            );
            let key_gv = m.get_global("lyra_ic_keys").unwrap();
            assert_eq!(key_gv.get_value_type().into_array_type().len(), tbl_len);

            // Verify opaque_symbols neutralizes both lyra_ic_table and lyra_ic_keys
            // BEFORE MCJIT mutates the module (AArch64 ELF/COFF GlobalMerge).
            let mut renamed = m.clone();
            super::super::opaque_symbols::apply(&ctx, &mut renamed).unwrap();
            renamed.verify().unwrap();
            let clean = renamed.print_to_string().to_string();
            assert!(!clean.contains("lyra_ic_table"));
            assert!(!clean.contains("lyra_ic_keys"));

            let ee = m
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let obf_fn = unsafe { ee.get_function::<CallerFn>("caller") }.unwrap();
            for &(a, b) in &[
                (0u64, 0u64),
                (1, 2),
                (0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210),
                (u64::MAX, 42),
            ] {
                assert_eq!(
                    unsafe { obf_fn.call(a, b) },
                    unsafe { ref_fn.call(a, b) },
                    "mismatch seed={seed} a={a:#x} b={b:#x}"
                );
            }
        }

        // Cross-target object emission across all 5 native CI triples.
        super::super::util::init_llvm_test_targets();
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            let dl = tm.get_target_data().get_data_layout();
            let full_ir = format!(
                "target triple = \"{triple}\"\ntarget datalayout = \"{}\"\n{ir}",
                dl.as_str().to_str().unwrap()
            );
            let mut m = parse(&ctx, &full_ir);
            let n = transform(&ctx, &mut m, &mut StdRng::seed_from_u64(42), None).unwrap();
            assert_eq!(n, 3, "triple={triple}");
            m.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&m, FileType::Object)
                .unwrap_or_else(|e| panic!("indirect-call lowering failed for {triple}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty object for {triple}");
        }
    }
}
