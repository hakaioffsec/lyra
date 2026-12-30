// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared register-only identity barrier. Keep key selection and emitted IR in
//! one place: consumers supply their own marker, names, RNG, and site budgets.

use anyhow::Result;
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::builder::Builder;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::types::{AsTypeRef, BasicTypeEnum, IntType};
use inkwell::values::{
    AsValueRef, BasicValue, BasicValueEnum, FunctionValue, InstructionOpcode, InstructionValue,
    IntValue, MetadataValue,
};
use llvm_sys::core::*;
use llvm_sys::prelude::{LLVMTypeRef, LLVMValueRef};
use llvm_sys::{LLVMAttributeFunctionIndex, LLVMInlineAsmDialect, LLVMTailCallKind};
use rand::RngExt;
use std::collections::HashMap;
use std::ffi::CStr;

use super::util;

/// Polymorphic 6-variant full-word Klimov–Shamir nonlinear T-function family on `u32`:
///
///   - variant 0: `(u + (u^2 | odd_c))  mod 2^32`
///   - variant 1: `(u - (u^2 | odd_c))  mod 2^32`
///   - variant 2: `(u ^ (u^2 | odd_c))  mod 2^32`
///   - variant 3: `(u + (u^2 & even_c)) mod 2^32`
///   - variant 4: `(u - (u^2 & even_c)) mod 2^32`
///   - variant 5: `(u ^ (u^2 & even_c)) mod 2^32`
///
/// In every variant, bit `k` (`k >= 1`) of `u^2` depends strictly on bits `0..k-1`
/// of `u` and bit `0` of `(u^2 | odd_c)` / `(u^2 & even_c)` is constant (`1` / `0`),
/// guaranteeing a full-word bijection on `Z / 2^32 Z` with 32-step Hensel bit-lifting
/// inverse in the exact same 4 IR instructions (including the tied-register `=r,0`
/// barrier) while eliminating uniform `mul; or; add` signature matching.
#[derive(Clone, Copy)]
pub(super) struct TFunctionU32 {
    pub c: u32,
    pub variant: u8,
}

impl TFunctionU32 {
    pub(super) fn random(rng: &mut impl RngExt) -> Self {
        let variant = rng.random_range(0u8..6);
        let mut c = rng.random::<u32>();
        if variant < 3 {
            c |= 1;
            if c == 1 || c == u32::MAX {
                c = 0x9e37_79b9;
            }
        } else {
            c &= !1u32;
            if c == 0 || c == !1u32 {
                c = 0x9e37_79b8;
            }
        }
        Self { c, variant }
    }

    #[inline]
    pub(super) fn decode(self, u: u32) -> u32 {
        let sq = u.wrapping_mul(u);
        let mix = if self.variant < 3 {
            sq | self.c
        } else {
            sq & self.c
        };
        match self.variant % 3 {
            0 => u.wrapping_add(mix),
            1 => u.wrapping_sub(mix),
            _ => u ^ mix,
        }
    }

    pub(super) fn encode(self, target: u32) -> u32 {
        let mut u = 0u32;
        for k in 0..32u32 {
            let out = self.decode(u);
            if ((out ^ target) >> k) & 1 != 0 {
                u |= 1u32 << k;
            }
        }
        debug_assert_eq!(self.decode(u), target);
        u
    }
}

pub(super) fn supported_target(module: &Module<'_>) -> bool {
    let triple = module.get_triple();
    matches!(
        triple.as_str().to_str().unwrap_or("").split('-').next(),
        Some("x86_64" | "aarch64" | "arm64")
    )
}

pub(super) struct Exclusions {
    attributes: [u32; 6],
}

impl Exclusions {
    pub(super) fn new() -> Self {
        Self {
            attributes: [
                "naked",
                "returns_twice",
                "convergent",
                "noduplicate",
                "presplitcoroutine",
                "optnone",
            ]
            .map(Attribute::get_named_enum_kind_id),
        }
    }

    pub(super) fn reason_allowing_eh(&self, function: FunctionValue<'_>) -> Option<&'static str> {
        self.reason_inner(function, false)
    }

    pub(super) fn reason_allowing_eh_and_vm(
        &self,
        function: FunctionValue<'_>,
    ) -> Option<&'static str> {
        self.reason_inner(function, true)
    }

    fn reason_inner(&self, function: FunctionValue<'_>, allow_vm: bool) -> Option<&'static str> {
        let skipped = if allow_vm {
            util::should_skip_function_allowing_eh_and_vm(&function)
        } else {
            util::should_skip_function_allowing_eh(&function)
        };
        if skipped
            || self.attributes.iter().any(|&kind| {
                function
                    .get_enum_attribute(AttributeLoc::Function, kind)
                    .is_some()
            })
            || function
                .get_string_attribute(AttributeLoc::Function, "thunk")
                .is_some()
        {
            return Some("function_exclusion");
        }
        if function
            .get_basic_block_iter()
            .flat_map(|b| b.get_instructions())
            .any(|i| {
                i.get_opcode() == InstructionOpcode::Call
                    && unsafe {
                        LLVMGetTailCallKind(i.as_value_ref())
                            == LLVMTailCallKind::LLVMTailCallKindMustTail
                    }
            })
        {
            return Some("musttail");
        }
        None
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn param_has_capture_restriction(function: FunctionValue<'_>, param_idx: u32) -> bool {
    let nocapture_kind = Attribute::get_named_enum_kind_id("nocapture");
    let captures_kind = Attribute::get_named_enum_kind_id("captures");
    let attr_idx = param_idx + 1;
    let fn_ref = function.as_value_ref();
    unsafe {
        let count = LLVMGetAttributeCountAtIndex(fn_ref, attr_idx);
        if count == 0 {
            return false;
        }
        let mut attrs = vec![std::ptr::null_mut(); count as usize];
        LLVMGetAttributesAtIndex(fn_ref, attr_idx, attrs.as_mut_ptr());
        for attr in attrs {
            if LLVMIsEnumAttribute(attr) != 0 {
                let kind = LLVMGetEnumAttributeKind(attr);
                if kind == nocapture_kind || kind == captures_kind {
                    return true;
                }
            } else if LLVMIsStringAttribute(attr) != 0 {
                let mut len = 0u32;
                let ptr = LLVMGetStringAttributeKind(attr, &mut len);
                if !ptr.is_null() {
                    let bytes = std::slice::from_raw_parts(ptr as *const u8, len as usize);
                    if bytes == b"nocapture" || bytes == b"captures" {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub(super) struct Decoder<'ctx> {
    context: &'ctx Context,
    builder: Builder<'ctx>,
    cache: [Option<(LLVMTypeRef, LLVMValueRef)>; 4],
    attributes: [Attribute; 3],
    marker: u32,
    annotation: MetadataValue<'ctx>,
    opaque_name: &'static CStr,
    decode_name: &'static str,
    opaque_zero: Option<(u64, u32)>,
    fn_zeros: HashMap<usize, Option<[Option<IntValue<'ctx>>; 4]>>,
    fn_zero_counter: u64,
    extra_instructions: usize,
}

impl<'ctx> Decoder<'ctx> {
    pub(super) fn new(
        context: &'ctx Context,
        marker: u32,
        opaque_name: &'static CStr,
        decode_name: &'static str,
    ) -> Self {
        Self {
            context,
            builder: context.create_builder(),
            cache: [None; 4],
            attributes: ["memory", "nounwind", "willreturn"].map(|name| {
                context.create_enum_attribute(Attribute::get_named_enum_kind_id(name), 0)
            }),
            marker,
            annotation: context.metadata_node(&[]),
            opaque_name,
            decode_name,
            opaque_zero: None,
            fn_zeros: HashMap::new(),
            fn_zero_counter: 0,
            extra_instructions: 0,
        }
    }

    /// Enable pure-register MBA opaque-zero mixing (`((x ^ M) + 2*(x & M)) - (x + M) == 0`)
    /// derived once per function entry from an eligible integer or non-captured
    /// AS0 pointer argument. Because `add` does not commute with `xor`, static
    /// decompiler constant propagators cannot fold `(encoded + z) ^ key` back to
    /// the plaintext literal while preserving zero memory, zero globals, zero
    /// startup ctors, and `memory(none)` / `nounwind` / `willreturn`.
    pub(super) fn enable_opaque_zero(&mut self, seed: u64, zero_marker: u32) {
        self.opaque_zero = Some((seed, zero_marker));
    }

    pub(super) fn extra_instructions_added(&self) -> usize {
        self.extra_instructions
    }

    fn opaque_zero_for(
        &mut self,
        before: InstructionValue<'ctx>,
        width: u32,
    ) -> Result<Option<IntValue<'ctx>>> {
        let Some((seed, zero_marker)) = self.opaque_zero else {
            return Ok(None);
        };
        let slot = match width {
            8 => 0,
            16 => 1,
            32 => 2,
            64 => 3,
            _ => return Ok(None),
        };
        let Some(bb) = before.get_parent() else {
            return Ok(None);
        };
        let Some(function) = bb.get_parent() else {
            return Ok(None);
        };
        let fn_key = function.as_value_ref() as usize;
        if !self.fn_zeros.contains_key(&fn_key) {
            let emitted = self.emit_function_entry_zero(function, seed, zero_marker)?;
            self.fn_zeros.insert(fn_key, emitted);
        }
        let Some(Some(lanes)) = self.fn_zeros.get_mut(&fn_key) else {
            return Ok(None);
        };
        if let Some(cached) = lanes[slot] {
            return Ok(Some(cached));
        }
        let Some(z64) = lanes[3] else {
            return Ok(None);
        };
        let z64_inst = z64
            .as_instruction_value()
            .ok_or_else(|| anyhow::anyhow!("opaque zero i64 is not an instruction"))?;
        let Some(after_z64) = z64_inst.get_next_instruction() else {
            return Ok(None);
        };
        let ty = match width {
            8 => self.context.i8_type(),
            16 => self.context.i16_type(),
            32 => self.context.i32_type(),
            64 => self.context.i64_type(),
            _ => return Ok(None),
        };
        self.builder.position_before(&after_z64);
        let truncated = self.builder.build_int_truncate(z64, ty, "lyra.z.w")?;
        if let Some(inst) = truncated.as_instruction_value() {
            let _ = inst.set_metadata(self.annotation, zero_marker);
            self.extra_instructions += 1;
        }
        lanes[slot] = Some(truncated);
        Ok(Some(truncated))
    }

    fn emit_function_entry_zero(
        &mut self,
        function: FunctionValue<'ctx>,
        seed: u64,
        zero_marker: u32,
    ) -> Result<Option<[Option<IntValue<'ctx>>; 4]>> {
        let Some(entry) = function.get_first_basic_block() else {
            return Ok(None);
        };
        // Find the first non-alloca instruction in the entry block so the zero
        // strictly dominates every non-alloca instruction in the function.
        let mut anchor = entry.get_first_instruction();
        while let Some(inst) = anchor {
            if inst.get_opcode() != InstructionOpcode::Alloca {
                break;
            }
            anchor = inst.get_next_instruction();
        }
        let Some(anchor) = anchor else {
            return Ok(None);
        };
        // Prefer an integer argument; otherwise use an AS0 pointer argument
        // without capture restrictions (e.g. Rust `&mut self` / async Future poll).
        let mut chosen_int: Option<IntValue<'ctx>> = None;
        let mut chosen_ptr: Option<BasicValueEnum<'ctx>> = None;
        for (idx, param) in function.get_param_iter().enumerate() {
            match param.get_type() {
                BasicTypeEnum::IntType(it) if (1..=64).contains(&it.get_bit_width()) => {
                    chosen_int = Some(param.into_int_value());
                    break;
                }
                BasicTypeEnum::PointerType(pt)
                    if chosen_ptr.is_none()
                        && pt.get_address_space() == inkwell::AddressSpace::default()
                        && !param_has_capture_restriction(function, idx as u32) =>
                {
                    chosen_ptr = Some(param);
                }
                _ => {}
            }
        }
        if chosen_int.is_none() && chosen_ptr.is_none() {
            return Ok(None);
        }

        self.fn_zero_counter = self.fn_zero_counter.wrapping_add(1);
        let mask_val = splitmix64(seed ^ self.fn_zero_counter.wrapping_mul(0x9e37_79b9_7f4a_7c15))
            | 0x0101_0101_0101_0101;
        let i64_ty = self.context.i64_type();
        let builder = self.context.create_builder();
        builder.position_before(&anchor);

        let annotation = self.annotation;
        let mark = |val: IntValue<'ctx>, extra: &mut usize| {
            if let Some(inst) = val.as_instruction_value() {
                let _ = inst.set_metadata(annotation, zero_marker);
                *extra += 1;
            }
        };

        // Freeze parameter before arithmetic so caller undef/poison never
        // introduces UB into the MBA identity.
        let x64 = if let Some(iv) = chosen_int {
            let frozen = unsafe {
                IntValue::new(LLVMBuildFreeze(
                    builder.as_mut_ptr(),
                    iv.as_value_ref(),
                    c"lyra.z.frz".as_ptr(),
                ))
            };
            mark(frozen, &mut self.extra_instructions);
            if iv.get_type().get_bit_width() == 64 {
                frozen
            } else {
                let ext = builder.build_int_z_extend(frozen, i64_ty, "lyra.z.ext")?;
                mark(ext, &mut self.extra_instructions);
                ext
            }
        } else {
            let pv = chosen_ptr.unwrap();
            let frozen_ptr = unsafe {
                LLVMBuildFreeze(
                    builder.as_mut_ptr(),
                    pv.as_value_ref(),
                    c"lyra.z.pfrz".as_ptr(),
                )
            };
            if let Some(inst) = unsafe { InstructionValue::new(frozen_ptr) }.into() {
                let _ = inst.set_metadata(self.annotation, zero_marker);
                self.extra_instructions += 1;
            }
            let as_int = unsafe {
                IntValue::new(LLVMBuildPtrToInt(
                    builder.as_mut_ptr(),
                    frozen_ptr,
                    i64_ty.as_type_ref(),
                    c"lyra.z.p2i".as_ptr(),
                ))
            };
            mark(as_int, &mut self.extra_instructions);
            as_int
        };

        let m_const = i64_ty.const_int(mask_val, false);
        let nm_const = i64_ty.const_int(!mask_val, false);
        let one = i64_ty.const_int(1, false);
        let mix_hash = splitmix64(mask_val ^ seed ^ 0x5a17_4c39_d1e8_6b2f);
        let variant = (mix_hash % 6) as u8;
        let flip_sub = ((mix_hash >> 8) & 1) != 0;

        // Polymorphic 6-family exact mod-2^64 MBA zero identities (all <= 7 IR insns + 1 barrier):
        //   v0: ((x ^ M) + 2*(x & M))   - (x + M) == 0
        //   v1: ((x | M) + (x & M))     - (x + M) == 0
        //   v2: ((x | M) - (~x & M))    - x       == 0
        //   v3: ((x & M) + (x & ~M))    - x       == 0
        //   v4: ((x ^ M) - 2*(~x & M))  - (x - M) == 0
        //   v5: (2*(x | M) - (x ^ M))   - (x + M) == 0
        let (lhs, rhs) = match variant {
            0 => {
                let xr = builder.build_xor(x64, m_const, "lyra.z.v0.xr")?;
                mark(xr, &mut self.extra_instructions);
                let an = builder.build_and(x64, m_const, "lyra.z.v0.an")?;
                mark(an, &mut self.extra_instructions);
                let sh = builder.build_left_shift(an, one, "lyra.z.v0.sh")?;
                mark(sh, &mut self.extra_instructions);
                let l = builder.build_int_add(xr, sh, "lyra.z.v0.l")?;
                mark(l, &mut self.extra_instructions);
                let r = builder.build_int_add(x64, m_const, "lyra.z.v0.r")?;
                mark(r, &mut self.extra_instructions);
                (l, r)
            }
            1 => {
                let orv = builder.build_or(x64, m_const, "lyra.z.v1.or")?;
                mark(orv, &mut self.extra_instructions);
                let an = builder.build_and(x64, m_const, "lyra.z.v1.an")?;
                mark(an, &mut self.extra_instructions);
                let l = builder.build_int_add(orv, an, "lyra.z.v1.l")?;
                mark(l, &mut self.extra_instructions);
                let r = builder.build_int_add(x64, m_const, "lyra.z.v1.r")?;
                mark(r, &mut self.extra_instructions);
                (l, r)
            }
            2 => {
                let orv = builder.build_or(x64, m_const, "lyra.z.v2.or")?;
                mark(orv, &mut self.extra_instructions);
                let nx = builder.build_not(x64, "lyra.z.v2.nx")?;
                mark(nx, &mut self.extra_instructions);
                let an = builder.build_and(nx, m_const, "lyra.z.v2.an")?;
                mark(an, &mut self.extra_instructions);
                let l = builder.build_int_sub(orv, an, "lyra.z.v2.l")?;
                mark(l, &mut self.extra_instructions);
                (l, x64)
            }
            3 => {
                let a1 = builder.build_and(x64, m_const, "lyra.z.v3.a1")?;
                mark(a1, &mut self.extra_instructions);
                let a2 = builder.build_and(x64, nm_const, "lyra.z.v3.a2")?;
                mark(a2, &mut self.extra_instructions);
                let l = builder.build_int_add(a1, a2, "lyra.z.v3.l")?;
                mark(l, &mut self.extra_instructions);
                (l, x64)
            }
            4 => {
                let xr = builder.build_xor(x64, m_const, "lyra.z.v4.xr")?;
                mark(xr, &mut self.extra_instructions);
                let nx = builder.build_not(x64, "lyra.z.v4.nx")?;
                mark(nx, &mut self.extra_instructions);
                let an = builder.build_and(nx, m_const, "lyra.z.v4.an")?;
                mark(an, &mut self.extra_instructions);
                let sh = builder.build_left_shift(an, one, "lyra.z.v4.sh")?;
                mark(sh, &mut self.extra_instructions);
                let l = builder.build_int_sub(xr, sh, "lyra.z.v4.l")?;
                mark(l, &mut self.extra_instructions);
                let r = builder.build_int_sub(x64, m_const, "lyra.z.v4.r")?;
                mark(r, &mut self.extra_instructions);
                (l, r)
            }
            _ => {
                let orv = builder.build_or(x64, m_const, "lyra.z.v5.or")?;
                mark(orv, &mut self.extra_instructions);
                let sh = builder.build_left_shift(orv, one, "lyra.z.v5.sh")?;
                mark(sh, &mut self.extra_instructions);
                let xr = builder.build_xor(x64, m_const, "lyra.z.v5.xr")?;
                mark(xr, &mut self.extra_instructions);
                let l = builder.build_int_sub(sh, xr, "lyra.z.v5.l")?;
                mark(l, &mut self.extra_instructions);
                let r = builder.build_int_add(x64, m_const, "lyra.z.v5.r")?;
                mark(r, &mut self.extra_instructions);
                (l, r)
            }
        };
        let bar = self.emit_barrier_with_raw_builder(builder.as_mut_ptr(), lhs)?;
        if let Some(inst) = bar.as_instruction_value() {
            // Re-tag barrier with zero_marker (and clear self.marker if distinct).
            if zero_marker != self.marker {
                unsafe {
                    LLVMSetMetadata(inst.as_value_ref(), self.marker, std::ptr::null_mut());
                }
            }
            let _ = inst.set_metadata(self.annotation, zero_marker);
            self.extra_instructions += 1;
        }
        let z64 = if flip_sub {
            builder.build_int_sub(rhs, bar, "lyra.z")?
        } else {
            builder.build_int_sub(bar, rhs, "lyra.z")?
        };
        mark(z64, &mut self.extra_instructions);

        Ok(Some([None, None, None, Some(z64)]))
    }

    pub(super) fn emit(
        &mut self,
        before: InstructionValue<'ctx>,
        ty: IntType<'ctx>,
        bits: u64,
        rng: &mut impl RngExt,
    ) -> Result<IntValue<'ctx>> {
        let width = ty.get_bit_width();
        let mask = u64::MAX >> (64 - width);
        let mut key = rng.random::<u64>() & mask;
        // Preserve the original constant-blinding draw and bounded adjustment:
        // neither the key nor the encoded literal is zero.
        while key == 0 || key == bits {
            key = key.wrapping_add(1) & mask;
        }
        self.emit_value(before, ty.const_int(bits ^ key, false), key)
    }

    pub(super) fn emit_barrier(
        &mut self,
        before: InstructionValue<'ctx>,
        encoded: IntValue<'ctx>,
    ) -> Result<IntValue<'ctx>> {
        self.builder.position_before(&before);
        let builder_ptr = self.builder.as_mut_ptr();
        self.emit_barrier_with_raw_builder(builder_ptr, encoded)
    }

    pub(super) fn emit_barrier_at(
        &mut self,
        builder: &Builder<'ctx>,
        encoded: IntValue<'ctx>,
    ) -> Result<IntValue<'ctx>> {
        self.emit_barrier_with_raw_builder(builder.as_mut_ptr(), encoded)
    }

    fn emit_barrier_with_raw_builder(
        &mut self,
        builder_ptr: llvm_sys::prelude::LLVMBuilderRef,
        encoded: IntValue<'ctx>,
    ) -> Result<IntValue<'ctx>> {
        let ty = encoded.get_type();
        let slot = match ty.get_bit_width() {
            8 => 0,
            16 => 1,
            32 => 2,
            64 => 3,
            _ => anyhow::bail!("unsupported dynamic decoder width"),
        };
        let (fn_ty, asm) = *self.cache[slot].get_or_insert_with(|| {
            let fn_ty = ty.fn_type(&[ty.into()], false).as_type_ref();
            let asm = unsafe {
                LLVMGetInlineAsm(
                    fn_ty,
                    c"".as_ptr(),
                    0,
                    c"=r,0".as_ptr(),
                    4,
                    0,
                    0,
                    LLVMInlineAsmDialect::LLVMInlineAsmDialectATT,
                    0,
                )
            };
            (fn_ty, asm)
        });
        let mut encoded = encoded.as_value_ref();
        let raw = unsafe {
            LLVMBuildCall2(
                builder_ptr,
                fn_ty,
                asm,
                &mut encoded,
                1,
                self.opaque_name.as_ptr(),
            )
        };
        // memory(none) is encoded by zero, not the old readnone attribute.
        // No returned attribute: that would expose the identity to LLVM.
        for attribute in self.attributes {
            unsafe {
                LLVMAddCallSiteAttribute(raw, LLVMAttributeFunctionIndex, attribute.as_mut_ptr())
            };
        }
        unsafe { LLVMSetMetadata(raw, self.marker, self.annotation.as_value_ref()) };
        Ok(unsafe { IntValue::new(raw) })
    }

    /// Compact 2-instruction tied-register XOR decode for a constant `i32`
    /// index at the current builder position (`asm ""` + `xor`, zero `sub` /
    /// `mul`). Retains `self.marker` and `self.opaque_name` / `self.decode_name`
    /// while halving x86-64/AArch64 instruction size vs full affine decoding.
    pub(super) fn emit_xor_u32_decode_at(
        &mut self,
        builder: &Builder<'ctx>,
        encoded: IntValue<'ctx>,
        key: u32,
    ) -> Result<IntValue<'ctx>> {
        let ty = encoded.get_type();
        anyhow::ensure!(
            ty.get_bit_width() == 32,
            "emit_xor_u32_decode_at requires i32"
        );
        let opaque = self.emit_barrier_at(builder, encoded)?;
        let decoded = builder.build_xor(
            opaque,
            ty.const_int(u64::from(key), false),
            self.decode_name,
        )?;
        if let Some(inst) = decoded.as_instruction_value() {
            inst.set_metadata(self.annotation, self.marker)?;
        }
        Ok(decoded)
    }

    /// 4-instruction polymorphic full-word nonlinear Klimov–Shamir T-function decode
    /// at the current builder position (`barrier`, `mul u, u`, `or|and sq, C`, `add|sub|xor u, mix`).
    pub(super) fn emit_tfunc_u32_decode_at(
        &mut self,
        builder: &Builder<'ctx>,
        encoded: IntValue<'ctx>,
        tf: TFunctionU32,
    ) -> Result<IntValue<'ctx>> {
        let ty = encoded.get_type();
        anyhow::ensure!(
            ty.get_bit_width() == 32,
            "emit_tfunc_u32_decode_at requires i32"
        );
        let opaque = self.emit_barrier_at(builder, encoded)?;
        let sq = builder.build_int_mul(opaque, opaque, "idx_sq")?;
        if let Some(inst) = sq.as_instruction_value() {
            inst.set_metadata(self.annotation, self.marker)?;
        }
        let c_val = ty.const_int(u64::from(tf.c), false);
        let mix_name = match tf.variant {
            0 => "idx_mix.v0",
            1 => "idx_mix.v1",
            2 => "idx_mix.v2",
            3 => "idx_mix.v3",
            4 => "idx_mix.v4",
            _ => "idx_mix.v5",
        };
        let mix = if tf.variant < 3 {
            builder.build_or(sq, c_val, mix_name)?
        } else {
            builder.build_and(sq, c_val, mix_name)?
        };
        if let Some(inst) = mix.as_instruction_value() {
            inst.set_metadata(self.annotation, self.marker)?;
        }
        let decoded = match tf.variant % 3 {
            0 => builder.build_int_add(opaque, mix, self.decode_name)?,
            1 => builder.build_int_sub(opaque, mix, self.decode_name)?,
            _ => builder.build_xor(opaque, mix, self.decode_name)?,
        };
        if let Some(inst) = decoded.as_instruction_value() {
            inst.set_metadata(self.annotation, self.marker)?;
        }
        Ok(decoded)
    }

    /// Wrap a runtime or constant integer in the register-only barrier (plus
    /// optional opaque-zero mix) without emitting the final `xor` decoder.
    pub(super) fn emit_opaque_operand(
        &mut self,
        before: InstructionValue<'ctx>,
        encoded: IntValue<'ctx>,
    ) -> Result<IntValue<'ctx>> {
        let ty = encoded.get_type();
        let zero_w = self.opaque_zero_for(before, ty.get_bit_width())?;
        let opaque = self.emit_barrier(before, encoded)?;
        let dbg_kind = self.context.get_kind_id("dbg");
        let before_dbg = unsafe { LLVMGetMetadata(before.as_value_ref(), dbg_kind) };
        if !before_dbg.is_null() {
            if let Some(op_inst) = opaque.as_instruction_value() {
                unsafe { LLVMSetMetadata(op_inst.as_value_ref(), dbg_kind, before_dbg) };
            }
        }
        let xor_lhs = if let (Some(z), Some((_, zero_marker))) = (zero_w, self.opaque_zero) {
            let mixed = self.builder.build_int_add(opaque, z, "decode.mix")?;
            if let Some(mix_inst) = mixed.as_instruction_value() {
                let _ = mix_inst.set_metadata(self.annotation, zero_marker);
                if !before_dbg.is_null() {
                    unsafe { LLVMSetMetadata(mix_inst.as_value_ref(), dbg_kind, before_dbg) };
                }
                self.extra_instructions += 1;
            }
            mixed
        } else {
            opaque
        };
        Ok(xor_lhs)
    }

    /// Decode a runtime integer without consuming randomness. The caller owns
    /// the encoding and supplies the exact key; literal consumers retain their
    /// historical draw/adjustment sequence in `emit`.
    pub(super) fn emit_value(
        &mut self,
        before: InstructionValue<'ctx>,
        encoded: IntValue<'ctx>,
        key: u64,
    ) -> Result<IntValue<'ctx>> {
        let ty = encoded.get_type();
        let xor_lhs = self.emit_opaque_operand(before, encoded)?;
        let dbg_kind = self.context.get_kind_id("dbg");
        let before_dbg = unsafe { LLVMGetMetadata(before.as_value_ref(), dbg_kind) };
        let decoded =
            self.builder
                .build_xor(xor_lhs, ty.const_int(key, false), self.decode_name)?;
        let dec_inst = decoded.as_instruction_value().unwrap();
        dec_inst.set_metadata(self.annotation, self.marker)?;
        if !before_dbg.is_null() {
            unsafe { LLVMSetMetadata(dec_inst.as_value_ref(), dbg_kind, before_dbg) };
        }
        Ok(decoded)
    }
}
