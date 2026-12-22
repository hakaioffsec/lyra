// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared register-only identity barrier. Keep key selection and emitted IR in
//! one place: consumers supply their own marker, names, RNG, and site budgets.

use anyhow::Result;
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::builder::Builder;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::types::{AsTypeRef, IntType};
use inkwell::values::{
    AsValueRef, BasicValue, FunctionValue, InstructionOpcode, InstructionValue, IntValue,
    MetadataValue,
};
use llvm_sys::core::*;
use llvm_sys::prelude::{LLVMTypeRef, LLVMValueRef};
use llvm_sys::{LLVMAttributeFunctionIndex, LLVMInlineAsmDialect, LLVMTailCallKind};
use rand::RngExt;
use std::ffi::CStr;

use super::util;

pub(super) fn mod_inv_u32(a: u32) -> u32 {
    debug_assert!(a & 1 == 1, "mod_inv_u32 requires an odd multiplier");
    let mut x = 1u32;
    for _ in 0..5 {
        x = x.wrapping_mul(2u32.wrapping_sub(a.wrapping_mul(x)));
    }
    debug_assert_eq!(a.wrapping_mul(x), 1);
    x
}

#[derive(Clone, Copy)]
pub(super) struct AffineU32 {
    pub mul: u32,
    pub mul_inv: u32,
    pub bias: u32,
    pub mask: u32,
}

impl AffineU32 {
    pub(super) fn random(rng: &mut impl RngExt) -> Self {
        let mut mul = rng.random::<u32>() | 1;
        if mul == 1 {
            mul = 3;
        }
        let bias = rng.random::<u32>() | 1;
        let mask = rng.random::<u32>() | 1;
        Self {
            mul,
            mul_inv: mod_inv_u32(mul),
            bias,
            mask,
        }
    }

    pub(super) fn encode(self, slot: u32) -> u32 {
        slot.wrapping_mul(self.mul).wrapping_add(self.bias) ^ self.mask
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

    pub(super) fn reason(&self, function: FunctionValue<'_>) -> Option<&'static str> {
        self.reason_inner(function, false, false)
    }

    pub(super) fn reason_allowing_eh(&self, function: FunctionValue<'_>) -> Option<&'static str> {
        self.reason_inner(function, true, false)
    }

    pub(super) fn reason_allowing_eh_and_vm(
        &self,
        function: FunctionValue<'_>,
    ) -> Option<&'static str> {
        self.reason_inner(function, true, true)
    }

    fn reason_inner(
        &self,
        function: FunctionValue<'_>,
        allow_eh: bool,
        allow_vm: bool,
    ) -> Option<&'static str> {
        let skipped = match (allow_eh, allow_vm) {
            (true, true) => util::should_skip_function_allowing_eh_and_vm(&function),
            (true, false) => util::should_skip_function_allowing_eh(&function),
            (false, true) => util::should_skip_function_allowing_vm(&function),
            (false, false) => util::should_skip_function(&function),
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

pub(super) struct Decoder<'ctx> {
    builder: Builder<'ctx>,
    cache: [Option<(LLVMTypeRef, LLVMValueRef)>; 4],
    attributes: [Attribute; 3],
    marker: u32,
    annotation: MetadataValue<'ctx>,
    opaque_name: &'static CStr,
    decode_name: &'static str,
}

impl<'ctx> Decoder<'ctx> {
    pub(super) fn new(
        context: &'ctx Context,
        marker: u32,
        opaque_name: &'static CStr,
        decode_name: &'static str,
    ) -> Self {
        Self {
            builder: context.create_builder(),
            cache: [None; 4],
            attributes: ["memory", "nounwind", "willreturn"].map(|name| {
                context.create_enum_attribute(Attribute::get_named_enum_kind_id(name), 0)
            }),
            marker,
            annotation: context.metadata_node(&[]),
            opaque_name,
            decode_name,
        }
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

    pub(super) fn emit_affine_u32_decode_at(
        &mut self,
        builder: &Builder<'ctx>,
        encoded: IntValue<'ctx>,
        affine: AffineU32,
    ) -> Result<IntValue<'ctx>> {
        let ty = encoded.get_type();
        anyhow::ensure!(
            ty.get_bit_width() == 32,
            "emit_affine_u32_decode_at requires i32"
        );
        let opaque = self.emit_barrier_at(builder, encoded)?;
        let unmasked = builder.build_xor(
            opaque,
            ty.const_int(u64::from(affine.mask), false),
            "idx_unmask",
        )?;
        if let Some(inst) = unmasked.as_instruction_value() {
            inst.set_metadata(self.annotation, self.marker)?;
        }
        let unbiased = builder.build_int_sub(
            unmasked,
            ty.const_int(u64::from(affine.bias), false),
            "idx_unbias",
        )?;
        if let Some(inst) = unbiased.as_instruction_value() {
            inst.set_metadata(self.annotation, self.marker)?;
        }
        let decoded = builder.build_int_mul(
            unbiased,
            ty.const_int(u64::from(affine.mul_inv), false),
            self.decode_name,
        )?;
        if let Some(inst) = decoded.as_instruction_value() {
            inst.set_metadata(self.annotation, self.marker)?;
        }
        Ok(decoded)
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
        let opaque = self.emit_barrier(before, encoded)?;
        let decoded = self
            .builder
            .build_xor(opaque, ty.const_int(key, false), self.decode_name)?;
        decoded
            .as_instruction_value()
            .unwrap()
            .set_metadata(self.annotation, self.marker)?;
        Ok(decoded)
    }
}
