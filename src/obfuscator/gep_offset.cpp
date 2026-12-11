// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "llvm-c/Core.h"
#include "llvm/ADT/APInt.h"
#include "llvm/ADT/MapVector.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/CBindingWrapping.h"
#include <cstdint>

using namespace llvm;

// Rust owns target/layout checks, exclusions, selection, budgets, and decoding.
// These reason values are shared with gep_offset.rs; outputs are set only for
// eligible instructions. Constant expressions are deliberately not accepted.
extern "C" uint32_t lyra_gep_offset_plan(LLVMValueRef Value,
                                         uint32_t *Width, uint64_t *Bits) {
  auto *GEP = dyn_cast<GetElementPtrInst>(unwrap(Value));
  if (!GEP || !GEP->getType()->isPointerTy() ||
      !GEP->getPointerOperandType()->isPointerTy())
    return 1; // unsupported_shape
  if (GEP->getPointerAddressSpace() != 0)
    return 2; // address_space
  const DataLayout &DL = GEP->getModule()->getDataLayout();
  // Valid LLVM AS0 layouts cannot have unstable representations or external
  // state. Do not use the broader "non-integral" predicate: it also includes
  // ordinary narrower index widths, whose GEP arithmetic we preserve.
  Type *Source = GEP->getSourceElementType();
  if (!Source->isSized() || DL.getTypeAllocSize(Source).isScalable())
    return 3; // unsupported_type
  if (!GEP->hasAllConstantIndices())
    return 4; // dynamic_indices
  unsigned PointerWidth = DL.getPointerSizeInBits(0);
  unsigned IndexWidth = DL.getIndexSizeInBits(0);
  if ((PointerWidth != 32 && PointerWidth != 64) ||
      (IndexWidth != 32 && IndexWidth != 64))
    return 5; // unsupported_width

  // GEP indices are sign-extended/truncated to the DataLayout INDEX width,
  // which need not equal either their source width or the pointer width.
  // APInt arithmetic retains exactly LLVM's modulo offset semantics, including
  // source indices wider than 64 bits and overflowing element-size products.
  APInt Offset(IndexWidth, 0);
  if (!GEP->accumulateConstantOffset(DL, Offset))
    return 6; // unsupported_offset
  if (Offset.isZero())
    return 7; // zero_offset
  *Width = IndexWidth;
  *Bits = Offset.getZExtValue();
  return 0;
}

// Called only with a planned, live GEP and an index-width integer decoder.
// A byte GEP keeps the original base and provenance; there is no pointer/int
// conversion. On defined inputs the original no-wrap constraints imply those
// of the accumulated byte offset. We do not promise to preserve poison on an
// input for which an original intermediate index already violated its flags.
extern "C" LLVMValueRef lyra_gep_offset_replace(LLVMValueRef Original,
                                                LLVMValueRef Decoded) {
  auto *GEP = cast<GetElementPtrInst>(unwrap(Original));
  auto *Replacement = GetElementPtrInst::Create(
      Type::getInt8Ty(GEP->getContext()), GEP->getPointerOperand(),
      {unwrap(Decoded)}, GEP->getNoWrapFlags(), "", GEP->getIterator());
  Replacement->copyMetadata(*GEP);
  Replacement->setDebugLoc(GEP->getDebugLoc());
  Replacement->adoptDbgRecords(GEP->getParent(), GEP->getIterator(), false);
  Replacement->takeName(GEP);
  GEP->replaceAllUsesWith(Replacement);
  GEP->eraseFromParent();
  return wrap(Replacement);
}

// Keep struct layout and reason codes strictly in sync with gep_offset.rs.
struct DynamicGepPlan {
  uint32_t index_width;
  uint32_t term_count;
  uint8_t has_const_offset;
  uint8_t clear_nuw;
  uint64_t const_offset;
  LLVMValueRef term_idx[2];
  uint64_t term_stride[2];
};

extern "C" uint32_t lyra_gep_dynamic_plan(LLVMValueRef ValueRef,
                                          DynamicGepPlan *Out) {
  if (!Out)
    return 1;
  *Out = {};
  auto *GEP = dyn_cast<GetElementPtrInst>(unwrap(ValueRef));
  if (!GEP || !GEP->getType()->isPointerTy() ||
      !GEP->getPointerOperandType()->isPointerTy())
    return 1; // unsupported_shape
  if (GEP->getPointerAddressSpace() != 0)
    return 2; // address_space
  const DataLayout &DL = GEP->getModule()->getDataLayout();
  Type *Source = GEP->getSourceElementType();
  if (!Source->isSized() || DL.getTypeAllocSize(Source).isScalable())
    return 3; // unsupported_type
  unsigned PointerWidth = DL.getPointerSizeInBits(0);
  unsigned IndexWidth = DL.getIndexSizeInBits(0);
  if ((PointerWidth != 32 && PointerWidth != 64) ||
      (IndexWidth != 32 && IndexWidth != 64))
    return 5; // unsupported_width

  SmallMapVector<Value *, APInt, 4> VarOffsets;
  APInt ConstOffset(IndexWidth, 0);
  if (!GEP->collectOffset(DL, IndexWidth, VarOffsets, ConstOffset))
    return 6; // unsupported_offset
  if (VarOffsets.empty())
    return 4; // handled by constant path
  if (VarOffsets.size() > 2)
    return 8; // dynamic_term_budget

  bool NonTrivial = !ConstOffset.isZero();
  uint32_t Count = 0;
  for (const auto &Entry : VarOffsets) {
    Value *Idx = Entry.first;
    const APInt &Stride = Entry.second;
    auto *IT = dyn_cast<IntegerType>(Idx->getType());
    if (!IT || IT->getBitWidth() == 0 || IT->getBitWidth() > 64 ||
        isa<UndefValue>(Idx))
      return 6; // unsupported_offset
    if (Stride.isZero())
      continue;
    if (Stride != 1)
      NonTrivial = true;
    Out->term_idx[Count] = wrap(Idx);
    Out->term_stride[Count] = Stride.getZExtValue();
    ++Count;
  }
  if (Count == 0)
    return 7; // zero_offset
  if (!NonTrivial)
    return 9; // unit_stride_zero_offset

  Out->index_width = IndexWidth;
  Out->term_count = Count;
  Out->has_const_offset = ConstOffset.isZero() ? 0 : 1;
  // If the constant offset is signed-negative alongside dynamic terms, drop
  // nuw on the collapsed i8 GEP so unsigned wrap poison is never strengthened.
  Out->clear_nuw = ConstOffset.isNegative() ? 1 : 0;
  Out->const_offset = ConstOffset.getZExtValue();
  return 0;
}

extern "C" LLVMValueRef lyra_gep_dynamic_replace(LLVMValueRef Original,
                                                 LLVMValueRef ByteOffset,
                                                 uint8_t ClearNuw) {
  auto *GEP = cast<GetElementPtrInst>(unwrap(Original));
  GEPNoWrapFlags Flags = GEP->getNoWrapFlags();
  if (ClearNuw)
    Flags = Flags.withoutNoUnsignedWrap();
  auto *Replacement = GetElementPtrInst::Create(
      Type::getInt8Ty(GEP->getContext()), GEP->getPointerOperand(),
      {unwrap(ByteOffset)}, Flags, "", GEP->getIterator());
  Replacement->copyMetadata(*GEP);
  Replacement->setDebugLoc(GEP->getDebugLoc());
  Replacement->adoptDbgRecords(GEP->getParent(), GEP->getIterator(), false);
  Replacement->takeName(GEP);
  GEP->replaceAllUsesWith(Replacement);
  GEP->eraseFromParent();
  return wrap(Replacement);
}
