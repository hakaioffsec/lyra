// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "llvm-c/Core.h"
#include "llvm/ADT/APInt.h"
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
