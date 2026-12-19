// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Zero-trace LLVM IR extraction and scrubbing for source-level Lyra function
// annotations:
//   1. Rust proc-macro carrier (`lyra-macros`): comment-only inline-asm
//      `call void asm sideeffect "/* lyra.attr:<payload> */", ""()`
//   2. C/C++ header carrier (`include/lyra.h`): Clang `@llvm.global.annotations`
//      entries with string prefix `"lyra:<payload>"`.

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/CBindingWrapping.h"
#include <cstddef>
#include <cstdint>
#include <string>

using namespace llvm;

namespace {

using LyraAnnotationCallback = void (*)(LLVMValueRef FnRef, const char *Payload,
                                        size_t PayloadLen, uint32_t SourceKind,
                                        void *Ctx);

constexpr StringLiteral RustMarkerPrefix = "/* lyra.attr:";
constexpr StringLiteral RustMarkerSuffix = "*/";
constexpr StringLiteral ClangMarkerPrefix = "lyra:";

bool extractCStringGlobal(Constant *C, StringRef &Out,
                          GlobalVariable *&OutGV) {
  if (!C)
    return false;
  OutGV = dyn_cast<GlobalVariable>(C->stripPointerCasts());
  if (!OutGV || !OutGV->hasInitializer())
    return false;
  auto *CDS = dyn_cast<ConstantDataSequential>(OutGV->getInitializer());
  if (!CDS || !CDS->isCString())
    return false;
  Out = CDS->getAsCString();
  return true;
}

} // namespace

extern "C" int32_t lyra_extract_annotations(LLVMModuleRef ModRef,
                                            uint32_t StripMarkers,
                                            LyraAnnotationCallback Callback,
                                            void *Ctx) {
  if (!ModRef || !Callback || StripMarkers > 1)
    return -1;
  Module *M = unwrap(ModRef);
  if (!M)
    return -1;

  // 1. Scan defined functions for zero-byte Rust inline-asm comment markers.
  for (Function &F : *M) {
    if (F.isDeclaration())
      continue;
    for (BasicBlock &BB : F) {
      for (Instruction &I : make_early_inc_range(BB)) {
        auto *CI = dyn_cast<CallInst>(&I);
        if (!CI || !CI->isInlineAsm() || !CI->getType()->isVoidTy() ||
            CI->arg_size() != 0 || CI->hasOperandBundles())
          continue;
        auto *IA = dyn_cast<InlineAsm>(CI->getCalledOperand());
        if (!IA || !IA->getConstraintString().empty())
          continue;
        StringRef Raw = StringRef(IA->getAsmString()).trim();
        if (!Raw.starts_with(RustMarkerPrefix) ||
            !Raw.ends_with(RustMarkerSuffix))
          continue;
        StringRef Payload = Raw.drop_front(RustMarkerPrefix.size())
                                .drop_back(RustMarkerSuffix.size())
                                .trim();
        Callback(wrap(&F), Payload.data(), Payload.size(), /*SourceKind=*/0u,
                 Ctx);
        if (StripMarkers != 0)
          CI->eraseFromParent();
      }
    }
  }

  // 2. Scan Clang `@llvm.global.annotations` for `lyra:` function entries.
  GlobalVariable *AnnGV = M->getGlobalVariable("llvm.global.annotations");
  if (AnnGV && AnnGV->hasInitializer()) {
    if (auto *Arr = dyn_cast<ConstantArray>(AnnGV->getInitializer())) {
      SmallVector<Constant *, 16> Kept;
      SmallPtrSet<GlobalVariable *, 32> DeadMetaCandidates;
      bool ConsumedAny = false;
      for (unsigned I = 0, E = Arr->getNumOperands(); I != E; ++I) {
        Constant *Elem = Arr->getOperand(I);
        auto *CS = dyn_cast<ConstantStruct>(Elem);
        if (!CS || CS->getNumOperands() < 2) {
          Kept.push_back(Elem);
          continue;
        }
        auto *TargetFn =
            dyn_cast<Function>(CS->getOperand(0)->stripPointerCasts());
        StringRef AnnStr;
        GlobalVariable *StrGV = nullptr;
        if (TargetFn &&
            extractCStringGlobal(CS->getOperand(1), AnnStr, StrGV) &&
            AnnStr.starts_with(ClangMarkerPrefix)) {
          if (!TargetFn->isDeclaration()) {
            StringRef Payload =
                AnnStr.drop_front(ClangMarkerPrefix.size()).trim();
            Callback(wrap(TargetFn), Payload.data(), Payload.size(),
                     /*SourceKind=*/1u, Ctx);
          }
          ConsumedAny = true;
          if (StrGV)
            DeadMetaCandidates.insert(StrGV);
          if (CS->getNumOperands() >= 3) {
            if (auto *FileGV = dyn_cast<GlobalVariable>(
                    CS->getOperand(2)->stripPointerCasts()))
              DeadMetaCandidates.insert(FileGV);
          }
        } else {
          Kept.push_back(Elem);
        }
      }

      if (StripMarkers != 0 && ConsumedAny && AnnGV->use_empty()) {
        if (Kept.empty()) {
          AnnGV->eraseFromParent();
        } else {
          ArrayType *NewArrTy =
              ArrayType::get(Arr->getType()->getElementType(), Kept.size());
          Constant *NewInit = ConstantArray::get(NewArrTy, Kept);
          std::string SavedName = AnnGV->getName().str();
          AnnGV->setName("");
          auto *NewGV = new GlobalVariable(
              *M, NewArrTy, AnnGV->isConstant(), AnnGV->getLinkage(), NewInit,
              SavedName, AnnGV, AnnGV->getThreadLocalMode(),
              AnnGV->getAddressSpace());
          NewGV->copyAttributesFrom(AnnGV);
          AnnGV->eraseFromParent();
        }
        for (GlobalVariable *GV : DeadMetaCandidates) {
          GV->removeDeadConstantUsers();
          if (GV->use_empty() && GV->hasLocalLinkage() &&
              GV->getSection() == "llvm.metadata") {
            GV->eraseFromParent();
          }
        }
      }
    }
  }

  return 0;
}
