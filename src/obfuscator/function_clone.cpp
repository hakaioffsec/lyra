// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "llvm-c/Core.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Transforms/Utils/Cloning.h"
#include <cstdint>
#include <limits>

using namespace llvm;

namespace {
// Keep these values in sync with function_clone.rs. InvariantFailure is an
// error, not an eligibility skip, and must never silently disable this pass.
enum Reason : uint32_t {
  Success = 0,
  NonlocalLinkage = 1,
  UnsafeFunction = 2,
  UnsupportedUse = 3,
  InsufficientCalls = 4,
  InvariantFailure = 5,
};

bool unsafeFunction(const Function &F) {
  // Call-free leaves with an attached frontend personality (common in rustc and
  // C++ `-fexceptions` IR) have no invokes/EH pads and are safe to clone.
  if (!F.hasExactDefinition() || F.isInterposable() || F.hasComdat() ||
      F.hasSection() || F.hasGC() || F.isVarArg() ||
      F.getAddressSpace() != 0 || F.hasPrefixData() || F.hasPrologueData() ||
      F.hasFnAttribute("lyra.no_obfuscate"))
    return true;
  if (F.getCallingConv() != CallingConv::C &&
      F.getCallingConv() != CallingConv::Fast &&
      F.getCallingConv() != CallingConv::Cold)
    return true;
  if (F.hasFnAttribute(Attribute::Naked) ||
      F.hasFnAttribute(Attribute::ReturnsTwice) ||
      F.hasFnAttribute(Attribute::Convergent) ||
      F.hasFnAttribute(Attribute::PresplitCoroutine) ||
      F.hasFnAttribute(Attribute::NoDuplicate) || F.hasFnAttribute("thunk"))
    return true;
  for (const Argument &A : F.args())
    if (A.hasAttribute(Attribute::InAlloca) ||
        A.hasAttribute(Attribute::Preallocated) ||
        A.hasAttribute(Attribute::SwiftError) ||
        A.hasAttribute(Attribute::SwiftAsync) ||
        A.hasAttribute(Attribute::Nest))
      return true;
  for (const BasicBlock &BB : F) {
    if (BB.hasAddressTaken() || BB.isEHPad())
      return true;
    for (const Instruction &I : BB) {
      // Reject every call, including intrinsics: this also excludes recursion,
      // inline assembly, stack/frame inspection, coroutines and statepoints.
      if (isa<CallBase, IndirectBrInst, ResumeInst, CatchReturnInst,
              CleanupReturnInst, CatchSwitchInst, VAArgInst>(I))
        return true;
      if (const auto *A = dyn_cast<AllocaInst>(&I))
        if (!A->isStaticAlloca() || A->isUsedWithInAlloca() || A->isSwiftError() ||
            A->getAddressSpace() != 0)
          return true;
    }
  }
  return false;
}

Reason checkCalls(const Function &F, uint64_t &Count) {
  Count = 0;
  for (const Use &U : F.uses()) {
    const auto *CB = dyn_cast<CallBase>(U.getUser());
    if (!CB || (!isa<CallInst>(CB) && !isa<InvokeInst>(CB)) ||
        !CB->isCallee(&U) || CB->getCalledFunction() != &F ||
        CB->getFunctionType() != F.getFunctionType() ||
        CB->getCallingConv() != F.getCallingConv() ||
        (isa<CallInst>(CB) && cast<CallInst>(CB)->isMustTailCall()) ||
        CB->hasOperandBundles() || CB->isConvergent() ||
        CB->hasFnAttr(Attribute::ReturnsTwice) ||
        CB->hasFnAttr(Attribute::NoDuplicate) ||
        CB->getMetadata(LLVMContext::MD_callees) ||
        CB->getMetadata(LLVMContext::MD_prof) ||
        CB->getMetadata(LLVMContext::MD_callee_type))
      return UnsupportedUse;
    // Rewriting even one callee operand can break COMDAT ExactMatch/SameSize,
    // or make a discardable definition depend on a TU-private randomized clone.
    const Function *Caller = CB->getFunction();
    if (Caller->hasFnAttribute("lyra.no_obfuscate") || Caller->hasComdat() ||
        (!Caller->hasLocalLinkage() && !Caller->hasExternalLinkage()))
      return UnsupportedUse;
    for (unsigned I = 0; I != CB->arg_size(); ++I)
      if (CB->paramHasAttr(I, Attribute::InAlloca) ||
          CB->paramHasAttr(I, Attribute::Preallocated) ||
          CB->paramHasAttr(I, Attribute::SwiftError) ||
          CB->paramHasAttr(I, Attribute::SwiftAsync) ||
          CB->paramHasAttr(I, Attribute::Nest))
        return UnsupportedUse;
    ++Count;
  }
  return Count >= 2 ? Success : InsufficientCalls;
}

void preventInlining(Function &F) {
  F.removeFnAttr(Attribute::AlwaysInline);
  F.removeFnAttr(Attribute::InlineHint);
  F.addFnAttr(Attribute::NoInline);
}
} // namespace

// The original function and all its call sites remain untouched. The caller
// must diversify the mapped instruction or erase the returned clone, then call
// lyra_redirect_clone only after confirming positive instruction growth.
extern "C" LLVMValueRef lyra_clone_function(LLVMValueRef OriginalRef,
                                            LLVMValueRef TargetRef,
                                            LLVMValueRef *MappedInstruction,
                                            uint32_t *ReasonCode) {
  if (MappedInstruction)
    *MappedInstruction = nullptr;
  if (ReasonCode)
    *ReasonCode = InvariantFailure;
  if (!OriginalRef || !TargetRef || !MappedInstruction || !ReasonCode)
    return nullptr;
  auto *F = dyn_cast<Function>(unwrap(OriginalRef));
  auto *Target = dyn_cast<Instruction>(unwrap(TargetRef));
  if (!F || !F->getParent() || !Target || !Target->getParent() ||
      Target->getFunction() != F)
    return nullptr;
  if (!F->hasLocalLinkage()) {
    *ReasonCode = NonlocalLinkage;
    return nullptr;
  }
  if (unsafeFunction(*F)) {
    *ReasonCode = UnsafeFunction;
    return nullptr;
  }
  uint64_t CallCount;
  *ReasonCode = checkCalls(*F, CallCount);
  if (*ReasonCode != Success)
    return nullptr;

  ValueToValueMapTy VMap;
  Function *Clone = CloneFunction(F, VMap);
  auto It = VMap.find(Target);
  auto *Mapped = It == VMap.end()
                     ? nullptr
                     : dyn_cast_or_null<Instruction>(It->second);
  if (!Mapped || Mapped->getFunction() != Clone) {
    Clone->eraseFromParent();
    *ReasonCode = InvariantFailure;
    return nullptr;
  }
  Clone->setLinkage(GlobalValue::InternalLinkage);
  // setName resolves collisions through the module's symbol table.
  Clone->setName(F->getName() + ".lyra_clone");
  *MappedInstruction = wrap(Mapped);
  return wrap(Clone);
}

// UINT64_MAX is an invariant failure and leaves the original/calls untouched.
// No saved use pointers or pointer-keyed iteration: redirection follows the
// original use-list order, with early increment before changing each callee.
extern "C" uint64_t lyra_redirect_clone(LLVMValueRef OriginalRef,
                                        LLVMValueRef CloneRef,
                                        uint32_t Parity) {
  constexpr uint64_t Failure = std::numeric_limits<uint64_t>::max();
  if (!OriginalRef || !CloneRef)
    return Failure;
  auto *F = dyn_cast<Function>(unwrap(OriginalRef));
  auto *Clone = dyn_cast<Function>(unwrap(CloneRef));
  if (!F || !Clone || F == Clone || !F->getParent() ||
      F->getParent() != Clone->getParent() || !F->hasLocalLinkage() ||
      !Clone->hasLocalLinkage() || Clone->isDeclaration() ||
      F->getFunctionType() != Clone->getFunctionType() ||
      F->getCallingConv() != Clone->getCallingConv() || !Clone->use_empty())
    return Failure;
  uint64_t CallCount;
  if (checkCalls(*F, CallCount) != Success)
    return Failure;

  uint64_t Index = 0;
  uint64_t Redirected = 0;
  for (Use &U : make_early_inc_range(F->uses())) {
    auto *CB = cast<CallBase>(U.getUser());
    CB->removeFnAttr(Attribute::AlwaysInline);
    CB->removeFnAttr(Attribute::InlineHint);
    if ((Index++ & 1) == (Parity & 1)) {
      CB->setCalledFunction(Clone);
      ++Redirected;
    }
  }
  preventInlining(*F);
  preventInlining(*Clone);
  return Redirected;
}
