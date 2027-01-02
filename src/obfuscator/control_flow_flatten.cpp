// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "loop_analysis.h"
#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Analysis/CFG.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/EHPersonalities.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/Local.h"
#include <cstdint>

using namespace llvm;

namespace {
// Keep this C ABI and the reason values in sync with control_flow_flatten.rs.
struct FlattenStats {
  uint64_t reason;
  uint64_t blocks;
  uint64_t spill_slots;
  uint64_t instructions_added;
  uint64_t source_switches;
  uint64_t source_switch_cases;
  uint64_t keyed_transitions;
  uint64_t dispatchers;
};
enum Reason : uint64_t {
  Success = 0,
  UnsafeFunction = 1,
  BlockBudget = 2,
  InstructionBudget = 3,
  UnsupportedTerminator = 4,
  UnreachableBlock = 5,
  UnsupportedValue = 6,
  SpillBudget = 7,
  NoControlFlow = 8,
  GrowthBudget = 9,
  SwitchBudget = 10,
  UnsupportedSwitch = 11,
  AlreadyFlattened = 12,
  UnsupportedTarget = 13,
};

uint64_t splitMix64(uint64_t X) {
  X += 0x9e3779b97f4a7c15ULL;
  X = (X ^ (X >> 30)) * 0xbf58476d1ce4e5b9ULL;
  X = (X ^ (X >> 27)) * 0x94d049bb133111ebULL;
  return X ^ (X >> 31);
}

bool supportedKeyedTarget(const Module &M) {
  const StringRef Arch = M.getTargetTriple().getArchName();
  return Arch == "x86_64" || Arch == "aarch64" || Arch == "arm64";
}

bool unsupportedCallingConvention(CallingConv::ID CC) {
  return CC != CallingConv::C && CC != CallingConv::Fast &&
         CC != CallingConv::Cold;
}

bool unsupportedAttributes(AttributeList Attrs) {
  return Attrs.hasFnAttr(Attribute::Naked) ||
         Attrs.hasFnAttr(Attribute::ReturnsTwice) ||
         Attrs.hasFnAttr(Attribute::Convergent) ||
         Attrs.hasFnAttr(Attribute::NoDuplicate) ||
         Attrs.hasFnAttr(Attribute::PresplitCoroutine) || Attrs.hasFnAttr("thunk");
}

bool unsupportedParameter(AttributeSet Attrs) {
  return Attrs.hasAttribute(Attribute::InAlloca) ||
         Attrs.hasAttribute(Attribute::Preallocated) ||
         Attrs.hasAttribute(Attribute::SwiftError) ||
         Attrs.hasAttribute(Attribute::SwiftAsync) ||
         Attrs.hasAttribute(Attribute::Nest);
}

bool unsafeFunction(const Function &F) {
  if (unsupportedCallingConvention(F.getCallingConv()) || F.isVarArg() ||
      F.hasGC() || F.getAddressSpace() != 0 ||
      F.hasSection() || F.hasPrefixData() || F.hasPrologueData() ||
      unsupportedAttributes(F.getAttributes()) ||
      F.getDataLayout().getAllocaAddrSpace() != 0)
    return true;
  for (unsigned I = 0, E = F.arg_size(); I != E; ++I)
    if (unsupportedParameter(F.getAttributes().getParamAttrs(I)))
      return true;
  return false;
}

// Only frame-independent, non-convergent, non-EH intrinsics with fixed ABI
// semantics are permitted; stack, lifetime, coroutine, GC, debug and
// deoptimization intrinsics remain strictly excluded.
bool safeFlattenIntrinsic(const CallBase &CB, const Function &Callee) {
  const auto *CI = dyn_cast<CallInst>(&CB);
  if (!CI || Callee.getAddressSpace() != 0 ||
      Callee.getFunctionType() != CI->getFunctionType())
    return false;
  switch (Callee.getIntrinsicID()) {
  case Intrinsic::bswap: {
    const auto *T = dyn_cast<IntegerType>(CI->getType());
    return T && T->getBitWidth() <= 128 && T->getBitWidth() % 16 == 0 &&
           CI->arg_size() == 1 && CI->getArgOperand(0)->getType() == T;
  }
  case Intrinsic::bitreverse:
  case Intrinsic::ctpop: {
    const auto *T = dyn_cast<IntegerType>(CI->getType());
    return T && T->getBitWidth() <= 128 && CI->arg_size() == 1 &&
           CI->getArgOperand(0)->getType() == T;
  }
  case Intrinsic::ctlz:
  case Intrinsic::cttz:
  case Intrinsic::abs: {
    const auto *T = dyn_cast<IntegerType>(CI->getType());
    return T && T->getBitWidth() <= 128 && CI->arg_size() == 2 &&
           CI->getArgOperand(0)->getType() == T &&
           CI->getArgOperand(1)->getType()->isIntegerTy(1) &&
           isa<ConstantInt>(CI->getArgOperand(1));
  }
  case Intrinsic::smin:
  case Intrinsic::smax:
  case Intrinsic::umin:
  case Intrinsic::umax:
  case Intrinsic::sadd_sat:
  case Intrinsic::ssub_sat:
  case Intrinsic::uadd_sat:
  case Intrinsic::usub_sat: {
    const auto *T = dyn_cast<IntegerType>(CI->getType());
    return T && T->getBitWidth() <= 128 && CI->arg_size() == 2 &&
           CI->getArgOperand(0)->getType() == T &&
           CI->getArgOperand(1)->getType() == T;
  }
  case Intrinsic::fshl:
  case Intrinsic::fshr: {
    const auto *T = dyn_cast<IntegerType>(CI->getType());
    return T && T->getBitWidth() <= 128 && CI->arg_size() == 3 &&
           CI->getArgOperand(0)->getType() == T &&
           CI->getArgOperand(1)->getType() == T &&
           CI->getArgOperand(2)->getType() == T;
  }
  case Intrinsic::memcpy:
  case Intrinsic::memmove: {
    if (!CI->getType()->isVoidTy() || CI->arg_size() != 4)
      return false;
    auto *Dst = dyn_cast<PointerType>(CI->getArgOperand(0)->getType());
    auto *Src = dyn_cast<PointerType>(CI->getArgOperand(1)->getType());
    auto *Len = dyn_cast<IntegerType>(CI->getArgOperand(2)->getType());
    return Dst && Dst->getAddressSpace() == 0 && Src &&
           Src->getAddressSpace() == 0 && Len &&
           (Len->getBitWidth() == 32 || Len->getBitWidth() == 64) &&
           CI->getArgOperand(3)->getType()->isIntegerTy(1) &&
           isa<ConstantInt>(CI->getArgOperand(3));
  }
  case Intrinsic::memset:
  case Intrinsic::memset_inline: {
    if (!CI->getType()->isVoidTy() || CI->arg_size() != 4)
      return false;
    auto *Dst = dyn_cast<PointerType>(CI->getArgOperand(0)->getType());
    auto *Len = dyn_cast<IntegerType>(CI->getArgOperand(2)->getType());
    return Dst && Dst->getAddressSpace() == 0 &&
           CI->getArgOperand(1)->getType()->isIntegerTy(8) && Len &&
           (Len->getBitWidth() == 32 || Len->getBitWidth() == 64) &&
           CI->getArgOperand(3)->getType()->isIntegerTy(1) &&
           isa<ConstantInt>(CI->getArgOperand(3));
  }
  case Intrinsic::eh_typeid_for: {
    return CI->getType()->isIntegerTy(32) && CI->arg_size() == 1 &&
           CI->getArgOperand(0)->getType()->isPointerTy();
  }
  default:
    return false;
  }
}

bool isLyraPureScalarBarrier(const CallBase &CB) {
  const auto *CI = dyn_cast<CallInst>(&CB);
  if (!CI || !CI->isInlineAsm() || CI->arg_size() != 1 ||
      CI->hasOperandBundles() || CI->isMustTailCall() ||
      unsupportedCallingConvention(CI->getCallingConv()) ||
      unsupportedAttributes(CI->getAttributes()))
    return false;
  const auto *IA = dyn_cast<InlineAsm>(CI->getCalledOperand());
  if (!IA || !IA->getAsmString().empty() ||
      IA->getConstraintString() != "=r,0" || IA->hasSideEffects() ||
      IA->isAlignStack() || IA->canThrow())
    return false;
  Type *T = CI->getType();
  if (!T->isIntegerTy() || CI->getArgOperand(0)->getType() != T)
    return false;
  const unsigned W = T->getIntegerBitWidth();
  return W >= 8 && W <= 64 && CI->doesNotAccessMemory() && CI->doesNotThrow();
}

bool unsafeCall(const CallBase &CB) {
  if (CB.isInlineAsm())
    return !isLyraPureScalarBarrier(CB);
  if (unsupportedCallingConvention(CB.getCallingConv()) ||
      CB.getFunctionType()->isVarArg() ||
      CB.hasOperandBundles() || unsupportedAttributes(CB.getAttributes()))
    return true;
  if (const auto *CI = dyn_cast<CallInst>(&CB))
    if (CI->isMustTailCall())
      return true;
  // Resolve aliases too: call-site attributes need not repeat the callee's ABI.
  const auto *Callee =
      dyn_cast<Function>(CB.getCalledOperand()->stripPointerCastsAndAliases());
  if (Callee &&
      ((Callee->isIntrinsic() && !safeFlattenIntrinsic(CB, *Callee)) ||
       Callee->isVarArg() ||
       unsupportedCallingConvention(Callee->getCallingConv()) ||
       unsupportedAttributes(Callee->getAttributes())))
    return true;
  for (unsigned I = 0, E = CB.arg_size(); I != E; ++I)
    if (unsupportedParameter(CB.getAttributes().getParamAttrs(I)) ||
        (Callee && I < Callee->arg_size() &&
         unsupportedParameter(Callee->getAttributes().getParamAttrs(I))))
      return true;
  return false;
}

bool spillType(Type *T, const DataLayout &DL, unsigned Depth = 0) {
  if (!T->isSized())
    return false;
  if (const auto *IT = dyn_cast<IntegerType>(T))
    return IT->getBitWidth() <= 128;
  if (T->isFloatTy() || T->isDoubleTy())
    return true;
  if (auto *PT = dyn_cast<PointerType>(T))
    return PT->getAddressSpace() == 0 && !DL.isNonIntegralPointerType(PT);
  if (Depth >= 4)
    return false;
  const TypeSize AllocSize = DL.getTypeAllocSize(T);
  if (AllocSize.isScalable() || AllocSize.getFixedValue() == 0 ||
      AllocSize.getFixedValue() > 16)
    return false;
  if (const auto *ST = dyn_cast<StructType>(T)) {
    if (ST->isOpaque() || ST->getNumElements() == 0)
      return false;
    for (Type *Elem : ST->elements())
      if (!spillType(Elem, DL, Depth + 1))
        return false;
    return true;
  }
  if (const auto *AT = dyn_cast<ArrayType>(T)) {
    return AT->getNumElements() > 0 &&
           spillType(AT->getElementType(), DL, Depth + 1);
  }
  return false;
}

bool unsupportedSwitch(const SwitchInst &SI) {
  const Value *Selector = SI.getCondition();
  const auto *SelectorType = dyn_cast<IntegerType>(Selector->getType());
  if (!SelectorType || SelectorType->getBitWidth() > 64 ||
      isa<UndefValue, PoisonValue>(Selector) || SI.hasDbgRecords())
    return true;

  // Only debug locations and well-formed branch-weight hints are safe to drop.
  // Do not let metadata readers assume valid operand shapes during preflight.
  SmallVector<std::pair<unsigned, MDNode *>, 4> Metadata;
  SI.getAllMetadataOtherThanDebugLoc(Metadata);
  for (const auto &Attachment : Metadata) {
    const MDNode *Node = Attachment.second;
    if (Attachment.first != LLVMContext::MD_prof || Node->getNumOperands() < 2)
      return true;
    const auto *Kind = dyn_cast_or_null<MDString>(Node->getOperand(0).get());
    if (!Kind || Kind->getString() != "branch_weights")
      return true;
    unsigned FirstWeight = 1;
    if (const auto *Origin =
            dyn_cast_or_null<MDString>(Node->getOperand(1).get())) {
      if (Origin->getString() != "expected")
        return true;
      ++FirstWeight;
    }
    if (Node->getNumOperands() != FirstWeight + SI.getNumSuccessors())
      return true;
    for (unsigned I = FirstWeight, E = Node->getNumOperands(); I != E; ++I) {
      const auto *Weight =
          mdconst::dyn_extract_or_null<ConstantInt>(Node->getOperand(I));
      if (!Weight || !Weight->getType()->isIntegerTy(32))
        return true;
    }
  }
  return false;
}
} // namespace

// Stats is required. Expected exclusions leave the entire function untouched.
// Invalid API inputs return -1; an invariant failure after mutation is fatal,
// since the caller must never continue with a partially transformed module.
extern "C" int32_t lyra_flatten_function(LLVMValueRef FRef, uint64_t Seed,
                                        bool Keyed, bool Distributed,
                                        const LLVMValueRef *DefinedValsPtr,
                                        size_t NumDefinedVals,
                                        FlattenStats *Stats) {
  if (!Stats)
    return -1;
  *Stats = {};
  if (!FRef || (Distributed && !Keyed))
    return -1;
  auto *F = dyn_cast<Function>(unwrap(FRef));
  if (!F || F->isDeclaration() || !F->getParent())
    return -1;
  auto Skip = [&](Reason R) {
    Stats->reason = R;
    return int32_t{0};
  };
  if (F->hasFnAttribute("lyra.flatten"))
    return Skip(AlreadyFlattened);
  if (Keyed && !supportedKeyedTarget(*F->getParent()))
    return Skip(UnsupportedTarget);
  if (unsafeFunction(*F) || (Keyed && F->hasFnAttribute(Attribute::OptimizeNone)))
    return Skip(UnsafeFunction);
  const uint64_t OriginalBlocks = F->size();
  if (OriginalBlocks < 4 || OriginalBlocks > 32)
    return Skip(BlockBudget);
  const uint64_t Before = F->getInstructionCount();
  if (Before > 256)
    return Skip(InstructionBudget);

  BasicBlock &Entry = F->getEntryBlock();
  if (!pred_empty(&Entry) || !Entry.phis().empty())
    return Skip(UnsafeFunction);

  // Detect Windows MSVC EH funclets (catchswitch/catchpad/cleanuppad). When
  // present, flatten strictly the entry-colored non-EHPad CFG while preserving
  // all funclet blocks and unwind/catchret edges intact.
  bool HasWinEH = false;
  for (BasicBlock &BB : *F) {
    if (BB.isEHPad() &&
        isa<FuncletPadInst, CatchSwitchInst>(BB.getFirstNonPHIIt())) {
      HasWinEH = true;
      break;
    }
  }
  SmallPtrSet<BasicBlock *, 32> EntryColorBlocks;
  if (HasWinEH) {
    if (!F->hasPersonalityFn())
      return Skip(UnsafeFunction);
    DenseMap<BasicBlock *, ColorVector> Colors = colorEHFunclets(*F);
    for (BasicBlock &BB : *F) {
      if (BB.isEHPad())
        continue;
      auto It = Colors.find(&BB);
      if (It != Colors.end() && It->second.size() == 1 &&
          It->second[0] == &Entry)
        EntryColorBlocks.insert(&BB);
    }
    if (!EntryColorBlocks.contains(&Entry))
      return Skip(UnsafeFunction);
  }

  const DataLayout &DL = F->getDataLayout();
  SmallVector<Instruction *, 32> Registers;
  SmallVector<PHINode *, 32> Phis;
  SmallVector<InvokeInst *, 16> Invokes;
  SmallPtrSet<BasicBlock *, 16> LandingPads;
  SmallVector<std::pair<Instruction *, unsigned>, 16> WinCriticalEdges;
  uint64_t Transfers = 0;
  uint64_t CondBranches = 0;
  uint64_t SourceSwitches = 0;
  uint64_t SourceSwitchCases = 0;
  uint64_t CriticalEdges = 0;
  uint64_t GrowthBound = 0;
  bool HasConditional = false;
  bool HasNonEntryTransfer = false;

  for (BasicBlock &BB : *F) {
    if (BB.hasAddressTaken())
      return Skip(UnsafeFunction);
    if (HasWinEH && !EntryColorBlocks.contains(&BB)) {
      // Non-entry-color Windows EH pad/funclet block: never flattened, never
      // rewritten. Validate that it cannot enter EntryColorBlocks except via a
      // top-level `catchret` and that any value escaping into EntryColorBlocks
      // can be spilled cleanly to an entry static alloca.
      Instruction *Term = BB.getTerminator();
      if (!Term ||
          !isa<UncondBrInst, CondBrInst, SwitchInst, InvokeInst,
               CatchSwitchInst, CatchReturnInst, CleanupReturnInst,
               UnreachableInst>(Term))
        return Skip(UnsupportedTerminator);
      if (const auto *CR = dyn_cast<CatchReturnInst>(Term)) {
        BasicBlock *Dest = CR->getSuccessor();
        if (EntryColorBlocks.contains(Dest)) {
          if (Dest == &Entry)
            return Skip(UnsafeFunction);
          const auto *CP = CR->getCatchPad();
          const auto *CS = CP ? CP->getCatchSwitch() : nullptr;
          if (!CS || !isa<ConstantTokenNone>(CS->getParentPad()))
            return Skip(UnsafeFunction);
        }
      } else {
        for (unsigned I = 0, E = Term->getNumSuccessors(); I != E; ++I) {
          if (EntryColorBlocks.contains(Term->getSuccessor(I)))
            return Skip(UnsafeFunction);
        }
      }
      for (Instruction &I : BB) {
        if (isa<AllocaInst>(I))
          return Skip(UnsafeFunction);
        bool EscapesToEntryColor = false;
        for (const User *U : I.users()) {
          const auto *UI = dyn_cast<Instruction>(U);
          if (!UI)
            return Skip(UnsupportedValue);
          if (EntryColorBlocks.contains(UI->getParent()))
            EscapesToEntryColor = true;
        }
        if (EscapesToEntryColor) {
          if (!spillType(I.getType(), DL))
            return Skip(UnsupportedValue);
          if (Registers.size() + Phis.size() + 1 > 32)
            return Skip(SpillBudget);
          Registers.push_back(&I);
          GrowthBound += 2 + I.getNumUses();
        }
      }
      continue;
    }

    if (BB.isEHPad()) {
      // Support bounded Itanium EH (landingpad without PHIs).
      if (&BB == &Entry || !isa<LandingPadInst>(BB.getFirstNonPHIIt()) ||
          !BB.phis().empty())
        return Skip(UnsafeFunction);
      LandingPads.insert(&BB);
    }
    Instruction *Term = BB.getTerminator();
    if (!Term ||
        !isa<UncondBrInst, CondBrInst, SwitchInst, ReturnInst, UnreachableInst,
             InvokeInst, ResumeInst>(Term))
      return Skip(UnsupportedTerminator);
    if (auto *Inv = dyn_cast<InvokeInst>(Term)) {
      BasicBlock *NormalDest = Inv->getNormalDest();
      BasicBlock *UnwindDest = Inv->getUnwindDest();
      if (NormalDest->isEHPad() || !UnwindDest->isEHPad())
        return Skip(UnsafeFunction);
      if (HasWinEH) {
        if (!EntryColorBlocks.contains(NormalDest) ||
            !isa<FuncletPadInst, CatchSwitchInst>(UnwindDest->getFirstNonPHIIt()))
          return Skip(UnsafeFunction);
      } else if (!isa<LandingPadInst>(UnwindDest->getFirstNonPHIIt())) {
        return Skip(UnsafeFunction);
      }
      Invokes.push_back(Inv);
      ++Transfers;
      HasNonEntryTransfer |= &BB != &Entry;
      HasConditional = true;
    }
    if (const auto *SI = dyn_cast<SwitchInst>(Term)) {
      if (++SourceSwitches > 8 || SI->getNumCases() > 16)
        return Skip(SwitchBudget);
      if (unsupportedSwitch(*SI))
        return Skip(UnsupportedSwitch);
      SourceSwitchCases += SI->getNumCases();
      HasConditional |= SI->getNumCases() != 0;
    }
    if (isa<UncondBrInst, CondBrInst, SwitchInst>(Term)) {
      for (unsigned I = 0, E = Term->getNumSuccessors(); I != E; ++I) {
        BasicBlock *Succ = Term->getSuccessor(I);
        if (Succ->isEHPad() || (HasWinEH && !EntryColorBlocks.contains(Succ)))
          return Skip(UnsafeFunction);
      }
      ++Transfers;
      if (isa<CondBrInst>(Term))
        ++CondBranches;
      HasNonEntryTransfer |= &BB != &Entry;
      HasConditional |= isa<CondBrInst>(Term);
      // Match SplitAllCriticalEdges' defaults for non-EH edges. Invoke normal
      // edges are split into dedicated continuation trampolines before
      // critical-edge splitting runs, and unwind edges target EH pads which
      // critical-edge splitting never splits.
      if (Term->getNumSuccessors() > 1) {
        for (unsigned I = 0, E = Term->getNumSuccessors(); I != E; ++I) {
          if (isCriticalEdge(Term, I, false)) {
            ++CriticalEdges;
            if (HasWinEH)
              WinCriticalEdges.push_back({Term, I});
          }
        }
      }
    }
    for (Instruction &I : BB) {
      if (const auto *A = dyn_cast<AllocaInst>(&I))
        if (!A->isStaticAlloca() || A->getParent() != &Entry ||
            A->getAddressSpace() != 0 || A->isUsedWithInAlloca() ||
            A->isSwiftError() || !A->getAllocatedType()->isSized() ||
            DL.getTypeAllocSize(A->getAllocatedType()).isScalable())
          return Skip(UnsafeFunction);
      if (isa<VAArgInst, FuncletPadInst, CatchSwitchInst, CatchReturnInst,
              CleanupReturnInst>(I))
        return Skip(UnsafeFunction);
      if (const auto *CB = dyn_cast<CallBase>(&I))
        if (unsafeCall(*CB))
          return Skip(UnsafeFunction);

      bool Escapes = false;
      for (const User *U : I.users()) {
        const auto *UI = dyn_cast<Instruction>(U);
        if (!UI)
          return Skip(UnsupportedValue);
        if (UI->getParent() != &BB || isa<PHINode>(UI))
          Escapes = true;
      }
      auto *Phi = dyn_cast<PHINode>(&I);
      if ((Escapes || Phi) && !spillType(I.getType(), DL))
        return Skip(UnsupportedValue);
      // Entry executes exactly once and still dominates the dispatcher, except
      // an InvokeInst in Entry whose result is defined only on its normal edge
      // (and must be demoted once the dispatcher is also reachable from unwind).
      const bool DemoteRegister =
          (&BB != &Entry || isa<InvokeInst>(I)) && Escapes;
      // An escaping PHI deliberately counts twice: Reg2Mem first demotes its
      // users, then demotes the PHI itself to preserve parallel/cyclic copies.
      if (Registers.size() + Phis.size() + DemoteRegister + (Phi != nullptr) > 32)
        return Skip(SpillBudget);
      if (DemoteRegister) {
        Registers.push_back(&I);
        GrowthBound += 2 + I.getNumUses();
      }
      if (Phi) {
        Phis.push_back(Phi);
        GrowthBound += 2 + Phi->getNumIncomingValues();
      }
    }
  }
  if (!HasConditional || !HasNonEntryTransfer)
    return Skip(NoControlFlow);

  SmallPtrSet<BasicBlock *, 32> Reachable;
  SmallVector<BasicBlock *, 32> Pending;
  Reachable.insert(&Entry);
  Pending.push_back(&Entry);
  while (!Pending.empty())
    for (BasicBlock *Successor : successors(Pending.pop_back_val()))
      if (Reachable.insert(Successor).second)
        Pending.push_back(Successor);
  if (Reachable.size() != OriginalBlocks)
    return Skip(UnreachableBlock);
  // Record whether the original CFG had zero natural loops before flattening
  // wraps blocks into the synthetic dispatcher loop, so downstream passes
  // (`--constant-blind-icmp`, hot-loop callee analysis) do not mistake the
  // flattening dispatcher for a source hot loop.
  DominatorTree OrigDT(*F);
  LoopInfo OrigLI(OrigDT);
  const bool OriginallyAcyclic = OrigLI.empty();
  bool OriginallyHot = false;
  if (!OriginallyAcyclic) {
    for (const BasicBlock &BB : *F) {
      if (lyra::isHotLoopBlock(&BB, OrigLI)) {
        OriginallyHot = true;
        break;
      }
    }
  }
  const bool OriginallyColdBounded = !OriginallyAcyclic && !OriginallyHot;
  const uint64_t PlannedCases =
      HasWinEH ? ((EntryColorBlocks.size() - 1) + CriticalEdges)
               : (OriginalBlocks - 1 - LandingPads.size() + CriticalEdges);
  if (PlannedCases < 3 || PlannedCases > 64)
    return Skip(BlockBudget);
  // Each source case needs at most one equality comparison and one select.
  // The transfer allowance also covers the store for a default-only switch and
  // each invoke normal-continuation trampoline.
  GrowthBound += Invokes.size() + CriticalEdges +
                 2 * (Transfers + CriticalEdges) + 2 * SourceSwitchCases + 4;
  SmallVector<Argument *, 4> DynKeyArgs;
  if (Keyed) {
    for (Argument &A : F->args()) {
      if (DynKeyArgs.size() >= 4)
        break;
      if (A.hasAttribute(Attribute::NoUndef) && A.getType()->isIntegerTy()) {
        unsigned AW = cast<IntegerType>(A.getType())->getBitWidth();
        if (AW >= 8 && AW <= 64)
          DynKeyArgs.push_back(&A);
      }
    }
  }
  auto IsSilentScalarRetType = [](Type *Ty) -> bool {
    if (Ty->isVoidTy() || Ty->isFloatTy() || Ty->isDoubleTy())
      return true;
    if (auto *IT = dyn_cast<IntegerType>(Ty))
      return IT->getBitWidth() >= 1u && IT->getBitWidth() <= 128u;
    if (auto *ST = dyn_cast<StructType>(Ty)) {
      if (ST->isOpaque() || ST->getNumElements() == 0 ||
          ST->getNumElements() > 8)
        return false;
      for (Type *ET : ST->elements()) {
        if (ET->isFloatTy() || ET->isDoubleTy())
          continue;
        if (auto *IT = dyn_cast<IntegerType>(ET)) {
          if (IT->getBitWidth() >= 1u && IT->getBitWidth() <= 128u)
            continue;
        }
        return false;
      }
      return true;
    }
    if (auto *AT = dyn_cast<ArrayType>(Ty)) {
      if (AT->getNumElements() == 0 || AT->getNumElements() > 8)
        return false;
      Type *ET = AT->getElementType();
      if (ET->isFloatTy() || ET->isDoubleTy())
        return true;
      if (auto *IT = dyn_cast<IntegerType>(ET))
        return IT->getBitWidth() >= 1u && IT->getBitWidth() <= 128u;
      return false;
    }
    return false;
  };
  const bool UseSilentInvalid =
      Keyed && IsSilentScalarRetType(F->getReturnType());
  const unsigned PlannedDispatchers =
      Distributed ? (PlannedCases < 6 ? 2u : 3u) : 1u;
  if (Keyed)
    GrowthBound += 18 + (UseSilentInvalid ? 26u : 2u) + 4 * DynKeyArgs.size() +
                   15 * (Transfers + CriticalEdges) + 5 * CondBranches +
                   7 * PlannedCases +
                   (Distributed ? 10 * (PlannedDispatchers - 1) : 0);
  if (Distributed)
    GrowthBound += 5 * (PlannedDispatchers - 1);
  const uint64_t MaxGrowth = Keyed ? 1792 : 512;
  if (GrowthBound > MaxGrowth)
    return Skip(GrowthBudget);

  // No IR mutation occurs above this boundary. First split every invoke's
  // normal edge into a single-predecessor continuation trampoline so
  // DemoteRegToStack / DemotePHIToStack can spill invoke results and incoming
  // PHI values cleanly without putting invoke targets directly into the switch.
  LLVMContext &Context = F->getContext();
  SmallPtrSet<BasicBlock *, 16> InvokeConts;
  for (InvokeInst *Inv : Invokes) {
    BasicBlock *InvBB = Inv->getParent();
    BasicBlock *OrigNormal = Inv->getNormalDest();
    BasicBlock *ContBB =
        BasicBlock::Create(Context, "lyra.flatten.invoke.cont", F, OrigNormal);
    IRBuilder<>(ContBB).CreateBr(OrigNormal);
    Inv->setNormalDest(ContBB);
    OrigNormal->replacePhiUsesWith(InvBB, ContBB);
    InvokeConts.insert(ContBB);
    if (HasWinEH)
      EntryColorBlocks.insert(ContBB);
  }
  if (HasWinEH) {
    uint64_t SplitCount = 0;
    for (const auto &Edge : WinCriticalEdges) {
      BasicBlock *SplitBB = SplitCriticalEdge(Edge.first, Edge.second);
      if (!SplitBB)
        report_fatal_error("control-flow-flatten: win-eh critical-edge split failed");
      EntryColorBlocks.insert(SplitBB);
      ++SplitCount;
    }
    if (SplitCount != CriticalEdges)
      report_fatal_error("control-flow-flatten: critical-edge plan mismatch");
  } else {
    if (SplitAllCriticalEdges(*F) != CriticalEdges)
      report_fatal_error("control-flow-flatten: critical-edge plan mismatch");
  }
  auto AllocaPoint = Entry.begin();
  while (isa<AllocaInst>(*AllocaPoint))
    ++AllocaPoint;
  // Unlike a temporary marker instruction, this entry instruction stays alive
  // throughout both demotion phases, even when all non-entry PHIs are deleted.
  SmallPtrSet<const Value *, 32> DefinedVals;
  if (DefinedValsPtr) {
    for (size_t I = 0; I != NumDefinedVals; ++I) {
      if (DefinedValsPtr[I])
        DefinedVals.insert(unwrap(DefinedValsPtr[I]));
    }
  }
  MDNode *EmptyMD = MDNode::get(Context, {});
  auto MarkDefinedReloads = [&](AllocaInst *AI, bool OrigDefined) {
    if (!AI || !OrigDefined)
      return;
    for (User *U : AI->users()) {
      if (auto *LI = dyn_cast<LoadInst>(U))
        LI->setMetadata(LLVMContext::MD_noundef, EmptyMD);
    }
  };
  uint64_t Spills = 0;
  for (auto I = Registers.rbegin(), E = Registers.rend(); I != E; ++I) {
    const bool OrigDefined = DefinedVals.contains(*I);
    AllocaInst *AI = DemoteRegToStack(**I, false, AllocaPoint);
    Spills += AI != nullptr;
    MarkDefinedReloads(AI, OrigDefined);
  }
  for (auto I = Phis.rbegin(), E = Phis.rend(); I != E; ++I) {
    const bool OrigDefined = DefinedVals.contains(*I);
    AllocaInst *AI = DemotePHIToStack(*I, AllocaPoint);
    Spills += AI != nullptr;
    MarkDefinedReloads(AI, OrigDefined);
  }

  const uint64_t Cases =
      HasWinEH ? (EntryColorBlocks.size() - 1 - InvokeConts.size())
               : (F->size() - 1 - LandingPads.size() - InvokeConts.size());
  if (Cases != PlannedCases || Spills > 32)
    report_fatal_error("control-flow-flatten: demotion plan mismatch");
  IntegerType *StateType = Type::getInt32Ty(Context);
  IRBuilder<> EntryBuilder(&*AllocaPoint);
  AllocaInst *State =
      EntryBuilder.CreateAlloca(StateType, 0, nullptr, "lyra.flatten.state");
  AllocaInst *Key = nullptr;
  AllocaInst *Pred = nullptr;
  FunctionType *BarrierTy = nullptr;
  InlineAsm *Barrier = nullptr;
  uint32_t KeyMul = 0;
  uint32_t KeyAdd = 0;
  uint32_t KsC = 0;
  uint32_t KsShift = 17;
  uint32_t KsPreOp = 0;
  uint32_t PredMul = 1;
  uint32_t PredAdd = 1;
  uint32_t PredSh = 11;
  uint32_t DispPredMul = 1;
  uint32_t DispPredAdd = 1;
  uint32_t DispPredRot = 7;
  uint64_t KeyRng = splitMix64(Seed ^ 0x243f6a8885a308d3ULL);
  unsigned FlattenMDKind = Context.getMDKindID("lyra.flatten");
  MDNode *FlattenMD = MDNode::get(Context, {});
  auto MarkFlatten = [&](Value *V) -> Value * {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata(FlattenMDKind, FlattenMD);
    return V;
  };
  auto MakeBarrier = [&](IRBuilder<> &B, Value *V, const Twine &Name) -> CallInst * {
    CallInst *Call = B.CreateCall(BarrierTy, Barrier, {V}, Name);
    Call->setMemoryEffects(MemoryEffects::none());
    Call->addFnAttr(Attribute::NoUnwind);
    Call->addFnAttr(Attribute::WillReturn);
    Call->setMetadata(FlattenMDKind, FlattenMD);
    return Call;
  };
  if (Keyed) {
    const uint64_t S1 = splitMix64(Seed ^ 0x9e3779b97f4a7c15ULL);
    const uint64_t S2 = splitMix64(S1);
    const uint32_t InitKey = static_cast<uint32_t>(S1) | uint32_t{1};
    const uint64_t S3 = splitMix64(S2 ^ 0x517cc1b727220a95ULL);
    const uint64_t S4 = splitMix64(S3 ^ 0x6a09e667f3bcc908ULL);
    KeyMul = (static_cast<uint32_t>(S1 >> 32) | uint32_t{1}) | uint32_t{0x00010001u};
    KeyAdd = static_cast<uint32_t>(S2) | uint32_t{1};
    KsC = static_cast<uint32_t>(S2 >> 32) | uint32_t{1};
    KsShift = 17u + static_cast<uint32_t>(S3 & 3u); // {17, 18, 19, 20}: 2*s >= 34 >= 32 -> exact involution
    KsPreOp = static_cast<uint32_t>((S3 >> 8) % 3u); // {Add, Sub, Xor}
    PredMul = (static_cast<uint32_t>(S3 >> 32) | uint32_t{1}) | uint32_t{0x00010001u};
    PredAdd = static_cast<uint32_t>(S4) | uint32_t{1};
    PredSh = 11u + static_cast<uint32_t>((S3 >> 16) % 5u); // {11..15}, never 16
    DispPredMul = (static_cast<uint32_t>(S4 >> 32) | uint32_t{1}) | uint32_t{0x00010001u};
    DispPredAdd = static_cast<uint32_t>(splitMix64(S4)) | uint32_t{1};
    DispPredRot = 5u + static_cast<uint32_t>((S4 >> 24) % 9u); // {5..13}
    BarrierTy = FunctionType::get(StateType, {StateType}, false);
    Barrier = InlineAsm::get(BarrierTy, "", "=r,0", /*hasSideEffects=*/false);
    Key = EntryBuilder.CreateAlloca(StateType, 0, nullptr, "lyra.flatten.key");
    Pred = EntryBuilder.CreateAlloca(StateType, 0, nullptr, "lyra.flatten.pred");
    Value *InitKeyVal =
        MakeBarrier(EntryBuilder, ConstantInt::get(StateType, InitKey),
                    "lyra.flatten.key.init");
    // Tier 92: Invocation-dynamic argument mixing into the keyed flattening
    // state schedule so stored encoded state IDs vary across inputs (`Pushan`
    // static state-table hardening) while strictly using `noundef` scalar args.
    for (Argument *DA : DynKeyArgs) {
      KeyRng = splitMix64(KeyRng + 0x9e3779b97f4a7c15ULL);
      uint32_t ArgMul = static_cast<uint32_t>(KeyRng) | uint32_t{1};
      unsigned AW = cast<IntegerType>(DA->getType())->getBitWidth();
      Value *Arg32 =
          AW == 32 ? static_cast<Value *>(DA)
                   : (AW < 32
                          ? MarkFlatten(EntryBuilder.CreateZExt(
                                DA, StateType, "lyra.flatten.argz"))
                          : MarkFlatten(EntryBuilder.CreateTrunc(
                                DA, StateType, "lyra.flatten.argt")));
      Value *Scaled = MarkFlatten(EntryBuilder.CreateMul(
          Arg32, ConstantInt::get(StateType, ArgMul), "lyra.flatten.argm"));
      InitKeyVal = MarkFlatten(
          EntryBuilder.CreateXor(InitKeyVal, Scaled, "lyra.flatten.key.arg"));
    }
    MarkFlatten(EntryBuilder.CreateStore(InitKeyVal, Key));
    Value *InitPredVal = MarkFlatten(EntryBuilder.CreateXor(
        MarkFlatten(EntryBuilder.CreateMul(
            InitKeyVal, ConstantInt::get(StateType, PredMul),
            "lyra.flatten.pred.im")),
        ConstantInt::get(StateType, PredAdd), "lyra.flatten.pred.init"));
    MarkFlatten(EntryBuilder.CreateStore(InitPredVal, Pred));
  }
  const unsigned DispatchCount = Distributed ? (Cases < 6 ? 2u : 3u) : 1u;
  SmallVector<BasicBlock *, 3> Dispatches;
  SmallVector<SwitchInst *, 3> Switches;
  for (unsigned D = 0; D != DispatchCount; ++D) {
    std::string Name = Distributed ? ("lyra.flatten.dispatch." + std::to_string(D))
                                   : std::string("lyra.flatten.dispatch");
    Dispatches.push_back(BasicBlock::Create(Context, Name, F));
  }
  // Polymorphic self-inverse Klimov–Shamir shift-quadratic T-function involution:
  //   ks(x) = x ^ ((m(x, KsC)^2) << KsShift), KsShift in {17, 18, 19, 20},
  //   m in {Add, Sub, Xor}. Because 2*KsShift >= 34 >= 32, ks(ks(x)) == x mod 2^32
  //   for every x while eliminating any fixed `<< 16` signature across builds.
  auto EmitKsInvolution = [&](IRBuilder<> &B, Value *X,
                              const char *OutName) -> Value * {
    Value *KC = ConstantInt::get(StateType, KsC);
    Value *Shifted = nullptr;
    if (KsPreOp == 0)
      Shifted = MarkFlatten(B.CreateAdd(X, KC, "lyra.flatten.ks.a"));
    else if (KsPreOp == 1)
      Shifted = MarkFlatten(B.CreateSub(X, KC, "lyra.flatten.ks.a"));
    else
      Shifted = MarkFlatten(B.CreateXor(X, KC, "lyra.flatten.ks.a"));
    Value *Sq =
        MarkFlatten(B.CreateMul(Shifted, Shifted, "lyra.flatten.ks.sq"));
    Value *Hi = MarkFlatten(B.CreateShl(
        Sq, ConstantInt::get(StateType, KsShift), "lyra.flatten.ks.hi"));
    return MarkFlatten(B.CreateXor(X, Hi, OutName));
  };
  // Cross-block path-history mask derived purely from `Pred` (never mutates
  // memory in Dispatches[D], keeping distributed dispatcher fallthrough exact).
  auto EmitDispPredMask = [&](IRBuilder<> &B, Value *PVal,
                              const char *OutName) -> Value * {
    Function *FshlFn = Intrinsic::getOrInsertDeclaration(
        F->getParent(), Intrinsic::fshl, {StateType});
    Value *PM = MarkFlatten(B.CreateMul(
        PVal, ConstantInt::get(StateType, DispPredMul), "lyra.flatten.pm.m"));
    Value *PA = MarkFlatten(B.CreateXor(
        PM, ConstantInt::get(StateType, DispPredAdd), "lyra.flatten.pm.a"));
    Value *PR = MarkFlatten(B.CreateCall(
        FshlFn, {PVal, PVal, ConstantInt::get(StateType, DispPredRot)},
        "lyra.flatten.pm.r"));
    return MarkFlatten(B.CreateXor(PA, PR, OutName));
  };
  BasicBlock *Invalid = BasicBlock::Create(Context, "lyra.flatten.invalid", F);
  {
    IRBuilder<> InvalidBuilder(Invalid);
    if (UseSilentInvalid) {
      // Tier 96: Silent data-bound integrity perturbation for void, scalar
      // integer, float/double, and flat scalar-aggregate returns (eliminating
      // crash-oracle `@llvm.trap()` / `brk` / `ud2` landmarks on non-VM
      // flattened functions while keeping pointer/non-scalar returns fail-closed).
      Type *RetTy = F->getReturnType();
      if (RetTy->isVoidTy()) {
        InvalidBuilder.CreateRetVoid();
      } else {
        uint64_t CorruptRng = Seed ^ 0x91C0B4E73A55D219ULL;
        auto NextCorrupt = [&]() -> uint64_t {
          CorruptRng += 0x9E3779B97F4A7C15ULL;
          uint64_t Z = CorruptRng;
          Z = (Z ^ (Z >> 30)) * 0xBF58476D1CE4E5B9ULL;
          Z = (Z ^ (Z >> 27)) * 0x94D049BB133111EBULL;
          return Z ^ (Z >> 31);
        };
        Value *KCur =
            InvalidBuilder.CreateLoad(StateType, Key, "lyra.flatten.inv_k");
        Value *SCur =
            InvalidBuilder.CreateLoad(StateType, State, "lyra.flatten.inv_s");
        Value *PCur =
            InvalidBuilder.CreateLoad(StateType, Pred, "lyra.flatten.inv_p");
        Value *Mix0 = MarkFlatten(InvalidBuilder.CreateXor(
            MarkFlatten(
                InvalidBuilder.CreateXor(KCur, SCur, "lyra.flatten.inv_m")),
            PCur, "lyra.flatten.inv_mp"));
        Value *SaltV = ConstantInt::get(
            StateType, static_cast<uint32_t>(NextCorrupt()) | 1u);
        Value *Mix1 = MarkFlatten(
            InvalidBuilder.CreateXor(Mix0, SaltV, "lyra.flatten.inv_x"));
        Value *Noise32 = MakeBarrier(InvalidBuilder, Mix1, "lyra.flatten.inv_b");
        auto PerturbScalar = [&](Type *STy, uint32_t StepSalt) -> Value * {
          Value *Base32 =
              StepSalt == 0u
                  ? Noise32
                  : MarkFlatten(InvalidBuilder.CreateXor(
                        Noise32, ConstantInt::get(StateType, StepSalt),
                        "lyra.flatten.inv_e"));
          if (auto *IT = dyn_cast<IntegerType>(STy)) {
            unsigned W = IT->getBitWidth();
            if (W == 32u)
              return Base32;
            if (W < 32u)
              return MarkFlatten(InvalidBuilder.CreateTrunc(Base32, IT));
            Value *Z0 = MarkFlatten(InvalidBuilder.CreateZExt(Base32, IT));
            if (W <= 64u) {
              Value *Hi = MarkFlatten(InvalidBuilder.CreateShl(
                  Z0, ConstantInt::get(IT, W - 32u)));
              uint64_t Odd = NextCorrupt() | 1ULL;
              Value *Lo = MarkFlatten(InvalidBuilder.CreateMul(
                  Z0, ConstantInt::get(IT, Odd)));
              return MarkFlatten(InvalidBuilder.CreateXor(Hi, Lo));
            }
            // 65..128-bit integer: replicate across high/low halves.
            Value *Acc = Z0;
            for (unsigned Shift = 32u; Shift < W; Shift += 32u) {
              Value *Sh = MarkFlatten(InvalidBuilder.CreateShl(
                  Z0, ConstantInt::get(IT, Shift)));
              Acc = MarkFlatten(InvalidBuilder.CreateXor(Acc, Sh));
            }
            return Acc;
          }
          if (STy->isFloatTy()) {
            Value *FMask = MarkFlatten(InvalidBuilder.CreateAnd(
                Base32, ConstantInt::get(StateType, 0x3FFFFFFFu)));
            Value *FBits = MarkFlatten(InvalidBuilder.CreateOr(
                FMask, ConstantInt::get(StateType, 0x3F800000u)));
            return MarkFlatten(InvalidBuilder.CreateBitCast(FBits, STy));
          }
          // double
          Type *I64Ty = Type::getInt64Ty(Context);
          Value *Z64 = MarkFlatten(InvalidBuilder.CreateZExt(Base32, I64Ty));
          Value *Hi = MarkFlatten(
              InvalidBuilder.CreateShl(Z64, ConstantInt::get(I64Ty, 32)));
          Value *Raw64 = MarkFlatten(InvalidBuilder.CreateOr(Hi, Z64));
          Value *DMask = MarkFlatten(InvalidBuilder.CreateAnd(
              Raw64, ConstantInt::get(I64Ty, 0x3FFFFFFFFFFFFFFFULL)));
          Value *DBits = MarkFlatten(InvalidBuilder.CreateOr(
              DMask, ConstantInt::get(I64Ty, 0x3FF0000000000000ULL)));
          return MarkFlatten(InvalidBuilder.CreateBitCast(DBits, STy));
        };
        Value *RetVal = nullptr;
        if (auto *ST = dyn_cast<StructType>(RetTy)) {
          RetVal = PoisonValue::get(ST);
          for (unsigned I = 0; I != ST->getNumElements(); ++I) {
            Value *El = PerturbScalar(
                ST->getElementType(I),
                I == 0u ? 0u : (static_cast<uint32_t>(NextCorrupt()) | 1u));
            RetVal = InvalidBuilder.CreateInsertValue(RetVal, El, {I});
          }
        } else if (auto *AT = dyn_cast<ArrayType>(RetTy)) {
          RetVal = PoisonValue::get(AT);
          for (unsigned I = 0; I != AT->getNumElements(); ++I) {
            Value *El = PerturbScalar(
                AT->getElementType(),
                I == 0u ? 0u : (static_cast<uint32_t>(NextCorrupt()) | 1u));
            RetVal = InvalidBuilder.CreateInsertValue(RetVal, El, {I});
          }
        } else {
          RetVal = PerturbScalar(RetTy, 0u);
        }
        InvalidBuilder.CreateRet(RetVal);
      }
    } else {
      if (Keyed) {
        Function *TrapFn =
            Intrinsic::getOrInsertDeclaration(F->getParent(), Intrinsic::trap);
        InvalidBuilder.CreateCall(TrapFn);
      }
      InvalidBuilder.CreateUnreachable();
    }
  }
  for (unsigned D = 0; D != DispatchCount; ++D) {
    IRBuilder<> DispatchBuilder(Dispatches[D]);
    Value *Current = DispatchBuilder.CreateLoad(
        StateType, State, Keyed ? "lyra.flatten.encoded" : "lyra.flatten.current");
    if (Keyed) {
      Value *Opaque = MakeBarrier(DispatchBuilder, Current, "lyra.flatten.opaque");
      Value *UnKs = EmitKsInvolution(DispatchBuilder, Opaque, "lyra.flatten.ks");
      Value *CurKey =
          DispatchBuilder.CreateLoad(StateType, Key, "lyra.flatten.cur_key");
      Value *CurPred =
          DispatchBuilder.CreateLoad(StateType, Pred, "lyra.flatten.cur_pred");
      Value *PredMask =
          EmitDispPredMask(DispatchBuilder, CurPred, "lyra.flatten.pmask");
      Value *UnKey = MarkFlatten(
          DispatchBuilder.CreateXor(UnKs, CurKey, "lyra.flatten.unk"));
      Current = MarkFlatten(
          DispatchBuilder.CreateXor(UnKey, PredMask, "lyra.flatten.current"));
    }
    BasicBlock *DefaultDest =
        (D + 1 < DispatchCount) ? Dispatches[D + 1] : Invalid;
    unsigned Hint = static_cast<unsigned>((Cases + DispatchCount - 1) / DispatchCount);
    SwitchInst *SW = DispatchBuilder.CreateSwitch(Current, DefaultDest, Hint);
    MarkFlatten(SW);
    Switches.push_back(SW);
  }
  SmallPtrSet<BasicBlock *, 4> Synthetic;
  for (BasicBlock *DB : Dispatches)
    Synthetic.insert(DB);
  Synthetic.insert(Invalid);

  // Wrapping affine arithmetic with an odd stride is a bijection on i32.
  // All case IDs are unique, deterministic and independent of object addresses.
  const uint32_t Base = static_cast<uint32_t>(Seed);
  const uint32_t Stride = static_cast<uint32_t>(Seed >> 32) | uint32_t{1};
  const uint32_t BucketOffset =
      Distributed
          ? static_cast<uint32_t>(
                splitMix64(Seed ^ 0x44495354464c4154ULL) % DispatchCount)
          : 0u;
  uint32_t Index = 0;
  SmallDenseMap<BasicBlock *, unsigned, 128> OrigPredCount;
  for (BasicBlock &BB : *F) {
    if (Synthetic.contains(&BB))
      continue;
    Instruction *Term = BB.getTerminator();
    if (!Term)
      continue;
    for (unsigned S = 0, E = Term->getNumSuccessors(); S != E; ++S)
      OrigPredCount[Term->getSuccessor(S)] += 1;
  }
  SmallDenseMap<BasicBlock *, ConstantInt *, 128> IDs;
  SmallDenseMap<BasicBlock *, unsigned, 128> Buckets;
  SmallDenseSet<uint32_t, 128> ValidIDs;
  for (BasicBlock &BB : *F) {
    if (&BB == &Entry || Synthetic.contains(&BB) || LandingPads.contains(&BB) ||
        InvokeConts.contains(&BB) ||
        (HasWinEH && !EntryColorBlocks.contains(&BB)))
      continue;
    unsigned Bucket = Distributed ? ((Index + BucketOffset) % DispatchCount) : 0u;
    uint32_t RawID = Base + Index++ * Stride;
    ConstantInt *ID = ConstantInt::get(StateType, RawID);
    IDs.insert({&BB, ID});
    Buckets.insert({&BB, Bucket});
    ValidIDs.insert(RawID);
    Switches[Bucket]->addCase(ID, &BB);
    if (Keyed) {
      // Cross-block path-history entanglement: every dispatched block folds
      // its own unique seeded salt and current rolling `Key` into `Pred` once
      // on entry, so subsequent transition encodings depend on the dynamic
      // block trace rather than single-block local constants.
      KeyRng = splitMix64(KeyRng + 0x9e3779b97f4a7c15ULL);
      uint32_t BlockPredSalt = static_cast<uint32_t>(KeyRng) | uint32_t{1};
      IRBuilder<> PredBuilder(&*BB.getFirstInsertionPt());
      Value *OldPred =
          PredBuilder.CreateLoad(StateType, Pred, "lyra.flatten.p.old");
      Value *CurK =
          PredBuilder.CreateLoad(StateType, Key, "lyra.flatten.p.k");
      Value *MulP = MarkFlatten(PredBuilder.CreateMul(
          OldPred, ConstantInt::get(StateType, PredMul), "lyra.flatten.p.m"));
      Value *SaltP = MarkFlatten(PredBuilder.CreateXor(
          MulP, ConstantInt::get(StateType, BlockPredSalt), "lyra.flatten.p.s"));
      Value *ShK = MarkFlatten(PredBuilder.CreateLShr(
          CurK, ConstantInt::get(StateType, PredSh), "lyra.flatten.p.ks"));
      Value *NewPred = MarkFlatten(
          PredBuilder.CreateXor(SaltP, ShK, "lyra.flatten.p.next"));
      MarkFlatten(PredBuilder.CreateStore(NewPred, Pred));
    }
    if (Instruction *Term = BB.getTerminator()) {
      if (isa<ReturnInst>(Term)) {
        Term->setMetadata(
            "lyra.cff.state",
            MDNode::get(Context, {ConstantAsMetadata::get(ID)}));
      }
    }
  }
  uint64_t KeyedTransitions = 0;
  for (BasicBlock &BB : *F) {
    if (Synthetic.contains(&BB) || (HasWinEH && !EntryColorBlocks.contains(&BB)))
      continue;
    Instruction *Term = BB.getTerminator();
    if (!isa<UncondBrInst, CondBrInst, SwitchInst>(Term))
      continue;
    unsigned TargetDispatch = DispatchCount - 1;
    for (unsigned S = 0, E = Term->getNumSuccessors(); S != E; ++S) {
      unsigned B = Buckets.lookup(Term->getSuccessor(S));
      if (B < TargetDispatch)
        TargetDispatch = B;
    }
    IRBuilder<> Builder(Term);
    const auto *Conditional = dyn_cast<CondBrInst>(Term);
    Value *Next = IDs.lookup(Term->getSuccessor(0));
    uint32_t BlockKeyAdd = KeyAdd;
    if (Keyed) {
      KeyRng = splitMix64(KeyRng + 0x517cc1b727220a95ULL);
      BlockKeyAdd = static_cast<uint32_t>(KeyRng) | uint32_t{1};
    }
    if (Keyed && Conditional) {
      // Condition-coupled anti-concolic key salting: derive `KeyDelta` through
      // an independent arithmetic + register-barrier path while selecting the
      // salted state ID through `select`. Flipping either arm produces a
      // mismatched state ID guaranteed outside `ValidIDs`, trapping in
      // `lyra.flatten.invalid`.
      const uint32_t TrueRaw =
          static_cast<uint32_t>(IDs.lookup(Term->getSuccessor(0))->getZExtValue());
      const uint32_t FalseRaw =
          static_cast<uint32_t>(IDs.lookup(Term->getSuccessor(1))->getZExtValue());
      uint32_t TrueSalt = 0;
      uint32_t FalseSalt = 0;
      for (;;) {
        KeyRng = splitMix64(KeyRng + 0x9e3779b97f4a7c15ULL);
        TrueSalt = static_cast<uint32_t>(KeyRng) | 1u;
        FalseSalt = static_cast<uint32_t>(KeyRng >> 32) | 1u;
        if (TrueSalt == FalseSalt)
          continue;
        const uint32_t Delta = TrueSalt ^ FalseSalt;
        if (!ValidIDs.contains(TrueRaw ^ Delta) &&
            !ValidIDs.contains(FalseRaw ^ Delta))
          break;
      }
      Value *Cond = Conditional->getCondition();
      auto *SaltedSel = cast<SelectInst>(MarkFlatten(Builder.CreateSelect(
          Cond, ConstantInt::get(StateType, TrueRaw ^ TrueSalt),
          ConstantInt::get(StateType, FalseRaw ^ FalseSalt),
          "lyra.flatten.next")));
      BasicBlock *TrueSucc = Term->getSuccessor(0);
      BasicBlock *FalseSucc = Term->getSuccessor(1);
      if (TrueSucc != FalseSucc) {
        if (TrueSucc != &Entry && OrigPredCount.lookup(TrueSucc) == 1) {
          SaltedSel->setMetadata(
              "lyra.cff.unique_true",
              MDNode::get(Context,
                          {ConstantAsMetadata::get(
                              ConstantInt::get(StateType, TrueRaw))}));
        }
        if (FalseSucc != &Entry && OrigPredCount.lookup(FalseSucc) == 1) {
          SaltedSel->setMetadata(
              "lyra.cff.unique_false",
              MDNode::get(Context,
                          {ConstantAsMetadata::get(
                              ConstantInt::get(StateType, FalseRaw))}));
        }
      }
      Value *SaltedNext = SaltedSel;
      Value *PrevKey =
          Builder.CreateLoad(StateType, Key, "lyra.flatten.k.prev");
      Value *MulKey = MarkFlatten(Builder.CreateMul(
          PrevKey, ConstantInt::get(StateType, KeyMul), "lyra.flatten.k.mul"));
      Value *BaseKey = MarkFlatten(Builder.CreateXor(
          MulKey, ConstantInt::get(StateType, BlockKeyAdd), "lyra.flatten.k.base"));
      Value *CondExt =
          MarkFlatten(Builder.CreateZExt(Cond, StateType, "lyra.flatten.cext"));
      Value *DeltaScaled = MarkFlatten(Builder.CreateMul(
          CondExt, ConstantInt::get(StateType, TrueSalt - FalseSalt),
          "lyra.flatten.cdelta"));
      Value *DeltaRaw = MarkFlatten(Builder.CreateAdd(
          DeltaScaled, ConstantInt::get(StateType, FalseSalt),
          "lyra.flatten.csalt"));
      Value *KeyDelta =
          MakeBarrier(Builder, DeltaRaw, "lyra.flatten.k.opaque");
      Value *NextKey = MarkFlatten(
          Builder.CreateXor(BaseKey, KeyDelta, "lyra.flatten.k.next"));
      MarkFlatten(Builder.CreateStore(NextKey, Key));
      Value *CurPred =
          Builder.CreateLoad(StateType, Pred, "lyra.flatten.p.cur");
      Value *PredMask =
          EmitDispPredMask(Builder, CurPred, "lyra.flatten.p.mask");
      Value *PlainEnc0 = MarkFlatten(
          Builder.CreateXor(SaltedNext, BaseKey, "lyra.flatten.next.xor"));
      Value *PlainEnc = MarkFlatten(
          Builder.CreateXor(PlainEnc0, PredMask, "lyra.flatten.next.pxor"));
      Next = EmitKsInvolution(Builder, PlainEnc, "lyra.flatten.next.enc");
      ++KeyedTransitions;
    } else {
      if (Conditional) {
        auto *UnkeyedSel = cast<SelectInst>(MarkFlatten(Builder.CreateSelect(
            Conditional->getCondition(), Next, IDs.lookup(Term->getSuccessor(1)),
            "lyra.flatten.next")));
        BasicBlock *TrueSucc = Term->getSuccessor(0);
        BasicBlock *FalseSucc = Term->getSuccessor(1);
        if (TrueSucc != FalseSucc) {
          if (TrueSucc != &Entry && OrigPredCount.lookup(TrueSucc) == 1) {
            UnkeyedSel->setMetadata(
                "lyra.cff.unique_true",
                MDNode::get(Context,
                            {ConstantAsMetadata::get(IDs.lookup(TrueSucc))}));
          }
          if (FalseSucc != &Entry && OrigPredCount.lookup(FalseSucc) == 1) {
            UnkeyedSel->setMetadata(
                "lyra.cff.unique_false",
                MDNode::get(Context,
                            {ConstantAsMetadata::get(IDs.lookup(FalseSucc))}));
          }
        }
        Next = UnkeyedSel;
      }
      else if (auto *SI = dyn_cast<SwitchInst>(Term)) {
        // Reuse the selector SSA value: do not reevaluate, freeze or spill it
        // per case. Successors already include any critical-edge helper blocks.
        // Keep `lyra.flatten.match` unmarked so downstream point-function / MBA /
        // constant-blinding passes protect the user's original switch-case
        // constants (synthetic dispatcher state IDs stay tagged via `MarkFlatten`
        // on `Dispatches[D]` and `lyra.flatten.next`).
        Value *Selector = SI->getCondition();
        for (const auto &Case : SI->cases()) {
          Value *Matches = Builder.CreateICmpEQ(
              Selector, Case.getCaseValue(), "lyra.flatten.match");
          Next = MarkFlatten(Builder.CreateSelect(
              Matches, IDs.lookup(Case.getCaseSuccessor()), Next,
              "lyra.flatten.next"));
        }
      }
      if (Keyed) {
        Value *PrevKey =
            Builder.CreateLoad(StateType, Key, "lyra.flatten.k.prev");
        Value *MulKey = MarkFlatten(Builder.CreateMul(
            PrevKey, ConstantInt::get(StateType, KeyMul), "lyra.flatten.k.mul"));
        Value *NextKey = MarkFlatten(Builder.CreateXor(
            MulKey, ConstantInt::get(StateType, BlockKeyAdd), "lyra.flatten.k.next"));
        MarkFlatten(Builder.CreateStore(NextKey, Key));
        Value *CurPred =
            Builder.CreateLoad(StateType, Pred, "lyra.flatten.p.cur");
        Value *PredMask =
            EmitDispPredMask(Builder, CurPred, "lyra.flatten.p.mask");
        Value *PlainEnc0 = MarkFlatten(
            Builder.CreateXor(Next, NextKey, "lyra.flatten.next.xor"));
        Value *PlainEnc = MarkFlatten(
            Builder.CreateXor(PlainEnc0, PredMask, "lyra.flatten.next.pxor"));
        Next = EmitKsInvolution(Builder, PlainEnc, "lyra.flatten.next.enc");
        ++KeyedTransitions;
      }
    }
    auto *StateStore = cast<StoreInst>(MarkFlatten(Builder.CreateStore(Next, State)));
    if (ConstantInt *MyID = IDs.lookup(&BB)) {
      StateStore->setMetadata(
          "lyra.cff.state",
          MDNode::get(Context, {ConstantAsMetadata::get(MyID)}));
    }
    // IRBuilder retains the old terminator's debug location, but none of its
    // loop, profile or edge metadata is valid on the new dispatcher edge.
    Builder.CreateBr(Dispatches[TargetDispatch]);
    Term->eraseFromParent();
  }

  const uint64_t After = F->getInstructionCount();
  const uint64_t Added = After > Before ? After - Before : 0;
  if (Added > GrowthBound || Added > MaxGrowth)
    report_fatal_error("control-flow-flatten: instruction growth plan exceeded");
  F->addFnAttr("lyra.flatten");
  if (OriginallyAcyclic)
    F->addFnAttr("lyra.flatten.acyclic");
  else if (OriginallyColdBounded)
    F->addFnAttr("lyra.flatten.cold");
  if (Distributed)
    F->addFnAttr("lyra.flatten.distributed");
  Stats->reason = Success;
  Stats->blocks = Cases;
  Stats->spill_slots = Spills;
  Stats->instructions_added = Added;
  Stats->source_switches = SourceSwitches;
  Stats->source_switch_cases = SourceSwitchCases;
  Stats->keyed_transitions = KeyedTransitions;
  Stats->dispatchers = DispatchCount;
  return 1;
}
