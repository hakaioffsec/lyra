// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "llvm-c/Core.h"
#include "llvm/ADT/APInt.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/PostOrderIterator.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GetElementPtrTypeIterator.h"
#include "llvm/IR/GlobalAlias.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/Cloning.h"
#include "llvm/Transforms/Utils/CodeExtractor.h"
#include "llvm/Transforms/Utils/Local.h"
#include "llvm/Transforms/Utils/ValueMapper.h"
#include "loop_analysis.h"
#include "point_function.h"
#include "startup_analysis.h"
#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace llvm;

namespace {
// Keep the layout and reason numbers in sync with virtualization.rs.
struct VirtualizationStats {
  uint64_t reason;
  uint64_t bytecode_records;
  uint64_t register_slots;
  uint64_t handlers;
  uint64_t instructions_added;
  uint64_t switches;
  uint64_t switch_cases;
  uint64_t superinstructions;
  uint64_t superinstruction_handlers;
  uint64_t unfused_bytecode_records;
  uint64_t bswap_calls;
  uint64_t bitreverse_calls;
  uint64_t ctpop_calls;
  uint64_t diversified_handlers;
  uint64_t diversified_variants;
  uint64_t diversified_sites;
  uint64_t funnel_shift_calls;
  uint64_t minmax_calls;
  uint64_t abs_calls;
  uint64_t bit_scan_calls;
  uint64_t sat_arith_calls;
  uint64_t keyed_bytecode_words;
  uint64_t blinded_vm_constants;
  uint64_t nonlinear_diversified_handlers;
  uint64_t opaque_dispatch_functions;
  uint64_t threaded_dispatch_sites;
  uint64_t dark_bound_branches;
  uint64_t table_reencode_sites;
  uint64_t inlined_vm_callees;
  uint64_t predicated_superdag_merges;
  uint64_t rel_handler_tables;
  uint64_t decoy_records;
  uint64_t decoy_handlers;
  uint64_t stack_bytecode_functions;
  uint64_t masked_table_loads;
};
// Keep the layout and loop-class numbers in sync with virtualization.rs.
enum LoopClass : uint32_t {
  LoopNone = 0,
  LoopBoundedSmall = 1,
  LoopUnboundedOrNested = 2,
  LoopInHotCallee = 3,
};
struct FunctionInspectInfo {
  LLVMValueRef fn;
  uint64_t basic_blocks;
  uint64_t instructions;
  uint64_t max_bounded_trip_count;
  uint32_t loop_class;
  uint32_t loop_count;
  uint32_t max_loop_depth;
  uint32_t has_eh;
  uint32_t vm_hardened_eligible;
  uint64_t vm_hardened_reason;
};
constexpr uint64_t MaxSmallLoopTrips = lyra::kMaxSmallLoopTrips;
constexpr uint64_t MaxFunctionBoundedTrips = 32;
enum Reason : uint64_t {
  Success = 0,
  UnsafeFunction = 1,
  BlockBudget = 2,
  InstructionBudget = 3,
  UnsupportedInstruction = 4,
  UnsupportedType = 5,
  RegisterBudget = 6,
  BytecodeBudget = 7,
  GrowthBudget = 8,
  UnreachableBlock = 9,
  SwitchCaseBudget = 10,
  ModuleBudget = 11,
};
constexpr unsigned MaxRegisters = 256;
constexpr unsigned MaxPreColorRegisters = 512;
constexpr unsigned MaxInstructionsLegacy = 128;
constexpr unsigned MaxInstructionsOpaque = 512;
constexpr unsigned MaxRecords = 512;
constexpr unsigned RecordWords = 16;
constexpr unsigned MaxOperands = 12;
constexpr unsigned MaxBlocksLegacy = 32;
constexpr unsigned MaxBlocksOpaque = 64;
constexpr unsigned MaxSwitchCases = 16;
constexpr unsigned MaxSplitSwitchCases = 64;
constexpr unsigned MaxDemotedMsvcCaptures = 16;
constexpr unsigned MaxSuperinstructions = 16;
constexpr unsigned MaxSuperinstructionsOpaque = 96;
constexpr unsigned MaxSuperinstructionHandlers = 8;
constexpr unsigned MaxSuperinstructionHandlersOpaque = 24;
constexpr unsigned MaxSuperDagOps = 26;
constexpr unsigned MaxSuperDagInputs = RecordWords - 2;
constexpr unsigned MaxSuperDagHandlers = 20;
constexpr unsigned MaxSuperDags = 64;
constexpr unsigned MaxDiversifiedOps = 8;
constexpr unsigned MaxDiversifiedOpsOpaque = 24;
constexpr unsigned MaxDiversifiedVariants = 2;

bool safeType(Type *T, bool AllowFP = false) {
  if (auto *I = dyn_cast<IntegerType>(T))
    return I->getBitWidth() <= 64;
  if (auto *P = dyn_cast<PointerType>(T))
    return P->getAddressSpace() == 0;
  if (AllowFP && (T->isFloatTy() || T->isDoubleTy()))
    return true;
  return false;
}

constexpr unsigned MaxFlatAggregateFields = 16;

bool safeFlatAggregateType(Type *T, bool AllowFP = false) {
  if (auto *S = dyn_cast<StructType>(T)) {
    if (S->isOpaque() || S->getNumElements() == 0 ||
        S->getNumElements() > MaxFlatAggregateFields)
      return false;
    for (unsigned I = 0; I != S->getNumElements(); ++I)
      if (!safeType(S->getElementType(I), AllowFP))
        return false;
    return true;
  }
  if (auto *A = dyn_cast<ArrayType>(T)) {
    return A->getNumElements() >= 1 &&
           A->getNumElements() <= MaxFlatAggregateFields &&
           safeType(A->getElementType(), AllowFP);
  }
  return false;
}

bool safeSmallVectorElemType(Type *T) {
  if (auto *I = dyn_cast<IntegerType>(T)) {
    unsigned W = I->getBitWidth();
    return W == 8 || W == 16 || W == 32 || W == 64;
  }
  if (T->isFloatTy() || T->isDoubleTy())
    return true;
  if (auto *P = dyn_cast<PointerType>(T))
    return P->getAddressSpace() == 0;
  return false;
}

bool safeSmallFixedVectorType(Type *T, const DataLayout &DL) {
  auto *VTy = dyn_cast<FixedVectorType>(T);
  if (!VTy)
    return false;
  Type *ElemTy = VTy->getElementType();
  if (!safeSmallVectorElemType(ElemTy))
    return false;
  unsigned N = VTy->getNumElements();
  unsigned MaxLanes = ElemTy->isIntegerTy(8)    ? 16u
                      : ElemTy->isIntegerTy(16) ? 8u
                                                : 4u;
  if (N < 2 || N > MaxLanes)
    return false;
  uint64_t ElemSize = DL.getTypeStoreSize(ElemTy);
  return ElemSize > 0 && DL.getTypeAllocSize(ElemTy) == ElemSize &&
         DL.getTypeStoreSize(VTy) == N * ElemSize;
}

unsigned aggNumElements(Type *T) {
  if (auto *S = dyn_cast<StructType>(T))
    return S->getNumElements();
  return static_cast<unsigned>(cast<ArrayType>(T)->getNumElements());
}

Type *aggElementType(Type *T, unsigned Idx) {
  if (auto *S = dyn_cast<StructType>(T))
    return S->getElementType(Idx);
  return cast<ArrayType>(T)->getElementType();
}

unsigned aggFlatCount(Type *T, bool AllowFP = false) {
  if (T->isVoidTy())
    return 0;
  return safeFlatAggregateType(T, AllowFP) ? aggNumElements(T) : 1;
}

bool unsafeCC(CallingConv::ID CC) {
  return CC != CallingConv::C && CC != CallingConv::Fast &&
         CC != CallingConv::Cold;
}

bool unsafeAttributes(AttributeList A) {
  return A.hasFnAttr(Attribute::Naked) ||
         A.hasFnAttr(Attribute::ReturnsTwice) ||
         A.hasFnAttr(Attribute::Convergent) ||
         A.hasFnAttr(Attribute::NoDuplicate) ||
         A.hasFnAttr(Attribute::PresplitCoroutine) ||
         A.hasFnAttr(Attribute::OptimizeNone) || A.hasFnAttr("thunk");
}

bool unsafeParameter(AttributeSet A) {
  return A.hasAttribute(Attribute::InAlloca) ||
         A.hasAttribute(Attribute::Preallocated) ||
         A.hasAttribute(Attribute::SwiftError) ||
         A.hasAttribute(Attribute::SwiftAsync) || A.hasAttribute(Attribute::Nest);
}

bool hasExceptionHandling(const Function &F) {
  for (const BasicBlock &BB : F) {
    for (const Instruction &I : BB) {
      if (isa<InvokeInst>(&I) || I.isEHPad() || isa<ResumeInst>(&I) ||
          isa<CleanupReturnInst>(&I) || isa<CatchReturnInst>(&I) ||
          isa<CatchSwitchInst>(&I))
        return true;
    }
  }
  return false;
}

enum class EhMode : uint8_t {
  None = 0,
  Itanium,
  MsvcEH,
  Unsupported,
};

bool isSupportedLandingPadType(Type *T) {
  if (auto *PT = dyn_cast<PointerType>(T))
    return PT->getAddressSpace() == 0;
  if (auto *ST = dyn_cast<StructType>(T)) {
    return !ST->isOpaque() && ST->getNumElements() == 2 &&
           ST->getElementType(0)->isPointerTy() &&
           cast<PointerType>(ST->getElementType(0))->getAddressSpace() == 0 &&
           ST->getElementType(1)->isIntegerTy(32);
  }
  return false;
}

const Function *directCallee(const CallBase &C) {
  return dyn_cast<Function>(
      C.getCalledOperand()->stripPointerCastsAndAliases());
}

bool unsafeInvokeBase(const InvokeInst &Inv) {
  const Function *Callee = directCallee(Inv);
  bool IsVarArg =
      Inv.getFunctionType()->isVarArg() || (Callee && Callee->isVarArg());
  if (IsVarArg) {
    for (unsigned I = 0; I != Inv.arg_size(); ++I)
      if (Inv.getArgOperand(I)->getType()->isFloatingPointTy())
        return true;
  }
  if (unsafeCC(Inv.getCallingConv()) || Inv.isInlineAsm() ||
      Inv.hasOperandBundles() || unsafeAttributes(Inv.getAttributes()))
    return true;
  if (Callee &&
      (Callee->isIntrinsic() ||
       Callee->getFunctionType() != Inv.getFunctionType() ||
       unsafeCC(Callee->getCallingConv()) ||
       unsafeAttributes(Callee->getAttributes())))
    return true;
  for (unsigned I = 0; I != Inv.arg_size(); ++I) {
    if (unsafeParameter(Inv.getAttributes().getParamAttrs(I)) ||
        (Callee && I < Callee->arg_size() &&
         unsafeParameter(Callee->getAttributes().getParamAttrs(I))))
      return true;
  }
  return Inv.getNormalDest() == Inv.getUnwindDest() ||
         !Inv.getUnwindDest()->isEHPad();
}

struct MsvcEhLayout {
  SmallPtrSet<const BasicBlock *, 32> NonEntryBlocks;
  DenseMap<const BasicBlock *, SmallVector<const BasicBlock *, 16>>
      CatchRegionBlocks;
  DenseMap<const BasicBlock *, SmallVector<const BasicBlock *, 8>>
      CleanupRegionBlocks;
};

bool isMsvcEhPadBlock(const BasicBlock &BB) {
  return BB.isEHPad() &&
         isa<FuncletPadInst, CatchSwitchInst>(&*BB.getFirstNonPHIIt());
}

bool isValidMsvcCatchSwitchBlock(
    const BasicBlock &BB, const Function &F, bool AllowFP, unsigned Depth,
    SmallPtrSetImpl<const BasicBlock *> &Visiting,
    DenseMap<const BasicBlock *, bool> &CleanupCache,
    DenseMap<const BasicBlock *, bool> &SwitchCache, MsvcEhLayout &Layout);

bool isValidMsvcCleanupRegion(
    const BasicBlock &PadBB, const Function &F, bool AllowFP, unsigned Depth,
    SmallPtrSetImpl<const BasicBlock *> &Visiting,
    DenseMap<const BasicBlock *, bool> &CleanupCache,
    DenseMap<const BasicBlock *, bool> &SwitchCache, MsvcEhLayout &Layout) {
  if (auto It = CleanupCache.find(&PadBB); It != CleanupCache.end())
    return It->second;
  if (Depth >= 8 || !Visiting.insert(&PadBB).second)
    return false;

  auto Fail = [&]() {
    Visiting.erase(&PadBB);
    CleanupCache[&PadBB] = false;
    return false;
  };

  if (&PadBB == &F.getEntryBlock() || !PadBB.phis().empty() || !PadBB.isEHPad())
    return Fail();
  const auto *CP = dyn_cast<CleanupPadInst>(&*PadBB.getFirstNonPHIIt());
  if (!CP || !isa<ConstantTokenNone>(CP->getParentPad()))
    return Fail();
  for (const BasicBlock *Pred : predecessors(&PadBB)) {
    const Instruction *Term = Pred->getTerminator();
    if (const auto *Inv = dyn_cast<InvokeInst>(Term)) {
      if (Inv->getUnwindDest() != &PadBB)
        return Fail();
    } else if (const auto *CS = dyn_cast<CatchSwitchInst>(Term)) {
      if (!CS->hasUnwindDest() || CS->getUnwindDest() != &PadBB)
        return Fail();
    } else if (const auto *CR = dyn_cast<CleanupReturnInst>(Term)) {
      if (!CR->hasUnwindDest() || CR->getUnwindDest() != &PadBB)
        return Fail();
    } else {
      return Fail();
    }
  }

  constexpr unsigned MaxCleanupBlocks = 8;
  SmallVector<const BasicBlock *, 8> Region;
  SmallPtrSet<const BasicBlock *, 8> RegionSet;
  Region.push_back(&PadBB);
  RegionSet.insert(&PadBB);
  SmallVector<const BasicBlock *, 4> ChainedDests;

  for (size_t I = 0; I != Region.size(); ++I) {
    const BasicBlock *Cur = Region[I];
    const Instruction *Term = Cur->getTerminator();
    if (!Term)
      return Fail();
    if (const auto *CR = dyn_cast<CleanupReturnInst>(Term)) {
      if (CR->getCleanupPad() != CP)
        return Fail();
      if (CR->hasUnwindDest())
        ChainedDests.push_back(CR->getUnwindDest());
    } else if (isa<UncondBrInst, CondBrInst, SwitchInst>(Term)) {
      for (const BasicBlock *Succ : successors(Cur)) {
        if (Succ == &F.getEntryBlock() || Succ->isEHPad())
          return Fail();
        if (RegionSet.insert(Succ).second) {
          if (Region.size() >= MaxCleanupBlocks)
            return Fail();
          Region.push_back(Succ);
        }
      }
    } else if (!isa<UnreachableInst>(Term)) {
      return Fail();
    }
  }

  for (const BasicBlock *Cur : Region) {
    if (Cur != &PadBB) {
      for (const BasicBlock *Pred : predecessors(Cur)) {
        if (!RegionSet.contains(Pred))
          return Fail();
      }
    }
  }

  auto IsAllowedOuterVal = [&](const Value *V) -> bool {
    if (isa<Constant>(V))
      return true;
    if (const auto *Arg = dyn_cast<Argument>(V))
      return Arg->getParent() == &F;
    if (const auto *AI = dyn_cast<AllocaInst>(V))
      return AI->isStaticAlloca() && AI->getParent() == &F.getEntryBlock();
    return false;
  };

  for (const BasicBlock *Cur : Region) {
    for (const Instruction &I : *Cur) {
      if (&I == CP)
        continue;
      if (I.isEHPad() || isa<AllocaInst, InvokeInst, LandingPadInst, ResumeInst,
                             CatchSwitchInst, CatchPadInst, CatchReturnInst>(&I))
        return Fail();
      if (const auto *PN = dyn_cast<PHINode>(&I)) {
        if (Cur == &PadBB)
          return Fail();
        for (unsigned K = 0; K != PN->getNumIncomingValues(); ++K) {
          if (!RegionSet.contains(PN->getIncomingBlock(K)))
            return Fail();
        }
      }
      if (const auto *CB = dyn_cast<CallBase>(&I)) {
        if (CB->isInlineAsm() || CB->isMustTailCall())
          return Fail();
        for (unsigned BIdx = 0, BE = CB->getNumOperandBundles(); BIdx != BE;
             ++BIdx) {
          auto Bundle = CB->getOperandBundleAt(BIdx);
          if (Bundle.getTagID() != LLVMContext::OB_funclet ||
              Bundle.Inputs.size() != 1 || Bundle.Inputs[0].get() != CP)
            return Fail();
        }
      }
      if (!I.isTerminator()) {
        for (const Use &U : I.operands()) {
          const Value *V = U.get();
          if (IsAllowedOuterVal(V))
            continue;
          if (const auto *VI = dyn_cast<Instruction>(V);
              VI && RegionSet.contains(VI->getParent()))
            continue;
          return Fail();
        }
      } else if (const auto *Br = dyn_cast<CondBrInst>(&I)) {
        const Value *Cond = Br->getCondition();
        const auto *CondI = dyn_cast<Instruction>(Cond);
        if (!IsAllowedOuterVal(Cond) &&
            !(CondI && RegionSet.contains(CondI->getParent())))
          return Fail();
      } else if (const auto *Sw = dyn_cast<SwitchInst>(&I)) {
        const Value *Cond = Sw->getCondition();
        const auto *CondI = dyn_cast<Instruction>(Cond);
        if (!IsAllowedOuterVal(Cond) &&
            !(CondI && RegionSet.contains(CondI->getParent())))
          return Fail();
      }
      for (const User *Usr : I.users()) {
        const auto *UI = dyn_cast<Instruction>(Usr);
        if (!UI || !RegionSet.contains(UI->getParent()))
          return Fail();
      }
    }
  }

  for (const BasicBlock *NextUnw : ChainedDests) {
    if (!NextUnw || !NextUnw->isEHPad())
      return Fail();
    const Instruction *First = &*NextUnw->getFirstNonPHIIt();
    if (isa<CleanupPadInst>(First)) {
      if (!isValidMsvcCleanupRegion(*NextUnw, F, AllowFP, Depth + 1, Visiting,
                                    CleanupCache, SwitchCache, Layout))
        return Fail();
    } else if (isa<CatchSwitchInst>(First)) {
      if (!isValidMsvcCatchSwitchBlock(*NextUnw, F, AllowFP, Depth + 1,
                                       Visiting, CleanupCache, SwitchCache,
                                       Layout))
        return Fail();
    } else {
      return Fail();
    }
  }

  Visiting.erase(&PadBB);
  CleanupCache[&PadBB] = true;
  for (const BasicBlock *Cur : Region)
    Layout.NonEntryBlocks.insert(Cur);
  Layout.CleanupRegionBlocks[&PadBB] = std::move(Region);
  return true;
}

bool isValidMsvcCatchRegion(const BasicBlock &PadBB, const CatchSwitchInst *CS,
                            const Function &F, bool AllowFP,
                            MsvcEhLayout &Layout) {
  if (&PadBB == &F.getEntryBlock() || !PadBB.phis().empty() || !PadBB.isEHPad())
    return false;
  const auto *CP = dyn_cast<CatchPadInst>(&*PadBB.getFirstNonPHIIt());
  if (!CP || CP->getCatchSwitch() != CS)
    return false;
  for (const BasicBlock *Pred : predecessors(&PadBB)) {
    if (Pred != CS->getParent())
      return false;
  }

  auto IsAllowedOuterVal = [&](const Value *V) -> bool {
    if (isa<Constant>(V))
      return true;
    if (const auto *Arg = dyn_cast<Argument>(V))
      return Arg->getParent() == &F;
    if (const auto *AI = dyn_cast<AllocaInst>(V))
      return AI->isStaticAlloca() && AI->getParent() == &F.getEntryBlock();
    return false;
  };
  for (const Value *Arg : CP->arg_operands()) {
    if (!IsAllowedOuterVal(Arg))
      return false;
  }

  constexpr unsigned MaxCatchBlocks = 16;
  SmallVector<const BasicBlock *, 16> Region;
  SmallPtrSet<const BasicBlock *, 16> RegionSet;
  Region.push_back(&PadBB);
  RegionSet.insert(&PadBB);
  SmallVector<const CatchReturnInst *, 4> CatchRets;

  for (size_t I = 0; I != Region.size(); ++I) {
    const BasicBlock *Cur = Region[I];
    const Instruction *Term = Cur->getTerminator();
    if (!Term)
      return false;
    if (const auto *CR = dyn_cast<CatchReturnInst>(Term)) {
      if (CR->getCatchPad() != CP)
        return false;
      const BasicBlock *Dest = CR->getSuccessor();
      if (!Dest || Dest == &F.getEntryBlock() || Dest->isEHPad())
        return false;
      CatchRets.push_back(CR);
    } else if (isa<UncondBrInst, CondBrInst, SwitchInst>(Term)) {
      for (const BasicBlock *Succ : successors(Cur)) {
        if (Succ == &F.getEntryBlock() || Succ->isEHPad())
          return false;
        if (RegionSet.insert(Succ).second) {
          if (Region.size() >= MaxCatchBlocks)
            return false;
          Region.push_back(Succ);
        }
      }
    } else if (!isa<UnreachableInst>(Term)) {
      return false;
    }
  }

  for (const BasicBlock *Cur : Region) {
    if (Cur != &PadBB) {
      for (const BasicBlock *Pred : predecessors(Cur)) {
        if (!RegionSet.contains(Pred))
          return false;
      }
    }
  }

  for (const BasicBlock *Cur : Region) {
    for (const Instruction &I : *Cur) {
      if (&I == CP)
        continue;
      if (I.isEHPad() ||
          isa<AllocaInst, InvokeInst, LandingPadInst, ResumeInst,
              CatchSwitchInst, CleanupPadInst, CleanupReturnInst>(&I))
        return false;
      if (const auto *PN = dyn_cast<PHINode>(&I)) {
        if (Cur == &PadBB)
          return false;
        for (unsigned K = 0; K != PN->getNumIncomingValues(); ++K) {
          if (!RegionSet.contains(PN->getIncomingBlock(K)))
            return false;
        }
      }
      if (const auto *CB = dyn_cast<CallBase>(&I)) {
        if (CB->isInlineAsm() || CB->isMustTailCall())
          return false;
        for (unsigned BIdx = 0, BE = CB->getNumOperandBundles(); BIdx != BE;
             ++BIdx) {
          auto Bundle = CB->getOperandBundleAt(BIdx);
          if (Bundle.getTagID() != LLVMContext::OB_funclet ||
              Bundle.Inputs.size() != 1 || Bundle.Inputs[0].get() != CP)
            return false;
        }
      }
      if (!I.isTerminator()) {
        for (const Use &U : I.operands()) {
          const Value *V = U.get();
          if (IsAllowedOuterVal(V))
            continue;
          if (const auto *VI = dyn_cast<Instruction>(V);
              VI && RegionSet.contains(VI->getParent()))
            continue;
          return false;
        }
      } else if (const auto *Br = dyn_cast<CondBrInst>(&I)) {
        const Value *Cond = Br->getCondition();
        const auto *CondI = dyn_cast<Instruction>(Cond);
        if (!IsAllowedOuterVal(Cond) &&
            !(CondI && RegionSet.contains(CondI->getParent())))
          return false;
      } else if (const auto *Sw = dyn_cast<SwitchInst>(&I)) {
        const Value *Cond = Sw->getCondition();
        const auto *CondI = dyn_cast<Instruction>(Cond);
        if (!IsAllowedOuterVal(Cond) &&
            !(CondI && RegionSet.contains(CondI->getParent())))
          return false;
      }
      for (const User *Usr : I.users()) {
        const auto *UI = dyn_cast<Instruction>(Usr);
        if (!UI)
          return false;
        if (RegionSet.contains(UI->getParent()))
          continue;
        if (UI->getParent()->isEHPad() || I.getType()->isTokenTy() ||
            !safeType(I.getType(), AllowFP))
          return false;
      }
    }
  }

  for (const CatchReturnInst *CR : CatchRets) {
    const BasicBlock *RetBB = CR->getParent();
    const BasicBlock *Dest = CR->getSuccessor();
    if (RegionSet.contains(Dest))
      return false;
    for (const PHINode &PN : Dest->phis()) {
      if (!safeType(PN.getType(), AllowFP))
        return false;
      const Value *InV = PN.getIncomingValueForBlock(RetBB);
      if (!InV || InV == CP)
        return false;
      const auto *InI = dyn_cast<Instruction>(InV);
      if (!IsAllowedOuterVal(InV) &&
          !(InI && RegionSet.contains(InI->getParent())))
        return false;
    }
  }

  for (const BasicBlock *Cur : Region)
    Layout.NonEntryBlocks.insert(Cur);
  Layout.CatchRegionBlocks[&PadBB] = std::move(Region);
  return true;
}

bool isValidMsvcCatchSwitchBlock(
    const BasicBlock &BB, const Function &F, bool AllowFP, unsigned Depth,
    SmallPtrSetImpl<const BasicBlock *> &Visiting,
    DenseMap<const BasicBlock *, bool> &CleanupCache,
    DenseMap<const BasicBlock *, bool> &SwitchCache, MsvcEhLayout &Layout) {
  if (auto It = SwitchCache.find(&BB); It != SwitchCache.end())
    return It->second;
  if (Depth >= 8 || !Visiting.insert(&BB).second)
    return false;

  auto Fail = [&]() {
    Visiting.erase(&BB);
    SwitchCache[&BB] = false;
    return false;
  };

  if (&BB == &F.getEntryBlock() || !BB.phis().empty() || !BB.isEHPad())
    return Fail();
  const auto *CS = dyn_cast<CatchSwitchInst>(&*BB.getFirstNonPHIIt());
  if (!CS || CS != BB.getTerminator() ||
      !isa<ConstantTokenNone>(CS->getParentPad()))
    return Fail();
  if (CS->getNumHandlers() == 0 || CS->getNumHandlers() > 8)
    return Fail();
  for (const BasicBlock *Pred : predecessors(&BB)) {
    const Instruction *Term = Pred->getTerminator();
    if (const auto *Inv = dyn_cast<InvokeInst>(Term)) {
      if (Inv->getUnwindDest() != &BB)
        return Fail();
    } else if (const auto *CR = dyn_cast<CleanupReturnInst>(Term)) {
      if (!CR->hasUnwindDest() || CR->getUnwindDest() != &BB)
        return Fail();
    } else {
      return Fail();
    }
  }
  for (const BasicBlock *HBB : CS->handlers()) {
    if (!HBB || !isValidMsvcCatchRegion(*HBB, CS, F, AllowFP, Layout))
      return Fail();
  }
  if (CS->hasUnwindDest()) {
    const BasicBlock *Unw = CS->getUnwindDest();
    if (!Unw || !Unw->isEHPad())
      return Fail();
    const Instruction *First = &*Unw->getFirstNonPHIIt();
    if (isa<CleanupPadInst>(First)) {
      if (!isValidMsvcCleanupRegion(*Unw, F, AllowFP, Depth + 1, Visiting,
                                    CleanupCache, SwitchCache, Layout))
        return Fail();
    } else if (isa<CatchSwitchInst>(First)) {
      if (!isValidMsvcCatchSwitchBlock(*Unw, F, AllowFP, Depth + 1, Visiting,
                                       CleanupCache, SwitchCache, Layout))
        return Fail();
    } else {
      return Fail();
    }
  }

  Visiting.erase(&BB);
  SwitchCache[&BB] = true;
  Layout.NonEntryBlocks.insert(&BB);
  return true;
}

EhMode classifyEhMode(const Function &F, bool AllowOpaqueDispatch,
                      MsvcEhLayout *OutLayout = nullptr) {
  if (!hasExceptionHandling(F))
    return EhMode::None;
  if (!AllowOpaqueDispatch || !F.hasPersonalityFn())
    return EhMode::Unsupported;
  bool HasItanium = false;
  bool HasMsvc = false;
  for (const BasicBlock &BB : F) {
    for (const Instruction &I : BB) {
      if (const auto *LP = dyn_cast<LandingPadInst>(&I)) {
        HasItanium = true;
        if (&BB == &F.getEntryBlock() ||
            !isSupportedLandingPadType(LP->getType()) ||
            &*BB.getFirstNonPHIIt() != LP)
          return EhMode::Unsupported;
      } else if (const auto *Res = dyn_cast<ResumeInst>(&I)) {
        HasItanium = true;
        if (!isSupportedLandingPadType(Res->getValue()->getType()))
          return EhMode::Unsupported;
      } else if (isa<CleanupPadInst, CleanupReturnInst, CatchSwitchInst,
                     CatchPadInst, CatchReturnInst>(&I)) {
        HasMsvc = true;
      } else if (const auto *Inv = dyn_cast<InvokeInst>(&I)) {
        if (unsafeInvokeBase(*Inv))
          return EhMode::Unsupported;
      }
    }
  }
  if (HasItanium && HasMsvc)
    return EhMode::Unsupported;
  if (HasItanium) {
    for (const BasicBlock &BB : F) {
      if (const auto *Inv = dyn_cast<InvokeInst>(BB.getTerminator())) {
        if (!isa<LandingPadInst>(&*Inv->getUnwindDest()->getFirstNonPHIIt()))
          return EhMode::Unsupported;
      }
    }
    return EhMode::Itanium;
  }
  if (HasMsvc) {
    MsvcEhLayout Layout;
    SmallPtrSet<const BasicBlock *, 16> Visiting;
    DenseMap<const BasicBlock *, bool> CleanupCache;
    DenseMap<const BasicBlock *, bool> SwitchCache;
    SmallPtrSet<const BasicBlock *, 16> ValidUnwindDests;
    for (const BasicBlock &BB : F) {
      if (!BB.isEHPad())
        continue;
      const Instruction *First = &*BB.getFirstNonPHIIt();
      if (isa<CleanupPadInst>(First)) {
        if (isValidMsvcCleanupRegion(BB, F, AllowOpaqueDispatch, 0, Visiting,
                                     CleanupCache, SwitchCache, Layout))
          ValidUnwindDests.insert(&BB);
      } else if (isa<CatchSwitchInst>(First)) {
        if (isValidMsvcCatchSwitchBlock(BB, F, AllowOpaqueDispatch, 0, Visiting,
                                        CleanupCache, SwitchCache, Layout))
          ValidUnwindDests.insert(&BB);
      }
    }
    for (const BasicBlock &BB : F) {
      if (BB.isEHPad() && !Layout.NonEntryBlocks.contains(&BB))
        return EhMode::Unsupported;
      if (const auto *Inv = dyn_cast<InvokeInst>(BB.getTerminator())) {
        if (Layout.NonEntryBlocks.contains(&BB) ||
            !ValidUnwindDests.contains(Inv->getUnwindDest()))
          return EhMode::Unsupported;
      }
      if (!Layout.NonEntryBlocks.contains(&BB)) {
        for (const Instruction &I : BB) {
          if (isa<CleanupPadInst, CleanupReturnInst, CatchSwitchInst,
                  CatchPadInst, CatchReturnInst>(&I))
            return EhMode::Unsupported;
        }
      }
    }
    // Reject catchret landing in any MSVC funclet block or escaping values into
    // another MSVC funclet block.
    for (const auto &Entry : Layout.CatchRegionBlocks) {
      SmallPtrSet<const BasicBlock *, 16> ThisRegion(Entry.second.begin(),
                                                     Entry.second.end());
      for (const BasicBlock *Cur : Entry.second) {
        if (const auto *CR = dyn_cast<CatchReturnInst>(Cur->getTerminator())) {
          if (Layout.NonEntryBlocks.contains(CR->getSuccessor()))
            return EhMode::Unsupported;
        }
        for (const Instruction &I : *Cur) {
          for (const User *Usr : I.users()) {
            const auto *UI = dyn_cast<Instruction>(Usr);
            if (!UI)
              return EhMode::Unsupported;
            if (!ThisRegion.contains(UI->getParent()) &&
                Layout.NonEntryBlocks.contains(UI->getParent()))
              return EhMode::Unsupported;
          }
        }
      }
    }
    if (OutLayout)
      *OutLayout = std::move(Layout);
    return EhMode::MsvcEH;
  }
  return EhMode::Unsupported;
}

void collectMsvcNonEntryBlocks(const Function &F,
                               SmallPtrSetImpl<const BasicBlock *> &Out) {
  MsvcEhLayout Layout;
  if (classifyEhMode(F, /*AllowOpaqueDispatch=*/true, &Layout) ==
      EhMode::MsvcEH) {
    Out.insert(Layout.NonEntryBlocks.begin(), Layout.NonEntryBlocks.end());
  } else {
    for (const BasicBlock &BB : F)
      if (isMsvcEhPadBlock(BB))
        Out.insert(&BB);
  }
}

// Collects MSVC EH funclet blocks (catchswitch blocks plus regions reachable
// from cleanuppad/catchpad before cleanupret/catchret/unreachable) so
// pre-normalization can spill dominating entry-color SSA values read inside
// funclets into static entry allocas.
bool collectMsvcFuncletBlocksRaw(
    const Function &F, SmallPtrSetImpl<const BasicBlock *> &NonEntrySet) {
  constexpr unsigned MaxFuncletBlocks = 64;
  bool HasMsvc = false;
  for (const BasicBlock &BB : F) {
    for (const Instruction &I : BB) {
      if (isa<LandingPadInst, ResumeInst>(&I))
        return false;
      if (isa<CleanupPadInst, CatchPadInst, CatchSwitchInst>(&I))
        HasMsvc = true;
    }
  }
  if (!HasMsvc)
    return false;
  SmallVector<const BasicBlock *, 32> Work;
  for (const BasicBlock &BB : F) {
    if (!BB.isEHPad() || &BB == &F.getEntryBlock())
      continue;
    const Instruction *First = &*BB.getFirstNonPHIIt();
    if (isa<CatchSwitchInst>(First)) {
      if (NonEntrySet.insert(&BB).second &&
          NonEntrySet.size() > MaxFuncletBlocks)
        return false;
    } else if (isa<CleanupPadInst, CatchPadInst>(First)) {
      if (NonEntrySet.insert(&BB).second) {
        if (NonEntrySet.size() > MaxFuncletBlocks)
          return false;
        Work.push_back(&BB);
      }
    }
  }
  while (!Work.empty()) {
    const BasicBlock *Cur = Work.pop_back_val();
    const Instruction *Term = Cur->getTerminator();
    if (!Term)
      return false;
    if (isa<UncondBrInst, CondBrInst, SwitchInst>(Term)) {
      for (const BasicBlock *Succ : successors(Cur)) {
        if (Succ == &F.getEntryBlock() || Succ->isEHPad())
          continue;
        if (NonEntrySet.insert(Succ).second) {
          if (NonEntrySet.size() > MaxFuncletBlocks)
            return false;
          Work.push_back(Succ);
        }
      }
    }
  }
  return !NonEntrySet.empty();
}

bool isDemotableMsvcOuterDef(const Instruction *DefI, const Function &F,
                             const SmallPtrSetImpl<const BasicBlock *> &NonEntry) {
  if (!DefI || NonEntry.contains(DefI->getParent()))
    return false;
  if (isa<AllocaInst>(DefI) || DefI->isEHPad() ||
      DefI->getType()->isVoidTy() || DefI->getType()->isTokenTy())
    return false;
  if (!safeType(DefI->getType(), /*AllowFP=*/true))
    return false;
  if (const auto *Inv = dyn_cast<InvokeInst>(DefI)) {
    const BasicBlock *Norm = Inv->getNormalDest();
    return Norm && !NonEntry.contains(Norm) &&
           Norm->getSinglePredecessor() == Inv->getParent();
  }
  if (DefI->isTerminator())
    return false;
  (void)F;
  return true;
}

bool hasDemotableMsvcFuncletCaptures(const Function &F) {
  if (!F.hasPersonalityFn())
    return false;
  SmallPtrSet<const BasicBlock *, 32> NonEntry;
  if (!collectMsvcFuncletBlocksRaw(F, NonEntry))
    return false;
  SmallPtrSet<const Instruction *, 16> Captures;
  auto InspectVal = [&](const Value *V) -> bool {
    const auto *DefI = dyn_cast<Instruction>(V);
    if (!DefI || NonEntry.contains(DefI->getParent()))
      return true;
    if (const auto *AI = dyn_cast<AllocaInst>(DefI);
        AI && AI->isStaticAlloca() && AI->getParent() == &F.getEntryBlock())
      return true;
    if (!isDemotableMsvcOuterDef(DefI, F, NonEntry))
      return false;
    Captures.insert(DefI);
    return Captures.size() <= MaxDemotedMsvcCaptures;
  };
  for (const BasicBlock *BB : NonEntry) {
    for (const Instruction &I : *BB) {
      if (isa<CatchSwitchInst, CatchPadInst, CleanupPadInst, CleanupReturnInst,
              CatchReturnInst>(&I))
        continue;
      if (const auto *PN = dyn_cast<PHINode>(&I)) {
        for (unsigned K = 0; K != PN->getNumIncomingValues(); ++K) {
          if (!NonEntry.contains(PN->getIncomingBlock(K)))
            return false;
          if (!InspectVal(PN->getIncomingValue(K)))
            return false;
        }
        continue;
      }
      if (!I.isTerminator()) {
        for (const Use &U : I.operands()) {
          if (!InspectVal(U.get()))
            return false;
        }
      } else if (const auto *Br = dyn_cast<CondBrInst>(&I)) {
        if (!InspectVal(Br->getCondition()))
          return false;
      } else if (const auto *Sw = dyn_cast<SwitchInst>(&I)) {
        if (!InspectVal(Sw->getCondition()))
          return false;
      }
    }
    if (const auto *CR = dyn_cast<CatchReturnInst>(BB->getTerminator())) {
      const BasicBlock *Dest = CR->getSuccessor();
      if (Dest && !NonEntry.contains(Dest)) {
        for (const PHINode &PN : Dest->phis()) {
          for (unsigned K = 0; K != PN.getNumIncomingValues(); ++K) {
            if (PN.getIncomingBlock(K) == BB &&
                !InspectVal(PN.getIncomingValue(K)))
              return false;
          }
        }
      }
    }
  }
  return !Captures.empty();
}

// Pre-demote dominating entry-color SSA instructions captured inside MSVC
// cleanup/catch funclets (or catchret destination PHIs) into static entry
// allocas on temporary WorkF so WinEHPrepare and VM planning stay 100% sound.
bool demoteMsvcFuncletCaptures(Function &WorkF) {
  SmallPtrSet<const BasicBlock *, 32> NonEntry;
  if (!collectMsvcFuncletBlocksRaw(WorkF, NonEntry))
    return false;
  DominatorTree DT(WorkF);

  struct InstUseSite {
    Instruction *UserI;
    unsigned OpIdx;
    Instruction *DefI;
  };
  struct PhiUseSite {
    PHINode *Phi;
    unsigned InIdx;
    Instruction *ReloadBefore;
    Instruction *DefI;
  };
  SmallVector<Instruction *, 16> DistinctDefs;
  SmallPtrSet<Instruction *, 16> DistinctDefSet;
  SmallVector<InstUseSite, 32> InstUses;
  SmallVector<PhiUseSite, 16> PhiUses;

  auto RegisterDef = [&](Value *V, const Instruction *DomPoint) -> Instruction * {
    auto *DefI = dyn_cast<Instruction>(V);
    if (!DefI || NonEntry.contains(DefI->getParent()))
      return nullptr;
    if (const auto *AI = dyn_cast<AllocaInst>(DefI);
        AI && AI->isStaticAlloca() &&
        AI->getParent() == &WorkF.getEntryBlock())
      return nullptr;
    if (!isDemotableMsvcOuterDef(DefI, WorkF, NonEntry))
      return nullptr;
    if (!DT.dominates(DefI, DomPoint))
      return nullptr;
    if (DistinctDefSet.insert(DefI).second) {
      if (DistinctDefs.size() >= MaxDemotedMsvcCaptures)
        return nullptr;
      DistinctDefs.push_back(DefI);
    }
    return DefI;
  };

  for (BasicBlock &BB : WorkF) {
    if (!NonEntry.contains(&BB))
      continue;
    for (Instruction &I : BB) {
      if (isa<CatchSwitchInst, CatchPadInst, CleanupPadInst, CleanupReturnInst,
              CatchReturnInst>(&I))
        continue;
      if (auto *PN = dyn_cast<PHINode>(&I)) {
        for (unsigned K = 0; K != PN->getNumIncomingValues(); ++K) {
          BasicBlock *InBB = PN->getIncomingBlock(K);
          if (!NonEntry.contains(InBB) || !InBB->getTerminator())
            return false;
          Value *InV = PN->getIncomingValue(K);
          auto *DefI = dyn_cast<Instruction>(InV);
          if (!DefI || NonEntry.contains(DefI->getParent()))
            continue;
          if (const auto *AI = dyn_cast<AllocaInst>(DefI);
              AI && AI->isStaticAlloca() &&
              AI->getParent() == &WorkF.getEntryBlock())
            continue;
          Instruction *Reg = RegisterDef(InV, InBB->getTerminator());
          if (!Reg)
            return false;
          PhiUses.push_back({PN, K, InBB->getTerminator(), Reg});
        }
        continue;
      }
      auto CheckOperand = [&](unsigned OpIdx) -> bool {
        Value *V = I.getOperand(OpIdx);
        auto *DefI = dyn_cast<Instruction>(V);
        if (!DefI || NonEntry.contains(DefI->getParent()))
          return true;
        if (const auto *AI = dyn_cast<AllocaInst>(DefI);
            AI && AI->isStaticAlloca() &&
            AI->getParent() == &WorkF.getEntryBlock())
          return true;
        Instruction *Reg = RegisterDef(V, &I);
        if (!Reg)
          return false;
        InstUses.push_back({&I, OpIdx, Reg});
        return true;
      };
      if (!I.isTerminator()) {
        for (unsigned OpIdx = 0; OpIdx != I.getNumOperands(); ++OpIdx)
          if (!CheckOperand(OpIdx))
            return false;
      } else if (isa<CondBrInst, SwitchInst>(&I)) {
        if (!CheckOperand(0))
          return false;
      }
    }
    if (auto *CR = dyn_cast<CatchReturnInst>(BB.getTerminator())) {
      BasicBlock *Dest = CR->getSuccessor();
      if (Dest && !NonEntry.contains(Dest)) {
        for (PHINode &PN : Dest->phis()) {
          for (unsigned K = 0; K != PN.getNumIncomingValues(); ++K) {
            if (PN.getIncomingBlock(K) != &BB)
              continue;
            Value *InV = PN.getIncomingValue(K);
            auto *DefI = dyn_cast<Instruction>(InV);
            if (!DefI || NonEntry.contains(DefI->getParent()))
              continue;
            if (const auto *AI = dyn_cast<AllocaInst>(DefI);
                AI && AI->isStaticAlloca() &&
                AI->getParent() == &WorkF.getEntryBlock())
              continue;
            Instruction *Reg = RegisterDef(InV, CR);
            if (!Reg)
              return false;
            PhiUses.push_back({&PN, K, CR, Reg});
          }
        }
      }
    }
  }

  if (DistinctDefs.empty())
    return false;

  const DataLayout &DL = WorkF.getParent()->getDataLayout();
  DenseMap<Instruction *, AllocaInst *> SpillSlots;
  IRBuilder<> EntryB(&WorkF.getEntryBlock(), WorkF.getEntryBlock().begin());
  for (Instruction *DefI : DistinctDefs) {
    AllocaInst *Slot = EntryB.CreateAlloca(DefI->getType(), nullptr, "vm.eh.spill");
    Slot->setAlignment(DL.getABITypeAlign(DefI->getType()));
    SpillSlots[DefI] = Slot;
    if (auto *Inv = dyn_cast<InvokeInst>(DefI)) {
      BasicBlock *Norm = Inv->getNormalDest();
      IRBuilder<> SB(Norm, Norm->getFirstInsertionPt());
      SB.CreateAlignedStore(DefI, Slot, Slot->getAlign());
    } else if (isa<PHINode>(DefI)) {
      IRBuilder<> SB(DefI->getParent(), DefI->getParent()->getFirstInsertionPt());
      SB.CreateAlignedStore(DefI, Slot, Slot->getAlign());
    } else {
      IRBuilder<> SB(DefI->getParent(), std::next(DefI->getIterator()));
      SB.CreateAlignedStore(DefI, Slot, Slot->getAlign());
    }
  }

  for (const InstUseSite &Site : InstUses) {
    AllocaInst *Slot = SpillSlots[Site.DefI];
    IRBuilder<> LB(Site.UserI);
    LoadInst *Reload =
        LB.CreateAlignedLoad(Site.DefI->getType(), Slot, Slot->getAlign(), "vm.eh.reload");
    Site.UserI->setOperand(Site.OpIdx, Reload);
  }
  for (const PhiUseSite &Site : PhiUses) {
    AllocaInst *Slot = SpillSlots[Site.DefI];
    IRBuilder<> LB(Site.ReloadBefore);
    LoadInst *Reload =
        LB.CreateAlignedLoad(Site.DefI->getType(), Slot, Slot->getAlign(), "vm.eh.reload");
    Site.Phi->setIncomingValue(Site.InIdx, Reload);
  }
  return true;
}

bool unsafeFunction(const Function &F, bool AllowOpaqueDispatch = false,
                    bool AllowMsvcDemote = false) {
  StringRef Name = F.getName();
  if (F.hasFnAttribute("lyra.vm") || F.hasFnAttribute("lyra.runtime") ||
      Name.starts_with("__lyra_") ||
      Name.starts_with("lyra_decrypt_strings_stub_") ||
      unsafeCC(F.getCallingConv()) || F.isVarArg() ||
      F.hasGC() || F.getAddressSpace() != 0 || F.hasSection() ||
      F.hasPrefixData() || F.hasPrologueData() ||
      unsafeAttributes(F.getAttributes()) ||
      F.getDataLayout().getAllocaAddrSpace() != 0)
    return true;
  if (classifyEhMode(F, AllowOpaqueDispatch) == EhMode::Unsupported) {
    if (!(AllowOpaqueDispatch && AllowMsvcDemote &&
          hasDemotableMsvcFuncletCaptures(F)))
      return true;
  }
  for (unsigned I = 0; I != F.arg_size(); ++I)
    if (unsafeParameter(F.getAttributes().getParamAttrs(I)))
      return true;
  return false;
}

// Intrinsic addresses are not ordinary callable values. Only these exact,
// directly named scalar signatures can remain fixed in an operation handler.
Intrinsic::ID scalarIntegerIntrinsic(const CallInst &C) {
  const auto *F = dyn_cast<Function>(C.getCalledOperand());
  const auto *T = dyn_cast<IntegerType>(C.getType());
  if (!F || F->getAddressSpace() != 0 || !T || T->getBitWidth() > 64 ||
      F->getFunctionType() != C.getFunctionType())
    return Intrinsic::not_intrinsic;
  Intrinsic::ID ID = F->getIntrinsicID();
  switch (ID) {
  case Intrinsic::bswap:
    if (C.arg_size() != 1 || C.getArgOperand(0)->getType() != T ||
        T->getBitWidth() % 16 != 0)
      return Intrinsic::not_intrinsic;
    return ID;
  case Intrinsic::bitreverse:
  case Intrinsic::ctpop:
    if (C.arg_size() != 1 || C.getArgOperand(0)->getType() != T)
      return Intrinsic::not_intrinsic;
    return ID;
  case Intrinsic::smin:
  case Intrinsic::smax:
  case Intrinsic::umin:
  case Intrinsic::umax:
  case Intrinsic::sadd_sat:
  case Intrinsic::ssub_sat:
  case Intrinsic::uadd_sat:
  case Intrinsic::usub_sat:
    if (C.arg_size() != 2 || C.getArgOperand(0)->getType() != T ||
        C.getArgOperand(1)->getType() != T)
      return Intrinsic::not_intrinsic;
    return ID;
  case Intrinsic::fshl:
  case Intrinsic::fshr:
    if (C.arg_size() != 3 || C.getArgOperand(0)->getType() != T ||
        C.getArgOperand(1)->getType() != T ||
        C.getArgOperand(2)->getType() != T)
      return Intrinsic::not_intrinsic;
    return ID;
  case Intrinsic::abs:
  case Intrinsic::ctlz:
  case Intrinsic::cttz:
    if (C.arg_size() != 2 || C.getArgOperand(0)->getType() != T ||
        !C.getArgOperand(1)->getType()->isIntegerTy(1) ||
        !isa<ConstantInt>(C.getArgOperand(1)))
      return Intrinsic::not_intrinsic;
    return ID;
  default:
    return Intrinsic::not_intrinsic;
  }
}

// Pure IEEE-754 scalar binary32/binary64 intrinsics allowed under
// `--vm-opaque-dispatch`. Keeps extended/quad/vector FP intrinsics excluded.
Intrinsic::ID scalarFpIntrinsic(const CallInst &C) {
  const auto *F = dyn_cast<Function>(C.getCalledOperand());
  Type *T = C.getType();
  if (!F || F->getAddressSpace() != 0 ||
      !(T->isFloatTy() || T->isDoubleTy()) ||
      F->getFunctionType() != C.getFunctionType())
    return Intrinsic::not_intrinsic;
  Intrinsic::ID ID = F->getIntrinsicID();
  switch (ID) {
  case Intrinsic::fabs:
  case Intrinsic::sqrt:
  case Intrinsic::floor:
  case Intrinsic::ceil:
  case Intrinsic::trunc:
  case Intrinsic::round:
  case Intrinsic::roundeven:
  case Intrinsic::rint:
  case Intrinsic::nearbyint:
    if (C.arg_size() != 1 || C.getArgOperand(0)->getType() != T)
      return Intrinsic::not_intrinsic;
    return ID;
  case Intrinsic::copysign:
  case Intrinsic::minnum:
  case Intrinsic::maxnum:
  case Intrinsic::minimum:
  case Intrinsic::maximum:
    if (C.arg_size() != 2 || C.getArgOperand(0)->getType() != T ||
        C.getArgOperand(1)->getType() != T)
      return Intrinsic::not_intrinsic;
    return ID;
  case Intrinsic::fma:
  case Intrinsic::fmuladd:
    if (C.arg_size() != 3 || C.getArgOperand(0)->getType() != T ||
        C.getArgOperand(1)->getType() != T ||
        C.getArgOperand(2)->getType() != T)
      return Intrinsic::not_intrinsic;
    return ID;
  default:
    return Intrinsic::not_intrinsic;
  }
}

// Recognizes Lyra's pure scalar tied-register barrier (`asm "", "=r,0"`)
// emitted by earlier stages such as `--array-encode` so `--vm-opaque-dispatch`
// can virtualize array-reading user functions without stripping the barrier.
bool lyraPureScalarBarrier(const CallInst &C) {
  if (!C.isInlineAsm() || C.arg_size() != 1 || C.hasOperandBundles() ||
      C.isMustTailCall() || unsafeCC(C.getCallingConv()) ||
      unsafeAttributes(C.getAttributes()))
    return false;
  const auto *IA = dyn_cast<InlineAsm>(C.getCalledOperand());
  if (!IA || !IA->getAsmString().empty() ||
      IA->getConstraintString() != "=r,0" || IA->hasSideEffects() ||
      IA->isAlignStack() || IA->canThrow())
    return false;
  Type *T = C.getType();
  if (!T->isIntegerTy() || !safeType(T) || C.getArgOperand(0)->getType() != T)
    return false;
  unsigned W = T->getIntegerBitWidth();
  if (W < 8 || W > 64)
    return false;
  return C.doesNotAccessMemory() && C.doesNotThrow();
}

bool isIgnorableHintIntrinsic(const CallInst &C) {
  const auto *F = dyn_cast<Function>(C.getCalledOperand());
  if (!F || !C.getType()->isVoidTy())
    return false;
  Intrinsic::ID ID = F->getIntrinsicID();
  return ID == Intrinsic::lifetime_start || ID == Intrinsic::lifetime_end ||
         ID == Intrinsic::assume ||
         ID == Intrinsic::experimental_noalias_scope_decl;
}

bool isTransparentExpectIntrinsic(const CallInst &C) {
  const auto *F = dyn_cast<Function>(C.getCalledOperand());
  if (!F || F->getFunctionType() != C.getFunctionType() ||
      !safeType(C.getType()))
    return false;
  Intrinsic::ID ID = F->getIntrinsicID();
  if (ID == Intrinsic::expect && C.arg_size() == 2 &&
      C.getArgOperand(0)->getType() == C.getType())
    return true;
  if (ID == Intrinsic::expect_with_probability && C.arg_size() == 3 &&
      C.getArgOperand(0)->getType() == C.getType())
    return true;
  return false;
}

Intrinsic::ID memoryTransferIntrinsic(const CallInst &C) {
  const auto *F = dyn_cast<Function>(C.getCalledOperand());
  if (!F || F->getAddressSpace() != 0 || !C.getType()->isVoidTy() ||
      F->getFunctionType() != C.getFunctionType() || C.arg_size() != 4 ||
      C.hasOperandBundles() || C.isMustTailCall() ||
      unsafeCC(C.getCallingConv()) || unsafeAttributes(C.getAttributes()))
    return Intrinsic::not_intrinsic;
  if (!C.getArgOperand(3)->getType()->isIntegerTy(1) ||
      !isa<ConstantInt>(C.getArgOperand(3)))
    return Intrinsic::not_intrinsic;
  Type *DstTy = C.getArgOperand(0)->getType();
  Type *LenTy = C.getArgOperand(2)->getType();
  if (!DstTy->isPointerTy() || DstTy->getPointerAddressSpace() != 0 ||
      !(LenTy->isIntegerTy(32) || LenTy->isIntegerTy(64)))
    return Intrinsic::not_intrinsic;
  Intrinsic::ID ID = F->getIntrinsicID();
  switch (ID) {
  case Intrinsic::memcpy:
  case Intrinsic::memmove: {
    Type *SrcTy = C.getArgOperand(1)->getType();
    if (!SrcTy->isPointerTy() || SrcTy->getPointerAddressSpace() != 0)
      return Intrinsic::not_intrinsic;
    return ID;
  }
  case Intrinsic::memset:
    if (!C.getArgOperand(1)->getType()->isIntegerTy(8))
      return Intrinsic::not_intrinsic;
    return ID;
  default:
    return Intrinsic::not_intrinsic;
  }
}

Intrinsic::ID overflowIntrinsic(const CallInst &C) {
  const auto *F = dyn_cast<Function>(C.getCalledOperand());
  if (!F || F->getAddressSpace() != 0 ||
      F->getFunctionType() != C.getFunctionType() || C.arg_size() != 2 ||
      C.hasOperandBundles())
    return Intrinsic::not_intrinsic;
  const auto *ST = dyn_cast<StructType>(C.getType());
  if (!ST || ST->isOpaque() || ST->getNumElements() != 2 ||
      !ST->getElementType(1)->isIntegerTy(1))
    return Intrinsic::not_intrinsic;
  const auto *ITy = dyn_cast<IntegerType>(ST->getElementType(0));
  if (!ITy || C.getArgOperand(0)->getType() != ITy ||
      C.getArgOperand(1)->getType() != ITy)
    return Intrinsic::not_intrinsic;
  unsigned W = ITy->getBitWidth();
  if (W < 1 || W > 64)
    return Intrinsic::not_intrinsic;
  Intrinsic::ID ID = F->getIntrinsicID();
  switch (ID) {
  case Intrinsic::uadd_with_overflow:
  case Intrinsic::usub_with_overflow:
  case Intrinsic::sadd_with_overflow:
  case Intrinsic::ssub_with_overflow:
    return ID;
  case Intrinsic::umul_with_overflow:
  case Intrinsic::smul_with_overflow:
    return (W <= 32 || W == 64) ? ID : Intrinsic::not_intrinsic;
  default:
    return Intrinsic::not_intrinsic;
  }
}

bool ehTypeIdIntrinsic(const CallInst &C) {
  const auto *F = dyn_cast<Function>(C.getCalledOperand());
  if (!F || F->getIntrinsicID() != Intrinsic::eh_typeid_for ||
      F->getAddressSpace() != 0 ||
      F->getFunctionType() != C.getFunctionType() || C.arg_size() != 1 ||
      !C.getType()->isIntegerTy(32))
    return false;
  auto *ArgPtr = dyn_cast<PointerType>(C.getArgOperand(0)->getType());
  if (!ArgPtr || ArgPtr->getAddressSpace() != 0)
    return false;
  return isa<GlobalValue>(C.getArgOperand(0)->stripPointerCasts());
}

bool fixedIntrinsicOperand(const Instruction &I, unsigned Operand) {
  const auto *C = dyn_cast<CallInst>(&I);
  if (!C)
    return false;
  if (lyraPureScalarBarrier(*C))
    return Operand == C->getCalledOperandUse().getOperandNo();
  if (memoryTransferIntrinsic(*C) != Intrinsic::not_intrinsic)
    return Operand == C->getCalledOperandUse().getOperandNo() || Operand == 3;
  if (ehTypeIdIntrinsic(*C))
    return Operand == C->getCalledOperandUse().getOperandNo() || Operand == 0;
  if (scalarFpIntrinsic(*C) != Intrinsic::not_intrinsic)
    return Operand == C->getCalledOperandUse().getOperandNo();
  Intrinsic::ID ID = scalarIntegerIntrinsic(*C);
  if (ID == Intrinsic::not_intrinsic)
    return false;
  return Operand == C->getCalledOperandUse().getOperandNo() ||
         ((ID == Intrinsic::abs || ID == Intrinsic::ctlz ||
           ID == Intrinsic::cttz) &&
          Operand == 1);
}

bool unsafeCall(const CallInst &C, bool AllowOpaqueDispatch) {
  if (AllowOpaqueDispatch && lyraPureScalarBarrier(C))
    return false;
  const Function *F = directCallee(C);
  bool IsVarArgCall = C.getFunctionType()->isVarArg() || (F && F->isVarArg());
  if (IsVarArgCall) {
    if (!AllowOpaqueDispatch)
      return true;
    // Keep variadic FP arguments fail-closed (ABI promotion / SysV %al /
    // Darwin ARM64 vararg stack-spill contracts differ from fixed calls).
    for (unsigned I = 0; I != C.arg_size(); ++I)
      if (C.getArgOperand(I)->getType()->isFloatingPointTy())
        return true;
  }
  if (unsafeCC(C.getCallingConv()) ||
      C.isInlineAsm() || C.hasOperandBundles() || C.isMustTailCall() ||
      unsafeAttributes(C.getAttributes()))
    return true;
  if (F && ((F->isIntrinsic() &&
             scalarIntegerIntrinsic(C) == Intrinsic::not_intrinsic &&
             (!AllowOpaqueDispatch ||
              (memoryTransferIntrinsic(C) == Intrinsic::not_intrinsic &&
               scalarFpIntrinsic(C) == Intrinsic::not_intrinsic &&
               !ehTypeIdIntrinsic(C)))) ||
            F->getFunctionType() != C.getFunctionType() ||
            unsafeCC(F->getCallingConv()) || unsafeAttributes(F->getAttributes())))
    return true;
  for (unsigned I = 0; I != C.arg_size(); ++I)
    if (unsafeParameter(C.getAttributes().getParamAttrs(I)) ||
        (F && I < F->arg_size() &&
         unsafeParameter(F->getAttributes().getParamAttrs(I))))
      return true;
  return false;
}

// An indirect handler must not lose ABI attributes previously discoverable on
// the direct declaration. Call-site attributes take precedence, just as LLVM's
// CallBase attribute queries do. Do not import definition-only function attrs.
AttributeList callAttributes(const CallBase &C) {
  AttributeList A = C.getAttributes();
  const Function *F = directCallee(C);
  if (!F || F->isIntrinsic())
    return A;
  auto Inherit = [&](unsigned Index, AttributeSet Source) {
    AttributeSet Existing = A.getAttributes(Index);
    for (Attribute Attr : Source) {
      bool Has = Attr.isStringAttribute()
                     ? Existing.hasAttribute(Attr.getKindAsString())
                     : Existing.hasAttribute(Attr.getKindAsEnum());
      if (!Has)
        A = A.addAttributeAtIndex(C.getContext(), Index, Attr);
    }
  };
  Inherit(AttributeList::ReturnIndex, F->getAttributes().getRetAttrs());
  for (unsigned I = 0; I != C.arg_size() && I != F->arg_size(); ++I)
    Inherit(I + AttributeList::FirstArgIndex,
            F->getAttributes().getParamAttrs(I));
  return A;
}

bool integerOpcode(unsigned Op) {
  switch (Op) {
  case Instruction::Add:
  case Instruction::Sub:
  case Instruction::Mul:
  case Instruction::UDiv:
  case Instruction::SDiv:
  case Instruction::URem:
  case Instruction::SRem:
  case Instruction::Shl:
  case Instruction::LShr:
  case Instruction::AShr:
  case Instruction::And:
  case Instruction::Or:
  case Instruction::Xor:
    return true;
  default:
    return false;
  }
}

bool superBinary(const Instruction &I) {
  if (!I.getType()->isIntegerTy() || !safeType(I.getType()))
    return false;
  switch (I.getOpcode()) {
  case Instruction::Add:
  case Instruction::Sub:
  case Instruction::Mul:
  case Instruction::Shl:
  case Instruction::LShr:
  case Instruction::AShr:
  case Instruction::And:
  case Instruction::Or:
  case Instruction::Xor:
    return true;
  default:
    return false;
  }
}

bool isDefinedValue(const Value *V,
                    const SmallPtrSetImpl<const Value *> &Defined) {
  return isa<ConstantInt>(V) || Defined.contains(V);
}

bool resultIsDefined(const Instruction &I,
                     const SmallPtrSetImpl<const Value *> &Defined) {
  if (!I.getType()->isIntegerTy())
    return false;
  LLVMValueRef Raw = wrap(&I);
  switch (I.getOpcode()) {
  case Instruction::Load:
    return I.hasMetadata(LLVMContext::MD_noundef);
  case Instruction::Add:
  case Instruction::Sub:
  case Instruction::Mul:
  case Instruction::Trunc:
    if (LLVMGetNSW(Raw) != 0 || LLVMGetNUW(Raw) != 0)
      return false;
    break;
  case Instruction::Or:
    if (LLVMGetIsDisjoint(Raw) != 0)
      return false;
    break;
  case Instruction::ZExt:
    if (LLVMGetNNeg(Raw) != 0)
      return false;
    break;
  case Instruction::ICmp:
    if (LLVMGetICmpSameSign(Raw) != 0)
      return false;
    break;
  case Instruction::Shl: {
    if (LLVMGetNSW(Raw) != 0 || LLVMGetNUW(Raw) != 0)
      return false;
    if (I.getType()->getIntegerBitWidth() <= 1)
      return false;
    const auto *Amount = dyn_cast<ConstantInt>(I.getOperand(1));
    if (!Amount || !Amount->isOne())
      return false;
    break;
  }
  case Instruction::Call: {
    const auto &C = cast<CallInst>(I);
    return lyraPureScalarBarrier(C) &&
           isDefinedValue(C.getArgOperand(0), Defined);
  }
  case Instruction::And:
  case Instruction::Xor:
  case Instruction::SExt:
  case Instruction::Select:
  case Instruction::PHI:
  case Instruction::Freeze:
    break;
  default:
    return false;
  }
  for (const Use &U : I.operands()) {
    const Value *V = U.get();
    if (!V->getType()->isIntegerTy() || !isDefinedValue(V, Defined))
      return false;
  }
  return true;
}

bool isDiversifiableBinary(const Instruction &I,
                           const SmallPtrSetImpl<const Value *> &Defined,
                           bool AllowFreeze = false) {
  switch (I.getOpcode()) {
  case Instruction::Add:
  case Instruction::Sub:
  case Instruction::Xor:
  case Instruction::And:
  case Instruction::Or:
    break;
  default:
    return false;
  }
  const auto *Ty = dyn_cast<IntegerType>(I.getType());
  if (!Ty || Ty->getBitWidth() < 2 || Ty->getBitWidth() > 64)
    return false;
  if (I.hasMetadataOtherThanDebugLoc())
    return false;
  if (AllowFreeze)
    return true;
  return isDefinedValue(I.getOperand(0), Defined) &&
         isDefinedValue(I.getOperand(1), Defined);
}

bool isCubicEqICmp(const Instruction &I,
                   const SmallPtrSetImpl<const Value *> &Defined,
                   bool AllowFreeze = false) {
  const auto *Cmp = dyn_cast<ICmpInst>(&I);
  if (!Cmp)
    return false;
  ICmpInst::Predicate Pred = Cmp->getPredicate();
  if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
    return false;
  const auto *Ty = dyn_cast<IntegerType>(Cmp->getOperand(0)->getType());
  if (!Ty || Ty->getBitWidth() < 8 || Ty->getBitWidth() > 64)
    return false;
  if (Cmp->hasMetadataOtherThanDebugLoc())
    return false;
  if (AllowFreeze)
    return true;
  return isDefinedValue(Cmp->getOperand(0), Defined) &&
         isDefinedValue(Cmp->getOperand(1), Defined);
}

bool fpOpcode(unsigned Op) {
  switch (Op) {
  case Instruction::FAdd:
  case Instruction::FSub:
  case Instruction::FMul:
  case Instruction::FDiv:
  case Instruction::FRem:
  case Instruction::FNeg:
    return true;
  default:
    return false;
  }
}

bool fpCast(unsigned Op) {
  switch (Op) {
  case Instruction::FPTrunc:
  case Instruction::FPExt:
  case Instruction::FPToUI:
  case Instruction::FPToSI:
  case Instruction::UIToFP:
  case Instruction::SIToFP:
    return true;
  default:
    return false;
  }
}

bool scalarCast(unsigned Op) {
  return Op == Instruction::Trunc || Op == Instruction::ZExt ||
         Op == Instruction::SExt || Op == Instruction::BitCast ||
         Op == Instruction::PtrToInt || Op == Instruction::IntToPtr;
}

bool integralCast(unsigned Op, Type *From, Type *To, const DataLayout &DL) {
  return (Op != Instruction::PtrToInt || !DL.isNonIntegralPointerType(From)) &&
         (Op != Instruction::IntToPtr || !DL.isNonIntegralPointerType(To));
}

// Never follow a global's initializer: its address is an ordinary pointer,
// regardless of the representation of the object stored there. Aliases and
// constant expressions, in contrast, participate in computing that address.
bool safeConstant(const Constant *C, const DataLayout &DL,
                  SmallPtrSetImpl<const Constant *> &Seen,
                  bool AllowFP = false) {
  if (!safeType(C->getType(), AllowFP) ||
      isa<UndefValue, PoisonValue, BlockAddress>(C))
    return false;
  if (!Seen.insert(C).second)
    return true;
  if (const auto *G = dyn_cast<GlobalVariable>(C))
    return !G->isThreadLocal();
  if (const auto *F = dyn_cast<Function>(C))
    return !F->isIntrinsic();
  if (const auto *A = dyn_cast<GlobalAlias>(C))
    return safeConstant(A->getAliasee(), DL, Seen, AllowFP);
  if (isa<ConstantInt, ConstantPointerNull>(C))
    return true;
  if (AllowFP && isa<ConstantFP>(C))
    return true;
  const auto *E = dyn_cast<ConstantExpr>(C);
  if (!E || !(scalarCast(E->getOpcode()) ||
              E->getOpcode() == Instruction::GetElementPtr ||
              integerOpcode(E->getOpcode())))
    return false;
  if (!integralCast(E->getOpcode(), E->getOperand(0)->getType(), E->getType(), DL))
    return false;
  for (const Use &U : E->operands())
    if (!safeConstant(cast<Constant>(U.get()), DL, Seen, AllowFP))
      return false;
  return true;
}

bool safeMetadata(const Metadata *M, const DataLayout &DL,
                  SmallPtrSetImpl<const Metadata *> &Seen,
                  bool AllowFP = false) {
  if (!M || !Seen.insert(M).second)
    return true;
  if (isa<LocalAsMetadata>(M))
    return false;
  if (const auto *V = dyn_cast<ConstantAsMetadata>(M)) {
    SmallPtrSet<const Constant *, 16> Constants;
    return safeConstant(V->getValue(), DL, Constants, AllowFP);
  }
  if (const auto *N = dyn_cast<MDNode>(M))
    for (const MDOperand &O : N->operands())
      if (!safeMetadata(O.get(), DL, Seen, AllowFP))
        return false;
  return true;
}

using MetadataList = SmallVector<std::pair<unsigned, MDNode *>, 8>;

// Only metadata whose meaning survives replacing the source successors with
// interpreter exits belongs on the cloned branch. CFG-specific or unknown
// metadata keeps the original two ordinary records instead.
bool superBranchMetadata(const Instruction &I, bool AllowLoopMD = false) {
  MetadataList MD;
  I.getAllMetadataOtherThanDebugLoc(MD);
  for (const auto &Entry : MD) {
    const MDNode *Node = Entry.second;
    if (Entry.first == LLVMContext::MD_unpredictable) {
      if (Node->getNumOperands() != 0)
        return false;
      continue;
    }
    if (AllowLoopMD && Entry.first == LLVMContext::MD_loop)
      continue;
    if (Entry.first != LLVMContext::MD_prof ||
        (Node->getNumOperands() != 3 && Node->getNumOperands() != 4))
      return false;
    const auto *Tag = dyn_cast_or_null<MDString>(Node->getOperand(0).get());
    if (!Tag || Tag->getString() != "branch_weights")
      return false;
    unsigned Start = 1;
    if (Node->getNumOperands() == 4) {
      const auto *Expected = dyn_cast_or_null<MDString>(Node->getOperand(1).get());
      if (!Expected || Expected->getString() != "expected")
        return false;
      Start = 2;
    }
    for (unsigned N = Start; N != Node->getNumOperands(); ++N) {
      const auto *Value = dyn_cast_or_null<ConstantAsMetadata>(
          Node->getOperand(N).get());
      if (!Value || !isa<ConstantInt>(Value->getValue()) ||
          !Value->getValue()->getType()->isIntegerTy(32))
        return false;
    }
  }
  return true;
}

bool isDirectLocalCallee(const CallBase &C) {
  const auto *Callee = dyn_cast<Function>(C.getCalledOperand());
  if (!Callee || Callee->isDeclaration() || !Callee->hasLocalLinkage() ||
      Callee->isIntrinsic() || Callee->getAddressSpace() != 0)
    return false;
  return Callee->getFunctionType() == C.getFunctionType();
}

bool fixedCallOperand(const Instruction &I, unsigned Operand,
                      bool AllowDirectLocalCallee) {
  if (fixedIntrinsicOperand(I, Operand))
    return true;
  if (!AllowDirectLocalCallee)
    return false;
  const auto *C = dyn_cast<CallInst>(&I);
  if (!C || Operand != C->getCalledOperandUse().getOperandNo())
    return false;
  return isDirectLocalCallee(*C);
}

// Struct member indices and validated intrinsic/local callees are part of the
// handler's contract, not dynamic operands. GEP register allocation remains
// unchanged, including its fixed indices, to preserve legacy bytecode.
bool fixedOperand(const Instruction &I, unsigned Operand,
                  bool AllowDirectLocalCallee = false) {
  if (fixedCallOperand(I, Operand, AllowDirectLocalCallee))
    return true;
  const auto *G = dyn_cast<GetElementPtrInst>(&I);
  if (!G || Operand == 0)
    return false;
  auto It = gep_type_begin(G);
  for (unsigned N = 1; N < Operand; ++N)
    ++It;
  return It.isStruct();
}

// Small constant shift counts (< BitWidth) on Shl/LShr/AShr and funnel shifts
// inside SuperDags are always immediately unmasked by LLVM's shift instruction;
// folding them avoids redundant ReadAff constant loads inside DAG handlers.
bool fixedDagShiftOperand(const Instruction &I, unsigned Operand) {
  if (Operand == 1) {
    unsigned Opc = I.getOpcode();
    if (Opc != Instruction::Shl && Opc != Instruction::LShr &&
        Opc != Instruction::AShr)
      return false;
    const auto *CI = dyn_cast<ConstantInt>(I.getOperand(1));
    if (!CI)
      return false;
    return CI->getValue().ult(I.getType()->getIntegerBitWidth());
  }
  if (Operand == 2) {
    if (const auto *C = dyn_cast<CallInst>(&I)) {
      Intrinsic::ID ID = scalarIntegerIntrinsic(*C);
      if (ID == Intrinsic::fshl || ID == Intrinsic::fshr)
        return isa<ConstantInt>(C->getArgOperand(2));
    }
  }
  return false;
}

static bool supportedBarrierTarget(const Module &M);

// Folding single-constant equality ICmps under `--vm-opaque-dispatch` hides
// target constants behind an invertible 3-round ARX/xorshift bijection instead
// of preloading them into VM register storage.
bool foldedConstICmpOperand(const Instruction &I, unsigned Operand,
                            bool FoldConstICmp) {
  if (!FoldConstICmp)
    return false;
  const auto *Cmp = dyn_cast<ICmpInst>(&I);
  if (!Cmp || Operand >= 2)
    return false;
  ICmpInst::Predicate Pred = Cmp->getPredicate();
  if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
    return false;
  auto *ITy = dyn_cast<IntegerType>(Cmp->getOperand(0)->getType());
  if (!ITy)
    return false;
  unsigned W = ITy->getBitWidth();
  if (W != 8 && W != 16 && W != 32 && W != 64)
    return false;
  const auto *ThisC = dyn_cast<ConstantInt>(Cmp->getOperand(Operand));
  const auto *OtherC = dyn_cast<ConstantInt>(Cmp->getOperand(1 - Operand));
  return ThisC != nullptr && OtherC == nullptr;
}

bool sameMemInstForSuper(const Instruction &A, const Instruction &B) {
  if (!A.isSameOperationAs(&B) ||
      A.getRawSubclassOptionalData() != B.getRawSubclassOptionalData())
    return false;
  if (const auto *AL = dyn_cast<LoadInst>(&A)) {
    const auto &BL = cast<LoadInst>(B);
    return AL->getAlign() == BL.getAlign() &&
           AL->isVolatile() == BL.isVolatile() &&
           AL->isAtomic() == BL.isAtomic() &&
           AL->getOrdering() == BL.getOrdering() &&
           AL->getSyncScopeID() == BL.getSyncScopeID() &&
           AL->getPointerAddressSpace() == BL.getPointerAddressSpace();
  }
  if (const auto *AS = dyn_cast<StoreInst>(&A)) {
    const auto &BS = cast<StoreInst>(B);
    return AS->getAlign() == BS.getAlign() &&
           AS->isVolatile() == BS.isVolatile() &&
           AS->isAtomic() == BS.isAtomic() &&
           AS->getOrdering() == BS.getOrdering() &&
           AS->getSyncScopeID() == BS.getSyncScopeID() &&
           AS->getPointerAddressSpace() == BS.getPointerAddressSpace();
  }
  if (const auto *AG = dyn_cast<GetElementPtrInst>(&A)) {
    const auto &BG = cast<GetElementPtrInst>(B);
    if (AG->getSourceElementType() != BG.getSourceElementType())
      return false;
    for (unsigned N = 0; N != AG->getNumOperands(); ++N)
      if (fixedOperand(*AG, N) && AG->getOperand(N) != BG.getOperand(N))
        return false;
    return true;
  }
  return true;
}

bool sameOperation(const Instruction &A, const Instruction &B,
                   bool FoldConstICmp = false) {
  if (!A.isSameOperationAs(&B) ||
      A.getRawSubclassOptionalData() != B.getRawSubclassOptionalData())
    return false;
  MetadataList AM, BM;
  A.getAllMetadataOtherThanDebugLoc(AM);
  B.getAllMetadataOtherThanDebugLoc(BM);
  if (AM != BM)
    return false;
  if (const auto *AC = dyn_cast<CallInst>(&A)) {
    const auto &BC = cast<CallInst>(B);
    // The declaration's ABI and safety contract can differ even when the
    // syntactic call-site attributes match.
    if (directCallee(*AC) != directCallee(BC) ||
        AC->getCalledOperand() != BC.getCalledOperand() ||
        AC->getFunctionType() != BC.getFunctionType() ||
        AC->getAttributes() != BC.getAttributes() ||
        AC->getCallingConv() != BC.getCallingConv() ||
        AC->getTailCallKind() != BC.getTailCallKind())
      return false;
  }
  for (unsigned N = 0; N != A.getNumOperands(); ++N)
    if ((fixedOperand(A, N) || foldedConstICmpOperand(A, N, FoldConstICmp)) &&
        A.getOperand(N) != B.getOperand(N))
      return false;
  return true;
}

struct Register {
  unsigned Pool;
  uint32_t Index;
};
struct Pool {
  Type *Ty;
  unsigned Count = 0;
};
enum class Kind {
  Operation, AggCall, Invoke, Resume, Copy, CopyJump, Copy2, Copy2Jump, Copy3,
  Copy3Jump, Jump, BcKeyJump, Branch, SwitchCase, SwitchCasePf, SwitchDense,
  Return, Unreachable, SuperBinary, SuperBranch, SuperSelect, SuperLoad,
  SuperStore, SuperLoadImm, SuperStoreImm, SuperGepCast, SuperMemPostInc,
  SuperLoadBranch, SuperLoad2Branch, SuperDag, SuperDagBranch, SuperDagRet,
  VLoadMaskedTable
};
struct MaskedTableDesc {
  GlobalVariable *OrigGV = nullptr;
  IntegerType *ElemTy = nullptr;
  SmallVector<uint64_t, 64> PlainEntries;
};
struct MaskedTableSite {
  GetElementPtrInst *Gep = nullptr;
  Value *IdxVal = nullptr;
  unsigned TableId = 0;
  unsigned HandlerIdx = 0;
};
struct DagOp {
  Instruction *Inst = nullptr;
  SmallVector<int32_t, 4> OperandRef;
  bool Diversify = false;
  bool CubicICmp = false;
  bool CheckIntegrity = false;
  bool InLoop = false;
};
struct SuperDagDesc {
  SmallVector<DagOp, MaxSuperDagOps> Ops;
  SmallVector<Type *, MaxSuperDagInputs> InputTypes;
  SmallVector<uint32_t, 3> OutputOpIdxs;
  SmallVector<Type *, 3> OutputTypes;
};
bool isMaskedDagOp(const Instruction &I) {
  unsigned Opc = I.getOpcode();
  if (Opc == Instruction::Add || Opc == Instruction::Sub ||
      Opc == Instruction::Mul || Opc == Instruction::Xor ||
      Opc == Instruction::And || Opc == Instruction::Or ||
      Opc == Instruction::Shl || Opc == Instruction::LShr ||
      Opc == Instruction::AShr || Opc == Instruction::Trunc ||
      Opc == Instruction::ZExt || Opc == Instruction::SExt ||
      Opc == Instruction::Select || Opc == Instruction::ICmp)
    return true;
  if (const auto *C = dyn_cast<CallInst>(&I)) {
    if (lyraPureScalarBarrier(*C))
      return true;
    Intrinsic::ID ID = scalarIntegerIntrinsic(*C);
    return ID == Intrinsic::fshl || ID == Intrinsic::fshr ||
           ID == Intrinsic::bswap || ID == Intrinsic::bitreverse;
  }
  return false;
}

bool sameSuperDagOp(const Instruction &A, const Instruction &B,
                    bool FoldConstICmp) {
  if (!isMaskedDagOp(A) || !isMaskedDagOp(B))
    return sameOperation(A, B, FoldConstICmp);
  if (!A.isSameOperationAs(&B))
    return false;
  if (const auto *AC = dyn_cast<ICmpInst>(&A)) {
    if (AC->getPredicate() != cast<ICmpInst>(B).getPredicate())
      return false;
  } else if (const auto *AC = dyn_cast<CallInst>(&A)) {
    const auto &BC = cast<CallInst>(B);
    if (lyraPureScalarBarrier(*AC) != lyraPureScalarBarrier(BC))
      return false;
    if (!lyraPureScalarBarrier(*AC) &&
        (directCallee(*AC) != directCallee(BC) ||
         AC->getFunctionType() != BC.getFunctionType()))
      return false;
  }
  for (unsigned N = 0; N != A.getNumOperands(); ++N)
    if ((fixedOperand(A, N) || foldedConstICmpOperand(A, N, FoldConstICmp)) &&
        A.getOperand(N) != B.getOperand(N))
      return false;
  return true;
}

bool sameSuperDag(const SuperDagDesc &A, const SuperDagDesc &B,
                  bool FoldConstICmp) {
  if (A.OutputOpIdxs != B.OutputOpIdxs || A.OutputTypes != B.OutputTypes ||
      A.InputTypes != B.InputTypes || A.Ops.size() != B.Ops.size())
    return false;
  for (size_t I = 0; I != A.Ops.size(); ++I) {
    if (A.Ops[I].Diversify != B.Ops[I].Diversify ||
        A.Ops[I].CubicICmp != B.Ops[I].CubicICmp ||
        A.Ops[I].CheckIntegrity != B.Ops[I].CheckIntegrity ||
        A.Ops[I].InLoop != B.Ops[I].InLoop ||
        A.Ops[I].OperandRef != B.Ops[I].OperandRef ||
        !sameSuperDagOp(*A.Ops[I].Inst, *B.Ops[I].Inst, FoldConstICmp))
      return false;
    for (unsigned ShOp : {1u, 2u}) {
      bool FixedA = fixedDagShiftOperand(*A.Ops[I].Inst, ShOp);
      bool FixedB = fixedDagShiftOperand(*B.Ops[I].Inst, ShOp);
      if (FixedA != FixedB ||
          (FixedA &&
           A.Ops[I].Inst->getOperand(ShOp) != B.Ops[I].Inst->getOperand(ShOp)))
        return false;
    }
  }
  return true;
}
struct Handler {
  Kind K = Kind::Operation;
  Instruction *Source = nullptr;
  Type *Ty = nullptr;
  Type *Ty2 = nullptr;
  Type *Ty3 = nullptr;
  uint32_t Opcode = 0;
  Instruction *Second = nullptr;
  Instruction *PreBinOp = nullptr;
  Instruction *PreCast = nullptr;
  Instruction *PostCast = nullptr;
  unsigned Forward = 0;
  uint32_t LoadAlign = 1;
  bool DiversifyFirst = false;
  bool DiversifySecond = false;
  bool CubicICmp = false;
  bool CheckIntegrity = false;
  bool InLoop = false;
  bool InHotLoop = false;
  unsigned Variant = 0;
  unsigned PrimaryHandler = 0;
  BasicBlock *UnwindCleanupBB = nullptr;
  SuperDagDesc Dag;
};
struct Record {
  unsigned HandlerIndex;
  std::array<uint32_t, RecordWords> Words{};
};
struct Edge {
  BasicBlock *From;
  BasicBlock *To;
  unsigned RecordIndex;
  unsigned Word;
  bool EmitPhis = true;
};

struct SwitchPfEntry {
  uint64_t TargetBits = 0;
  unsigned Width = 0;
};

struct NormalizedAggInfo {
  struct I128ArgPart {
    unsigned ArgNo = 0;
    bool High = false;
  };
  SmallPtrSet<const Instruction *, 8> ArgExtractSet;
  SmallPtrSet<const Instruction *, 32> GlueSkipped;
  DenseMap<const Instruction *, I128ArgPart> I128ArgParts;
  DenseMap<const ReturnInst *, std::pair<Value *, Value *>> I128RetParts;
  DenseMap<const ReturnInst *, SmallVector<Value *, 4>> RetFields;
  DenseMap<const ResumeInst *, SmallVector<Value *, 4>> ResumeFields;
  DenseMap<const LandingPadInst *, SmallVector<Value *, 4>> LandingPadSlots;
  DenseMap<const CallInst *, SmallVector<Value *, 4>> AggCallRetSlots;
  DenseMap<const CallInst *, SmallVector<SmallVector<Value *, 4>, 8>>
      AggCallArgSlots;
  DenseMap<const InvokeInst *, SmallVector<Value *, 4>> InvokeRetSlots;
  DenseMap<const InvokeInst *, SmallVector<SmallVector<Value *, 4>, 8>>
      InvokeArgSlots;
};

struct InvokeLayout {
  unsigned RetStart = 3;
  unsigned RetCount = 0;
  unsigned LpStart = 3;
  unsigned LpCount = 0;
  unsigned CalleeWord = 0;
  unsigned ArgsStart = 3;
  unsigned TotalWords = 3;
  SmallVector<Type *, 4> RetTypes;
  SmallVector<Type *, 2> LpTypes;
  SmallVector<Type *, 12> ArgTypes;
  bool Valid = false;
};

InvokeLayout computeInvokeLayout(const InvokeInst &Inv,
                                 const LandingPadInst *LP,
                                 bool AllowOpaque) {
  InvokeLayout L;
  unsigned Pos = 3; // 0=op, 1=NormalPC, 2=UnwindPC (0 for MsvcTerminalCleanup)
  L.RetStart = Pos;
  if (!Inv.getType()->isVoidTy()) {
    if (safeFlatAggregateType(Inv.getType(), AllowOpaque)) {
      unsigned N = aggNumElements(Inv.getType());
      for (unsigned K = 0; K != N; ++K)
        L.RetTypes.push_back(aggElementType(Inv.getType(), K));
    } else if (safeType(Inv.getType(), AllowOpaque)) {
      L.RetTypes.push_back(Inv.getType());
    } else {
      return L;
    }
  }
  L.RetCount = static_cast<unsigned>(L.RetTypes.size());
  Pos += L.RetCount;
  L.LpStart = Pos;
  if (LP) {
    if (auto *ST = dyn_cast<StructType>(LP->getType())) {
      for (unsigned K = 0; K != ST->getNumElements(); ++K)
        L.LpTypes.push_back(ST->getElementType(K));
    } else if (safeType(LP->getType(), AllowOpaque)) {
      L.LpTypes.push_back(LP->getType());
    } else {
      return L;
    }
  }
  L.LpCount = static_cast<unsigned>(L.LpTypes.size());
  Pos += L.LpCount;
  if (!isDirectLocalCallee(Inv))
    L.CalleeWord = Pos++;
  L.ArgsStart = Pos;
  for (unsigned A = 0; A != Inv.arg_size(); ++A) {
    Type *ArgTy = Inv.getArgOperand(A)->getType();
    if (safeFlatAggregateType(ArgTy, AllowOpaque)) {
      unsigned N = aggNumElements(ArgTy);
      for (unsigned K = 0; K != N; ++K)
        L.ArgTypes.push_back(aggElementType(ArgTy, K));
    } else if (safeType(ArgTy, AllowOpaque)) {
      L.ArgTypes.push_back(ArgTy);
    } else {
      return L;
    }
  }
  Pos += static_cast<unsigned>(L.ArgTypes.size());
  L.TotalWords = Pos;
  L.Valid = Pos <= RecordWords;
  return L;
}

struct Plan {
  Function &F;
  StringRef Name;
  const NormalizedAggInfo *AggInfo = nullptr;
  EhMode Mode = EhMode::None;
  bool EnableHandlerDiversify = false;
  SmallPtrSet<const Value *, 32> Defined;
  SmallPtrSet<const BasicBlock *, 32> LoopBlocks;
  SmallPtrSet<const BasicBlock *, 32> HotLoopBlocks;
  DenseMap<const BasicBlock *, unsigned> BlockLoopDepth;
  SmallPtrSet<const Instruction *, 32> DeadSkipped;
  unsigned IntegrityCheckHandlers = 0;
  static constexpr unsigned MaxIntegrityCheckHandlers = 4;
  DenseMap<unsigned, unsigned> VariantCursor;
  std::vector<Pool> Pools;
  DenseMap<Value *, Register> Registers;
  DenseMap<PHINode *, Register> Scratch;
  SmallVector<Constant *, 32> Constants;
  SmallVector<AllocaInst *, 8> Allocas;
  SmallVector<ExtractValueInst *, 8> ArgExtracts;
  SmallVector<std::pair<Instruction *, NormalizedAggInfo::I128ArgPart>, 8>
      I128ArgInits;
  std::vector<Handler> Handlers;
  std::vector<Record> Records;
  SmallVector<uint8_t, 64> RecordDepth;
  SmallVector<int, 64> RecordMember;
  SmallVector<uint32_t, 16> MemberBcKeys;
  int CurrentMember = -1;
  uint8_t CurrentLoopDepth = 0;
  DenseMap<BasicBlock *, uint32_t> BlockPC;
  std::vector<Edge> Edges;
  SmallVector<SwitchPfEntry, 8> SwitchPfEntries;
  struct FusionSite {
    unsigned HandlerIdx = 0;
    Instruction *First = nullptr;
    Instruction *PreBinOp = nullptr;
    Instruction *PreCast = nullptr;
    Instruction *PostCast = nullptr;
  };
  struct MemPostIncSite {
    unsigned HandlerIdx = 0;
    LoadInst *Ld = nullptr;
    Value *Ptr = nullptr;
    int32_t Delta = 0;
  };
  DenseMap<Instruction *, unsigned> FusionStarts;
  SmallPtrSet<Instruction *, 16> FusionSeconds;
  SmallPtrSet<const Instruction *, 32> FusionSkipped;
  SmallPtrSet<const Instruction *, 32> FusionNoReg;
  DenseMap<Instruction *, FusionSite> FusionAtSecond;
  DenseMap<const Instruction *, MemPostIncSite> MemPostIncRoots;
  SmallPtrSet<const Instruction *, 32> MemPostIncSkipped;
  struct DagSite {
    unsigned HandlerIdx = 0;
    SmallVector<Value *, 3> Outputs;
    SmallVector<Value *, MaxSuperDagInputs> ExtInputs;
  };
  struct LoadBranchSite {
    unsigned HandlerIdx = 0;
    Value *Base0 = nullptr;
    int32_t Off0 = 0;
    Value *Base1 = nullptr;
    int32_t Off1 = 0;
  };
  DenseMap<const Instruction *, DagSite> DagRoots;
  DenseMap<const Instruction *, DagSite> DagBranchRoots;
  DenseMap<const Instruction *, DagSite> DagRetRoots;
  SmallPtrSet<const Instruction *, 32> DagSkipped;
  DenseMap<const Instruction *, LoadBranchSite> LoadBranchRoots;
  SmallPtrSet<const Instruction *, 32> LoadBranchSkipped;
  unsigned Superinstructions = 0;
  unsigned SuperinstructionHandlers = 0;
  unsigned SuperDagCount = 0;
  unsigned SuperDagHandlerCount = 0;
  uint64_t FusedInstructionsSaved = 0;
  unsigned DiversifiedOps = 0;
  unsigned DiversifiedHandlers = 0;
  unsigned DiversifiedVariants = 0;
  unsigned DiversifiedSites = 0;
  unsigned Slots = 0;
  unsigned Switches = 0;
  unsigned SwitchCases = 0;
  unsigned BswapCalls = 0;
  unsigned BitreverseCalls = 0;
  unsigned CtpopCalls = 0;
  unsigned FunnelShiftCalls = 0;
  unsigned MinMaxCalls = 0;
  unsigned AbsCalls = 0;
  unsigned BitScanCalls = 0;
  unsigned SatArithCalls = 0;
  bool EnableKeyedBytecode = false;
  bool EnableHandlerNonlinear = false;
  bool EnableOpaqueDispatch = false;
  bool EnableThreadedDispatch = false;
  bool EnableStackBytecode = false;
  bool IsSharedEngine = false;
  bool IsHotForPointFunc = false;
  bool FoldConstICmp = false;
  SmallVector<MaskedTableDesc, 4> MaskedTables;
  DenseMap<const Instruction *, MaskedTableSite> MaskedTableRoots;
  SmallPtrSet<const Instruction *, 16> MaskedTableSkipped;
  uint64_t MaskedTableLoadCount = 0;

  unsigned maxRecords() const { return IsSharedEngine ? 2048u : MaxRecords; }
  unsigned maxRegisters() const { return IsSharedEngine ? 512u : MaxRegisters; }
  uint64_t KeyedBytecodeWords = 0;
  uint64_t BlindedVmConstants = 0;
  uint64_t NonlinearDiversifiedHandlers = 0;
  Reason Failure = Success;
  MsvcEhLayout MsvcLayout;

  bool isMsvcNonEntry(const BasicBlock &BB) const {
    return Mode == EhMode::MsvcEH && MsvcLayout.NonEntryBlocks.contains(&BB);
  }

  template <typename Fn>
  void forEachReachableMsvcCatchRegion(const BasicBlock *UnwindBB,
                                       Fn &&Callback) const {
    if (!UnwindBB || Mode != EhMode::MsvcEH)
      return;
    SmallVector<const BasicBlock *, 8> Work{UnwindBB};
    SmallPtrSet<const BasicBlock *, 16> Seen{UnwindBB};
    while (!Work.empty()) {
      const BasicBlock *Cur = Work.pop_back_val();
      const Instruction *First = &*Cur->getFirstNonPHIIt();
      if (const auto *CS = dyn_cast<CatchSwitchInst>(First)) {
        for (const BasicBlock *CatchBB : CS->handlers()) {
          auto It = MsvcLayout.CatchRegionBlocks.find(CatchBB);
          if (It != MsvcLayout.CatchRegionBlocks.end())
            Callback(CatchBB, It->second);
        }
        if (CS->hasUnwindDest() && Seen.insert(CS->getUnwindDest()).second)
          Work.push_back(CS->getUnwindDest());
      } else if (isa<CleanupPadInst>(First)) {
        auto It = MsvcLayout.CleanupRegionBlocks.find(Cur);
        if (It == MsvcLayout.CleanupRegionBlocks.end())
          continue;
        for (const BasicBlock *B : It->second) {
          if (const auto *CR = dyn_cast<CleanupReturnInst>(B->getTerminator());
              CR && CR->hasUnwindDest() &&
              Seen.insert(CR->getUnwindDest()).second) {
            Work.push_back(CR->getUnwindDest());
          }
        }
      }
    }
  }

  explicit Plan(Function &F, bool EnableHandlerDiversify = false,
                bool EnableKeyedBytecode = false,
                bool EnableHandlerNonlinear = false,
                bool EnableOpaqueDispatch = false,
                StringRef Name = StringRef(),
                const NormalizedAggInfo *AggInfo = nullptr)
      : F(F), Name(Name.empty() ? F.getName() : Name), AggInfo(AggInfo),
        Mode(classifyEhMode(F, EnableOpaqueDispatch)),
        EnableHandlerDiversify(EnableHandlerDiversify),
        EnableKeyedBytecode(EnableKeyedBytecode),
        EnableHandlerNonlinear(EnableHandlerNonlinear),
        EnableOpaqueDispatch(EnableOpaqueDispatch),
        IsHotForPointFunc(false),
        FoldConstICmp(EnableOpaqueDispatch &&
                      supportedBarrierTarget(*F.getParent())) {
    if (EnableOpaqueDispatch) {
      if (F.hasFnAttribute("lyra.pf.hot_callee") ||
          F.hasFnAttribute("lyra.hot_loop_callee")) {
        IsHotForPointFunc = true;
      } else if (const Module *M = F.getParent()) {
        SmallPtrSet<const Function *, 32> PfHotCallees;
        lyra::collectPointFunctionHotCallees(*M, PfHotCallees);
        if (PfHotCallees.contains(&F))
          IsHotForPointFunc = true;
      }
      if (IsHotForPointFunc)
        FoldConstICmp = false;
    }
    if (Mode == EhMode::MsvcEH)
      classifyEhMode(F, EnableOpaqueDispatch, &MsvcLayout);
  }

  void computeLoopBlocks() {
    DominatorTree DT(F);
    LoopInfo LI(DT);
    for (const BasicBlock &BB : F) {
      unsigned Depth = LI.getLoopDepth(&BB);
      if (Depth > 0) {
        LoopBlocks.insert(&BB);
        BlockLoopDepth[&BB] = Depth;
        if (lyra::isHotLoopBlock(&BB, LI))
          HotLoopBlocks.insert(&BB);
      }
    }
  }

  void computeDeadSkipped() {
    if (!EnableOpaqueDispatch)
      return;
    bool Changed = true;
    while (Changed) {
      Changed = false;
      for (const BasicBlock &BB : F) {
        if (isMsvcNonEntry(BB))
          continue;
        for (const Instruction &I : BB) {
          if (DeadSkipped.contains(&I) || I.isTerminator() ||
              I.mayHaveSideEffects() || I.mayReadOrWriteMemory() ||
              isa<AllocaInst, PHINode, CallBase, LandingPadInst>(&I) ||
              (AggInfo && AggInfo->GlueSkipped.contains(&I)))
            continue;
          bool AllUsersDead = true;
          for (const User *U : I.users()) {
            const auto *UI = dyn_cast<Instruction>(U);
            if (!UI || !DeadSkipped.contains(UI)) {
              AllUsersDead = false;
              break;
            }
          }
          if (AllUsersDead) {
            DeadSkipped.insert(&I);
            Changed = true;
          }
        }
      }
    }
  }

  bool shouldCheckEqIntegrity(const Instruction &I) const {
    if (!EnableOpaqueDispatch)
      return false;
    const auto *Cmp = dyn_cast<ICmpInst>(&I);
    if (!Cmp)
      return false;
    ICmpInst::Predicate Pred = Cmp->getPredicate();
    if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
      return false;
    auto *ITy = dyn_cast<IntegerType>(Cmp->getOperand(0)->getType());
    if (!ITy)
      return false;
    unsigned W = ITy->getBitWidth();
    if (W != 8 && W != 16 && W != 32 && W != 64)
      return false;
    if (isa<ConstantInt>(Cmp->getOperand(0)) ||
        isa<ConstantInt>(Cmp->getOperand(1)))
      return false;
    return !LoopBlocks.contains(Cmp->getParent());
  }

  void computeDefined() {
    for (const Argument &A : F.args()) {
      if (A.getType()->isIntegerTy() && A.hasAttribute(Attribute::NoUndef))
        Defined.insert(&A);
    }
    SmallVector<const Instruction *, 64> Worklist;
    for (const BasicBlock &BB : F) {
      for (const Instruction &I : BB) {
        if (resultIsDefined(I, Defined)) {
          Defined.insert(&I);
          Worklist.push_back(&I);
        }
      }
    }
    while (!Worklist.empty()) {
      const Instruction *Cur = Worklist.pop_back_val();
      for (const User *U : Cur->users()) {
        const auto *UI = dyn_cast<Instruction>(U);
        if (UI && UI->getType()->isIntegerTy() && !Defined.contains(UI) &&
            resultIsDefined(*UI, Defined)) {
          Defined.insert(UI);
          Worklist.push_back(UI);
        }
      }
    }
  }
  Register allocate(Type *T) {
    const unsigned Limit = IsSharedEngine
                               ? 2048u
                               : (EnableOpaqueDispatch ? MaxPreColorRegisters
                                                       : MaxRegisters);
    if (Slots == Limit) {
      Failure = RegisterBudget;
      return {0, 0};
    }
    unsigned P = 0;
    while (P != Pools.size() && Pools[P].Ty != T)
      ++P;
    if (P == Pools.size())
      Pools.push_back({T, 0});
    ++Slots;
    return {P, Pools[P].Count++};
  }

  Register reg(Value *V) {
    auto It = Registers.find(V);
    if (It != Registers.end())
      return It->second;
    Register R = allocate(V->getType());
    Registers.insert({V, R});
    if (auto *C = dyn_cast<Constant>(V))
      Constants.push_back(C);
    return R;
  }

  unsigned handler(Kind K, Instruction *I = nullptr, Type *T = nullptr,
                   bool CubicICmp = false, bool CheckIntegrity = false,
                   Type *T2 = nullptr, Type *T3 = nullptr,
                   bool InLoop = false, Instruction *SecondI = nullptr,
                   BasicBlock *UnwindCleanupBB = nullptr,
                   bool InHotLoop = false) {
    if (K != Kind::Invoke) {
      for (unsigned H = 0; H != Handlers.size(); ++H) {
        const Handler &Old = Handlers[H];
        if (Old.K == K && Old.Ty == T && Old.Ty2 == T2 && Old.Ty3 == T3 &&
            Old.CubicICmp == CubicICmp &&
            Old.CheckIntegrity == CheckIntegrity && Old.InLoop == InLoop &&
            Old.InHotLoop == InHotLoop &&
            ((K != Kind::Operation && K != Kind::AggCall) ||
             (!Old.DiversifyFirst &&
              sameOperation(*Old.Source, *I, FoldConstICmp))))
          return H;
      }
    }
    if (CheckIntegrity && IntegrityCheckHandlers >= MaxIntegrityCheckHandlers) {
      return handler(K, I, T, CubicICmp, /*CheckIntegrity=*/false, T2, T3,
                     InLoop, SecondI, UnwindCleanupBB, InHotLoop);
    }
    Handler NewH{};
    NewH.K = K;
    NewH.Source = I;
    NewH.Second = SecondI;
    NewH.UnwindCleanupBB = UnwindCleanupBB;
    NewH.Ty = T;
    NewH.Ty2 = T2;
    NewH.Ty3 = T3;
    NewH.CubicICmp = CubicICmp;
    NewH.CheckIntegrity = CheckIntegrity;
    NewH.InLoop = InLoop;
    NewH.InHotLoop = InHotLoop;
    if (CheckIntegrity)
      ++IntegrityCheckHandlers;
    Handlers.push_back(std::move(NewH));
    return Handlers.size() - 1;
  }

  unsigned maxDiversifiedOps() const {
    return EnableOpaqueDispatch ? MaxDiversifiedOpsOpaque : MaxDiversifiedOps;
  }

  unsigned diversifiedOperationHandler(Instruction &I) {
    SmallVector<unsigned, MaxDiversifiedVariants> Existing;
    for (unsigned H = 0; H != Handlers.size(); ++H) {
      const Handler &Old = Handlers[H];
      if (Old.K == Kind::Operation && Old.DiversifyFirst &&
          sameOperation(*Old.Source, I, FoldConstICmp))
        Existing.push_back(H);
    }
    if (Existing.empty()) {
      if (DiversifiedOps + 1 > maxDiversifiedOps())
        return handler(Kind::Operation, &I);
      Handler NewH{};
      NewH.K = Kind::Operation;
      NewH.Source = &I;
      NewH.DiversifyFirst = true;
      NewH.Variant = 0;
      Handlers.push_back(std::move(NewH));
      ++DiversifiedOps;
      ++DiversifiedHandlers;
      return Handlers.size() - 1;
    }
    if (Existing.size() < MaxDiversifiedVariants &&
        DiversifiedOps + 1 <= maxDiversifiedOps()) {
      Handler NewH{};
      NewH.K = Kind::Operation;
      NewH.Source = &I;
      NewH.DiversifyFirst = true;
      NewH.Variant = Existing.size();
      NewH.PrimaryHandler = Existing[0];
      Handlers.push_back(std::move(NewH));
      ++DiversifiedOps;
      ++DiversifiedHandlers;
      ++DiversifiedVariants;
      return Handlers.size() - 1;
    }
    unsigned &Cursor = VariantCursor[Existing[0]];
    unsigned Pick = Existing[Cursor % Existing.size()];
    ++Cursor;
    return Pick;
  }

  unsigned append(unsigned H) {
    Records.push_back({H, {}});
    RecordDepth.push_back(CurrentLoopDepth);
    RecordMember.push_back(CurrentMember);
    return Records.size() - 1;
  }

  void copy(Type *T, Register From, Register To) {
    unsigned R = append(handler(Kind::Copy, nullptr, T));
    Records[R].Words[1] = To.Index;
    Records[R].Words[2] = From.Index;
  }

  unsigned copyJump(Type *T, Register From, Register To) {
    unsigned R = append(handler(Kind::CopyJump, nullptr, T));
    Records[R].Words[1] = To.Index;
    Records[R].Words[2] = From.Index;
    return R;
  }

  void copy2(Type *T0, Register From0, Register To0, Type *T1, Register From1,
             Register To1) {
    unsigned R = append(handler(Kind::Copy2, nullptr, T0, false, false, T1));
    Records[R].Words[1] = To0.Index;
    Records[R].Words[2] = From0.Index;
    Records[R].Words[3] = To1.Index;
    Records[R].Words[4] = From1.Index;
  }

  unsigned copy2Jump(Type *T0, Register From0, Register To0, Type *T1,
                     Register From1, Register To1) {
    unsigned R =
        append(handler(Kind::Copy2Jump, nullptr, T0, false, false, T1));
    Records[R].Words[1] = To0.Index;
    Records[R].Words[2] = From0.Index;
    Records[R].Words[3] = To1.Index;
    Records[R].Words[4] = From1.Index;
    return R;
  }

  void copy3(Type *T0, Register From0, Register To0, Type *T1, Register From1,
             Register To1, Type *T2, Register From2, Register To2) {
    unsigned R =
        append(handler(Kind::Copy3, nullptr, T0, false, false, T1, T2));
    Records[R].Words[1] = To0.Index;
    Records[R].Words[2] = From0.Index;
    Records[R].Words[3] = To1.Index;
    Records[R].Words[4] = From1.Index;
    Records[R].Words[5] = To2.Index;
    Records[R].Words[6] = From2.Index;
  }

  unsigned copy3Jump(Type *T0, Register From0, Register To0, Type *T1,
                     Register From1, Register To1, Type *T2, Register From2,
                     Register To2) {
    unsigned R =
        append(handler(Kind::Copy3Jump, nullptr, T0, false, false, T1, T2));
    Records[R].Words[1] = To0.Index;
    Records[R].Words[2] = From0.Index;
    Records[R].Words[3] = To1.Index;
    Records[R].Words[4] = From1.Index;
    Records[R].Words[5] = To2.Index;
    Records[R].Words[6] = From2.Index;
    return R;
  }

  // Exact backward-liveness interference coloring per pool under
  // `--vm-opaque-dispatch`: reuses dead temporary slots across non-overlapping
  // lifetimes (halving power-of-2 Storage/NonceStorage pools for vm.zinit.loop
  // and vm.tag.loop while breaking 1-to-1 SSA-to-slot mapping). Constants stay
  // read-only; entry-initialized Arguments/Allocas/Constants remain pairwise
  // distinct.
  void compactRegisters() {
    if (!EnableOpaqueDispatch || Records.empty() || Pools.empty())
      return;
    struct DynBitSet {
      BitVector V;
      explicit DynBitSet(unsigned Bits = 0) : V(Bits, false) {}
      bool test(unsigned Bit) const { return Bit < V.size() && V.test(Bit); }
      void set(unsigned Bit) { V.set(Bit); }
      void clear(unsigned Bit) { V.reset(Bit); }
      bool orWith(const DynBitSet &Other) {
        BitVector Prev = V;
        V |= Other.V;
        return V != Prev;
      }
      bool operator!=(const DynBitSet &Other) const { return V != Other.V; }
    };
    auto PoolOf = [&](Type *Ty) -> unsigned {
      unsigned N = 0;
      while (Pools[N].Ty != Ty)
        ++N;
      return N;
    };
    Type *I1Ty = Type::getInt1Ty(F.getContext());
    const size_t NumRecs = Records.size();
    std::vector<SmallVector<std::pair<unsigned, unsigned>, 3>> Defs(NumRecs);
    std::vector<SmallVector<std::pair<unsigned, unsigned>, 12>> Uses(NumRecs);
    std::vector<SmallVector<unsigned, 12>> Succs(NumRecs);
    for (size_t RIdx = 0; RIdx != NumRecs; ++RIdx) {
      const Record &R = Records[RIdx];
      const Handler &H = Handlers[R.HandlerIndex];
      auto AddUse = [&](Type *Ty, uint32_t Slot) {
        Uses[RIdx].push_back({PoolOf(Ty), Slot});
      };
      auto SetDef = [&](Type *Ty, uint32_t Slot) {
        Defs[RIdx].push_back({PoolOf(Ty), Slot});
      };
      switch (H.K) {
      case Kind::SuperDag: {
        size_t M = H.Dag.OutputTypes.size();
        for (size_t J = 0; J != M; ++J)
          SetDef(H.Dag.OutputTypes[J], R.Words[1 + J]);
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          AddUse(H.Dag.InputTypes[K], R.Words[1 + M + K]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      }
      case Kind::SuperDagBranch: {
        size_t M = H.Dag.OutputTypes.size();
        size_t KLen = H.Dag.InputTypes.size();
        for (size_t J = 0; J != M; ++J)
          SetDef(H.Dag.OutputTypes[J], R.Words[1 + J]);
        for (size_t K = 0; K != KLen; ++K)
          AddUse(H.Dag.InputTypes[K], R.Words[1 + M + K]);
        Succs[RIdx].push_back(R.Words[1 + M + KLen]);
        Succs[RIdx].push_back(R.Words[2 + M + KLen]);
        break;
      }
      case Kind::SuperDagRet: {
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          AddUse(H.Dag.InputTypes[K], R.Words[1 + K]);
        break;
      }
      case Kind::SuperLoadBranch:
        AddUse(H.Ty2, R.Words[1]);
        if (!foldedConstICmpOperand(*H.Source, 1 - H.Forward, FoldConstICmp))
          AddUse(H.Ty, R.Words[3]);
        Succs[RIdx].push_back(R.Words[4]);
        Succs[RIdx].push_back(R.Words[5]);
        break;
      case Kind::SuperLoad2Branch:
        AddUse(H.Ty2, R.Words[1]);
        AddUse(H.Ty2, R.Words[3]);
        Succs[RIdx].push_back(R.Words[5]);
        Succs[RIdx].push_back(R.Words[6]);
        break;
      case Kind::SuperBinary:
        SetDef(H.Second->getType(), R.Words[1]);
        AddUse(H.Source->getOperand(0)->getType(), R.Words[2]);
        AddUse(H.Source->getOperand(1)->getType(), R.Words[3]);
        AddUse(H.Second->getOperand(1 - H.Forward)->getType(), R.Words[4]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperSelect:
        SetDef(H.Second->getType(), R.Words[1]);
        if (!foldedConstICmpOperand(*H.Source, 0, FoldConstICmp))
          AddUse(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, FoldConstICmp))
          AddUse(H.Source->getOperand(1)->getType(), R.Words[3]);
        AddUse(H.Second->getType(), R.Words[4]);
        AddUse(H.Second->getType(), R.Words[5]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperBranch:
        if (!foldedConstICmpOperand(*H.Source, 0, FoldConstICmp))
          AddUse(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, FoldConstICmp))
          AddUse(H.Source->getOperand(1)->getType(), R.Words[3]);
        Succs[RIdx].push_back(R.Words[4]);
        Succs[RIdx].push_back(R.Words[5]);
        break;
      case Kind::VLoadMaskedTable:
        SetDef(H.Ty, R.Words[1]);
        AddUse(H.Ty2, R.Words[2]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperLoad:
        SetDef(H.PostCast ? H.PostCast->getType() : H.Second->getType(),
               R.Words[1]);
        if (H.PreBinOp) {
          AddUse(H.Source->getOperand(0)->getType(), R.Words[2]);
          AddUse(H.PreBinOp->getOperand(0)->getType(), R.Words[3]);
          AddUse(H.PreBinOp->getOperand(1)->getType(), R.Words[4]);
        } else {
          for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
            if (!fixedOperand(*H.Source, O)) {
              Type *OpTy = (O == 1 && H.PreCast)
                               ? H.PreCast->getOperand(0)->getType()
                               : H.Source->getOperand(O)->getType();
              AddUse(OpTy, R.Words[2 + O]);
            }
        }
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperStore:
        AddUse(cast<StoreInst>(H.Second)->getValueOperand()->getType(),
               R.Words[1]);
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedOperand(*H.Source, O)) {
            Type *OpTy = (O == 1 && H.PreCast)
                             ? H.PreCast->getOperand(0)->getType()
                             : H.Source->getOperand(O)->getType();
            AddUse(OpTy, R.Words[2 + O]);
          }
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperLoadImm:
        SetDef(H.PostCast ? H.PostCast->getType() : H.Second->getType(),
               R.Words[1]);
        AddUse(H.Source->getOperand(0)->getType(), R.Words[2]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperStoreImm:
        AddUse(cast<StoreInst>(H.Second)->getValueOperand()->getType(),
               R.Words[1]);
        AddUse(H.Source->getOperand(0)->getType(), R.Words[2]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperGepCast:
        SetDef(H.Second->getType(), R.Words[1]);
        AddUse(H.Second->getOperand(0)->getType(), R.Words[2]);
        AddUse(H.Source->getOperand(0)->getType(), R.Words[3]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperMemPostInc:
        SetDef(H.Ty, R.Words[1]);
        AddUse(H.Ty2, R.Words[2]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::Operation:
        if (!H.Source->getType()->isVoidTy())
          SetDef(H.Source->getType(), R.Words[1]);
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedCallOperand(*H.Source, O, EnableOpaqueDispatch) &&
              !foldedConstICmpOperand(*H.Source, O, FoldConstICmp))
            AddUse(H.Source->getOperand(O)->getType(), R.Words[2 + O]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::AggCall: {
        unsigned DstCount =
            aggFlatCount(H.Source->getType(), EnableOpaqueDispatch);
        if (safeFlatAggregateType(H.Source->getType(), EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != DstCount; ++K)
            SetDef(aggElementType(H.Source->getType(), K), R.Words[1 + K]);
        } else if (DstCount == 1) {
          SetDef(H.Source->getType(), R.Words[1]);
        }
        unsigned WordPos = 1 + DstCount;
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O) {
          if (fixedCallOperand(*H.Source, O, EnableOpaqueDispatch))
            continue;
          Type *OpTy = H.Source->getOperand(O)->getType();
          if (safeFlatAggregateType(OpTy, EnableOpaqueDispatch)) {
            for (unsigned K = 0; K != aggNumElements(OpTy); ++K)
              AddUse(aggElementType(OpTy, K), R.Words[WordPos++]);
          } else {
            AddUse(OpTy, R.Words[WordPos++]);
          }
        }
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      }
      case Kind::Copy:
        SetDef(H.Ty, R.Words[1]);
        AddUse(H.Ty, R.Words[2]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::CopyJump:
        SetDef(H.Ty, R.Words[1]);
        AddUse(H.Ty, R.Words[2]);
        Succs[RIdx].push_back(R.Words[3]);
        break;
      case Kind::Copy2:
        SetDef(H.Ty, R.Words[1]);
        SetDef(H.Ty2, R.Words[3]);
        AddUse(H.Ty, R.Words[2]);
        AddUse(H.Ty2, R.Words[4]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::Copy2Jump:
        SetDef(H.Ty, R.Words[1]);
        SetDef(H.Ty2, R.Words[3]);
        AddUse(H.Ty, R.Words[2]);
        AddUse(H.Ty2, R.Words[4]);
        Succs[RIdx].push_back(R.Words[5]);
        break;
      case Kind::Copy3:
        SetDef(H.Ty, R.Words[1]);
        SetDef(H.Ty2, R.Words[3]);
        SetDef(H.Ty3, R.Words[5]);
        AddUse(H.Ty, R.Words[2]);
        AddUse(H.Ty2, R.Words[4]);
        AddUse(H.Ty3, R.Words[6]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::Copy3Jump:
        SetDef(H.Ty, R.Words[1]);
        SetDef(H.Ty2, R.Words[3]);
        SetDef(H.Ty3, R.Words[5]);
        AddUse(H.Ty, R.Words[2]);
        AddUse(H.Ty2, R.Words[4]);
        AddUse(H.Ty3, R.Words[6]);
        Succs[RIdx].push_back(R.Words[7]);
        break;
      case Kind::Jump:
        Succs[RIdx].push_back(R.Words[2]);
        break;
      case Kind::BcKeyJump:
        Succs[RIdx].push_back(R.Words[3]);
        break;
      case Kind::Branch:
        AddUse(I1Ty, R.Words[2]);
        Succs[RIdx].push_back(R.Words[3]);
        Succs[RIdx].push_back(R.Words[4]);
        break;
      case Kind::SwitchCase:
      case Kind::SwitchCasePf:
        AddUse(H.Ty, R.Words[2]);
        Succs[RIdx].push_back(R.Words[5]);
        Succs[RIdx].push_back(R.Words[6]);
        break;
      case Kind::SwitchDense:
        AddUse(H.Ty, R.Words[2]);
        Succs[RIdx].push_back(R.Words[4]);
        for (uint32_t K = 0; K != R.Words[3]; ++K)
          Succs[RIdx].push_back(R.Words[5 + K]);
        break;
      case Kind::Return:
        if (safeFlatAggregateType(H.Ty, EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != aggNumElements(H.Ty); ++K)
            AddUse(aggElementType(H.Ty, K), R.Words[2 + K]);
        } else if (EnableOpaqueDispatch && H.Ty->isIntegerTy(128)) {
          Type *I64Ty = Type::getInt64Ty(F.getContext());
          AddUse(I64Ty, R.Words[2]);
          AddUse(I64Ty, R.Words[3]);
        } else if (!H.Ty->isVoidTy()) {
          AddUse(H.Ty, R.Words[2]);
        }
        break;
      case Kind::Invoke: {
        const auto *Inv = cast<InvokeInst>(H.Source);
        const auto *LP = dyn_cast_or_null<LandingPadInst>(H.Second);
        InvokeLayout L = computeInvokeLayout(*Inv, LP, EnableOpaqueDispatch);
        for (unsigned K = 0; K != L.RetCount; ++K)
          SetDef(L.RetTypes[K], R.Words[L.RetStart + K]);
        for (unsigned K = 0; K != L.LpCount; ++K)
          SetDef(L.LpTypes[K], R.Words[L.LpStart + K]);
        if (L.CalleeWord != 0)
          AddUse(Inv->getCalledOperand()->getType(), R.Words[L.CalleeWord]);
        for (unsigned K = 0; K != L.ArgTypes.size(); ++K)
          AddUse(L.ArgTypes[K], R.Words[L.ArgsStart + K]);
        Succs[RIdx].push_back(R.Words[1]);
        if (LP)
          Succs[RIdx].push_back(R.Words[2]);
        if (H.UnwindCleanupBB) {
          forEachReachableMsvcCatchRegion(
              H.UnwindCleanupBB,
              [&](const BasicBlock *,
                  const SmallVector<const BasicBlock *, 16> &Region) {
                for (const BasicBlock *B : Region) {
                  for (const Instruction &CI : *B) {
                    auto RegIt = Registers.find(&CI);
                    if (RegIt != Registers.end())
                      SetDef(CI.getType(), RegIt->second.Index);
                  }
                  if (const auto *CR =
                          dyn_cast<CatchReturnInst>(B->getTerminator())) {
                    const BasicBlock *DestBB = CR->getSuccessor();
                    Succs[RIdx].push_back(BlockPC.lookup(DestBB));
                    for (const PHINode &PN : DestBB->phis()) {
                      auto RegIt = Registers.find(&PN);
                      if (RegIt != Registers.end())
                        SetDef(PN.getType(), RegIt->second.Index);
                    }
                  }
                }
              });
        }
        break;
      }
      case Kind::Resume:
        if (safeFlatAggregateType(H.Ty, EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != aggNumElements(H.Ty); ++K)
            AddUse(aggElementType(H.Ty, K), R.Words[2 + K]);
        } else {
          AddUse(H.Ty, R.Words[2]);
        }
        break;
      case Kind::Unreachable:
        break;
      }
    }

    std::vector<std::vector<uint32_t>> SlotMap(Pools.size());
    for (unsigned PoolIdx = 0; PoolIdx != Pools.size(); ++PoolIdx) {
      const unsigned N = Pools[PoolIdx].Count;
      SlotMap[PoolIdx].resize(N);
      for (unsigned S = 0; S != N; ++S)
        SlotMap[PoolIdx][S] = S;
      if (N <= 1)
        continue;

      DynBitSet IsConst(N);
      DynBitSet IsPinned(N);
      for (Constant *K : Constants) {
        Register Reg = Registers.lookup(K);
        if (Reg.Pool == PoolIdx) {
          IsConst.set(Reg.Index);
          IsPinned.set(Reg.Index);
        }
      }
      for (Argument &A : F.args()) {
        if (safeFlatAggregateType(A.getType(), EnableOpaqueDispatch) ||
            (EnableOpaqueDispatch && A.getType()->isIntegerTy(128)))
          continue;
        Register Reg = Registers.lookup(&A);
        if (Reg.Pool == PoolIdx)
          IsPinned.set(Reg.Index);
      }
      for (AllocaInst *Al : Allocas) {
        Register Reg = Registers.lookup(Al);
        if (Reg.Pool == PoolIdx)
          IsPinned.set(Reg.Index);
      }
      for (ExtractValueInst *AE : ArgExtracts) {
        Register Reg = Registers.lookup(AE);
        if (Reg.Pool == PoolIdx)
          IsPinned.set(Reg.Index);
      }
      for (const auto &Entry : I128ArgInits) {
        Register Reg = Registers.lookup(Entry.first);
        if (Reg.Pool == PoolIdx)
          IsPinned.set(Reg.Index);
      }

      std::vector<DynBitSet> LiveIn(NumRecs, DynBitSet(N));
      std::vector<DynBitSet> LiveOut(NumRecs, DynBitSet(N));
      bool Changed = true;
      while (Changed) {
        Changed = false;
        for (size_t RI = NumRecs; RI != 0; --RI) {
          size_t RIdx = RI - 1;
          DynBitSet OutSet(N);
          DynBitSet InSet(N);
          const Handler &H = Handlers[Records[RIdx].HandlerIndex];
          if (H.K == Kind::Invoke) {
            const auto *Inv = cast<InvokeInst>(H.Source);
            const auto *LP = dyn_cast_or_null<LandingPadInst>(H.Second);
            InvokeLayout L =
                computeInvokeLayout(*Inv, LP, EnableOpaqueDispatch);
            DynBitSet NormalOut = LiveIn[Succs[RIdx][0]];
            OutSet.orWith(NormalOut);
            for (unsigned K = 0; K != L.RetCount; ++K)
              if (PoolOf(L.RetTypes[K]) == PoolIdx)
                NormalOut.clear(Records[RIdx].Words[L.RetStart + K]);
            InSet = NormalOut;
            if (LP && Succs[RIdx].size() > 1) {
              DynBitSet UnwindOut = LiveIn[Succs[RIdx][1]];
              OutSet.orWith(UnwindOut);
              for (unsigned K = 0; K != L.LpCount; ++K)
                if (PoolOf(L.LpTypes[K]) == PoolIdx)
                  UnwindOut.clear(Records[RIdx].Words[L.LpStart + K]);
              InSet.orWith(UnwindOut);
            }
            if (H.UnwindCleanupBB) {
              forEachReachableMsvcCatchRegion(
                  H.UnwindCleanupBB,
                  [&](const BasicBlock *,
                      const SmallVector<const BasicBlock *, 16> &Region) {
                    for (const BasicBlock *B : Region) {
                      const auto *CR =
                          dyn_cast<CatchReturnInst>(B->getTerminator());
                      if (!CR)
                        continue;
                      const BasicBlock *DestBB = CR->getSuccessor();
                      DynBitSet CatchOut = LiveIn[BlockPC.lookup(DestBB)];
                      OutSet.orWith(CatchOut);
                      for (const BasicBlock *RB : Region) {
                        for (const Instruction &CI : *RB) {
                          auto RegIt = Registers.find(&CI);
                          if (RegIt != Registers.end() &&
                              RegIt->second.Pool == PoolIdx)
                            CatchOut.clear(RegIt->second.Index);
                        }
                      }
                      for (const PHINode &PN : DestBB->phis()) {
                        auto RegIt = Registers.find(&PN);
                        if (RegIt != Registers.end() &&
                            RegIt->second.Pool == PoolIdx)
                          CatchOut.clear(RegIt->second.Index);
                      }
                      InSet.orWith(CatchOut);
                    }
                  });
            }
            for (auto [UP, US] : Uses[RIdx])
              if (UP == PoolIdx)
                InSet.set(US);
          } else {
            for (unsigned S : Succs[RIdx])
              OutSet.orWith(LiveIn[S]);
            InSet = OutSet;
            for (auto [DP, DS] : Defs[RIdx])
              if (DP == PoolIdx)
                InSet.clear(DS);
            for (auto [UP, US] : Uses[RIdx])
              if (UP == PoolIdx)
                InSet.set(US);
          }
          if (OutSet != LiveOut[RIdx] || InSet != LiveIn[RIdx]) {
            LiveOut[RIdx] = OutSet;
            LiveIn[RIdx] = InSet;
            Changed = true;
          }
        }
      }

      std::vector<DynBitSet> Interfere(N, DynBitSet(N));
      auto AddEdge = [&](unsigned A, unsigned B) {
        if (A != B) {
          Interfere[A].set(B);
          Interfere[B].set(A);
        }
      };
      for (unsigned A = 0; A != N; ++A) {
        if (IsConst.test(A)) {
          for (unsigned B = 0; B != N; ++B)
            AddEdge(A, B);
        } else if (IsPinned.test(A)) {
          for (unsigned B = 0; B != N; ++B)
            if (IsPinned.test(B) || LiveIn[0].test(B))
              AddEdge(A, B);
        }
      }
      DenseMap<std::pair<unsigned, unsigned>, uint32_t> CopyWeights;
      for (size_t RIdx = 0; RIdx != NumRecs; ++RIdx) {
        const Record &R = Records[RIdx];
        const Handler &H = Handlers[R.HandlerIndex];
        bool IsCopyRec =
            (H.K == Kind::Copy || H.K == Kind::CopyJump || H.K == Kind::Copy2 ||
             H.K == Kind::Copy2Jump || H.K == Kind::Copy3 ||
             H.K == Kind::Copy3Jump);
        if (IsCopyRec) {
          size_t NumMoves = Defs[RIdx].size();
          unsigned Depth =
              RIdx < RecordDepth.size() ? static_cast<unsigned>(RecordDepth[RIdx]) : 0u;
          uint32_t EdgeWeight = 1u << std::min(Depth, 4u);
          for (size_t M = 0; M != NumMoves; ++M) {
            auto [DP, D] = Defs[RIdx][M];
            auto [UP, S] = Uses[RIdx][M];
            if (DP != PoolIdx)
              continue;
            if (UP == PoolIdx && D != S) {
              unsigned Lo = std::min(D, S);
              unsigned Hi = std::max(D, S);
              CopyWeights[{Lo, Hi}] += EdgeWeight;
            }
            for (unsigned U = 0; U != N; ++U)
              if (LiveOut[RIdx].test(U) && !(UP == PoolIdx && U == S))
                AddEdge(D, U);
            for (size_t M2 = 0; M2 != NumMoves; ++M2) {
              if (M2 == M)
                continue;
              if (Defs[RIdx][M2].first == PoolIdx)
                AddEdge(D, Defs[RIdx][M2].second);
              if (Uses[RIdx][M2].first == PoolIdx)
                AddEdge(D, Uses[RIdx][M2].second);
            }
          }
          continue;
        }
        // Every non-copy VM handler reads all operand registers before writing
        // any destination register, so a def only interferes with LiveOut and
        // any sibling def in the same record (enabling in-place loop updates).
        for (auto [DP, D] : Defs[RIdx]) {
          if (DP != PoolIdx)
            continue;
          for (unsigned U = 0; U != N; ++U)
            if (LiveOut[RIdx].test(U))
              AddEdge(D, U);
          for (auto [DP2, D2] : Defs[RIdx])
            if (DP2 == PoolIdx)
              AddEdge(D, D2);
        }
      }

      // Loop-depth & frequency-weighted conservative Chaitin-Briggs copy
      // coalescing: prioritize hot-loop PHI pairs over cold side-entry copies
      // so inner loops never ping-pong registers across backedges.
      struct WeightedCopy {
        uint32_t Weight;
        unsigned A;
        unsigned B;
      };
      SmallVector<WeightedCopy, 32> CopyPairs;
      CopyPairs.reserve(CopyWeights.size());
      for (const auto &Entry : CopyWeights)
        CopyPairs.push_back({Entry.second, Entry.first.first, Entry.first.second});
      std::sort(CopyPairs.begin(), CopyPairs.end(),
                [](const WeightedCopy &L, const WeightedCopy &R) {
                  if (L.Weight != R.Weight)
                    return L.Weight > R.Weight;
                  if (L.A != R.A)
                    return L.A < R.A;
                  return L.B < R.B;
                });
      std::vector<unsigned> Rep(N);
      for (unsigned S = 0; S != N; ++S)
        Rep[S] = S;
      auto FindRep = [&](unsigned X) {
        while (Rep[X] != X) {
          Rep[X] = Rep[Rep[X]];
          X = Rep[X];
        }
        return X;
      };
      for (const WeightedCopy &CP : CopyPairs) {
        unsigned RA = FindRep(CP.A);
        unsigned RB = FindRep(CP.B);
        if (RA == RB || Interfere[RA].test(RB))
          continue;
        if (IsConst.test(RA) || IsConst.test(RB))
          continue;
        if (IsPinned.test(RA) && IsPinned.test(RB))
          continue;
        if (IsPinned.test(RB))
          std::swap(RA, RB);
        Rep[RB] = RA;
        Interfere[RA].orWith(Interfere[RB]);
        for (unsigned V = 0; V != N; ++V) {
          if (Interfere[RB].test(V))
            Interfere[V].set(RA);
        }
      }

      std::vector<int32_t> Color(N, -1);
      unsigned NextPinnedColor = 0;
      for (unsigned S = 0; S != N; ++S) {
        if (FindRep(S) == S && IsPinned.test(S))
          Color[S] = static_cast<int32_t>(NextPinnedColor++);
      }
      unsigned MaxColor = NextPinnedColor;
      for (unsigned S = 0; S != N; ++S) {
        if (FindRep(S) != S || Color[S] >= 0)
          continue;
        DynBitSet UsedColors(N);
        for (unsigned V = 0; V != N; ++V) {
          unsigned RV = FindRep(V);
          if (Interfere[S].test(RV) && Color[RV] >= 0)
            UsedColors.set(static_cast<unsigned>(Color[RV]));
        }
        unsigned CIdx = 0;
        while (CIdx < N && UsedColors.test(CIdx))
          ++CIdx;
        Color[S] = static_cast<int32_t>(CIdx);
        if (CIdx + 1 > MaxColor)
          MaxColor = CIdx + 1;
      }
      for (unsigned S = 0; S != N; ++S)
        Color[S] = Color[FindRep(S)];
      if (MaxColor <= N) {
        for (unsigned S = 0; S != N; ++S)
          SlotMap[PoolIdx][S] = static_cast<uint32_t>(Color[S]);
        Pools[PoolIdx].Count = MaxColor;
      }
    }

    auto MapSlot = [&](Type *Ty, uint32_t Slot) -> uint32_t {
      return SlotMap[PoolOf(Ty)][Slot];
    };
    for (Record &R : Records) {
      const Handler &H = Handlers[R.HandlerIndex];
      switch (H.K) {
      case Kind::SuperDag:
      case Kind::SuperDagBranch: {
        size_t M = H.Dag.OutputTypes.size();
        for (size_t J = 0; J != M; ++J)
          R.Words[1 + J] = MapSlot(H.Dag.OutputTypes[J], R.Words[1 + J]);
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          R.Words[1 + M + K] = MapSlot(H.Dag.InputTypes[K], R.Words[1 + M + K]);
        break;
      }
      case Kind::SuperDagRet: {
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          R.Words[1 + K] = MapSlot(H.Dag.InputTypes[K], R.Words[1 + K]);
        break;
      }
      case Kind::SuperLoadBranch:
        R.Words[1] = MapSlot(H.Ty2, R.Words[1]);
        if (!foldedConstICmpOperand(*H.Source, 1 - H.Forward, FoldConstICmp))
          R.Words[3] = MapSlot(H.Ty, R.Words[3]);
        break;
      case Kind::SuperLoad2Branch:
        R.Words[1] = MapSlot(H.Ty2, R.Words[1]);
        R.Words[3] = MapSlot(H.Ty2, R.Words[3]);
        break;
      case Kind::SuperBinary:
        R.Words[1] = MapSlot(H.Second->getType(), R.Words[1]);
        R.Words[2] = MapSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        R.Words[3] = MapSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] =
            MapSlot(H.Second->getOperand(1 - H.Forward)->getType(), R.Words[4]);
        break;
      case Kind::SuperSelect:
        R.Words[1] = MapSlot(H.Second->getType(), R.Words[1]);
        if (!foldedConstICmpOperand(*H.Source, 0, FoldConstICmp))
          R.Words[2] = MapSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, FoldConstICmp))
          R.Words[3] = MapSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] = MapSlot(H.Second->getType(), R.Words[4]);
        R.Words[5] = MapSlot(H.Second->getType(), R.Words[5]);
        break;
      case Kind::SuperBranch:
        if (!foldedConstICmpOperand(*H.Source, 0, FoldConstICmp))
          R.Words[2] = MapSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, FoldConstICmp))
          R.Words[3] = MapSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        break;
      case Kind::VLoadMaskedTable:
        R.Words[1] = MapSlot(H.Ty, R.Words[1]);
        R.Words[2] = MapSlot(H.Ty2, R.Words[2]);
        break;
      case Kind::SuperLoad:
        R.Words[1] = MapSlot(
            H.PostCast ? H.PostCast->getType() : H.Second->getType(),
            R.Words[1]);
        if (H.PreBinOp) {
          R.Words[2] =
              MapSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
          R.Words[3] =
              MapSlot(H.PreBinOp->getOperand(0)->getType(), R.Words[3]);
          R.Words[4] =
              MapSlot(H.PreBinOp->getOperand(1)->getType(), R.Words[4]);
        } else {
          for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
            if (!fixedOperand(*H.Source, O)) {
              Type *OpTy = (O == 1 && H.PreCast)
                               ? H.PreCast->getOperand(0)->getType()
                               : H.Source->getOperand(O)->getType();
              R.Words[2 + O] = MapSlot(OpTy, R.Words[2 + O]);
            }
        }
        break;
      case Kind::SuperStore:
        R.Words[1] = MapSlot(
            cast<StoreInst>(H.Second)->getValueOperand()->getType(),
            R.Words[1]);
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedOperand(*H.Source, O)) {
            Type *OpTy = (O == 1 && H.PreCast)
                             ? H.PreCast->getOperand(0)->getType()
                             : H.Source->getOperand(O)->getType();
            R.Words[2 + O] = MapSlot(OpTy, R.Words[2 + O]);
          }
        break;
      case Kind::SuperLoadImm:
        R.Words[1] = MapSlot(
            H.PostCast ? H.PostCast->getType() : H.Second->getType(),
            R.Words[1]);
        R.Words[2] = MapSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        break;
      case Kind::SuperStoreImm:
        R.Words[1] = MapSlot(
            cast<StoreInst>(H.Second)->getValueOperand()->getType(),
            R.Words[1]);
        R.Words[2] = MapSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        break;
      case Kind::SuperGepCast:
        R.Words[1] = MapSlot(H.Second->getType(), R.Words[1]);
        R.Words[2] = MapSlot(H.Second->getOperand(0)->getType(), R.Words[2]);
        R.Words[3] = MapSlot(H.Source->getOperand(0)->getType(), R.Words[3]);
        break;
      case Kind::SuperMemPostInc:
        R.Words[1] = MapSlot(H.Ty, R.Words[1]);
        R.Words[2] = MapSlot(H.Ty2, R.Words[2]);
        break;
      case Kind::Operation:
        if (!H.Source->getType()->isVoidTy())
          R.Words[1] = MapSlot(H.Source->getType(), R.Words[1]);
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedCallOperand(*H.Source, O, EnableOpaqueDispatch) &&
              !foldedConstICmpOperand(*H.Source, O, FoldConstICmp))
            R.Words[2 + O] =
                MapSlot(H.Source->getOperand(O)->getType(), R.Words[2 + O]);
        break;
      case Kind::AggCall: {
        unsigned DstCount =
            aggFlatCount(H.Source->getType(), EnableOpaqueDispatch);
        if (safeFlatAggregateType(H.Source->getType(), EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != DstCount; ++K)
            R.Words[1 + K] =
                MapSlot(aggElementType(H.Source->getType(), K), R.Words[1 + K]);
        } else if (DstCount == 1) {
          R.Words[1] = MapSlot(H.Source->getType(), R.Words[1]);
        }
        unsigned WordPos = 1 + DstCount;
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O) {
          if (fixedCallOperand(*H.Source, O, EnableOpaqueDispatch))
            continue;
          Type *OpTy = H.Source->getOperand(O)->getType();
          if (safeFlatAggregateType(OpTy, EnableOpaqueDispatch)) {
            for (unsigned K = 0; K != aggNumElements(OpTy); ++K) {
              R.Words[WordPos] =
                  MapSlot(aggElementType(OpTy, K), R.Words[WordPos]);
              ++WordPos;
            }
          } else {
            R.Words[WordPos] = MapSlot(OpTy, R.Words[WordPos]);
            ++WordPos;
          }
        }
        break;
      }
      case Kind::Copy:
      case Kind::CopyJump:
        R.Words[1] = MapSlot(H.Ty, R.Words[1]);
        R.Words[2] = MapSlot(H.Ty, R.Words[2]);
        break;
      case Kind::Copy2:
      case Kind::Copy2Jump:
        R.Words[1] = MapSlot(H.Ty, R.Words[1]);
        R.Words[2] = MapSlot(H.Ty, R.Words[2]);
        R.Words[3] = MapSlot(H.Ty2, R.Words[3]);
        R.Words[4] = MapSlot(H.Ty2, R.Words[4]);
        break;
      case Kind::Copy3:
      case Kind::Copy3Jump:
        R.Words[1] = MapSlot(H.Ty, R.Words[1]);
        R.Words[2] = MapSlot(H.Ty, R.Words[2]);
        R.Words[3] = MapSlot(H.Ty2, R.Words[3]);
        R.Words[4] = MapSlot(H.Ty2, R.Words[4]);
        R.Words[5] = MapSlot(H.Ty3, R.Words[5]);
        R.Words[6] = MapSlot(H.Ty3, R.Words[6]);
        break;
      case Kind::Invoke: {
        const auto *Inv = cast<InvokeInst>(H.Source);
        const auto *LP = dyn_cast_or_null<LandingPadInst>(H.Second);
        InvokeLayout L = computeInvokeLayout(*Inv, LP, EnableOpaqueDispatch);
        for (unsigned K = 0; K != L.RetCount; ++K)
          R.Words[L.RetStart + K] =
              MapSlot(L.RetTypes[K], R.Words[L.RetStart + K]);
        for (unsigned K = 0; K != L.LpCount; ++K)
          R.Words[L.LpStart + K] =
              MapSlot(L.LpTypes[K], R.Words[L.LpStart + K]);
        if (L.CalleeWord != 0)
          R.Words[L.CalleeWord] =
              MapSlot(Inv->getCalledOperand()->getType(), R.Words[L.CalleeWord]);
        for (unsigned K = 0; K != L.ArgTypes.size(); ++K)
          R.Words[L.ArgsStart + K] =
              MapSlot(L.ArgTypes[K], R.Words[L.ArgsStart + K]);
        break;
      }
      case Kind::Resume:
        if (safeFlatAggregateType(H.Ty, EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != aggNumElements(H.Ty); ++K)
            R.Words[2 + K] = MapSlot(aggElementType(H.Ty, K), R.Words[2 + K]);
        } else {
          R.Words[2] = MapSlot(H.Ty, R.Words[2]);
        }
        break;
      case Kind::Jump:
      case Kind::BcKeyJump:
      case Kind::Unreachable:
        break;
      case Kind::Branch:
        R.Words[2] = MapSlot(I1Ty, R.Words[2]);
        break;
      case Kind::SwitchCase:
      case Kind::SwitchCasePf:
      case Kind::SwitchDense:
        R.Words[2] = MapSlot(H.Ty, R.Words[2]);
        break;
      case Kind::Return:
        if (safeFlatAggregateType(H.Ty, EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != aggNumElements(H.Ty); ++K)
            R.Words[2 + K] = MapSlot(aggElementType(H.Ty, K), R.Words[2 + K]);
        } else if (EnableOpaqueDispatch && H.Ty->isIntegerTy(128)) {
          Type *I64Ty = Type::getInt64Ty(F.getContext());
          R.Words[2] = MapSlot(I64Ty, R.Words[2]);
          R.Words[3] = MapSlot(I64Ty, R.Words[3]);
        } else if (!H.Ty->isVoidTy()) {
          R.Words[2] = MapSlot(H.Ty, R.Words[2]);
        }
        break;
      }
    }
    for (auto &Entry : Registers)
      Entry.second.Index = SlotMap[Entry.second.Pool][Entry.second.Index];
    Slots = 0;
    for (const Pool &Pool : Pools)
      Slots += Pool.Count;

    // Post-coalescing dead-copy shrinking, jump forwarding, and dead-record
    // compaction: drops coalesced self-copies (Dst == Src) from Copy/Copy2/
    // Copy3 records and forwards branch targets past fully coalesced PHI edges.
    std::vector<int32_t> NoopTarget(NumRecs, -1);
    std::vector<bool> IsFallthroughNoop(NumRecs, false);
    for (size_t RIdx = 0; RIdx != NumRecs; ++RIdx) {
      Record &R = Records[RIdx];
      Kind K = Handlers[R.HandlerIndex].K;
      if (K != Kind::Copy && K != Kind::CopyJump && K != Kind::Copy2 &&
          K != Kind::Copy2Jump && K != Kind::Copy3 && K != Kind::Copy3Jump)
        continue;
      const bool IsJump = (K == Kind::CopyJump || K == Kind::Copy2Jump ||
                           K == Kind::Copy3Jump);
      struct ActiveMove {
        Type *Ty;
        uint32_t Dst;
        uint32_t Src;
      };
      SmallVector<ActiveMove, 3> Active;
      const Handler HCopy = Handlers[R.HandlerIndex];
      unsigned OrigMoves = (K == Kind::Copy || K == Kind::CopyJump)     ? 1u
                           : (K == Kind::Copy2 || K == Kind::Copy2Jump) ? 2u
                                                                        : 3u;
      Type *Tys[3] = {HCopy.Ty, HCopy.Ty2, HCopy.Ty3};
      uint32_t Target = IsJump ? R.Words[1 + OrigMoves * 2] : 0u;
      for (unsigned M = 0; M != OrigMoves; ++M) {
        uint32_t Dst = R.Words[1 + M * 2];
        uint32_t Src = R.Words[2 + M * 2];
        if (Dst != Src)
          Active.push_back({Tys[M], Dst, Src});
      }
      if (Active.size() == OrigMoves)
        continue;
      if (Active.empty()) {
        if (IsJump) {
          NoopTarget[RIdx] = static_cast<int32_t>(Target);
        } else {
          NoopTarget[RIdx] = static_cast<int32_t>(RIdx + 1);
          IsFallthroughNoop[RIdx] = true;
        }
        continue;
      }
      R.Words.fill(0);
      if (Active.size() == 1) {
        R.HandlerIndex = handler(IsJump ? Kind::CopyJump : Kind::Copy, nullptr,
                                 Active[0].Ty);
        R.Words[1] = Active[0].Dst;
        R.Words[2] = Active[0].Src;
        if (IsJump)
          R.Words[3] = Target;
      } else {
        R.HandlerIndex = handler(IsJump ? Kind::Copy2Jump : Kind::Copy2,
                                 nullptr, Active[0].Ty, false, false,
                                 Active[1].Ty);
        R.Words[1] = Active[0].Dst;
        R.Words[2] = Active[0].Src;
        R.Words[3] = Active[1].Dst;
        R.Words[4] = Active[1].Src;
        if (IsJump)
          R.Words[5] = Target;
      }
    }

    auto ResolveTarget = [&](uint32_t Cur) -> uint32_t {
      for (unsigned Steps = 0; Steps != NumRecs && Cur < NumRecs; ++Steps) {
        int32_t Next = NoopTarget[Cur];
        if (Next < 0 || static_cast<uint32_t>(Next) == Cur)
          break;
        Cur = static_cast<uint32_t>(Next);
      }
      return Cur;
    };
    auto RecordFallsThrough = [&](const Record &R) -> bool {
      Kind K = Handlers[R.HandlerIndex].K;
      return K == Kind::SuperDag || K == Kind::SuperBinary ||
             K == Kind::SuperSelect || K == Kind::SuperLoad ||
             K == Kind::SuperStore || K == Kind::SuperLoadImm ||
             K == Kind::SuperStoreImm || K == Kind::SuperGepCast ||
             K == Kind::SuperMemPostInc || K == Kind::Operation ||
             K == Kind::AggCall || K == Kind::Copy || K == Kind::Copy2 ||
             K == Kind::Copy3;
    };
    std::vector<bool> RemoveRec(NumRecs, false);
    bool PrevFallsThrough = false;
    int32_t PrevLiveIdx = -1;
    bool AnyRemovedOrJump = false;
    for (size_t RIdx = 0; RIdx != NumRecs; ++RIdx) {
      if (NoopTarget[RIdx] >= 0) {
        AnyRemovedOrJump = true;
        if (IsFallthroughNoop[RIdx]) {
          if (RIdx > 0) {
            RemoveRec[RIdx] = true;
          } else {
            PrevFallsThrough = true;
            PrevLiveIdx = 0;
          }
        } else {
          if (!PrevFallsThrough && RIdx > 0) {
            RemoveRec[RIdx] = true;
          } else {
            uint32_t Tgt = ResolveTarget(static_cast<uint32_t>(NoopTarget[RIdx]));
            bool FoldedIntoPrevCopy = false;
            if (PrevLiveIdx >= 0) {
              Record &PrevR = Records[static_cast<size_t>(PrevLiveIdx)];
              const Handler PrevH = Handlers[PrevR.HandlerIndex];
              if (PrevH.K == Kind::Copy) {
                PrevR.HandlerIndex = handler(Kind::CopyJump, nullptr, PrevH.Ty);
                PrevR.Words[3] = Tgt;
                FoldedIntoPrevCopy = true;
              } else if (PrevH.K == Kind::Copy2) {
                PrevR.HandlerIndex = handler(Kind::Copy2Jump, nullptr, PrevH.Ty,
                                             false, false, PrevH.Ty2);
                PrevR.Words[5] = Tgt;
                FoldedIntoPrevCopy = true;
              } else if (PrevH.K == Kind::Copy3) {
                PrevR.HandlerIndex = handler(Kind::Copy3Jump, nullptr, PrevH.Ty,
                                             false, false, PrevH.Ty2, PrevH.Ty3);
                PrevR.Words[7] = Tgt;
                FoldedIntoPrevCopy = true;
              }
            }
            if (FoldedIntoPrevCopy) {
              RemoveRec[RIdx] = true;
              PrevFallsThrough = false;
            } else {
              Record &R = Records[RIdx];
              R.Words.fill(0);
              R.HandlerIndex = handler(Kind::Jump);
              R.Words[2] = Tgt;
              PrevFallsThrough = false;
              PrevLiveIdx = static_cast<int32_t>(RIdx);
            }
          }
        }
      } else {
        PrevFallsThrough = RecordFallsThrough(Records[RIdx]);
        PrevLiveIdx = static_cast<int32_t>(RIdx);
      }
    }

    if (AnyRemovedOrJump) {
      std::vector<uint32_t> OldToNew(NumRecs, 0);
      uint32_t NewCount = 0;
      for (size_t RIdx = 0; RIdx != NumRecs; ++RIdx)
        if (!RemoveRec[RIdx])
          OldToNew[RIdx] = NewCount++;
      auto MapTarget = [&](uint32_t OldPC) -> uint32_t {
        uint32_t Res = ResolveTarget(OldPC);
        if (RemoveRec[Res]) {
          // Only possible for a self-cycle of noops; keep a valid record.
          return 0;
        }
        return OldToNew[Res];
      };
      std::vector<Record> Compacted;
      SmallVector<uint8_t, 64> CompactedDepth;
      SmallVector<int, 64> CompactedMember;
      Compacted.reserve(NewCount);
      CompactedDepth.reserve(NewCount);
      CompactedMember.reserve(NewCount);
      for (size_t RIdx = 0; RIdx != NumRecs; ++RIdx) {
        if (RemoveRec[RIdx])
          continue;
        Record R = Records[RIdx];
        const Handler &H = Handlers[R.HandlerIndex];
        switch (H.K) {
        case Kind::SuperDagBranch: {
          size_t Base = 1 + H.Dag.OutputTypes.size() + H.Dag.InputTypes.size();
          R.Words[Base] = MapTarget(R.Words[Base]);
          R.Words[Base + 1] = MapTarget(R.Words[Base + 1]);
          break;
        }
        case Kind::SuperBranch:
        case Kind::SuperLoadBranch:
          R.Words[4] = MapTarget(R.Words[4]);
          R.Words[5] = MapTarget(R.Words[5]);
          break;
        case Kind::SuperLoad2Branch:
          R.Words[5] = MapTarget(R.Words[5]);
          R.Words[6] = MapTarget(R.Words[6]);
          break;
        case Kind::CopyJump:
          R.Words[3] = MapTarget(R.Words[3]);
          break;
        case Kind::Copy2Jump:
          R.Words[5] = MapTarget(R.Words[5]);
          break;
        case Kind::Copy3Jump:
          R.Words[7] = MapTarget(R.Words[7]);
          break;
        case Kind::Jump:
          R.Words[2] = MapTarget(R.Words[2]);
          break;
        case Kind::BcKeyJump:
          R.Words[3] = MapTarget(R.Words[3]);
          break;
        case Kind::Branch:
          R.Words[3] = MapTarget(R.Words[3]);
          R.Words[4] = MapTarget(R.Words[4]);
          break;
        case Kind::SwitchCase:
        case Kind::SwitchCasePf:
          R.Words[5] = MapTarget(R.Words[5]);
          R.Words[6] = MapTarget(R.Words[6]);
          break;
        case Kind::SwitchDense:
          R.Words[4] = MapTarget(R.Words[4]);
          for (uint32_t K = 0; K != R.Words[3]; ++K)
            R.Words[5 + K] = MapTarget(R.Words[5 + K]);
          break;
        case Kind::Invoke:
          R.Words[1] = MapTarget(R.Words[1]);
          if (H.Second)
            R.Words[2] = MapTarget(R.Words[2]);
          break;
        default:
          break;
        }
        Compacted.push_back(R);
        if (RIdx < RecordDepth.size())
          CompactedDepth.push_back(RecordDepth[RIdx]);
        if (RIdx < RecordMember.size())
          CompactedMember.push_back(RecordMember[RIdx]);
      }
      for (auto &Entry : BlockPC)
        Entry.second = MapTarget(Entry.second);
      Records = std::move(Compacted);
      RecordDepth = std::move(CompactedDepth);
      RecordMember = std::move(CompactedMember);
    }

    // Prune unused Copy*/Jump handlers so unused Copy2/Copy3 handlers do not
    // bloat .text or exceed bytecode record count after dead-copy shrinking or
    // removal.
    std::vector<bool> UsedH(Handlers.size(), false);
    for (const Record &R : Records)
      UsedH[R.HandlerIndex] = true;
    bool AnyPrunedH = false;
    for (size_t HIdx = 0; HIdx != Handlers.size(); ++HIdx) {
      Kind K = Handlers[HIdx].K;
      bool Prunable =
          (K == Kind::Copy || K == Kind::CopyJump || K == Kind::Copy2 ||
           K == Kind::Copy2Jump || K == Kind::Copy3 ||
           K == Kind::Copy3Jump || K == Kind::Jump);
      if (!UsedH[HIdx] && Prunable) {
        AnyPrunedH = true;
        break;
      }
    }
    if (AnyPrunedH) {
      std::vector<uint32_t> OldHToNew(Handlers.size(), 0);
      std::vector<Handler> NewHandlers;
      NewHandlers.reserve(Handlers.size());
      for (size_t HIdx = 0; HIdx != Handlers.size(); ++HIdx) {
        Kind K = Handlers[HIdx].K;
        bool Prunable =
            (K == Kind::Copy || K == Kind::CopyJump || K == Kind::Copy2 ||
             K == Kind::Copy2Jump || K == Kind::Copy3 ||
             K == Kind::Copy3Jump || K == Kind::Jump);
        if (!UsedH[HIdx] && Prunable)
          continue;
        OldHToNew[HIdx] = static_cast<uint32_t>(NewHandlers.size());
        NewHandlers.push_back(std::move(Handlers[HIdx]));
      }
      for (Handler &H : NewHandlers)
        if (H.PrimaryHandler < OldHToNew.size())
          H.PrimaryHandler = OldHToNew[H.PrimaryHandler];
      for (Record &R : Records)
        R.HandlerIndex = OldHToNew[R.HandlerIndex];
      Handlers = std::move(NewHandlers);
    }
  }

  static bool hasOnlySafeSuperDagMetadata(
      const Instruction &I, const DataLayout &DL,
      SmallPtrSetImpl<const Metadata *> &MetadataSeen) {
    if (!I.hasMetadataOtherThanDebugLoc())
      return true;
    MetadataList MD;
    I.getAllMetadataOtherThanDebugLoc(MD);
    const LLVMContext &Ctx = I.getContext();
    unsigned ArrayEncID = Ctx.getMDKindID("lyra.array_encode");
    unsigned IndGlobalID = Ctx.getMDKindID("lyra.indirect_global");
    unsigned SynthIcmpID = Ctx.getMDKindID("lyra.synthetic_icmp");
    unsigned ConstBlindID = Ctx.getMDKindID("lyra.constant_blind_icmp");
    unsigned ConstBlindPureID = Ctx.getMDKindID("lyra.constant_blind");
    unsigned IcIndexID = Ctx.getMDKindID("lyra.ic.index");
    unsigned GepOffID = Ctx.getMDKindID("lyra.gep_offset");
    for (const auto &Entry : MD) {
      if (Entry.first != ArrayEncID && Entry.first != IndGlobalID &&
          Entry.first != SynthIcmpID && Entry.first != ConstBlindID &&
          Entry.first != ConstBlindPureID && Entry.first != IcIndexID &&
          Entry.first != GepOffID)
        return false;
      if (!safeMetadata(Entry.second, DL, MetadataSeen))
        return false;
    }
    return true;
  }

  static bool isSuperDagNode(const Instruction &I, const DataLayout &DL,
                             SmallPtrSetImpl<const Metadata *> &MetadataSeen) {
    if (!I.getType()->isIntegerTy() || !safeType(I.getType()))
      return false;
    if (const auto *C = dyn_cast<CallInst>(&I)) {
      if (lyraPureScalarBarrier(*C)) {
        MetadataList MD;
        C->getAllMetadataOtherThanDebugLoc(MD);
        for (const auto &Entry : MD)
          if (!safeMetadata(Entry.second, DL, MetadataSeen))
            return false;
      } else if (scalarIntegerIntrinsic(*C) != Intrinsic::not_intrinsic) {
        if (!hasOnlySafeSuperDagMetadata(*C, DL, MetadataSeen))
          return false;
      } else {
        return false;
      }
    } else {
      if (!hasOnlySafeSuperDagMetadata(I, DL, MetadataSeen))
        return false;
      switch (I.getOpcode()) {
      case Instruction::Add:
      case Instruction::Sub:
      case Instruction::Mul:
      case Instruction::And:
      case Instruction::Or:
      case Instruction::Xor:
      case Instruction::Shl:
      case Instruction::LShr:
      case Instruction::AShr:
        break;
      case Instruction::Trunc:
      case Instruction::ZExt:
      case Instruction::SExt:
        if (!I.getOperand(0)->getType()->isIntegerTy() ||
            !safeType(I.getOperand(0)->getType()))
          return false;
        break;
      case Instruction::ICmp:
        if (!I.getOperand(0)->getType()->isIntegerTy() ||
            !safeType(I.getOperand(0)->getType()))
          return false;
        break;
      case Instruction::Select:
        if (!I.getOperand(0)->getType()->isIntegerTy(1) ||
            !I.getOperand(1)->getType()->isIntegerTy() ||
            !safeType(I.getOperand(1)->getType()))
          return false;
        break;
      case Instruction::Freeze:
        if (!I.getOperand(0)->getType()->isIntegerTy() ||
            !safeType(I.getOperand(0)->getType()))
          return false;
        break;
      default:
        return false;
      }
    }
    for (unsigned O = 0; O != I.getNumOperands(); ++O) {
      if (fixedOperand(I, O))
        continue;
      const Value *V = I.getOperand(O);
      if (isa<BasicBlock>(V) || !safeType(V->getType()))
        return false;
      if (const auto *Const = dyn_cast<Constant>(V)) {
        SmallPtrSet<const Constant *, 16> Seen;
        if (!safeConstant(Const, DL, Seen))
          return false;
      } else if (!isa<Argument, Instruction>(V)) {
        return false;
      }
    }
    return true;
  }

  // Fuses same-block non-volatile/non-atomic `[GEP]+Load + ICmp + CondBr` and
  // `[GEP0]+Load0 + [GEP1]+Load1 + ICmp + CondBr` when no memory write, call,
  // throw, volatile, or atomic operation intervenes between the earliest load
  // and the branch. Loaded values are immediately dynamic-masked before
  // entering masked nonlinear equality inside the branch handler.
  // Upgrade 6A: Fold eligible constant local integer array loads into
  // `Kind::VLoadMaskedTable` records decoded directly into 2-share `(A, B)`
  // masked VM registers (never materializing a plaintext lookup table).
  void selectMaskedTables() {
    if (!EnableOpaqueDispatch)
      return;
    SmallVector<const Value *, 16> Roots;
    SmallPtrSet<const Value *, 32> StartupSet;
    lyra::startupRoots(*F.getParent(), "lyra.no_obfuscate", Roots);
    lyra::reachable(Roots, StartupSet);
    DenseMap<GlobalVariable *, unsigned> TableMap;
    constexpr unsigned MaxTablesPerFn = 4;
    constexpr unsigned MaxSitesPerFn = 16;

    for (BasicBlock &BB : F) {
      if (isMsvcNonEntry(BB))
        continue;
      for (Instruction &I : BB) {
        if (MaskedTableRoots.size() >= MaxSitesPerFn)
          return;
        auto *Ld = dyn_cast<LoadInst>(&I);
        if (!Ld || !Ld->isSimple() || Ld->hasMetadataOtherThanDebugLoc())
          continue;
        auto *ElemITy = dyn_cast<IntegerType>(Ld->getType());
        if (!ElemITy)
          continue;
        unsigned EW = ElemITy->getBitWidth();
        if (EW != 8 && EW != 16 && EW != 32 && EW != 64)
          continue;
        auto *Gep = dyn_cast<GetElementPtrInst>(Ld->getPointerOperand());
        if (!Gep || !Gep->hasOneUse() || Gep->getParent() != &BB ||
            Gep->hasMetadataOtherThanDebugLoc() || Gep->getNumIndices() != 2)
          continue;
        auto *GV = dyn_cast<GlobalVariable>(Gep->getPointerOperand());
        if (!GV || !GV->hasLocalLinkage() || !GV->isConstant() ||
            !GV->hasInitializer() || GV->isThreadLocal() || GV->hasComdat() ||
            GV->hasSection() || GV->getAddressSpace() != 0 ||
            GV->hasMetadata("lyra.array_encode") || StartupSet.contains(GV))
          continue;
        auto *CDA = dyn_cast<ConstantDataArray>(GV->getInitializer());
        if (!CDA || CDA->getElementType() != ElemITy)
          continue;
        unsigned NumElems = CDA->getNumElements();
        if (NumElems < 2 || NumElems > 256)
          continue;
        if (Gep->getSourceElementType() != CDA->getType())
          continue;
        auto *Idx0 = dyn_cast<ConstantInt>(Gep->getOperand(1));
        if (!Idx0 || !Idx0->isZero())
          continue;
        Value *IdxV = Gep->getOperand(2);
        auto *IdxITy = dyn_cast<IntegerType>(IdxV->getType());
        if (!IdxITy || !safeType(IdxITy))
          continue;
        if (isa<UndefValue, PoisonValue>(IdxV))
          continue;

        unsigned TableId = 0;
        auto It = TableMap.find(GV);
        if (It != TableMap.end()) {
          TableId = It->second;
        } else {
          if (MaskedTables.size() >= MaxTablesPerFn)
            continue;
          TableId = static_cast<unsigned>(MaskedTables.size());
          MaskedTableDesc Desc;
          Desc.OrigGV = GV;
          Desc.ElemTy = ElemITy;
          Desc.PlainEntries.reserve(NumElems);
          for (unsigned K = 0; K != NumElems; ++K)
            Desc.PlainEntries.push_back(CDA->getElementAsInteger(K));
          MaskedTables.push_back(std::move(Desc));
          TableMap[GV] = TableId;
        }

        // Reuse existing handler if same (ElemTy, IdxTy, TableId).
        unsigned HIdx = Handlers.size();
        for (unsigned H = 0; H != Handlers.size(); ++H) {
          if (Handlers[H].K == Kind::VLoadMaskedTable &&
              Handlers[H].Ty == ElemITy && Handlers[H].Ty2 == IdxITy &&
              Handlers[H].Forward == TableId) {
            HIdx = H;
            break;
          }
        }
        if (HIdx == Handlers.size()) {
          Handler NewH;
          NewH.K = Kind::VLoadMaskedTable;
          NewH.Ty = ElemITy;
          NewH.Ty2 = IdxITy;
          NewH.Forward = TableId;
          NewH.InLoop = LoopBlocks.contains(&BB);
          NewH.InHotLoop = HotLoopBlocks.contains(&BB);
          Handlers.push_back(NewH);
        }
        MaskedTableRoots[Ld] = {Gep, IdxV, TableId, HIdx};
        MaskedTableSkipped.insert(Gep);
        DagSkipped.insert(Gep);
        DagSkipped.insert(Ld);
      }
    }
  }

  void selectSuperLoadBranches() {
    if (!EnableOpaqueDispatch || !EnableKeyedBytecode)
      return;
    const DataLayout &DL = F.getDataLayout();
    unsigned MaxSuper = MaxSuperinstructionsOpaque;
    unsigned MaxSuperHdl = MaxSuperinstructionHandlersOpaque;
    SmallVector<BasicBlock *, 32> OrderedBBs;
    for (BasicBlock &BB : F)
      if (!isMsvcNonEntry(BB))
        OrderedBBs.push_back(&BB);
    std::stable_sort(OrderedBBs.begin(), OrderedBBs.end(),
                     [&](const BasicBlock *A, const BasicBlock *B) {
                       return BlockLoopDepth.lookup(A) >
                              BlockLoopDepth.lookup(B);
                     });
    auto SafeVal = [&](Value *V) -> bool {
      if (!V || isa<BasicBlock>(V) || !safeType(V->getType()))
        return false;
      if (auto *Const = dyn_cast<Constant>(V)) {
        SmallPtrSet<const Constant *, 16> Seen;
        return safeConstant(Const, DL, Seen);
      }
      return isa<Argument, Instruction>(V);
    };
    auto NoMemBarrierBetween = [&](Instruction *First, Instruction *End) -> bool {
      for (Instruction *Cur = First->getNextNode(); Cur && Cur != End;
           Cur = Cur->getNextNode()) {
        if (Cur->mayWriteToMemory() || Cur->mayThrow() || isa<CallBase>(Cur))
          return false;
        if (auto *Ld = dyn_cast<LoadInst>(Cur))
          if (Ld->isVolatile() || Ld->isAtomic())
            return false;
      }
      return true;
    };
    for (BasicBlock *BBPtr : OrderedBBs) {
      BasicBlock &BB = *BBPtr;
      if (Superinstructions - SuperDagCount >= MaxSuper)
        return;
      auto *Br = dyn_cast<CondBrInst>(BB.getTerminator());
      if (!Br || DeadSkipped.contains(Br) || LoadBranchRoots.count(Br) ||
          !superBranchMetadata(*Br, true))
        continue;
      auto *Cmp = dyn_cast<ICmpInst>(Br->getCondition());
      if (!Cmp || Cmp->getParent() != &BB || !Cmp->hasOneUse() ||
          DeadSkipped.contains(Cmp) || LoadBranchSkipped.contains(Cmp))
        continue;
      Type *CmpTy = Cmp->getOperand(0)->getType();
      if (!CmpTy->isIntegerTy() || !safeType(CmpTy))
        continue;
      DenseMap<const Instruction *, unsigned> InstOrder;
      unsigned Pos = 0;
      for (const Instruction &I : BB)
        InstOrder[&I] = Pos++;
      auto CheckLoad = [&](Value *V) -> LoadInst * {
        auto *Ld = dyn_cast<LoadInst>(V);
        if (!Ld || Ld->getParent() != &BB || !Ld->hasOneUse() ||
            DeadSkipped.contains(Ld) || MaskedTableRoots.count(Ld) ||
            MaskedTableSkipped.contains(Ld) || LoadBranchSkipped.contains(Ld) ||
            Ld->isVolatile() || Ld->isAtomic() || !Ld->getType()->isIntegerTy() ||
            !safeType(Ld->getType()) || Ld->getPointerAddressSpace() != 0)
          return nullptr;
        return Ld;
      };
      auto ExtractBase = [&](LoadInst *Ld, Value *&OutBase, int32_t &OutOff,
                             GetElementPtrInst *&OutGep) -> bool {
        OutBase = Ld->getPointerOperand();
        OutOff = 0;
        OutGep = nullptr;
        if (!SafeVal(OutBase))
          return false;
        if (auto *Gep = dyn_cast<GetElementPtrInst>(OutBase)) {
          if (Gep->getParent() == &BB && Gep->hasOneUse() &&
              !DeadSkipped.contains(Gep) && !LoadBranchSkipped.contains(Gep) &&
              Gep->getPointerOperandType() == Gep->getType() &&
              SafeVal(Gep->getPointerOperand())) {
            APInt Off(DL.getIndexSizeInBits(0), 0);
            if (Gep->accumulateConstantOffset(DL, Off) &&
                Off.isSignedIntN(32)) {
              OutBase = Gep->getPointerOperand();
              OutOff = static_cast<int32_t>(Off.getSExtValue());
              OutGep = Gep;
            }
          }
        }
        return true;
      };
      LoadInst *Ld0 = CheckLoad(Cmp->getOperand(0));
      LoadInst *Ld1 = CheckLoad(Cmp->getOperand(1));
      bool CubicCmp = EnableHandlerNonlinear &&
                      isCubicEqICmp(*Cmp, Defined, /*AllowFreeze=*/true);
      bool CheckInt = shouldCheckEqIntegrity(*Cmp);
      bool OpInLoop = LoopBlocks.contains(&BB);
      bool OpInHotLoop = HotLoopBlocks.contains(&BB);
      if (Ld0 && Ld1 && Ld0 != Ld1) {
        Instruction *Earlier =
            InstOrder.lookup(Ld0) < InstOrder.lookup(Ld1) ? Ld0 : Ld1;
        if (!NoMemBarrierBetween(Earlier, Br))
          continue;
        Value *Base0 = nullptr, *Base1 = nullptr;
        int32_t Off0 = 0, Off1 = 0;
        GetElementPtrInst *Gep0 = nullptr, *Gep1 = nullptr;
        if (!ExtractBase(Ld0, Base0, Off0, Gep0) ||
            !ExtractBase(Ld1, Base1, Off1, Gep1))
          continue;
        uint32_t AlignVal = static_cast<uint32_t>(
            std::min(Ld0->getAlign(), Ld1->getAlign()).value());
        auto FindMatch = [&]() -> unsigned {
          for (unsigned E = 0; E != Handlers.size(); ++E) {
            const Handler &Old = Handlers[E];
            if (Old.K == Kind::SuperLoad2Branch && Old.Ty == CmpTy &&
                Old.Ty2 == Base0->getType() && Old.LoadAlign == AlignVal &&
                Old.CubicICmp == CubicCmp && Old.CheckIntegrity == CheckInt &&
                Old.InLoop == OpInLoop && Old.InHotLoop == OpInHotLoop &&
                cast<ICmpInst>(Old.Source)->getPredicate() ==
                    Cmp->getPredicate())
              return E;
          }
          return static_cast<unsigned>(Handlers.size());
        };
        unsigned H = FindMatch();
        if (H == Handlers.size()) {
          if (SuperinstructionHandlers - SuperDagHandlerCount >= MaxSuperHdl)
            continue;
          if (CheckInt && IntegrityCheckHandlers >= MaxIntegrityCheckHandlers) {
            CheckInt = false;
            H = FindMatch();
          }
          if (H == Handlers.size()) {
            Handler NewH{};
            NewH.K = Kind::SuperLoad2Branch;
            NewH.Source = Cmp;
            NewH.Second = Br;
            NewH.Ty = CmpTy;
            NewH.Ty2 = Base0->getType();
            NewH.LoadAlign = AlignVal;
            NewH.CubicICmp = CubicCmp;
            NewH.CheckIntegrity = CheckInt;
            NewH.InLoop = OpInLoop;
            NewH.InHotLoop = OpInHotLoop;
            Handlers.push_back(std::move(NewH));
            ++SuperinstructionHandlers;
            if (CheckInt)
              ++IntegrityCheckHandlers;
          }
        }
        LoadBranchSkipped.insert(Ld0);
        LoadBranchSkipped.insert(Ld1);
        LoadBranchSkipped.insert(Cmp);
        if (Gep0)
          LoadBranchSkipped.insert(Gep0);
        if (Gep1)
          LoadBranchSkipped.insert(Gep1);
        LoadBranchRoots.insert({Br, {H, Base0, Off0, Base1, Off1}});
        ++Superinstructions;
        FusedInstructionsSaved += 3u + (Gep0 ? 1u : 0u) + (Gep1 ? 1u : 0u);
      } else if ((Ld0 != nullptr) ^ (Ld1 != nullptr)) {
        unsigned LoadIdx = Ld0 ? 0u : 1u;
        LoadInst *Ld = Ld0 ? Ld0 : Ld1;
        Value *Other = Cmp->getOperand(1 - LoadIdx);
        if (!NoMemBarrierBetween(Ld, Br))
          continue;
        if (!foldedConstICmpOperand(*Cmp, 1 - LoadIdx, FoldConstICmp) &&
            !SafeVal(Other))
          continue;
        Value *Base0 = nullptr;
        int32_t Off0 = 0;
        GetElementPtrInst *Gep0 = nullptr;
        if (!ExtractBase(Ld, Base0, Off0, Gep0))
          continue;
        uint32_t AlignVal = static_cast<uint32_t>(Ld->getAlign().value());
        auto FindMatch = [&]() -> unsigned {
          for (unsigned E = 0; E != Handlers.size(); ++E) {
            const Handler &Old = Handlers[E];
            if (Old.K == Kind::SuperLoadBranch && Old.Ty == CmpTy &&
                Old.Ty2 == Base0->getType() && Old.Forward == LoadIdx &&
                Old.LoadAlign == AlignVal && Old.CubicICmp == CubicCmp &&
                Old.CheckIntegrity == CheckInt && Old.InLoop == OpInLoop &&
                Old.InHotLoop == OpInHotLoop &&
                sameOperation(*Old.Source, *Cmp, FoldConstICmp))
              return E;
          }
          return static_cast<unsigned>(Handlers.size());
        };
        unsigned H = FindMatch();
        if (H == Handlers.size()) {
          if (SuperinstructionHandlers - SuperDagHandlerCount >= MaxSuperHdl)
            continue;
          if (CheckInt && IntegrityCheckHandlers >= MaxIntegrityCheckHandlers) {
            CheckInt = false;
            H = FindMatch();
          }
          if (H == Handlers.size()) {
            Handler NewH{};
            NewH.K = Kind::SuperLoadBranch;
            NewH.Source = Cmp;
            NewH.Second = Br;
            NewH.Ty = CmpTy;
            NewH.Ty2 = Base0->getType();
            NewH.Forward = LoadIdx;
            NewH.LoadAlign = AlignVal;
            NewH.CubicICmp = CubicCmp;
            NewH.CheckIntegrity = CheckInt;
            NewH.InLoop = OpInLoop;
            NewH.InHotLoop = OpInHotLoop;
            Handlers.push_back(std::move(NewH));
            ++SuperinstructionHandlers;
            if (CheckInt)
              ++IntegrityCheckHandlers;
          }
        }
        LoadBranchSkipped.insert(Ld);
        LoadBranchSkipped.insert(Cmp);
        if (Gep0)
          LoadBranchSkipped.insert(Gep0);
        LoadBranchRoots.insert({Br, {H, Base0, Off0, Other, 0}});
        ++Superinstructions;
        FusedInstructionsSaved += 2u + (Gep0 ? 1u : 0u);
      }
    }
  }

  // Fuses hot memory/address patterns under `--vm-opaque-dispatch` prior to
  // pure-integer DAG selection:
  //   1) `SuperMemPostInc`: `Ld = load i32/i64, Ptr; Add = add Ld, Imm32;
  //      store Add, Ptr` (returning OldVal without Kogge-Stone A2B).
  //   2) `SuperLoad`/`SuperLoadImm`/`SuperStore`/`SuperStoreImm` with optional
  //      single-use `ZExt`/`SExt` index (`PreCast`) and load-output (`PostCast`)
  //      absorption, merging duplicate `!tbaa`-only handlers.
  //   3) `SuperGepCast`: single-use `ZExt`/`SExt` feeding a multi-use 2-op GEP.
  void selectSuperLoadStore() {
    if (!EnableOpaqueDispatch)
      return;
    const DataLayout &DL = F.getDataLayout();
    unsigned MaxSuper = MaxSuperinstructionsOpaque;
    unsigned MaxSuperHdl = MaxSuperinstructionHandlersOpaque;
    SmallVector<BasicBlock *, 32> OrderedBBs;
    for (BasicBlock &BB : F)
      if (!isMsvcNonEntry(BB))
        OrderedBBs.push_back(&BB);
    std::stable_sort(OrderedBBs.begin(), OrderedBBs.end(),
                     [&](const BasicBlock *A, const BasicBlock *B) {
                       return BlockLoopDepth.lookup(A) >
                              BlockLoopDepth.lookup(B);
                     });
    auto SafeVal = [&](Value *V) -> bool {
      if (!V || isa<BasicBlock>(V) || !safeType(V->getType()))
        return false;
      if (auto *Const = dyn_cast<Constant>(V)) {
        SmallPtrSet<const Constant *, 16> Seen;
        return safeConstant(Const, DL, Seen);
      }
      return isa<Argument, Instruction>(V);
    };
    auto IsClaimed = [&](const Instruction *I) -> bool {
      return DeadSkipped.contains(I) ||
             (AggInfo && (AggInfo->GlueSkipped.contains(I) ||
                          AggInfo->ArgExtractSet.contains(I) ||
                          AggInfo->I128ArgParts.count(I))) ||
             MaskedTableSkipped.contains(I) || MaskedTableRoots.count(I) ||
             LoadBranchSkipped.contains(I) ||
             LoadBranchRoots.count(I) || MemPostIncSkipped.contains(I) ||
             MemPostIncRoots.count(I) || FusionSkipped.contains(I) ||
             FusionAtSecond.count(I) || FusionSeconds.contains(I) ||
             FusionStarts.count(I);
    };
    auto NoMemBarrierBetween = [&](Instruction *First,
                                   Instruction *End) -> bool {
      for (Instruction *Cur = First->getNextNode(); Cur && Cur != End;
           Cur = Cur->getNextNode()) {
        if (Cur->mayWriteToMemory() || Cur->mayThrow() || isa<CallBase>(Cur))
          return false;
        if (auto *Ld = dyn_cast<LoadInst>(Cur))
          if (Ld->isVolatile() || Ld->isAtomic())
            return false;
      }
      return true;
    };

    // Pass A: SuperMemPostInc (`load i32/i64, Ptr; add Imm32; store Ptr`).
    if (EnableKeyedBytecode) {
      for (BasicBlock *BBPtr : OrderedBBs) {
        BasicBlock &BB = *BBPtr;
        if (Superinstructions - SuperDagCount >= MaxSuper)
          return;
        DenseMap<const Instruction *, unsigned> InstOrder;
        unsigned Pos = 0;
        for (const Instruction &I : BB)
          InstOrder[&I] = Pos++;
        for (Instruction &I : BB) {
          if (Superinstructions - SuperDagCount >= MaxSuper)
            return;
          auto *Ld = dyn_cast<LoadInst>(&I);
          if (!Ld || IsClaimed(Ld) || Ld->isVolatile() || Ld->isAtomic() ||
              Ld->getPointerAddressSpace() != 0 ||
              !(Ld->getType()->isIntegerTy(32) ||
                Ld->getType()->isIntegerTy(64)))
            continue;
          Value *Ptr = Ld->getPointerOperand();
          if (!SafeVal(Ptr))
            continue;
          BinaryOperator *Add = nullptr;
          int32_t Delta = 0;
          StoreInst *St = nullptr;
          for (User *U : Ld->users()) {
            auto *BO = dyn_cast<BinaryOperator>(U);
            if (!BO || BO->getParent() != &BB ||
                BO->getOpcode() != Instruction::Add || !BO->hasOneUse() ||
                IsClaimed(BO))
              continue;
            Value *Other = BO->getOperand(0) == Ld ? BO->getOperand(1)
                                                   : BO->getOperand(0);
            auto *CI = dyn_cast<ConstantInt>(Other);
            if (!CI || !CI->getValue().isSignedIntN(32))
              continue;
            auto *CandSt = dyn_cast<StoreInst>(*BO->user_begin());
            if (!CandSt || CandSt->getParent() != &BB ||
                CandSt->isVolatile() || CandSt->isAtomic() ||
                CandSt->getValueOperand() != BO ||
                CandSt->getPointerOperand() != Ptr || IsClaimed(CandSt))
              continue;
            if (!NoMemBarrierBetween(Ld, CandSt))
              continue;
            unsigned StPos = InstOrder.lookup(CandSt);
            bool UsersSafe = true;
            for (User *LU : Ld->users()) {
              if (LU == BO)
                continue;
              auto *LUI = dyn_cast<Instruction>(LU);
              if (!LUI || (LUI->getParent() == &BB && !isa<PHINode>(LUI) &&
                           InstOrder.lookup(LUI) <= StPos)) {
                UsersSafe = false;
                break;
              }
            }
            if (!UsersSafe)
              continue;
            Add = BO;
            Delta = static_cast<int32_t>(CI->getSExtValue());
            St = CandSt;
            break;
          }
          if (!Add || !St)
            continue;
          uint32_t AlignVal = static_cast<uint32_t>(
              std::min(Ld->getAlign(), St->getAlign()).value());
          unsigned H = static_cast<unsigned>(Handlers.size());
          for (unsigned E = 0; E != Handlers.size(); ++E) {
            const Handler &Old = Handlers[E];
            if (Old.K == Kind::SuperMemPostInc && Old.Ty == Ld->getType() &&
                Old.Ty2 == Ptr->getType() && Old.LoadAlign == AlignVal) {
              H = E;
              break;
            }
          }
          if (H == Handlers.size()) {
            if (SuperinstructionHandlers - SuperDagHandlerCount >= MaxSuperHdl)
              continue;
            Handler NewH{};
            NewH.K = Kind::SuperMemPostInc;
            NewH.Source = Ld;
            NewH.Second = St;
            NewH.Ty = Ld->getType();
            NewH.Ty2 = Ptr->getType();
            NewH.LoadAlign = AlignVal;
            Handlers.push_back(std::move(NewH));
            ++SuperinstructionHandlers;
          }
          MemPostIncSkipped.insert(Ld);
          MemPostIncSkipped.insert(Add);
          FusionNoReg.insert(Add);
          MemPostIncRoots.insert({St, {H, Ld, Ptr, Delta}});
          ++Superinstructions;
          FusedInstructionsSaved += 2u;
        }
      }
    }

    // Pass B: SuperLoad / SuperLoadImm / SuperStore / SuperStoreImm with
    // optional single-use index cast (PreCast) and load output cast (PostCast).
    for (BasicBlock *BBPtr : OrderedBBs) {
      BasicBlock &BB = *BBPtr;
      if (Superinstructions - SuperDagCount >= MaxSuper)
        return;
      for (Instruction &I : BB) {
        if (Superinstructions - SuperDagCount >= MaxSuper)
          return;
        auto *Gep = dyn_cast<GetElementPtrInst>(&I);
        if (!Gep || IsClaimed(Gep) || !Gep->hasOneUse() ||
            Gep->getNumOperands() > RecordWords - 2 || !safeType(Gep->getType()))
          continue;
        auto *Second = dyn_cast<Instruction>(*Gep->user_begin());
        if (!Second || Second->getParent() != &BB || IsClaimed(Second))
          continue;
        bool OpsSafe = true;
        for (unsigned O = 0; O != Gep->getNumOperands(); ++O) {
          if (!fixedOperand(*Gep, O) &&
              !safeType(Gep->getOperand(O)->getType())) {
            OpsSafe = false;
            break;
          }
        }
        if (!OpsSafe)
          continue;
        bool IsImmOffset = false;
        if (EnableKeyedBytecode && Gep->getNumOperands() == 2 &&
            !fixedOperand(*Gep, 1)) {
          if (const auto *CI = dyn_cast<ConstantInt>(Gep->getOperand(1))) {
            if (CI->getType()->isIntegerTy() && safeType(CI->getType()) &&
                CI->getValue().isSignedIntN(32))
              IsImmOffset = true;
          }
        }
        Instruction *PreCast = nullptr;
        Instruction *PreBinOp = nullptr;
        if (!IsImmOffset && Gep->getNumOperands() == 2 &&
            !fixedOperand(*Gep, 1)) {
          if (auto *Cast = dyn_cast<Instruction>(Gep->getOperand(1))) {
            if ((isa<ZExtInst>(Cast) || isa<SExtInst>(Cast)) &&
                Cast->getParent() == &BB && Cast->hasOneUse() &&
                !IsClaimed(Cast) &&
                Cast->getOperand(0)->getType()->isIntegerTy() &&
                safeType(Cast->getOperand(0)->getType()) &&
                SafeVal(Cast->getOperand(0)))
              PreCast = Cast;
          }
        }
        Instruction *PostCast = nullptr;
        Kind K;
        if (auto *Ld = dyn_cast<LoadInst>(Second)) {
          if (Ld->getPointerOperand() != Gep ||
              !safeType(Ld->getType(), EnableOpaqueDispatch))
            continue;
          if (!IsImmOffset && Gep->getNumOperands() == 2 &&
              !fixedOperand(*Gep, 1)) {
            Value *IdxBase =
                PreCast ? PreCast->getOperand(0) : Gep->getOperand(1);
            if (auto *BO = dyn_cast<BinaryOperator>(IdxBase)) {
              if ((BO->getOpcode() == Instruction::And ||
                   BO->getOpcode() == Instruction::Add) &&
                  BO->getParent() == &BB && BO->hasOneUse() &&
                  !IsClaimed(BO) && BO->getType()->isIntegerTy() &&
                  safeType(BO->getType()) &&
                  BO->getOperand(0)->getType()->isIntegerTy() &&
                  BO->getOperand(1)->getType()->isIntegerTy() &&
                  SafeVal(BO->getOperand(0)) && SafeVal(BO->getOperand(1)))
                PreBinOp = BO;
            }
          }
          if (Ld->hasOneUse()) {
            if (auto *PC = dyn_cast<Instruction>(*Ld->user_begin())) {
              if ((isa<ZExtInst>(PC) || isa<SExtInst>(PC)) &&
                  PC->getParent() == &BB && !IsClaimed(PC) &&
                  safeType(PC->getType()))
                PostCast = PC;
            }
          }
          K = IsImmOffset ? Kind::SuperLoadImm : Kind::SuperLoad;
        } else if (auto *St = dyn_cast<StoreInst>(Second)) {
          if (St->getPointerOperand() != Gep || St->getValueOperand() == Gep ||
              !safeType(St->getValueOperand()->getType(), EnableOpaqueDispatch))
            continue;
          K = IsImmOffset ? Kind::SuperStoreImm : Kind::SuperStore;
        } else {
          continue;
        }
        unsigned H = static_cast<unsigned>(Handlers.size());
        for (unsigned E = 0; E != Handlers.size(); ++E) {
          const Handler &Old = Handlers[E];
          if (Old.K == K && sameMemInstForSuper(*Old.Source, *Gep) &&
              sameMemInstForSuper(*Old.Second, *Second) &&
              (Old.PreBinOp == nullptr) == (PreBinOp == nullptr) &&
              (!PreBinOp ||
               (Old.PreBinOp->getOpcode() == PreBinOp->getOpcode() &&
                Old.PreBinOp->getType() == PreBinOp->getType())) &&
              (Old.PreCast == nullptr) == (PreCast == nullptr) &&
              (!PreCast ||
               (Old.PreCast->getOpcode() == PreCast->getOpcode() &&
                Old.PreCast->getOperand(0)->getType() ==
                    PreCast->getOperand(0)->getType() &&
                Old.PreCast->getType() == PreCast->getType())) &&
              (Old.PostCast == nullptr) == (PostCast == nullptr) &&
              (!PostCast ||
               (Old.PostCast->getOpcode() == PostCast->getOpcode() &&
                Old.PostCast->getOperand(0)->getType() ==
                    PostCast->getOperand(0)->getType() &&
                Old.PostCast->getType() == PostCast->getType()))) {
            H = E;
            break;
          }
        }
        if (H == Handlers.size()) {
          if (SuperinstructionHandlers - SuperDagHandlerCount >= MaxSuperHdl)
            continue;
          Handler NewH{};
          NewH.K = K;
          NewH.Source = Gep;
          NewH.Second = Second;
          NewH.PreBinOp = PreBinOp;
          NewH.PreCast = PreCast;
          NewH.PostCast = PostCast;
          Handlers.push_back(std::move(NewH));
          ++SuperinstructionHandlers;
        }
        FusionSkipped.insert(Gep);
        FusionNoReg.insert(Gep);
        if (PreBinOp) {
          FusionSkipped.insert(PreBinOp);
          FusionNoReg.insert(PreBinOp);
        }
        if (PreCast) {
          FusionSkipped.insert(PreCast);
          FusionNoReg.insert(PreCast);
        }
        if (PostCast) {
          FusionSkipped.insert(PostCast);
          FusionNoReg.insert(Second);
        }
        FusionAtSecond.insert({Second, {H, Gep, PreBinOp, PreCast, PostCast}});
        ++Superinstructions;
        FusedInstructionsSaved += 1u + (PreBinOp ? 1u : 0u) +
                                  (PreCast ? 1u : 0u) + (PostCast ? 1u : 0u);
      }
    }

    // Pass C: SuperGepCast (`ZExt`/`SExt` -> multi-use 2-op GEP).
    for (BasicBlock *BBPtr : OrderedBBs) {
      BasicBlock &BB = *BBPtr;
      if (Superinstructions - SuperDagCount >= MaxSuper)
        return;
      for (Instruction &I : BB) {
        if (Superinstructions - SuperDagCount >= MaxSuper)
          return;
        if ((!isa<ZExtInst>(&I) && !isa<SExtInst>(&I)) || IsClaimed(&I) ||
            !I.hasOneUse() || !I.getOperand(0)->getType()->isIntegerTy() ||
            !safeType(I.getOperand(0)->getType()) || !SafeVal(I.getOperand(0)))
          continue;
        auto *Gep = dyn_cast<GetElementPtrInst>(*I.user_begin());
        if (!Gep || Gep->getParent() != &BB || IsClaimed(Gep) ||
            Gep->getNumOperands() != 2 || fixedOperand(*Gep, 1) ||
            Gep->getOperand(1) != &I || !safeType(Gep->getType()) ||
            !safeType(Gep->getOperand(0)->getType()) ||
            !SafeVal(Gep->getOperand(0)))
          continue;
        unsigned H = static_cast<unsigned>(Handlers.size());
        for (unsigned E = 0; E != Handlers.size(); ++E) {
          const Handler &Old = Handlers[E];
          if (Old.K == Kind::SuperGepCast &&
              sameMemInstForSuper(*Old.Source, I) &&
              sameMemInstForSuper(*Old.Second, *Gep)) {
            H = E;
            break;
          }
        }
        if (H == Handlers.size()) {
          if (SuperinstructionHandlers - SuperDagHandlerCount >= MaxSuperHdl)
            continue;
          Handler NewH{};
          NewH.K = Kind::SuperGepCast;
          NewH.Source = &I;
          NewH.Second = Gep;
          Handlers.push_back(std::move(NewH));
          ++SuperinstructionHandlers;
        }
        FusionSkipped.insert(&I);
        FusionNoReg.insert(&I);
        FusionAtSecond.insert({Gep, {H, &I, nullptr, nullptr, nullptr}});
        ++Superinstructions;
        ++FusedInstructionsSaved;
      }
    }
  }

  // Greedy single-block pure-integer DAG fusion (up to 3 outputs for SuperDag,
  // up to 2 side-outputs for SuperDagBranch, including internal diamond sharing
  // and adjacent loop/shared-input sibling merging) under `--vm-opaque-dispatch`.
  void selectSuperDags() {
    const DataLayout &DL = F.getDataLayout();
    SmallPtrSet<const Metadata *, 32> MetadataSeen;
    auto IsPriorityCluster =
        [&](const SmallVectorImpl<Instruction *> &Cluster,
            const Instruction *Root) -> bool {
      bool HasCmp = false;
      bool HasWidthCast = false;
      unsigned MinW = 128u;
      unsigned MaxW = 0u;
      for (const Instruction *Inst : Cluster) {
        if (auto *IT = dyn_cast<IntegerType>(Inst->getType())) {
          unsigned W = IT->getBitWidth();
          if (W >= 8u) {
            MinW = std::min(MinW, W);
            MaxW = std::max(MaxW, W);
          }
        }
        if (isa<TruncInst, ZExtInst, SExtInst>(Inst))
          HasWidthCast = true;
        if (const auto *Cmp = dyn_cast<ICmpInst>(Inst)) {
          HasCmp = true;
          ICmpInst::Predicate Pred = Cmp->getPredicate();
          if ((Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE) &&
              !isa<ConstantInt>(Cmp->getOperand(0)) &&
              !isa<ConstantInt>(Cmp->getOperand(1)))
            return true;
        }
      }
      if (HasWidthCast && MinW < MaxW)
        return true;
      // Tier 97A: Prioritize >= 4-external-input multi-op clusters (hitting
      // Syntia's >= 4-input arity cliff) alongside mixed-width and branch DAGs.
      SmallPtrSet<const Instruction *, 24> CSet(Cluster.begin(), Cluster.end());
      SmallPtrSet<const Value *, 24> ExtVals;
      for (const Instruction *Inst : Cluster) {
        for (unsigned O = 0; O != Inst->getNumOperands(); ++O) {
          if (fixedOperand(*Inst, O) || fixedDagShiftOperand(*Inst, O) ||
              foldedConstICmpOperand(*Inst, O, FoldConstICmp))
            continue;
          Value *V = Inst->getOperand(O);
          if (auto *VI = dyn_cast<Instruction>(V); VI && CSet.contains(VI))
            continue;
          if (!isa<ConstantInt>(V))
            ExtVals.insert(V);
        }
      }
      if (ExtVals.size() >= 4u && Cluster.size() >= 3u)
        return true;
      if (HasCmp) {
        for (const User *Usr : Root->users())
          if (isa<ReturnInst, CondBrInst>(Usr))
            return true;
      }
      return false;
    };
    SmallVector<BasicBlock *, 32> OrderedBBs;
    for (BasicBlock &BB : F)
      if (!isMsvcNonEntry(BB))
        OrderedBBs.push_back(&BB);
    std::stable_sort(OrderedBBs.begin(), OrderedBBs.end(),
                     [&](const BasicBlock *A, const BasicBlock *B) {
                       return BlockLoopDepth.lookup(A) >
                              BlockLoopDepth.lookup(B);
                     });
    auto ScanBlocks = [&](bool PriorityOnly) {
    for (BasicBlock *BBPtr : OrderedBBs) {
      BasicBlock &BB = *BBPtr;
      if (SuperDagCount >= MaxSuperDags)
        return;
      DenseMap<const Instruction *, unsigned> InstOrder;
      unsigned Pos = 0;
      for (const Instruction &I : BB)
        InstOrder[&I] = Pos++;
      const bool InLoopBB = LoopBlocks.contains(&BB);
      const bool InHotLoopBB = HotLoopBlocks.contains(&BB);
      for (auto It = BB.rbegin(); It != BB.rend(); ++It) {
        if (SuperDagCount >= MaxSuperDags)
          return;
        Instruction *Root = &*It;
        if (DeadSkipped.contains(Root) || DagSkipped.contains(Root) ||
            DagRoots.count(Root) || LoadBranchSkipped.contains(Root) ||
            LoadBranchRoots.count(Root) || FusionSkipped.contains(Root) ||
            FusionAtSecond.count(Root) || MemPostIncSkipped.contains(Root) ||
            MemPostIncRoots.count(Root) ||
            !isSuperDagNode(*Root, DL, MetadataSeen))
          continue;
        CondBrInst *BrUser = nullptr;
        ReturnInst *RetUser = nullptr;
        if (Root->hasOneUse()) {
          if (Root->getType()->isIntegerTy(1)) {
            if (auto *Br = dyn_cast<CondBrInst>(*Root->user_begin());
                Br && Br->getParent() == &BB && Br->getCondition() == Root &&
                !DagBranchRoots.count(Br) && !LoadBranchRoots.count(Br) &&
                superBranchMetadata(*Br, EnableOpaqueDispatch))
              BrUser = Br;
          }
          if (!BrUser) {
            if (auto *Ret = dyn_cast<ReturnInst>(*Root->user_begin());
                Ret && Ret->getParent() == &BB &&
                Ret->getReturnValue() == Root && !DagRetRoots.count(Ret) &&
                !Ret->hasMetadataOtherThanDebugLoc())
              RetUser = Ret;
          }
        }
        const Instruction *Anchor =
            BrUser ? static_cast<const Instruction *>(BrUser)
                   : (RetUser ? static_cast<const Instruction *>(RetUser)
                              : Root);
        const unsigned AnchorPos = InstOrder.lookup(Anchor);
        const unsigned MaxOutputs =
            RetUser ? 0u : (BrUser ? (InLoopBB ? 3u : 2u) : 3u);
        const unsigned MaxWordsAvail =
            BrUser ? (RecordWords - 3u) : (RecordWords - 1u);
        const unsigned BaseMaxOps =
            BrUser ? (MaxSuperDagOps - 1u) : MaxSuperDagOps;
        const unsigned MaxClusterOps =
            (PriorityOnly || InLoopBB || LoopBlocks.empty())
                ? BaseMaxOps
                : std::min(BaseMaxOps, 10u);

        SmallVector<Instruction *, MaxSuperDagOps> Cluster{Root};
        SmallPtrSet<const Instruction *, 24> ClusterSet{Root};
        auto ExternalInputCountWith = [&](const Instruction *Cand) -> unsigned {
          SmallPtrSet<const Value *, 24> Ext;
          auto Visit = [&](const Instruction *Inst) {
            for (unsigned O = 0; O != Inst->getNumOperands(); ++O) {
              if (fixedOperand(*Inst, O) || fixedDagShiftOperand(*Inst, O) ||
                  foldedConstICmpOperand(*Inst, O, FoldConstICmp))
                continue;
              const Value *V = Inst->getOperand(O);
              if (V == Cand)
                continue;
              if (const auto *VI = dyn_cast<Instruction>(V);
                  VI && ClusterSet.contains(VI))
                continue;
              Ext.insert(V);
            }
          };
          for (const Instruction *Inst : Cluster)
            Visit(Inst);
          if (Cand)
            Visit(Cand);
          return static_cast<unsigned>(Ext.size());
        };
        auto AllOutsideUsesAfterAnchor = [&](const Instruction *U,
                                             bool &HasOutside) -> bool {
          HasOutside = false;
          for (const User *Usr : U->users()) {
            const auto *UI = dyn_cast<Instruction>(Usr);
            if (!UI) {
              HasOutside = true;
              return false;
            }
            if (ClusterSet.contains(UI) || (BrUser && UI == BrUser) ||
                (RetUser && UI == RetUser))
              continue;
            HasOutside = true;
            if (UI->getParent() == &BB && !isa<PHINode>(UI) &&
                InstOrder.lookup(UI) <= AnchorPos)
              return false;
          }
          return true;
        };
        auto CountOutputsWith = [&](const Instruction *Cand) -> unsigned {
          unsigned Outs = (BrUser || RetUser) ? 0u : 1u;
          auto CheckOut = [&](const Instruction *N) {
            if (N == Root)
              return;
            for (const User *Usr : N->users()) {
              const auto *UI = dyn_cast<Instruction>(Usr);
              if (!UI) {
                ++Outs;
                return;
              }
              if (ClusterSet.contains(UI) || UI == Cand ||
                  (BrUser && UI == BrUser) || (RetUser && UI == RetUser))
                continue;
              ++Outs;
              return;
            }
          };
          for (const Instruction *N : Cluster)
            CheckOut(N);
          if (Cand)
            CheckOut(Cand);
          return Outs;
        };
        auto GrowUpward = [&]() {
          bool Changed = true;
          while (Changed && Cluster.size() < MaxClusterOps) {
            Changed = false;
            for (size_t CI = 0; CI != Cluster.size() &&
                                Cluster.size() < MaxClusterOps;
                 ++CI) {
              Instruction *Cur = Cluster[CI];
              for (unsigned O = 0; O != Cur->getNumOperands() &&
                                   Cluster.size() < MaxClusterOps;
                   ++O) {
                if (fixedOperand(*Cur, O) || fixedDagShiftOperand(*Cur, O) ||
                    foldedConstICmpOperand(*Cur, O, FoldConstICmp))
                  continue;
                auto *U = dyn_cast<Instruction>(Cur->getOperand(O));
                if (!U || U->getParent() != &BB || ClusterSet.contains(U) ||
                    DeadSkipped.contains(U) || DagSkipped.contains(U) ||
                    DagRoots.count(U) || LoadBranchSkipped.contains(U) ||
                    FusionSkipped.contains(U) || FusionAtSecond.count(U) ||
                    MemPostIncSkipped.contains(U) || MemPostIncRoots.count(U) ||
                    !isSuperDagNode(*U, DL, MetadataSeen))
                  continue;
                bool HasOutside = false;
                if (!AllOutsideUsesAfterAnchor(U, HasOutside))
                  continue;
                unsigned NextOuts = CountOutputsWith(U);
                if (HasOutside && NextOuts > MaxOutputs)
                  continue;
                unsigned NextExt = ExternalInputCountWith(U);
                if (NextExt > MaxSuperDagInputs ||
                    NextOuts + NextExt > MaxWordsAvail)
                  continue;
                Cluster.push_back(U);
                ClusterSet.insert(U);
                Changed = true;
              }
            }
          }
        };
        GrowUpward();
        if (Cluster.size() < 2)
          continue;
        // Leave bare 2-op `icmp + select` for homomorphic `SuperSelect`.
        if (Cluster.size() == 2 && !BrUser && !RetUser &&
            isa<SelectInst>(Root) && isa<ICmpInst>(Cluster[1]))
          continue;
        if (PriorityOnly && !IsPriorityCluster(Cluster, Root))
          continue;
        std::sort(Cluster.begin(), Cluster.end(),
                  [&](const Instruction *A, const Instruction *B) {
                    return InstOrder.lookup(A) < InstOrder.lookup(B);
                  });
        SuperDagDesc Desc;
        SmallVector<Value *, 3> Outputs;
        SmallVector<Value *, MaxSuperDagInputs> ExtInputs;
        DenseMap<const Value *, int32_t> InternalIdx;
        DenseMap<const Value *, int32_t> ExtIdx;
        for (size_t I = 0; I != Cluster.size(); ++I) {
          Instruction *Inst = Cluster[I];
          DagOp Op;
          Op.Inst = Inst;
          for (unsigned O = 0; O != Inst->getNumOperands(); ++O) {
            if (fixedOperand(*Inst, O) || fixedDagShiftOperand(*Inst, O) ||
                foldedConstICmpOperand(*Inst, O, FoldConstICmp))
              continue;
            Value *V = Inst->getOperand(O);
            auto IntIt = InternalIdx.find(V);
            if (IntIt != InternalIdx.end()) {
              Op.OperandRef.push_back(-(1 + IntIt->second));
            } else {
              auto ExtIt = ExtIdx.find(V);
              int32_t Slot = 0;
              if (ExtIt != ExtIdx.end()) {
                Slot = ExtIt->second;
              } else {
                Slot = static_cast<int32_t>(ExtInputs.size());
                ExtIdx.insert({V, Slot});
                ExtInputs.push_back(V);
                Desc.InputTypes.push_back(V->getType());
              }
              Op.OperandRef.push_back(Slot);
            }
          }
          Desc.Ops.push_back(std::move(Op));
          InternalIdx.insert({Inst, static_cast<int32_t>(I)});
          bool IsOut = (!BrUser && !RetUser && Inst == Root);
          if (!IsOut && !((BrUser || RetUser) && Inst == Root)) {
            for (const User *Usr : Inst->users()) {
              const auto *UI = dyn_cast<Instruction>(Usr);
              if (!UI || (!ClusterSet.contains(UI) &&
                          !(BrUser && UI == BrUser) &&
                          !(RetUser && UI == RetUser))) {
                IsOut = true;
                break;
              }
            }
          }
          if (IsOut) {
            Desc.OutputOpIdxs.push_back(static_cast<uint32_t>(I));
            Desc.OutputTypes.push_back(Inst->getType());
            Outputs.push_back(Inst);
          }
        }
        if (ExtInputs.size() > MaxSuperDagInputs ||
            Outputs.size() > MaxOutputs ||
            (!BrUser && !RetUser && Outputs.empty()) ||
            Outputs.size() + ExtInputs.size() > MaxWordsAvail)
          continue;
        Kind DagKind = BrUser ? Kind::SuperDagBranch
                              : (RetUser ? Kind::SuperDagRet : Kind::SuperDag);
        SmallVector<size_t, 8> DivCandidates;
        bool DagHasIntegrity = false;
        for (size_t I = 0; I != Desc.Ops.size(); ++I) {
          Instruction *Inst = Desc.Ops[I].Inst;
          if (EnableHandlerDiversify &&
              isDiversifiableBinary(*Inst, Defined, /*AllowFreeze=*/true))
            DivCandidates.push_back(I);
          if (EnableHandlerNonlinear &&
              isCubicEqICmp(*Inst, Defined, /*AllowFreeze=*/true))
            Desc.Ops[I].CubicICmp = true;
          if (shouldCheckEqIntegrity(*Inst)) {
            Desc.Ops[I].CheckIntegrity = true;
            DagHasIntegrity = true;
          }
          if (EnableOpaqueDispatch && isa<ICmpInst>(Inst) &&
              LoopBlocks.contains(Inst->getParent()))
            Desc.Ops[I].InLoop = true;
        }
        // Tier 93: Mixed-width SuperDag dual-width MBA diversification (breaks
        // GAMBA's mixed-width simplification cliff in TraceLift). If a DAG
        // contains width transitions (`trunc`/`zext`/`sext`) and diversifiable
        // binary ops at distinct widths, diversify one narrow + one wide op.
        bool DagHasWidthCast = false;
        for (const DagOp &Op : Desc.Ops)
          if (isa<TruncInst, ZExtInst, SExtInst>(Op.Inst))
            DagHasWidthCast = true;
        SmallVector<size_t, 2> ChosenDiv;
        if (!DivCandidates.empty()) {
          size_t LastIdx = DivCandidates.back();
          ChosenDiv.push_back(LastIdx);
          if (EnableThreadedDispatch && DagHasWidthCast &&
              DivCandidates.size() >= 2) {
            unsigned LastW = cast<IntegerType>(Desc.Ops[LastIdx].Inst->getType())
                                 ->getBitWidth();
            for (size_t CandIdx : DivCandidates) {
              unsigned CW =
                  cast<IntegerType>(Desc.Ops[CandIdx].Inst->getType())
                      ->getBitWidth();
              if (CW != LastW) {
                ChosenDiv.push_back(CandIdx);
                break;
              }
            }
          }
        }
        for (size_t Idx : ChosenDiv)
          Desc.Ops[Idx].Diversify = true;

        auto FindMatchingHandlers = [&]() -> SmallVector<unsigned, 2> {
          SmallVector<unsigned, 2> Matches;
          for (unsigned HI = 0; HI != Handlers.size(); ++HI) {
            if (Handlers[HI].K == DagKind && Handlers[HI].InLoop == InLoopBB &&
                Handlers[HI].InHotLoop == InHotLoopBB &&
                sameSuperDag(Handlers[HI].Dag, Desc, FoldConstICmp))
              Matches.push_back(HI);
          }
          return Matches;
        };
        SmallVector<unsigned, 2> Matches = FindMatchingHandlers();
        unsigned H = Matches.empty() ? static_cast<unsigned>(Handlers.size())
                                     : Matches[0];
        // Tier 93: Bounded one-to-many polymorphic SuperDag handler splitting
        // (up to 2 distinct algebraic variants per repeated shape under
        // --vm-threaded-dispatch while staying inside the <=22 inline-VReg cap).
        if (Matches.size() == 1 && EnableThreadedDispatch &&
            EnableHandlerDiversify && !ChosenDiv.empty() &&
            Handlers.size() < 22 && SuperDagHandlerCount < MaxSuperDagHandlers &&
            DiversifiedOps + ChosenDiv.size() <= maxDiversifiedOps() &&
            (!DagHasIntegrity ||
             IntegrityCheckHandlers < MaxIntegrityCheckHandlers)) {
          Handler NewH{};
          NewH.K = DagKind;
          NewH.Source = Root;
          NewH.Ty = Root->getType();
          NewH.DiversifyFirst = true;
          NewH.Variant = 1;
          NewH.PrimaryHandler = Matches[0];
          NewH.CheckIntegrity = DagHasIntegrity;
          NewH.InLoop = InLoopBB;
          NewH.InHotLoop = InHotLoopBB;
          NewH.Dag = std::move(Desc);
          H = static_cast<unsigned>(Handlers.size());
          Handlers.push_back(std::move(NewH));
          ++SuperDagHandlerCount;
          ++SuperinstructionHandlers;
          if (DagHasIntegrity)
            ++IntegrityCheckHandlers;
          DiversifiedOps += static_cast<unsigned>(ChosenDiv.size());
          ++DiversifiedHandlers;
          ++DiversifiedVariants;
        } else if (Matches.size() >= 2) {
          unsigned &Cursor = VariantCursor[Matches[0]];
          H = Matches[Cursor % Matches.size()];
          ++Cursor;
        } else if (H == Handlers.size()) {
          if (SuperDagHandlerCount >= MaxSuperDagHandlers)
            continue;
          if (DagHasIntegrity &&
              IntegrityCheckHandlers >= MaxIntegrityCheckHandlers) {
            for (DagOp &Op : Desc.Ops)
              Op.CheckIntegrity = false;
            DagHasIntegrity = false;
            Matches = FindMatchingHandlers();
            H = Matches.empty() ? static_cast<unsigned>(Handlers.size())
                                : Matches[0];
          }
          unsigned OpsNeeded = static_cast<unsigned>(ChosenDiv.size());
          if (H == Handlers.size() && OpsNeeded > 0 &&
              DiversifiedOps + OpsNeeded > maxDiversifiedOps()) {
            unsigned Allow = DiversifiedOps < maxDiversifiedOps()
                                 ? (maxDiversifiedOps() - DiversifiedOps)
                                 : 0;
            for (size_t K = Allow; K < ChosenDiv.size(); ++K)
              Desc.Ops[ChosenDiv[K]].Diversify = false;
            OpsNeeded = Allow < OpsNeeded ? Allow : OpsNeeded;
            Matches = FindMatchingHandlers();
            H = Matches.empty() ? static_cast<unsigned>(Handlers.size())
                                : Matches[0];
          }
          if (H == Handlers.size()) {
            Handler NewH{};
            NewH.K = DagKind;
            NewH.Source = Root;
            NewH.Ty = Root->getType();
            NewH.DiversifyFirst = OpsNeeded > 0;
            NewH.CheckIntegrity = DagHasIntegrity;
            NewH.InLoop = InLoopBB;
            NewH.InHotLoop = InHotLoopBB;
            NewH.Dag = std::move(Desc);
            Handlers.push_back(std::move(NewH));
            ++SuperDagHandlerCount;
            ++SuperinstructionHandlers;
            if (DagHasIntegrity)
              ++IntegrityCheckHandlers;
            if (OpsNeeded > 0) {
              DiversifiedOps += OpsNeeded;
              ++DiversifiedHandlers;
            }
          }
        }
        if (BrUser) {
          for (size_t I = 0; I != Cluster.size(); ++I)
            DagSkipped.insert(Cluster[I]);
          DagBranchRoots.insert(
              {BrUser, {H, std::move(Outputs), std::move(ExtInputs)}});
          ++SuperDagCount;
          ++Superinstructions;
          FusedInstructionsSaved += Cluster.size();
        } else if (RetUser) {
          for (size_t I = 0; I != Cluster.size(); ++I)
            DagSkipped.insert(Cluster[I]);
          DagRetRoots.insert(
              {RetUser, {H, {}, std::move(ExtInputs)}});
          ++SuperDagCount;
          ++Superinstructions;
          FusedInstructionsSaved += Cluster.size();
        } else {
          for (size_t I = 0; I + 1 < Cluster.size(); ++I)
            DagSkipped.insert(Cluster[I]);
          DagRoots.insert(
              {Root, {H, std::move(Outputs), std::move(ExtInputs)}});
          ++SuperDagCount;
          ++Superinstructions;
          FusedInstructionsSaved += (Cluster.size() - 1);
        }
      }
    }
    };
    ScanBlocks(/*PriorityOnly=*/true);
    ScanBlocks(/*PriorityOnly=*/false);
  }

  void selectSuperinstructions() {
    unsigned MaxSuper = EnableOpaqueDispatch ? MaxSuperinstructionsOpaque
                                             : MaxSuperinstructions;
    unsigned MaxSuperHdl = EnableOpaqueDispatch
                               ? MaxSuperinstructionHandlersOpaque
                               : MaxSuperinstructionHandlers;
    SmallVector<BasicBlock *, 32> OrderedBBs;
    for (BasicBlock &BB : F)
      if (!isMsvcNonEntry(BB))
        OrderedBBs.push_back(&BB);
    if (EnableOpaqueDispatch) {
      std::stable_sort(OrderedBBs.begin(), OrderedBBs.end(),
                       [&](const BasicBlock *A, const BasicBlock *B) {
                         return BlockLoopDepth.lookup(A) >
                                BlockLoopDepth.lookup(B);
                       });
    }
    auto IsClaimed = [&](const Instruction *Inst) -> bool {
      return !Inst || DeadSkipped.contains(Inst) ||
             (AggInfo && (AggInfo->GlueSkipped.contains(Inst) ||
                          AggInfo->ArgExtractSet.contains(Inst) ||
                          AggInfo->I128ArgParts.count(Inst))) ||
             FusionStarts.count(const_cast<Instruction *>(Inst)) ||
             FusionSeconds.contains(const_cast<Instruction *>(Inst)) ||
             FusionSkipped.contains(Inst) ||
             FusionAtSecond.count(const_cast<Instruction *>(Inst)) ||
             DagSkipped.contains(Inst) || DagRoots.count(Inst) ||
             DagBranchRoots.count(Inst) || DagRetRoots.count(Inst) ||
             LoadBranchSkipped.contains(Inst) || LoadBranchRoots.count(Inst) ||
             MemPostIncSkipped.contains(Inst) || MemPostIncRoots.count(Inst);
    };
    for (BasicBlock *BBPtr : OrderedBBs) {
      BasicBlock &BB = *BBPtr;
      for (Instruction &I : BB) {
        if (Superinstructions - SuperDagCount >= MaxSuper)
          return;
        if (IsClaimed(&I) || !I.hasOneUse())
          continue;
        Instruction *Second = nullptr;
        bool EmitAtSecond = false;
        Kind K;
        unsigned Forward = 0;
        if (superBinary(I)) {
          Second = I.getNextNode();
          if (IsClaimed(Second) || !superBinary(*Second) ||
              I.getType() != Second->getType())
            continue;
          if (Second->getOperand(0) == &I)
            Forward = 0;
          else if (Second->getOperand(1) == &I)
            Forward = 1;
          else
            continue;
          K = Kind::SuperBinary;
        } else if (auto *Cmp = dyn_cast<ICmpInst>(&I)) {
          if (!Cmp->getOperand(0)->getType()->isIntegerTy() ||
              !safeType(Cmp->getOperand(0)->getType()))
            continue;
          Second = EnableOpaqueDispatch ? dyn_cast<Instruction>(*I.user_begin())
                                        : I.getNextNode();
          if (!Second || Second->getParent() != &BB || IsClaimed(Second))
            continue;
          if (auto *Branch = dyn_cast<CondBrInst>(Second)) {
            if (Branch->getCondition() != Cmp ||
                !superBranchMetadata(*Branch, EnableOpaqueDispatch))
              continue;
            K = Kind::SuperBranch;
            EmitAtSecond = EnableOpaqueDispatch;
          } else if (auto *Sel = dyn_cast<SelectInst>(Second)) {
            if (Sel->getCondition() != Cmp ||
                !safeType(Sel->getType(), EnableOpaqueDispatch) ||
                Sel->getTrueValue()->getType() != Sel->getType() ||
                Sel->getFalseValue()->getType() != Sel->getType())
              continue;
            K = Kind::SuperSelect;
            EmitAtSecond = EnableOpaqueDispatch;
          } else {
            continue;
          }
        } else {
          continue;
        }
        bool DivFirst = false;
        bool DivSecond = false;
        bool CubicCmp = false;
        bool CheckInt = false;
        bool OpInLoop = false;
        bool OpInHotLoop = false;
        if (EnableHandlerDiversify && K == Kind::SuperBinary) {
          DivFirst = isDiversifiableBinary(I, Defined, EnableOpaqueDispatch);
          DivSecond =
              isDiversifiableBinary(*Second, Defined, EnableOpaqueDispatch);
        } else if (K == Kind::SuperBranch || K == Kind::SuperSelect) {
          if (EnableHandlerNonlinear)
            CubicCmp = isCubicEqICmp(I, Defined, EnableOpaqueDispatch);
          CheckInt = shouldCheckEqIntegrity(I);
          OpInLoop = EnableOpaqueDispatch && LoopBlocks.contains(I.getParent());
          OpInHotLoop =
              EnableOpaqueDispatch && HotLoopBlocks.contains(I.getParent());
        }
        auto FindSuperMatches = [&]() -> SmallVector<unsigned, 2> {
          SmallVector<unsigned, 2> Matches;
          for (unsigned E = 0; E != Handlers.size(); ++E) {
            const Handler &Old = Handlers[E];
            if (Old.K == K && Old.Forward == Forward &&
                Old.DiversifyFirst == DivFirst &&
                Old.DiversifySecond == DivSecond &&
                Old.CubicICmp == CubicCmp &&
                Old.CheckIntegrity == CheckInt && Old.InLoop == OpInLoop &&
                Old.InHotLoop == OpInHotLoop &&
                sameOperation(*Old.Source, I, FoldConstICmp) &&
                ((K == Kind::SuperBranch && EnableOpaqueDispatch) ||
                 sameOperation(*Old.Second, *Second, FoldConstICmp)))
              Matches.push_back(E);
          }
          return Matches;
        };
        auto FindSuperMatch = [&]() -> unsigned {
          auto M = FindSuperMatches();
          return M.empty() ? static_cast<unsigned>(Handlers.size()) : M[0];
        };
        SmallVector<unsigned, 2> SuperMatches = FindSuperMatches();
        unsigned H = SuperMatches.empty()
                         ? static_cast<unsigned>(Handlers.size())
                         : SuperMatches[0];
        unsigned SuperOpsNeeded = unsigned(DivFirst) + unsigned(DivSecond);
        if (K == Kind::SuperBinary && SuperMatches.size() == 1 &&
            EnableThreadedDispatch && EnableHandlerDiversify &&
            SuperOpsNeeded > 0 && Handlers.size() < 22 &&
            SuperinstructionHandlers - SuperDagHandlerCount < MaxSuperHdl &&
            DiversifiedOps + SuperOpsNeeded <= maxDiversifiedOps()) {
          Handler NewH{};
          NewH.K = K;
          NewH.Source = &I;
          NewH.Second = Second;
          NewH.Forward = Forward;
          NewH.DiversifyFirst = DivFirst;
          NewH.DiversifySecond = DivSecond;
          NewH.Variant = 1;
          NewH.PrimaryHandler = SuperMatches[0];
          NewH.CubicICmp = CubicCmp;
          NewH.CheckIntegrity = CheckInt;
          NewH.InLoop = OpInLoop;
          NewH.InHotLoop = OpInHotLoop;
          H = static_cast<unsigned>(Handlers.size());
          Handlers.push_back(std::move(NewH));
          ++SuperinstructionHandlers;
          DiversifiedOps += SuperOpsNeeded;
          ++DiversifiedHandlers;
          ++DiversifiedVariants;
        } else if (SuperMatches.size() >= 2) {
          unsigned &Cursor = VariantCursor[SuperMatches[0]];
          H = SuperMatches[Cursor % SuperMatches.size()];
          ++Cursor;
        } else if (H == Handlers.size()) {
          if (SuperinstructionHandlers - SuperDagHandlerCount >= MaxSuperHdl)
            continue;
          if (CheckInt && IntegrityCheckHandlers >= MaxIntegrityCheckHandlers) {
            CheckInt = false;
            H = FindSuperMatch();
          }
          unsigned OpsNeeded = unsigned(DivFirst) + unsigned(DivSecond);
          if (H == Handlers.size() && OpsNeeded > 0 &&
              DiversifiedOps + OpsNeeded > maxDiversifiedOps()) {
            if (DivFirst && DivSecond &&
                DiversifiedOps + 1 <= maxDiversifiedOps()) {
              DivSecond = false;
              OpsNeeded = 1;
            } else {
              DivFirst = false;
              DivSecond = false;
              OpsNeeded = 0;
            }
            H = FindSuperMatch();
          }
          if (H == Handlers.size()) {
            Handler NewH{};
            NewH.K = K;
            NewH.Source = &I;
            NewH.Second = Second;
            NewH.Forward = Forward;
            NewH.DiversifyFirst = DivFirst;
            NewH.DiversifySecond = DivSecond;
            NewH.CubicICmp = CubicCmp;
            NewH.CheckIntegrity = CheckInt;
            NewH.InLoop = OpInLoop;
            NewH.InHotLoop = OpInHotLoop;
            Handlers.push_back(std::move(NewH));
            ++SuperinstructionHandlers;
            if (CheckInt)
              ++IntegrityCheckHandlers;
            if (OpsNeeded > 0) {
              DiversifiedOps += OpsNeeded;
              ++DiversifiedHandlers;
            }
          }
        }
        if (EmitAtSecond) {
          FusionSkipped.insert(&I);
          FusionNoReg.insert(&I);
          FusionAtSecond.insert({Second, {H, &I, nullptr, nullptr, nullptr}});
        } else {
          FusionStarts.insert({&I, H});
          FusionSeconds.insert(Second);
        }
        ++Superinstructions;
        ++FusedInstructionsSaved;
      }
    }
  }
  Reason prepare() {
    const DataLayout &DL = F.getDataLayout();
    const bool AllowFP = EnableOpaqueDispatch;
    SmallPtrSet<const Metadata *, 32> MetadataSeen;
    for (Argument &A : F.args()) {
      if (safeType(A.getType(), AllowFP)) {
        reg(&A);
        if (Failure != Success)
          return Failure;
      } else if (!(EnableOpaqueDispatch &&
                   (safeFlatAggregateType(A.getType(), AllowFP) ||
                    A.getType()->isIntegerTy(128)))) {
        return UnsupportedType;
      }
    }
    if (!F.getReturnType()->isVoidTy() &&
        !safeType(F.getReturnType(), AllowFP) &&
        !(EnableOpaqueDispatch &&
          (safeFlatAggregateType(F.getReturnType(), AllowFP) ||
           F.getReturnType()->isIntegerTy(128))))
      return UnsupportedType;

    // Allocate all definitions first, so backedges and forward references have
    // slots without depending on hash-table iteration or traversal order.
    for (BasicBlock &BB : F) {
      if (BB.hasAddressTaken())
        return UnsafeFunction;
      if (isMsvcNonEntry(BB)) {
        // Allocate VM registers for any safe-type catchpad region local defs
        // used directly by entry-color blocks after catchret, and validate
        // constant PHI incoming values on every catchret edge.
        if (auto It = MsvcLayout.CatchRegionBlocks.find(&BB);
            It != MsvcLayout.CatchRegionBlocks.end()) {
          SmallPtrSet<const BasicBlock *, 16> RegionSet(It->second.begin(),
                                                        It->second.end());
          for (const BasicBlock *RB : It->second) {
            BasicBlock *MutRB = const_cast<BasicBlock *>(RB);
            for (Instruction &CI : *MutRB) {
              if (isa<CatchPadInst>(&CI) || CI.isTerminator())
                continue;
              bool EscapesDirect = false;
              for (User *Usr : CI.users()) {
                if (auto *UI = dyn_cast<Instruction>(Usr)) {
                  if (RegionSet.contains(UI->getParent()))
                    continue;
                  bool OnlyDestPhi = false;
                  if (auto *PN = dyn_cast<PHINode>(UI)) {
                    OnlyDestPhi = true;
                    for (unsigned K = 0; K != PN->getNumIncomingValues(); ++K) {
                      if (PN->getIncomingValue(K) == &CI &&
                          !RegionSet.contains(PN->getIncomingBlock(K))) {
                        OnlyDestPhi = false;
                        break;
                      }
                    }
                  }
                  if (!OnlyDestPhi) {
                    EscapesDirect = true;
                    break;
                  }
                }
              }
              if (EscapesDirect) {
                if (!safeType(CI.getType(), AllowFP))
                  return UnsupportedType;
                reg(&CI);
                if (Failure != Success)
                  return Failure;
              }
            }
            if (auto *CR = dyn_cast<CatchReturnInst>(MutRB->getTerminator())) {
              BasicBlock *DestBB = CR->getSuccessor();
              for (PHINode &PN : DestBB->phis()) {
                Value *InV = PN.getIncomingValueForBlock(MutRB);
                if (auto *KC = dyn_cast<Constant>(InV);
                    KC && !isa<PoisonValue, UndefValue>(KC)) {
                  SmallPtrSet<const Constant *, 16> Seen;
                  if (!safeConstant(KC, DL, Seen, AllowFP))
                    return UnsupportedInstruction;
                }
              }
            }
          }
        }
        continue;
      }
      if (BB.isEHPad()) {
        if (Mode != EhMode::Itanium ||
            !isa<LandingPadInst>(&*BB.getFirstNonPHIIt()))
          return UnsafeFunction;
      }
      if (!BB.getTerminator() ||
          !(isa<UncondBrInst, CondBrInst, SwitchInst, ReturnInst,
                UnreachableInst>(BB.getTerminator()) ||
            (EnableOpaqueDispatch &&
             isa<InvokeInst, ResumeInst>(BB.getTerminator()))))
        return UnsupportedInstruction;
      for (Instruction &I : BB) {
        if (DeadSkipped.contains(&I))
          continue;
        if (auto *LP = dyn_cast<LandingPadInst>(&I)) {
          if (Mode != EhMode::Itanium ||
              !isSupportedLandingPadType(LP->getType()))
            return UnsupportedInstruction;
          MetadataList MD;
          I.getAllMetadataOtherThanDebugLoc(MD);
          for (const auto &M : MD)
            if (!safeMetadata(M.second, DL, MetadataSeen, AllowFP))
              return UnsupportedInstruction;
          if (safeFlatAggregateType(LP->getType(), AllowFP)) {
            if (!AggInfo || !AggInfo->LandingPadSlots.count(LP))
              return UnsupportedType;
          } else {
            reg(LP);
            if (Failure != Success)
              return Failure;
          }
          continue;
        }
        if (auto *Res = dyn_cast<ResumeInst>(&I)) {
          if (Mode != EhMode::Itanium ||
              !isSupportedLandingPadType(Res->getValue()->getType()))
            return UnsupportedInstruction;
          MetadataList MD;
          I.getAllMetadataOtherThanDebugLoc(MD);
          for (const auto &M : MD)
            if (!safeMetadata(M.second, DL, MetadataSeen, AllowFP))
              return UnsupportedInstruction;
          if (safeFlatAggregateType(Res->getValue()->getType(), AllowFP)) {
            if (!AggInfo)
              return UnsupportedType;
            auto ResIt = AggInfo->ResumeFields.find(Res);
            if (ResIt == AggInfo->ResumeFields.end() ||
                ResIt->second.size() !=
                    aggNumElements(Res->getValue()->getType()))
              return UnsupportedType;
            for (Value *V : ResIt->second) {
              if (!safeType(V->getType(), AllowFP))
                return UnsupportedType;
              if (auto *KC = dyn_cast<Constant>(V)) {
                SmallPtrSet<const Constant *, 16> Seen;
                if (!safeConstant(KC, DL, Seen, AllowFP))
                  return UnsupportedInstruction;
              } else if (!isa<Argument, Instruction>(V)) {
                return UnsupportedInstruction;
              }
            }
          } else {
            Value *V = Res->getValue();
            if (!safeType(V->getType(), AllowFP))
              return UnsupportedType;
            if (auto *KC = dyn_cast<Constant>(V)) {
              SmallPtrSet<const Constant *, 16> Seen;
              if (!safeConstant(KC, DL, Seen, AllowFP))
                return UnsupportedInstruction;
            } else if (!isa<Argument, Instruction>(V)) {
              return UnsupportedInstruction;
            }
          }
          continue;
        }
        if (auto *Inv = dyn_cast<InvokeInst>(&I)) {
          if (!EnableOpaqueDispatch ||
              (Mode != EhMode::Itanium &&
               Mode != EhMode::MsvcEH) ||
              unsafeInvokeBase(*Inv))
            return UnsupportedInstruction;
          MetadataList MD;
          I.getAllMetadataOtherThanDebugLoc(MD);
          for (const auto &M : MD)
            if (!safeMetadata(M.second, DL, MetadataSeen, AllowFP))
              return UnsupportedInstruction;
          const LandingPadInst *LP =
              Mode == EhMode::Itanium
                  ? dyn_cast<LandingPadInst>(
                        &*Inv->getUnwindDest()->getFirstNonPHIIt())
                  : nullptr;
          if (Mode == EhMode::Itanium && !LP)
            return UnsupportedInstruction;
          InvokeLayout L = computeInvokeLayout(*Inv, LP, AllowFP);
          if (!L.Valid)
            return UnsupportedInstruction;
          if (!Inv->getType()->isVoidTy()) {
            if (safeFlatAggregateType(Inv->getType(), AllowFP)) {
              if (!AggInfo || !AggInfo->InvokeRetSlots.count(Inv))
                return UnsupportedType;
            } else {
              reg(Inv);
              if (Failure != Success)
                return Failure;
            }
          }
          if (L.CalleeWord != 0) {
            Value *CalleeV = Inv->getCalledOperand();
            if (!safeType(CalleeV->getType(), AllowFP))
              return UnsupportedType;
            if (auto *KC = dyn_cast<Constant>(CalleeV)) {
              SmallPtrSet<const Constant *, 16> Seen;
              if (!safeConstant(KC, DL, Seen, AllowFP))
                return UnsupportedInstruction;
            } else if (!isa<Argument, Instruction>(CalleeV)) {
              return UnsupportedInstruction;
            }
          }
          bool HasAggArgs = false;
          for (unsigned A = 0; A != Inv->arg_size(); ++A)
            HasAggArgs |= safeFlatAggregateType(
                Inv->getArgOperand(A)->getType(), AllowFP);
          if (HasAggArgs) {
            if (!AggInfo)
              return UnsupportedType;
            auto ArgIt = AggInfo->InvokeArgSlots.find(Inv);
            if (ArgIt == AggInfo->InvokeArgSlots.end() ||
                ArgIt->second.size() != Inv->arg_size())
              return UnsupportedType;
            for (unsigned A = 0; A != Inv->arg_size(); ++A) {
              for (Value *V : ArgIt->second[A]) {
                if (!safeType(V->getType(), AllowFP))
                  return UnsupportedType;
                if (auto *KC = dyn_cast<Constant>(V)) {
                  SmallPtrSet<const Constant *, 16> Seen;
                  if (!safeConstant(KC, DL, Seen, AllowFP))
                    return UnsupportedInstruction;
                } else if (!isa<Argument, Instruction>(V)) {
                  return UnsupportedInstruction;
                }
              }
            }
          } else {
            for (unsigned A = 0; A != Inv->arg_size(); ++A) {
              Value *V = Inv->getArgOperand(A);
              if (!safeType(V->getType(), AllowFP))
                return UnsupportedType;
              if (auto *KC = dyn_cast<Constant>(V)) {
                SmallPtrSet<const Constant *, 16> Seen;
                if (!safeConstant(KC, DL, Seen, AllowFP))
                  return UnsupportedInstruction;
              } else if (!isa<Argument, Instruction>(V)) {
                return UnsupportedInstruction;
              }
            }
          }
          continue;
        }
        if (AggInfo && AggInfo->GlueSkipped.contains(&I)) {
          if (isa<ExtractValueInst>(&I)) {
            if (!safeType(I.getType(), AllowFP))
              return UnsupportedType;
            reg(&I);
            if (Failure != Success)
              return Failure;
          }
          continue;
        }
        if (AggInfo && AggInfo->ArgExtractSet.contains(&I)) {
          if (!safeType(I.getType(), AllowFP))
            return UnsupportedType;
          reg(&I);
          if (Failure != Success)
            return Failure;
          ArgExtracts.push_back(cast<ExtractValueInst>(&I));
          continue;
        }
        if (AggInfo && AggInfo->I128ArgParts.count(&I)) {
          if (!safeType(I.getType(), AllowFP))
            return UnsupportedType;
          reg(&I);
          if (Failure != Success)
            return Failure;
          I128ArgInits.push_back({&I, AggInfo->I128ArgParts.lookup(&I)});
          continue;
        }
        if (auto *C = dyn_cast<CallInst>(&I);
            C && AggInfo &&
            (AggInfo->AggCallArgSlots.count(C) ||
             AggInfo->AggCallRetSlots.count(C))) {
          if (unsafeCall(*C, EnableOpaqueDispatch))
            return UnsupportedInstruction;
          MetadataList MD;
          I.getAllMetadataOtherThanDebugLoc(MD);
          for (const auto &M : MD)
            if (!safeMetadata(M.second, DL, MetadataSeen, AllowFP))
              return UnsupportedInstruction;
          if (!C->getType()->isVoidTy() &&
              !safeFlatAggregateType(C->getType(), AllowFP)) {
            if (!safeType(C->getType(), AllowFP))
              return UnsupportedType;
            reg(&I);
            if (Failure != Success)
              return Failure;
          }
          unsigned FlatWords = 1 + aggFlatCount(C->getType(), AllowFP);
          if (FlatWords > RecordWords)
            return UnsupportedInstruction;
          auto ArgIt = AggInfo->AggCallArgSlots.find(C);
          if (ArgIt == AggInfo->AggCallArgSlots.end() ||
              ArgIt->second.size() != C->getNumOperands())
            return UnsupportedType;
          for (unsigned O = 0; O != C->getNumOperands(); ++O) {
            if (fixedCallOperand(*C, O, AllowFP))
              continue;
            const auto &Comps = ArgIt->second[O];
            if (Comps.empty() || FlatWords + Comps.size() > RecordWords)
              return UnsupportedInstruction;
            FlatWords += static_cast<unsigned>(Comps.size());
            for (Value *V : Comps) {
              if (!safeType(V->getType(), AllowFP))
                return UnsupportedType;
              if (auto *KC = dyn_cast<Constant>(V)) {
                SmallPtrSet<const Constant *, 16> Seen;
                if (!safeConstant(KC, DL, Seen, AllowFP))
                  return UnsupportedInstruction;
              } else if (!isa<Argument, Instruction>(V)) {
                return UnsupportedInstruction;
              }
            }
          }
          continue;
        }
        if (auto *Ret = dyn_cast<ReturnInst>(&I);
            Ret && Ret->getReturnValue() && EnableOpaqueDispatch &&
            F.getReturnType()->isIntegerTy(128)) {
          MetadataList MD;
          I.getAllMetadataOtherThanDebugLoc(MD);
          for (const auto &M : MD)
            if (!safeMetadata(M.second, DL, MetadataSeen, AllowFP))
              return UnsupportedInstruction;
          if (!AggInfo)
            return UnsupportedType;
          auto RetIt = AggInfo->I128RetParts.find(Ret);
          if (RetIt == AggInfo->I128RetParts.end())
            return UnsupportedType;
          for (Value *V : {RetIt->second.first, RetIt->second.second}) {
            if (!V || !V->getType()->isIntegerTy(64))
              return UnsupportedType;
            if (auto *KC = dyn_cast<Constant>(V)) {
              SmallPtrSet<const Constant *, 16> Seen;
              if (!safeConstant(KC, DL, Seen, AllowFP))
                return UnsupportedInstruction;
            } else if (!isa<Argument, Instruction>(V)) {
              return UnsupportedInstruction;
            }
          }
          continue;
        }
        if (auto *Ret = dyn_cast<ReturnInst>(&I);
            Ret && Ret->getReturnValue() &&
            safeFlatAggregateType(F.getReturnType(), AllowFP)) {
          MetadataList MD;
          I.getAllMetadataOtherThanDebugLoc(MD);
          for (const auto &M : MD)
            if (!safeMetadata(M.second, DL, MetadataSeen, AllowFP))
              return UnsupportedInstruction;
          if (!AggInfo)
            return UnsupportedType;
          auto RetIt = AggInfo->RetFields.find(Ret);
          if (RetIt == AggInfo->RetFields.end() ||
              RetIt->second.size() != aggNumElements(F.getReturnType()))
            return UnsupportedType;
          if (2u + RetIt->second.size() > RecordWords)
            return UnsupportedInstruction;
          for (Value *V : RetIt->second) {
            if (!safeType(V->getType(), AllowFP))
              return UnsupportedType;
            if (auto *KC = dyn_cast<Constant>(V)) {
              SmallPtrSet<const Constant *, 16> Seen;
              if (!safeConstant(KC, DL, Seen, AllowFP))
                return UnsupportedInstruction;
            } else if (!isa<Argument, Instruction>(V)) {
              return UnsupportedInstruction;
            }
          }
          continue;
        }
        if (MaskedTableSkipped.contains(&I))
          continue;
        if (auto MTIt = MaskedTableRoots.find(&I);
            MTIt != MaskedTableRoots.end()) {
          if (!safeType(I.getType(), AllowFP))
            return UnsupportedType;
          reg(&I);
          if (Failure != Success)
            return Failure;
          Value *IdxV = MTIt->second.IdxVal;
          if (auto *KC = dyn_cast<Constant>(IdxV)) {
            SmallPtrSet<const Constant *, 16> Seen;
            if (!safeConstant(KC, DL, Seen, AllowFP))
              return UnsupportedInstruction;
          } else if (!isa<Argument, Instruction>(IdxV)) {
            return UnsupportedInstruction;
          }
          reg(IdxV);
          if (Failure != Success)
            return Failure;
          continue;
        }
        if (!I.getType()->isVoidTy()) {
          if (!safeType(I.getType(), AllowFP))
            return UnsupportedType;
          if (!FusionStarts.count(&I) && !FusionNoReg.contains(&I) &&
              !DagSkipped.contains(&I))
            reg(&I);
          if (Failure != Success)
            return Failure;
        }
        MetadataList MD;
        I.getAllMetadataOtherThanDebugLoc(MD);
        for (const auto &M : MD)
          if (!safeMetadata(M.second, DL, MetadataSeen, AllowFP))
            return UnsupportedInstruction;
        if (auto *A = dyn_cast<AllocaInst>(&I)) {
          if (!A->isStaticAlloca() || A->getParent() != &F.getEntryBlock() ||
              A->getAddressSpace() != 0 || A->isUsedWithInAlloca() ||
              A->isSwiftError() || !A->getAllocatedType()->isSized() ||
              DL.getTypeAllocSize(A->getAllocatedType()).isScalable())
            return UnsupportedInstruction;
          Allocas.push_back(A);
        } else if (auto *P = dyn_cast<PHINode>(&I)) {
          if (!EnableOpaqueDispatch)
            Scratch.insert({P, allocate(P->getType())});
        } else if (auto *S = dyn_cast<SwitchInst>(&I)) {
          if (!safeType(S->getCondition()->getType()))
            return UnsupportedType;
          if (S->getNumCases() > MaxSwitchCases)
            return SwitchCaseBudget;
          for (auto Case : S->cases())
            if (Case.getCaseValue()->getType() != S->getCondition()->getType())
              return UnsupportedType;
          ++Switches;
          SwitchCases += S->getNumCases();
        } else if (auto *C = dyn_cast<CallInst>(&I)) {
          if (IsSharedEngine && !MemberBcKeys.empty() &&
              C->getCalledFunction() &&
              C->getCalledFunction()->getName() == "__lyra_vm_bckey_op" &&
              C->arg_size() == 2 && isa<ConstantInt>(C->getArgOperand(0)) &&
              isa<ConstantInt>(C->getArgOperand(1))) {
            auto NextIt = std::next(I.getIterator());
            if (NextIt == BB.end() || !isa<UncondBrInst>(&*NextIt) ||
                !cast<UncondBrInst>(&*NextIt)->getSuccessor()->phis().empty())
              return UnsupportedInstruction;
            continue;
          }
          if (unsafeCall(*C, EnableOpaqueDispatch))
            return UnsupportedInstruction;
          switch (scalarIntegerIntrinsic(*C)) {
          case Intrinsic::bswap:
            ++BswapCalls;
            break;
          case Intrinsic::bitreverse:
            ++BitreverseCalls;
            break;
          case Intrinsic::ctpop:
            ++CtpopCalls;
            break;
          case Intrinsic::fshl:
          case Intrinsic::fshr:
            ++FunnelShiftCalls;
            break;
          case Intrinsic::smin:
          case Intrinsic::smax:
          case Intrinsic::umin:
          case Intrinsic::umax:
            ++MinMaxCalls;
            break;
          case Intrinsic::abs:
            ++AbsCalls;
            break;
          case Intrinsic::ctlz:
          case Intrinsic::cttz:
            ++BitScanCalls;
            break;
          case Intrinsic::sadd_sat:
          case Intrinsic::ssub_sat:
          case Intrinsic::uadd_sat:
          case Intrinsic::usub_sat:
            ++SatArithCalls;
            break;
          default:
            break;
          }
        } else if (!(integerOpcode(I.getOpcode()) || scalarCast(I.getOpcode()) ||
                     (EnableOpaqueDispatch &&
                      (fpOpcode(I.getOpcode()) || fpCast(I.getOpcode()) ||
                       isa<FCmpInst, FreezeInst>(I))) ||
                     isa<ICmpInst, SelectInst, GetElementPtrInst, LoadInst,
                         StoreInst, AtomicRMWInst, FenceInst, UncondBrInst,
                         CondBrInst, ReturnInst, UnreachableInst>(I))) {
          return UnsupportedInstruction;
        }
        if (Failure != Success)
          return Failure;
        if (scalarCast(I.getOpcode()) &&
            !integralCast(I.getOpcode(), I.getOperand(0)->getType(), I.getType(), DL))
          return UnsupportedType;
        if (!isa<PHINode, SwitchInst>(I) && I.getNumOperands() > MaxOperands)
          return UnsupportedInstruction;
        for (const Use &U : I.operands()) {
          Value *V = U.get();
          if (isa<BasicBlock>(V) ||
              fixedCallOperand(I, U.getOperandNo(), AllowFP))
            continue;
          if (!safeType(V->getType(), AllowFP))
            return UnsupportedType;
          if (auto *C = dyn_cast<Constant>(V)) {
            SmallPtrSet<const Constant *, 16> Seen;
            if (!safeConstant(C, DL, Seen, AllowFP))
              return UnsupportedInstruction;
          } else if (!isa<Argument, Instruction>(V)) {
            return UnsupportedInstruction;
          }
        }
      }
    }

    auto EmitOpaquePhiEdge = [&](BasicBlock *From, BasicBlock *To,
                                 bool InlineCurrent,
                                 unsigned &OutStartPC) -> Reason {
      struct PhiMove {
        PHINode *Phi;
        Type *Ty;
        Register Src;
        Register Dst;
      };
      SmallVector<PhiMove, 8> Moves;
      for (PHINode &Phi : To->phis()) {
        Register Src = reg(Phi.getIncomingValueForBlock(From));
        if (Failure != Success)
          return Failure;
        Register Dst = reg(&Phi);
        if (Failure != Success)
          return Failure;
        if (Src.Pool == Dst.Pool && Src.Index == Dst.Index)
          continue;
        Moves.push_back({&Phi, Phi.getType(), Src, Dst});
      }
      if (Moves.empty()) {
        if (InlineCurrent) {
          if (1 > maxRecords() - Records.size())
            return BytecodeBudget;
          unsigned R = append(handler(Kind::Jump));
          Edges.push_back({From, To, R, 2, false});
          OutStartPC = R;
        } else {
          OutStartPC = BlockPC.lookup(To);
        }
        return Success;
      }
      bool HasConflict = false;
      if (Moves.size() > 1) {
        for (size_t I = 0; I != Moves.size() && !HasConflict; ++I) {
          for (size_t J = 0; J != Moves.size(); ++J) {
            if (I != J && Moves[I].Src.Pool == Moves[J].Dst.Pool &&
                Moves[I].Src.Index == Moves[J].Dst.Index) {
              HasConflict = true;
              break;
            }
          }
        }
      }
      OutStartPC = static_cast<unsigned>(Records.size());
      if (Moves.size() == 2) {
        if (1 > maxRecords() - Records.size())
          return BytecodeBudget;
        unsigned LastR =
            copy2Jump(Moves[0].Ty, Moves[0].Src, Moves[0].Dst, Moves[1].Ty,
                      Moves[1].Src, Moves[1].Dst);
        if (InlineCurrent)
          Edges.push_back({From, To, LastR, 5, false});
        else
          Records[LastR].Words[5] = BlockPC.lookup(To);
        return Success;
      }
      if (Moves.size() == 3) {
        if (1 > maxRecords() - Records.size())
          return BytecodeBudget;
        unsigned LastR = copy3Jump(
            Moves[0].Ty, Moves[0].Src, Moves[0].Dst, Moves[1].Ty, Moves[1].Src,
            Moves[1].Dst, Moves[2].Ty, Moves[2].Src, Moves[2].Dst);
        if (InlineCurrent)
          Edges.push_back({From, To, LastR, 7, false});
        else
          Records[LastR].Words[7] = BlockPC.lookup(To);
        return Success;
      }
      if (!HasConflict) {
        unsigned RecordsNeeded = static_cast<unsigned>((Moves.size() + 2) / 3);
        if (RecordsNeeded > maxRecords() - Records.size())
          return BytecodeBudget;
        size_t I = 0;
        while (I + 3 < Moves.size()) {
          copy3(Moves[I].Ty, Moves[I].Src, Moves[I].Dst, Moves[I + 1].Ty,
                Moves[I + 1].Src, Moves[I + 1].Dst, Moves[I + 2].Ty,
                Moves[I + 2].Src, Moves[I + 2].Dst);
          I += 3;
        }
        unsigned LastR = 0;
        unsigned TargetWord = 3;
        if (I + 3 == Moves.size()) {
          LastR = copy3Jump(Moves[I].Ty, Moves[I].Src, Moves[I].Dst,
                            Moves[I + 1].Ty, Moves[I + 1].Src, Moves[I + 1].Dst,
                            Moves[I + 2].Ty, Moves[I + 2].Src,
                            Moves[I + 2].Dst);
          TargetWord = 7;
        } else if (I + 2 == Moves.size()) {
          LastR = copy2Jump(Moves[I].Ty, Moves[I].Src, Moves[I].Dst,
                            Moves[I + 1].Ty, Moves[I + 1].Src,
                            Moves[I + 1].Dst);
          TargetWord = 5;
        } else {
          const PhiMove &Last = Moves[I];
          LastR = copyJump(Last.Ty, Last.Src, Last.Dst);
          TargetWord = 3;
        }
        if (InlineCurrent)
          Edges.push_back({From, To, LastR, TargetWord, false});
        else
          Records[LastR].Words[TargetWord] = BlockPC.lookup(To);
        return Success;
      }
      unsigned Needed = static_cast<unsigned>(Moves.size() * 2);
      if (Needed > maxRecords() - Records.size())
        return BytecodeBudget;
      for (const PhiMove &M : Moves) {
        auto It = Scratch.find(M.Phi);
        Register SReg;
        if (It == Scratch.end()) {
          SReg = allocate(M.Ty);
          if (Failure != Success)
            return Failure;
          Scratch.insert({M.Phi, SReg});
        } else {
          SReg = It->second;
        }
        copy(M.Ty, M.Src, SReg);
      }
      for (size_t I = 0; I + 1 < Moves.size(); ++I)
        copy(Moves[I].Ty, Scratch.lookup(Moves[I].Phi), Moves[I].Dst);
      const PhiMove &Last = Moves.back();
      unsigned LastR = copyJump(Last.Ty, Scratch.lookup(Last.Phi), Last.Dst);
      if (InlineCurrent)
        Edges.push_back({From, To, LastR, 3, false});
      else
        Records[LastR].Words[3] = BlockPC.lookup(To);
      return Success;
    };

    auto readBlockMember = [](const BasicBlock &BB) -> int {
      const Instruction *Term = BB.getTerminator();
      if (!Term)
        return -1;
      MDNode *MD = Term->getMetadata("lyra.vm.member");
      if (!MD || MD->getNumOperands() != 1)
        return -1;
      if (auto *CM = dyn_cast<ConstantAsMetadata>(MD->getOperand(0)))
        if (auto *CI = dyn_cast<ConstantInt>(CM->getValue()))
          return static_cast<int>(CI->getSExtValue());
      return -1;
    };

    for (BasicBlock &BB : F) {
      if (isMsvcNonEntry(BB))
        continue;
      CurrentMember =
          (IsSharedEngine && !MemberBcKeys.empty()) ? readBlockMember(BB) : -1;
      CurrentLoopDepth =
          static_cast<uint8_t>(std::min(BlockLoopDepth.lookup(&BB), 15u));
      BlockPC[&BB] = Records.size();
      uint32_t PendingBcKeyOp = ~uint32_t{0};
      uint32_t PendingBcKeyImm = 0;
      for (Instruction &I : BB) {
        if (IsSharedEngine && !MemberBcKeys.empty()) {
          if (auto *BC = dyn_cast<CallInst>(&I);
              BC && BC->getCalledFunction() &&
              BC->getCalledFunction()->getName() == "__lyra_vm_bckey_op") {
            PendingBcKeyOp = static_cast<uint32_t>(
                cast<ConstantInt>(BC->getArgOperand(0))->getZExtValue());
            PendingBcKeyImm = static_cast<uint32_t>(
                cast<ConstantInt>(BC->getArgOperand(1))->getZExtValue());
            continue;
          }
        }
        if (isa<PHINode, AllocaInst, LandingPadInst>(I) ||
            DeadSkipped.contains(&I) ||
            (AggInfo && (AggInfo->ArgExtractSet.contains(&I) ||
                         AggInfo->GlueSkipped.contains(&I) ||
                         AggInfo->I128ArgParts.count(&I))) ||
            FusionSeconds.contains(&I) || FusionSkipped.contains(&I) ||
            MaskedTableSkipped.contains(&I) ||
            (DagSkipped.contains(&I) && !MaskedTableRoots.count(&I)) ||
            LoadBranchSkipped.contains(&I) ||
            MemPostIncSkipped.contains(&I))
          continue;
        auto *S = dyn_cast<SwitchInst>(&I);
        unsigned Needed = S && S->getNumCases() ? S->getNumCases() : 1;
        if (Needed > maxRecords() - Records.size())
          return BytecodeBudget;
        auto MTableIt = MaskedTableRoots.find(&I);
        auto DagIt = DagRoots.find(&I);
        auto DagBrIt = DagBranchRoots.find(&I);
        auto DagRetIt = DagRetRoots.find(&I);
        auto LdBrIt = LoadBranchRoots.find(&I);
        auto MemIncIt = MemPostIncRoots.find(&I);
        auto FusionSec = FusionAtSecond.find(&I);
        auto Fusion = FusionStarts.find(&I);
        if (MTableIt != MaskedTableRoots.end()) {
          const MaskedTableSite &Site = MTableIt->second;
          unsigned R = append(Site.HandlerIdx);
          Records[R].Words[1] = reg(&I).Index;
          Records[R].Words[2] = reg(Site.IdxVal).Index;
          Records[R].Words[3] = Site.TableId;
          ++MaskedTableLoadCount;
        } else if (DagIt != DagRoots.end()) {
          const DagSite &Site = DagIt->second;
          unsigned R = append(Site.HandlerIdx);
          if (Handlers[Site.HandlerIdx].DiversifyFirst)
            ++DiversifiedSites;
          size_t M = Site.Outputs.size();
          for (size_t J = 0; J != M; ++J)
            Records[R].Words[1 + J] = reg(Site.Outputs[J]).Index;
          for (size_t K = 0; K != Site.ExtInputs.size(); ++K)
            Records[R].Words[1 + M + K] = reg(Site.ExtInputs[K]).Index;
        } else if (DagBrIt != DagBranchRoots.end()) {
          const DagSite &Site = DagBrIt->second;
          unsigned R = append(Site.HandlerIdx);
          if (Handlers[Site.HandlerIdx].DiversifyFirst)
            ++DiversifiedSites;
          size_t M = Site.Outputs.size();
          for (size_t J = 0; J != M; ++J)
            Records[R].Words[1 + J] = reg(Site.Outputs[J]).Index;
          for (size_t K = 0; K != Site.ExtInputs.size(); ++K)
            Records[R].Words[1 + M + K] = reg(Site.ExtInputs[K]).Index;
          auto *Br = cast<CondBrInst>(&I);
          unsigned TrueW =
              1 + static_cast<unsigned>(M + Site.ExtInputs.size());
          Edges.push_back({&BB, Br->getSuccessor(0), R, TrueW});
          Edges.push_back({&BB, Br->getSuccessor(1), R, TrueW + 1});
        } else if (DagRetIt != DagRetRoots.end()) {
          const DagSite &Site = DagRetIt->second;
          unsigned R = append(Site.HandlerIdx);
          if (Handlers[Site.HandlerIdx].DiversifyFirst)
            ++DiversifiedSites;
          for (size_t K = 0; K != Site.ExtInputs.size(); ++K)
            Records[R].Words[1 + K] = reg(Site.ExtInputs[K]).Index;
        } else if (LdBrIt != LoadBranchRoots.end()) {
          const LoadBranchSite &Site = LdBrIt->second;
          unsigned R = append(Site.HandlerIdx);
          const Handler &H = Handlers[Site.HandlerIdx];
          auto *Br = cast<CondBrInst>(&I);
          Records[R].Words[1] = reg(Site.Base0).Index;
          Records[R].Words[2] = static_cast<uint32_t>(Site.Off0);
          if (H.K == Kind::SuperLoad2Branch) {
            Records[R].Words[3] = reg(Site.Base1).Index;
            Records[R].Words[4] = static_cast<uint32_t>(Site.Off1);
            Edges.push_back({&BB, Br->getSuccessor(0), R, 5});
            Edges.push_back({&BB, Br->getSuccessor(1), R, 6});
          } else {
            if (!foldedConstICmpOperand(*H.Source, 1 - H.Forward,
                                        FoldConstICmp))
              Records[R].Words[3] = reg(Site.Base1).Index;
            Edges.push_back({&BB, Br->getSuccessor(0), R, 4});
            Edges.push_back({&BB, Br->getSuccessor(1), R, 5});
          }
        } else if (MemIncIt != MemPostIncRoots.end()) {
          const MemPostIncSite &Site = MemIncIt->second;
          unsigned R = append(Site.HandlerIdx);
          Records[R].Words[1] = reg(Site.Ld).Index;
          Records[R].Words[2] = reg(Site.Ptr).Index;
          Records[R].Words[3] = static_cast<uint32_t>(Site.Delta);
        } else if (FusionSec != FusionAtSecond.end()) {
          const FusionSite &Site = FusionSec->second;
          unsigned HIdx = Site.HandlerIdx;
          Instruction *First = Site.First;
          Instruction *Second = &I;
          unsigned R = append(HIdx);
          const Handler &H = Handlers[HIdx];
          if (H.DiversifyFirst || H.DiversifySecond)
            ++DiversifiedSites;
          if (H.K == Kind::SuperLoadImm || H.K == Kind::SuperStoreImm) {
            if (H.K == Kind::SuperLoadImm) {
              Records[R].Words[1] =
                  reg(Site.PostCast ? Site.PostCast : Second).Index;
            } else {
              Records[R].Words[1] =
                  reg(cast<StoreInst>(Second)->getValueOperand()).Index;
            }
            Records[R].Words[2] = reg(First->getOperand(0)).Index;
            auto *CI = cast<ConstantInt>(First->getOperand(1));
            Records[R].Words[3] =
                static_cast<uint32_t>(static_cast<int32_t>(CI->getSExtValue()));
          } else if (H.K == Kind::SuperLoad || H.K == Kind::SuperStore) {
            if (H.K == Kind::SuperLoad) {
              Records[R].Words[1] =
                  reg(Site.PostCast ? Site.PostCast : Second).Index;
            } else {
              Records[R].Words[1] =
                  reg(cast<StoreInst>(Second)->getValueOperand()).Index;
            }
            if (Site.PreBinOp) {
              Records[R].Words[2] = reg(First->getOperand(0)).Index;
              Records[R].Words[3] = reg(Site.PreBinOp->getOperand(0)).Index;
              Records[R].Words[4] = reg(Site.PreBinOp->getOperand(1)).Index;
            } else {
              for (unsigned O = 0; O != First->getNumOperands(); ++O)
                if (!fixedOperand(*First, O)) {
                  Value *OpV = (O == 1 && Site.PreCast)
                                   ? Site.PreCast->getOperand(0)
                                   : First->getOperand(O);
                  Records[R].Words[2 + O] = reg(OpV).Index;
                }
            }
          } else if (H.K == Kind::SuperGepCast) {
            Records[R].Words[1] = reg(Second).Index;
            Records[R].Words[2] = reg(Second->getOperand(0)).Index;
            Records[R].Words[3] = reg(First->getOperand(0)).Index;
          } else {
            if (!foldedConstICmpOperand(*First, 0, FoldConstICmp))
              Records[R].Words[2] = reg(First->getOperand(0)).Index;
            if (!foldedConstICmpOperand(*First, 1, FoldConstICmp))
              Records[R].Words[3] = reg(First->getOperand(1)).Index;
            if (H.K == Kind::SuperSelect) {
              auto *Sel = cast<SelectInst>(Second);
              Records[R].Words[1] = reg(Sel).Index;
              Records[R].Words[4] = reg(Sel->getTrueValue()).Index;
              Records[R].Words[5] = reg(Sel->getFalseValue()).Index;
            } else {
              auto *Branch = cast<CondBrInst>(Second);
              Edges.push_back({&BB, Branch->getSuccessor(0), R, 4});
              Edges.push_back({&BB, Branch->getSuccessor(1), R, 5});
            }
          }
        } else if (Fusion != FusionStarts.end()) {
          unsigned R = append(Fusion->second);
          const Handler &H = Handlers[Fusion->second];
          if (H.DiversifyFirst || H.DiversifySecond)
            ++DiversifiedSites;
          Instruction *Second = I.getNextNode();
          if (!foldedConstICmpOperand(I, 0, FoldConstICmp))
            Records[R].Words[2] = reg(I.getOperand(0)).Index;
          if (!foldedConstICmpOperand(I, 1, FoldConstICmp))
            Records[R].Words[3] = reg(I.getOperand(1)).Index;
          if (H.K == Kind::SuperBinary) {
            Records[R].Words[1] = reg(Second).Index;
            Records[R].Words[4] = reg(Second->getOperand(1 - H.Forward)).Index;
          } else if (H.K == Kind::SuperSelect) {
            auto *Sel = cast<SelectInst>(Second);
            Records[R].Words[1] = reg(Sel).Index;
            Records[R].Words[4] = reg(Sel->getTrueValue()).Index;
            Records[R].Words[5] = reg(Sel->getFalseValue()).Index;
          } else {
            auto *Branch = cast<CondBrInst>(Second);
            Edges.push_back({&BB, Branch->getSuccessor(0), R, 4});
            Edges.push_back({&BB, Branch->getSuccessor(1), R, 5});
          }
        } else if (auto *B = dyn_cast<UncondBrInst>(&I)) {
          if (PendingBcKeyOp != ~uint32_t{0}) {
            unsigned R = append(handler(Kind::BcKeyJump));
            Records[R].Words[1] = PendingBcKeyOp;
            Records[R].Words[2] = PendingBcKeyImm;
            Edges.push_back({&BB, B->getSuccessor(), R, 3});
            PendingBcKeyOp = ~uint32_t{0};
            PendingBcKeyImm = 0;
          } else if (EnableOpaqueDispatch && !B->getSuccessor()->phis().empty()) {
            uint8_t SavedDepth = CurrentLoopDepth;
            CurrentLoopDepth = static_cast<uint8_t>(std::min(
                {BlockLoopDepth.lookup(&BB),
                 BlockLoopDepth.lookup(B->getSuccessor()), 15u}));
            unsigned IgnoredPC = 0;
            Reason ER =
                EmitOpaquePhiEdge(&BB, B->getSuccessor(), true, IgnoredPC);
            CurrentLoopDepth = SavedDepth;
            if (ER != Success)
              return ER;
          } else {
            unsigned R = append(handler(Kind::Jump));
            Edges.push_back({&BB, B->getSuccessor(), R, 2});
          }
        } else if (auto *B = dyn_cast<CondBrInst>(&I)) {
          unsigned R = append(handler(Kind::Branch));
          Records[R].Words[2] = reg(B->getCondition()).Index;
          Edges.push_back({&BB, B->getSuccessor(0), R, 3});
          Edges.push_back({&BB, B->getSuccessor(1), R, 4});
        } else if (S) {
          if (!S->getNumCases()) {
            unsigned R = append(handler(Kind::Jump));
            Edges.push_back({&BB, S->getDefaultDest(), R, 2});
          } else {
            Type *Ty = S->getCondition()->getType();
            Register Selector = reg(S->getCondition());
            bool LoopFree = !LoopBlocks.contains(&BB);
            auto *SelITy = dyn_cast<IntegerType>(Ty);
            unsigned SelW = SelITy ? SelITy->getBitWidth() : 0;
            bool EmitDense = false;
            uint64_t MinV = UINT64_MAX;
            uint64_t MaxV = 0;
            if (EnableOpaqueDispatch && EnableKeyedBytecode &&
                S->getNumCases() >= 3 && SelW >= 2 && SelW <= 64) {
              for (auto Case : S->cases()) {
                uint64_t V = Case.getCaseValue()->getValue().getZExtValue();
                if (V < MinV)
                  MinV = V;
                if (V > MaxV)
                  MaxV = V;
              }
              // Use subtraction without `+ 1` so `MinV == 0 && MaxV == UINT64_MAX`
              // (e.g. `switch i64` with `0` and `-1` cases) cannot wrap to 0.
              if (MinV <= 16 && MaxV >= MinV && (MaxV - MinV) <= 10)
                EmitDense = true;
            }
            if (EmitDense) {
              uint32_t Span = static_cast<uint32_t>(MaxV - MinV + 1);
              unsigned H = handler(Kind::SwitchDense, nullptr, Ty);
              unsigned R = append(H);
              Records[R].Words[1] = static_cast<uint32_t>(MinV);
              Records[R].Words[2] = Selector.Index;
              Records[R].Words[3] = Span;
              Edges.push_back({&BB, S->getDefaultDest(), R, 4});
              SmallVector<BasicBlock *, 11> Targets(Span, S->getDefaultDest());
              for (auto Case : S->cases()) {
                uint64_t V = Case.getCaseValue()->getValue().getZExtValue();
                Targets[static_cast<size_t>(V - MinV)] =
                    Case.getCaseSuccessor();
              }
              for (uint32_t K = 0; K != Span; ++K)
                Edges.push_back({&BB, Targets[K], R, 5 + K});
            } else {
              for (auto Case : S->cases()) {
                uint64_t Bits = Case.getCaseValue()->getValue().getZExtValue();
                if (FoldConstICmp && LoopFree && (SelW == 32 || SelW == 64) &&
                    lyra::pfEligibleConstant(SelW, Bits) &&
                    SwitchPfEntries.size() < 8) {
                  unsigned PfIdx =
                      static_cast<unsigned>(SwitchPfEntries.size());
                  SwitchPfEntries.push_back({Bits, SelW});
                  unsigned H = handler(Kind::SwitchCasePf, nullptr, Ty);
                  unsigned R = append(H);
                  Records[R].Words[2] = Selector.Index;
                  Records[R].Words[3] = PfIdx;
                  Records[R].Words[4] = 0;
                  Edges.push_back({&BB, Case.getCaseSuccessor(), R, 5});
                  Records[R].Words[6] = R + 1;
                } else {
                  unsigned H = handler(Kind::SwitchCase, nullptr, Ty);
                  unsigned R = append(H);
                  Records[R].Words[2] = Selector.Index;
                  Records[R].Words[3] = static_cast<uint32_t>(Bits);
                  Records[R].Words[4] = static_cast<uint32_t>(Bits >> 32);
                  Edges.push_back({&BB, Case.getCaseSuccessor(), R, 5});
                  Records[R].Words[6] = R + 1;
                }
              }
              Edges.push_back({&BB, S->getDefaultDest(),
                               static_cast<unsigned>(Records.size() - 1), 6});
            }
          }
        } else if (auto *Ret = dyn_cast<ReturnInst>(&I)) {
          unsigned R = append(handler(Kind::Return, nullptr, F.getReturnType()));
          if (Value *V = Ret->getReturnValue()) {
            if (safeFlatAggregateType(F.getReturnType(), AllowFP)) {
              const auto &Fields = AggInfo->RetFields.find(Ret)->second;
              for (unsigned K = 0; K != Fields.size(); ++K)
                Records[R].Words[2 + K] = reg(Fields[K]).Index;
            } else if (EnableOpaqueDispatch &&
                       F.getReturnType()->isIntegerTy(128)) {
              auto [Lo, Hi] = AggInfo->I128RetParts.find(Ret)->second;
              Records[R].Words[2] = reg(Lo).Index;
              Records[R].Words[3] = reg(Hi).Index;
            } else {
              Records[R].Words[2] = reg(V).Index;
            }
          }
        } else if (auto *AC = dyn_cast<CallInst>(&I);
                   AC && AggInfo &&
                   (AggInfo->AggCallArgSlots.count(AC) ||
                    AggInfo->AggCallRetSlots.count(AC))) {
          unsigned HIdx = handler(Kind::AggCall, AC);
          unsigned R = append(HIdx);
          unsigned DstCount = aggFlatCount(AC->getType(), AllowFP);
          if (safeFlatAggregateType(AC->getType(), AllowFP)) {
            const auto &Slots = AggInfo->AggCallRetSlots.find(AC)->second;
            for (unsigned K = 0; K != DstCount; ++K)
              Records[R].Words[1 + K] = reg(Slots[K]).Index;
          } else if (DstCount == 1) {
            Records[R].Words[1] = reg(AC).Index;
          }
          unsigned WordPos = 1 + DstCount;
          const auto &ArgSlots = AggInfo->AggCallArgSlots.find(AC)->second;
          for (unsigned O = 0; O != AC->getNumOperands(); ++O) {
            if (fixedCallOperand(*AC, O, EnableOpaqueDispatch))
              continue;
            for (Value *SV : ArgSlots[O])
              Records[R].Words[WordPos++] = reg(SV).Index;
          }
        } else if (auto *Inv = dyn_cast<InvokeInst>(&I)) {
          LandingPadInst *LP =
              Mode == EhMode::Itanium
                  ? cast<LandingPadInst>(
                        &*Inv->getUnwindDest()->getFirstNonPHIIt())
                  : nullptr;
          BasicBlock *CleanupBB =
              Mode == EhMode::MsvcEH ? Inv->getUnwindDest() : nullptr;
          InvokeLayout L = computeInvokeLayout(*Inv, LP, AllowFP);
          unsigned HIdx = handler(Kind::Invoke, Inv, nullptr, false, false,
                                  nullptr, nullptr, false, LP, CleanupBB);
          unsigned R = append(HIdx);
          Edges.push_back({&BB, Inv->getNormalDest(), R, 1});
          if (LP) {
            Edges.push_back({&BB, Inv->getUnwindDest(), R, 2});
          } else {
            Records[R].Words[2] = 0;
          }
          if (!Inv->getType()->isVoidTy()) {
            if (safeFlatAggregateType(Inv->getType(), AllowFP)) {
              const auto &Slots = AggInfo->InvokeRetSlots.find(Inv)->second;
              for (unsigned K = 0; K != L.RetCount; ++K)
                Records[R].Words[L.RetStart + K] = reg(Slots[K]).Index;
            } else {
              Records[R].Words[L.RetStart] = reg(Inv).Index;
            }
          }
          if (LP) {
            if (safeFlatAggregateType(LP->getType(), AllowFP)) {
              const auto &Slots = AggInfo->LandingPadSlots.find(LP)->second;
              for (unsigned K = 0; K != L.LpCount; ++K)
                Records[R].Words[L.LpStart + K] = reg(Slots[K]).Index;
            } else {
              Records[R].Words[L.LpStart] = reg(LP).Index;
            }
          }
          if (L.CalleeWord != 0)
            Records[R].Words[L.CalleeWord] =
                reg(Inv->getCalledOperand()).Index;
          unsigned ArgWord = L.ArgsStart;
          if (AggInfo) {
            auto ArgIt = AggInfo->InvokeArgSlots.find(Inv);
            if (ArgIt != AggInfo->InvokeArgSlots.end()) {
              for (unsigned A = 0; A != Inv->arg_size(); ++A)
                for (Value *SV : ArgIt->second[A])
                  Records[R].Words[ArgWord++] = reg(SV).Index;
            } else {
              for (unsigned A = 0; A != Inv->arg_size(); ++A)
                Records[R].Words[ArgWord++] = reg(Inv->getArgOperand(A)).Index;
            }
          } else {
            for (unsigned A = 0; A != Inv->arg_size(); ++A)
              Records[R].Words[ArgWord++] = reg(Inv->getArgOperand(A)).Index;
          }
        } else if (auto *Res = dyn_cast<ResumeInst>(&I)) {
          Type *ResTy = Res->getValue()->getType();
          unsigned R = append(handler(Kind::Resume, nullptr, ResTy));
          if (safeFlatAggregateType(ResTy, AllowFP)) {
            const auto &Fields = AggInfo->ResumeFields.find(Res)->second;
            for (unsigned K = 0; K != Fields.size(); ++K)
              Records[R].Words[2 + K] = reg(Fields[K]).Index;
          } else {
            Records[R].Words[2] = reg(Res->getValue()).Index;
          }
        } else if (isa<UnreachableInst>(I)) {
          append(handler(Kind::Unreachable));
        } else {
          unsigned HIdx =
              (EnableHandlerDiversify &&
               isDiversifiableBinary(I, Defined, EnableOpaqueDispatch))
                  ? diversifiedOperationHandler(I)
                  : handler(Kind::Operation, &I, nullptr,
                            EnableHandlerNonlinear &&
                                isCubicEqICmp(I, Defined, EnableOpaqueDispatch),
                            shouldCheckEqIntegrity(I), nullptr, nullptr,
                            EnableOpaqueDispatch && isa<ICmpInst>(I) &&
                                LoopBlocks.contains(I.getParent()),
                            nullptr, nullptr,
                            EnableOpaqueDispatch && isa<ICmpInst>(I) &&
                                HotLoopBlocks.contains(I.getParent()));
          unsigned R = append(HIdx);
          if (Handlers[HIdx].DiversifyFirst)
            ++DiversifiedSites;
          if (!I.getType()->isVoidTy())
            Records[R].Words[1] = reg(&I).Index;
          for (unsigned O = 0; O != I.getNumOperands(); ++O)
            if (!fixedCallOperand(I, O, EnableOpaqueDispatch) &&
                !foldedConstICmpOperand(I, O, FoldConstICmp))
              Records[R].Words[2 + O] = reg(I.getOperand(O)).Index;
        }
        if (Failure != Success)
          return Failure;
      }
    }

    for (const Edge &E : Edges) {
      if (!E.EmitPhis || E.To->phis().empty()) {
        Records[E.RecordIndex].Words[E.Word] = BlockPC.lookup(E.To);
        continue;
      }
      CurrentMember = (IsSharedEngine && !MemberBcKeys.empty())
                          ? readBlockMember(*E.From)
                          : -1;
      if (EnableOpaqueDispatch) {
        CurrentLoopDepth = static_cast<uint8_t>(std::min(
            {BlockLoopDepth.lookup(E.From), BlockLoopDepth.lookup(E.To), 15u}));
        unsigned StartPC = 0;
        Reason ER = EmitOpaquePhiEdge(E.From, E.To, false, StartPC);
        if (ER != Success)
          return ER;
        Records[E.RecordIndex].Words[E.Word] = StartPC;
        continue;
      }
      unsigned Needed = 1;
      for (PHINode &P : E.To->phis()) {
        (void)P;
        Needed += 2;
      }
      if (Needed > maxRecords() - Records.size())
        return BytecodeBudget;
      Records[E.RecordIndex].Words[E.Word] = Records.size();
      // Each edge first snapshots every incoming value. Only then may a PHI
      // destination be overwritten: loops can swap or rotate their registers.
      for (PHINode &P : E.To->phis())
        copy(P.getType(), reg(P.getIncomingValueForBlock(E.From)), Scratch.lookup(&P));
      for (PHINode &P : E.To->phis())
        copy(P.getType(), Scratch.lookup(&P), reg(&P));
      unsigned R = append(handler(Kind::Jump));
      Records[R].Words[2] = BlockPC.lookup(E.To);
      if (Failure != Success)
        return Failure;
    }
    compactRegisters();
    if (Slots > maxRegisters())
      return RegisterBudget;
    return Success;
  }

  // Validate every compiler-generated index before constructing any IR. A
  // register's pool is implied by its handler's exact operand/result type.
  bool validate() const {
    auto ValidReg = [&](Type *T, uint32_t R) {
      for (const Pool &P : Pools)
        if (P.Ty == T)
          return R < P.Count;
      return false;
    };
    for (unsigned N = 0; N != Records.size(); ++N) {
      const Record &R = Records[N];
      if (R.HandlerIndex >= Handlers.size())
        return false;
      const Handler &H = Handlers[R.HandlerIndex];
      switch (H.K) {
      case Kind::SuperDag: {
        size_t M = H.Dag.OutputTypes.size();
        size_t KLen = H.Dag.InputTypes.size();
        if (M == 0 || M + KLen > RecordWords - 1 || N + 1 == Records.size())
          return false;
        for (size_t J = 0; J != M; ++J)
          if (!ValidReg(H.Dag.OutputTypes[J], R.Words[1 + J]))
            return false;
        for (size_t K = 0; K != KLen; ++K)
          if (!ValidReg(H.Dag.InputTypes[K], R.Words[1 + M + K]))
            return false;
        break;
      }
      case Kind::SuperDagBranch: {
        size_t M = H.Dag.OutputTypes.size();
        size_t KLen = H.Dag.InputTypes.size();
        if (M + KLen > RecordWords - 3)
          return false;
        for (size_t J = 0; J != M; ++J)
          if (!ValidReg(H.Dag.OutputTypes[J], R.Words[1 + J]))
            return false;
        for (size_t K = 0; K != KLen; ++K)
          if (!ValidReg(H.Dag.InputTypes[K], R.Words[1 + M + K]))
            return false;
        if (R.Words[1 + M + KLen] >= Records.size() ||
            R.Words[2 + M + KLen] >= Records.size())
          return false;
        break;
      }
      case Kind::SuperDagRet: {
        size_t KLen = H.Dag.InputTypes.size();
        if (!H.Dag.OutputTypes.empty() || KLen > RecordWords - 1 ||
            H.Ty != F.getReturnType())
          return false;
        for (size_t K = 0; K != KLen; ++K)
          if (!ValidReg(H.Dag.InputTypes[K], R.Words[1 + K]))
            return false;
        break;
      }
      case Kind::SuperLoadBranch:
        if (!ValidReg(H.Ty2, R.Words[1]) ||
            (!foldedConstICmpOperand(*H.Source, 1 - H.Forward, FoldConstICmp) &&
             !ValidReg(H.Ty, R.Words[3])) ||
            R.Words[4] >= Records.size() || R.Words[5] >= Records.size())
          return false;
        break;
      case Kind::SuperLoad2Branch:
        if (!ValidReg(H.Ty2, R.Words[1]) || !ValidReg(H.Ty2, R.Words[3]) ||
            R.Words[5] >= Records.size() || R.Words[6] >= Records.size())
          return false;
        break;
      case Kind::VLoadMaskedTable:
        if (!ValidReg(H.Ty, R.Words[1]) || !ValidReg(H.Ty2, R.Words[2]) ||
            R.Words[3] >= MaskedTables.size() || N + 1 == Records.size())
          return false;
        break;
      case Kind::SuperLoad:
        if (!ValidReg(H.PostCast ? H.PostCast->getType() : H.Second->getType(),
                      R.Words[1]) ||
            N + 1 == Records.size())
          return false;
        if (H.PreBinOp) {
          if (!ValidReg(H.Source->getOperand(0)->getType(), R.Words[2]) ||
              !ValidReg(H.PreBinOp->getOperand(0)->getType(), R.Words[3]) ||
              !ValidReg(H.PreBinOp->getOperand(1)->getType(), R.Words[4]))
            return false;
        } else {
          for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
            if (!fixedOperand(*H.Source, O)) {
              Type *OpTy = (O == 1 && H.PreCast)
                               ? H.PreCast->getOperand(0)->getType()
                               : H.Source->getOperand(O)->getType();
              if (!ValidReg(OpTy, R.Words[2 + O]))
                return false;
            }
        }
        break;
      case Kind::SuperStore:
        if (!ValidReg(cast<StoreInst>(H.Second)->getValueOperand()->getType(),
                      R.Words[1]) ||
            N + 1 == Records.size())
          return false;
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedOperand(*H.Source, O)) {
            Type *OpTy = (O == 1 && H.PreCast)
                             ? H.PreCast->getOperand(0)->getType()
                             : H.Source->getOperand(O)->getType();
            if (!ValidReg(OpTy, R.Words[2 + O]))
              return false;
          }
        break;
      case Kind::SuperLoadImm:
        if (!ValidReg(H.PostCast ? H.PostCast->getType() : H.Second->getType(),
                      R.Words[1]) ||
            !ValidReg(H.Source->getOperand(0)->getType(), R.Words[2]) ||
            N + 1 == Records.size())
          return false;
        break;
      case Kind::SuperStoreImm:
        if (!ValidReg(cast<StoreInst>(H.Second)->getValueOperand()->getType(),
                      R.Words[1]) ||
            !ValidReg(H.Source->getOperand(0)->getType(), R.Words[2]) ||
            N + 1 == Records.size())
          return false;
        break;
      case Kind::SuperGepCast:
        if (!ValidReg(H.Second->getType(), R.Words[1]) ||
            !ValidReg(H.Second->getOperand(0)->getType(), R.Words[2]) ||
            !ValidReg(H.Source->getOperand(0)->getType(), R.Words[3]) ||
            N + 1 == Records.size())
          return false;
        break;
      case Kind::SuperMemPostInc:
        if (!ValidReg(H.Ty, R.Words[1]) || !ValidReg(H.Ty2, R.Words[2]) ||
            N + 1 == Records.size())
          return false;
        break;
      case Kind::SuperBinary:
      case Kind::SuperBranch:
      case Kind::SuperSelect:
        if ((!foldedConstICmpOperand(*H.Source, 0, FoldConstICmp) &&
             !ValidReg(H.Source->getOperand(0)->getType(), R.Words[2])) ||
            (!foldedConstICmpOperand(*H.Source, 1, FoldConstICmp) &&
             !ValidReg(H.Source->getOperand(1)->getType(), R.Words[3])))
          return false;
        if (H.K == Kind::SuperBinary) {
          if (!ValidReg(H.Second->getType(), R.Words[1]) ||
              !ValidReg(H.Second->getOperand(1 - H.Forward)->getType(),
                        R.Words[4]) ||
              N + 1 == Records.size())
            return false;
        } else if (H.K == Kind::SuperSelect) {
          if (!ValidReg(H.Second->getType(), R.Words[1]) ||
              !ValidReg(H.Second->getType(), R.Words[4]) ||
              !ValidReg(H.Second->getType(), R.Words[5]) ||
              N + 1 == Records.size())
            return false;
        } else if (R.Words[4] >= Records.size() ||
                   R.Words[5] >= Records.size()) {
          return false;
        }
        break;
      case Kind::Operation:
        if (!H.Source->getType()->isVoidTy() &&
            !ValidReg(H.Source->getType(), R.Words[1]))
          return false;
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedCallOperand(*H.Source, O, EnableOpaqueDispatch) &&
              !foldedConstICmpOperand(*H.Source, O, FoldConstICmp) &&
              !ValidReg(H.Source->getOperand(O)->getType(), R.Words[2 + O]))
            return false;
        if (N + 1 == Records.size())
          return false;
        break;
      case Kind::AggCall: {
        unsigned DstCount =
            aggFlatCount(H.Source->getType(), EnableOpaqueDispatch);
        if (1 + DstCount > RecordWords)
          return false;
        if (safeFlatAggregateType(H.Source->getType(), EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != DstCount; ++K)
            if (!ValidReg(aggElementType(H.Source->getType(), K),
                          R.Words[1 + K]))
              return false;
        } else if (DstCount == 1) {
          if (!ValidReg(H.Source->getType(), R.Words[1]))
            return false;
        }
        unsigned WordPos = 1 + DstCount;
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O) {
          if (fixedCallOperand(*H.Source, O, EnableOpaqueDispatch))
            continue;
          Type *OpTy = H.Source->getOperand(O)->getType();
          if (safeFlatAggregateType(OpTy, EnableOpaqueDispatch)) {
            for (unsigned K = 0; K != aggNumElements(OpTy); ++K) {
              if (WordPos >= RecordWords ||
                  !ValidReg(aggElementType(OpTy, K), R.Words[WordPos++]))
                return false;
            }
          } else {
            if (WordPos >= RecordWords || !ValidReg(OpTy, R.Words[WordPos++]))
              return false;
          }
        }
        if (N + 1 == Records.size())
          return false;
        break;
      }
      case Kind::Copy:
        if (!ValidReg(H.Ty, R.Words[1]) || !ValidReg(H.Ty, R.Words[2]) ||
            N + 1 == Records.size())
          return false;
        break;
      case Kind::CopyJump:
        if (!ValidReg(H.Ty, R.Words[1]) || !ValidReg(H.Ty, R.Words[2]) ||
            R.Words[3] >= Records.size())
          return false;
        break;
      case Kind::Copy2:
        if (!ValidReg(H.Ty, R.Words[1]) || !ValidReg(H.Ty, R.Words[2]) ||
            !ValidReg(H.Ty2, R.Words[3]) || !ValidReg(H.Ty2, R.Words[4]) ||
            N + 1 == Records.size())
          return false;
        break;
      case Kind::Copy2Jump:
        if (!ValidReg(H.Ty, R.Words[1]) || !ValidReg(H.Ty, R.Words[2]) ||
            !ValidReg(H.Ty2, R.Words[3]) || !ValidReg(H.Ty2, R.Words[4]) ||
            R.Words[5] >= Records.size())
          return false;
        break;
      case Kind::Copy3:
        if (!ValidReg(H.Ty, R.Words[1]) || !ValidReg(H.Ty, R.Words[2]) ||
            !ValidReg(H.Ty2, R.Words[3]) || !ValidReg(H.Ty2, R.Words[4]) ||
            !ValidReg(H.Ty3, R.Words[5]) || !ValidReg(H.Ty3, R.Words[6]) ||
            N + 1 == Records.size())
          return false;
        break;
      case Kind::Copy3Jump:
        if (!ValidReg(H.Ty, R.Words[1]) || !ValidReg(H.Ty, R.Words[2]) ||
            !ValidReg(H.Ty2, R.Words[3]) || !ValidReg(H.Ty2, R.Words[4]) ||
            !ValidReg(H.Ty3, R.Words[5]) || !ValidReg(H.Ty3, R.Words[6]) ||
            R.Words[7] >= Records.size())
          return false;
        break;
      case Kind::Jump:
        if (R.Words[2] >= Records.size())
          return false;
        break;
      case Kind::BcKeyJump:
        if (R.Words[1] > 3 || R.Words[3] >= Records.size())
          return false;
        break;
      case Kind::Branch:
        if (!ValidReg(Type::getInt1Ty(F.getContext()), R.Words[2]) ||
            R.Words[3] >= Records.size() || R.Words[4] >= Records.size())
          return false;
        break;
      case Kind::SwitchCase: {
        auto *Ty = dyn_cast<IntegerType>(H.Ty);
        uint64_t Bits = uint64_t{R.Words[3]} | (uint64_t{R.Words[4]} << 32);
        if (!Ty || Ty->getBitWidth() > 64 ||
            !ValidReg(Ty, R.Words[2]) || R.Words[5] >= Records.size() ||
            R.Words[6] >= Records.size() ||
            (Ty->getBitWidth() < 64 && (Bits >> Ty->getBitWidth()) != 0))
          return false;
        break;
      }
      case Kind::SwitchCasePf: {
        auto *Ty = dyn_cast<IntegerType>(H.Ty);
        if (!Ty || (Ty->getBitWidth() != 32 && Ty->getBitWidth() != 64) ||
            !ValidReg(Ty, R.Words[2]) ||
            R.Words[3] >= SwitchPfEntries.size() ||
            R.Words[5] >= Records.size() || R.Words[6] >= Records.size())
          return false;
        break;
      }
      case Kind::SwitchDense: {
        auto *Ty = dyn_cast<IntegerType>(H.Ty);
        if (!Ty || Ty->getBitWidth() < 2 || Ty->getBitWidth() > 64 ||
            !ValidReg(Ty, R.Words[2]) || R.Words[3] < 2 || R.Words[3] > 11 ||
            R.Words[4] >= Records.size())
          return false;
        for (uint32_t K = 0; K != R.Words[3]; ++K)
          if (R.Words[5 + K] >= Records.size())
            return false;
        break;
      }
      case Kind::Return:
        if (safeFlatAggregateType(H.Ty, EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != aggNumElements(H.Ty); ++K)
            if (!ValidReg(aggElementType(H.Ty, K), R.Words[2 + K]))
              return false;
        } else if (EnableOpaqueDispatch && H.Ty->isIntegerTy(128)) {
          Type *I64Ty = Type::getInt64Ty(F.getContext());
          if (!ValidReg(I64Ty, R.Words[2]) || !ValidReg(I64Ty, R.Words[3]))
            return false;
        } else if (!H.Ty->isVoidTy() && !ValidReg(H.Ty, R.Words[2])) {
          return false;
        }
        break;
      case Kind::Invoke: {
        const auto *Inv = dyn_cast_or_null<InvokeInst>(H.Source);
        const auto *LP = dyn_cast_or_null<LandingPadInst>(H.Second);
        if (!Inv || (!LP && !H.UnwindCleanupBB) || (LP && H.UnwindCleanupBB))
          return false;
        InvokeLayout L = computeInvokeLayout(*Inv, LP, EnableOpaqueDispatch);
        if (!L.Valid || R.Words[1] >= Records.size() ||
            (LP && R.Words[2] >= Records.size()))
          return false;
        for (unsigned K = 0; K != L.RetCount; ++K)
          if (!ValidReg(L.RetTypes[K], R.Words[L.RetStart + K]))
            return false;
        for (unsigned K = 0; K != L.LpCount; ++K)
          if (!ValidReg(L.LpTypes[K], R.Words[L.LpStart + K]))
            return false;
        if (L.CalleeWord != 0 &&
            !ValidReg(Inv->getCalledOperand()->getType(),
                      R.Words[L.CalleeWord]))
          return false;
        for (unsigned K = 0; K != L.ArgTypes.size(); ++K)
          if (!ValidReg(L.ArgTypes[K], R.Words[L.ArgsStart + K]))
            return false;
        break;
      }
      case Kind::Resume:
        if (!H.Ty || !isSupportedLandingPadType(H.Ty))
          return false;
        if (safeFlatAggregateType(H.Ty, EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != aggNumElements(H.Ty); ++K)
            if (!ValidReg(aggElementType(H.Ty, K), R.Words[2 + K]))
              return false;
        } else if (!ValidReg(H.Ty, R.Words[2])) {
          return false;
        }
        break;
      case Kind::Unreachable:
        break;
      }
    }
    return !Records.empty() && Records.size() <= maxRecords() &&
           Slots <= maxRegisters() && DiversifiedOps <= maxDiversifiedOps();
  }
};

// SplitMix64 specifies the mapping independently of stdlib RNG implementations.
uint64_t nextRandom(uint64_t &State) {
  uint64_t Z = (State += UINT64_C(0x9e3779b97f4a7c15));
  Z = (Z ^ (Z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  Z = (Z ^ (Z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return Z ^ (Z >> 31);
}

// Seeded 2-variable linear MBA synthesis matching advanced_mba.rs: choose
// three free Boolean basis masks with nonzero small coefficients and solve the
// four minterm residuals so every bit row matches the source operation mod 2^W.
uint64_t coeffModWidth(int64_t C, unsigned Width) {
  uint64_t Raw = static_cast<uint64_t>(C);
  return Width < 64 ? (Raw & ((UINT64_C(1) << Width) - 1)) : Raw;
}

void synthesizeLinearMba(unsigned Opcode, unsigned Width, uint64_t &DivSeed,
                         const std::array<int64_t, 16> *Avoid,
                         std::array<int64_t, 16> &OutCoeffs) {
  static constexpr std::array<uint8_t, 10> BaseFree = {3,  5,  6,  7,  9,
                                                       10, 11, 12, 13, 14};
  static constexpr std::array<int64_t, 14> Palette = {
      -7, -6, -5, -4, -3, -2, -1, 1, 2, 3, 4, 5, 6, 7};
  std::array<int64_t, 4> BaseResidual{};
  switch (Opcode) {
  case Instruction::Add:
    BaseResidual = {0, 1, 1, 2};
    break;
  case Instruction::Sub:
    BaseResidual = {0, -1, 1, 0};
    break;
  case Instruction::Xor:
    BaseResidual = {0, 1, 1, 0};
    break;
  case Instruction::And:
    BaseResidual = {0, 0, 0, 1};
    break;
  case Instruction::Or:
    BaseResidual = {0, 1, 1, 1};
    break;
  default:
    llvm_unreachable("diversified binary handler restricted to add/sub/xor/and/or");
  }

  std::array<int64_t, 16> Best{};
  for (unsigned Attempt = 0; Attempt != 16; ++Attempt) {
    std::array<uint8_t, 10> Masks = BaseFree;
    for (unsigned I = Masks.size() - 1; I > 0; --I) {
      unsigned J = static_cast<unsigned>(nextRandom(DivSeed) % (I + 1));
      std::swap(Masks[I], Masks[J]);
    }
    std::array<int64_t, 4> Residual = BaseResidual;
    std::array<int64_t, 16> Coeffs{};
    for (unsigned K = 0; K != 3; ++K) {
      uint8_t Mask = Masks[K];
      int64_t C = Palette[nextRandom(DivSeed) % Palette.size()];
      Coeffs[Mask] = C;
      for (unsigned Row = 0; Row != 4; ++Row)
        Residual[Row] -= C * static_cast<int64_t>((Mask >> Row) & 1);
    }
    for (unsigned Row = 0; Row != 4; ++Row)
      Coeffs[1u << Row] = Residual[Row];

    unsigned Active = 0;
    bool Differs = (Avoid == nullptr);
    for (unsigned M = 0; M != 16; ++M) {
      uint64_t Norm = coeffModWidth(Coeffs[M], Width);
      if (Norm != 0)
        ++Active;
      if (Avoid && Norm != coeffModWidth((*Avoid)[M], Width))
        Differs = true;
    }
    Best = Coeffs;
    if (Active >= 2 && Differs)
      break;
  }
  OutCoeffs = Best;
}

Value *emitBooleanMask(unsigned Mask, IRBuilder<> &B,
                       std::array<Value *, 16> &Cache) {
  if (Cache[Mask])
    return Cache[Mask];
  unsigned Left = 0;
  unsigned Right = 0;
  unsigned Op = 0;
  switch (Mask) {
  case 1:  Left = 14; Op = Instruction::Xor; break;
  case 2:  Left = 3;  Right = 10; Op = Instruction::And; break;
  case 3:  Left = 12; Op = Instruction::Xor; break;
  case 4:  Left = 12; Right = 5;  Op = Instruction::And; break;
  case 5:  Left = 10; Op = Instruction::Xor; break;
  case 6:  Left = 12; Right = 10; Op = Instruction::Xor; break;
  case 7:  Left = 8;  Op = Instruction::Xor; break;
  case 8:  Left = 12; Right = 10; Op = Instruction::And; break;
  case 9:  Left = 6;  Op = Instruction::Xor; break;
  case 11: Left = 3;  Right = 10; Op = Instruction::Or;  break;
  case 13: Left = 12; Right = 5;  Op = Instruction::Or;  break;
  case 14: Left = 12; Right = 10; Op = Instruction::Or;  break;
  default:
    llvm_unreachable("leaf Boolean values must be pre-cached");
  }
  Value *LHS = emitBooleanMask(Left, B, Cache);
  Value *Res = nullptr;
  if (Right != 0) {
    Value *RHS = emitBooleanMask(Right, B, Cache);
    if (Op == Instruction::And)
      Res = B.CreateAnd(LHS, RHS);
    else if (Op == Instruction::Or)
      Res = B.CreateOr(LHS, RHS);
    else
      Res = B.CreateXor(LHS, RHS);
  } else {
    Res = B.CreateNot(LHS);
  }
  Cache[Mask] = Res;
  return Res;
}

struct NonlinearPolyPair {
  uint64_t A0, A1, A2, TwoA2;
  uint64_t Q0, Q1, Q2, Q3;
};

static uint64_t widthMask64(unsigned Width) {
  return Width >= 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
}

static uint64_t invMod2W(uint64_t A, uint64_t Mask) {
  uint64_t X = 1;
  for (unsigned I = 0; I != 6; ++I)
    X = (X * ((2 - ((A * X) & Mask)) & Mask)) & Mask;
  return X;
}

static NonlinearPolyPair makeNonlinearPolyPair(unsigned Width,
                                               uint64_t &DivSeed) {
  const uint64_t Mask = widthMask64(Width);
  const unsigned Shift = (Width + 2) / 3;
  const uint64_t A0 = nextRandom(DivSeed) & Mask;
  const uint64_t A1 = (nextRandom(DivSeed) | 1) & Mask;
  const uint64_t C = (nextRandom(DivSeed) | 1) & Mask;
  const uint64_t A2 = (C << Shift) & Mask;
  const uint64_t TwoA2 = (A2 + A2) & Mask;

  const uint64_t B1 = invMod2W(A1, Mask);
  const uint64_t D = (B1 * A2) & Mask;
  const uint64_t D2 = (D * D) & Mask;
  const uint64_t B1_2 = (B1 * B1) & Mask;
  const uint64_t B1_3 = (B1_2 * B1) & Mask;
  const uint64_t A0_2 = (A0 * A0) & Mask;
  const uint64_t A0_3 = (A0_2 * A0) & Mask;

  const uint64_t DB1_2 = (D * B1_2) & Mask;
  const uint64_t D2B1_3 = (D2 * B1_3) & Mask;

  const uint64_t Q3 = (2 * D2B1_3) & Mask;
  const uint64_t Q2 = ((0 - DB1_2) - (6 * ((D2B1_3 * A0) & Mask))) & Mask;
  const uint64_t Q1 =
      ((B1 + (2 * ((DB1_2 * A0) & Mask))) + (6 * ((D2B1_3 * A0_2) & Mask))) &
      Mask;
  const uint64_t Q0 =
      (((0 - ((B1 * A0) & Mask)) - ((DB1_2 * A0_2) & Mask)) -
       (2 * ((D2B1_3 * A0_3) & Mask))) &
      Mask;
  return {A0, A1, A2, TwoA2, Q0, Q1, Q2, Q3};
}

Value *emitDiversifiedBinary(IRBuilder<> &B, unsigned Opcode, Value *LHS,
                             Value *RHS, uint64_t &DivSeed,
                             const std::array<int64_t, 16> *Avoid,
                             std::array<int64_t, 16> *OutCoeffs,
                             bool Nonlinear, uint64_t *NonlinearCount,
                             bool FreezeOperands = false) {
  if (FreezeOperands) {
    LHS = B.CreateFreeze(LHS, "vm.op.lhs.frz");
    RHS = B.CreateFreeze(RHS, "vm.op.rhs.frz");
  }
  auto *Ty = cast<IntegerType>(LHS->getType());
  unsigned Width = Ty->getBitWidth();
  std::array<int64_t, 16> Coeffs{};
  synthesizeLinearMba(Opcode, Width, DivSeed, Avoid, Coeffs);
  if (OutCoeffs)
    *OutCoeffs = Coeffs;
  std::array<uint8_t, 7> ActiveMasks{};
  unsigned Terms = 0;
  for (unsigned M = 0; M != 16; ++M) {
    if (coeffModWidth(Coeffs[M], Width) != 0)
      ActiveMasks[Terms++] = static_cast<uint8_t>(M);
  }
  for (unsigned I = Terms; I > 1; --I) {
    unsigned J = static_cast<unsigned>(nextRandom(DivSeed) % I);
    std::swap(ActiveMasks[I - 1], ActiveMasks[J]);
  }
  std::array<Value *, 16> Cache{};
  Cache[12] = LHS;
  Cache[10] = RHS;
  if (Nonlinear && Width >= 8 && Width <= 64 && Terms >= 2) {
    unsigned Split = Terms / 2;
    Value *U = nullptr;
    Value *V = nullptr;
    for (unsigned I = 0; I != Terms; ++I) {
      uint8_t Mask = ActiveMasks[I];
      Value *BoolVal = emitBooleanMask(Mask, B, Cache);
      uint64_t Norm = coeffModWidth(Coeffs[Mask], Width);
      Value *Term =
          (Norm == 1)
              ? BoolVal
              : B.CreateMul(BoolVal,
                            Width <= 64
                                ? ConstantInt::get(Ty, Norm)
                                : ConstantInt::getSigned(Ty, Coeffs[Mask]));
      if (I < Split)
        U = U ? B.CreateAdd(U, Term) : Term;
      else
        V = V ? B.CreateAdd(V, Term) : Term;
    }
    NonlinearPolyPair Poly = makeNonlinearPolyPair(Width, DivSeed);
    Value *CA0 = ConstantInt::get(Ty, Poly.A0);
    Value *CA1 = ConstantInt::get(Ty, Poly.A1);
    Value *CA2 = ConstantInt::get(Ty, Poly.A2);
    Value *CTwoA2 = ConstantInt::get(Ty, Poly.TwoA2);
    Value *PU = B.CreateAdd(
        B.CreateMul(B.CreateAdd(B.CreateMul(CA2, U), CA1), U), CA0);
    Value *Cross =
        B.CreateMul(B.CreateAdd(B.CreateAdd(B.CreateMul(CA2, V),
                                            B.CreateMul(CTwoA2, U)),
                                CA1),
                    V);
    Value *Z = B.CreateAdd(PU, Cross);
    Value *Res = B.CreateAdd(
        B.CreateMul(
            B.CreateAdd(
                B.CreateMul(
                    B.CreateAdd(B.CreateMul(ConstantInt::get(Ty, Poly.Q3), Z),
                                ConstantInt::get(Ty, Poly.Q2)),
                    Z),
                ConstantInt::get(Ty, Poly.Q1)),
            Z),
        ConstantInt::get(Ty, Poly.Q0));
    if (NonlinearCount)
      ++(*NonlinearCount);
    return Res;
  }
  Value *Sum = nullptr;
  for (unsigned I = 0; I != Terms; ++I) {
    uint8_t Mask = ActiveMasks[I];
    Value *BoolVal = emitBooleanMask(Mask, B, Cache);
    uint64_t Norm = coeffModWidth(Coeffs[Mask], Width);
    Value *Term =
        (Norm == 1)
            ? BoolVal
            : B.CreateMul(BoolVal,
                          Width <= 64
                              ? ConstantInt::get(Ty, Norm)
                              : ConstantInt::getSigned(Ty, Coeffs[Mask]));
    Sum = Sum ? B.CreateAdd(Sum, Term) : Term;
  }
  return Sum;
}

// Non-bijective (one-way) 64-bit keyed compression function for dark-branch
// preimage binding: `(H1 * H1)` squaring prevents algebraic inversion from the
// stored expected digest back to `L0 = (X & Mask) ^ P0` or secret `C`.
static uint64_t evalDarkBranchKey64(uint64_t L0, uint64_t Salt) {
  uint64_t M1 = (Salt | UINT64_C(1)) ^ UINT64_C(0x9e3779b97f4a7c15);
  uint64_t M2 = ((Salt >> 17) | UINT64_C(1)) ^ UINT64_C(0xbf58476d1ce4e5b9);
  uint64_t M3 = ((Salt >> 33) | UINT64_C(1)) ^ UINT64_C(0x94d049bb133111eb);
  uint64_t H0 = L0 ^ Salt;
  uint64_t H1 = H0 * M1;
  H1 ^= (H1 >> 29);
  uint64_t H2 = (H1 * M2) ^ (H1 * H1);
  H2 ^= (H2 >> 31);
  uint64_t H3 = (H2 * M3) ^ (H2 >> 27);
  return H3 ^ (H3 >> 33);
}

static Value *emitDarkBranchKey64(IRBuilder<> &B, Value *L0, uint64_t Salt) {
  IntegerType *I64 = B.getInt64Ty();
  uint64_t M1 = (Salt | UINT64_C(1)) ^ UINT64_C(0x9e3779b97f4a7c15);
  uint64_t M2 = ((Salt >> 17) | UINT64_C(1)) ^ UINT64_C(0xbf58476d1ce4e5b9);
  uint64_t M3 = ((Salt >> 33) | UINT64_C(1)) ^ UINT64_C(0x94d049bb133111eb);
  Value *H0 = B.CreateXor(L0, ConstantInt::get(I64, Salt), "vm.dk.h0");
  Value *H1 = B.CreateMul(H0, ConstantInt::get(I64, M1), "vm.dk.h1");
  H1 = B.CreateXor(H1, B.CreateLShr(H1, ConstantInt::get(I64, 29), "vm.dk.s1"),
                   "vm.dk.x1");
  Value *H2 = B.CreateXor(B.CreateMul(H1, ConstantInt::get(I64, M2), "vm.dk.m2"),
                          B.CreateMul(H1, H1, "vm.dk.sq"), "vm.dk.h2");
  H2 = B.CreateXor(H2, B.CreateLShr(H2, ConstantInt::get(I64, 31), "vm.dk.s2"),
                   "vm.dk.x2");
  Value *H3 = B.CreateMul(H2, ConstantInt::get(I64, M3), "vm.dk.m3");
  H3 = B.CreateXor(H3, B.CreateLShr(H2, ConstantInt::get(I64, 27), "vm.dk.s3"),
                   "vm.dk.x3");
  return B.CreateXor(H3, B.CreateLShr(H3, ConstantInt::get(I64, 33), "vm.dk.s4"),
                     "vm.dk.out");
}

struct DarkProof {
  Value *Delta64 = nullptr;
  bool MatchIsTrue = true;
};

struct Candidate {
  Function *Body = nullptr;
  Function *CreatedPfHelper = nullptr;
  Function *CreatedDynEqHelper = nullptr;
  SmallVector<Function *, 8> CreatedVmHelpers;
  unsigned TrapdoorSites = 0;
  uint64_t ThreadedDispatchSites = 0;
  uint64_t DarkBoundBranches = 0;
  uint64_t TableReencodeSites = 0;
  uint64_t RelHandlerTables = 0;
  uint64_t DecoyRecords = 0;
  uint64_t DecoyHandlers = 0;
  uint64_t StackBytecodeFunctions = 0;
  bool ThreadedDispatchInvalid = false;
  bool UseRelHandlerTable = false;
  BasicBlock *RelAnchor = nullptr;
  uint32_t RelOffBias = 0;
  GlobalVariable *Code = nullptr;
  GlobalVariable *NextTable = nullptr;
  GlobalVariable *HandlerTable = nullptr;
  SmallVector<GlobalVariable *, 24> ExtraGlobals;
  SmallVector<BasicBlock *, 64> HandlerSlots;
  Candidate() = default;
  Candidate(const Candidate &) = delete;
  Candidate &operator=(const Candidate &) = delete;
  void reset() {
    ThreadedDispatchInvalid = false;
    if (HandlerTable)
      HandlerTable->setInitializer(nullptr);
    for (GlobalVariable *GV : ExtraGlobals)
      if (GV)
        GV->setInitializer(nullptr);
    if (Body) {
      Body->dropAllReferences();
      Body->removeDeadConstantUsers();
      Body->eraseFromParent();
      Body = nullptr;
    }
    if (HandlerTable) {
      HandlerTable->eraseFromParent();
      HandlerTable = nullptr;
    }
    if (Code) {
      Code->eraseFromParent();
      Code = nullptr;
    }
    if (NextTable) {
      NextTable->eraseFromParent();
      NextTable = nullptr;
    }
    for (GlobalVariable *GV : ExtraGlobals)
      if (GV)
        GV->eraseFromParent();
    ExtraGlobals.clear();
    if (CreatedPfHelper && CreatedPfHelper->use_empty()) {
      CreatedPfHelper->eraseFromParent();
      CreatedPfHelper = nullptr;
    }
    if (CreatedDynEqHelper && CreatedDynEqHelper->use_empty()) {
      CreatedDynEqHelper->eraseFromParent();
      CreatedDynEqHelper = nullptr;
    }
    Module *HelperMod = nullptr;
    for (Function *Helper : CreatedVmHelpers) {
      if (Helper) {
        HelperMod = Helper->getParent();
        if (Helper->use_empty())
          Helper->eraseFromParent();
      }
    }
    CreatedVmHelpers.clear();
    if (HelperMod) {
      bool AnyVmHelperLeft = false;
      for (const Function &MF : *HelperMod) {
        if (MF.getName().starts_with("__lyra_vm_")) {
          AnyVmHelperLeft = true;
          break;
        }
      }
      if (!AnyVmHelperLeft)
        if (NamedMDNode *NMD =
                HelperMod->getNamedMetadata("lyra.vm.helper_seed"))
          HelperMod->eraseNamedMetadata(NMD);
    }
    HandlerSlots.clear();
    TrapdoorSites = 0;
  }
  ~Candidate() { reset(); }
};

// Per-module seeded transport parameters for all shared cold VM helpers
// (`@__lyra_vm_read_*`, `@__lyra_vm_read_f_*`, `@__lyra_vm_write_*`, and
// `@__lyra_vm_a2b_*`). Eliminates every fixed cross-binary helper multiplier,
// additive bias, and rotation amount while keeping multi-layer annotated passes
// on the same module synchronized via transactional `!lyra.vm.helper_seed`.
struct VmHelperParams {
  uint64_t Seed = 0;
  uint64_t ReadMul[3] = {};
  uint64_t ReadAdd[3] = {};
  unsigned ReadRot[3][4] = {};
  uint64_t ReadSaltMul[3] = {};
  uint64_t ReadSaltAdd[3] = {};
  uint64_t WriteMul[3] = {};
  uint64_t WriteAdd[3] = {};
  unsigned WriteRot[3][4] = {};
  uint64_t FieldKeyMulA[3] = {};
  uint64_t FieldKeyMulB[3] = {};
  uint64_t WriteKeyMulIdx[3] = {};
  uint64_t WriteKeyMulBnt[3] = {};
  uint64_t A2BMulA[3] = {};
  uint64_t A2BMulB[3] = {};
  uint64_t A2BMulM[3] = {};

  // Permuted + affine-XOR encrypted stack context layouts (`vm.rctx32`,
  // `vm.rctx64`, `vm.wctx`, and scalar fields `vm.pctx[4..7]`), eliminating
  // plaintext contiguous key rings from passive `process_vm_readv` snapshots.
  unsigned RCtxPerm[8] = {0, 1, 2, 3, 4, 5, 6, 7};
  uint64_t RCtxXor[8] = {};
  uint64_t RCtxMul[8] = {};
  uint64_t RCtxInvMul32[8] = {};
  uint64_t RCtxInvMul64[8] = {};
  uint64_t RCtxAdd[8] = {};

  unsigned WCtxPerm[6] = {0, 1, 2, 3, 4, 5};
  uint64_t WCtxXor[6] = {};
  uint64_t WCtxMul[6] = {};
  uint64_t WCtxInvMul64[6] = {};
  uint64_t WCtxAdd[6] = {};

  uint64_t PCtxXor[4] = {};
  uint64_t PCtxMul[4] = {};
  uint64_t PCtxInvMul32[4] = {};
  uint64_t PCtxInvMul64[4] = {};
  uint64_t PCtxAdd[4] = {};

  // Per-module seeded 2-round nonlinear Feistel / XorM shifts & multipliers
  // plus seeded NonceBias / Rot / AddM algebra (eliminating hardcoded
  // `(13, 29)` / `(15, 27)` shifts and fixed offline register decoders).
  unsigned FeistelSh32 = 13;
  unsigned FeistelSh64 = 29;
  unsigned FeistelSh2_32 = 11;
  unsigned FeistelSh2_64 = 23;
  uint64_t FeistelSalt = 0;
  uint64_t FeistelMul2 = 1;

  unsigned XorSh32 = 15;
  unsigned XorSh64 = 27;
  unsigned XorSh2_32 = 11;
  unsigned XorSh2_64 = 21;
  uint64_t XorMul2 = 1;

  unsigned NonceBiasMode = 0;
  uint64_t NonceBiasSalt = 0;
  uint64_t NonceBiasMul = 1;
  uint64_t NonceBiasInv32 = 1;
  uint64_t NonceBiasInv64 = 1;

  uint64_t RotSalt = 0;
  unsigned AddMMode = 0;
  uint64_t AddMSalt = 0;

  static uint64_t maskBits(unsigned Bits) {
    return Bits >= 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Bits) - 1);
  }
  static unsigned widthIdx(unsigned Bits) {
    return Bits == 8 ? 0u : Bits == 16 ? 1u : Bits == 32 ? 2u : 3u;
  }
  uint64_t readMul(unsigned V, unsigned Bits) const {
    return (ReadMul[V % 3] | UINT64_C(1)) & maskBits(Bits);
  }
  uint64_t readAdd(unsigned V, unsigned Bits) const {
    return ReadAdd[V % 3] & maskBits(Bits);
  }
  unsigned readRot(unsigned V, unsigned Bits) const {
    return ReadRot[V % 3][widthIdx(Bits)];
  }
  uint64_t readSaltMul(unsigned V, unsigned Bits) const {
    return (ReadSaltMul[V % 3] | UINT64_C(1)) & maskBits(Bits);
  }
  uint64_t readSaltAdd(unsigned V, unsigned Bits) const {
    return ReadSaltAdd[V % 3] & maskBits(Bits);
  }
  uint64_t writeMul(unsigned V, unsigned Bits) const {
    return (WriteMul[V % 3] | UINT64_C(1)) & maskBits(Bits);
  }
  uint64_t writeAdd(unsigned V, unsigned Bits) const {
    return WriteAdd[V % 3] & maskBits(Bits);
  }
  unsigned writeRot(unsigned V, unsigned Bits) const {
    return WriteRot[V % 3][widthIdx(Bits)];
  }
  uint64_t fieldKeyMulA(unsigned V, unsigned Bits) const {
    return (FieldKeyMulA[V % 3] | UINT64_C(1)) & maskBits(Bits);
  }
  uint64_t fieldKeyMulB(unsigned V, unsigned Bits) const {
    return (FieldKeyMulB[V % 3] | UINT64_C(1)) & maskBits(Bits);
  }
  uint64_t writeKeyMulIdx(unsigned V, unsigned Bits) const {
    return (WriteKeyMulIdx[V % 3] | UINT64_C(1)) & maskBits(Bits);
  }
  uint64_t writeKeyMulBnt(unsigned V, unsigned Bits) const {
    return (WriteKeyMulBnt[V % 3] | UINT64_C(1)) & maskBits(Bits);
  }
  uint64_t a2bMulA(unsigned V, unsigned Bits) const {
    return (A2BMulA[V % 3] | UINT64_C(1)) & maskBits(Bits);
  }
  uint64_t a2bMulB(unsigned V, unsigned Bits) const {
    // Even multiplier so `MulA + MulB` is guaranteed odd (never cancels mod 2^W).
    return (A2BMulB[V % 3] & ~UINT64_C(1)) & maskBits(Bits);
  }
  uint64_t a2bMulM(unsigned V, unsigned Bits) const {
    return (A2BMulM[V % 3] | UINT64_C(1)) & maskBits(Bits);
  }
};

static uint64_t modInvOddBits(uint64_t A, unsigned Bits) {
  uint64_t Odd = A | UINT64_C(1);
  uint64_t X = 1;
  for (int I = 0; I < 6; ++I)
    X *= UINT64_C(2) - Odd * X;
  if (Bits < 64)
    X &= (UINT64_C(1) << Bits) - UINT64_C(1);
  return X;
}

static uint64_t genNonTrivialOdd64(uint64_t &S) {
  uint64_t V = nextRandom(S) | UINT64_C(1);
  // Ensure low 8/16/32 bits are never +/-1 or 0 so every truncation is non-trivial.
  if ((V & UINT64_C(0xFF)) == 1u || (V & UINT64_C(0xFF)) == 0xFFu)
    V ^= UINT64_C(0x2A);
  if ((V & UINT64_C(0xFFFF)) == 1u || (V & UINT64_C(0xFFFF)) == 0xFFFFu)
    V ^= UINT64_C(0x4C00);
  return V | UINT64_C(1);
}

static uint64_t genNonTrivialEven64(uint64_t &S) {
  uint64_t V = nextRandom(S) & ~UINT64_C(1);
  if ((V & UINT64_C(0xFF)) == 0u)
    V |= UINT64_C(0x36);
  return V & ~UINT64_C(1);
}

static unsigned genNonTrivialRot(uint64_t &S, unsigned Bits) {
  if (Bits == 8) {
    static constexpr unsigned kR[6] = {1u, 2u, 3u, 5u, 6u, 7u};
    return kR[nextRandom(S) % 6u];
  }
  if (Bits == 16) {
    unsigned R = 1u + static_cast<unsigned>(nextRandom(S) % 14u);
    return R >= 8u ? R + 1u : R;
  }
  if (Bits == 32) {
    unsigned R = 3u + static_cast<unsigned>(nextRandom(S) % 26u);
    return R >= 16u ? R + 1u : R;
  }
  unsigned R = 5u + static_cast<unsigned>(nextRandom(S) % 54u);
  return R >= 32u ? R + 1u : R;
}

static VmHelperParams deriveVmHelperParams(Module &M, uint64_t PassSeed) {
  uint64_t BaseSeed = 0;
  bool Found = false;
  if (NamedMDNode *NMD = M.getNamedMetadata("lyra.vm.helper_seed")) {
    if (NMD->getNumOperands() > 0) {
      if (MDNode *Node = NMD->getOperand(0)) {
        if (Node->getNumOperands() > 0) {
          if (auto *CM = dyn_cast_or_null<ConstantAsMetadata>(
                  Node->getOperand(0).get())) {
            if (auto *CI = dyn_cast<ConstantInt>(CM->getValue())) {
              BaseSeed = CI->getZExtValue();
              Found = true;
            }
          }
        }
      }
    }
  }
  if (!Found) {
    uint64_t Mix = PassSeed ^ UINT64_C(0x564d484c5054524e);
    BaseSeed = nextRandom(Mix);
  }
  VmHelperParams P;
  P.Seed = BaseSeed;
  uint64_t S = BaseSeed ^ UINT64_C(0x27d4eb2f165667c5);
  static constexpr unsigned kWidths[4] = {8u, 16u, 32u, 64u};
  for (unsigned V = 0; V != 3; ++V) {
    P.ReadMul[V] = genNonTrivialOdd64(S);
    P.ReadAdd[V] = genNonTrivialOdd64(S);
    P.ReadSaltMul[V] = genNonTrivialOdd64(S);
    P.ReadSaltAdd[V] = genNonTrivialOdd64(S);
    P.WriteMul[V] = genNonTrivialOdd64(S);
    P.WriteAdd[V] = genNonTrivialOdd64(S);
    P.FieldKeyMulA[V] = genNonTrivialOdd64(S);
    P.FieldKeyMulB[V] = genNonTrivialOdd64(S);
    P.WriteKeyMulIdx[V] = genNonTrivialOdd64(S);
    P.WriteKeyMulBnt[V] = genNonTrivialOdd64(S);
    P.A2BMulA[V] = genNonTrivialOdd64(S);
    P.A2BMulB[V] = genNonTrivialEven64(S);
    P.A2BMulM[V] = genNonTrivialOdd64(S);
    for (unsigned Wi = 0; Wi != 4; ++Wi) {
      P.ReadRot[V][Wi] = genNonTrivialRot(S, kWidths[Wi]);
      P.WriteRot[V][Wi] = genNonTrivialRot(S, kWidths[Wi]);
    }
  }
  // Derive encrypted/permuted stack-context parameters & 2-round Feistel/XorM
  // parameters from an independent sub-stream of `BaseSeed`.
  uint64_t CS = BaseSeed ^ UINT64_C(0x6c8e9cf570932bd5);
  for (unsigned K = 0; K != 8; ++K)
    P.RCtxPerm[K] = K;
  for (unsigned K = 7; K > 0; --K) {
    unsigned J = static_cast<unsigned>(nextRandom(CS) % (K + 1));
    std::swap(P.RCtxPerm[K], P.RCtxPerm[J]);
  }
  for (unsigned K = 0; K != 8; ++K) {
    P.RCtxXor[K] = genNonTrivialOdd64(CS);
    P.RCtxMul[K] = genNonTrivialOdd64(CS);
    P.RCtxInvMul32[K] = modInvOddBits(P.RCtxMul[K], 32);
    P.RCtxInvMul64[K] = modInvOddBits(P.RCtxMul[K], 64);
    P.RCtxAdd[K] = genNonTrivialOdd64(CS);
  }
  for (unsigned K = 0; K != 6; ++K)
    P.WCtxPerm[K] = K;
  for (unsigned K = 5; K > 0; --K) {
    unsigned J = static_cast<unsigned>(nextRandom(CS) % (K + 1));
    std::swap(P.WCtxPerm[K], P.WCtxPerm[J]);
  }
  for (unsigned K = 0; K != 6; ++K) {
    P.WCtxXor[K] = genNonTrivialOdd64(CS);
    P.WCtxMul[K] = genNonTrivialOdd64(CS);
    P.WCtxInvMul64[K] = modInvOddBits(P.WCtxMul[K], 64);
    P.WCtxAdd[K] = genNonTrivialOdd64(CS);
  }
  for (unsigned K = 0; K != 4; ++K) {
    P.PCtxXor[K] = genNonTrivialOdd64(CS);
    P.PCtxMul[K] = genNonTrivialOdd64(CS);
    P.PCtxInvMul32[K] = modInvOddBits(P.PCtxMul[K], 32);
    P.PCtxInvMul64[K] = modInvOddBits(P.PCtxMul[K], 64);
    P.PCtxAdd[K] = genNonTrivialOdd64(CS);
  }
  P.FeistelSh32 = 11u + static_cast<unsigned>(nextRandom(CS) % 9u);
  P.FeistelSh2_32 = 9u + static_cast<unsigned>(nextRandom(CS) % 9u);
  if (P.FeistelSh2_32 == P.FeistelSh32)
    P.FeistelSh2_32 = (P.FeistelSh2_32 == 17u) ? 9u : (P.FeistelSh2_32 + 1u);
  P.FeistelSh64 = 23u + static_cast<unsigned>(nextRandom(CS) % 13u);
  P.FeistelSh2_64 = 19u + static_cast<unsigned>(nextRandom(CS) % 15u);
  if (P.FeistelSh2_64 == P.FeistelSh64)
    P.FeistelSh2_64 = (P.FeistelSh2_64 == 33u) ? 19u : (P.FeistelSh2_64 + 1u);
  P.FeistelSalt = genNonTrivialOdd64(CS);
  P.FeistelMul2 = genNonTrivialOdd64(CS);

  P.XorSh32 = 11u + static_cast<unsigned>(nextRandom(CS) % 9u);
  P.XorSh2_32 = 9u + static_cast<unsigned>(nextRandom(CS) % 9u);
  if (P.XorSh2_32 == P.XorSh32)
    P.XorSh2_32 = (P.XorSh2_32 == 17u) ? 9u : (P.XorSh2_32 + 1u);
  P.XorSh64 = 23u + static_cast<unsigned>(nextRandom(CS) % 13u);
  P.XorSh2_64 = 19u + static_cast<unsigned>(nextRandom(CS) % 15u);
  if (P.XorSh2_64 == P.XorSh64)
    P.XorSh2_64 = (P.XorSh2_64 == 33u) ? 19u : (P.XorSh2_64 + 1u);
  P.XorMul2 = genNonTrivialOdd64(CS);

  P.NonceBiasMode = static_cast<unsigned>(nextRandom(CS) % 3u);
  P.NonceBiasSalt = genNonTrivialOdd64(CS);
  P.NonceBiasMul = genNonTrivialOdd64(CS);
  P.NonceBiasInv32 = modInvOddBits(P.NonceBiasMul, 32);
  P.NonceBiasInv64 = modInvOddBits(P.NonceBiasMul, 64);

  P.RotSalt = genNonTrivialOdd64(CS);
  P.AddMMode = static_cast<unsigned>(nextRandom(CS) % 3u);
  P.AddMSalt = genNonTrivialOdd64(CS);
  return P;
}

static Value *emitVmEncodeScalar(IRBuilder<> &B, Value *Raw, uint64_t XorC,
                                 uint64_t MulC, uint64_t /*AddC*/,
                                 const char *Pfx) {
  auto *ITy = cast<IntegerType>(Raw->getType());
  uint64_t Mask = VmHelperParams::maskBits(ITy->getBitWidth());
  Value *M = B.CreateMul(Raw, ConstantInt::get(ITy, MulC & Mask),
                         std::string(Pfx) + ".m");
  return B.CreateXor(M, ConstantInt::get(ITy, XorC & Mask),
                     std::string(Pfx) + ".e");
}

static Value *emitVmDecodeScalar(IRBuilder<> &B, Value *Enc, uint64_t XorC,
                                 uint64_t InvMulC, uint64_t /*AddC*/,
                                 const char *Name) {
  auto *ITy = cast<IntegerType>(Enc->getType());
  uint64_t Mask = VmHelperParams::maskBits(ITy->getBitWidth());
  Value *X = B.CreateXor(Enc, ConstantInt::get(ITy, XorC & Mask),
                         std::string(Name) + ".x");
  return B.CreateMul(X, ConstantInt::get(ITy, InvMulC & Mask), Name);
}

static Value *emitVmLoadRCtxKey(IRBuilder<> &B, Value *RCtxPtr,
                                IntegerType *NTy, unsigned LogicalSlot,
                                const VmHelperParams &HP, const char *Name) {
  unsigned Phys = HP.RCtxPerm[LogicalSlot];
  Value *Ptr = B.CreateInBoundsGEP(
      NTy, RCtxPtr, {ConstantInt::get(Type::getInt32Ty(B.getContext()), Phys)});
  Value *Enc = B.CreateLoad(NTy, Ptr, std::string(Name) + ".enc");
  uint64_t Inv = (NTy->getBitWidth() > 32) ? HP.RCtxInvMul64[LogicalSlot]
                                           : HP.RCtxInvMul32[LogicalSlot];
  return emitVmDecodeScalar(B, Enc, HP.RCtxXor[LogicalSlot], Inv,
                            HP.RCtxAdd[LogicalSlot], Name);
}

static Value *emitVmLoadWCtxKey(IRBuilder<> &B, Value *WCtxPtr,
                                unsigned LogicalSlot, const VmHelperParams &HP,
                                const char *Name) {
  LLVMContext &C = B.getContext();
  IntegerType *I64 = Type::getInt64Ty(C);
  unsigned Phys = HP.WCtxPerm[LogicalSlot];
  Value *Ptr = B.CreateInBoundsGEP(
      I64, WCtxPtr, {ConstantInt::get(Type::getInt32Ty(C), Phys)});
  Value *Enc = B.CreateLoad(I64, Ptr, std::string(Name) + ".enc");
  return emitVmDecodeScalar(B, Enc, HP.WCtxXor[LogicalSlot],
                            HP.WCtxInvMul64[LogicalSlot],
                            HP.WCtxAdd[LogicalSlot], Name);
}

static Value *emitVmLoadPCtxScalar(IRBuilder<> &B, StructType *PoolCtxTy,
                                   Value *PCtx, unsigned FieldIdx,
                                   IntegerType *ITy, const VmHelperParams &HP,
                                   const char *Name) {
  LLVMContext &C = B.getContext();
  IntegerType *I32 = Type::getInt32Ty(C);
  Value *Ptr = B.CreateInBoundsGEP(
      PoolCtxTy, PCtx,
      {ConstantInt::get(I32, 0), ConstantInt::get(I32, FieldIdx)});
  Value *Enc = B.CreateLoad(ITy, Ptr, std::string(Name) + ".enc");
  unsigned SIdx = FieldIdx - 4u;
  uint64_t Inv = (ITy->getBitWidth() > 32) ? HP.PCtxInvMul64[SIdx]
                                           : HP.PCtxInvMul32[SIdx];
  return emitVmDecodeScalar(B, Enc, HP.PCtxXor[SIdx], Inv, HP.PCtxAdd[SIdx],
                            Name);
}

static Value *emitVmFeistelHash(IRBuilder<> &B, Value *X, Value *FeistelMulN,
                                bool Wide, const VmHelperParams &HP,
                                const char *Pfx) {
  LLVMContext &C = B.getContext();
  IntegerType *NTy = Wide ? Type::getInt64Ty(C) : Type::getInt32Ty(C);
  uint64_t Mask = VmHelperParams::maskBits(NTy->getBitWidth());
  Value *XExt = X->getType() == NTy ? X : B.CreateZExt(X, NTy, std::string(Pfx) + ".fx");
  Value *XS = B.CreateXor(XExt, ConstantInt::get(NTy, HP.FeistelSalt & Mask),
                          std::string(Pfx) + ".fxs");
  Value *FM1 = B.CreateMul(XS, FeistelMulN, std::string(Pfx) + ".fm");
  return B.CreateXor(
      FM1,
      B.CreateLShr(FM1, ConstantInt::get(NTy, Wide ? HP.FeistelSh64 : HP.FeistelSh32),
                   std::string(Pfx) + ".fs"),
      std::string(Pfx) + ".fh");
}

static Value *emitVmXorM(IRBuilder<> &B, Value *BNT, Value *XorSaltN,
                         Value *XorMul1N, Value *SlotKey, bool Wide,
                         const VmHelperParams &HP, const char *Pfx) {
  LLVMContext &C = B.getContext();
  IntegerType *NTy = Wide ? Type::getInt64Ty(C) : Type::getInt32Ty(C);
  uint64_t Mask = VmHelperParams::maskBits(NTy->getBitWidth());
  Value *XM0 = B.CreateMul(B.CreateXor(BNT, XorSaltN, std::string(Pfx) + ".xmsx"),
                           XorMul1N, std::string(Pfx) + ".xm0");
  Value *XM1 = B.CreateXor(
      XM0,
      B.CreateLShr(XM0, ConstantInt::get(NTy, Wide ? HP.XorSh64 : HP.XorSh32),
                   std::string(Pfx) + ".xm1s"),
      std::string(Pfx) + ".xm1");
  Value *XM2 = B.CreateAdd(XM1, ConstantInt::get(NTy, HP.XorMul2 & Mask),
                           std::string(Pfx) + ".xm2");
  return B.CreateXor(XM2, SlotKey, std::string(Pfx) + ".xm3");
}

static Value *emitVmAddM(IRBuilder<> &B, Value *BNT, Value *XorSaltN,
                         Value *SlotKey, IntegerType *MTy, bool Wide,
                         const VmHelperParams &HP, const char *Pfx) {
  LLVMContext &C = B.getContext();
  IntegerType *NTy = Wide ? Type::getInt64Ty(C) : Type::getInt32Ty(C);
  Value *Mix = nullptr;
  if (HP.AddMMode == 0) {
    Mix = B.CreateMul(B.CreateAdd(BNT, XorSaltN, std::string(Pfx) + ".am0"),
                      SlotKey, std::string(Pfx) + ".mm");
  } else if (HP.AddMMode == 1) {
    Mix = B.CreateMul(B.CreateSub(BNT, XorSaltN, std::string(Pfx) + ".am0"),
                      SlotKey, std::string(Pfx) + ".mm");
  } else {
    Value *OddSk = B.CreateOr(SlotKey, ConstantInt::get(NTy, 1),
                              std::string(Pfx) + ".amo");
    Mix = B.CreateMul(B.CreateXor(BNT, XorSaltN, std::string(Pfx) + ".am0"),
                      OddSk, std::string(Pfx) + ".mm");
  }
  return Mix->getType() == MTy ? Mix : B.CreateTrunc(Mix, MTy, std::string(Pfx) + ".addm");
}

static Value *emitVmRot(IRBuilder<> &B, Value *BNT, Value *SlotKey,
                        IntegerType *MTy, bool Wide, const VmHelperParams &HP,
                        const char *Pfx) {
  LLVMContext &C = B.getContext();
  IntegerType *NTy = Wide ? Type::getInt64Ty(C) : Type::getInt32Ty(C);
  uint64_t Mask = VmHelperParams::maskBits(NTy->getBitWidth());
  Value *RK = B.CreateAdd(
      B.CreateXor(BNT, SlotKey, std::string(Pfx) + ".rk"),
      ConstantInt::get(NTy, HP.RotSalt & Mask), std::string(Pfx) + ".rks");
  return RK->getType() == MTy ? RK : B.CreateTrunc(RK, MTy, std::string(Pfx) + ".rot");
}

static Value *emitVmBiasedBNT(IRBuilder<> &B, Value *BNT, Value *SlotKey,
                              bool Wide, const VmHelperParams &HP,
                              const char *Pfx) {
  LLVMContext &C = B.getContext();
  IntegerType *NTy = Wide ? Type::getInt64Ty(C) : Type::getInt32Ty(C);
  uint64_t Mask = VmHelperParams::maskBits(NTy->getBitWidth());
  if (HP.NonceBiasMode == 0) {
    Value *T = B.CreateXor(BNT, ConstantInt::get(NTy, HP.NonceBiasSalt & Mask),
                           std::string(Pfx) + ".nbx");
    return B.CreateAdd(T, SlotKey, std::string(Pfx) + ".badd");
  }
  if (HP.NonceBiasMode == 1) {
    Value *T = B.CreateAdd(BNT, ConstantInt::get(NTy, HP.NonceBiasSalt & Mask),
                           std::string(Pfx) + ".nba");
    return B.CreateXor(T, SlotKey, std::string(Pfx) + ".badd");
  }
  Value *T = B.CreateMul(BNT, ConstantInt::get(NTy, HP.NonceBiasMul & Mask),
                         std::string(Pfx) + ".nbm");
  return B.CreateAdd(T, SlotKey, std::string(Pfx) + ".badd");
}

static Value *emitVmUnbiasBNT(IRBuilder<> &B, Value *Unh, Value *SlotKey,
                              bool Wide, const VmHelperParams &HP,
                              const char *Pfx) {
  LLVMContext &C = B.getContext();
  IntegerType *NTy = Wide ? Type::getInt64Ty(C) : Type::getInt32Ty(C);
  uint64_t Mask = VmHelperParams::maskBits(NTy->getBitWidth());
  if (HP.NonceBiasMode == 0) {
    Value *T = B.CreateSub(Unh, SlotKey, std::string(Pfx) + ".nbs");
    return B.CreateXor(T, ConstantInt::get(NTy, HP.NonceBiasSalt & Mask),
                       std::string(Pfx) + ".bnt");
  }
  if (HP.NonceBiasMode == 1) {
    Value *T = B.CreateXor(Unh, SlotKey, std::string(Pfx) + ".nbu");
    return B.CreateSub(T, ConstantInt::get(NTy, HP.NonceBiasSalt & Mask),
                       std::string(Pfx) + ".bnt");
  }
  uint64_t Inv = Wide ? HP.NonceBiasInv64 : HP.NonceBiasInv32;
  Value *T = B.CreateSub(Unh, SlotKey, std::string(Pfx) + ".nbs");
  return B.CreateMul(T, ConstantInt::get(NTy, Inv & Mask),
                     std::string(Pfx) + ".bnt");
}

static void persistVmHelperSeed(Module &M, uint64_t HelperSeed) {
  if (M.getNamedMetadata("lyra.vm.helper_seed"))
    return;
  LLVMContext &C = M.getContext();
  NamedMDNode *NMD = M.getOrInsertNamedMetadata("lyra.vm.helper_seed");
  Metadata *Op = ConstantAsMetadata::get(
      ConstantInt::get(Type::getInt64Ty(C), HelperSeed));
  NMD->addOperand(MDNode::get(C, {Op}));
}

// Shared per-module fastcc Kogge-Stone Additive-to-Boolean helper:
// computes `(u + w) ^ mout` in masked Boolean form without ever materializing
// `u + w` in a register. Outlining 32/64-bit A2B conversions collapses ~28-inst
// duplicated Kogge-Stone networks inside handlers down to a single register call
// while preserving branchless speed and L1 instruction-cache locality.
static std::string vmA2BHelperName(unsigned Bits, unsigned Variant) {
  std::string Name = "__lyra_vm_a2b_" + std::to_string(Bits);
  if (Variant % 3 != 0)
    Name += "_v" + std::to_string(Variant % 3);
  return Name;
}

static Function *getOrCreateVmA2BHelper(Module &M, unsigned Bits,
                                        unsigned Variant, bool CanBarrier,
                                        const VmHelperParams &HP,
                                        bool &CreatedNew) {
  CreatedNew = false;
  Variant %= 3;
  std::string Name = vmA2BHelperName(Bits, Variant);
  if (Function *Existing = M.getFunction(Name))
    return Existing;
  persistVmHelperSeed(M, HP.Seed);

  LLVMContext &C = M.getContext();
  IntegerType *ITy = Type::getIntNTy(C, Bits);
  // 4-arg keyed entry `(U_in, W_in, MOut_in, TKey)`:
  //   U_in    = U + TKey * MulA
  //   W_in    = W + TKey * MulB
  //   MOut_in = MOut ^ (TKey * MulM)
  // Entry breakpoint `(edi + esi)` sees `Plaintext + TKey*(MulA+MulB)` instead
  // of `Plaintext`, and `edx` never holds `MOut`.
  FunctionType *FT =
      FunctionType::get(ITy, {ITy, ITy, ITy, ITy}, /*isVarArg=*/false);
  Function *Fn =
      Function::Create(FT, GlobalValue::InternalLinkage, Name, &M);
  Fn->setCallingConv(CallingConv::Fast);
  Fn->addFnAttr(Attribute::NoInline);
  Fn->addFnAttr(Attribute::NoUnwind);
  Fn->addFnAttr(Attribute::WillReturn);
  Fn->addFnAttr(Attribute::getWithMemoryEffects(C, MemoryEffects::none()));
  Fn->addFnAttr("lyra.runtime");

  BasicBlock *Entry = BasicBlock::Create(C, "entry", Fn);
  IRBuilder<> B(Entry);
  Value *UIn = Fn->getArg(0);
  Value *WIn = Fn->getArg(1);
  Value *MOutIn = Fn->getArg(2);
  Value *TKey = Fn->getArg(3);

  uint64_t WMask = Bits >= 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Bits) - 1);
  uint64_t SumMul =
      (HP.a2bMulA(Variant, Bits) + HP.a2bMulB(Variant, Bits)) & WMask;
  Value *KSum = B.CreateMul(TKey, ConstantInt::get(ITy, SumMul), "vm.a2b.ks");
  Value *WAdj = B.CreateSub(WIn, KSum, "vm.a2b.wa");
  Value *MOut = B.CreateXor(
      MOutIn,
      B.CreateMul(TKey, ConstantInt::get(ITy, HP.a2bMulM(Variant, Bits)),
                  "vm.a2b.km"),
      "vm.a2b.mo");

  Value *UF = B.CreateFreeze(UIn, "vm.a2b.uf");
  Value *WF = B.CreateFreeze(WAdj, "vm.a2b.wf");
  Value *P0 = B.CreateXor(UF, WF, "vm.a2b.p0");
  Value *G = B.CreateAnd(UF, WF, "vm.a2b.g0");
  Value *P = P0;
  for (unsigned Shift = 1; Shift < Bits; Shift <<= 1) {
    Value *SAmt = ConstantInt::get(ITy, Shift);
    Value *GS = B.CreateShl(G, SAmt, "vm.a2b.gs");
    G = B.CreateOr(G, B.CreateAnd(P, GS, "vm.a2b.pg"), "vm.a2b.gn");
    if (Shift * 2 < Bits) {
      Value *PS = B.CreateShl(P, SAmt, "vm.a2b.ps");
      P = B.CreateAnd(P, PS, "vm.a2b.pn");
    }
  }
  Value *Carry = B.CreateShl(G, ConstantInt::get(ITy, 1), "vm.a2b.c");
  Value *P0Masked = B.CreateXor(P0, MOut, "vm.a2b.pm");
  if (CanBarrier) {
    FunctionType *BarTy = FunctionType::get(ITy, {ITy}, false);
    InlineAsm *Bar =
        InlineAsm::get(BarTy, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *CI = B.CreateCall(BarTy, Bar, {P0Masked}, "vm.a2b.pmb");
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(Attribute::WillReturn);
    P0Masked = CI;
  }
  B.CreateRet(B.CreateXor(P0Masked, Carry, "vm.a2b.v"));
  CreatedNew = true;
  return Fn;
}

// Compact per-pool invocation context passed as a single `ptr %pctx` to
// shared cold VM helpers (eliminates repeated 4-pointer + key argument setup
// and stack spills on ARM64/x86-64/Windows):
//   0: ptr Storage      (8B)
//   1: ptr NonceStorage (8B)
//   2: ptr ReadCtx      (8B)
//   3: ptr WriteCtx     (8B)
//   4: i64 AffInv       (8B)
//   5: i32 NonceMask    (4B)
//   6: i32 BaseKey      (4B)
//   7: i32 FieldStride  (4B)
static StructType *getVmPoolCtxType(LLVMContext &C) {
  PointerType *PtrTy = PointerType::getUnqual(C);
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  return StructType::get(C, {PtrTy, PtrTy, PtrTy, PtrTy, I64, I32, I32, I32});
}

// Shared per-module fastcc bijective-storage register read helper:
// performs permuted Storage/Nonce loads, Feistel un-blinding, nonlinear mask
// derivation, un-affine decode, and inverse rotation for a `{V, XorM}` Boolean
// Exact modular inverse of odd `A` modulo `2^Bits` (Bits in {8,16,32,64}).
static uint64_t vmReadModInvOdd(uint64_t A, unsigned Bits) {
  uint64_t X = 1;
  for (unsigned K = 0; K != 6; ++K)
    X *= UINT64_C(2) - A * X;
  uint64_t Mask = Bits >= 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Bits) - 1);
  return X & Mask;
}

static std::string vmReadHelperName(unsigned Bits, unsigned Variant) {
  std::string Name = "__lyra_vm_read_" + std::to_string(Bits);
  if (Variant % 3 != 0)
    Name += "_v" + std::to_string(Variant % 3);
  return Name;
}

static std::string vmReadFieldHelperName(unsigned Bits, unsigned Variant) {
  std::string Name = "__lyra_vm_read_f_" + std::to_string(Bits);
  if (Variant % 3 != 0)
    Name += "_v" + std::to_string(Variant % 3);
  return Name;
}

// Mix the helper's incoming `TKeyArg` with live per-invocation `RegSaltN` and
// per-module seeded affine constants inside BOTH `@__lyra_vm_read_*` and its
// callers so capturing `r.rdx` at helper entry does NOT yield the effective key
// used to encode `(Out0, Out1)`.
static Value *emitVmReadEffectiveKey(IRBuilder<> &B, unsigned Bits,
                                     unsigned Variant, Value *TKeyArg,
                                     Value *RegSaltN,
                                     const VmHelperParams &HP) {
  LLVMContext &C = B.getContext();
  IntegerType *MTy = Type::getIntNTy(C, Bits);
  Value *SaltM = RegSaltN->getType() == MTy
                     ? RegSaltN
                     : B.CreateTrunc(RegSaltN, MTy, "vm.rk.sm");
  Value *X = B.CreateXor(TKeyArg, SaltM, "vm.rk.x");
  Value *Mul = B.CreateMul(
      X, ConstantInt::get(MTy, HP.readSaltMul(Variant, Bits)), "vm.rk.m");
  return B.CreateAdd(
      Mul, ConstantInt::get(MTy, HP.readSaltAdd(Variant, Bits)), "vm.rk.e");
}

// Compute the live per-invocation, per-PC transport key shared between
// `@__lyra_vm_read_f_{W}[_v{V}]` and its call site so returned `(rax, rdx)`
// shares NEVER satisfy `rax ^ rdx == plaintext` (nor `+/-`) at helper `ret`.
static Value *emitVmFieldTransportKey(IRBuilder<> &B, unsigned Bits,
                                      unsigned Variant, Value *KeyPc32,
                                      Value *FieldIdx32, Value *BaseKey32,
                                      Value *RegSaltN,
                                      const VmHelperParams &HP) {
  LLVMContext &C = B.getContext();
  const bool Wide = Bits > 32;
  const unsigned NBits = Wide ? 64u : 32u;
  IntegerType *NTy = Wide ? Type::getInt64Ty(C) : Type::getInt32Ty(C);
  IntegerType *MTy = Type::getIntNTy(C, Bits);
  Value *K = Wide ? B.CreateZExt(KeyPc32, NTy, "vm.tk.k") : KeyPc32;
  Value *F = Wide ? B.CreateZExt(FieldIdx32, NTy, "vm.tk.f") : FieldIdx32;
  Value *Bk = Wide ? B.CreateZExt(BaseKey32, NTy, "vm.tk.b") : BaseKey32;
  Value *P0 = B.CreateMul(
      K, ConstantInt::get(NTy, HP.fieldKeyMulA(Variant, NBits)), "vm.tk.p0");
  Value *P1 = B.CreateMul(
      F, ConstantInt::get(NTy, HP.fieldKeyMulB(Variant, NBits)), "vm.tk.p1");
  Value *Mix = B.CreateXor(
      B.CreateXor(B.CreateAdd(P0, P1, "vm.tk.s"), Bk, "vm.tk.xb"), RegSaltN,
      "vm.tk.x");
  return Mix->getType() == MTy ? Mix : B.CreateTrunc(Mix, MTy, "vm.tk.t");
}

// share using the caller's per-pool stack context `%pctx`.
// 3 register arguments + 2-word register return on all targets.
// Variant 0..2 apply distinct per-module seeded live-keyed return encodings so
// neither `ret` nor entry+ret breakpoints expose fixed inversion constants.
static Function *getOrCreateVmReadHelper(Module &M, unsigned Bits,
                                         unsigned Variant,
                                         const VmHelperParams &HP,
                                         bool &CreatedNew) {
  CreatedNew = false;
  Variant %= 3;
  std::string Name = vmReadHelperName(Bits, Variant);
  if (Function *Existing = M.getFunction(Name))
    return Existing;
  persistVmHelperSeed(M, HP.Seed);

  LLVMContext &C = M.getContext();
  const bool Wide = Bits > 32;
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  IntegerType *MTy = Type::getIntNTy(C, Bits);
  IntegerType *NTy = Wide ? I64 : I32;
  PointerType *PtrTy = PointerType::getUnqual(C);
  StructType *PoolCtxTy = getVmPoolCtxType(C);
  StructType *RetTy = StructType::get(C, {MTy, MTy});
  FunctionType *FT =
      FunctionType::get(RetTy, {PtrTy, I32, MTy}, /*isVarArg=*/false);
  Function *Fn =
      Function::Create(FT, GlobalValue::InternalLinkage, Name, &M);
  Fn->setCallingConv(CallingConv::Fast);
  Fn->addFnAttr(Attribute::NoInline);
  Fn->addFnAttr(Attribute::NoUnwind);
  Fn->addFnAttr(Attribute::WillReturn);
  // Dereferences pointers loaded from `%pctx`, so use readOnly() (not
  // argMemOnly) for full LLVM alias-analysis soundness.
  Fn->addFnAttr(Attribute::getWithMemoryEffects(C, MemoryEffects::readOnly()));
  Fn->addFnAttr("lyra.runtime");
  Fn->addParamAttr(0, Attribute::ReadOnly);
  Fn->addParamAttr(0, Attribute::getWithCaptureInfo(C, CaptureInfo::none()));

  BasicBlock *Entry = BasicBlock::Create(C, "entry", Fn);
  IRBuilder<> B(Entry);
  Value *PCtx = Fn->getArg(0);
  Value *Index = Fn->getArg(1);
  Value *TKey = Fn->getArg(2);

  auto LoadCtxField = [&](unsigned FieldIdx, Type *Ty,
                          const char *FName) -> Value * {
    Value *Ptr = B.CreateInBoundsGEP(
        PoolCtxTy, PCtx,
        {ConstantInt::get(I32, 0), ConstantInt::get(I32, FieldIdx)});
    return B.CreateLoad(Ty, Ptr, FName);
  };
  auto TruncTo = [&](Value *V, IntegerType *Dst, const char *N) -> Value * {
    return V->getType() == Dst ? V : B.CreateTrunc(V, Dst, N);
  };

  Value *StorPtr = LoadCtxField(0, PtrTy, "vm.rm.stor");
  Value *NoncePtr = LoadCtxField(1, PtrTy, "vm.rm.nonce");
  Value *RCtxPtr = LoadCtxField(2, PtrTy, "vm.rm.rctx");
  Value *AffInv = TruncTo(
      emitVmLoadPCtxScalar(B, PoolCtxTy, PCtx, 4, I64, HP, "vm.rm.ai64"), MTy,
      "vm.rm.ai");
  Value *Mask =
      emitVmLoadPCtxScalar(B, PoolCtxTy, PCtx, 5, I32, HP, "vm.rm.mask");

  Value *StorMulN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 0, HP, "vm.rm.k.stm");
  Value *SaltShrN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 1, HP, "vm.rm.k.s13");
  Value *RegAddN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 2, HP, "vm.rm.k.add");
  Value *RegMulN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 3, HP, "vm.rm.k.mul");
  Value *RegSaltN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 4, HP, "vm.rm.k.salt");
  Value *FeistelMulN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 5, HP, "vm.rm.k.fm");
  Value *XorSaltN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 6, HP, "vm.rm.k.xms");
  Value *XorMul1N = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 7, HP, "vm.rm.k.xm1");

  Value *StorMul32 = TruncTo(StorMulN, I32, "vm.rm.stm32");
  Value *SaltShr32 = TruncTo(SaltShrN, I32, "vm.rm.s13.32");
  Value *RegAdd32 = TruncTo(RegAddN, I32, "vm.rm.a32");
  Value *SIdx = B.CreateAnd(
      B.CreateXor(
          B.CreateAdd(B.CreateMul(Index, StorMul32, "vm.sperm.m"), SaltShr32,
                      "vm.sperm.a"),
          RegAdd32, "vm.sperm.x"),
      Mask, "vm.sperm");
  Value *X = B.CreateLoad(
      MTy, B.CreateInBoundsGEP(MTy, StorPtr, {SIdx}, "vm.slot"), "vm.value");

  Value *IdxN = Wide ? B.CreateZExt(Index, I64, "vm.rm.idx") : Index;
  Value *SlotKey = B.CreateXor(
      B.CreateAdd(B.CreateMul(IdxN, RegMulN, "vm.rm.term"), RegAddN,
                  "vm.rm.bias"),
      RegSaltN, "vm.rm.sk");
  Value *NIdx = B.CreateAnd(TruncTo(SlotKey, I32, "vm.perm.k32"), Mask,
                            "vm.nperm");
  Value *RawB = B.CreateLoad(
      NTy, B.CreateInBoundsGEP(NTy, NoncePtr, {NIdx}, "vm.nslot"), "vm.rm.rb");

  Value *H = emitVmFeistelHash(B, X, FeistelMulN, Wide, HP, "vm.rm");
  Value *Unh = B.CreateXor(RawB, H, "vm.rm.bunh");
  Value *BNT = emitVmUnbiasBNT(B, Unh, SlotKey, Wide, HP, "vm.rm");

  Function *FshrFn =
      Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshr, {MTy});
  Function *FshlFn =
      Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {MTy});
  const bool CanHelperBarrier = supportedBarrierTarget(M);
  auto HelperBarrier = [&](Value *Val, const char *BName) -> Value * {
    if (!CanHelperBarrier)
      return Val;
    FunctionType *AsmTy = FunctionType::get(MTy, {MTy}, false);
    InlineAsm *Asm = InlineAsm::get(AsmTy, "", "=r,0", false);
    CallInst *CI = B.CreateCall(Asm, {Val}, BName);
    CI->setDoesNotThrow();
    CI->setOnlyReadsMemory();
    CI->addFnAttr(Attribute::WillReturn);
    CI->setMemoryEffects(MemoryEffects::none());
    return CI;
  };
  // Zero-instruction pure scheduling fence: forces `Dep` (the finalized
  // keyed value share) to finish and clobber un-keyed `V0`/`V` strictly
  // BEFORE `XM0`/`XM1`/`XorM` are even computed, eliminating hardware
  // register coexistence of `(V0/V, XorM)` at every PC inside the helper.
  auto OrderAfter = [&](Value *Val, Value *Dep, const char *FName) -> Value * {
    if (!CanHelperBarrier)
      return Val;
    FunctionType *AsmTy =
        FunctionType::get(Val->getType(), {Val->getType(), Dep->getType()},
                          false);
    InlineAsm *Asm = InlineAsm::get(AsmTy, "", "=r,0,r", false);
    CallInst *CI = B.CreateCall(Asm, {Val, Dep}, FName);
    CI->setDoesNotThrow();
    CI->setOnlyReadsMemory();
    CI->addFnAttr(Attribute::WillReturn);
    CI->setMemoryEffects(MemoryEffects::none());
    return CI;
  };

  Value *AddM = emitVmAddM(B, BNT, XorSaltN, SlotKey, MTy, Wide, HP, "vm.rm");
  Value *Rot = emitVmRot(B, BNT, SlotKey, MTy, Wide, HP, "vm.rm");

  // Derive helper-effective transport key from incoming `TKey` + live stack
  // `RegSaltN` + per-module seeded affine constants.
  Value *EffKey =
      emitVmReadEffectiveKey(B, Bits, Variant, TKey, RegSaltN, HP);

  // Stage 1 (XorM does NOT exist in any register yet): unblind `X` directly
  // into `VT = (Plaintext ^ XorM) ^ EffKey` (folding `fshl(EffKey, Rot)` prior
  // to `fshr` on ALL 3 variants so un-keyed `V` is never materialized).
  Value *Unmul = B.CreateMul(X, AffInv, "vm.rm.unmul");
  Value *V0 = B.CreateSub(Unmul, AddM, "vm.rm.unadd");
  Value *TPre = B.CreateCall(FshlFn, {EffKey, EffKey, Rot}, "vm.tk.pre");
  Value *V0T = B.CreateXor(V0, TPre, "vm.tk.v0p");
  Value *VT = B.CreateCall(FshrFn, {V0T, V0T, Rot}, "vm.rm.rdec");

  Value *Out0 = nullptr;
  Value *Out1 = nullptr;
  Value *KeyedValOut = nullptr;
  if (Variant == 0) {
    Value *RotC = ConstantInt::get(MTy, HP.readRot(0, Bits));
    Out0 = HelperBarrier(B.CreateCall(FshlFn, {VT, VT, RotC}, "vm.tk.o0"),
                         "vm.tk.o0b");
    KeyedValOut = Out0;
  } else if (Variant == 1) {
    Value *MulC = ConstantInt::get(MTy, HP.readMul(1, Bits));
    Out0 = HelperBarrier(B.CreateMul(VT, MulC, "vm.tk.o0"), "vm.tk.o0b");
    KeyedValOut = Out0;
  } else {
    Value *AddC = ConstantInt::get(MTy, HP.readAdd(2, Bits));
    Out1 = HelperBarrier(B.CreateSub(VT, AddC, "vm.tk.o1"), "vm.tk.o1b");
    KeyedValOut = Out1;
  }

  // Stage 2 (strictly AFTER Stage 1 destroys `V0`/`VT`): compute `XorM` and
  // immediately mask it with `EffKey`.
  Value *BNTAfter = OrderAfter(BNT, KeyedValOut, "vm.rm.bnt.ord");
  Value *XM1 =
      emitVmXorM(B, BNTAfter, XorSaltN, XorMul1N, SlotKey, Wide, HP, "vm.rm");
  Value *XorM = TruncTo(XM1, MTy, "vm.aff.b");

  if (Variant == 0) {
    Value *MulC = ConstantInt::get(MTy, HP.readMul(0, Bits));
    Out1 = B.CreateAdd(XorM, B.CreateMul(EffKey, MulC, "vm.tk.m0"), "vm.tk.o1");
  } else if (Variant == 1) {
    Value *RotC = ConstantInt::get(MTy, HP.readRot(1, Bits));
    Value *BT = B.CreateAdd(XorM, EffKey, "vm.tk.b1");
    Out1 = B.CreateCall(FshlFn, {BT, BT, RotC}, "vm.tk.o1");
  } else {
    Value *MulC = ConstantInt::get(MTy, HP.readMul(2, Bits));
    Out0 = B.CreateXor(XorM, B.CreateMul(EffKey, MulC, "vm.tk.m2"), "vm.tk.o0");
  }

  Value *R0 = B.CreateInsertValue(PoisonValue::get(RetTy), Out0, {0}, "vm.rd.r0");
  Value *R1 = B.CreateInsertValue(R0, Out1, {1}, "vm.rd.r1");
  B.CreateRet(R1);
  CreatedNew = true;
  return Fn;
}

// Shared per-module fastcc fused bytecode-field decode + masked register read
// helper (`@__lyra_vm_read_f_{8,16,32,64}[_v{1,2}]`): loads and decrypts
// bytecode word `RowPtr[FieldIdx]` using `PoolCtx`'s `(BaseKey, FieldStride)`,
// derives live per-PC transport key from `RCtx[4]` (`RegSalt`), and tail-calls
// `@__lyra_vm_read_{W}[_v{1,2}](PCtx, Index, TKey)` (4 register args on all
// targets including Windows x64).
static Function *getOrCreateVmReadFieldHelper(Module &M, unsigned Bits,
                                              unsigned Variant,
                                              const VmHelperParams &HP,
                                              bool &CreatedNew,
                                              bool &ReadCreatedNew) {
  CreatedNew = false;
  ReadCreatedNew = false;
  Variant %= 3;
  std::string Name = vmReadFieldHelperName(Bits, Variant);
  if (Function *Existing = M.getFunction(Name))
    return Existing;
  persistVmHelperSeed(M, HP.Seed);

  LLVMContext &C = M.getContext();
  const bool Wide = Bits > 32;
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  IntegerType *MTy = Type::getIntNTy(C, Bits);
  IntegerType *NTy = Wide ? I64 : I32;
  PointerType *PtrTy = PointerType::getUnqual(C);
  StructType *PoolCtxTy = getVmPoolCtxType(C);
  StructType *RetTy = StructType::get(C, {MTy, MTy});
  FunctionType *FT = FunctionType::get(RetTy, {PtrTy, PtrTy, I32, I32},
                                       /*isVarArg=*/false);
  Function *Fn =
      Function::Create(FT, GlobalValue::InternalLinkage, Name, &M);
  Fn->setCallingConv(CallingConv::Fast);
  Fn->addFnAttr(Attribute::NoInline);
  Fn->addFnAttr(Attribute::NoUnwind);
  Fn->addFnAttr(Attribute::WillReturn);
  Fn->addFnAttr(Attribute::getWithMemoryEffects(C, MemoryEffects::readOnly()));
  Fn->addFnAttr("lyra.runtime");
  for (unsigned ArgIdx : {0u, 1u}) {
    Fn->addParamAttr(ArgIdx, Attribute::ReadOnly);
    Fn->addParamAttr(ArgIdx,
                     Attribute::getWithCaptureInfo(C, CaptureInfo::none()));
  }

  Function *ReadFn =
      getOrCreateVmReadHelper(M, Bits, Variant, HP, ReadCreatedNew);

  BasicBlock *Entry = BasicBlock::Create(C, "entry", Fn);
  IRBuilder<> B(Entry);
  Value *PCtx = Fn->getArg(0);
  Value *RowPtr = Fn->getArg(1);
  Value *FieldIdx = Fn->getArg(2);
  Value *KeyPc = Fn->getArg(3);

  Value *Word = B.CreateLoad(
      I32, B.CreateInBoundsGEP(I32, RowPtr, {FieldIdx}, "vm.rf.wp"),
      "vm.rf.w");
  Value *BaseKey =
      emitVmLoadPCtxScalar(B, PoolCtxTy, PCtx, 6, I32, HP, "vm.rf.bk");
  Value *FieldStride =
      emitVmLoadPCtxScalar(B, PoolCtxTy, PCtx, 7, I32, HP, "vm.rf.fs");
  Value *RCtxPtr = B.CreateLoad(
      PtrTy,
      B.CreateInBoundsGEP(PoolCtxTy, PCtx,
                          {ConstantInt::get(I32, 0), ConstantInt::get(I32, 2)}),
      "vm.rf.rctx");
  Value *RegSaltN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 4, HP, "vm.rf.salt");
  Value *TKey = emitVmFieldTransportKey(B, Bits, Variant, KeyPc, FieldIdx,
                                        BaseKey, RegSaltN, HP);
  Value *Slot = B.CreateAdd(
      KeyPc, B.CreateMul(FieldIdx, FieldStride, "vm.rf.off"), "vm.rf.slot");
  Value *Mask = B.CreateXor(Slot, BaseKey, "vm.rf.mk");
  Value *Idx = B.CreateXor(Word, Mask, "vm.rf.idx");
  CallInst *Call = B.CreateCall(ReadFn, {PCtx, Idx, TKey}, "vm.rf.rd");
  Call->setCallingConv(CallingConv::Fast);
  Call->setTailCall(true);
  B.CreateRet(Call);
  CreatedNew = true;
  return Fn;
}

// Shared per-module `internal fastcc` cold bijective register-write/init helper
// (`@__lyra_vm_write_{8,16,32,64}`): unified handler for both `IsInit`
// (`AdvanceStep=false`, `BntInput=InitMix`) and runtime writes
// (`AdvanceStep=true`, `BntInput=PcMix64`), taking a single `%pctx` pointer
// (8 args total, zero stack spills on ARM64). Hot-loop writes stay inline.
static std::string vmWriteHelperName(unsigned Bits, unsigned Variant) {
  std::string Name = "__lyra_vm_write_" + std::to_string(Bits);
  if (Variant % 3 != 0)
    Name += "_v" + std::to_string(Variant % 3);
  return Name;
}

static Value *emitVmWriteTransportKey(IRBuilder<> &B, unsigned Bits,
                                      unsigned Variant, Value *Index32,
                                      Value *BntIn64, Value *RegSaltN,
                                      const VmHelperParams &HP) {
  LLVMContext &C = B.getContext();
  const bool Wide = Bits > 32;
  const unsigned NBits = Wide ? 64u : 32u;
  IntegerType *NTy = Wide ? Type::getInt64Ty(C) : Type::getInt32Ty(C);
  IntegerType *MTy = Type::getIntNTy(C, Bits);
  Value *IdxN = Wide ? B.CreateZExt(Index32, NTy, "vm.wtk.i") : Index32;
  Value *BntN = Wide ? BntIn64 : B.CreateTrunc(BntIn64, NTy, "vm.wtk.b");
  Value *P0 = B.CreateMul(
      IdxN, ConstantInt::get(NTy, HP.writeKeyMulIdx(Variant, NBits)),
      "vm.wtk.p0");
  Value *P1 = B.CreateMul(
      BntN, ConstantInt::get(NTy, HP.writeKeyMulBnt(Variant, NBits)),
      "vm.wtk.p1");
  Value *Mix = B.CreateXor(B.CreateAdd(P0, P1, "vm.wtk.s"), RegSaltN,
                           "vm.wtk.x");
  return Mix->getType() == MTy ? Mix : B.CreateTrunc(Mix, MTy, "vm.wtk.t");
}

static Function *getOrCreateVmWriteHelper(Module &M, unsigned Bits,
                                          unsigned Variant, bool CanBarrier,
                                          const VmHelperParams &HP,
                                          bool &CreatedNew) {
  CreatedNew = false;
  Variant %= 3;
  std::string Name = vmWriteHelperName(Bits, Variant);
  if (Function *Existing = M.getFunction(Name))
    return Existing;
  persistVmHelperSeed(M, HP.Seed);

  LLVMContext &C = M.getContext();
  const bool Wide = Bits > 32;
  IntegerType *I1 = Type::getInt1Ty(C);
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  IntegerType *MTy = Type::getIntNTy(C, Bits);
  IntegerType *NTy = Wide ? I64 : I32;
  PointerType *PtrTy = PointerType::getUnqual(C);
  StructType *PoolCtxTy = getVmPoolCtxType(C);
  StructType *RetTy = StructType::get(C, {I64, I64});
  FunctionType *FT = FunctionType::get(
      RetTy, {PtrTy, I32, MTy, MTy, I64, I64, I64, I1},
      /*isVarArg=*/false);
  Function *Fn =
      Function::Create(FT, GlobalValue::InternalLinkage, Name, &M);
  Fn->setCallingConv(CallingConv::Fast);
  Fn->addFnAttr(Attribute::NoInline);
  Fn->addFnAttr(Attribute::NoUnwind);
  Fn->addFnAttr(Attribute::WillReturn);
  // Writes through pointers loaded from `%pctx`, so omit argMemOnly for full
  // LLVM alias-analysis soundness.
  Fn->addFnAttr("lyra.runtime");
  Fn->addParamAttr(0, Attribute::ReadOnly);
  Fn->addParamAttr(0, Attribute::getWithCaptureInfo(C, CaptureInfo::none()));

  BasicBlock *Entry = BasicBlock::Create(C, "entry", Fn);
  BasicBlock *AdvBB = BasicBlock::Create(C, "adv", Fn);
  BasicBlock *InitBB = BasicBlock::Create(C, "init", Fn);
  BasicBlock *CommitBB = BasicBlock::Create(C, "commit", Fn);

  IRBuilder<> B(Entry);
  Value *PCtx = Fn->getArg(0);
  Value *Index = Fn->getArg(1);
  Value *ShareA = Fn->getArg(2);
  Value *ShareB = Fn->getArg(3);
  Value *BntIn64 = Fn->getArg(4);
  Value *CurStep = Fn->getArg(5);
  Value *CurTag = Fn->getArg(6);
  Value *AdvanceStep = Fn->getArg(7);

  auto LoadCtxPtr = [&](unsigned FieldIdx, const char *PName) -> Value * {
    return B.CreateLoad(
        PtrTy,
        B.CreateInBoundsGEP(PoolCtxTy, PCtx,
                            {ConstantInt::get(I32, 0),
                             ConstantInt::get(I32, FieldIdx)}),
        PName);
  };
  Value *StorPtr = LoadCtxPtr(0, "vm.ww.stor");
  Value *NoncePtr = LoadCtxPtr(1, "vm.ww.nonce");
  Value *RCtxPtr = LoadCtxPtr(2, "vm.ww.rctx");
  Value *WCtxPtr = LoadCtxPtr(3, "vm.ww.wctx");

  auto TruncTo = [&](Value *V, IntegerType *Dst, const char *N) -> Value * {
    return V->getType() == Dst ? V : B.CreateTrunc(V, Dst, N);
  };
  auto Barrier = [&](Value *V, const char *N) -> Value * {
    if (!CanBarrier)
      return V;
    FunctionType *BarTy = FunctionType::get(MTy, {MTy}, false);
    InlineAsm *Bar =
        InlineAsm::get(BarTy, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *CI = B.CreateCall(BarTy, Bar, {V}, N);
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(Attribute::WillReturn);
    return CI;
  };
  auto EmitTagTermAt = [&](IRBuilder<> &TB, Value *Val64,
                           Value *PosMix) -> Value * {
    Value *Fac = TB.CreateOr(TB.CreateXor(Val64, PosMix, "vm.ww.vx"),
                             ConstantInt::get(I64, 1), "vm.ww.fac");
    return TB.CreateMul(Val64, Fac, "vm.ww.term");
  };

  Value *StorMul32 =
      TruncTo(emitVmLoadRCtxKey(B, RCtxPtr, NTy, 0, HP, "vm.ww.stm"), I32,
              "vm.ww.stm32");
  Value *SaltShr32 =
      TruncTo(emitVmLoadRCtxKey(B, RCtxPtr, NTy, 1, HP, "vm.ww.s13"), I32,
              "vm.ww.s13.32");
  Value *RegAddN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 2, HP, "vm.ww.add");
  Value *RegMulN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 3, HP, "vm.ww.mul");
  Value *RegSaltN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 4, HP, "vm.ww.salt");
  Value *FeistelMulN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 5, HP, "vm.ww.fm");
  Value *XorSaltN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 6, HP, "vm.ww.xms");
  Value *XorMul1N = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 7, HP, "vm.ww.xm1");

  Value *AffA =
      TruncTo(emitVmLoadWCtxKey(B, WCtxPtr, 0, HP, "vm.ww.affa"), MTy,
              "vm.ww.affa.ty");
  Value *RegStepMul = emitVmLoadWCtxKey(B, WCtxPtr, 1, HP, "vm.ww.smul");
  Value *TagPoolSalt = emitVmLoadWCtxKey(B, WCtxPtr, 2, HP, "vm.ww.nsalt");
  Value *TagStorSalt = emitVmLoadWCtxKey(B, WCtxPtr, 3, HP, "vm.ww.ssalt");
  Value *Mask =
      TruncTo(emitVmLoadWCtxKey(B, WCtxPtr, 4, HP, "vm.ww.mask"), I32,
              "vm.ww.mask32");

  Value *IdxN = Wide ? B.CreateZExt(Index, I64, "vm.ww.idx") : Index;
  Value *SlotKey = B.CreateXor(
      B.CreateAdd(B.CreateMul(IdxN, RegMulN, "vm.ww.term"), RegAddN,
                  "vm.ww.bias"),
      RegSaltN, "vm.ww.sk");
  Value *SIdx = B.CreateAnd(
      B.CreateXor(
          B.CreateAdd(B.CreateMul(Index, StorMul32, "vm.ww.sm"), SaltShr32,
                      "vm.ww.sa"),
          TruncTo(RegAddN, I32, "vm.ww.a32"), "vm.ww.sx"),
      Mask, "vm.ww.sperm");
  Value *SlotAddr = B.CreateInBoundsGEP(MTy, StorPtr, {SIdx}, "vm.ww.sp");
  Value *NIdx = B.CreateAnd(TruncTo(SlotKey, I32, "vm.ww.k32"), Mask,
                            "vm.ww.nperm");
  Value *NonceAddr = B.CreateInBoundsGEP(NTy, NoncePtr, {NIdx}, "vm.ww.np");
  Value *NPosMix = B.CreateAdd(TagPoolSalt, B.CreateZExt(NIdx, I64, "vm.ww.ni"),
                               "vm.ww.npm");
  Value *SPosMix = B.CreateAdd(TagStorSalt, B.CreateZExt(SIdx, I64, "vm.ww.si"),
                               "vm.ww.spm");
  Value *BntInN = TruncTo(BntIn64, NTy, "vm.ww.bntin");
  B.CreateCondBr(AdvanceStep, AdvBB, InitBB);

  B.SetInsertPoint(AdvBB);
  Value *OldX = B.CreateLoad(MTy, SlotAddr, "vm.ww.ox");
  Value *OldB = B.CreateLoad(NTy, NonceAddr, "vm.ww.ob");
  Value *OB64 = Wide ? OldB : B.CreateZExt(OldB, I64, "vm.ww.ob64");
  Value *OX64 = Bits == 64 ? OldX : B.CreateZExt(OldX, I64, "vm.ww.ox64");
  Value *Idx64 = B.CreateZExt(Index, I64, "vm.ww.idx64");
  Value *StateIn = B.CreateAdd(B.CreateAdd(OX64, OB64, "vm.ww.xnb"),
                               B.CreateAdd(Idx64, CurTag, "vm.ww.it"),
                               "vm.ww.sa");
  Value *Mix = B.CreateXor(B.CreateMul(CurStep, RegStepMul, "vm.ww.sm"),
                           StateIn, "vm.ww.sx");
  Value *AdvStep = B.CreateXor(
      Mix, B.CreateLShr(Mix, ConstantInt::get(I64, 19), "vm.ww.ss"),
      "vm.ww.step.next");
  Value *StepSlot = B.CreateXor(TruncTo(CurStep, NTy, "vm.ww.st"), SlotKey,
                                "vm.ww.ss2");
  Value *AdvBNT = B.CreateAdd(StepSlot, BntInN, "vm.ww.bnt.adv");
  Value *OldTagSum =
      B.CreateAdd(EmitTagTermAt(B, OB64, NPosMix),
                  EmitTagTermAt(B, OX64, SPosMix), "vm.ww.oldtag");
  B.CreateBr(CommitBB);

  B.SetInsertPoint(InitBB);
  B.CreateBr(CommitBB);

  B.SetInsertPoint(CommitBB);
  PHINode *BNT = B.CreatePHI(NTy, 2, "vm.ww.bnt");
  BNT->addIncoming(AdvBNT, AdvBB);
  BNT->addIncoming(BntInN, InitBB);
  PHINode *NextStepPhi = B.CreatePHI(I64, 2, "vm.ww.nstep");
  NextStepPhi->addIncoming(AdvStep, AdvBB);
  NextStepPhi->addIncoming(CurStep, InitBB);
  PHINode *OldTagPhi = B.CreatePHI(I64, 2, "vm.ww.otag");
  OldTagPhi->addIncoming(OldTagSum, AdvBB);
  OldTagPhi->addIncoming(ConstantInt::get(I64, 0), InitBB);

  Value *XM1 = emitVmXorM(B, BNT, XorSaltN, XorMul1N, SlotKey, Wide, HP, "vm.ww");
  Value *XorM = TruncTo(XM1, MTy, "vm.ww.bw");
  Value *AddM = emitVmAddM(B, BNT, XorSaltN, SlotKey, MTy, Wide, HP, "vm.ww");
  Value *BiasedBNT = emitVmBiasedBNT(B, BNT, SlotKey, Wide, HP, "vm.ww");
  Value *Rot = emitVmRot(B, BNT, SlotKey, MTy, Wide, HP, "vm.ww");

  Function *FshlFn =
      Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {MTy});
  Function *FshrFn =
      Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshr, {MTy});
  Value *WTKey =
      emitVmWriteTransportKey(B, Bits, Variant, Index, BntIn64, RegSaltN, HP);

  // Untwist `ShareA` (leaving `ShareB` keyed until `XorM` is dead), combine
  // with `XorM`, and rotate BEFORE untwisting `ShareB`:
  //   rol((ShareA ^ XorM) ^ ShareB, Rot) == rol(ShareA ^ XorM, Rot) ^ rol(ShareB, Rot)
  // Neither `(ShareA ^ ShareB)` at entry nor `(EncV, XorM)` inside CommitBB
  // ever materializes unrotated `Plaintext` or `Plaintext ^ XorM`.
  Value *RawA = ShareA;
  Value *RawB = ShareB;
  Value *DecA = nullptr;
  if (Variant == 0) {
    DecA = B.CreateXor(RawA, WTKey, "vm.ww.da0");
  } else if (Variant == 1) {
    Value *RotC = ConstantInt::get(MTy, HP.writeRot(1, Bits));
    DecA = B.CreateXor(B.CreateCall(FshrFn, {RawA, RawA, RotC}, "vm.ww.dr1"),
                       WTKey, "vm.ww.da1");
  } else {
    Value *MulC = ConstantInt::get(MTy, HP.writeMul(2, Bits));
    DecA = B.CreateXor(RawA, B.CreateMul(WTKey, MulC, "vm.ww.dm2"),
                       "vm.ww.da2");
  }
  Value *M1 = Barrier(B.CreateXor(DecA, XorM, "vm.ww.m1"), "vm.ww.m1b");
  Value *M1Rot =
      Barrier(B.CreateCall(FshlFn, {M1, M1, Rot}, "vm.ww.r1"), "vm.ww.r1b");

  Value *RawBAfter = RawB;
  if (CanBarrier) {
    FunctionType *OrdTy = FunctionType::get(MTy, {MTy, MTy}, false);
    InlineAsm *OrdAsm = InlineAsm::get(OrdTy, "", "=r,0,r", false);
    CallInst *CI = B.CreateCall(OrdAsm, {RawB, M1Rot}, "vm.ww.ord");
    CI->setDoesNotThrow();
    CI->setOnlyReadsMemory();
    CI->addFnAttr(Attribute::WillReturn);
    CI->setMemoryEffects(MemoryEffects::none());
    RawBAfter = CI;
  }
  Value *DecB = nullptr;
  if (Variant == 0) {
    Value *MulC = ConstantInt::get(MTy, HP.writeMul(0, Bits));
    DecB = B.CreateSub(RawBAfter, B.CreateMul(WTKey, MulC, "vm.ww.bm0"),
                       "vm.ww.db0");
  } else if (Variant == 1) {
    DecB = B.CreateAdd(RawBAfter, WTKey, "vm.ww.db1");
  } else {
    Value *AddC = ConstantInt::get(MTy, HP.writeAdd(2, Bits));
    DecB = B.CreateXor(B.CreateAdd(RawBAfter, AddC, "vm.ww.ba2"), WTKey,
                       "vm.ww.db2");
  }
  Value *SBRot = B.CreateCall(FshlFn, {DecB, DecB, Rot}, "vm.ww.r2");
  Value *VRot = B.CreateXor(M1Rot, SBRot, "vm.ww.renc");
  Value *VAdd = B.CreateAdd(VRot, AddM, "vm.ww.addv");
  Value *FrzX = B.CreateFreeze(B.CreateMul(VAdd, AffA, "vm.ww.mulv"),
                               "vm.ww.x.frz");
  B.CreateStore(FrzX, SlotAddr);

  Value *H = emitVmFeistelHash(B, FrzX, FeistelMulN, Wide, HP, "vm.ww");
  Value *StoredB =
      B.CreateFreeze(B.CreateXor(BiasedBNT, H, "vm.ww.sb"), "vm.ww.sb.frz");
  B.CreateStore(StoredB, NonceAddr);

  Value *NB64 = Wide ? StoredB : B.CreateZExt(StoredB, I64, "vm.ww.nb");
  Value *NX64 = Bits == 64 ? FrzX : B.CreateZExt(FrzX, I64, "vm.ww.nx");
  Value *NewTagSum =
      B.CreateAdd(EmitTagTermAt(B, NB64, NPosMix),
                  EmitTagTermAt(B, NX64, SPosMix), "vm.ww.newtag");
  Value *DT = B.CreateSub(NewTagSum, OldTagPhi, "vm.ww.dt");
  Value *NextTag = B.CreateAdd(CurTag, DT, "vm.ww.tag.next");
  Value *R0 = B.CreateInsertValue(PoisonValue::get(RetTy), NextStepPhi, {0},
                                  "vm.ww.r0");
  Value *R1 = B.CreateInsertValue(R0, NextTag, {1}, "vm.ww.r1");
  B.CreateRet(R1);
  CreatedNew = true;
  return Fn;
}

// Shared per-module compact `internal fastcc` pool TagCell accumulator
// (`@__lyra_vm_tag_{8,16,32,64}`): scans `NonceStorage` and `Storage` for cold
// periodic/secondary integrity checks (~80 B per width).
static Function *getOrCreateVmTagHelper(Module &M, unsigned Bits,
                                        const VmHelperParams &HP,
                                        bool &CreatedNew) {
  CreatedNew = false;
  std::string Name = "__lyra_vm_tag_" + std::to_string(Bits);
  if (Function *Existing = M.getFunction(Name))
    return Existing;
  persistVmHelperSeed(M, HP.Seed);

  LLVMContext &C = M.getContext();
  const bool Wide = Bits > 32;
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  IntegerType *MTy = Type::getIntNTy(C, Bits);
  IntegerType *NTy = Wide ? I64 : I32;
  PointerType *PtrTy = PointerType::getUnqual(C);
  StructType *PoolCtxTy = getVmPoolCtxType(C);
  FunctionType *FT = FunctionType::get(I64, {PtrTy, I64},
                                       /*isVarArg=*/false);
  Function *Fn =
      Function::Create(FT, GlobalValue::InternalLinkage, Name, &M);
  Fn->setCallingConv(CallingConv::Fast);
  Fn->addFnAttr(Attribute::NoInline);
  Fn->addFnAttr(Attribute::NoUnwind);
  Fn->addFnAttr(Attribute::WillReturn);
  Fn->addFnAttr(Attribute::getWithMemoryEffects(C, MemoryEffects::readOnly()));
  Fn->addFnAttr("lyra.runtime");
  Fn->addParamAttr(0, Attribute::ReadOnly);
  Fn->addParamAttr(0, Attribute::getWithCaptureInfo(C, CaptureInfo::none()));

  BasicBlock *Entry = BasicBlock::Create(C, "entry", Fn);
  BasicBlock *Loop = BasicBlock::Create(C, "loop", Fn);
  BasicBlock *Exit = BasicBlock::Create(C, "exit", Fn);

  IRBuilder<> B(Entry);
  Value *PCtx = Fn->getArg(0);
  Value *AccIn = Fn->getArg(1);
  auto LoadCtxPtr = [&](unsigned FieldIdx, const char *PName) -> Value * {
    return B.CreateLoad(
        PtrTy,
        B.CreateInBoundsGEP(PoolCtxTy, PCtx,
                            {ConstantInt::get(I32, 0),
                             ConstantInt::get(I32, FieldIdx)}),
        PName);
  };
  Value *StorPtr = LoadCtxPtr(0, "vm.wt.stor");
  Value *NoncePtr = LoadCtxPtr(1, "vm.wt.nonce");
  Value *WCtxPtr = LoadCtxPtr(3, "vm.wt.wctx");

  Value *TagPoolSalt = emitVmLoadWCtxKey(B, WCtxPtr, 2, HP, "vm.wt.nsalt");
  Value *TagStorSalt = emitVmLoadWCtxKey(B, WCtxPtr, 3, HP, "vm.wt.ssalt");
  Value *Mask = B.CreateTrunc(
      emitVmLoadWCtxKey(B, WCtxPtr, 4, HP, "vm.wt.mask64"), I32, "vm.wt.mask");
  Value *NSize = B.CreateAdd(Mask, ConstantInt::get(I32, 1), "vm.wt.nsize");
  B.CreateBr(Loop);

  B.SetInsertPoint(Loop);
  PHINode *Idx = B.CreatePHI(I32, 2, "vm.wt.i");
  PHINode *Acc = B.CreatePHI(I64, 2, "vm.wt.a");
  Idx->addIncoming(ConstantInt::get(I32, 0), Entry);
  Acc->addIncoming(AccIn, Entry);
  Value *SBVal = B.CreateLoad(
      NTy, B.CreateInBoundsGEP(NTy, NoncePtr, {Idx}, "vm.wt.np"), "vm.wt.bv");
  Value *B64 = Wide ? SBVal : B.CreateZExt(SBVal, I64, "vm.wt.b");
  Value *SXVal = B.CreateLoad(
      MTy, B.CreateInBoundsGEP(MTy, StorPtr, {Idx}, "vm.wt.sp"), "vm.wt.xv");
  Value *X64 = Bits == 64 ? SXVal : B.CreateZExt(SXVal, I64, "vm.wt.x");
  Value *I64Idx = B.CreateZExt(Idx, I64, "vm.wt.i64");
  Value *NPos = B.CreateAdd(TagPoolSalt, I64Idx, "vm.wt.npm");
  Value *NF = B.CreateOr(B.CreateXor(B64, NPos, "vm.wt.nvx"),
                         ConstantInt::get(I64, 1), "vm.wt.nfac");
  Value *NT = B.CreateMul(B64, NF, "vm.wt.nt");
  Value *SPos = B.CreateAdd(TagStorSalt, I64Idx, "vm.wt.spm");
  Value *SF = B.CreateOr(B.CreateXor(X64, SPos, "vm.wt.svx"),
                         ConstantInt::get(I64, 1), "vm.wt.sfac");
  Value *ST = B.CreateMul(X64, SF, "vm.wt.st");
  Value *NextAcc =
      B.CreateAdd(Acc, B.CreateAdd(NT, ST, "vm.wt.sum"), "vm.wt.an");
  Value *NextI = B.CreateAdd(Idx, ConstantInt::get(I32, 1), "vm.wt.in");
  Idx->addIncoming(NextI, Loop);
  Acc->addIncoming(NextAcc, Loop);
  B.CreateCondBr(B.CreateICmpEQ(NextI, NSize, "vm.wt.done"), Exit, Loop);

  B.SetInsertPoint(Exit);
  B.CreateRet(NextAcc);
  CreatedNew = true;
  return Fn;
}

// Shared per-module compact `internal fastcc` pool zero-initializer
// (`@__lyra_vm_zinit_{8,16,32,64}`): replaces per-pool entry `vm.zinit.loop`
// blocks with a single `fastcc` call on function entry.
static Function *getOrCreateVmZInitHelper(Module &M, unsigned Bits,
                                          bool &CreatedNew) {
  CreatedNew = false;
  std::string Name = "__lyra_vm_zinit_" + std::to_string(Bits);
  if (Function *Existing = M.getFunction(Name))
    return Existing;

  LLVMContext &C = M.getContext();
  const bool Wide = Bits > 32;
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  IntegerType *MTy = Type::getIntNTy(C, Bits);
  IntegerType *NTy = Wide ? I64 : I32;
  PointerType *PtrTy = PointerType::getUnqual(C);
  FunctionType *FT = FunctionType::get(Type::getVoidTy(C), {PtrTy, PtrTy, I32},
                                       /*isVarArg=*/false);
  Function *Fn =
      Function::Create(FT, GlobalValue::InternalLinkage, Name, &M);
  Fn->setCallingConv(CallingConv::Fast);
  Fn->addFnAttr(Attribute::NoInline);
  Fn->addFnAttr(Attribute::NoUnwind);
  Fn->addFnAttr(Attribute::WillReturn);
  Fn->addFnAttr(Attribute::getWithMemoryEffects(
      C, MemoryEffects::argMemOnly(ModRefInfo::Mod)));
  Fn->addFnAttr("lyra.runtime");
  for (unsigned ArgIdx : {0u, 1u}) {
    Fn->addParamAttr(ArgIdx,
                     Attribute::getWithCaptureInfo(C, CaptureInfo::none()));
  }

  BasicBlock *Entry = BasicBlock::Create(C, "entry", Fn);
  BasicBlock *Loop = BasicBlock::Create(C, "vm.zinit.loop", Fn);
  BasicBlock *Exit = BasicBlock::Create(C, "exit", Fn);
  IRBuilder<> B(Entry);
  Value *StorPtr = Fn->getArg(0);
  Value *NoncePtr = Fn->getArg(1);
  Value *NSize = Fn->getArg(2);
  B.CreateBr(Loop);

  B.SetInsertPoint(Loop);
  PHINode *Idx = B.CreatePHI(I32, 2, "vm.zinit.i");
  Idx->addIncoming(ConstantInt::get(I32, 0), Entry);
  B.CreateStore(ConstantInt::get(NTy, 0),
                B.CreateInBoundsGEP(NTy, NoncePtr, {Idx}, "vm.zinit.np"));
  B.CreateStore(ConstantInt::get(MTy, 0),
                B.CreateInBoundsGEP(MTy, StorPtr, {Idx}, "vm.zinit.sp"));
  Value *NextI = B.CreateAdd(Idx, ConstantInt::get(I32, 1), "vm.zinit.in");
  Idx->addIncoming(NextI, Loop);
  B.CreateCondBr(B.CreateICmpEQ(NextI, NSize, "vm.zinit.done"), Exit, Loop);

  B.SetInsertPoint(Exit);
  B.CreateRetVoid();
  CreatedNew = true;
  return Fn;
}

// Shared per-module entry-only pooled constant initializer
// (`@__lyra_vm_cinit_{8,16,32,64}`): runs the entire per-pool constant table
// decode + masked register initialization loop in one `fastcc` call at VM
// function entry (zero per-constant or hot-loop call overhead).
static Function *getOrCreateVmCInitHelper(Module &M, unsigned Bits,
                                          const VmHelperParams &HP,
                                          bool &CreatedNew) {
  CreatedNew = false;
  std::string Name = "__lyra_vm_cinit_" + std::to_string(Bits);
  if (Function *Existing = M.getFunction(Name))
    return Existing;
  persistVmHelperSeed(M, HP.Seed);

  LLVMContext &C = M.getContext();
  const bool Wide = Bits > 32;
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  IntegerType *MTy = Type::getIntNTy(C, Bits);
  IntegerType *NTy = Wide ? I64 : I32;
  PointerType *PtrTy = PointerType::getUnqual(C);
  StructType *PoolCtxTy = getVmPoolCtxType(C);
  FunctionType *FT = FunctionType::get(
      I64, {PtrTy, PtrTy, PtrTy, PtrTy, I64},
      /*isVarArg=*/false);
  Function *Fn =
      Function::Create(FT, GlobalValue::InternalLinkage, Name, &M);
  Fn->setCallingConv(CallingConv::Fast);
  Fn->addFnAttr(Attribute::NoInline);
  Fn->addFnAttr(Attribute::NoUnwind);
  Fn->addFnAttr(Attribute::WillReturn);
  Fn->addFnAttr("lyra.runtime");
  for (unsigned ArgIdx : {0u, 1u, 2u, 3u}) {
    Fn->addParamAttr(ArgIdx, Attribute::ReadOnly);
    Fn->addParamAttr(ArgIdx,
                     Attribute::getWithCaptureInfo(C, CaptureInfo::none()));
  }

  BasicBlock *Entry = BasicBlock::Create(C, "entry", Fn);
  BasicBlock *Loop = BasicBlock::Create(C, "vm.cinit.loop", Fn);
  BasicBlock *Exit = BasicBlock::Create(C, "exit", Fn);
  IRBuilder<> B(Entry);

  Value *PCtx = Fn->getArg(0);
  Value *IdxArrPtr = Fn->getArg(1);
  Value *ValArrPtr = Fn->getArg(2);
  Value *MetaPtr = Fn->getArg(3);
  Value *CurTagIn = Fn->getArg(4);
  auto LoadCtxPtr = [&](unsigned FieldIdx, const char *PName) -> Value * {
    return B.CreateLoad(
        PtrTy,
        B.CreateInBoundsGEP(PoolCtxTy, PCtx,
                            {ConstantInt::get(I32, 0),
                             ConstantInt::get(I32, FieldIdx)}),
        PName);
  };
  Value *StorPtr = LoadCtxPtr(0, "vm.wc.stor");
  Value *NoncePtr = LoadCtxPtr(1, "vm.wc.nonce");
  Value *RCtxPtr = LoadCtxPtr(2, "vm.wc.rctx");
  Value *WCtxPtr = LoadCtxPtr(3, "vm.wc.wctx");

  auto TruncTo = [&](Value *V, IntegerType *Dst, const char *N) -> Value * {
    return V->getType() == Dst ? V : B.CreateTrunc(V, Dst, N);
  };
  auto LoadMeta = [&](unsigned Slot, const char *MName) -> Value * {
    return B.CreateLoad(
        I64, B.CreateInBoundsGEP(I64, MetaPtr, {ConstantInt::get(I32, Slot)}),
        MName);
  };

  Value *Count = TruncTo(LoadMeta(0, "vm.wc.cnt64"), I32, "vm.wc.cnt");
  Value *IdxKey = TruncTo(LoadMeta(1, "vm.wc.ik64"), I32, "vm.wc.ik");
  Value *IdxStride = TruncTo(LoadMeta(2, "vm.wc.is64"), I32, "vm.wc.is");
  Value *ValStride64 = LoadMeta(3, "vm.wc.vs64");
  Value *NonceBase64 = LoadMeta(4, "vm.wc.nb64");
  Value *NonceStride64 = LoadMeta(5, "vm.wc.ns64");

  Value *StorMul32 =
      TruncTo(emitVmLoadRCtxKey(B, RCtxPtr, NTy, 0, HP, "vm.wc.stm"), I32,
              "vm.wc.stm32");
  Value *SaltShr32 =
      TruncTo(emitVmLoadRCtxKey(B, RCtxPtr, NTy, 1, HP, "vm.wc.s13"), I32,
              "vm.wc.s13.32");
  Value *RegAddN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 2, HP, "vm.wc.add");
  Value *RegAdd32 = TruncTo(RegAddN, I32, "vm.wc.a32");
  Value *RegMulN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 3, HP, "vm.wc.mul");
  Value *RegSaltN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 4, HP, "vm.wc.salt");
  Value *FeistelMulN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 5, HP, "vm.wc.fm");
  Value *XorSaltN = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 6, HP, "vm.wc.xms");
  Value *XorMul1N = emitVmLoadRCtxKey(B, RCtxPtr, NTy, 7, HP, "vm.wc.xm1");

  Value *AffA =
      TruncTo(emitVmLoadWCtxKey(B, WCtxPtr, 0, HP, "vm.wc.affa"), MTy,
              "vm.wc.affa.ty");
  Value *TagPoolSalt = emitVmLoadWCtxKey(B, WCtxPtr, 2, HP, "vm.wc.nsalt");
  Value *TagStorSalt = emitVmLoadWCtxKey(B, WCtxPtr, 3, HP, "vm.wc.ssalt");
  Value *Mask =
      TruncTo(emitVmLoadWCtxKey(B, WCtxPtr, 4, HP, "vm.wc.mask"), I32,
              "vm.wc.mask32");
  Value *RegSalt64 = emitVmLoadWCtxKey(B, WCtxPtr, 5, HP, "vm.wc.rs64");
  Value *ValStrideT = TruncTo(ValStride64, MTy, "vm.wc.vstr");
  Function *FshlFn =
      Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {MTy});
  B.CreateBr(Loop);

  B.SetInsertPoint(Loop);
  PHINode *IdxPhi = B.CreatePHI(I32, 2, "vm.cinit.i");
  PHINode *TagPhi = B.CreatePHI(I64, 2, "vm.cinit.tag");
  IdxPhi->addIncoming(ConstantInt::get(I32, 0), Entry);
  TagPhi->addIncoming(CurTagIn, Entry);

  Value *RawIdx = B.CreateLoad(
      I32, B.CreateInBoundsGEP(I32, IdxArrPtr, {IdxPhi}, "vm.cinit.ip"),
      "vm.cinit.ri");
  Value *IdxMask = B.CreateAdd(
      IdxKey, B.CreateMul(IdxPhi, IdxStride, "vm.cinit.is"), "vm.cinit.im");
  Value *PhysIdx = B.CreateXor(RawIdx, IdxMask, "vm.cinit.pi");
  Value *EncC = B.CreateLoad(
      MTy, B.CreateInBoundsGEP(MTy, ValArrPtr, {IdxPhi}, "vm.cinit.vp"),
      "vm.cinit.rv");
  Value *I64Idx = B.CreateZExt(IdxPhi, I64, "vm.cinit.i64");
  Value *ITyIdx = TruncTo(I64Idx, MTy, "vm.cinit.ity");
  Value *EntryKey = B.CreateXor(
      AffA, B.CreateMul(ITyIdx, ValStrideT, "vm.cinit.ks"), "vm.cinit.key");
  Value *InitMix = B.CreateXor(
      RegSalt64,
      B.CreateAdd(NonceBase64,
                  B.CreateMul(I64Idx, NonceStride64, "vm.cinit.ns"),
                  "vm.cinit.nb"),
      "vm.wc.init.b");

  Value *IdxN = Wide ? B.CreateZExt(PhysIdx, I64, "vm.wc.idx") : PhysIdx;
  Value *SlotKey = B.CreateXor(
      B.CreateAdd(B.CreateMul(IdxN, RegMulN, "vm.wc.term"), RegAddN,
                  "vm.wc.bias"),
      RegSaltN, "vm.wc.sk");
  Value *BNT = TruncTo(InitMix, NTy, "vm.wc.bnt");
  Value *XM1 = emitVmXorM(B, BNT, XorSaltN, XorMul1N, SlotKey, Wide, HP, "vm.wc");
  Value *BW = TruncTo(XM1, MTy, "vm.wc.bw");
  Value *AddM = emitVmAddM(B, BNT, XorSaltN, SlotKey, MTy, Wide, HP, "vm.wc");
  Value *BiasedBNT = emitVmBiasedBNT(B, BNT, SlotKey, Wide, HP, "vm.wc");
  Value *Rot = emitVmRot(B, BNT, SlotKey, MTy, Wide, HP, "vm.wc");
  Value *EncConst =
      B.CreateXor(B.CreateXor(EncC, BW, "vm.wc.c1"), EntryKey, "vm.wc.const");
  Value *VRot = B.CreateCall(FshlFn, {EncConst, EncConst, Rot}, "vm.wc.renc");
  Value *VAdd = B.CreateAdd(VRot, AddM, "vm.wc.addv");
  Value *FrzX =
      B.CreateFreeze(B.CreateMul(VAdd, AffA, "vm.wc.mulv"), "vm.wc.x.frz");
  Value *SIdx = B.CreateAnd(
      B.CreateXor(
          B.CreateAdd(B.CreateMul(PhysIdx, StorMul32, "vm.wc.sm"), SaltShr32,
                      "vm.wc.sa"),
          RegAdd32, "vm.wc.sx"),
      Mask, "vm.wc.sperm");
  B.CreateStore(FrzX, B.CreateInBoundsGEP(MTy, StorPtr, {SIdx}, "vm.wc.sp"));
  Value *H = emitVmFeistelHash(B, FrzX, FeistelMulN, Wide, HP, "vm.wc");
  Value *StoredB =
      B.CreateFreeze(B.CreateXor(BiasedBNT, H, "vm.wc.sb"), "vm.wc.sb.frz");
  Value *NIdx = B.CreateAnd(TruncTo(SlotKey, I32, "vm.wc.k32"), Mask,
                            "vm.wc.nperm");
  B.CreateStore(StoredB,
                B.CreateInBoundsGEP(NTy, NoncePtr, {NIdx}, "vm.wc.np"));

  Value *NB64 = Wide ? StoredB : B.CreateZExt(StoredB, I64, "vm.wc.nb");
  Value *NX64 = Bits == 64 ? FrzX : B.CreateZExt(FrzX, I64, "vm.wc.nx");
  Value *NPos =
      B.CreateAdd(TagPoolSalt, B.CreateZExt(NIdx, I64, "vm.wc.ni"), "vm.wc.npm");
  Value *SPos =
      B.CreateAdd(TagStorSalt, B.CreateZExt(SIdx, I64, "vm.wc.si"), "vm.wc.spm");
  Value *NTerm = B.CreateMul(
      NB64,
      B.CreateOr(B.CreateXor(NB64, NPos, "vm.wc.nvx"), ConstantInt::get(I64, 1),
                 "vm.wc.nfac"),
      "vm.wc.nt");
  Value *STerm = B.CreateMul(
      NX64,
      B.CreateOr(B.CreateXor(NX64, SPos, "vm.wc.svx"), ConstantInt::get(I64, 1),
                 "vm.wc.sfac"),
      "vm.wc.st");
  Value *NextTag =
      B.CreateAdd(TagPhi, B.CreateAdd(NTerm, STerm, "vm.wc.dt"), "vm.wc.tagn");
  Value *NextI = B.CreateAdd(IdxPhi, ConstantInt::get(I32, 1), "vm.cinit.next");
  IdxPhi->addIncoming(NextI, Loop);
  TagPhi->addIncoming(NextTag, Loop);
  B.CreateCondBr(B.CreateICmpEQ(NextI, Count, "vm.cinit.done"), Exit, Loop);

  B.SetInsertPoint(Exit);
  B.CreateRet(NextTag);
  CreatedNew = true;
  return Fn;
}

// Shared per-module cold (non-loop) Tier-19 branchless multi-limb secret-
// rotated Klimov-Shamir equality helper (`@__lyra_vm_eq_{16,32,64}`):
// deduplicates ~170 IR instructions across every cold VM equality/branch
// handler while keeping hot-loop equality checks inline.
static Function *getOrCreateVmEqHelper(Module &M, unsigned Bits,
                                       bool CanBarrier, uint64_t HelperSeed,
                                       bool &CreatedNew) {
  CreatedNew = false;
  std::string Name = "__lyra_vm_eq_" + std::to_string(Bits);
  if (Function *Existing = M.getFunction(Name))
    return Existing;

  LLVMContext &C = M.getContext();
  IntegerType *I1 = Type::getInt1Ty(C);
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  IntegerType *ITy = Type::getIntNTy(C, Bits);
  FunctionType *FT =
      FunctionType::get(I1, {ITy, ITy, ITy, ITy, I64, I32}, /*isVarArg=*/false);
  Function *Fn =
      Function::Create(FT, GlobalValue::InternalLinkage, Name, &M);
  Fn->setCallingConv(CallingConv::Fast);
  Fn->addFnAttr(Attribute::NoInline);
  Fn->addFnAttr(Attribute::NoUnwind);
  Fn->addFnAttr(Attribute::WillReturn);
  Fn->addFnAttr(Attribute::getWithMemoryEffects(C, MemoryEffects::none()));
  Fn->addFnAttr("lyra.runtime");

  BasicBlock *Entry = BasicBlock::Create(C, "entry", Fn);
  IRBuilder<> B(Entry);
  Value *LA = B.CreateFreeze(Fn->getArg(0), "vm.eq.laf");
  Value *LB = B.CreateFreeze(Fn->getArg(1), "vm.eq.lbf");
  Value *RA = B.CreateFreeze(Fn->getArg(2), "vm.eq.raf");
  Value *RB = B.CreateFreeze(Fn->getArg(3), "vm.eq.rbf");
  Value *DynEnt64 = Fn->getArg(4);
  Value *TagDelta32 = Fn->getArg(5);

  uint64_t SeedIn = HelperSeed ^ (UINT64_C(0x564d4551484c5031) * (Bits + 1));
  auto TruncTo = [&](Value *V, IntegerType *Dst, const char *N) -> Value * {
    return V->getType() == Dst ? V : B.CreateTrunc(V, Dst, N);
  };
  uint64_t WMask = widthMask64(Bits);
  Value *M1 = TruncTo(
      B.CreateMul(DynEnt64,
                  ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)),
                  "vm.eq.m1p"),
      ITy, "vm.eq.m1");
  Value *M2 = TruncTo(
      B.CreateXor(DynEnt64, ConstantInt::get(I64, nextRandom(SeedIn)),
                  "vm.eq.m2x"),
      ITy, "vm.eq.m2");
  Value *M3 = B.CreateMul(
      B.CreateXor(M1, ConstantInt::get(ITy, nextRandom(SeedIn) & WMask),
                  "vm.eq.m3x"),
      ConstantInt::get(ITy, (nextRandom(SeedIn) | UINT64_C(1)) & WMask),
      "vm.eq.m3");
  Value *PA = B.CreateXor(B.CreateXor(LA, M1, "vm.eq.pa0"), M2, "vm.eq.pa");
  Value *PB = B.CreateXor(B.CreateXor(RB, M1, "vm.eq.pb0"), M3, "vm.eq.pb");
  Value *QA = B.CreateXor(B.CreateXor(RA, M1, "vm.eq.qa0"), M2, "vm.eq.qa");
  Value *QB = B.CreateXor(B.CreateXor(LB, M1, "vm.eq.qb0"), M3, "vm.eq.qb");
  Value *Rot = B.CreateOr(TruncTo(DynEnt64, ITy, "vm.eq.rt"),
                          ConstantInt::get(ITy, 1), "vm.eq.rot");
  Function *FshlFn =
      Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {ITy});
  LA = B.CreateCall(FshlFn, {PA, PA, Rot}, "vm.eq.rla");
  LB = B.CreateCall(FshlFn, {PB, PB, Rot}, "vm.eq.rlb");
  RA = B.CreateCall(FshlFn, {QA, QA, Rot}, "vm.eq.rra");
  RB = B.CreateCall(FshlFn, {QB, QB, Rot}, "vm.eq.rrb");

  auto EmitLimbDiff = [&](IntegerType *LimbTy, Value *La, Value *Lb, Value *Ra,
                          Value *Rb,
                          Value *Ent) -> std::pair<Value *, Value *> {
    unsigned LW = LimbTy->getBitWidth();
    uint64_t LMask = widthMask64(LW);
    auto RandOdd = [&](uint64_t Fallback) -> uint64_t {
      uint64_t V = (nextRandom(SeedIn) | UINT64_C(1)) & LMask;
      return V == 1 ? (Fallback & LMask) : V;
    };
    Value *RL = B.CreateAdd(
        B.CreateMul(Ent, ConstantInt::get(LimbTy, RandOdd(3)), "vm.eq.rl0"),
        ConstantInt::get(LimbTy, nextRandom(SeedIn) & LMask), "vm.eq.rl");
    Value *RR = B.CreateMul(
        B.CreateXor(Ent, ConstantInt::get(LimbTy, nextRandom(SeedIn) & LMask),
                    "vm.eq.rr0"),
        ConstantInt::get(LimbTy, RandOdd(5)), "vm.eq.rr");
    Value *S0 =
        B.CreateMul(Ent, ConstantInt::get(LimbTy, RandOdd(7)), "vm.eq.s0");
    Value *S1 = B.CreateXor(
        S0, B.CreateLShr(S0, ConstantInt::get(LimbTy, LW / 2 - 1), "vm.eq.s1"),
        "vm.eq.s2");
    Value *Scale = B.CreateOr(
        B.CreateMul(S1, ConstantInt::get(LimbTy, RandOdd(11)), "vm.eq.s3"),
        ConstantInt::get(LimbTy, 1), "vm.eq.s");
    Value *MaskM = B.CreateMul(
        B.CreateXor(Ent, ConstantInt::get(LimbTy, nextRandom(SeedIn) & LMask),
                    "vm.eq.m0"),
        ConstantInt::get(LimbTy, RandOdd(13)), "vm.eq.m");
    Value *AL = B.CreateAdd(B.CreateOr(La, Lb, "vm.eq.lo"), RL, "vm.eq.a");
    Value *BL = B.CreateAdd(B.CreateAnd(La, Lb, "vm.eq.la"), RL, "vm.eq.b");
    Value *CR = B.CreateAdd(B.CreateOr(Ra, Rb, "vm.eq.ro"), RR, "vm.eq.c");
    Value *DR = B.CreateAdd(B.CreateAnd(Ra, Rb, "vm.eq.ra"), RR, "vm.eq.d");
    Value *U = B.CreateAdd(
        B.CreateMul(B.CreateAdd(AL, DR, "vm.eq.ad"), Scale, "vm.eq.us"), MaskM,
        "vm.eq.u");
    Value *V = B.CreateAdd(
        B.CreateMul(B.CreateAdd(CR, BL, "vm.eq.cb"), Scale, "vm.eq.vs"), MaskM,
        "vm.eq.v");
    uint64_t C1O = RandOdd(3);
    uint64_t C1A = nextRandom(SeedIn) & LMask;
    uint64_t C1K = (nextRandom(SeedIn) | UINT64_C(5)) & LMask;
    uint64_t C2O = RandOdd(5);
    uint64_t C2A = nextRandom(SeedIn) & LMask;
    uint64_t C2K = (nextRandom(SeedIn) | UINT64_C(5)) & LMask;
    uint64_t C3O = RandOdd(7);
    unsigned Sh1 = LW / 2 - 1;
    unsigned Sh2 = LW / 3;
    auto EvalPi = [&](Value *Z) -> Value * {
      Value *T = B.CreateAdd(
          B.CreateMul(Z, ConstantInt::get(LimbTy, C1O), "vm.eq.p1m"),
          ConstantInt::get(LimbTy, C1A), "vm.eq.p1a");
      T = B.CreateAdd(T,
                      B.CreateOr(B.CreateMul(T, T, "vm.eq.p1q"),
                                 ConstantInt::get(LimbTy, C1K), "vm.eq.p1k"),
                      "vm.eq.p1t");
      T = B.CreateXor(
          T, B.CreateLShr(T, ConstantInt::get(LimbTy, Sh1), "vm.eq.p1s"),
          "vm.eq.p1x");
      T = B.CreateAdd(
          B.CreateMul(T, ConstantInt::get(LimbTy, C2O), "vm.eq.p2m"),
          ConstantInt::get(LimbTy, C2A), "vm.eq.p2a");
      T = B.CreateAdd(T,
                      B.CreateOr(B.CreateMul(T, T, "vm.eq.p2q"),
                                 ConstantInt::get(LimbTy, C2K), "vm.eq.p2k"),
                      "vm.eq.p2t");
      T = B.CreateXor(
          T, B.CreateLShr(T, ConstantInt::get(LimbTy, Sh2), "vm.eq.p2s"),
          "vm.eq.p2x");
      return B.CreateMul(T, ConstantInt::get(LimbTy, C3O), "vm.eq.p3");
    };
    Value *P = EvalPi(U);
    Value *Q = EvalPi(V);
    Value *Sym = B.CreateAdd(P, Q, "vm.eq.sym");
    Value *KOut = B.CreateOr(
        B.CreateMul(B.CreateXor(Sym, Ent, "vm.eq.ko0"),
                    ConstantInt::get(LimbTy, RandOdd(17)), "vm.eq.ko1"),
        ConstantInt::get(LimbTy, 1), "vm.eq.k");
    Value *Diff = B.CreateMul(B.CreateSub(P, Q, "vm.eq.pq"), KOut, "vm.eq.df");
    return {Diff, Sym};
  };

  Value *D32 = nullptr;
  if (Bits == 64 || Bits == 32) {
    unsigned HalfW = Bits / 2;
    IntegerType *HalfTy = IntegerType::get(C, HalfW);
    Value *ShiftC = ConstantInt::get(ITy, HalfW);
    Value *La0 = B.CreateTrunc(LA, HalfTy, "vm.eq.la0");
    Value *Lb0 = B.CreateTrunc(LB, HalfTy, "vm.eq.lb0");
    Value *Ra0 = B.CreateTrunc(RA, HalfTy, "vm.eq.ra0");
    Value *Rb0 = B.CreateTrunc(RB, HalfTy, "vm.eq.rb0");
    Value *La1 =
        B.CreateTrunc(B.CreateLShr(LA, ShiftC, "vm.eq.las"), HalfTy, "vm.eq.la1");
    Value *Lb1 =
        B.CreateTrunc(B.CreateLShr(LB, ShiftC, "vm.eq.lbs"), HalfTy, "vm.eq.lb1");
    Value *Ra1 =
        B.CreateTrunc(B.CreateLShr(RA, ShiftC, "vm.eq.ras"), HalfTy, "vm.eq.ra1");
    Value *Rb1 =
        B.CreateTrunc(B.CreateLShr(RB, ShiftC, "vm.eq.rbs"), HalfTy, "vm.eq.rb1");
    Value *Ent0 = TruncTo(DynEnt64, HalfTy, "vm.eq.ent0");
    auto [Diff0, Sym0] = EmitLimbDiff(HalfTy, La0, Lb0, Ra0, Rb0, Ent0);
    uint64_t HMask = widthMask64(HalfW);
    Value *Ent1 = B.CreateAdd(
        B.CreateXor(
            B.CreateMul(Sym0,
                        ConstantInt::get(
                            HalfTy, (nextRandom(SeedIn) | UINT64_C(1)) & HMask),
                        "vm.eq.e1m"),
            TruncTo(B.CreateLShr(DynEnt64, ConstantInt::get(I64, HalfW),
                                 "vm.eq.eh"),
                    HalfTy, "vm.eq.e1h"),
            "vm.eq.e1x"),
        ConstantInt::get(HalfTy, nextRandom(SeedIn) & HMask), "vm.eq.ent1");
    auto [Diff1, Sym1] = EmitLimbDiff(HalfTy, La1, Lb1, Ra1, Rb1, Ent1);
    (void)Sym1;
    if (HalfW == 32) {
      D32 = B.CreateOr(Diff0, Diff1, "vm.eq.dor");
    } else {
      Value *D0Z = B.CreateZExt(Diff0, I32, "vm.eq.d0z");
      Value *D1Z = B.CreateShl(B.CreateZExt(Diff1, I32, "vm.eq.d1z"),
                               ConstantInt::get(I32, 16), "vm.eq.d1s");
      D32 = B.CreateOr(D0Z, D1Z, "vm.eq.dor");
    }
  } else {
    Value *Ent0 = TruncTo(DynEnt64, ITy, "vm.eq.ent0");
    auto [Diff0, Sym0] = EmitLimbDiff(ITy, LA, LB, RA, RB, Ent0);
    (void)Sym0;
    D32 = B.CreateZExt(Diff0, I32, "vm.eq.dz");
  }
  D32 = B.CreateOr(D32, TagDelta32, "vm.eq.td");
  Value *D32Bar = D32;
  if (CanBarrier) {
    FunctionType *Bar32Ty = FunctionType::get(I32, {I32}, false);
    InlineAsm *Bar32 =
        InlineAsm::get(Bar32Ty, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *CI = B.CreateCall(Bar32Ty, Bar32, {D32}, "vm.eq.dbar");
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(Attribute::WillReturn);
    D32Bar = CI;
  }
  Value *D64 = B.CreateZExt(D32Bar, I64, "vm.eq.d64");
  Value *Sub =
      B.CreateAdd(D64, ConstantInt::get(I64, ~UINT64_C(0)), "vm.eq.sub");
  Value *SubBar = Sub;
  if (CanBarrier) {
    FunctionType *Bar64Ty = FunctionType::get(I64, {I64}, false);
    InlineAsm *Bar64 =
        InlineAsm::get(Bar64Ty, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *CI = B.CreateCall(Bar64Ty, Bar64, {Sub}, "vm.eq.sbar");
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(Attribute::WillReturn);
    SubBar = CI;
  }
  Value *EqBit = B.CreateTrunc(
      B.CreateLShr(SubBar, ConstantInt::get(I64, 63), "vm.eq.shr"), I1,
      "vm.eq.bit");
  B.CreateRet(EqBit);
  CreatedNew = true;
  return Fn;
}

static Value *emitCubicPerm(IRBuilder<> &B, Value *X, uint64_t A0, uint64_t A1,
                            uint64_t A2, uint64_t A3) {
  auto *ITy = cast<IntegerType>(X->getType());
  Value *T0 = B.CreateMul(X, ConstantInt::get(ITy, A3), "vm.c3");
  Value *T1 = B.CreateAdd(T0, ConstantInt::get(ITy, A2), "vm.c2");
  Value *T2 = B.CreateMul(T1, X, "vm.c2x");
  Value *T3 = B.CreateAdd(T2, ConstantInt::get(ITy, A1), "vm.c1");
  Value *T4 = B.CreateMul(T3, X, "vm.c1x");
  return B.CreateAdd(T4, ConstantInt::get(ITy, A0), "vm.c0");
}

// Rivest degree-3 permutation polynomial modulo 2^w (`a1` odd, `a2, a3` even
// nonzero): `P(x) == P(y)` iff `x == y` for all `w` in `8..=64`.
static Value *emitCubicEqICmp(IRBuilder<> &B, ICmpInst::Predicate Pred,
                              Value *LHS, Value *RHS, uint64_t &Seed,
                              bool FreezeOperands = false) {
  if (FreezeOperands) {
    LHS = B.CreateFreeze(LHS, "vm.icmp.lhs.frz");
    RHS = B.CreateFreeze(RHS, "vm.icmp.rhs.frz");
  }
  auto *ITy = cast<IntegerType>(LHS->getType());
  unsigned W = ITy->getBitWidth();
  uint64_t Mask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
  uint64_t A0 = nextRandom(Seed) & Mask;
  uint64_t A1 = (nextRandom(Seed) | 1u) & Mask;
  uint64_t A2 = (nextRandom(Seed) << 1) & Mask;
  if (A2 == 0)
    A2 = 2u & Mask;
  uint64_t A3 = (nextRandom(Seed) << 1) & Mask;
  if (A3 == 0)
    A3 = 2u & Mask;
  Value *PL = emitCubicPerm(B, LHS, A0, A1, A2, A3);
  Value *PR = emitCubicPerm(B, RHS, A0, A1, A2, A3);
  return B.CreateICmp(Pred, PL, PR, "vm.icmp.cubic");
}

static bool supportedBarrierTarget(const Module &M) {
  const StringRef Arch = M.getTargetTriple().getArchName();
  return Arch == "x86_64" || Arch == "aarch64" || Arch == "arm64";
}

static Value *emitBlindedInt(IRBuilder<> &B, IntegerType *ITy, uint64_t Bits,
                             uint64_t &KeySeed, const char *OpaqueName,
                             const char *DecodeName) {
  unsigned Width = ITy->getBitWidth();
  uint64_t Mask = Width == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
  Bits &= Mask;
  uint64_t Key = nextRandom(KeySeed) & Mask;
  while (Key == 0 || Key == Bits)
    Key = (Key + 1) & Mask;
  FunctionType *BarrierTy = FunctionType::get(ITy, {ITy}, false);
  InlineAsm *Barrier =
      InlineAsm::get(BarrierTy, "", "=r,0", /*hasSideEffects=*/false);
  CallInst *Opaque = B.CreateCall(
      BarrierTy, Barrier, {ConstantInt::get(ITy, (Bits ^ Key) & Mask)},
      OpaqueName);
  Opaque->setDoesNotAccessMemory();
  Opaque->setDoesNotThrow();
  Opaque->addFnAttr(Attribute::WillReturn);
  return B.CreateXor(Opaque, ConstantInt::get(ITy, Key), DecodeName);
}

void buildCandidate(Plan &P, uint64_t Seed, Candidate &Out) {
  Function &F = P.F;
  Module &M = *F.getParent();
  LLVMContext &C = M.getContext();
  Type *I32 = Type::getInt32Ty(C);
  const VmHelperParams HP = deriveVmHelperParams(M, Seed);
  // Tier 90: Polymorphic VM record stride, base offset, tag cadence, and salt shift
  // when --vm-opaque-dispatch is active, eliminating fixed 64-byte (`<< 6`) record
  // stride, fixed word-0 opcode offset, and fixed tag/salt constants.
  uint64_t GeoSeed = Seed ^ UINT64_C(0x564d47454f4d3930);
  uint32_t PhysRecordWords = RecordWords;
  uint32_t RecordBaseOffset = 0u;
  uint32_t TagCheckMask = 1023u;
  uint32_t SaltShift = 13u;
  if (P.EnableOpaqueDispatch) {
    static constexpr uint32_t kPhysWidths[4] = {18u, 20u, 22u, 24u};
    static constexpr uint32_t kTagMasks[4] = {255u, 511u, 1023u, 2047u};
    static constexpr uint32_t kSaltShifts[7] = {7u, 11u, 13u, 17u, 19u, 23u, 29u};
    PhysRecordWords = kPhysWidths[nextRandom(GeoSeed) & 3u];
    uint32_t ExtraWords = PhysRecordWords - RecordWords;
    RecordBaseOffset = 1u + static_cast<uint32_t>(nextRandom(GeoSeed) % ExtraWords);
    TagCheckMask = kTagMasks[nextRandom(GeoSeed) & 3u];
    SaltShift = kSaltShifts[nextRandom(GeoSeed) % 7u];
  }
  ArrayType *RecordTy = ArrayType::get(I32, PhysRecordWords);
  // Wait to construct `CodeTy` until `PhysNumRecords` (including Upgrade 5B
  // seeded decoy records) is computed below.
  for (unsigned N = 0; N != P.Handlers.size(); ++N) {
    uint32_t Op;
    bool Unique;
    do {
      Op = static_cast<uint32_t>(nextRandom(Seed));
      Unique = Op != 0;
      for (unsigned H = 0; H != N && Unique; ++H)
        Unique = P.Handlers[H].Opcode != Op;
    } while (!Unique);
    P.Handlers[N].Opcode = Op;
  }

  uint64_t KeySeed = Seed ^ UINT64_C(0x564d4b4559424331);
  uint32_t BaseKey = 0;
  uint32_t PcStride = 0;
  uint32_t FieldStride = 0;
  if (P.EnableKeyedBytecode) {
    BaseKey = static_cast<uint32_t>(nextRandom(KeySeed)) | 1u;
    PcStride = static_cast<uint32_t>(nextRandom(KeySeed)) | 1u;
    FieldStride = static_cast<uint32_t>(nextRandom(KeySeed)) | 1u;
  }

  const uint32_t NumRecords = static_cast<uint32_t>(P.Records.size());
  uint64_t DecoySeed = Seed ^ UINT64_C(0x4445434f59564d35);
  const bool EnableDecoys = P.EnableOpaqueDispatch && P.EnableKeyedBytecode &&
                            supportedBarrierTarget(M) && !P.Handlers.empty();
  const uint32_t DecoyRecs =
      EnableDecoys
          ? std::min<uint32_t>(
                2u + static_cast<uint32_t>(nextRandom(DecoySeed) % 5u),
                P.maxRecords() > NumRecords ? (P.maxRecords() - NumRecords) : 0u)
          : 0u;
  const uint32_t PhysNumRecords = NumRecords + DecoyRecs;
  ArrayType *CodeTy = ArrayType::get(RecordTy, PhysNumRecords);
  SmallVector<uint32_t, MaxRecords> LogToPhys(NumRecords);
  SmallVector<uint32_t, MaxRecords> PhysToLog(PhysNumRecords, UINT32_MAX);
  for (uint32_t I = 0; I != NumRecords; ++I) {
    LogToPhys[I] = I;
    PhysToLog[I] = I;
  }

  uint32_t PcMul = 1;
  uint32_t PcMulInv = 1;
  uint32_t PcAdd = 0;
  uint32_t PcTQuad = 0;
  uint32_t PcNlKind = 0;
  uint32_t PcNlShift = 17;
  uint32_t InvocKey = 0;
  uint32_t NextSalt = 0;
  uint32_t OpMul = 1;
  uint32_t OpMulInv = 1;
  uint32_t OpAdd = 0;
  uint32_t OpTQuad = 0;
  uint32_t OpNlKind = 0;
  uint32_t OpNlShift = 17;
  uint32_t OpXor = 0;
  uint64_t OpaqueSeed = Seed ^ UINT64_C(0x564d4f5041514431);
  const bool CanBarrier = supportedBarrierTarget(M);
  const bool UseIndirectDispatch =
      P.EnableOpaqueDispatch && CanBarrier && !P.Handlers.empty();
  const bool UseRegMask = P.EnableOpaqueDispatch && CanBarrier;
  const uint32_t NumHandlers = static_cast<uint32_t>(P.Handlers.size());
  const uint32_t DecoyHdlCount =
      (UseIndirectDispatch && EnableDecoys)
          ? (1u + static_cast<uint32_t>(nextRandom(DecoySeed) % 3u))
          : 0u;
  const uint32_t HandlerTableLen =
      UseIndirectDispatch ? (NumHandlers + 1u + DecoyHdlCount) : 0u;
  SmallVector<uint32_t, 4> DecoyHandlerSlots(DecoyHdlCount, 0u);
  const Triple TargetTT(M.getTargetTriple());
  const bool UseRelHandlerTable =
      UseIndirectDispatch && P.EnableOpaqueDispatch &&
      (TargetTT.isOSBinFormatELF() || TargetTT.isOSBinFormatMachO()) &&
      !M.getDataLayout().isBigEndian() &&
      M.getDataLayout().getPointerSizeInBits(0) == 64;
  const uint32_t RelOffBias =
      UseRelHandlerTable
          ? (static_cast<uint32_t>(nextRandom(DecoySeed)) | 1u)
          : 0u;
  const bool UseStackBytecode =
      P.EnableStackBytecode && P.EnableKeyedBytecode &&
      PhysNumRecords <= (P.IsSharedEngine ? 512u : 256u);
  Out.UseRelHandlerTable = UseRelHandlerTable;
  Out.RelOffBias = RelOffBias;
  Out.RelHandlerTables = UseRelHandlerTable ? 1u : 0u;
  Out.DecoyRecords = DecoyRecs;
  Out.DecoyHandlers = DecoyHdlCount;
  Out.StackBytecodeFunctions = UseStackBytecode ? 1u : 0u;
  const bool UseThreadedDispatch =
      P.EnableThreadedDispatch && UseIndirectDispatch &&
      P.Handlers.size() <= (P.IsSharedEngine ? 128u : 32u);
  const bool InlineAllVRegAccess =
      UseThreadedDispatch && P.Handlers.size() <= 24;
  // Tier 92: Invocation-dynamic + merge-safe cross-record path-entangled VPC
  // (`Pushan`/`VMSpec` hardening). Every record `Log` carries a distinct 32-bit
  // `RecordPathKey[Log]` stored masked in padding slot `RecordBaseOffset - 1`
  // of `Out.Code` (zero extra `.rodata` globals). Outgoing PCs are XOR-entangled
  // with the source record's `RecordPathKey`, while in-flight `CurPathVal`
  // accumulates `RecordPathKey[cur] ^ DynVpcKey(RegSalt)` across transitions.
  const bool UsePathEntangledVpc =
      UseThreadedDispatch && UseRegMask && CanBarrier &&
      P.EnableOpaqueDispatch && P.EnableKeyedBytecode && RecordBaseOffset >= 1u;
  uint64_t PathSeed = Seed ^ UINT64_C(0x5041544856504339);
  SmallVector<uint32_t, MaxRecords> RecordPathKey(NumRecords, 0u);
  uint32_t PathKeyBase = 0u;
  uint32_t PathKeyStride = 0u;
  if (UsePathEntangledVpc) {
    for (uint32_t I = 0; I != NumRecords; ++I)
      RecordPathKey[I] = static_cast<uint32_t>(nextRandom(PathSeed)) | 1u;
    PathKeyBase = static_cast<uint32_t>(nextRandom(PathSeed)) | 1u;
    PathKeyStride = static_cast<uint32_t>(nextRandom(PathSeed)) | 1u;
  }
  SmallVector<uint32_t, 64> HandlerSlot(NumHandlers, 0);
  uint32_t InvalidSlot = 0;
  SmallVector<SmallVector<uint32_t, 64>, 16> RegLogToPhys(P.Pools.size());
  for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
    const uint32_t Count = P.Pools[PoolIdx].Count;
    RegLogToPhys[PoolIdx].resize(Count);
    for (uint32_t I = 0; I != Count; ++I)
      RegLogToPhys[PoolIdx][I] = I;
  }
  uint64_t RegKey64 = 0;
  uint64_t RegMul64 = 1;
  uint64_t StorMul64 = 1;
  uint64_t RegAdd64 = 0;
  uint64_t RegMixMul64 = 1;
  uint64_t AffA64 = 1;
  uint64_t AffAInv64 = 1;
  uint64_t FeistelMul64 = 1;
  uint64_t XorMaskMul1_64 = 1;
  uint64_t XorMaskSalt64 = 0;
  uint64_t RegStepMul64 = 1;
  uint64_t InitStepXor64 = 0;
  uint64_t TagMul64 = 1;
  uint32_t TagCheckPhase = 6;
  SmallVector<uint64_t, 16> TagPoolSalts(P.Pools.size(), 0);
  auto IsAffType = [&](Type *Ty) -> bool {
    return UseRegMask && Ty->isIntegerTy() &&
           cast<IntegerType>(Ty)->getBitWidth() >= 2;
  };
  auto IsMaskedFpType = [&](Type *Ty) -> bool {
    return UseRegMask && (Ty->isFloatTy() || Ty->isDoubleTy());
  };
  auto IsMaskedPoolType = [&](Type *Ty) -> bool {
    return UseRegMask &&
           (Ty->isIntegerTy() || Ty->isFloatTy() || Ty->isDoubleTy());
  };
  auto MaskIntTy = [&](Type *Ty) -> IntegerType * {
    if (auto *ITy = dyn_cast<IntegerType>(Ty))
      return ITy;
    if (Ty->isFloatTy())
      return Type::getInt32Ty(C);
    if (Ty->isDoubleTy())
      return Type::getInt64Ty(C);
    llvm_unreachable("unexpected non-masked pool type");
  };
  auto IsAffEqCmp = [&](const Instruction *I) -> bool {
    const auto *Cmp = dyn_cast_or_null<ICmpInst>(I);
    if (!Cmp)
      return false;
    ICmpInst::Predicate Pred = Cmp->getPredicate();
    return (Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE) &&
           IsAffType(Cmp->getOperand(0)->getType());
  };
  auto PermuteSlot = [&](Type *Ty, uint32_t LogSlot) -> uint32_t {
    if (!UseRegMask)
      return LogSlot;
    unsigned N = 0;
    while (P.Pools[N].Ty != Ty)
      ++N;
    return RegLogToPhys[N][LogSlot];
  };
  // Tier 82 + Tier 90: Polymorphic 4-variant nonlinear 32-bit T-function bijection
  // for PC and handler-slot decoding under --vm-threaded-dispatch:
  //   kind 0: v ^ ((v^2 * Q) << s),  s in {17, 18, 19, 20} (exact involution, never << 16)
  //   kind 1: v + ((v^2) | oddC)     (Klimov-Shamir add-or-square)
  //   kind 2: v ^ ((v^2) | oddC)     (Klimov-Shamir xor-or-square)
  //   kind 3: v - ((v^2) | oddC)     (Klimov-Shamir sub-or-square)
  // All 4 are exact bijections on Z / 2^32 Z invertible at compile time in 32
  // Hensel bit-lifting steps, breaking both 4-point SiMBA and fixed `<< 16` scans.
  auto DecodeNl32Host = [](uint32_t V, uint32_t Kind, uint32_t Param,
                           uint32_t Shift) -> uint32_t {
    if (Param == 0u)
      return V;
    uint32_t Sq = static_cast<uint32_t>(V * V);
    if (Kind == 0u)
      return V ^ (static_cast<uint32_t>(Sq * Param) << Shift);
    uint32_t Mix = Sq | Param;
    if (Kind == 1u)
      return static_cast<uint32_t>(V + Mix);
    if (Kind == 2u)
      return V ^ Mix;
    return static_cast<uint32_t>(V - Mix);
  };
  auto EncodeNl32Host = [&](uint32_t Target, uint32_t Kind, uint32_t Param,
                            uint32_t Shift) -> uint32_t {
    if (Param == 0u)
      return Target;
    if (Kind == 0u)
      return DecodeNl32Host(Target, 0u, Param, Shift);
    uint32_t U = 0u;
    for (uint32_t K = 0u; K != 32u; ++K) {
      if (((DecodeNl32Host(U, Kind, Param, Shift) ^ Target) >> K) & 1u)
        U |= (1u << K);
    }
    return U;
  };
  auto EncodePhysPc = [&](uint32_t Phys) -> uint32_t {
    uint32_t A = static_cast<uint32_t>(Phys * PcMul + PcAdd);
    return EncodeNl32Host(A, PcNlKind, PcTQuad, PcNlShift) ^ InvocKey;
  };
  auto EncodeTargetPc = [&](uint32_t SrcLog, uint32_t DstLog) -> uint32_t {
    uint32_t Base = EncodePhysPc(LogToPhys[DstLog]);
    return UsePathEntangledVpc ? (Base ^ RecordPathKey[SrcLog]) : Base;
  };
  auto EncodeOpcode = [&](uint32_t RawOp) -> uint32_t {
    uint32_t A = static_cast<uint32_t>(RawOp * OpMul + OpAdd);
    return EncodeNl32Host(A, OpNlKind, OpTQuad, OpNlShift) ^ OpXor;
  };

  if (P.EnableOpaqueDispatch) {
    SmallVector<uint32_t, MaxRecords> PhysPerm(PhysNumRecords);
    for (uint32_t I = 0; I != PhysNumRecords; ++I)
      PhysPerm[I] = I;
    for (uint32_t I = PhysNumRecords; I > 1; --I) {
      uint32_t J = static_cast<uint32_t>(nextRandom(OpaqueSeed) % I);
      std::swap(PhysPerm[I - 1], PhysPerm[J]);
    }
    if (PhysNumRecords > 1 && PhysPerm[0] == 0)
      std::swap(PhysPerm[0], PhysPerm[1]);
    std::fill(PhysToLog.begin(), PhysToLog.end(), UINT32_MAX);
    for (uint32_t Log = 0; Log != NumRecords; ++Log) {
      LogToPhys[Log] = PhysPerm[Log];
      PhysToLog[PhysPerm[Log]] = Log;
    }

    PcMul = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    if (PcMul == 1u)
      PcMul = 3u;
    PcMulInv = static_cast<uint32_t>(invMod2W(PcMul, UINT64_C(0xFFFFFFFF)));
    PcAdd = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    InvocKey = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    NextSalt = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    OpMul = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    if (OpMul == 1u)
      OpMul = 3u;
    OpMulInv = static_cast<uint32_t>(invMod2W(OpMul, UINT64_C(0xFFFFFFFF)));
    OpAdd = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    OpXor = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    if (P.EnableThreadedDispatch && UseIndirectDispatch) {
      uint64_t NLSeed =
          OpaqueSeed ^ UINT64_C(0xA5C391E7B42D6F01);
      PcNlKind = static_cast<uint32_t>(nextRandom(NLSeed) & 3u);
      PcNlShift = 17u + static_cast<uint32_t>(nextRandom(NLSeed) & 3u);
      PcTQuad = static_cast<uint32_t>(nextRandom(NLSeed)) | 1u;
      if (PcTQuad == 1u || PcTQuad == ~0u)
        PcTQuad = 0x9e3779b9u;
      OpNlKind = static_cast<uint32_t>(nextRandom(NLSeed) & 3u);
      OpNlShift = 17u + static_cast<uint32_t>(nextRandom(NLSeed) & 3u);
      OpTQuad = static_cast<uint32_t>(nextRandom(NLSeed)) | 1u;
      if (OpTQuad == 1u || OpTQuad == ~0u)
        OpTQuad = 0x85ebca77u;
    }

    if (UseIndirectDispatch) {
      SmallVector<uint32_t, 64> SlotPerm(HandlerTableLen);
      for (uint32_t I = 0; I != HandlerTableLen; ++I)
        SlotPerm[I] = I;
      for (uint32_t I = HandlerTableLen; I > 1; --I) {
        uint32_t J = static_cast<uint32_t>(nextRandom(OpaqueSeed) % I);
        std::swap(SlotPerm[I - 1], SlotPerm[J]);
      }
      for (uint32_t HIdx = 0; HIdx != NumHandlers; ++HIdx) {
        HandlerSlot[HIdx] = SlotPerm[HIdx];
        P.Handlers[HIdx].Opcode = EncodeOpcode(HandlerSlot[HIdx]);
      }
      InvalidSlot = SlotPerm[NumHandlers];
      for (uint32_t D = 0; D != DecoyHdlCount; ++D)
        DecoyHandlerSlots[D] = SlotPerm[NumHandlers + 1u + D];
    }

    if (UseRegMask) {
      for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
        auto &Perm = RegLogToPhys[PoolIdx];
        const uint32_t Count = static_cast<uint32_t>(Perm.size());
        if (Count > 1) {
          for (uint32_t I = Count; I > 1; --I) {
            uint32_t J = static_cast<uint32_t>(nextRandom(OpaqueSeed) % I);
            std::swap(Perm[I - 1], Perm[J]);
          }
          if (Perm[0] == 0)
            std::swap(Perm[0], Perm[1]);
        }
      }
      RegKey64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      RegMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (RegMul64 == 1)
        RegMul64 = 3;
      StorMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (StorMul64 == 1 || StorMul64 == RegMul64)
        StorMul64 = (RegMul64 + 4) | UINT64_C(1);
      if (StorMul64 == 1)
        StorMul64 = 9;
      RegAdd64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      RegMixMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (RegMixMul64 == 1)
        RegMixMul64 = 5;
      AffA64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (AffA64 == 1 || AffA64 == RegMul64)
        AffA64 = (RegMul64 + 2) | UINT64_C(1);
      if (AffA64 == 1)
        AffA64 = 7;
      AffAInv64 = invMod2W(AffA64, ~UINT64_C(0));
      FeistelMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (FeistelMul64 == 1)
        FeistelMul64 = 0x9e3779b97f4a7c15ULL;
      uint64_t XorMaskSeed = FeistelMul64 ^ UINT64_C(0x584f524d534b3238);
      XorMaskMul1_64 = nextRandom(XorMaskSeed) | UINT64_C(1);
      if (XorMaskMul1_64 == 1)
        XorMaskMul1_64 = 0xbf58476d1ce4e5b9ULL;
      XorMaskSalt64 = nextRandom(XorMaskSeed);
      if (XorMaskSalt64 == 0)
        XorMaskSalt64 = 0x517cc1b727220a95ULL;
      RegStepMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (RegStepMul64 == 1)
        RegStepMul64 = 13;
      InitStepXor64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      TagMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (TagMul64 == 1)
        TagMul64 = 0xbf58476d1ce4e5b9ULL;
      TagCheckPhase = (P.IsSharedEngine ? 64u : 5u) +
                      (static_cast<uint32_t>(nextRandom(OpaqueSeed)) & 15u);
      for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx)
        TagPoolSalts[PoolIdx] = nextRandom(OpaqueSeed) | UINT64_C(1);
    }

    Type *I1Ty = Type::getInt1Ty(C);
    for (uint32_t Log = 0; Log != NumRecords; ++Log) {
      Record &R = P.Records[Log];
      const Handler &H = P.Handlers[R.HandlerIndex];
      switch (H.K) {
      case Kind::SuperDag: {
        size_t M = H.Dag.OutputTypes.size();
        for (size_t J = 0; J != M; ++J)
          R.Words[1 + J] = PermuteSlot(H.Dag.OutputTypes[J], R.Words[1 + J]);
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          R.Words[1 + M + K] =
              PermuteSlot(H.Dag.InputTypes[K], R.Words[1 + M + K]);
        break;
      }
      case Kind::SuperDagBranch: {
        size_t M = H.Dag.OutputTypes.size();
        size_t KLen = H.Dag.InputTypes.size();
        for (size_t J = 0; J != M; ++J)
          R.Words[1 + J] = PermuteSlot(H.Dag.OutputTypes[J], R.Words[1 + J]);
        for (size_t K = 0; K != KLen; ++K)
          R.Words[1 + M + K] =
              PermuteSlot(H.Dag.InputTypes[K], R.Words[1 + M + K]);
        R.Words[1 + M + KLen] = EncodeTargetPc(Log, R.Words[1 + M + KLen]);
        R.Words[2 + M + KLen] = EncodeTargetPc(Log, R.Words[2 + M + KLen]);
        break;
      }
      case Kind::SuperDagRet: {
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          R.Words[1 + K] = PermuteSlot(H.Dag.InputTypes[K], R.Words[1 + K]);
        break;
      }
      case Kind::SuperLoadBranch:
        R.Words[1] = PermuteSlot(H.Ty2, R.Words[1]);
        if (!foldedConstICmpOperand(*H.Source, 1 - H.Forward, P.FoldConstICmp))
          R.Words[3] = PermuteSlot(H.Ty, R.Words[3]);
        R.Words[4] = EncodeTargetPc(Log, R.Words[4]);
        R.Words[5] = EncodeTargetPc(Log, R.Words[5]);
        break;
      case Kind::SuperLoad2Branch:
        R.Words[1] = PermuteSlot(H.Ty2, R.Words[1]);
        R.Words[3] = PermuteSlot(H.Ty2, R.Words[3]);
        R.Words[5] = EncodeTargetPc(Log, R.Words[5]);
        R.Words[6] = EncodeTargetPc(Log, R.Words[6]);
        break;
      case Kind::SuperBinary:
        R.Words[1] = PermuteSlot(H.Second->getType(), R.Words[1]);
        R.Words[2] = PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        R.Words[3] = PermuteSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] =
            PermuteSlot(H.Second->getOperand(1 - H.Forward)->getType(), R.Words[4]);
        break;
      case Kind::SuperSelect:
        R.Words[1] = PermuteSlot(H.Second->getType(), R.Words[1]);
        if (!foldedConstICmpOperand(*H.Source, 0, P.FoldConstICmp))
          R.Words[2] = PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, P.FoldConstICmp))
          R.Words[3] = PermuteSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] = PermuteSlot(H.Second->getType(), R.Words[4]);
        R.Words[5] = PermuteSlot(H.Second->getType(), R.Words[5]);
        break;
      case Kind::SuperBranch:
        if (!foldedConstICmpOperand(*H.Source, 0, P.FoldConstICmp))
          R.Words[2] = PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, P.FoldConstICmp))
          R.Words[3] = PermuteSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] = EncodeTargetPc(Log, R.Words[4]);
        R.Words[5] = EncodeTargetPc(Log, R.Words[5]);
        break;
      case Kind::VLoadMaskedTable:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty2, R.Words[2]);
        break;
      case Kind::SuperLoad:
        R.Words[1] = PermuteSlot(
            H.PostCast ? H.PostCast->getType() : H.Second->getType(),
            R.Words[1]);
        if (H.PreBinOp) {
          R.Words[2] =
              PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
          R.Words[3] =
              PermuteSlot(H.PreBinOp->getOperand(0)->getType(), R.Words[3]);
          R.Words[4] =
              PermuteSlot(H.PreBinOp->getOperand(1)->getType(), R.Words[4]);
        } else {
          for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
            if (!fixedOperand(*H.Source, O)) {
              Type *OpTy = (O == 1 && H.PreCast)
                               ? H.PreCast->getOperand(0)->getType()
                               : H.Source->getOperand(O)->getType();
              R.Words[2 + O] = PermuteSlot(OpTy, R.Words[2 + O]);
            }
        }
        break;
      case Kind::SuperStore:
        R.Words[1] = PermuteSlot(
            cast<StoreInst>(H.Second)->getValueOperand()->getType(),
            R.Words[1]);
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedOperand(*H.Source, O)) {
            Type *OpTy = (O == 1 && H.PreCast)
                             ? H.PreCast->getOperand(0)->getType()
                             : H.Source->getOperand(O)->getType();
            R.Words[2 + O] = PermuteSlot(OpTy, R.Words[2 + O]);
          }
        break;
      case Kind::SuperLoadImm:
        R.Words[1] = PermuteSlot(
            H.PostCast ? H.PostCast->getType() : H.Second->getType(),
            R.Words[1]);
        R.Words[2] =
            PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        break;
      case Kind::SuperStoreImm:
        R.Words[1] = PermuteSlot(
            cast<StoreInst>(H.Second)->getValueOperand()->getType(),
            R.Words[1]);
        R.Words[2] =
            PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        break;
      case Kind::SuperGepCast:
        R.Words[1] = PermuteSlot(H.Second->getType(), R.Words[1]);
        R.Words[2] =
            PermuteSlot(H.Second->getOperand(0)->getType(), R.Words[2]);
        R.Words[3] =
            PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[3]);
        break;
      case Kind::SuperMemPostInc:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty2, R.Words[2]);
        break;
      case Kind::Operation:
        if (!H.Source->getType()->isVoidTy())
          R.Words[1] = PermuteSlot(H.Source->getType(), R.Words[1]);
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedCallOperand(*H.Source, O, P.EnableOpaqueDispatch) &&
              !foldedConstICmpOperand(*H.Source, O, P.FoldConstICmp))
            R.Words[2 + O] =
                PermuteSlot(H.Source->getOperand(O)->getType(), R.Words[2 + O]);
        break;
      case Kind::AggCall: {
        unsigned DstCount =
            aggFlatCount(H.Source->getType(), P.EnableOpaqueDispatch);
        if (safeFlatAggregateType(H.Source->getType(),
                                  P.EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != DstCount; ++K)
            R.Words[1 + K] = PermuteSlot(
                aggElementType(H.Source->getType(), K), R.Words[1 + K]);
        } else if (DstCount == 1) {
          R.Words[1] = PermuteSlot(H.Source->getType(), R.Words[1]);
        }
        unsigned WordPos = 1 + DstCount;
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O) {
          if (fixedCallOperand(*H.Source, O, P.EnableOpaqueDispatch))
            continue;
          Type *OpTy = H.Source->getOperand(O)->getType();
          if (safeFlatAggregateType(OpTy, P.EnableOpaqueDispatch)) {
            for (unsigned K = 0; K != aggNumElements(OpTy); ++K) {
              R.Words[WordPos] =
                  PermuteSlot(aggElementType(OpTy, K), R.Words[WordPos]);
              ++WordPos;
            }
          } else {
            R.Words[WordPos] = PermuteSlot(OpTy, R.Words[WordPos]);
            ++WordPos;
          }
        }
        break;
      }
      case Kind::Copy:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        break;
      case Kind::CopyJump:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        R.Words[3] = EncodeTargetPc(Log, R.Words[3]);
        break;
      case Kind::Copy2:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        R.Words[3] = PermuteSlot(H.Ty2, R.Words[3]);
        R.Words[4] = PermuteSlot(H.Ty2, R.Words[4]);
        break;
      case Kind::Copy2Jump:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        R.Words[3] = PermuteSlot(H.Ty2, R.Words[3]);
        R.Words[4] = PermuteSlot(H.Ty2, R.Words[4]);
        R.Words[5] = EncodeTargetPc(Log, R.Words[5]);
        break;
      case Kind::Copy3:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        R.Words[3] = PermuteSlot(H.Ty2, R.Words[3]);
        R.Words[4] = PermuteSlot(H.Ty2, R.Words[4]);
        R.Words[5] = PermuteSlot(H.Ty3, R.Words[5]);
        R.Words[6] = PermuteSlot(H.Ty3, R.Words[6]);
        break;
      case Kind::Copy3Jump:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        R.Words[3] = PermuteSlot(H.Ty2, R.Words[3]);
        R.Words[4] = PermuteSlot(H.Ty2, R.Words[4]);
        R.Words[5] = PermuteSlot(H.Ty3, R.Words[5]);
        R.Words[6] = PermuteSlot(H.Ty3, R.Words[6]);
        R.Words[7] = EncodeTargetPc(Log, R.Words[7]);
        break;
      case Kind::Jump:
        R.Words[2] = EncodeTargetPc(Log, R.Words[2]);
        break;
      case Kind::BcKeyJump:
        R.Words[3] = EncodeTargetPc(Log, R.Words[3]);
        break;
      case Kind::Branch:
        R.Words[2] = PermuteSlot(I1Ty, R.Words[2]);
        R.Words[3] = EncodeTargetPc(Log, R.Words[3]);
        R.Words[4] = EncodeTargetPc(Log, R.Words[4]);
        break;
      case Kind::SwitchCase:
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        if (IsAffType(H.Ty)) {
          unsigned W = cast<IntegerType>(H.Ty)->getBitWidth();
          uint64_t Mask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
          uint64_t Imm = static_cast<uint64_t>(R.Words[3]) |
                         (static_cast<uint64_t>(R.Words[4]) << 32);
          uint64_t Scaled = (Imm ^ AffA64) & Mask;
          R.Words[3] = static_cast<uint32_t>(Scaled);
          R.Words[4] = static_cast<uint32_t>(Scaled >> 32);
        }
        R.Words[5] = EncodeTargetPc(Log, R.Words[5]);
        R.Words[6] = EncodeTargetPc(Log, R.Words[6]);
        break;
      case Kind::SwitchCasePf:
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        R.Words[5] = EncodeTargetPc(Log, R.Words[5]);
        R.Words[6] = EncodeTargetPc(Log, R.Words[6]);
        break;
      case Kind::SwitchDense:
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        R.Words[4] = EncodeTargetPc(Log, R.Words[4]);
        for (uint32_t K = 0; K != R.Words[3]; ++K)
          R.Words[5 + K] = EncodeTargetPc(Log, R.Words[5 + K]);
        break;
      case Kind::Return:
        if (safeFlatAggregateType(H.Ty, P.EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != aggNumElements(H.Ty); ++K)
            R.Words[2 + K] =
                PermuteSlot(aggElementType(H.Ty, K), R.Words[2 + K]);
        } else if (P.EnableOpaqueDispatch && H.Ty->isIntegerTy(128)) {
          Type *I64Ty = Type::getInt64Ty(C);
          R.Words[2] = PermuteSlot(I64Ty, R.Words[2]);
          R.Words[3] = PermuteSlot(I64Ty, R.Words[3]);
        } else if (!H.Ty->isVoidTy()) {
          R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        }
        break;
      case Kind::Invoke: {
        const auto *Inv = cast<InvokeInst>(H.Source);
        const auto *LP = dyn_cast_or_null<LandingPadInst>(H.Second);
        InvokeLayout L = computeInvokeLayout(*Inv, LP, P.EnableOpaqueDispatch);
        R.Words[1] = EncodeTargetPc(Log, R.Words[1]);
        if (LP)
          R.Words[2] = EncodeTargetPc(Log, R.Words[2]);
        for (unsigned K = 0; K != L.RetCount; ++K)
          R.Words[L.RetStart + K] =
              PermuteSlot(L.RetTypes[K], R.Words[L.RetStart + K]);
        for (unsigned K = 0; K != L.LpCount; ++K)
          R.Words[L.LpStart + K] =
              PermuteSlot(L.LpTypes[K], R.Words[L.LpStart + K]);
        if (L.CalleeWord != 0)
          R.Words[L.CalleeWord] = PermuteSlot(
              Inv->getCalledOperand()->getType(), R.Words[L.CalleeWord]);
        for (unsigned K = 0; K != L.ArgTypes.size(); ++K)
          R.Words[L.ArgsStart + K] =
              PermuteSlot(L.ArgTypes[K], R.Words[L.ArgsStart + K]);
        break;
      }
      case Kind::Resume:
        if (safeFlatAggregateType(H.Ty, P.EnableOpaqueDispatch)) {
          for (unsigned K = 0; K != aggNumElements(H.Ty); ++K)
            R.Words[2 + K] =
                PermuteSlot(aggElementType(H.Ty, K), R.Words[2 + K]);
        } else {
          R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        }
        break;
      case Kind::Unreachable:
        break;
      }
    }
  }

  SmallVector<Constant *, MaxRecords> Code;
  SmallVector<Constant *, MaxRecords> NextWords;
  std::vector<uint32_t> RawCodeWords;
  RawCodeWords.reserve(static_cast<size_t>(PhysNumRecords) * PhysRecordWords);
  SmallVector<uint32_t, MaxRecords> RawNextWords;
  for (uint32_t PhysIdx = 0; PhysIdx != PhysNumRecords; ++PhysIdx) {
    uint32_t LogIdx = PhysToLog[PhysIdx];
    const bool IsDecoy = (LogIdx == UINT32_MAX);
    std::array<uint32_t, RecordWords> DecoyWords{};
    if (IsDecoy) {
      // Realistic unreachable decoy record targeting a valid real/decoy handler
      // slot with plausible masked register/target fields.
      uint32_t TargetSlot =
          DecoyHdlCount > 0 && (nextRandom(DecoySeed) & 1u)
              ? DecoyHandlerSlots[nextRandom(DecoySeed) % DecoyHdlCount]
              : HandlerSlot[nextRandom(DecoySeed) % NumHandlers];
      DecoyWords[0] = EncodeOpcode(TargetSlot);
      for (uint32_t F = 1; F != RecordWords; ++F)
        DecoyWords[F] = static_cast<uint32_t>(nextRandom(DecoySeed));
    } else {
      P.Records[LogIdx].Words[0] =
          P.Handlers[P.Records[LogIdx].HandlerIndex].Opcode;
    }
    const std::array<uint32_t, RecordWords> &RecWords =
        IsDecoy ? DecoyWords : P.Records[LogIdx].Words;
    SmallVector<Constant *, 24> Words;
    Words.reserve(PhysRecordWords);
    for (uint32_t Pad = 0; Pad != RecordBaseOffset; ++Pad) {
      uint32_t PW = static_cast<uint32_t>(nextRandom(GeoSeed));
      if (UsePathEntangledVpc && Pad + 1u == RecordBaseOffset) {
        uint32_t PMask =
            static_cast<uint32_t>(PhysIdx * PathKeyStride + PathKeyBase);
        uint32_t PK = IsDecoy ? (static_cast<uint32_t>(nextRandom(DecoySeed)) | 1u)
                              : RecordPathKey[LogIdx];
        PW = PK ^ PMask;
      }
      RawCodeWords.push_back(PW);
      Words.push_back(ConstantInt::get(I32, PW));
    }
    const bool UseMemberBcKeyBuild =
        P.IsSharedEngine && P.EnableKeyedBytecode && !P.MemberBcKeys.empty();
    uint32_t RecMemberKey = 0u;
    if (UseMemberBcKeyBuild) {
      if (IsDecoy) {
        RecMemberKey =
            P.MemberBcKeys[nextRandom(DecoySeed) % P.MemberBcKeys.size()];
      } else if (LogIdx < P.RecordMember.size() && P.RecordMember[LogIdx] >= 0 &&
                 static_cast<size_t>(P.RecordMember[LogIdx]) <
                     P.MemberBcKeys.size()) {
        RecMemberKey = P.MemberBcKeys[P.RecordMember[LogIdx]];
      }
    }
    for (uint32_t FieldIdx = 0; FieldIdx != RecordWords; ++FieldIdx) {
      uint32_t W = RecWords[FieldIdx];
      if (P.EnableKeyedBytecode) {
        uint32_t SlotMask =
            static_cast<uint32_t>(PhysIdx * PcStride + FieldIdx * FieldStride) ^
            BaseKey ^ RecMemberKey;
        W ^= SlotMask;
      }
      RawCodeWords.push_back(W);
      Words.push_back(ConstantInt::get(I32, W));
    }
    for (uint32_t Pad = RecordBaseOffset + RecordWords; Pad != PhysRecordWords;
         ++Pad) {
      uint32_t PW = static_cast<uint32_t>(nextRandom(GeoSeed));
      RawCodeWords.push_back(PW);
      Words.push_back(ConstantInt::get(I32, PW));
    }
    Code.push_back(ConstantArray::get(RecordTy, Words));
    if (P.EnableOpaqueDispatch) {
      uint32_t NextEnc = static_cast<uint32_t>(nextRandom(OpaqueSeed));
      if (!IsDecoy) {
        const Record &R = P.Records[LogIdx];
        const Handler &H = P.Handlers[R.HandlerIndex];
        bool HasFallthrough =
            (H.K == Kind::SuperDag || H.K == Kind::SuperBinary ||
             H.K == Kind::SuperSelect || H.K == Kind::SuperLoad ||
             H.K == Kind::SuperStore || H.K == Kind::SuperLoadImm ||
             H.K == Kind::SuperStoreImm || H.K == Kind::SuperGepCast ||
             H.K == Kind::SuperMemPostInc || H.K == Kind::VLoadMaskedTable ||
             H.K == Kind::Operation || H.K == Kind::AggCall ||
             H.K == Kind::Copy || H.K == Kind::Copy2 || H.K == Kind::Copy3);
        NextEnc = H.K == Kind::CopyJump
                      ? R.Words[3]
                      : (H.K == Kind::Copy2Jump
                             ? R.Words[5]
                             : (H.K == Kind::Copy3Jump
                                    ? R.Words[7]
                                    : (HasFallthrough
                                           ? EncodeTargetPc(LogIdx, LogIdx + 1)
                                           : NextEnc)));
      }
      uint32_t NextMask =
          static_cast<uint32_t>(PhysIdx * PcStride + NextSalt) ^ BaseKey ^
          RecMemberKey;
      uint32_t StoredNext = NextEnc ^ NextMask;
      RawNextWords.push_back(StoredNext);
      NextWords.push_back(ConstantInt::get(I32, StoredNext));
    }
  }
  if (P.EnableKeyedBytecode)
    P.KeyedBytecodeWords =
        static_cast<uint64_t>(P.Records.size()) * RecordWords;
  Out.Code = new GlobalVariable(M, CodeTy, true, GlobalValue::PrivateLinkage,
                                ConstantArray::get(CodeTy, Code),
                                P.Name + ".lyra.vm.bytecode");
  Out.Code->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
  Out.Code->setAlignment(Align(4));
  ArrayType *NextTy = nullptr;
  if (P.EnableOpaqueDispatch) {
    NextTy = ArrayType::get(I32, PhysNumRecords);
    Out.NextTable = new GlobalVariable(
        M, NextTy, true, GlobalValue::PrivateLinkage,
        ConstantArray::get(NextTy, NextWords), P.Name + ".lyra.vm.next");
    Out.NextTable->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    Out.NextTable->setAlignment(Align(4));
  }
  ArrayType *HandlerTblTy = nullptr;
  if (UseIndirectDispatch) {
    Type *PtrTy = PointerType::get(C, 0);
    HandlerTblTy = UseRelHandlerTable ? ArrayType::get(I32, HandlerTableLen)
                                      : ArrayType::get(PtrTy, HandlerTableLen);
    Out.HandlerTable = new GlobalVariable(
        M, HandlerTblTy, true, GlobalValue::PrivateLinkage, nullptr,
        P.Name + ".lyra.vm.handlers");
    Out.HandlerTable->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    Out.HandlerTable->setAlignment(
        UseRelHandlerTable ? Align(4)
                           : M.getDataLayout().getPointerABIAlignment(0));
    Out.HandlerSlots.assign(HandlerTableLen, nullptr);
  }
  Out.Body = Function::Create(F.getFunctionType(), GlobalValue::InternalLinkage,
                              F.getAddressSpace(),
                              P.Name + ".lyra.vm.candidate", &M);
  Function &T = *Out.Body;
  T.setCallingConv(F.getCallingConv());
  T.setAttributes(F.getAttributes());
  if (F.hasPersonalityFn())
    T.setPersonalityFn(F.getPersonalityFn());
  uint64_t ThreadSeed = Seed ^ UINT64_C(0x544852454144564d);
  BasicBlock *Entry = BasicBlock::Create(C, "vm.entry", &T);
  BasicBlock *Dispatch = BasicBlock::Create(C, "vm.dispatch", &T);
  BasicBlock *Invalid = BasicBlock::Create(C, "vm.invalid", &T);
  if (UseRelHandlerTable)
    Out.RelAnchor = Dispatch;
  IRBuilder<> B(Entry);
  IntegerType *I64 = B.getInt64Ty();
  AllocaInst *ThPhysSlot = nullptr;
  AllocaInst *ThRowSlot = nullptr;
  AllocaInst *ThPcKeySlot = nullptr;
  AllocaInst *ThDispSlot = nullptr;
  AllocaInst *ThStepSlot = nullptr;
  AllocaInst *ThTagSlot = nullptr;
  AllocaInst *ThPathSlot = nullptr;
  if (UseThreadedDispatch) {
    ThPhysSlot = B.CreateAlloca(I32, nullptr, "vm.th.phys.slot");
    ThRowSlot = B.CreateAlloca(PointerType::get(C, 0), nullptr, "vm.th.row.slot");
    if (P.EnableKeyedBytecode)
      ThPcKeySlot = B.CreateAlloca(I32, nullptr, "vm.th.pck.slot");
    if (UseRegMask) {
      ThDispSlot = B.CreateAlloca(I32, nullptr, "vm.th.dc.slot");
      ThStepSlot = B.CreateAlloca(I64, nullptr, "vm.th.st.slot");
      ThTagSlot = B.CreateAlloca(I64, nullptr, "vm.th.tg.slot");
    }
    if (UsePathEntangledVpc)
      ThPathSlot = B.CreateAlloca(I32, nullptr, "vm.th.path.slot");
  }
  const bool UseMemberBcKey =
      P.IsSharedEngine && P.EnableKeyedBytecode && !P.MemberBcKeys.empty() &&
      T.arg_size() >= 4 && T.getArg(3)->getType()->isIntegerTy(32);
  AllocaInst *BcKeySlot = nullptr;
  AllocaInst *BcKeyStack = nullptr;
  AllocaInst *BcKeyDepth = nullptr;
  Instruction *BcKeyPoolUpdateAnchor = nullptr;
  Value *BcKeyPoolUpdateVal = nullptr;
  if (UseMemberBcKey) {
    BcKeySlot = B.CreateAlloca(I32, nullptr, "vm.bck.cur");
    BcKeySlot->setAlignment(Align(4));
    BcKeyStack =
        B.CreateAlloca(ArrayType::get(I32, 16), nullptr, "vm.bck.stk");
    BcKeyStack->setAlignment(Align(4));
    BcKeyDepth = B.CreateAlloca(I32, nullptr, "vm.bck.dep");
    BcKeyDepth->setAlignment(Align(4));
    B.CreateStore(B.getInt32(0), BcKeySlot);
    B.CreateStore(B.getInt32(0), BcKeyDepth);
  }
  Value *CurPathVal = nullptr;
  SmallVector<IndirectBrInst *, 40> ThreadedIBrs;
  SmallVector<BasicBlock *, 40> HandlerBlocks;
  SmallVector<AllocaInst *, 16> Storage;
  SmallVector<AllocaInst *, 16> NonceStorage;
  SmallVector<uint32_t, 16> NoncePoolMask;
  for (const Pool &Pool : P.Pools) {
    if (IsMaskedPoolType(Pool.Ty)) {
      IntegerType *STy = MaskIntTy(Pool.Ty);
      IntegerType *NTy =
          STy->getBitWidth() > 32 ? I64 : cast<IntegerType>(I32);
      uint32_t NSize = 1;
      while (NSize < Pool.Count)
        NSize <<= 1;
      Storage.push_back(B.CreateAlloca(ArrayType::get(STy, NSize),
                                       nullptr, "vm.registers"));
      NonceStorage.push_back(B.CreateAlloca(ArrayType::get(NTy, NSize),
                                            nullptr, "vm.nonces"));
      NoncePoolMask.push_back(NSize - 1);
    } else {
      Storage.push_back(B.CreateAlloca(ArrayType::get(Pool.Ty, Pool.Count),
                                       nullptr, "vm.registers"));
      NonceStorage.push_back(nullptr);
      NoncePoolMask.push_back(0);
    }
  }
  Value *CurStepVal = nullptr;
  Value *CurTagVal = nullptr;
  SmallVector<Instruction *, 8> ClonedAllocas;
  ClonedAllocas.reserve(P.Allocas.size());
  for (AllocaInst *A : P.Allocas) {
    Instruction *Clone = A->clone();
    Clone->setDebugLoc(DebugLoc());
    Clone->dropDbgRecords();
    B.Insert(Clone);
    ClonedAllocas.push_back(Clone);
  }
  auto PoolIndex = [&](Type *Ty) -> unsigned {
    unsigned N = 0;
    while (P.Pools[N].Ty != Ty)
      ++N;
    return N;
  };
  auto Address = [&](Type *Ty, Value *Index) -> Value * {
    unsigned N = PoolIndex(Ty);
    return B.CreateInBoundsGEP(Storage[N]->getAllocatedType(), Storage[N],
                              {B.getInt32(0), Index}, "vm.slot");
  };
  Value *RegSaltVal = nullptr;
  Value *RegSaltShrVal = nullptr;
  Value *RegMulVal = nullptr;
  Value *RegAddVal = nullptr;
  Value *AffAVal = nullptr;
  Value *AffAInvVal = nullptr;
  Value *FeistelMulVal = nullptr;
  Value *XorMaskMul1Val = nullptr;
  Value *XorMaskSaltVal = nullptr;
  Function *SwPfFn = nullptr;
  GlobalVariable *SwParamTbl = nullptr;
  ArrayType *SwParamTblTy = nullptr;
  GlobalVariable *SwP0Tbl = nullptr;
  ArrayType *SwP0TblTy = nullptr;
  Value *SwP0KeyVal = nullptr;
  GlobalVariable *SwDarkExpTbl = nullptr;
  ArrayType *SwDarkExpTblTy = nullptr;
  Value *SwDarkKeyVal = nullptr;
  uint64_t SwDarkSalt = 0;
  if (!P.SwitchPfEntries.empty()) {
    bool CreatedPf = false;
    SwPfFn = lyra::getOrCreatePointFunctionHelper(M, Seed, CreatedPf);
    if (SwPfFn) {
      if (CreatedPf)
        Out.CreatedPfHelper = SwPfFn;
      uint64_t SwitchPfSeed = Seed ^ UINT64_C(0x564d535750463133);
      uint64_t SwP0Key = nextRandom(KeySeed) | UINT64_C(1);
      uint64_t SwDarkKey = 0;
      if (UseThreadedDispatch) {
        SwDarkSalt = nextRandom(ThreadSeed) | UINT64_C(1);
        SwDarkKey = nextRandom(ThreadSeed) | UINT64_C(1);
      }
      SmallVector<Constant *, 8> SwParamPtrs;
      SmallVector<Constant *, 8> SwP0Vals;
      SmallVector<Constant *, 8> SwDarkExpVals;
      SwParamPtrs.reserve(P.SwitchPfEntries.size());
      SwP0Vals.reserve(P.SwitchPfEntries.size());
      if (UseThreadedDispatch)
        SwDarkExpVals.reserve(P.SwitchPfEntries.size());
      for (unsigned I = 0; I != P.SwitchPfEntries.size(); ++I) {
        const SwitchPfEntry &E = P.SwitchPfEntries[I];
        uint64_t Mask = E.Width == 64 ? ~UINT64_C(0) : UINT64_C(0xffffffff);
        uint64_t P0 = 0;
        SmallVector<uint64_t, 48> Table;
        lyra::pfBuildParams(SwPfFn, E.TargetBits & Mask, SwitchPfSeed, P0, Table);
        GlobalVariable *ParamGV = lyra::pfCreateParamGlobal(
            M, P.Name + ".lyra.pf.sw." + std::to_string(I), Table);
        Out.ExtraGlobals.push_back(ParamGV);
        SwParamPtrs.push_back(ParamGV);
        SwP0Vals.push_back(ConstantInt::get(I64, P0 ^ SwP0Key));
        if (UseThreadedDispatch) {
          uint64_t ExpectL0 = (E.TargetBits & Mask) ^ P0;
          uint64_t ExpHash = evalDarkBranchKey64(ExpectL0, SwDarkSalt);
          SwDarkExpVals.push_back(ConstantInt::get(I64, ExpHash ^ SwDarkKey));
        }
        ++Out.TrapdoorSites;
        if (P.EnableKeyedBytecode && CanBarrier)
          ++P.BlindedVmConstants;
      }
      SwParamTblTy =
          ArrayType::get(PointerType::get(C, 0), SwParamPtrs.size());
      SwParamTbl = new GlobalVariable(
          M, SwParamTblTy, true, GlobalValue::PrivateLinkage,
          ConstantArray::get(SwParamTblTy, SwParamPtrs),
          P.Name + ".lyra.pf.swtbl");
      SwParamTbl->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
      SwParamTbl->setAlignment(M.getDataLayout().getPointerABIAlignment(0));
      Out.ExtraGlobals.push_back(SwParamTbl);

      SwP0TblTy = ArrayType::get(I64, SwP0Vals.size());
      SwP0Tbl = new GlobalVariable(M, SwP0TblTy, true,
                                   GlobalValue::PrivateLinkage,
                                   ConstantArray::get(SwP0TblTy, SwP0Vals),
                                   P.Name + ".lyra.pf.swp0");
      SwP0Tbl->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
      SwP0Tbl->setAlignment(Align(8));
      Out.ExtraGlobals.push_back(SwP0Tbl);

      SwP0KeyVal = emitBlindedInt(B, I64, SwP0Key, KeySeed, "vm.pf.swk.op",
                                  "vm.pf.swk");
      if (UseThreadedDispatch) {
        SwDarkExpTblTy = ArrayType::get(I64, SwDarkExpVals.size());
        SwDarkExpTbl = new GlobalVariable(
            M, SwDarkExpTblTy, true, GlobalValue::PrivateLinkage,
            ConstantArray::get(SwDarkExpTblTy, SwDarkExpVals),
            P.Name + ".lyra.pf.swdk");
        SwDarkExpTbl->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
        SwDarkExpTbl->setAlignment(Align(8));
        Out.ExtraGlobals.push_back(SwDarkExpTbl);
        SwDarkKeyVal = emitBlindedInt(B, I64, SwDarkKey, ThreadSeed,
                                      "vm.dk.swk.op", "vm.dk.swk");
      }
    }
  }
  Value *RegStepMulVal = nullptr;
  Value *TagMulVal = nullptr;
  SmallVector<Value *, 16> TagPoolSaltVals(P.Pools.size(), nullptr);
  SmallVector<Value *, 16> TagStorSaltVals(P.Pools.size(), nullptr);
  Value *RegSalt32 = nullptr;
  Value *RegSaltShr32 = nullptr;
  Value *RegMul32 = nullptr;
  Value *StorMul32 = nullptr;
  Value *RegAdd32 = nullptr;
  Value *AffA32 = nullptr;
  Value *AffAInv32 = nullptr;
  Value *FeistelMul32 = nullptr;
  Value *XorMaskMul1_32 = nullptr;
  Value *XorMaskSalt32 = nullptr;
  // Tier 70 + Tier 90: Unified interleaved, offset-padded, XOR-permuted, and
  // share-biased split-share `.rodata` table (`SplitTblGV`):
  //   Pair `K = byte ^ SplitIdxXor` lives at `SplitPadBefore + 2*K + {0, 1}`
  //   with `A ^ B == byte ^ SplitShareBias` (and random swap of A/B slot order),
  //   so neither adjacent 256-byte nor stride-2 `T[2i]^T[2i+1]==i` scanners can
  //   fingerprint the table while value-only backward slicing still loses input edges.
  GlobalVariable *SplitTblGV = nullptr;
  ArrayType *SplitTblTy = nullptr;
  uint32_t SplitPadBefore = 0u;
  uint32_t SplitIdxXor = 0u;
  uint8_t SplitShareBias = 0u;
  uint32_t SplitSwap = 0u;
  SmallVector<uint8_t, 576> SplitTblRawBytes;
  auto EnsureSplitTables = [&]() {
    if (SplitTblGV)
      return;
    SplitPadBefore = 3u + static_cast<uint32_t>(nextRandom(ThreadSeed) % 27u);
    uint32_t SplitPadAfter = 3u + static_cast<uint32_t>(nextRandom(ThreadSeed) % 27u);
    SplitIdxXor = 1u + static_cast<uint32_t>(nextRandom(ThreadSeed) % 255u);
    SplitShareBias = static_cast<uint8_t>(1u + (nextRandom(ThreadSeed) % 255u));
    if (SplitShareBias == static_cast<uint8_t>(SplitIdxXor))
      SplitShareBias = static_cast<uint8_t>((SplitShareBias % 255u) + 1u);
    SplitSwap = static_cast<uint32_t>(nextRandom(ThreadSeed) & 1u);
    uint32_t TotalLen = SplitPadBefore + 512u + SplitPadAfter;
    SmallVector<uint8_t, 576> TblBytes(TotalLen);
    for (uint32_t P = 0; P != TotalLen; ++P)
      TblBytes[P] = static_cast<uint8_t>(nextRandom(ThreadSeed) & 0xFFu);
    for (unsigned Bv = 0; Bv != 256; ++Bv) {
      uint8_t R = static_cast<uint8_t>(nextRandom(ThreadSeed) & 0xFFu);
      uint8_t Partner = static_cast<uint8_t>(Bv ^ R ^ SplitShareBias);
      uint32_t K = Bv ^ SplitIdxXor;
      uint32_t Base = SplitPadBefore + 2u * K;
      TblBytes[Base + SplitSwap] = R;
      TblBytes[Base + (1u - SplitSwap)] = Partner;
    }
    SplitTblRawBytes = TblBytes;
    SplitTblTy = ArrayType::get(B.getInt8Ty(), TotalLen);
    SplitTblGV = new GlobalVariable(
        M, SplitTblTy, /*isConstant=*/true, GlobalValue::PrivateLinkage,
        ConstantDataArray::get(C, TblBytes), P.Name + ".lyra.vm.split");
    SplitTblGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    SplitTblGV->setAlignment(Align(16));
    Out.ExtraGlobals.push_back(SplitTblGV);
  };
  auto LookupSplitBytePair = [&](Value *Byte8, Type *IdxTy)
      -> std::pair<Value *, Value *> {
    Value *Perm = B.CreateXor(
        B.CreateZExt(Byte8, IdxTy, "vm.tbl.idx"),
        ConstantInt::get(IdxTy, SplitIdxXor), "vm.tbl.perm");
    Value *Base = B.CreateAdd(
        B.CreateShl(Perm, ConstantInt::get(IdxTy, 1), "vm.tbl.s2"),
        ConstantInt::get(IdxTy, SplitPadBefore), "vm.tbl.base");
    Value *AIdx = SplitSwap == 0u
                      ? Base
                      : B.CreateAdd(Base, ConstantInt::get(IdxTy, 1), "vm.tbl.ai");
    Value *BIdx = SplitSwap == 0u
                      ? B.CreateAdd(Base, ConstantInt::get(IdxTy, 1), "vm.tbl.bi")
                      : Base;
    Value *APtr = B.CreateInBoundsGEP(
        SplitTblTy, SplitTblGV, {ConstantInt::get(IdxTy, 0), AIdx}, "vm.tbl.ap");
    Value *BPtr = B.CreateInBoundsGEP(
        SplitTblTy, SplitTblGV, {ConstantInt::get(IdxTy, 0), BIdx}, "vm.tbl.bp");
    return {B.CreateLoad(B.getInt8Ty(), APtr, "vm.tbl.a"),
            B.CreateLoad(B.getInt8Ty(), BPtr, "vm.tbl.b")};
  };
  auto SplitViaTables = [&](Value *Val) -> std::pair<Value *, Value *> {
    EnsureSplitTables();
    auto *ITy = cast<IntegerType>(Val->getType());
    unsigned W = ITy->getBitWidth();
    unsigned NBytes = W / 8;
    Type *IdxTy = M.getDataLayout().getIndexType(PointerType::get(C, 0));
    Value *SA = ConstantInt::get(ITy, 0);
    Value *SB = ConstantInt::get(ITy, 0);
    uint64_t BiasWord = 0u;
    for (unsigned Bi = 0; Bi != NBytes; ++Bi) {
      BiasWord |= static_cast<uint64_t>(SplitShareBias) << (Bi * 8u);
      Value *Shifted =
          Bi == 0 ? Val
                  : B.CreateLShr(Val, ConstantInt::get(ITy, Bi * 8),
                                 "vm.tbl.shr");
      Value *Byte8 = B.CreateTrunc(Shifted, B.getInt8Ty(), "vm.tbl.b");
      auto [RawA, RawB] = LookupSplitBytePair(Byte8, IdxTy);
      Value *AV = B.CreateZExt(RawA, ITy, "vm.tbl.ae");
      Value *BV = B.CreateZExt(RawB, ITy, "vm.tbl.be");
      if (Bi > 0) {
        AV = B.CreateShl(AV, ConstantInt::get(ITy, Bi * 8), "vm.tbl.as");
        BV = B.CreateShl(BV, ConstantInt::get(ITy, Bi * 8), "vm.tbl.bs");
      }
      SA = Bi == 0 ? AV : B.CreateOr(SA, AV, "vm.tbl.sa");
      SB = Bi == 0 ? BV : B.CreateOr(SB, BV, "vm.tbl.sb");
    }
    SA = B.CreateXor(SA, ConstantInt::get(ITy, BiasWord), "vm.tbl.unb");
    return {SA, SB};
  };
  if (UseRegMask) {
    Value *RegKeyVal = emitBlindedInt(B, I64, RegKey64, KeySeed,
                                      "vm.rm.key.opaque", "vm.rm.key");
    RegMulVal = emitBlindedInt(B, I64, RegMul64, KeySeed,
                               "vm.rm.mul.opaque", "vm.rm.mul");
    Value *StorMulVal = emitBlindedInt(B, I64, StorMul64, KeySeed,
                                       "vm.rm.stmul.opaque", "vm.rm.stmul");
    RegAddVal = emitBlindedInt(B, I64, RegAdd64, KeySeed,
                               "vm.rm.add.opaque", "vm.rm.add");
    AffAVal = emitBlindedInt(B, I64, AffA64, KeySeed,
                             "vm.aff.a.opaque", "vm.aff.a");
    AffAInvVal = emitBlindedInt(B, I64, AffAInv64, KeySeed,
                                "vm.aff.ai.opaque", "vm.aff.ai");
    FeistelMulVal = emitBlindedInt(B, I64, FeistelMul64, KeySeed,
                                   "vm.rm.fmul.opaque", "vm.rm.fmul");
    uint64_t XorBlindSeed = KeySeed ^ UINT64_C(0x584d424c494e4432);
    XorMaskMul1Val = emitBlindedInt(B, I64, XorMaskMul1_64, XorBlindSeed,
                                    "vm.rm.xm1.opaque", "vm.rm.xm1");
    XorMaskSaltVal = emitBlindedInt(B, I64, XorMaskSalt64, XorBlindSeed,
                                    "vm.rm.xms.opaque", "vm.rm.xms");
    RegStepMulVal = emitBlindedInt(B, I64, RegStepMul64, KeySeed,
                                   "vm.rm.smul.opaque", "vm.rm.smul");
    TagMulVal = emitBlindedInt(B, I64, TagMul64, KeySeed,
                               "vm.tag.mul.opaque", "vm.tag.mul");
    for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
      if (NonceStorage[PoolIdx]) {
        TagPoolSaltVals[PoolIdx] = emitBlindedInt(
            B, I64, TagPoolSalts[PoolIdx], KeySeed, "vm.tag.ps.opaque",
            "vm.tag.ps");
      }
    }
    Value *Salt = RegKeyVal;
    auto MixSaltInt = [&](Value *IntVal) {
      Value *Frz = B.CreateFreeze(IntVal, "vm.rm.arg.frz");
      Value *Ext = B.CreateZExtOrTrunc(Frz, I64, "vm.rm.arg.ext");
      if (UseThreadedDispatch) {
        auto [SA, SB] = SplitViaTables(Ext);
        Value *M0 = B.CreateXor(Salt, SA, "vm.rm.salt.x0");
        Value *P0 = B.CreateMul(M0, ConstantInt::get(I64, RegMixMul64),
                                "vm.rm.salt.m0");
        Value *M1 = B.CreateXor(P0, SB, "vm.rm.salt.x1");
        Value *Prod = B.CreateMul(M1, ConstantInt::get(I64, RegMixMul64),
                                  "vm.rm.salt.mul");
        Value *Shr = B.CreateLShr(Prod, ConstantInt::get(I64, 17),
                                  "vm.rm.salt.shr");
        Salt = B.CreateXor(Prod, Shr, "vm.rm.salt");
        return;
      }
      Value *Mixed = B.CreateXor(Salt, Ext, "vm.rm.salt.xor");
      Value *Prod = B.CreateMul(Mixed, ConstantInt::get(I64, RegMixMul64),
                                "vm.rm.salt.mul");
      Value *Shr = B.CreateLShr(Prod, ConstantInt::get(I64, 17),
                                "vm.rm.salt.shr");
      Salt = B.CreateXor(Prod, Shr, "vm.rm.salt");
    };
    for (Argument &A : F.args()) {
      if (A.getType()->isIntegerTy(128)) {
        Value *ArgV = T.getArg(A.getArgNo());
        MixSaltInt(ArgV);
        MixSaltInt(B.CreateTrunc(
            B.CreateLShr(ArgV, ConstantInt::get(A.getType(), 64),
                         "vm.rm.i128.sh"),
            I64, "vm.rm.i128.hi"));
      } else if (A.getType()->isIntegerTy()) {
        MixSaltInt(T.getArg(A.getArgNo()));
      } else if (safeFlatAggregateType(A.getType(), P.EnableOpaqueDispatch)) {
        for (unsigned I = 0; I != aggNumElements(A.getType()); ++I) {
          if (aggElementType(A.getType(), I)->isIntegerTy()) {
            Value *Elem = B.CreateExtractValue(T.getArg(A.getArgNo()), {I},
                                               "vm.rm.aarg");
            MixSaltInt(Elem);
          }
        }
      }
    }
    // Tier 91: XOM-safe immutable `.rodata` bytecode/table checksum folding.
    // Reads ONLY constant `.rodata` globals (`Out.Code`, `Out.NextTable`,
    // `SplitTblGV` — never `.text`) through an opaque zero-offset GEP so LLVM
    // `-O3` cannot constant-fold the loads, and folds any mismatch silently
    // into `RegSaltVal` with zero crash branches or `@llvm.trap()` landmarks.
    if (UseThreadedDispatch && CanBarrier && NumRecords >= 2u) {
      uint64_t ChkSeed = Seed ^ UINT64_C(0x524f444154414348);
      uint64_t ChkInit = nextRandom(ChkSeed) | UINT64_C(1);
      uint64_t ChkMul = (nextRandom(ChkSeed) | UINT64_C(1)) | UINT64_C(0x0001000100010001);
      uint32_t ChkRot = 7u + static_cast<uint32_t>(nextRandom(ChkSeed) % 23u);
      uint32_t ZSalt = static_cast<uint32_t>(nextRandom(ChkSeed)) | 1u;
      Type *ChkIdxTy = M.getDataLayout().getIndexType(PointerType::get(C, 0));
      Value *OpaqueZero32 = B.CreateXor(
          emitBlindedInt(B, cast<IntegerType>(I32), ZSalt, ChkSeed,
                         "vm.rchk.zb", "vm.rchk.z"),
          B.getInt32(ZSalt), "vm.rchk.z0");
      Value *OpaqueZeroIdx =
          ChkIdxTy == I32
              ? OpaqueZero32
              : B.CreateZExt(OpaqueZero32, ChkIdxTy, "vm.rchk.zidx");
      Value *OpaqueCodeBase = B.CreateInBoundsGEP(
          B.getInt8Ty(), Out.Code, OpaqueZeroIdx, "vm.rchk.cbase");
      uint64_t ExpectedChk = ChkInit;
      Value *RuntimeChk = ConstantInt::get(I64, ChkInit);
      auto FoldRodataWord = [&](uint64_t HostW, Value *RtW64) {
        uint64_t Hx = ExpectedChk ^ HostW;
        ExpectedChk = ((Hx << ChkRot) | (Hx >> (64u - ChkRot))) * ChkMul;
        Value *Rx = B.CreateXor(RuntimeChk, RtW64, "vm.rchk.x");
        Value *RRot = B.CreateOr(
            B.CreateShl(Rx, ConstantInt::get(I64, ChkRot), "vm.rchk.rl"),
            B.CreateLShr(Rx, ConstantInt::get(I64, 64u - ChkRot), "vm.rchk.rr"),
            "vm.rchk.rot");
        RuntimeChk =
            B.CreateMul(RRot, ConstantInt::get(I64, ChkMul), "vm.rchk.m");
      };
      const uint32_t CodeSamples = std::min<uint32_t>(PhysNumRecords, 6u);
      const uint32_t SampleStart =
          static_cast<uint32_t>(nextRandom(ChkSeed) % PhysNumRecords);
      const uint32_t SampleStep =
          PhysNumRecords <= 2u ? 1u : ((PhysNumRecords / CodeSamples) | 1u);
      for (uint32_t S = 0; S != CodeSamples; ++S) {
        uint32_t PIdx = (SampleStart + S * SampleStep) % PhysNumRecords;
        uint32_t WIdx =
            static_cast<uint32_t>(nextRandom(ChkSeed) % PhysRecordWords);
        uint32_t FlatIdx = PIdx * PhysRecordWords + WIdx;
        uint64_t ByteOff = static_cast<uint64_t>(FlatIdx) * 4u;
        Value *WPtr = B.CreateInBoundsGEP(
            B.getInt8Ty(), OpaqueCodeBase, ConstantInt::get(ChkIdxTy, ByteOff),
            "vm.rchk.cp");
        LoadInst *WLoad = B.CreateLoad(I32, WPtr, "vm.rchk.cw");
        WLoad->setAlignment(Align(4));
        FoldRodataWord(RawCodeWords[FlatIdx],
                       B.CreateZExt(WLoad, I64, "vm.rchk.cw64"));
      }
      if (Out.NextTable && !RawNextWords.empty()) {
        Value *OpaqueNextBase = B.CreateInBoundsGEP(
            B.getInt8Ty(), Out.NextTable, OpaqueZeroIdx, "vm.rchk.nbase");
        const uint32_t NextSamples = std::min<uint32_t>(NumRecords, 2u);
        for (uint32_t S = 0; S != NextSamples; ++S) {
          uint32_t NIdx =
              static_cast<uint32_t>(nextRandom(ChkSeed) % NumRecords);
          Value *NPtr = B.CreateInBoundsGEP(
              B.getInt8Ty(), OpaqueNextBase,
              ConstantInt::get(ChkIdxTy, static_cast<uint64_t>(NIdx) * 4u),
              "vm.rchk.np");
          LoadInst *NLoad = B.CreateLoad(I32, NPtr, "vm.rchk.nw");
          NLoad->setAlignment(Align(4));
          FoldRodataWord(RawNextWords[NIdx],
                         B.CreateZExt(NLoad, I64, "vm.rchk.nw64"));
        }
      }
      if (SplitTblGV && !SplitTblRawBytes.empty()) {
        Value *OpaqueSplitBase = B.CreateInBoundsGEP(
            B.getInt8Ty(), SplitTblGV, OpaqueZeroIdx, "vm.rchk.sbase");
        const uint32_t SplitLen =
            static_cast<uint32_t>(SplitTblRawBytes.size());
        for (uint32_t S = 0; S != 4u; ++S) {
          uint32_t BIdx = static_cast<uint32_t>(nextRandom(ChkSeed) % SplitLen);
          Value *BPtr = B.CreateInBoundsGEP(
              B.getInt8Ty(), OpaqueSplitBase, ConstantInt::get(ChkIdxTy, BIdx),
              "vm.rchk.sp");
          LoadInst *BLoad = B.CreateLoad(B.getInt8Ty(), BPtr, "vm.rchk.sb");
          BLoad->setAlignment(Align(1));
          FoldRodataWord(SplitTblRawBytes[BIdx],
                         B.CreateZExt(BLoad, I64, "vm.rchk.sb64"));
        }
      }
      Value *ExpChkVal = emitBlindedInt(B, I64, ExpectedChk, ChkSeed,
                                        "vm.rchk.op", "vm.rchk.exp");
      Value *RodataDelta = B.CreateXor(RuntimeChk, ExpChkVal, "vm.rchk.delta");
      Salt = B.CreateXor(Salt, RodataDelta, "vm.rm.salt.chk");
    }
    RegSaltVal = Salt;
    RegSaltShrVal =
        B.CreateLShr(RegSaltVal, ConstantInt::get(I64, SaltShift), "vm.rm.salts");
    for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
      if (NonceStorage[PoolIdx]) {
        Value *BaseSalt = TagPoolSaltVals[PoolIdx];
        TagPoolSaltVals[PoolIdx] =
            B.CreateXor(BaseSalt, RegSaltShrVal, "vm.tag.nsalt");
        TagStorSaltVals[PoolIdx] =
            B.CreateXor(BaseSalt, RegSaltVal, "vm.tag.ssalt");
      }
    }
    RegSalt32 = B.CreateTrunc(RegSaltVal, I32, "vm.rm.s32");
    RegSaltShr32 = B.CreateTrunc(RegSaltShrVal, I32, "vm.rm.s13.32");
    RegMul32 = B.CreateTrunc(RegMulVal, I32, "vm.rm.m32");
    StorMul32 = B.CreateTrunc(StorMulVal, I32, "vm.rm.stm32");
    RegAdd32 = B.CreateTrunc(RegAddVal, I32, "vm.rm.a32");
    AffA32 = B.CreateTrunc(AffAVal, I32, "vm.aff.a32");
    AffAInv32 = B.CreateTrunc(AffAInvVal, I32, "vm.aff.ai32");
    FeistelMul32 = B.CreateTrunc(FeistelMulVal, I32, "vm.rm.fm32");
    XorMaskMul1_32 = B.CreateTrunc(XorMaskMul1Val, I32, "vm.rm.xm1.32");
    XorMaskSalt32 = B.CreateTrunc(XorMaskSaltVal, I32, "vm.rm.xms.32");
    CurStepVal = B.CreateXor(RegSaltVal, ConstantInt::get(I64, InitStepXor64),
                             "vm.rm.step.init");
  }
  // Anchor right after per-invocation key setup in vm.entry so outlined
  // `@__lyra_vm_read_*` context allocas and key stores are emitted lazily
  // only when a function actually uses outlined register reads.
  Instruction *ReadCtxInitAnchor =
      UseRegMask ? dyn_cast<Instruction>(CurStepVal) : nullptr;
  Instruction *PoolCtxInitAnchor = ReadCtxInitAnchor;
  Value *BaseKeyVal = nullptr;
  AllocaInst *ReadCtx32 = nullptr;
  AllocaInst *ReadCtx64 = nullptr;
  auto GetReadCtx = [&](bool Wide) -> AllocaInst * {
    if (!Wide) {
      if (ReadCtx32)
        return ReadCtx32;
      IRBuilder<> AB(&T.getEntryBlock(), T.getEntryBlock().begin());
      ReadCtx32 =
          AB.CreateAlloca(ArrayType::get(I32, 8), nullptr, "vm.rctx32");
      ReadCtx32->setAlignment(Align(4));
      IRBuilder<> SB(ReadCtxInitAnchor->getParent(),
                     std::next(ReadCtxInitAnchor->getIterator()));
      Value *Keys[8] = {StorMul32,    RegSaltShr32,   RegAdd32,
                        RegMul32,     RegSalt32,      FeistelMul32,
                        XorMaskSalt32, XorMaskMul1_32};
      for (unsigned K = 0; K != 8; ++K) {
        unsigned Phys = HP.RCtxPerm[K];
        Value *Slot = SB.CreateInBoundsGEP(
            ReadCtx32->getAllocatedType(), ReadCtx32,
            {SB.getInt32(0), SB.getInt32(Phys)});
        Value *Enc = emitVmEncodeScalar(
            SB, Keys[K], HP.RCtxXor[K], HP.RCtxMul[K],
            HP.RCtxAdd[K], "vm.rc32");
        SB.CreateStore(Enc, Slot);
      }
      return ReadCtx32;
    }
    if (ReadCtx64)
      return ReadCtx64;
    IRBuilder<> AB(&T.getEntryBlock(), T.getEntryBlock().begin());
    ReadCtx64 = AB.CreateAlloca(ArrayType::get(I64, 8), nullptr, "vm.rctx64");
    ReadCtx64->setAlignment(Align(8));
    IRBuilder<> SB(ReadCtxInitAnchor->getParent(),
                   std::next(ReadCtxInitAnchor->getIterator()));
    Value *Keys[8] = {
        SB.CreateZExt(StorMul32, I64), SB.CreateZExt(RegSaltShr32, I64),
        RegAddVal,                     RegMulVal,
        RegSaltVal,                    FeistelMulVal,
        XorMaskSaltVal,                XorMaskMul1Val};
    for (unsigned K = 0; K != 8; ++K) {
      unsigned Phys = HP.RCtxPerm[K];
      Value *Slot = SB.CreateInBoundsGEP(
          ReadCtx64->getAllocatedType(), ReadCtx64,
          {SB.getInt32(0), SB.getInt32(Phys)});
      Value *Enc = emitVmEncodeScalar(
          SB, Keys[K], HP.RCtxXor[K], HP.RCtxMul[K],
          HP.RCtxAdd[K], "vm.rc64");
      SB.CreateStore(Enc, Slot);
    }
    return ReadCtx64;
  };
  SmallVector<AllocaInst *, 16> WriteCtx(P.Pools.size(), nullptr);
  auto GetWriteCtx = [&](unsigned PoolIdx) -> AllocaInst * {
    if (WriteCtx[PoolIdx])
      return WriteCtx[PoolIdx];
    IRBuilder<> AB(&T.getEntryBlock(), T.getEntryBlock().begin());
    AllocaInst *Ctx =
        AB.CreateAlloca(ArrayType::get(I64, 6), nullptr, "vm.wctx");
    Ctx->setAlignment(Align(8));
    IRBuilder<> SB(ReadCtxInitAnchor->getParent(),
                   std::next(ReadCtxInitAnchor->getIterator()));
    Value *Vals[6] = {AffAVal, RegStepMulVal, TagPoolSaltVals[PoolIdx],
                      TagStorSaltVals[PoolIdx],
                      ConstantInt::get(I64, NoncePoolMask[PoolIdx]),
                      RegSaltVal};
    for (unsigned K = 0; K != 6; ++K) {
      unsigned Phys = HP.WCtxPerm[K];
      Value *Slot = SB.CreateInBoundsGEP(Ctx->getAllocatedType(), Ctx,
                                         {SB.getInt32(0), SB.getInt32(Phys)});
      Value *Enc = emitVmEncodeScalar(
          SB, Vals[K], HP.WCtxXor[K], HP.WCtxMul[K],
          HP.WCtxAdd[K], "vm.wc");
      SB.CreateStore(Enc, Slot);
    }
    WriteCtx[PoolIdx] = Ctx;
    return Ctx;
  };
  StructType *PoolCtxTy = getVmPoolCtxType(C);
  SmallVector<AllocaInst *, 16> PoolCtx(P.Pools.size(), nullptr);
  auto GetPoolCtx = [&](unsigned PoolIdx) -> AllocaInst * {
    if (PoolCtx[PoolIdx])
      return PoolCtx[PoolIdx];
    unsigned W = MaskIntTy(P.Pools[PoolIdx].Ty)->getBitWidth();
    AllocaInst *RC = GetReadCtx(W > 32);
    AllocaInst *WC = GetWriteCtx(PoolIdx);
    IRBuilder<> AB(&T.getEntryBlock(), T.getEntryBlock().begin());
    AllocaInst *PC = AB.CreateAlloca(PoolCtxTy, nullptr, "vm.pctx");
    PC->setAlignment(Align(8));
    IRBuilder<> SB(PoolCtxInitAnchor->getParent(),
                   std::next(PoolCtxInitAnchor->getIterator()));
    Value *Fields[8] = {
        Storage[PoolIdx],
        NonceStorage[PoolIdx],
        RC,
        WC,
        emitVmEncodeScalar(SB, AffAInvVal, HP.PCtxXor[0],
                           HP.PCtxMul[0], HP.PCtxAdd[0],
                           "vm.pc.ai"),
        emitVmEncodeScalar(SB, ConstantInt::get(I32, NoncePoolMask[PoolIdx]),
                           HP.PCtxXor[1], HP.PCtxMul[1],
                           HP.PCtxAdd[1], "vm.pc.mk"),
        emitVmEncodeScalar(SB,
                           (P.EnableKeyedBytecode && BaseKeyVal)
                               ? BaseKeyVal
                               : ConstantInt::get(I32, 0),
                           HP.PCtxXor[2], HP.PCtxMul[2],
                           HP.PCtxAdd[2], "vm.pc.bk"),
        emitVmEncodeScalar(
            SB, ConstantInt::get(I32, P.EnableKeyedBytecode ? FieldStride : 0u),
            HP.PCtxXor[3], HP.PCtxMul[3],
            HP.PCtxAdd[3], "vm.pc.fs"),
    };
    for (unsigned K = 0; K != 8; ++K) {
      Value *Slot = SB.CreateInBoundsGEP(
          PoolCtxTy, PC, {SB.getInt32(0), SB.getInt32(K)});
      SB.CreateStore(Fields[K], Slot);
    }
    PoolCtx[PoolIdx] = PC;
    return PC;
  };
  bool EmittedInlineRead = false;
  bool EmittedInlineInit = false;
  bool EmittedInlineCommit = false;
  bool EmittedInlineTag = false;
  bool CurrentHandlerInLoop = false;
  auto TruncOrSame = [&](Value *V, Type *DstTy, const char *Name) -> Value * {
    return V->getType() == DstTy ? V : B.CreateTrunc(V, DstTy, Name);
  };
  auto ParamTy = [&](Value *V64, Value *V32, Type *Ty,
                     const char *Name) -> Value * {
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    if (W == 64)
      return V64;
    if (W == 32)
      return V32;
    return B.CreateTrunc(W > 32 ? V64 : V32, Ty, Name);
  };
  auto AffA = [&](Type *Ty) -> Value * {
    return ParamTy(AffAVal, AffA32, Ty, "vm.aff.a.ty");
  };
  auto AffAInv = [&](Type *Ty) -> Value * {
    return ParamTy(AffAInvVal, AffAInv32, Ty, "vm.aff.ai.ty");
  };
  auto ComputeSlotKey = [&](bool Wide, Value *PhysIndex,
                            Value **OutTerm = nullptr) -> Value * {
    Value *Idx = Wide ? B.CreateZExt(PhysIndex, I64, "vm.rm.idx") : PhysIndex;
    Value *Term = B.CreateMul(Idx, Wide ? RegMulVal : RegMul32, "vm.rm.term");
    if (OutTerm)
      *OutTerm = Term;
    Value *Biased = B.CreateAdd(Term, Wide ? RegAddVal : RegAdd32, "vm.rm.bias");
    return B.CreateXor(Biased, Wide ? RegSaltVal : RegSalt32, "vm.rm.sk");
  };
  // Invocation-dynamic bijective nonce slot index:
  //   n_idx = ((PhysIndex * RegMul + RegAdd) ^ RegSalt) & (NSize - 1)
  // Zero memory loads and collision-free across all slots because RegMul is odd
  // and NSize is a power of 2 >= Count.
  auto NonceIndexFromKey32 = [&](unsigned PoolIdx, Value *Key32) -> Value * {
    uint32_t Mask = NoncePoolMask[PoolIdx];
    if (Mask == 0)
      return B.getInt32(0);
    return B.CreateAnd(Key32, B.getInt32(Mask), "vm.nperm");
  };
  // Independent invocation-dynamic bijective storage slot index computed
  // directly from PhysIndex in parallel with ComputeSlotKey/NonceIndex:
  //   s_idx = ((PhysIndex * StorMul32 + RegSaltShr32) ^ RegAdd32) & (NSize - 1)
  // Collision-free on power-of-2 Storage[PoolIdx] because StorMul32 is odd,
  // breaking static PhysIndex-to-Storage[i] layout and decoupling Storage from
  // NonceStorage physical positions while issuing Storage loads 5 cycles sooner.
  auto StorageIndexFromIndex32 = [&](unsigned PoolIdx,
                                     Value *PhysIndex) -> Value * {
    uint32_t Mask = NoncePoolMask[PoolIdx];
    if (Mask == 0)
      return B.getInt32(0);
    Value *Mix = B.CreateXor(
        B.CreateAdd(B.CreateMul(PhysIndex, StorMul32, "vm.sperm.m"),
                    RegSaltShr32, "vm.sperm.a"),
        RegAdd32, "vm.sperm.x");
    return B.CreateAnd(Mix, B.getInt32(Mask), "vm.sperm");
  };
  auto NonceAddressAt = [&](unsigned PoolIdx, Value *NIdx) -> Value * {
    return B.CreateInBoundsGEP(NonceStorage[PoolIdx]->getAllocatedType(),
                               NonceStorage[PoolIdx], {B.getInt32(0), NIdx},
                               "vm.nslot");
  };
  auto ComputeFeistelHash = [&](Value *X, bool Wide) -> Value * {
    return emitVmFeistelHash(B, X, Wide ? FeistelMulVal : FeistelMul32, Wide,
                             HP, "vm.rm");
  };
  struct AffWrite {
    Value *BW;
    Value *AddM;
    Value *BiasedBNT;
    Value *Rot;
    Value *CurStep;
    Value *SlotKey;
    Value *IdxMul;
  };
  Value *CurPhysSlot = nullptr;
  Value *CurNextDisp = nullptr;
  Value *DispatchRowPtr = nullptr;
  Value *DispatchPcKey = nullptr;
  Value *DispatchCntVal = nullptr;
  Value *DispatchPcMix64 = nullptr;
  Value *DispatchPcMix32 = nullptr;
  Value *DispatchCommitMask64 = nullptr;
  // Independent per-function/engine seed stream for commit-mask avalanche and
  // polymorphic multi-lane commit blocks (leaves all legacy VM opcode/bytecode
  // and MBA seed streams untouched).
  uint64_t CommitLaneSeed =
      (Seed ^ UINT64_C(0x564d434d4c414e45)) + UINT64_C(0x9e3779b97f4a7c15);
  unsigned CommitMaskShift =
      13u + static_cast<unsigned>(nextRandom(CommitLaneSeed) % 19u);
  uint64_t CommitMaskSaltRaw = nextRandom(CommitLaneSeed) | UINT64_C(1);
  Value *CommitMaskSalt64 = ConstantInt::get(I64, CommitMaskSaltRaw);
  std::function<Value *()> FallthroughNextFn;
  std::function<Value *(Value *, Value *, Value *)> SelectPCFn;
  std::function<void(Value *, Value *, Value *, Value *, bool, bool)> EmitNextTransition;
  auto GetPcMix64 = [&]() -> Value * {
    if (!UseRegMask || !DispatchPcKey)
      return RegSaltShrVal;
    if (DispatchPcMix64)
      return DispatchPcMix64;
    return B.CreateXor(B.CreateZExt(DispatchPcKey, I64, "vm.disp.pc64"),
                       RegSaltShrVal, "vm.disp.pm64");
  };
  auto GetPcMix32 = [&]() -> Value * {
    if (!UseRegMask || !DispatchPcKey)
      return RegSaltShr32;
    if (DispatchPcMix32)
      return DispatchPcMix32;
    return B.CreateXor(DispatchPcKey, RegSaltShr32, "vm.disp.pm32");
  };
  auto ComputeCommitMask64 = [&](Value *CntVal, Value *PcMix64,
                                 const char *Pfx) -> Value * {
    Value *Cnt64 =
        B.CreateXor(B.CreateZExt(CntVal, I64, std::string(Pfx) + ".c64"),
                    CommitMaskSalt64, std::string(Pfx) + ".csalt");
    Value *CntMix64 = B.CreateMul(
        B.CreateXor(Cnt64, PcMix64, std::string(Pfx) + ".cx"), RegStepMulVal,
        std::string(Pfx) + ".cm");
    return B.CreateXor(
        CntMix64,
        B.CreateLShr(CntMix64, ConstantInt::get(I64, CommitMaskShift),
                     std::string(Pfx) + ".cs"),
        std::string(Pfx) + ".cb64");
  };
  auto GetCommitMask64 = [&]() -> Value * {
    if (!UseRegMask || !DispatchPcKey || !DispatchCntVal)
      return nullptr;
    if (DispatchCommitMask64)
      return DispatchCommitMask64;
    return ComputeCommitMask64(DispatchCntVal, GetPcMix64(), "vm.disp");
  };
  // Nonlinear decoupled Boolean + Additive per-write slot masks derived from
  // `(BNT, SlotKey)` without extra memory:
  //   XorM = trunc(Feistel2(BNT, SlotKey))  (never equals trunc(BNT))
  //   AddM = trunc((BNT + XorMaskSalt) * SlotKey)
  // Decoupling XorM from BNT ensures that even observing BiasedBNT/Rot/AddM at
  // FinishWriteX never yields a 1-instruction `EncV ^ BNT` plaintext dump.
  auto DeriveSlotMasks = [&](Type *Ty, Value *BNT,
                             Value *SlotKey) -> std::pair<Value *, Value *> {
    auto *ITy = cast<IntegerType>(Ty);
    unsigned W = ITy->getBitWidth();
    if (W == 1)
      return {TruncOrSame(BNT, Ty, "vm.aff.b"), nullptr};
    bool Wide = W > 32;
    Value *Salt = Wide ? XorMaskSaltVal : XorMaskSalt32;
    Value *Mul1 = Wide ? XorMaskMul1Val : XorMaskMul1_32;
    Value *XM1 = emitVmXorM(B, BNT, Salt, Mul1, SlotKey, Wide, HP,
                            "vm.rm");
    Value *AddM =
        emitVmAddM(B, BNT, Salt, SlotKey, ITy, Wide, HP, "vm.rm");
    return {TruncOrSame(XM1, Ty, "vm.aff.b"), AddM};
  };
  // Storage[StorageIndex] holds:
  //   X = (rotl(x ^ XorM, trunc(BNT ^ SlotKey)) + AddM) * AffA
  // (for W in {8,16,32,64}; without rotl for other W > 1; x ^ B_1 for W == 1).
  // NonceStorage[SlotKey & Mask] holds (BNT + SlotKey) ^ H(X), where
  // SlotKey = (PhysIndex * RegMul + RegAdd) ^ RegSalt.
  auto MaskBarrier = [&](Value *V, const char *Name) -> Value * {
    if (!CanBarrier)
      return V;
    auto *ITy = dyn_cast<IntegerType>(V->getType());
    if (!ITy)
      return V;
    unsigned W = ITy->getBitWidth();
    if (!(W == 8 || W == 16 || W == 32 || W == 64))
      return V;
    FunctionType *BarTy = FunctionType::get(ITy, {ITy}, false);
    InlineAsm *Bar =
        InlineAsm::get(BarTy, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *CI = B.CreateCall(BarTy, Bar, {V}, Name);
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(Attribute::WillReturn);
    return CI;
  };
  // Returns Boolean share {V, XorM} with V ^ XorM == x directly, with zero A2B
  // loops, issuing X*AffAInv in parallel with H(X) and keeping fshr after sub
  // so no msub->eor register-read fingerprint appears in lowered machine code.
  auto ReadAff = [&](Type *Ty,
                     Value *Index) -> std::pair<Value *, Value *> {
    unsigned N = PoolIndex(Ty);
    IntegerType *MTy = MaskIntTy(Ty);
    unsigned W = MTy->getBitWidth();
    bool Wide = W > 32;
    // Keep the first masked read inline so every virtualized function retains
    // inline register-unblinding IR, and route subsequent 8/16/32/64-bit reads
    // through the shared per-module `@__lyra_vm_read_{W}` helper to cut IR
    // growth and `.text` duplication without weakening per-invocation keys.
    auto UntwistVmRead = [&](Value *Raw0, Value *Raw1, Value *EffKey,
                             unsigned Variant) -> std::pair<Value *, Value *> {
      Function *FshrFn =
          Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshr, {MTy});
      if (Variant == 0) {
        Value *RotC = ConstantInt::get(MTy, HP.readRot(0, W));
        Value *MulC = ConstantInt::get(MTy, HP.readMul(0, W));
        Value *A = B.CreateCall(FshrFn, {Raw0, Raw0, RotC}, "vm.rm.rdec");
        Value *B0 = B.CreateSub(Raw1, B.CreateMul(EffKey, MulC, "vm.tk.um0"),
                                "vm.tk.ub0");
        Value *BB = B.CreateXor(B0, EffKey, "vm.aff.b");
        return {A, BB};
      }
      if (Variant == 1) {
        Value *RotC = ConstantInt::get(MTy, HP.readRot(1, W));
        Value *MulInvC = ConstantInt::get(
            MTy, vmReadModInvOdd(HP.readMul(1, W), W));
        Value *A = B.CreateMul(Raw0, MulInvC, "vm.rm.rdec");
        Value *B0 = B.CreateSub(
            B.CreateCall(FshrFn, {Raw1, Raw1, RotC}, "vm.tk.ur1"), EffKey,
            "vm.tk.ub1");
        Value *BB = B.CreateXor(B0, EffKey, "vm.aff.b");
        return {A, BB};
      }
      Value *MulC = ConstantInt::get(MTy, HP.readMul(2, W));
      Value *AddC = ConstantInt::get(MTy, HP.readAdd(2, W));
      Value *A = B.CreateAdd(Raw1, AddC, "vm.rm.rdec");
      Value *B0 = B.CreateXor(Raw0, B.CreateMul(EffKey, MulC, "vm.tk.um2"),
                              "vm.tk.ub2");
      Value *BB = B.CreateXor(B0, EffKey, "vm.aff.b");
      return {A, BB};
    };
    if (!InlineAllVRegAccess && EmittedInlineRead && PoolCtxInitAnchor &&
        !CurrentHandlerInLoop && (W == 8 || W == 16 || W == 32 || W == 64)) {
      unsigned Variant = M.getFunction(vmReadHelperName(W, 0))
                             ? static_cast<unsigned>(nextRandom(ThreadSeed) % 3)
                             : 0u;
      bool CreatedNew = false;
      Function *ReadFn =
          getOrCreateVmReadHelper(M, W, Variant, HP, CreatedNew);
      if (CreatedNew)
        Out.CreatedVmHelpers.push_back(ReadFn);
      uint64_t SiteNonce = (nextRandom(ThreadSeed) | UINT64_C(1)) &
                           (Wide ? ~UINT64_C(0) : UINT64_C(0xffffffff));
      Value *SaltN = Wide ? RegSaltVal : RegSalt32;
      Value *IdxN = Wide ? B.CreateZExt(Index, I64, "vm.tk.ix") : Index;
      Value *TKeyN = B.CreateXor(
          B.CreateAdd(
              B.CreateMul(
                  IdxN,
                  ConstantInt::get(SaltN->getType(),
                                   HP.readMul(Variant, Wide ? 64 : 32)),
                  "vm.tk.im"),
              ConstantInt::get(SaltN->getType(), SiteNonce), "vm.tk.ia"),
          SaltN, "vm.tk.ix2");
      Value *TKey = TruncOrSame(TKeyN, MTy, "vm.tk.t");
      CallInst *Res =
          B.CreateCall(ReadFn, {GetPoolCtx(N), Index, TKey}, "vm.rd");
      Res->setCallingConv(CallingConv::Fast);
      Value *EffKey = emitVmReadEffectiveKey(B, W, Variant, TKey, SaltN, HP);
      return UntwistVmRead(B.CreateExtractValue(Res, {0}, "vm.rd.o0"),
                           B.CreateExtractValue(Res, {1}, "vm.rd.o1"), EffKey,
                           Variant);
    }
    EmittedInlineRead = true;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *SIdx = StorageIndexFromIndex32(N, Index);
    Value *X = B.CreateLoad(MTy, Address(Ty, SIdx), "vm.value");
    Value *SlotKey = ComputeSlotKey(Wide, Index);
    Value *Key32 = TruncOrSame(SlotKey, I32, "vm.perm.k32");
    Value *RawB = B.CreateLoad(
        NTy, NonceAddressAt(N, NonceIndexFromKey32(N, Key32)), "vm.rm.rb");
    Value *Unmul = W > 1 ? B.CreateMul(X, AffAInv(MTy), "vm.rm.unmul") : X;
    Value *H = ComputeFeistelHash(X, Wide);
    Value *Unh = B.CreateXor(RawB, H, "vm.rm.bunh");
    Value *BNT = emitVmUnbiasBNT(B, Unh, SlotKey, Wide, HP, "vm.rm");
    auto [XorM, AddM] = DeriveSlotMasks(MTy, BNT, SlotKey);
    Value *V = nullptr;
    if (InlineAllVRegAccess && W > 1) {
      uint64_t PolyMask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
      Value *PolyV = ConstantInt::get(MTy, (nextRandom(ThreadSeed) | UINT64_C(1)) & PolyMask);
      Value *AddShifted = B.CreateAdd(AddM, PolyV, "vm.rm.padd");
      Value *VSub = B.CreateSub(Unmul, AddShifted, "vm.rm.psub");
      if (CanBarrier) {
        FunctionType *BarTy = FunctionType::get(MTy, {MTy}, false);
        InlineAsm *Bar =
            InlineAsm::get(BarTy, "", "=r,0", /*hasSideEffects=*/false);
        CallInst *CI = B.CreateCall(BarTy, Bar, {VSub}, "vm.rm.pb");
        CI->setDoesNotAccessMemory();
        CI->setDoesNotThrow();
        CI->addFnAttr(Attribute::WillReturn);
        VSub = CI;
      }
      V = B.CreateAdd(VSub, PolyV, "vm.rm.unadd");
    } else {
      V = W > 1 ? B.CreateSub(Unmul, AddM, "vm.rm.unadd") : Unmul;
    }
    if (W == 8 || W == 16 || W == 32 || W == 64) {
      Value *Rot = emitVmRot(B, BNT, SlotKey, MTy, Wide, HP, "vm.rm");
      Function *FshrFn =
          Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshr, {MTy});
      V = B.CreateCall(FshrFn, {V, V, Rot}, "vm.rm.rdec");
    }
    return {V, XorM};
  };
  // Allocates a fresh rolling offset BNT coupled to register-resident StepPhi,
  // per-slot SlotKey, and current dispatch PcKey; NonceStorage is committed in
  // FinishWriteX after X is known so H(X) nonlinearly couples Storage and Nonce.
  auto BeginWriteB = [&](Type *Ty, Value *Index, bool IsInit) -> AffWrite {
    IntegerType *MTy = MaskIntTy(Ty);
    unsigned W = MTy->getBitWidth();
    bool Wide = W > 32;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *IdxMul = nullptr;
    Value *SlotKey = ComputeSlotKey(Wide, Index, &IdxMul);
    Value *CurStep = nullptr;
    Value *BNT = nullptr;
    if (IsInit) {
      Value *InitMix = B.CreateXor(
          RegSaltVal, ConstantInt::get(I64, nextRandom(OpaqueSeed)),
          "vm.rm.init.b");
      BNT = TruncOrSame(InitMix, NTy, "vm.rm.bnt");
    } else {
      CurStep = CurStepVal;
      Value *StepSlot = B.CreateXor(TruncOrSame(CurStep, NTy, "vm.rm.st"),
                                    SlotKey, "vm.rm.ss");
      Value *PcMix = Wide ? GetPcMix64() : GetPcMix32();
      BNT = B.CreateAdd(StepSlot, PcMix, "vm.rm.bnt");
    }
    auto [XorM, AddM] = DeriveSlotMasks(MTy, BNT, SlotKey);
    // Precompute seeded BiasedBNT and Rot here so BNT itself is dead before
    // EncV/M1 and FinishWriteX.
    Value *BiasedBNT =
        emitVmBiasedBNT(B, BNT, SlotKey, Wide, HP, "vm.rm");
    Value *Rot =
        (W == 8 || W == 16 || W == 32 || W == 64)
            ? emitVmRot(B, BNT, SlotKey, MTy, Wide, HP, "vm.rm")
            : nullptr;
    return {XorM, AddM, BiasedBNT, Rot, CurStep, SlotKey, IdxMul};
  };
  // Nonlinear, position-dependent, invocation-keyed slot integrity hash over
  // BOTH NonceStorage and Storage:
  //   TagTerm(v, idx, salt) = v * ((v ^ (salt + zext(idx))) | 1) (mod 2^64).
  // Identically 0 when v == 0 so zero-initialized pools start at TagCell == 0.
  auto EmitTagTerm = [&](Value *Val64, Value *Idx32, Value *Salt) -> Value * {
    Value *PosMix = B.CreateAdd(Salt, B.CreateZExt(Idx32, I64, "vm.tag.i64"),
                                "vm.tag.pm");
    Value *Factor = B.CreateOr(B.CreateXor(Val64, PosMix, "vm.tag.vx"),
                               ConstantInt::get(I64, 1), "vm.tag.fac");
    return B.CreateMul(Val64, Factor, "vm.tag.term");
  };
  // Periodic integrity check over NonceStorage and Storage in a single loop
  // per pool, invoked every 16 dispatches inside vm.dispatch so any mid-
  // execution forgery of either Storage or NonceStorage (or slot swapping)
  // corrupts dispatch.
  auto EmitTagDelta = [&](bool Compact = true, bool ForceInline = false,
                          bool AlwaysFull = false) -> Value * {
    BasicBlock *SkipFromBB = nullptr;
    BasicBlock *DoneJoinBB = nullptr;
    if (P.IsSharedEngine && !AlwaysFull && RegSaltVal) {
      SkipFromBB = B.GetInsertBlock();
      BasicBlock *FullBB = BasicBlock::Create(C, "vm.tag.full", &T);
      DoneJoinBB = BasicBlock::Create(C, "vm.tag.sdone", &T);
      Value *Sample =
          B.CreateAnd(RegSaltVal, ConstantInt::get(I64, 31), "vm.tag.samp");
      Value *DoFull =
          B.CreateICmpEQ(Sample, ConstantInt::get(I64, 0), "vm.tag.sgo");
      B.CreateCondBr(DoFull, FullBB, DoneJoinBB);
      B.SetInsertPoint(FullBB);
    }
    Value *Acc = ConstantInt::get(I64, 0);
    bool UseTagHelper =
        !ForceInline && EmittedInlineTag && ReadCtxInitAnchor != nullptr;
    for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
      if (!NonceStorage[PoolIdx])
        continue;
      if (UseTagHelper && IsMaskedPoolType(P.Pools[PoolIdx].Ty)) {
        unsigned W = MaskIntTy(P.Pools[PoolIdx].Ty)->getBitWidth();
        if (W == 8 || W == 16 || W == 32 || W == 64) {
          bool CreatedNew = false;
          Function *TagFn =
              getOrCreateVmTagHelper(M, W, HP, CreatedNew);
          if (CreatedNew)
            Out.CreatedVmHelpers.push_back(TagFn);
          CallInst *NextAcc = B.CreateCall(
              TagFn, {GetPoolCtx(PoolIdx), Acc}, "vm.tag.an");
          NextAcc->setCallingConv(CallingConv::Fast);
          Acc = NextAcc;
          continue;
        }
      }
      uint32_t NSize = NoncePoolMask[PoolIdx] + 1;
      auto *ArrTy = cast<ArrayType>(NonceStorage[PoolIdx]->getAllocatedType());
      Type *NTy = ArrTy->getElementType();
      auto *SArrTy = cast<ArrayType>(Storage[PoolIdx]->getAllocatedType());
      Type *STy = SArrTy->getElementType();
      BasicBlock *PreBB = B.GetInsertBlock();
      BasicBlock *LoopBB = BasicBlock::Create(C, "vm.tag.loop", &T);
      BasicBlock *ExitBB = BasicBlock::Create(C, "vm.tag.exit", &T);
      B.CreateBr(LoopBB);
      B.SetInsertPoint(LoopBB);
      auto EmitPoolSlotTag = [&](Value *SlotIdx) -> Value * {
        Value *SB = B.CreateLoad(
            NTy,
            B.CreateInBoundsGEP(ArrTy, NonceStorage[PoolIdx],
                                {B.getInt32(0), SlotIdx}, "vm.tag.np"),
            "vm.tag.bv");
        Value *B64 = NTy == I64 ? SB : B.CreateZExt(SB, I64, "vm.tag.b");
        Value *NTerm = EmitTagTerm(B64, SlotIdx, TagPoolSaltVals[PoolIdx]);
        Value *SX = B.CreateLoad(
            STy,
            B.CreateInBoundsGEP(SArrTy, Storage[PoolIdx],
                                {B.getInt32(0), SlotIdx}, "vm.tag.sp"),
            "vm.tag.xv");
        Value *X64 = STy == I64 ? SX : B.CreateZExt(SX, I64, "vm.tag.x");
        Value *STerm = EmitTagTerm(X64, SlotIdx, TagStorSaltVals[PoolIdx]);
        return B.CreateAdd(NTerm, STerm, "vm.tag.sum");
      };
      if (!Compact && NSize >= 4) {
        PHINode *IdxPhi = B.CreatePHI(I32, 2, "vm.tag.i");
        PHINode *Acc0Phi = B.CreatePHI(I64, 2, "vm.tag.a");
        PHINode *Acc1Phi = B.CreatePHI(I64, 2, "vm.tag.a1");
        PHINode *Acc2Phi = B.CreatePHI(I64, 2, "vm.tag.a2");
        PHINode *Acc3Phi = B.CreatePHI(I64, 2, "vm.tag.a3");
        IdxPhi->addIncoming(B.getInt32(0), PreBB);
        Acc0Phi->addIncoming(Acc, PreBB);
        Acc1Phi->addIncoming(ConstantInt::get(I64, 0), PreBB);
        Acc2Phi->addIncoming(ConstantInt::get(I64, 0), PreBB);
        Acc3Phi->addIncoming(ConstantInt::get(I64, 0), PreBB);
        Value *Sum0 = EmitPoolSlotTag(IdxPhi);
        Value *Sum1 =
            EmitPoolSlotTag(B.CreateOr(IdxPhi, B.getInt32(1), "vm.tag.i1"));
        Value *Sum2 =
            EmitPoolSlotTag(B.CreateOr(IdxPhi, B.getInt32(2), "vm.tag.i2"));
        Value *Sum3 =
            EmitPoolSlotTag(B.CreateOr(IdxPhi, B.getInt32(3), "vm.tag.i3"));
        Value *NextAcc0 = B.CreateAdd(Acc0Phi, Sum0, "vm.tag.an");
        Value *NextAcc1 = B.CreateAdd(Acc1Phi, Sum1, "vm.tag.an1");
        Value *NextAcc2 = B.CreateAdd(Acc2Phi, Sum2, "vm.tag.an2");
        Value *NextAcc3 = B.CreateAdd(Acc3Phi, Sum3, "vm.tag.an3");
        Value *NextI = B.CreateAdd(IdxPhi, B.getInt32(4), "vm.tag.in");
        IdxPhi->addIncoming(NextI, LoopBB);
        Acc0Phi->addIncoming(NextAcc0, LoopBB);
        Acc1Phi->addIncoming(NextAcc1, LoopBB);
        Acc2Phi->addIncoming(NextAcc2, LoopBB);
        Acc3Phi->addIncoming(NextAcc3, LoopBB);
        B.CreateCondBr(
            B.CreateICmpEQ(NextI, B.getInt32(NSize), "vm.tag.done"), ExitBB,
            LoopBB);
        B.SetInsertPoint(ExitBB);
        Value *Join01 = B.CreateAdd(NextAcc0, NextAcc1, "vm.tag.join01");
        Value *Join23 = B.CreateAdd(NextAcc2, NextAcc3, "vm.tag.join23");
        Acc = B.CreateAdd(Join01, Join23, "vm.tag.join4");
      } else if (!Compact && NSize >= 2) {
        PHINode *IdxPhi = B.CreatePHI(I32, 2, "vm.tag.i");
        PHINode *Acc0Phi = B.CreatePHI(I64, 2, "vm.tag.a");
        PHINode *Acc1Phi = B.CreatePHI(I64, 2, "vm.tag.a1");
        IdxPhi->addIncoming(B.getInt32(0), PreBB);
        Acc0Phi->addIncoming(Acc, PreBB);
        Acc1Phi->addIncoming(ConstantInt::get(I64, 0), PreBB);
        Value *Sum0 = EmitPoolSlotTag(IdxPhi);
        Value *Sum1 =
            EmitPoolSlotTag(B.CreateOr(IdxPhi, B.getInt32(1), "vm.tag.i1"));
        Value *NextAcc0 = B.CreateAdd(Acc0Phi, Sum0, "vm.tag.an");
        Value *NextAcc1 = B.CreateAdd(Acc1Phi, Sum1, "vm.tag.an1");
        Value *NextI = B.CreateAdd(IdxPhi, B.getInt32(2), "vm.tag.in");
        IdxPhi->addIncoming(NextI, LoopBB);
        Acc0Phi->addIncoming(NextAcc0, LoopBB);
        Acc1Phi->addIncoming(NextAcc1, LoopBB);
        B.CreateCondBr(
            B.CreateICmpEQ(NextI, B.getInt32(NSize), "vm.tag.done"), ExitBB,
            LoopBB);
        B.SetInsertPoint(ExitBB);
        Acc = B.CreateAdd(NextAcc0, NextAcc1, "vm.tag.join2");
      } else {
        PHINode *IdxPhi = B.CreatePHI(I32, 2, "vm.tag.i");
        PHINode *AccPhi = B.CreatePHI(I64, 2, "vm.tag.a");
        IdxPhi->addIncoming(B.getInt32(0), PreBB);
        AccPhi->addIncoming(Acc, PreBB);
        Value *NextAcc =
            B.CreateAdd(AccPhi, EmitPoolSlotTag(IdxPhi), "vm.tag.an");
        Value *NextI = B.CreateAdd(IdxPhi, B.getInt32(1), "vm.tag.in");
        IdxPhi->addIncoming(NextI, LoopBB);
        AccPhi->addIncoming(NextAcc, LoopBB);
        B.CreateCondBr(
            B.CreateICmpEQ(NextI, B.getInt32(NSize), "vm.tag.done"), ExitBB,
            LoopBB);
        B.SetInsertPoint(ExitBB);
        Acc = NextAcc;
      }
    }
    if (!UseTagHelper)
      EmittedInlineTag = true;
    Value *Diff = B.CreateSub(Acc, CurTagVal, "vm.tag.diff");
    Value *Prod = B.CreateMul(Diff, TagMulVal, "vm.tag.av");
    Value *Delta = B.CreateXor(
        Prod, B.CreateLShr(Prod, ConstantInt::get(I64, 23), "vm.tag.sh"),
        "vm.tag.delta");
    if (DoneJoinBB) {
      BasicBlock *FullEndBB = B.GetInsertBlock();
      B.CreateBr(DoneJoinBB);
      B.SetInsertPoint(DoneJoinBB);
      PHINode *DPhi = B.CreatePHI(I64, 2, "vm.tag.sphi");
      DPhi->addIncoming(ConstantInt::get(I64, 0), SkipFromBB);
      DPhi->addIncoming(Delta, FullEndBB);
      return DPhi;
    }
    return Delta;
  };
  auto FoldDelta = [&](Value *Delta, Type *Ty) -> Value * {
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    if (W == 1)
      return B.CreateICmpNE(Delta, ConstantInt::get(I64, 0), "vm.tag.nz");
    if (W == 64)
      return Delta;
    if (W > 32)
      return B.CreateTrunc(Delta, Ty, "vm.tag.ft");
    Value *Fold32 = B.CreateXor(
        B.CreateTrunc(Delta, I32, "vm.tag.lo"),
        B.CreateTrunc(
            B.CreateLShr(Delta, ConstantInt::get(I64, 32), "vm.tag.hi"), I32,
            "vm.tag.hit"),
        "vm.tag.f32");
    return TruncOrSame(Fold32, Ty, "vm.tag.ft");
  };
  auto FinishWriteX = [&](Type *Ty, Value *Index, Value *V, Value *BiasedBNT,
                          Value *CurStep, bool AdvanceStep,
                          Value *PreSlotKey = nullptr, Value *AddM = nullptr,
                          Value **TagAccInOut = nullptr,
                          Value *PreRot = nullptr,
                          bool PreRotated = false) {
    unsigned N = PoolIndex(Ty);
    IntegerType *MTy = MaskIntTy(Ty);
    unsigned W = MTy->getBitWidth();
    bool Wide = W > 32;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *SIdx = StorageIndexFromIndex32(N, Index);
    Value *SlotAddr = Address(Ty, SIdx);
    Value *OldX = AdvanceStep ? B.CreateLoad(MTy, SlotAddr, "vm.tag.ox")
                              : nullptr;
    Value *SlotKey = PreSlotKey ? PreSlotKey : ComputeSlotKey(Wide, Index);
    Value *Key32 = TruncOrSame(SlotKey, I32, "vm.perm.k32");
    Value *NIdx = NonceIndexFromKey32(N, Key32);
    Value *NonceAddr = NonceAddressAt(N, NIdx);
    Value *OldB = AdvanceStep ? B.CreateLoad(NTy, NonceAddr, "vm.tag.ob")
                              : nullptr;
    Value *CurTag = TagAccInOut ? *TagAccInOut : CurTagVal;
    Value *OB64 = nullptr;
    Value *OX64 = nullptr;
    if (OldB) {
      OB64 = OldB->getType() == I64
                 ? OldB
                 : B.CreateZExt(OldB, I64, "vm.tag.ob64");
      OX64 = OldX->getType() == I64
                 ? OldX
                 : B.CreateZExt(OldX, I64, "vm.tag.ox64");
    }
    // Update register-resident rolling Step from pre-write state + Tag so the
    // next dispatch's BeginWriteB never stalls on the X->Feistel->TagTerm
    // critical path while preserving full Tag + Storage + Nonce coupling.
    if (AdvanceStep) {
      Value *Idx64 = B.CreateZExt(Index, I64, "vm.rm.idx64");
      Value *StateIn = B.CreateAdd(
          B.CreateAdd(OX64, OB64, "vm.rm.xnb"),
          B.CreateAdd(Idx64, CurTag, "vm.rm.it"), "vm.rm.sa");
      Value *Mix = B.CreateXor(
          B.CreateMul(CurStep, RegStepMulVal, "vm.rm.sm"), StateIn, "vm.rm.sx");
      CurStepVal = B.CreateXor(
          Mix, B.CreateLShr(Mix, ConstantInt::get(I64, 19), "vm.rm.ss"),
          "vm.rm.step.next");
    }
    Value *VRot = V;
    if (!PreRotated && (W == 8 || W == 16 || W == 32 || W == 64)) {
      Value *Rot = PreRot
                       ? PreRot
                       : TruncOrSame(B.CreateXor(BiasedBNT, SlotKey, "vm.rm.rk"),
                                     MTy, "vm.rm.rot");
      Function *FshlFn =
          Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {MTy});
      VRot = B.CreateCall(FshlFn, {V, V, Rot}, "vm.rm.renc");
    }
    Value *VAdd = (W > 1 && AddM) ? B.CreateAdd(VRot, AddM, "vm.rm.add") : VRot;
    Value *X = W > 1 ? B.CreateMul(VAdd, AffA(MTy), "vm.rm.mul") : VAdd;
    Value *FrzX = B.CreateFreeze(X, "vm.rm.x.frz");
    B.CreateStore(FrzX, SlotAddr);
    Value *H = ComputeFeistelHash(FrzX, Wide);
    Value *StoredB =
        B.CreateFreeze(B.CreateXor(BiasedBNT, H, "vm.rm.sb"), "vm.rm.sb.frz");
    B.CreateStore(StoredB, NonceAddr);
    Value *NB64 = StoredB->getType() == I64
                      ? StoredB
                      : B.CreateZExt(StoredB, I64, "vm.tag.nb");
    Value *NX64 =
        FrzX->getType() == I64 ? FrzX : B.CreateZExt(FrzX, I64, "vm.tag.nx");
    Value *NPosMix = B.CreateAdd(
        TagPoolSaltVals[N], B.CreateZExt(NIdx, I64, "vm.tag.i64"), "vm.tag.pm");
    Value *SPosMix = B.CreateAdd(
        TagStorSaltVals[N], B.CreateZExt(SIdx, I64, "vm.tag.i64"), "vm.tag.pm");
    auto EmitTagTermAt = [&](Value *Val64, Value *PosMix) -> Value * {
      Value *Factor = B.CreateOr(B.CreateXor(Val64, PosMix, "vm.tag.vx"),
                                 ConstantInt::get(I64, 1), "vm.tag.fac");
      return B.CreateMul(Val64, Factor, "vm.tag.term");
    };
    Value *NewNTerm = EmitTagTermAt(NB64, NPosMix);
    Value *NewSTerm = EmitTagTermAt(NX64, SPosMix);
    Value *DT = nullptr;
    if (OldB) {
      Value *OldNTerm = EmitTagTermAt(OB64, NPosMix);
      Value *OldSTerm = EmitTagTermAt(OX64, SPosMix);
      DT = B.CreateAdd(B.CreateSub(NewNTerm, OldNTerm, "vm.tag.dn"),
                       B.CreateSub(NewSTerm, OldSTerm, "vm.tag.ds"),
                       "vm.tag.dt");
    } else {
      DT = B.CreateAdd(NewNTerm, NewSTerm, "vm.tag.dt");
    }
    if (TagAccInOut) {
      *TagAccInOut = B.CreateAdd(*TagAccInOut, DT, "vm.tag.next");
    } else {
      CurTagVal = B.CreateAdd(CurTag, DT, "vm.tag.next");
    }
  };
  // Polymorphic multi-lane per-pool runtime commit merge blocks:
  // - Up to 5 Boolean commit lanes (`vm.commit.<pool>` + `.v1`..`.v4`,
  //   exceeding x86-64's 4 hardware debug registers DR0..DR3 for even a single
  //   bit-width) with distinct per-lane seeded algebraic transport encodings
  //   (rotations, odd modular multiplications, affine shifts, swapped A/B PHIs)
  //   and split-rotation zero-coexistence inline commits.
  // - Up to 3 Additive commit lanes (`vm.commit.add.<pool>` + `.v1`..`.v2`)
  //   with distinct per-lane odd-sum additive share keying so `AddUPhi + AddWPhi`
  //   at block entry never exposes plaintext or `Plaintext + CB`.
  static constexpr unsigned kMaxBoolCommitLanes = 5;
  static constexpr unsigned kMaxAddCommitLanes = 3;
  auto CommitModInvOdd = [](uint64_t A, unsigned W) -> uint64_t {
    uint64_t Odd = A | UINT64_C(1);
    uint64_t X = 1;
    for (int I = 0; I < 6; ++I)
      X *= UINT64_C(2) - Odd * X;
    if (W < 64)
      X &= (UINT64_C(1) << W) - UINT64_C(1);
    return X;
  };
  auto CommitRotAmt = [&](unsigned W) -> unsigned {
    if (W <= 8) {
      static constexpr unsigned kR8[4] = {1, 3, 5, 7};
      return kR8[nextRandom(CommitLaneSeed) % 4];
    }
    unsigned R = 1u + static_cast<unsigned>(nextRandom(CommitLaneSeed) % (W - 1));
    if (R == W / 2)
      R = (R + 1u) % W;
    return R ? R : 1u;
  };
  struct BoolCommitLane {
    BasicBlock *BB = nullptr;
    PHINode *IdxPhi = nullptr;
    PHINode *APhi = nullptr;
    PHINode *BPhi = nullptr;
    PHINode *StepPhi = nullptr;
    PHINode *TagPhi = nullptr;
    PHINode *UsePcPhi = nullptr;
    PHINode *OverridePcPhi = nullptr;
    bool HasLoopWriter = false;
    bool PolyInit = false;
    unsigned Mode = 0;
    uint64_t MulA = 1;
    uint64_t MulB = 1;
    uint64_t AddA = 0;
    uint64_t AddB = 0;
    uint64_t OddMul = 1;
    uint64_t InvOddMul = 1;
    unsigned RotA = 1;
    unsigned RotB = 1;
  };
  struct AddCommitLane {
    BasicBlock *AddBB = nullptr;
    PHINode *AddIdxPhi = nullptr;
    PHINode *AddUPhi = nullptr;
    PHINode *AddWPhi = nullptr;
    PHINode *AddStepPhi = nullptr;
    PHINode *AddTagPhi = nullptr;
    PHINode *AddUsePcPhi = nullptr;
    PHINode *AddOverridePcPhi = nullptr;
    bool HasLoopWriter = false;
    bool PolyInit = false;
    uint64_t MulU = 1;
    uint64_t MulW = 2;
    uint64_t BiasU = 0;
    uint64_t BiasW = 0;
  };
  struct CommitTarget {
    std::array<BoolCommitLane, kMaxBoolCommitLanes> BoolLanes;
    std::array<AddCommitLane, kMaxAddCommitLanes> AddLanes;
    unsigned NextBoolLane = 0;
    unsigned NextAddLane = 0;
  };
  SmallVector<CommitTarget, 16> CommitTargets(P.Pools.size());
  unsigned PendingCommitInstEst = 0;
  const uint64_t MaxCommitBudgetLimit =
      P.IsSharedEngine ? UINT64_C(24000)
                       : (UseRegMask ? UINT64_C(6600) : UINT64_C(3300));
  auto InitBoolLaneParams = [&](BoolCommitLane &Lane, unsigned LaneIdx,
                                unsigned W) {
    if (Lane.PolyInit)
      return;
    Lane.PolyInit = true;
    Lane.Mode = LaneIdx % kMaxBoolCommitLanes;
    uint64_t Mask = (W >= 64) ? ~UINT64_C(0)
                              : ((UINT64_C(1) << W) - UINT64_C(1));
    Lane.MulA = ((nextRandom(CommitLaneSeed) | UINT64_C(1)) & Mask) | UINT64_C(1);
    Lane.MulB = ((nextRandom(CommitLaneSeed) | UINT64_C(1)) & Mask) | UINT64_C(1);
    Lane.AddA = (nextRandom(CommitLaneSeed) | UINT64_C(1)) & Mask;
    Lane.AddB = (nextRandom(CommitLaneSeed) | UINT64_C(1)) & Mask;
    Lane.OddMul =
        (((nextRandom(CommitLaneSeed) | UINT64_C(1)) & Mask) | UINT64_C(3));
    if (Lane.OddMul == 1)
      Lane.OddMul = 3 & Mask;
    Lane.InvOddMul = CommitModInvOdd(Lane.OddMul, W);
    Lane.RotA = CommitRotAmt(W);
    Lane.RotB = CommitRotAmt(W);
  };
  auto InitAddLaneParams = [&](AddCommitLane &ALane, unsigned W) {
    if (ALane.PolyInit)
      return;
    ALane.PolyInit = true;
    uint64_t Mask = (W >= 64) ? ~UINT64_C(0)
                              : ((UINT64_C(1) << W) - UINT64_C(1));
    ALane.MulU = ((nextRandom(CommitLaneSeed) | UINT64_C(1)) & Mask) | UINT64_C(1);
    ALane.MulW = ((nextRandom(CommitLaneSeed) & ~UINT64_C(1)) & Mask);
    if (ALane.MulW == 0)
      ALane.MulW = UINT64_C(2) & Mask;
    ALane.BiasU = (nextRandom(CommitLaneSeed) | UINT64_C(1)) & Mask;
    ALane.BiasW = (nextRandom(CommitLaneSeed) | UINT64_C(1)) & Mask;
  };
  auto CommitBlind = [&](Type *Ty, Value *Idx, Value *PreIdxMul = nullptr,
                         Value *PreCM64 = nullptr) -> Value * {
    Value *CM64 = PreCM64 ? PreCM64 : GetCommitMask64();
    if (!CM64)
      return nullptr;
    IntegerType *MTy = MaskIntTy(Ty);
    unsigned W = MTy->getBitWidth();
    if (W > 32) {
      Value *IdxMix =
          PreIdxMul ? PreIdxMul
                    : B.CreateMul(B.CreateZExt(Idx, I64, "vm.cb.i"), RegMulVal,
                                  "vm.cb.im");
      Value *M = B.CreateXor(CM64, IdxMix, "vm.cb.m");
      return TruncOrSame(M, MTy, "vm.cb.t");
    }
    Value *CM32 = B.CreateTrunc(CM64, I32, "vm.disp.cb32");
    Value *IdxMix =
        PreIdxMul ? PreIdxMul : B.CreateMul(Idx, RegMul32, "vm.cb.im");
    Value *M = B.CreateXor(CM32, IdxMix, "vm.cb.m");
    return TruncOrSame(M, MTy, "vm.cb.t");
  };
  auto LaneKeyA = [&](const BoolCommitLane &Lane, IntegerType *MTy,
                      Value *CB) -> Value * {
    return B.CreateAdd(
        B.CreateMul(CB, ConstantInt::get(MTy, Lane.MulA), "vm.cl.ma"),
        ConstantInt::get(MTy, Lane.AddA), "vm.cl.ka");
  };
  auto LaneKeyB = [&](const BoolCommitLane &Lane, IntegerType *MTy,
                      Value *CB) -> Value * {
    return B.CreateAdd(
        B.CreateMul(CB, ConstantInt::get(MTy, Lane.MulB), "vm.cl.mb"),
        ConstantInt::get(MTy, Lane.AddB), "vm.cl.kb");
  };
  auto EmitBoolCommitJump = [&](Type *Ty, Value *Index, Value *ShareA,
                                Value *ShareB, Value *UsePc = nullptr,
                                Value *OverridePc = nullptr,
                                Value *PreCB = nullptr) {
    if (InlineAllVRegAccess) {
      AffWrite W = BeginWriteB(Ty, Index, /*IsInit=*/false);
      Value *EncV = B.CreateXor(
          B.CreateXor(ShareA, W.BW, "vm.cm.sa"), ShareB, "vm.cm.enc");
      FinishWriteX(Ty, Index, EncV, W.BiasedBNT, W.CurStep,
                   /*AdvanceStep=*/true, W.SlotKey, W.AddM, nullptr, W.Rot);
      Value *Next = FallthroughNextFn();
      if (UsePc && OverridePc)
        Next = SelectPCFn(UsePc, OverridePc, Next);
      EmitNextTransition(Next, CurNextDisp, CurStepVal, CurTagVal,
                         /*AllowThreaded=*/true, /*PathEntangled=*/true);
      return;
    }
    unsigned N = PoolIndex(Ty);
    IntegerType *MTy = MaskIntTy(Ty);
    unsigned W = MTy->getBitWidth();
    bool FullPoly =
        UseRegMask && (W == 8 || W == 16 || W == 32 || W == 64);
    CommitTarget &CT = CommitTargets[N];
    unsigned LaneCap = 1;
    if (FullPoly) {
      if (P.IsSharedEngine || UseThreadedDispatch) {
        if (P.Handlers.size() >= 10)
          LaneCap = kMaxBoolCommitLanes;
        else if (P.Handlers.size() >= 5)
          LaneCap = 3;
      } else if (P.Records.size() <= 96 && P.Handlers.size() >= 5) {
        LaneCap = 3;
      }
    }
    unsigned LaneIdx = (LaneCap > 1) ? (CT.NextBoolLane++ % LaneCap) : 0u;
    if (LaneIdx > 0 && !CT.BoolLanes[LaneIdx].BB) {
      unsigned EstAdd = CurrentHandlerInLoop ? 95u : 50u;
      if (T.getInstructionCount() + PendingCommitInstEst + EstAdd >=
          MaxCommitBudgetLimit)
        LaneIdx = 0u;
    }
    BoolCommitLane &Lane = CT.BoolLanes[LaneIdx];
    InitBoolLaneParams(Lane, LaneIdx, W);
    Lane.HasLoopWriter |= CurrentHandlerInLoop;
    if (!Lane.BB) {
      PendingCommitInstEst += CurrentHandlerInLoop ? 95u : 50u;
      std::string BBName = "vm.commit." + std::to_string(N);
      if (LaneIdx > 0)
        BBName += ".v" + std::to_string(LaneIdx);
      Lane.BB = BasicBlock::Create(C, BBName, &T);
      IRBuilder<> CB(Lane.BB);
      Lane.IdxPhi = CB.CreatePHI(I32, 8, "vm.cm.idx");
      Lane.APhi = CB.CreatePHI(MTy, 8, "vm.cm.a");
      Lane.BPhi = CB.CreatePHI(MTy, 8, "vm.cm.b");
      Lane.StepPhi = CB.CreatePHI(I64, 8, "vm.cm.step");
      Lane.TagPhi = CB.CreatePHI(I64, 8, "vm.cm.tag");
    }
    if (UsePc && !Lane.UsePcPhi) {
      IRBuilder<> CB(Lane.BB, Lane.BB->begin());
      Lane.UsePcPhi = CB.CreatePHI(B.getInt1Ty(), 8, "vm.cm.upc");
      Lane.OverridePcPhi = CB.CreatePHI(I32, 8, "vm.cm.opc");
      for (unsigned K = 0; K != Lane.IdxPhi->getNumIncomingValues(); ++K) {
        BasicBlock *PrevBB = Lane.IdxPhi->getIncomingBlock(K);
        Lane.UsePcPhi->addIncoming(B.getInt1(false), PrevBB);
        Lane.OverridePcPhi->addIncoming(B.getInt32(0), PrevBB);
      }
    }
    Value *InA = ShareA;
    Value *InB = ShareB;
    if (Value *CB = PreCB ? PreCB : CommitBlind(Ty, Index)) {
      if (!FullPoly) {
        InA = B.CreateXor(ShareA, CB, "vm.cb.a");
      } else {
        Value *KA = LaneKeyA(Lane, MTy, CB);
        Value *KB = LaneKeyB(Lane, MTy, CB);
        Function *FshlFn =
            Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {MTy});
        Function *FshrFn =
            Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshr, {MTy});
        switch (Lane.Mode) {
        case 0: {
          Value *XA = B.CreateXor(ShareA, KA, "vm.cb.a");
          InA = B.CreateCall(
              FshlFn, {XA, XA, ConstantInt::get(MTy, Lane.RotA)}, "vm.cb.ra");
          InB = B.CreateAdd(ShareB, KB, "vm.cb.b");
          break;
        }
        case 1: {
          InA = B.CreateMul(B.CreateXor(ShareA, KA, "vm.cb.a"),
                            ConstantInt::get(MTy, Lane.OddMul), "vm.cb.ma");
          Value *XB = B.CreateXor(ShareB, KB, "vm.cb.b");
          InB = B.CreateCall(
              FshrFn, {XB, XB, ConstantInt::get(MTy, Lane.RotB)}, "vm.cb.rb");
          break;
        }
        case 2: {
          InA = B.CreateXor(B.CreateSub(ShareB, KB, "vm.cb.sb"),
                            ConstantInt::get(MTy, Lane.AddA), "vm.cb.a");
          InB = B.CreateAdd(B.CreateXor(ShareA, KA, "vm.cb.xa"),
                            ConstantInt::get(MTy, Lane.AddB), "vm.cb.b");
          break;
        }
        case 3: {
          InA = B.CreateXor(
              B.CreateAdd(ShareA, ConstantInt::get(MTy, Lane.AddA), "vm.cb.aa"),
              KA, "vm.cb.a");
          InB = B.CreateMul(B.CreateXor(ShareB, KB, "vm.cb.xb"),
                            ConstantInt::get(MTy, Lane.OddMul), "vm.cb.b");
          break;
        }
        default: {
          Value *SB = B.CreateAdd(ShareB, KB, "vm.cb.sb");
          InA = B.CreateCall(
              FshlFn, {SB, SB, ConstantInt::get(MTy, Lane.RotB)}, "vm.cb.a");
          Value *SA = B.CreateMul(ShareA, ConstantInt::get(MTy, Lane.OddMul),
                                  "vm.cb.ma");
          InB = B.CreateSub(B.CreateXor(SA, KA, "vm.cb.xa"),
                            ConstantInt::get(MTy, Lane.AddB), "vm.cb.b");
          break;
        }
        }
      }
    }
    BasicBlock *FromBB = B.GetInsertBlock();
    Lane.IdxPhi->addIncoming(Index, FromBB);
    Lane.APhi->addIncoming(InA, FromBB);
    Lane.BPhi->addIncoming(InB, FromBB);
    Lane.StepPhi->addIncoming(CurStepVal, FromBB);
    Lane.TagPhi->addIncoming(CurTagVal, FromBB);
    if (Lane.UsePcPhi) {
      Lane.UsePcPhi->addIncoming(UsePc ? UsePc : B.getInt1(false), FromBB);
      Lane.OverridePcPhi->addIncoming(OverridePc ? OverridePc : B.getInt32(0),
                                      FromBB);
    }
    B.CreateBr(Lane.BB);
  };
  std::function<void(Type *, Value *, Value *, Value *, Value *, Value *)>
      InlineAddCommitFn;
  auto EmitAddCommitJump = [&](Type *Ty, Value *Index, Value *ShareU,
                               Value *ShareW, Value *UsePc = nullptr,
                               Value *OverridePc = nullptr) {
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    if (W == 1) {
      EmitBoolCommitJump(Ty, Index, ShareU, ShareW, UsePc, OverridePc);
      return;
    }
    if (InlineAllVRegAccess) {
      InlineAddCommitFn(Ty, Index, ShareU, ShareW, UsePc, OverridePc);
      return;
    }
    unsigned N = PoolIndex(Ty);
    CommitTarget &CT = CommitTargets[N];
    unsigned AddLaneCap =
        (UseRegMask && (P.IsSharedEngine || UseThreadedDispatch) &&
         P.Handlers.size() >= 8)
            ? kMaxAddCommitLanes
            : 1u;
    unsigned ALaneIdx =
        (AddLaneCap > 1) ? (CT.NextAddLane++ % AddLaneCap) : 0u;
    if (ALaneIdx > 0 && !CT.AddLanes[ALaneIdx].AddBB) {
      if (T.getInstructionCount() + PendingCommitInstEst + 80u >=
          MaxCommitBudgetLimit)
        ALaneIdx = 0u;
    }
    AddCommitLane &ALane = CT.AddLanes[ALaneIdx];
    InitAddLaneParams(ALane, W);
    ALane.HasLoopWriter |= CurrentHandlerInLoop;
    if (!ALane.AddBB) {
      PendingCommitInstEst += 80u;
      std::string BBName = "vm.commit.add." + std::to_string(N);
      if (ALaneIdx > 0)
        BBName += ".v" + std::to_string(ALaneIdx);
      ALane.AddBB = BasicBlock::Create(C, BBName, &T);
      IRBuilder<> CB(ALane.AddBB);
      ALane.AddIdxPhi = CB.CreatePHI(I32, 8, "vm.cma.idx");
      ALane.AddUPhi = CB.CreatePHI(Ty, 8, "vm.cma.u");
      ALane.AddWPhi = CB.CreatePHI(Ty, 8, "vm.cma.w");
      ALane.AddStepPhi = CB.CreatePHI(I64, 8, "vm.cma.step");
      ALane.AddTagPhi = CB.CreatePHI(I64, 8, "vm.cma.tag");
    }
    if (UsePc && !ALane.AddUsePcPhi) {
      IRBuilder<> CB(ALane.AddBB, ALane.AddBB->begin());
      ALane.AddUsePcPhi = CB.CreatePHI(B.getInt1Ty(), 8, "vm.cma.upc");
      ALane.AddOverridePcPhi = CB.CreatePHI(I32, 8, "vm.cma.opc");
      for (unsigned K = 0; K != ALane.AddIdxPhi->getNumIncomingValues(); ++K) {
        BasicBlock *PrevBB = ALane.AddIdxPhi->getIncomingBlock(K);
        ALane.AddUsePcPhi->addIncoming(B.getInt1(false), PrevBB);
        ALane.AddOverridePcPhi->addIncoming(B.getInt32(0), PrevBB);
      }
    }
    Value *InU = ShareU;
    Value *InW = ShareW;
    if (Value *CB = CommitBlind(Ty, Index)) {
      Value *KU = B.CreateAdd(
          B.CreateMul(CB, ConstantInt::get(Ty, ALane.MulU), "vm.cba.mu"),
          ConstantInt::get(Ty, ALane.BiasU), "vm.cba.ku");
      Value *KW = B.CreateAdd(
          B.CreateMul(CB, ConstantInt::get(Ty, ALane.MulW), "vm.cba.mw"),
          ConstantInt::get(Ty, ALane.BiasW), "vm.cba.kw");
      InU = B.CreateAdd(ShareU, KU, "vm.cba.u");
      InW = B.CreateAdd(ShareW, KW, "vm.cba.w");
    }
    BasicBlock *FromBB = B.GetInsertBlock();
    ALane.AddIdxPhi->addIncoming(Index, FromBB);
    ALane.AddUPhi->addIncoming(InU, FromBB);
    ALane.AddWPhi->addIncoming(InW, FromBB);
    ALane.AddStepPhi->addIncoming(CurStepVal, FromBB);
    ALane.AddTagPhi->addIncoming(CurTagVal, FromBB);
    if (ALane.AddUsePcPhi) {
      ALane.AddUsePcPhi->addIncoming(UsePc ? UsePc : B.getInt1(false), FromBB);
      ALane.AddOverridePcPhi->addIncoming(
          OverridePc ? OverridePc : B.getInt32(0), FromBB);
    }
    B.CreateBr(ALane.AddBB);
  };
  auto ReadReg = [&](Type *Ty, Value *Index) -> Value * {
    if (!IsMaskedPoolType(Ty))
      return B.CreateLoad(Ty, Address(Ty, Index), "vm.value");
    auto [V, BW] = ReadAff(Ty, Index);
    Value *Bits = B.CreateXor(V, BW, "vm.reg.dec");
    return IsMaskedFpType(Ty) ? B.CreateBitCast(Bits, Ty, "vm.freg.dec") : Bits;
  };
  auto OutlinedInitShares = [&](Type *Ty, Value *Index, Value *ShareA,
                                Value *ShareB, Value *InitMix,
                                Value **TagAccInOut = nullptr) -> bool {
    if (InlineAllVRegAccess || !EmittedInlineInit || !ReadCtxInitAnchor ||
        !IsMaskedPoolType(Ty))
      return false;
    IntegerType *MTy = MaskIntTy(Ty);
    unsigned W = MTy->getBitWidth();
    if (!(W == 8 || W == 16 || W == 32 || W == 64))
      return false;
    unsigned N = PoolIndex(Ty);
    unsigned Variant = M.getFunction(vmWriteHelperName(W, 0))
                           ? static_cast<unsigned>(nextRandom(ThreadSeed) % 3)
                           : 0u;
    bool CreatedNew = false;
    Function *WriteFn =
        getOrCreateVmWriteHelper(M, W, Variant, CanBarrier, HP, CreatedNew);
    if (CreatedNew)
      Out.CreatedVmHelpers.push_back(WriteFn);
    Value *SaltN = W > 32 ? RegSaltVal : RegSalt32;
    Value *WTKey =
        emitVmWriteTransportKey(B, W, Variant, Index, InitMix, SaltN, HP);
    Value *EncA = nullptr;
    Value *EncB = nullptr;
    if (Variant == 0) {
      Value *MulC = ConstantInt::get(MTy, HP.writeMul(0, W));
      EncA = B.CreateXor(ShareA, WTKey, "vm.wi.ea0");
      EncB = B.CreateAdd(ShareB, B.CreateMul(WTKey, MulC, "vm.wi.em0"),
                         "vm.wi.eb0");
    } else if (Variant == 1) {
      Function *FshlFn =
          Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {MTy});
      Value *RotC = ConstantInt::get(MTy, HP.writeRot(1, W));
      Value *AX = B.CreateXor(ShareA, WTKey, "vm.wi.ax1");
      EncA = B.CreateCall(FshlFn, {AX, AX, RotC}, "vm.wi.ea1");
      EncB = B.CreateSub(ShareB, WTKey, "vm.wi.eb1");
    } else {
      Value *MulC = ConstantInt::get(MTy, HP.writeMul(2, W));
      Value *AddC = ConstantInt::get(MTy, HP.writeAdd(2, W));
      EncA = B.CreateXor(ShareB, B.CreateMul(WTKey, MulC, "vm.wi.em2"),
                         "vm.wi.ea2");
      EncB = B.CreateSub(B.CreateXor(ShareA, WTKey, "vm.wi.ax2"), AddC,
                         "vm.wi.eb2");
    }
    Value *TagIn = TagAccInOut ? *TagAccInOut : CurTagVal;
    CallInst *Res = B.CreateCall(
        WriteFn,
        {GetPoolCtx(N), Index, EncA, EncB, InitMix, CurStepVal, TagIn,
         B.getInt1(false)},
        "vm.wr");
    Res->setCallingConv(CallingConv::Fast);
    Value *NextTag = B.CreateExtractValue(Res, {1}, "vm.tag.next");
    if (TagAccInOut)
      *TagAccInOut = NextTag;
    else
      CurTagVal = NextTag;
    return true;
  };
  auto OutlinedWriteShares = [&](Type *Ty, Value *Index, Value *ShareA,
                                 Value *ShareB, bool AllowInLoop = false) -> bool {
    if (InlineAllVRegAccess || !ReadCtxInitAnchor ||
        (!AllowInLoop && CurrentHandlerInLoop) || !IsMaskedPoolType(Ty))
      return false;
    IntegerType *MTy = MaskIntTy(Ty);
    unsigned W = MTy->getBitWidth();
    if (!(W == 8 || W == 16 || W == 32 || W == 64))
      return false;
    unsigned N = PoolIndex(Ty);
    unsigned Variant = M.getFunction(vmWriteHelperName(W, 0))
                           ? static_cast<unsigned>(nextRandom(ThreadSeed) % 3)
                           : 0u;
    bool CreatedNew = false;
    Function *WriteFn =
        getOrCreateVmWriteHelper(M, W, Variant, CanBarrier, HP, CreatedNew);
    if (CreatedNew)
      Out.CreatedVmHelpers.push_back(WriteFn);
    Value *PcMix = GetPcMix64();
    Value *SaltN = W > 32 ? RegSaltVal : RegSalt32;
    Value *WTKey =
        emitVmWriteTransportKey(B, W, Variant, Index, PcMix, SaltN, HP);
    Value *EncA = nullptr;
    Value *EncB = nullptr;
    if (Variant == 0) {
      Value *MulC = ConstantInt::get(MTy, HP.writeMul(0, W));
      EncA = B.CreateXor(ShareA, WTKey, "vm.wr.ea0");
      EncB = B.CreateAdd(ShareB, B.CreateMul(WTKey, MulC, "vm.wr.em0"),
                         "vm.wr.eb0");
    } else if (Variant == 1) {
      Function *FshlFn =
          Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {MTy});
      Value *RotC = ConstantInt::get(MTy, HP.writeRot(1, W));
      Value *AX = B.CreateXor(ShareA, WTKey, "vm.wr.ax1");
      EncA = B.CreateCall(FshlFn, {AX, AX, RotC}, "vm.wr.ea1");
      EncB = B.CreateSub(ShareB, WTKey, "vm.wr.eb1");
    } else {
      Value *MulC = ConstantInt::get(MTy, HP.writeMul(2, W));
      Value *AddC = ConstantInt::get(MTy, HP.writeAdd(2, W));
      EncA = B.CreateXor(ShareB, B.CreateMul(WTKey, MulC, "vm.wr.em2"),
                         "vm.wr.ea2");
      EncB = B.CreateSub(B.CreateXor(ShareA, WTKey, "vm.wr.ax2"), AddC,
                         "vm.wr.eb2");
    }
    CallInst *Res = B.CreateCall(
        WriteFn,
        {GetPoolCtx(N), Index, EncA, EncB, PcMix, CurStepVal, CurTagVal,
         B.getInt1(true)},
        "vm.wr");
    Res->setCallingConv(CallingConv::Fast);
    CurStepVal = B.CreateExtractValue(Res, {0}, "vm.rm.step.next");
    CurTagVal = B.CreateExtractValue(Res, {1}, "vm.tag.next");
    return true;
  };
  auto WriteRegCore = [&](Type *Ty, Value *Index, Value *Val, bool IsInit) {
    if (!IsMaskedPoolType(Ty)) {
      B.CreateStore(Val, Address(Ty, Index));
      return;
    }
    IntegerType *MTy = MaskIntTy(Ty);
    Value *Bits =
        IsMaskedFpType(Ty) ? B.CreateBitCast(Val, MTy, "vm.freg.bits") : Val;
    if (IsInit) {
      Value *InitMix = B.CreateXor(
          RegSaltVal, ConstantInt::get(I64, nextRandom(OpaqueSeed)),
          "vm.rm.init.b");
      Value *PreM = TruncOrSame(RegSaltShrVal, MTy, "vm.init.pm");
      Value *ShareA = B.CreateXor(Bits, PreM, "vm.init.sa");
      if (OutlinedInitShares(Ty, Index, ShareA, PreM, InitMix))
        return;
      if (NoncePoolMask[PoolIndex(Ty)] != 0)
        EmittedInlineInit = true;
    } else if (!CurrentHandlerInLoop) {
      Value *PreM = TruncOrSame(GetPcMix64(), MTy, "vm.reg.pm");
      Value *ShareA = B.CreateXor(Bits, PreM, "vm.reg.pre");
      if (OutlinedWriteShares(Ty, Index, ShareA, PreM))
        return;
    }
    AffWrite W = BeginWriteB(Ty, Index, IsInit);
    Value *V = B.CreateXor(Bits, W.BW, "vm.reg.enc");
    FinishWriteX(Ty, Index, V, W.BiasedBNT, W.CurStep, !IsInit, W.SlotKey,
                 W.AddM, nullptr, W.Rot);
  };
  auto WriteReg = [&](Type *Ty, Value *Index, Value *Val) -> bool {
    if (!IsMaskedPoolType(Ty)) {
      B.CreateStore(Val, Address(Ty, Index));
      return false;
    }
    IntegerType *MTy = MaskIntTy(Ty);
    Value *Bits =
        IsMaskedFpType(Ty) ? B.CreateBitCast(Val, MTy, "vm.freg.bits") : Val;
    Value *PreMask = TruncOrSame(GetPcMix64(), MTy, "vm.reg.pm");
    Value *Masked = B.CreateXor(Bits, PreMask, "vm.reg.pre");
    EmitBoolCommitJump(Ty, Index, Masked, PreMask);
    return true;
  };
  // Dual-share masked value:
  //   IsAdd == false (Boolean share):  x = A ^ B
  //   IsAdd == true  (Additive share): x = A + B (mod 2^W)
  struct MaskedVal {
    Value *A = nullptr;
    Value *B = nullptr;
    bool IsAdd = false;
  };
  auto InitDynMaskState = [&]() -> Value * {
    // Never XOR CurStepVal directly with RegSaltVal: on single-SuperDag
    // functions before FinishWriteX updates CurStepVal, CurStepVal equals
    // (RegSaltVal ^ InitStepXor64), so direct XOR cancels RegSaltVal and all
    // argument entropy completely.
    Value *Base = B.CreateXor(
        B.CreateMul(CurStepVal, RegStepMulVal, "vm.msk.sm"), RegSaltShrVal,
        "vm.msk.init");
    return (UseRegMask && DispatchPcKey)
               ? B.CreateAdd(Base, GetPcMix64(), "vm.msk.pc")
               : Base;
  };
  auto NextDynMask = [&](Value *&MaskState, Type *Ty) -> Value * {
    if (!MaskState)
      MaskState = InitDynMaskState();
    MaskState = B.CreateAdd(
        MaskState, ConstantInt::get(I64, nextRandom(OpaqueSeed) | UINT64_C(1)),
        "vm.msk.st");
    if (UseThreadedDispatch) {
      // Nonlinear xorshift step breaks constant additive differences between
      // consecutive masks inside a handler under VTIL/opt -O3 trace folding.
      MaskState = B.CreateXor(
          MaskState, B.CreateLShr(MaskState, ConstantInt::get(I64, 17), "vm.msk.sh"),
          "vm.msk.nl");
    }
    return TruncOrSame(MaskState, Ty, "vm.msk.r");
  };
  auto ToAdd = [&](MaskedVal MV, Value *&MaskState) -> MaskedVal {
    if (MV.IsAdd)
      return MV;
    auto *ITy = cast<IntegerType>(MV.A->getType());
    if (ITy->getBitWidth() == 1)
      return {MV.A, MV.B, true};
    // Non-Goubin B2A using (a ^ b) == (a | b) - (a & b):
    //   U = (a | b),  W = -(a & b)  =>  U + W == a ^ b (mod 2^W)
    // Eliminates the textbook `and; sub lsl #1` signature in handlers.
    Value *VF = B.CreateFreeze(MV.A, "vm.b2a.vf");
    Value *BF = B.CreateFreeze(MV.B, "vm.b2a.bf");
    Value *U = B.CreateOr(VF, BF, "vm.b2a.u");
    Value *W = B.CreateSub(ConstantInt::get(ITy, 0),
                           B.CreateAnd(VF, BF, "vm.b2a.and"), "vm.b2a.w");
    if (UseThreadedDispatch) {
      Value *R = NextDynMask(MaskState, ITy);
      U = B.CreateAdd(U, R, "vm.b2a.ur");
      W = B.CreateSub(W, R, "vm.b2a.wr");
    }
    return {U, W, true};
  };
  auto ToBoolWithMask = [&](MaskedVal MV, Value *MOut, bool Unroll = false,
                            bool BarrierMasked = false,
                            bool ForceInline = false) -> MaskedVal {
    if (!MV.IsAdd) {
      Value *Re = B.CreateXor(B.CreateXor(MV.A, MOut, "vm.msk.re1"), MV.B,
                              "vm.msk.re");
      return {Re, MOut, false};
    }
    auto *ITy = cast<IntegerType>(MV.A->getType());
    unsigned Bits = ITy->getBitWidth();
    if (!ForceInline && !InlineAllVRegAccess && !CurrentHandlerInLoop &&
        (Bits == 32 || Bits == 64)) {
      unsigned Variant = M.getFunction(vmA2BHelperName(Bits, 0))
                             ? static_cast<unsigned>(nextRandom(ThreadSeed) % 3)
                             : 0u;
      bool CreatedNew = false;
      Function *A2BFn =
          getOrCreateVmA2BHelper(M, Bits, Variant, CanBarrier, HP, CreatedNew);
      if (CreatedNew)
        Out.CreatedVmHelpers.push_back(A2BFn);
      Value *StepBase =
          CurStepVal ? CurStepVal
                     : ConstantInt::get(I64, nextRandom(ThreadSeed) | 1ULL);
      Value *SaltBase =
          RegSaltVal ? RegSaltVal
                     : ConstantInt::get(I64, nextRandom(ThreadSeed) | 1ULL);
      Value *K64 = B.CreateXor(
          B.CreateXor(StepBase,
                      B.CreateMul(SaltBase,
                                  ConstantInt::get(I64,
                                                   nextRandom(ThreadSeed) | 1ULL),
                                  "vm.a2b.ks0"),
                      "vm.a2b.ks1"),
          GetPcMix64(), "vm.a2b.k64");
      Value *TKey = TruncOrSame(K64, ITy, "vm.a2b.tk");
      Value *UIn = B.CreateAdd(
          MV.A,
          B.CreateMul(TKey, ConstantInt::get(ITy, HP.a2bMulA(Variant, Bits)),
                      "vm.a2b.ku"),
          "vm.a2b.uin");
      Value *WIn = B.CreateAdd(
          MV.B,
          B.CreateMul(TKey, ConstantInt::get(ITy, HP.a2bMulB(Variant, Bits)),
                      "vm.a2b.kw"),
          "vm.a2b.win");
      Value *MOutIn = B.CreateXor(
          MOut,
          B.CreateMul(TKey, ConstantInt::get(ITy, HP.a2bMulM(Variant, Bits)),
                      "vm.a2b.km"),
          "vm.a2b.min");
      CallInst *VOut =
          B.CreateCall(A2BFn, {UIn, WIn, MOutIn, TKey}, "vm.a2b.v");
      VOut->setCallingConv(CallingConv::Fast);
      return {VOut, MOut, false};
    }
    Value *UF = B.CreateFreeze(MV.A, "vm.a2b.uf");
    Value *WF = B.CreateFreeze(MV.B, "vm.a2b.wf");
    if (Bits == 1) {
      Value *V = B.CreateXor(B.CreateXor(UF, MOut, "vm.a2b.pm"), WF, "vm.a2b.v");
      return {V, MOut, false};
    }
    Value *P0 = B.CreateXor(UF, WF, "vm.a2b.p0");
    Value *G0 = B.CreateAnd(UF, WF, "vm.a2b.g0");
    Value *GFinal = nullptr;
    if (Unroll || CurrentHandlerInLoop || Bits <= 16) {
      Value *G = G0;
      Value *P = P0;
      for (unsigned Shift = 1; Shift < Bits; Shift <<= 1) {
        Value *SAmt = ConstantInt::get(ITy, Shift);
        Value *GS = B.CreateShl(G, SAmt, "vm.a2b.gs");
        G = B.CreateOr(G, B.CreateAnd(P, GS, "vm.a2b.pg"), "vm.a2b.gn");
        if (Shift * 2 < Bits) {
          Value *PS = B.CreateShl(P, SAmt, "vm.a2b.ps");
          P = B.CreateAnd(P, PS, "vm.a2b.pn");
        }
      }
      GFinal = G;
    } else {
      BasicBlock *PreBB = B.GetInsertBlock();
      BasicBlock *LoopBB = BasicBlock::Create(C, "vm.a2b.loop", &T);
      BasicBlock *ExitBB = BasicBlock::Create(C, "vm.a2b.exit", &T);
      B.CreateBr(LoopBB);
      B.SetInsertPoint(LoopBB);
      PHINode *GPhi = B.CreatePHI(ITy, 2, "vm.a2b.g");
      PHINode *PPhi = B.CreatePHI(ITy, 2, "vm.a2b.p");
      PHINode *SPhi = B.CreatePHI(I32, 2, "vm.a2b.s");
      GPhi->addIncoming(G0, PreBB);
      PPhi->addIncoming(P0, PreBB);
      SPhi->addIncoming(B.getInt32(1), PreBB);
      Value *SAmt = B.CreateZExtOrTrunc(SPhi, ITy, "vm.a2b.sa");
      Value *GS = B.CreateShl(GPhi, SAmt, "vm.a2b.gs");
      Value *GNext =
          B.CreateOr(GPhi, B.CreateAnd(PPhi, GS, "vm.a2b.pg"), "vm.a2b.gn");
      Value *PS = B.CreateShl(PPhi, SAmt, "vm.a2b.ps");
      Value *PNext = B.CreateAnd(PPhi, PS, "vm.a2b.pn");
      Value *SNext = B.CreateShl(SPhi, B.getInt32(1), "vm.a2b.sn");
      GPhi->addIncoming(GNext, LoopBB);
      PPhi->addIncoming(PNext, LoopBB);
      SPhi->addIncoming(SNext, LoopBB);
      Value *Done = B.CreateICmpUGE(SNext, B.getInt32(Bits), "vm.a2b.done");
      B.CreateCondBr(Done, ExitBB, LoopBB);
      B.SetInsertPoint(ExitBB);
      GFinal = GNext;
    }
    Value *Carry = B.CreateShl(GFinal, ConstantInt::get(ITy, 1), "vm.a2b.c");
    Value *P0Masked = B.CreateXor(P0, MOut, "vm.a2b.pm");
    if (BarrierMasked && CanBarrier && Bits >= 32)
      P0Masked = MaskBarrier(P0Masked, "vm.a2b.pmb");
    Value *VOut = B.CreateXor(P0Masked, Carry, "vm.a2b.v");
    return {VOut, MOut, false};
  };
  auto EnsureBool = [&](MaskedVal MV, Value *&MaskState,
                        bool Unroll = false) -> MaskedVal {
    if (!MV.IsAdd)
      return MV;
    return ToBoolWithMask(MV, NextDynMask(MaskState, MV.A->getType()), Unroll);
  };
  InlineAddCommitFn = [&](Type *Ty, Value *Index, Value *ShareU, Value *ShareW,
                          Value *UsePc, Value *OverridePc) {
    Value *Mix = MaskBarrier(
        TruncOrSame(B.CreateXor(GetPcMix64(), CurStepVal, "vm.cma.mx0"), Ty,
                    "vm.cma.mx"),
        "vm.cma.mxb");
    MaskedVal BoolOut =
        ToBoolWithMask({ShareU, ShareW, true}, Mix,
                       /*Unroll=*/CurrentHandlerInLoop,
                       /*BarrierMasked=*/true, /*ForceInline=*/true);
    EmitBoolCommitJump(Ty, Index, BoolOut.A, BoolOut.B, UsePc, OverridePc,
                       nullptr);
  };
  auto UnmaskShare = [&](MaskedVal MV) -> Value * {
    return MV.IsAdd ? B.CreateAdd(MV.A, MV.B, "vm.msk.unadd")
                    : B.CreateXor(MV.A, MV.B, "vm.msk.unxor");
  };
  auto CommitMaskedStore = [&](Type *Ty, Value *DstIdx, MaskedVal MV,
                               const char *FixName, Value *UsePc = nullptr,
                               Value *OverridePc = nullptr) {
    if (FixName && isa<Instruction>(MV.A))
      MV.A->setName(FixName);
    if (MV.IsAdd) {
      EmitAddCommitJump(Ty, DstIdx, MV.A, MV.B, UsePc, OverridePc);
    } else {
      EmitBoolCommitJump(Ty, DstIdx, MV.A, MV.B, UsePc, OverridePc);
    }
  };
  auto InlineMaskedStore = [&](Type *Ty, Value *DstIdx, MaskedVal MV) {
    if (!CurrentHandlerInLoop && ReadCtxInitAnchor && IsMaskedPoolType(Ty)) {
      IntegerType *MTy = MaskIntTy(Ty);
      unsigned W = MTy->getBitWidth();
      if (W == 8 || W == 16 || W == 32 || W == 64) {
        MaskedVal BoolV = MV;
        if (MV.IsAdd) {
          Value *MOut = TruncOrSame(GetPcMix64(), MTy, "vm.dag.pm");
          BoolV = ToBoolWithMask(MV, MOut, /*Unroll=*/false);
        }
        if (OutlinedWriteShares(Ty, DstIdx, BoolV.A, BoolV.B))
          return;
      }
    }
    AffWrite W = BeginWriteB(Ty, DstIdx, /*IsInit=*/false);
    Value *Enc = nullptr;
    if (MV.IsAdd) {
      MaskedVal Bv = ToBoolWithMask(MV, W.BW, /*Unroll=*/true);
      Enc = Bv.A;
    } else {
      Value *M1 =
          MaskBarrier(B.CreateXor(MV.A, W.BW, "vm.dag.m1"), "vm.dag.m1b");
      Enc = B.CreateXor(M1, MV.B, "vm.reg.enc");
    }
    FinishWriteX(Ty, DstIdx, Enc, W.BiasedBNT, W.CurStep, /*AdvanceStep=*/true,
                 W.SlotKey, W.AddM, nullptr, W.Rot);
  };
  unsigned VmDynEqSites = 0;
  constexpr unsigned MaxVmDynEqSitesPerFunc = 4;
  auto IsVmHomDynEqEligible = [&](const ICmpInst *Cmp) -> bool {
    if (P.IsHotForPointFunc || VmDynEqSites >= MaxVmDynEqSitesPerFunc)
      return false;
    auto HasNonlinearOrigin = [](const Value *Start) -> bool {
      SmallVector<std::pair<const Value *, unsigned>, 16> Work{{Start, 4}};
      while (!Work.empty()) {
        auto [V, D] = Work.pop_back_val();
        if (!V || D == 0)
          continue;
        const auto *I = dyn_cast<Instruction>(V);
        if (!I)
          continue;
        if (const auto *BO = dyn_cast<BinaryOperator>(I)) {
          switch (BO->getOpcode()) {
          case Instruction::Xor:
          case Instruction::Mul:
          case Instruction::UDiv:
          case Instruction::SDiv:
          case Instruction::URem:
          case Instruction::SRem:
            return true;
          case Instruction::Or:
            if (!isa<ConstantInt>(BO->getOperand(0)) &&
                !isa<ConstantInt>(BO->getOperand(1)))
              return true;
            break;
          default:
            break;
          }
          Work.push_back({BO->getOperand(0), D - 1});
          Work.push_back({BO->getOperand(1), D - 1});
          continue;
        }
        if (const auto *CI = dyn_cast<CallInst>(I)) {
          if (CI->isInlineAsm()) {
            if (CI->arg_size() == 1)
              Work.push_back({CI->getArgOperand(0), D - 1});
            continue;
          }
          Intrinsic::ID IID = CI->getIntrinsicID();
          if (IID != Intrinsic::not_intrinsic) {
            switch (IID) {
            case Intrinsic::fshl:
            case Intrinsic::fshr:
            case Intrinsic::bswap:
            case Intrinsic::bitreverse:
            case Intrinsic::ctpop:
              return true;
            default:
              continue;
            }
          }
          return true;
        }
        if (isa<CastInst>(I) || isa<FreezeInst>(I)) {
          Work.push_back({I->getOperand(0), D - 1});
          continue;
        }
        if (const auto *Sel = dyn_cast<SelectInst>(I)) {
          Work.push_back({Sel->getTrueValue(), D - 1});
          Work.push_back({Sel->getFalseValue(), D - 1});
        }
      }
      return false;
    };
    if (!HasNonlinearOrigin(Cmp->getOperand(0)) &&
        !HasNonlinearOrigin(Cmp->getOperand(1)))
      return false;
    for (const User *U : F.users()) {
      const auto *CB = dyn_cast<CallBase>(U);
      if (!CB || CB->getCalledOperand()->stripPointerCasts() != &F)
        continue;
      auto *Caller = const_cast<Function *>(CB->getFunction());
      if (!Caller || Caller->isDeclaration())
        continue;
      DominatorTree DT(*Caller);
      LoopInfo LI(DT);
      if (LI.getLoopFor(CB->getParent()) != nullptr)
        return false;
    }
    return true;
  };
  // Homomorphic 2-share 512-bit one-way dynamic equality for loop-free
  // 32/64-bit comparisons: derives per-invocation share-entangled bijection
  // keys BEFORE converting/packing masked halves, folds (XorK ^ ReMask) into
  // each half (including directly into Kogge-Stone A2B for additive shares so
  // unmasked 2-share pairs never materialize), completes LHS before RHS, and
  // verifies `g^((A'+B') mod 2^64) == g^((C'+D') mod 2^64) (mod N)` inside
  // `__lyra_pf_dyneq` without exposing 32-bit limbs or 2-adic valuations.
  auto EmitVmHomDynEq = [&](ICmpInst *Cmp, bool IsHalves, MaskedVal LLo,
                            MaskedVal LHi, MaskedVal RLo, MaskedVal RHi,
                            Value *LocalMask, uint64_t &SeedIn,
                            Value *TagDelta32) -> Value * {
    bool CreatedSpn = false;
    Function *CreatedDynEq = nullptr;
    Function *DynEqSpnFn = lyra::getOrCreatePointFunctionDynEqSpnHelper(
        M, Seed, CanBarrier, CreatedSpn, CreatedDynEq);
    if (!DynEqSpnFn)
      return nullptr;
    if (CreatedDynEq)
      Out.CreatedDynEqHelper = CreatedDynEq;
    if (CreatedSpn)
      Out.CreatedVmHelpers.push_back(DynEqSpnFn);
    SmallVector<uint64_t, 56> DynTable;
    if (!lyra::pfBuildDynEqParams(M.getFunction(lyra::kPfDynEqHelperName), SeedIn, DynTable))
      return nullptr;
    GlobalVariable *DynParamGV = lyra::pfCreateDynEqParamGlobal(
        M, P.Name + ".lyra.pf.vmdeq." + std::to_string(VmDynEqSites++),
        DynTable);
    Out.ExtraGlobals.push_back(DynParamGV);

    auto RandOdd64 = [&](uint64_t Fallback) -> uint64_t {
      uint64_t V = nextRandom(SeedIn) | UINT64_C(1);
      return V == 1 ? Fallback : V;
    };
    auto HashShareTo64 = [&](Value *Share) -> Value * {
      Value *Frz = B.CreateFreeze(Share, "vm.deq.hsf");
      Value *S64 = Frz->getType() == I64
                       ? Frz
                       : B.CreateZExt(Frz, I64, "vm.deq.hsz");
      Value *X = B.CreateXor(S64, ConstantInt::get(I64, nextRandom(SeedIn)),
                             "vm.deq.hsx");
      Value *Pr = B.CreateMul(X, ConstantInt::get(I64, RandOdd64(5)),
                              "vm.deq.hsm");
      return B.CreateXor(
          Pr, B.CreateLShr(Pr, ConstantInt::get(I64, 29), "vm.deq.hss"),
          "vm.deq.hso");
    };
    Value *PcMix64 = GetPcMix64();
    Value *TagCur64 = B.CreateXor(CurTagVal, PcMix64, "vm.deq.tag");
    Value *EntMix = B.CreateXor(
        B.CreateXor(TagCur64, HashShareTo64(LocalMask), "vm.deq.em0"),
        HashShareTo64(RegSaltVal), "vm.deq.emr");
    auto MixPair = [&](MaskedVal MV) {
      EntMix = B.CreateXor(EntMix, HashShareTo64(MV.A), "vm.deq.ema");
      EntMix = B.CreateXor(EntMix, HashShareTo64(MV.B), "vm.deq.emb");
    };
    MixPair(LLo);
    if (IsHalves)
      MixPair(LHi);
    MixPair(RLo);
    if (IsHalves)
      MixPair(RHi);
    Value *EntP = B.CreateMul(EntMix, ConstantInt::get(I64, RandOdd64(7)),
                              "vm.deq.ep");
    Value *DynEnt64 = B.CreateXor(
        EntP, B.CreateLShr(EntP, ConstantInt::get(I64, 23), "vm.deq.es"),
        "vm.deq.ent");
    auto Derive64 = [&](uint64_t Fallback) -> Value * {
      Value *Tm = B.CreateMul(
          DynEnt64, ConstantInt::get(I64, RandOdd64(Fallback)), "vm.deq.dm");
      return B.CreateXor(Tm, ConstantInt::get(I64, nextRandom(SeedIn)),
                         "vm.deq.dv");
    };
    Value *Sh32 = ConstantInt::get(I64, 32);
    auto Split32 = [&](Value *V64, const char *LoNm,
                       const char *HiNm) -> std::pair<Value *, Value *> {
      Value *Lo = B.CreateTrunc(V64, I32, LoNm);
      Value *Hi = B.CreateTrunc(B.CreateLShr(V64, Sh32, "vm.deq.hs"), I32, HiNm);
      return {Lo, Hi};
    };

    // Normalize both operands to masked 32-bit Boolean half pairs (LH, RH)
    // using shared `@__lyra_vm_a2b_{32,64}` when converting additive shares,
    // then delegate the 4-way cross-paired 2-round conjugated Q32/Q64 SPN +
    // `@__lyra_pf_dyneq` call to the shared module helper `@__lyra_pf_dyneq_spn`.
    auto ToBoolHalf = [&](MaskedVal MV, Value *FreshM)
        -> std::pair<Value *, Value *> {
      if (MV.IsAdd) {
        MaskedVal Conv = ToBoolWithMask(MV, FreshM, /*Unroll=*/false,
                                        /*BarrierMasked=*/true);
        return {MaskBarrier(B.CreateFreeze(Conv.A, "vm.deq.tba"), "vm.deq.tbab"),
                MaskBarrier(FreshM, "vm.deq.tbbb")};
      }
      return {B.CreateFreeze(MV.A, "vm.deq.bfa"),
              B.CreateFreeze(MV.B, "vm.deq.bfb")};
    };
    Value *LLoA = nullptr, *LLoB = nullptr, *LHiA = nullptr, *LHiB = nullptr;
    Value *RLoA = nullptr, *RLoB = nullptr, *RHiA = nullptr, *RHiB = nullptr;
    if (IsHalves) {
      auto [FLLo, FRLo] = Split32(Derive64(19), "vm.deq.fll", "vm.deq.frl");
      auto [FLHi, FRHi] = Split32(Derive64(23), "vm.deq.flh", "vm.deq.frh");
      std::tie(LLoA, LLoB) = ToBoolHalf(LLo, MaskBarrier(FLLo, "vm.deq.fllb"));
      std::tie(RLoA, RLoB) = ToBoolHalf(RLo, MaskBarrier(FRLo, "vm.deq.frlb"));
      std::tie(LHiA, LHiB) = ToBoolHalf(LHi, MaskBarrier(FLHi, "vm.deq.flhb"));
      std::tie(RHiA, RHiB) = ToBoolHalf(RHi, MaskBarrier(FRHi, "vm.deq.frhb"));
    } else if (cast<IntegerType>(LLo.A->getType())->getBitWidth() == 64) {
      Value *ReMaskL = MaskBarrier(Derive64(19), "vm.deq.rml");
      Value *ReMaskR = MaskBarrier(Derive64(23), "vm.deq.rmr");
      auto Norm64ToHalves = [&](MaskedVal MV, Value *ReM64)
          -> std::tuple<Value *, Value *, Value *, Value *> {
        Value *A64 = nullptr;
        Value *B64 = nullptr;
        if (MV.IsAdd) {
          MaskedVal Conv = ToBoolWithMask(MV, ReM64, /*Unroll=*/false,
                                          /*BarrierMasked=*/true);
          A64 = MaskBarrier(B.CreateFreeze(Conv.A, "vm.deq.n64a"), "vm.deq.n64ab");
          B64 = MaskBarrier(ReM64, "vm.deq.n64bb");
        } else {
          A64 = MaskBarrier(B.CreateXor(B.CreateFreeze(MV.A, "vm.deq.n64fa"),
                                        ReM64, "vm.deq.n64xa"),
                            "vm.deq.n64xab");
          B64 = MaskBarrier(B.CreateXor(B.CreateFreeze(MV.B, "vm.deq.n64fb"),
                                        ReM64, "vm.deq.n64xb"),
                            "vm.deq.n64xbb");
        }
        auto [ALo, AHi] = Split32(A64, "vm.deq.t64l", "vm.deq.t64h");
        auto [BLo, BHi] = Split32(B64, "vm.deq.s64l", "vm.deq.s64h");
        return {ALo, BLo, AHi, BHi};
      };
      std::tie(LLoA, LLoB, LHiA, LHiB) = Norm64ToHalves(LLo, ReMaskL);
      std::tie(RLoA, RLoB, RHiA, RHiB) = Norm64ToHalves(RLo, ReMaskR);
    } else {
      auto [FLLo, FRLo] = Split32(Derive64(19), "vm.deq.fll", "vm.deq.frl");
      std::tie(LLoA, LLoB) = ToBoolHalf(LLo, MaskBarrier(FLLo, "vm.deq.fllb"));
      std::tie(RLoA, RLoB) = ToBoolHalf(RLo, MaskBarrier(FRLo, "vm.deq.frlb"));
      Value *ZMaskL = MaskBarrier(B.CreateTrunc(Derive64(103), I32, "vm.deq.zml"),
                                  "vm.deq.zmlb");
      Value *ZMaskR = MaskBarrier(B.CreateTrunc(Derive64(107), I32, "vm.deq.zmr"),
                                  "vm.deq.zmrb");
      LHiA = ZMaskL;
      LHiB = ZMaskL;
      RHiA = ZMaskR;
      RHiB = ZMaskR;
    }

    Value *TDArg = TagDelta32 ? TagDelta32 : B.getInt32(0);
    CallInst *EqCall = B.CreateCall(
        DynEqSpnFn,
        {LLoA, LLoB, LHiA, LHiB, RLoA, RLoB, RHiA, RHiB, DynEnt64, TDArg,
         DynParamGV},
        "vm.deq.eq");
    EqCall->setCallingConv(DynEqSpnFn->getCallingConv());
    Value *EqBit = EqCall;
    return Cmp->getPredicate() == ICmpInst::ICMP_NE
               ? B.CreateXor(EqBit, B.getInt1(true), "vm.deq.ne")
               : EqBit;
  };
  // Zero-co-residency raw-slot affine-offset reader for Kind::ICmp / Super*:
  // reads encrypted (X, RawB, SlotKey) directly from Storage/NonceStorage and
  // folds an invocation-dynamic ExtraXor^ReMask into the rotated additive
  // domain via Kogge-Stone A2B before rotr so plain (x ^ XorM, XorM) never
  // materializes ahead of EmitVmHomDynEq.
  auto ReadAffToDyneqPair = [&](Type *Ty, Value *Index,
                                Value *ReMask) -> MaskedVal {
    unsigned N = PoolIndex(Ty);
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    bool Wide = W > 32;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *SIdx = StorageIndexFromIndex32(N, Index);
    Value *X = B.CreateLoad(Ty, Address(Ty, SIdx), "vm.value");
    Value *SlotKey = ComputeSlotKey(Wide, Index);
    Value *Key32 = TruncOrSame(SlotKey, I32, "vm.perm.k32");
    Value *RawB = B.CreateLoad(
        NTy, NonceAddressAt(N, NonceIndexFromKey32(N, Key32)), "vm.rm.rb");
    Value *Unmul = B.CreateMul(X, AffAInv(Ty), "vm.rm.unmul");
    Value *H = ComputeFeistelHash(X, Wide);
    Value *Unh = B.CreateXor(RawB, H, "vm.rm.bunh");
    Value *BNT = emitVmUnbiasBNT(B, Unh, SlotKey, Wide, HP, "vm.rm");
    auto [XorM, AddM] = DeriveSlotMasks(Ty, BNT, SlotKey);
    Value *Rot = emitVmRot(B, BNT, SlotKey, cast<IntegerType>(Ty), Wide,
                           HP, "vm.rm");
    Value *NegAddM = B.CreateSub(ConstantInt::get(Ty, 0), AddM, "vm.rm.nadd");
    Value *ReT = TruncOrSame(ReMask, Ty, "vm.rm.ret");
    Value *CombM = MaskBarrier(B.CreateXor(XorM, ReT, "vm.rm.cm"), "vm.rm.cmb");
    Function *FshlFn =
        Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {Ty});
    Function *FshrFn =
        Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshr, {Ty});
    Value *TargetRot =
        MaskBarrier(B.CreateCall(FshlFn, {CombM, CombM, Rot}, "vm.rm.trm"),
                    "vm.rm.trmb");
    MaskedVal RotOut =
        ToBoolWithMask({Unmul, NegAddM, true}, TargetRot,
                       /*Unroll=*/CurrentHandlerInLoop, /*BarrierMasked=*/true);
    Value *DecV = MaskBarrier(
        B.CreateCall(FshrFn, {RotOut.A, RotOut.A, Rot}, "vm.rm.rdec"),
        "vm.rm.rdecb");
    return {DecV, MaskBarrier(ReT, "vm.rm.retb"), false};
  };
  auto TryEmitVmRawSlotHomDynEq =
      [&](ICmpInst *Cmp, Value *Idx0, Value *Idx1, uint64_t &SeedIn,
          bool CheckIntegrity, bool CompactLoop) -> Value * {
    if (CompactLoop || !UseRegMask || !CanBarrier ||
        !IsVmHomDynEqEligible(Cmp))
      return nullptr;
    Type *OpTy = Cmp->getOperand(0)->getType();
    auto *ITy = dyn_cast<IntegerType>(OpTy);
    if (!ITy || !(ITy->getBitWidth() == 32 || ITy->getBitWidth() == 64))
      return nullptr;
    Value *LocalMask = InitDynMaskState();
    Value *M0 = MaskBarrier(NextDynMask(LocalMask, I64), "vm.deq.rsm0");
    Value *M1 = MaskBarrier(NextDynMask(LocalMask, I64), "vm.deq.rsm1");
    MaskedVal LHS = ReadAffToDyneqPair(OpTy, Idx0, M0);
    MaskedVal RHS = ReadAffToDyneqPair(OpTy, Idx1, M1);
    Value *TD32 = CheckIntegrity ? FoldDelta(EmitTagDelta(), I32) : nullptr;
    return EmitVmHomDynEq(Cmp, /*IsHalves=*/false, LHS, MaskedVal{}, RHS,
                          MaskedVal{}, LocalMask, SeedIn, TD32);
  };
  auto EmitMaskedValEqCmp = [&](ICmpInst *Cmp, MaskedVal LHS, MaskedVal RHS,
                                Value *&MaskState, uint64_t &SeedIn,
                                bool UseCubic, Value *TagDelta32 = nullptr,
                                bool CompactLoop = false) -> Value * {
    auto *ITy = cast<IntegerType>(LHS.A->getType());
    unsigned W = ITy->getBitWidth();
    if (!P.EnableOpaqueDispatch || !CanBarrier ||
        !(W == 8 || W == 16 || W == 32 || W == 64)) {
      Value *L = nullptr;
      Value *R = nullptr;
      if (LHS.IsAdd && RHS.IsAdd) {
        L = B.CreateSub(LHS.A, RHS.A, "vm.aff.cmpl");
        R = B.CreateSub(RHS.B, LHS.B, "vm.aff.cmpr");
      } else {
        MaskedVal X = EnsureBool(LHS, MaskState, CompactLoop);
        MaskedVal Y = EnsureBool(RHS, MaskState, CompactLoop);
        L = B.CreateXor(X.A, Y.A, "vm.aff.cmpl");
        R = B.CreateXor(X.B, Y.B, "vm.aff.cmpr");
      }
      return UseCubic ? emitCubicEqICmp(B, Cmp->getPredicate(), L, R, SeedIn,
                                        /*FreezeOperands=*/true)
                      : B.CreateICmp(Cmp->getPredicate(), L, R, "vm.aff.icmp");
    }
    (void)UseCubic;
    auto IsSmallConstEq = [](const ICmpInst *C) -> bool {
      for (unsigned O = 0; O != 2; ++O) {
        if (const auto *CI = dyn_cast<ConstantInt>(C->getOperand(O))) {
          uint64_t U = CI->getZExtValue();
          uint64_t Mask = widthMask64(CI->getBitWidth());
          uint64_t Neg = (0 - U) & Mask;
          if (U <= 255 || Neg <= 255)
            return true;
        }
      }
      return false;
    };
    if (CompactLoop && !TagDelta32 && (W <= 16 || IsSmallConstEq(Cmp))) {
      // Tier 24 lean in-loop dynamic-keyed cross-masked bijective equality for
      // narrow (i8/i16) and small-constant in-loop checks: avoids 60-op
      // Klimov-Shamir + Kogge-Stone A2B while preserving cross-masked shares,
      // TagCell/StepCell/PC entropy, odd bijective scaling, and barriers.
      uint64_t WMask = widthMask64(W);
      uint64_t ScaleC = (nextRandom(SeedIn) | UINT64_C(1)) & WMask;
      if (ScaleC == 1)
        ScaleC = 3 & WMask;
      Value *PcMix64 = GetPcMix64();
      Value *TagCur64 = B.CreateXor(CurTagVal, PcMix64, "vm.eq.tag");
      Value *Ent = TruncOrSame(B.CreateXor(CurStepVal, TagCur64, "vm.eq.e1"),
                               ITy, "vm.eq.ent0");
      Value *Scale = B.CreateOr(
          B.CreateMul(Ent, ConstantInt::get(ITy, ScaleC), "vm.eq.s0"),
          ConstantInt::get(ITy, 1), "vm.eq.s");
      Value *L = nullptr;
      Value *R = nullptr;
      if (!LHS.IsAdd && !RHS.IsAdd) {
        Value *LA = B.CreateFreeze(LHS.A, "vm.eq.laf");
        Value *LB = B.CreateFreeze(LHS.B, "vm.eq.lbf");
        Value *RA = B.CreateFreeze(RHS.A, "vm.eq.raf");
        Value *RB = B.CreateFreeze(RHS.B, "vm.eq.rbf");
        Value *PA = MaskBarrier(B.CreateXor(LA, Ent, "vm.eq.pa"), "vm.eq.pab");
        Value *QA = MaskBarrier(B.CreateXor(RA, Ent, "vm.eq.qa"), "vm.eq.qab");
        L = B.CreateXor(PA, RB, "vm.eq.l");
        R = B.CreateXor(QA, LB, "vm.eq.r");
      } else {
        MaskedVal LM = ToAdd(LHS, MaskState);
        MaskedVal RM = ToAdd(RHS, MaskState);
        Value *LU = B.CreateFreeze(LM.A, "vm.eq.laf");
        Value *LW = B.CreateFreeze(LM.B, "vm.eq.lbf");
        Value *RU = B.CreateFreeze(RM.A, "vm.eq.raf");
        Value *RW = B.CreateFreeze(RM.B, "vm.eq.rbf");
        Value *PA = MaskBarrier(B.CreateAdd(LU, Ent, "vm.eq.pa"), "vm.eq.pab");
        Value *QA = MaskBarrier(B.CreateAdd(RU, Ent, "vm.eq.qa"), "vm.eq.qab");
        L = B.CreateSub(PA, RW, "vm.eq.l");
        R = B.CreateSub(QA, LW, "vm.eq.r");
      }
      Value *Diff = MaskBarrier(
          B.CreateMul(B.CreateSub(L, R, "vm.eq.pq"), Scale, "vm.eq.df"),
          "vm.eq.dbar");
      return B.CreateICmp(Cmp->getPredicate(), Diff, ConstantInt::get(ITy, 0),
                          "vm.eq.bit");
    }
    // Tier 19 branchless multi-limb secret-rotated nonlinear dynamic equality:
    //   1) Normalize to Boolean shares and rotate all 4 shares by an invocation-
    //      dynamic odd bit count `rot` (for W >= 16), splicing low/high halves
    //      across limb boundaries.
    //   2) Split 64-bit into two 32-bit limbs (32-bit into two 16-bit limbs).
    //      Per limb, use non-Goubin `(a|b)+R` / `(a&b)+R` cross-swapped affine
    //      scaling `U = (A+D)*S + M`, `V = (C+B)*S + M` (odd S), then apply a
    //      seeded 2-round Klimov-Shamir + xorshift + odd-mul bijection Pi(·).
    //      Limb 1's (S1, M1) are entangled symmetrically with Limb 0's (P0+Q0).
    //   3) Branchless zero-reduction via opaque-barriered `((zext(D32)-1)>>63)`,
    //      eliminating `cmp`/`cset`/`sete` and textbook Goubin B2A beacons.
    Value *LocalMask = MaskState ? MaskState : InitDynMaskState();
    if (!CompactLoop && (W == 32 || W == 64) && UseRegMask && CanBarrier &&
        IsVmHomDynEqEligible(Cmp)) {
      if (Value *HomRes = EmitVmHomDynEq(Cmp, /*IsHalves=*/false, LHS,
                                         MaskedVal{}, RHS, MaskedVal{},
                                         LocalMask, SeedIn, TagDelta32)) {
        if (MaskState)
          MaskState = LocalMask;
        return HomRes;
      }
    }
    MaskedVal LM = LHS.IsAdd ? ToBoolWithMask(LHS, NextDynMask(LocalMask, ITy),
                                              CompactLoop)
                             : LHS;
    MaskedVal RM = RHS.IsAdd ? ToBoolWithMask(RHS, NextDynMask(LocalMask, ITy),
                                              CompactLoop)
                             : RHS;
    Value *LA = B.CreateFreeze(LM.A, "vm.eq.laf");
    Value *LB = B.CreateFreeze(LM.B, "vm.eq.lbf");
    Value *RA = B.CreateFreeze(RM.A, "vm.eq.raf");
    Value *RB = B.CreateFreeze(RM.B, "vm.eq.rbf");
    Value *PcMix64 = GetPcMix64();
    Value *TagCur64 = B.CreateXor(CurTagVal, PcMix64, "vm.eq.tag");
    Value *DynEnt64 = B.CreateMul(
        B.CreateXor(LocalMask, TagCur64, "vm.eq.e1"),
        ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)), "vm.eq.ent");
    DynEnt64 = B.CreateXor(
        DynEnt64, B.CreateLShr(DynEnt64, ConstantInt::get(I64, 23), "vm.eq.es"),
        "vm.eq.ent2");
    if (!CompactLoop && (W == 16 || W == 32 || W == 64)) {
      bool CreatedEq = false;
      Function *EqFn =
          getOrCreateVmEqHelper(M, W, CanBarrier, Seed, CreatedEq);
      if (CreatedEq)
        Out.CreatedVmHelpers.push_back(EqFn);
      if (MaskState)
        MaskState = LocalMask;
      Value *TDArg = TagDelta32 ? TagDelta32 : B.getInt32(0);
      CallInst *EqCall = B.CreateCall(
          EqFn, {LA, LB, RA, RB, DynEnt64, TDArg}, "vm.eq.bit");
      EqCall->setCallingConv(CallingConv::Fast);
      return Cmp->getPredicate() == ICmpInst::ICMP_NE
                 ? B.CreateXor(EqCall, B.getInt1(true), "vm.eq.ne")
                 : static_cast<Value *>(EqCall);
    }
    // 4-way cross-masked share scrambling before rotation/limb-splitting:
    //   PA = (LA ^ M1) ^ M2,  PB = (RB ^ M1) ^ M3
    //   QA = (RA ^ M1) ^ M2,  QB = (LB ^ M1) ^ M3
    // No pair among {PA, PB, QA, QB} XORs to lhs, rhs, or lhs^rhs (and PA != PB
    // even when lhs == 0), while (PA ^ PB) == (QA ^ QB) iff lhs == rhs.
    uint64_t WMask = widthMask64(W);
    Value *M1 = TruncOrSame(
        B.CreateMul(DynEnt64,
                    ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)),
                    "vm.eq.m1p"),
        ITy, "vm.eq.m1");
    Value *M2 = TruncOrSame(
        B.CreateXor(DynEnt64, ConstantInt::get(I64, nextRandom(SeedIn)),
                    "vm.eq.m2x"),
        ITy, "vm.eq.m2");
    Value *M3 = B.CreateMul(
        B.CreateXor(M1, ConstantInt::get(ITy, nextRandom(SeedIn) & WMask),
                    "vm.eq.m3x"),
        ConstantInt::get(ITy, (nextRandom(SeedIn) | UINT64_C(1)) & WMask),
        "vm.eq.m3");
    Value *PA = B.CreateXor(B.CreateXor(LA, M1, "vm.eq.pa0"), M2, "vm.eq.pa");
    Value *PB = B.CreateXor(B.CreateXor(RB, M1, "vm.eq.pb0"), M3, "vm.eq.pb");
    Value *QA = B.CreateXor(B.CreateXor(RA, M1, "vm.eq.qa0"), M2, "vm.eq.qa");
    Value *QB = B.CreateXor(B.CreateXor(LB, M1, "vm.eq.qb0"), M3, "vm.eq.qb");
    if (W >= 16) {
      // fshl reduces shift mod W implicitly for power-of-two W (16/32/64), so
      // `rt | 1` is always an odd rotation without emitting an `and #(W-1)` beacon.
      Value *Rot = B.CreateOr(TruncOrSame(DynEnt64, ITy, "vm.eq.rt"),
                              ConstantInt::get(ITy, 1), "vm.eq.rot");
      Function *FshlFn =
          Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {ITy});
      PA = B.CreateCall(FshlFn, {PA, PA, Rot}, "vm.eq.rla");
      PB = B.CreateCall(FshlFn, {PB, PB, Rot}, "vm.eq.rlb");
      QA = B.CreateCall(FshlFn, {QA, QA, Rot}, "vm.eq.rra");
      QB = B.CreateCall(FshlFn, {QB, QB, Rot}, "vm.eq.rrb");
    }
    LA = PA;
    LB = PB;
    RA = QA;
    RB = QB;
    auto EmitLimbDiff =
        [&](IntegerType *LimbTy, Value *La, Value *Lb, Value *Ra, Value *Rb,
            Value *Ent) -> std::pair<Value *, Value *> {
      unsigned LW = LimbTy->getBitWidth();
      uint64_t LMask = widthMask64(LW);
      auto RandOdd = [&](uint64_t Fallback) -> uint64_t {
        uint64_t V = (nextRandom(SeedIn) | UINT64_C(1)) & LMask;
        return V == 1 ? (Fallback & LMask) : V;
      };
      Value *RL = B.CreateAdd(
          B.CreateMul(Ent, ConstantInt::get(LimbTy, RandOdd(3)), "vm.eq.rl0"),
          ConstantInt::get(LimbTy, nextRandom(SeedIn) & LMask), "vm.eq.rl");
      Value *RR = B.CreateMul(
          B.CreateXor(Ent, ConstantInt::get(LimbTy, nextRandom(SeedIn) & LMask),
                      "vm.eq.rr0"),
          ConstantInt::get(LimbTy, RandOdd(5)), "vm.eq.rr");
      Value *S0 =
          B.CreateMul(Ent, ConstantInt::get(LimbTy, RandOdd(7)), "vm.eq.s0");
      Value *S1 = B.CreateXor(
          S0, B.CreateLShr(S0, ConstantInt::get(LimbTy, LW / 2 - 1), "vm.eq.s1"),
          "vm.eq.s2");
      Value *Scale = B.CreateOr(
          B.CreateMul(S1, ConstantInt::get(LimbTy, RandOdd(11)), "vm.eq.s3"),
          ConstantInt::get(LimbTy, 1), "vm.eq.s");
      Value *MaskM = B.CreateMul(
          B.CreateXor(Ent, ConstantInt::get(LimbTy, nextRandom(SeedIn) & LMask),
                      "vm.eq.m0"),
          ConstantInt::get(LimbTy, RandOdd(13)), "vm.eq.m");
      Value *AL = B.CreateAdd(B.CreateOr(La, Lb, "vm.eq.lo"), RL, "vm.eq.a");
      Value *BL = B.CreateAdd(B.CreateAnd(La, Lb, "vm.eq.la"), RL, "vm.eq.b");
      Value *CR = B.CreateAdd(B.CreateOr(Ra, Rb, "vm.eq.ro"), RR, "vm.eq.c");
      Value *DR = B.CreateAdd(B.CreateAnd(Ra, Rb, "vm.eq.ra"), RR, "vm.eq.d");
      Value *U = B.CreateAdd(
          B.CreateMul(B.CreateAdd(AL, DR, "vm.eq.ad"), Scale, "vm.eq.us"),
          MaskM, "vm.eq.u");
      Value *V = B.CreateAdd(
          B.CreateMul(B.CreateAdd(CR, BL, "vm.eq.cb"), Scale, "vm.eq.vs"),
          MaskM, "vm.eq.v");
      uint64_t C1O = RandOdd(3);
      uint64_t C1A = nextRandom(SeedIn) & LMask;
      uint64_t C1K = (nextRandom(SeedIn) | UINT64_C(5)) & LMask;
      uint64_t C2O = RandOdd(5);
      uint64_t C2A = nextRandom(SeedIn) & LMask;
      uint64_t C2K = (nextRandom(SeedIn) | UINT64_C(5)) & LMask;
      uint64_t C3O = RandOdd(7);
      unsigned Sh1 = LW / 2 - 1;
      unsigned Sh2 = LW / 3;
      auto EvalPi = [&](Value *Z) -> Value * {
        Value *T = B.CreateAdd(
            B.CreateMul(Z, ConstantInt::get(LimbTy, C1O), "vm.eq.p1m"),
            ConstantInt::get(LimbTy, C1A), "vm.eq.p1a");
        T = B.CreateAdd(
            T,
            B.CreateOr(B.CreateMul(T, T, "vm.eq.p1q"),
                       ConstantInt::get(LimbTy, C1K), "vm.eq.p1k"),
            "vm.eq.p1t");
        T = B.CreateXor(
            T, B.CreateLShr(T, ConstantInt::get(LimbTy, Sh1), "vm.eq.p1s"),
            "vm.eq.p1x");
        T = B.CreateAdd(
            B.CreateMul(T, ConstantInt::get(LimbTy, C2O), "vm.eq.p2m"),
            ConstantInt::get(LimbTy, C2A), "vm.eq.p2a");
        T = B.CreateAdd(
            T,
            B.CreateOr(B.CreateMul(T, T, "vm.eq.p2q"),
                       ConstantInt::get(LimbTy, C2K), "vm.eq.p2k"),
            "vm.eq.p2t");
        T = B.CreateXor(
            T, B.CreateLShr(T, ConstantInt::get(LimbTy, Sh2), "vm.eq.p2s"),
            "vm.eq.p2x");
        return B.CreateMul(T, ConstantInt::get(LimbTy, C3O), "vm.eq.p3");
      };
      Value *P = EvalPi(U);
      Value *Q = EvalPi(V);
      Value *Sym = B.CreateAdd(P, Q, "vm.eq.sym");
      Value *KOut = B.CreateOr(
          B.CreateMul(B.CreateXor(Sym, Ent, "vm.eq.ko0"),
                      ConstantInt::get(LimbTy, RandOdd(17)), "vm.eq.ko1"),
          ConstantInt::get(LimbTy, 1), "vm.eq.k");
      Value *Diff =
          B.CreateMul(B.CreateSub(P, Q, "vm.eq.pq"), KOut, "vm.eq.df");
      return {Diff, Sym};
    };
    Value *D32 = nullptr;
    if (CompactLoop && !TagDelta32) {
      // Tier 22 compact in-loop masked nonlinear equality: keeps 4-way
      // cross-masked shares, secret fshl rotation, non-Goubin affine scaling,
      // 1-stage Klimov-Shamir bijection, symmetric odd-factor blinding, and
      // barriered branchless zero-test without splitting into 2 limbs or a
      // second Klimov-Shamir round.
      auto RandOdd = [&](uint64_t Fallback) -> uint64_t {
        uint64_t V = (nextRandom(SeedIn) | UINT64_C(1)) & WMask;
        return V == 1 ? (Fallback & WMask) : V;
      };
      Value *Ent = TruncOrSame(DynEnt64, ITy, "vm.eq.ent0");
      Value *RL = B.CreateAdd(
          B.CreateMul(Ent, ConstantInt::get(ITy, RandOdd(3)), "vm.eq.rl0"),
          ConstantInt::get(ITy, nextRandom(SeedIn) & WMask), "vm.eq.rl");
      Value *RR = B.CreateMul(
          B.CreateXor(Ent, ConstantInt::get(ITy, nextRandom(SeedIn) & WMask),
                      "vm.eq.rr0"),
          ConstantInt::get(ITy, RandOdd(5)), "vm.eq.rr");
      Value *Scale = B.CreateOr(
          B.CreateMul(Ent, ConstantInt::get(ITy, RandOdd(7)), "vm.eq.s0"),
          ConstantInt::get(ITy, 1), "vm.eq.s");
      Value *MaskM = B.CreateMul(
          B.CreateXor(Ent, ConstantInt::get(ITy, nextRandom(SeedIn) & WMask),
                      "vm.eq.m0"),
          ConstantInt::get(ITy, RandOdd(13)), "vm.eq.m");
      Value *AL = B.CreateAdd(B.CreateOr(LA, LB, "vm.eq.lo"), RL, "vm.eq.a");
      Value *BL = B.CreateAdd(B.CreateAnd(LA, LB, "vm.eq.la"), RL, "vm.eq.b");
      Value *CR = B.CreateAdd(B.CreateOr(RA, RB, "vm.eq.ro"), RR, "vm.eq.c");
      Value *DR = B.CreateAdd(B.CreateAnd(RA, RB, "vm.eq.ra"), RR, "vm.eq.d");
      Value *U = B.CreateAdd(
          B.CreateMul(B.CreateAdd(AL, DR, "vm.eq.ad"), Scale, "vm.eq.us"),
          MaskM, "vm.eq.u");
      Value *V = B.CreateAdd(
          B.CreateMul(B.CreateAdd(CR, BL, "vm.eq.cb"), Scale, "vm.eq.vs"),
          MaskM, "vm.eq.v");
      uint64_t C1O = RandOdd(3);
      uint64_t C1A = nextRandom(SeedIn) & WMask;
      uint64_t C1K = (nextRandom(SeedIn) | UINT64_C(5)) & WMask;
      unsigned Sh1 = W / 2 - 1;
      auto EvalPi1 = [&](Value *Z) -> Value * {
        Value *T = B.CreateAdd(
            B.CreateMul(Z, ConstantInt::get(ITy, C1O), "vm.eq.p1m"),
            ConstantInt::get(ITy, C1A), "vm.eq.p1a");
        T = B.CreateAdd(
            T,
            B.CreateOr(B.CreateMul(T, T, "vm.eq.p1q"),
                       ConstantInt::get(ITy, C1K), "vm.eq.p1k"),
            "vm.eq.p1t");
        return B.CreateXor(
            T, B.CreateLShr(T, ConstantInt::get(ITy, Sh1), "vm.eq.p1s"),
            "vm.eq.p1x");
      };
      Value *P = EvalPi1(U);
      Value *Q = EvalPi1(V);
      Value *Sym = B.CreateAdd(P, Q, "vm.eq.sym");
      Value *KOut = B.CreateOr(
          B.CreateMul(B.CreateXor(Sym, Ent, "vm.eq.ko0"),
                      ConstantInt::get(ITy, RandOdd(17)), "vm.eq.ko1"),
          ConstantInt::get(ITy, 1), "vm.eq.k");
      Value *Diff =
          B.CreateMul(B.CreateSub(P, Q, "vm.eq.pq"), KOut, "vm.eq.df");
      if (W == 64) {
        Value *DLo = B.CreateTrunc(Diff, I32, "vm.eq.dlo");
        Value *DHi = B.CreateTrunc(
            B.CreateLShr(Diff, ConstantInt::get(I64, 32), "vm.eq.dhs"), I32,
            "vm.eq.dhi");
        D32 = B.CreateOr(DLo, DHi, "vm.eq.dor");
      } else if (W == 32) {
        D32 = Diff;
      } else {
        D32 = B.CreateZExt(Diff, I32, "vm.eq.dz");
      }
    } else if (W == 64 || W == 32) {
      unsigned HalfW = W / 2;
      IntegerType *HalfTy = IntegerType::get(C, HalfW);
      Value *ShiftC = ConstantInt::get(ITy, HalfW);
      Value *La0 = B.CreateTrunc(LA, HalfTy, "vm.eq.la0");
      Value *Lb0 = B.CreateTrunc(LB, HalfTy, "vm.eq.lb0");
      Value *Ra0 = B.CreateTrunc(RA, HalfTy, "vm.eq.ra0");
      Value *Rb0 = B.CreateTrunc(RB, HalfTy, "vm.eq.rb0");
      Value *La1 =
          B.CreateTrunc(B.CreateLShr(LA, ShiftC, "vm.eq.las"), HalfTy, "vm.eq.la1");
      Value *Lb1 =
          B.CreateTrunc(B.CreateLShr(LB, ShiftC, "vm.eq.lbs"), HalfTy, "vm.eq.lb1");
      Value *Ra1 =
          B.CreateTrunc(B.CreateLShr(RA, ShiftC, "vm.eq.ras"), HalfTy, "vm.eq.ra1");
      Value *Rb1 =
          B.CreateTrunc(B.CreateLShr(RB, ShiftC, "vm.eq.rbs"), HalfTy, "vm.eq.rb1");
      Value *Ent0 = TruncOrSame(DynEnt64, HalfTy, "vm.eq.ent0");
      auto [Diff0, Sym0] = EmitLimbDiff(HalfTy, La0, Lb0, Ra0, Rb0, Ent0);
      uint64_t HMask = widthMask64(HalfW);
      Value *Ent1 = B.CreateAdd(
          B.CreateXor(
              B.CreateMul(Sym0,
                          ConstantInt::get(
                              HalfTy, (nextRandom(SeedIn) | UINT64_C(1)) & HMask),
                          "vm.eq.e1m"),
              TruncOrSame(
                  B.CreateLShr(DynEnt64, ConstantInt::get(I64, HalfW), "vm.eq.eh"),
                  HalfTy, "vm.eq.e1h"),
              "vm.eq.e1x"),
          ConstantInt::get(HalfTy, nextRandom(SeedIn) & HMask), "vm.eq.ent1");
      auto [Diff1, Sym1] = EmitLimbDiff(HalfTy, La1, Lb1, Ra1, Rb1, Ent1);
      (void)Sym1;
      if (HalfW == 32) {
        D32 = B.CreateOr(Diff0, Diff1, "vm.eq.dor");
      } else {
        Value *D0Z = B.CreateZExt(Diff0, I32, "vm.eq.d0z");
        Value *D1Z = B.CreateShl(B.CreateZExt(Diff1, I32, "vm.eq.d1z"),
                                 B.getInt32(16), "vm.eq.d1s");
        D32 = B.CreateOr(D0Z, D1Z, "vm.eq.dor");
      }
    } else {
      Value *Ent0 = TruncOrSame(DynEnt64, ITy, "vm.eq.ent0");
      auto [Diff0, Sym0] = EmitLimbDiff(ITy, LA, LB, RA, RB, Ent0);
      (void)Sym0;
      D32 = B.CreateZExt(Diff0, I32, "vm.eq.dz");
    }
    if (MaskState)
      MaskState = LocalMask;
    if (TagDelta32)
      D32 = B.CreateOr(D32, TagDelta32, "vm.eq.td");
    FunctionType *Bar32Ty = FunctionType::get(I32, {I32}, false);
    InlineAsm *Bar32 =
        InlineAsm::get(Bar32Ty, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *D32Bar = B.CreateCall(Bar32Ty, Bar32, {D32}, "vm.eq.dbar");
    D32Bar->setDoesNotAccessMemory();
    D32Bar->setDoesNotThrow();
    D32Bar->addFnAttr(Attribute::WillReturn);
    Value *D64 = B.CreateZExt(D32Bar, I64, "vm.eq.d64");
    Value *Sub =
        B.CreateAdd(D64, ConstantInt::get(I64, ~UINT64_C(0)), "vm.eq.sub");
    FunctionType *Bar64Ty = FunctionType::get(I64, {I64}, false);
    InlineAsm *Bar64 =
        InlineAsm::get(Bar64Ty, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *SubBar = B.CreateCall(Bar64Ty, Bar64, {Sub}, "vm.eq.sbar");
    SubBar->setDoesNotAccessMemory();
    SubBar->setDoesNotThrow();
    SubBar->addFnAttr(Attribute::WillReturn);
    Value *EqBit = B.CreateTrunc(
        B.CreateLShr(SubBar, ConstantInt::get(I64, 63), "vm.eq.shr"),
        B.getInt1Ty(), "vm.eq.bit");
    return Cmp->getPredicate() == ICmpInst::ICMP_NE
               ? B.CreateXor(EqBit, B.getInt1(true), "vm.eq.ne")
               : EqBit;
  };
  // Tier 21 32-bit-halves 64-bit dynamic equality: compares two 64-bit values
  // kept strictly as 32-bit masked halves (Lo, Hi) using cross-limb fshl.i32
  // rotation so no 64-bit expected register or 2-share pair ever materializes.
  auto EmitMaskedValEqCmp64Halves =
      [&](ICmpInst *Cmp, MaskedVal LLo, MaskedVal LHi, MaskedVal RLo,
          MaskedVal RHi, Value *&MaskState, uint64_t &SeedIn,
          Value *TagDelta32 = nullptr, bool InLoop = false) -> Value * {
    Value *LocalMask = MaskState ? MaskState : InitDynMaskState();
    auto ToBool32Unrolled = [&](MaskedVal MV) -> MaskedVal {
      return MV.IsAdd ? ToBoolWithMask(MV, NextDynMask(LocalMask, I32),
                                       /*Unroll=*/true)
                      : MV;
    };
    if (!InLoop && UseRegMask && CanBarrier && IsVmHomDynEqEligible(Cmp)) {
      if (Value *HomRes = EmitVmHomDynEq(Cmp, /*IsHalves=*/true, LLo, LHi, RLo,
                                         RHi, LocalMask, SeedIn, TagDelta32)) {
        if (MaskState)
          MaskState = LocalMask;
        return HomRes;
      }
    }

    // Derive dynamic entropy & cross-masks BEFORE unrolling arithmetic shares
    // so each half is re-masked and barriered immediately as it is produced,
    // avoiding a live window where all 8 raw shares sit together in registers.
    Value *PcMix64 = GetPcMix64();
    Value *TagCur64 = B.CreateXor(CurTagVal, PcMix64, "vm.eq.tag");
    Value *DynEnt64 = B.CreateMul(
        B.CreateXor(LocalMask, TagCur64, "vm.eq.e1"),
        ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)), "vm.eq.ent");
    DynEnt64 = B.CreateXor(
        DynEnt64, B.CreateLShr(DynEnt64, ConstantInt::get(I64, 23), "vm.eq.es"),
        "vm.eq.ent2");

    auto Derive32Masks = [&](Value *Ent64, Value *&M1, Value *&M2, Value *&M3) {
      M1 = B.CreateTrunc(
          B.CreateMul(Ent64,
                      ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)),
                      "vm.eq.m1p"),
          I32, "vm.eq.m1");
      M2 = B.CreateTrunc(
          B.CreateXor(Ent64, ConstantInt::get(I64, nextRandom(SeedIn)),
                      "vm.eq.m2x"),
          I32, "vm.eq.m2");
      M3 = B.CreateMul(
          B.CreateXor(M1,
                      ConstantInt::get(I32, nextRandom(SeedIn) & 0xffffffffULL),
                      "vm.eq.m3x"),
          ConstantInt::get(I32, (nextRandom(SeedIn) | UINT64_C(1)) &
                                    0xffffffffULL),
          "vm.eq.m3");
    };
    Value *M1Lo = nullptr, *M2Lo = nullptr, *M3Lo = nullptr;
    Value *M1Hi = nullptr, *M2Hi = nullptr, *M3Hi = nullptr;
    Derive32Masks(DynEnt64, M1Lo, M2Lo, M3Lo);
    Value *EntHi64 = B.CreateXor(
        B.CreateMul(DynEnt64,
                    ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)),
                    "vm.eq.eh0"),
        B.CreateLShr(DynEnt64, ConstantInt::get(I64, 19), "vm.eq.eh1"),
        "vm.eq.eh");
    Derive32Masks(EntHi64, M1Hi, M2Hi, M3Hi);

    MaskedVal LL = ToBool32Unrolled(LLo);
    Value *LLoA = B.CreateFreeze(LL.A, "vm.eq.lalo");
    Value *LLoB = B.CreateFreeze(LL.B, "vm.eq.lblo");
    Value *PALo = MaskBarrier(
        B.CreateXor(B.CreateXor(LLoA, M1Lo, "vm.eq.pal0"), M2Lo, "vm.eq.palo"),
        "vm.eq.palb");
    Value *QBLo = MaskBarrier(
        B.CreateXor(B.CreateXor(LLoB, M1Lo, "vm.eq.qbl0"), M3Lo, "vm.eq.qblo"),
        "vm.eq.qblb");

    MaskedVal LH = ToBool32Unrolled(LHi);
    Value *LHiA = B.CreateFreeze(LH.A, "vm.eq.lahi");
    Value *LHiB = B.CreateFreeze(LH.B, "vm.eq.lbhi");
    Value *PAHi = MaskBarrier(
        B.CreateXor(B.CreateXor(LHiA, M1Hi, "vm.eq.pah0"), M2Hi, "vm.eq.pahi"),
        "vm.eq.pahb");
    Value *QBHi = MaskBarrier(
        B.CreateXor(B.CreateXor(LHiB, M1Hi, "vm.eq.qbh0"), M3Hi, "vm.eq.qbhi"),
        "vm.eq.qbhb");

    MaskedVal RL = ToBool32Unrolled(RLo);
    Value *RLoA = B.CreateFreeze(RL.A, "vm.eq.ralo");
    Value *RLoB = B.CreateFreeze(RL.B, "vm.eq.rblo");
    Value *PBLo = MaskBarrier(
        B.CreateXor(B.CreateXor(RLoB, M1Lo, "vm.eq.pbl0"), M3Lo, "vm.eq.pblo"),
        "vm.eq.pblb");
    Value *QALo = MaskBarrier(
        B.CreateXor(B.CreateXor(RLoA, M1Lo, "vm.eq.qal0"), M2Lo, "vm.eq.qalo"),
        "vm.eq.qalb");

    MaskedVal RH = ToBool32Unrolled(RHi);
    Value *RHiA = B.CreateFreeze(RH.A, "vm.eq.rahi");
    Value *RHiB = B.CreateFreeze(RH.B, "vm.eq.rbhi");
    Value *PBHi = MaskBarrier(
        B.CreateXor(B.CreateXor(RHiB, M1Hi, "vm.eq.pbh0"), M3Hi, "vm.eq.pbhi"),
        "vm.eq.pbhb");
    Value *QAHi = MaskBarrier(
        B.CreateXor(B.CreateXor(RHiA, M1Hi, "vm.eq.qah0"), M2Hi, "vm.eq.qahi"),
        "vm.eq.qahb");

    // Rotate each 32-bit half independently via single-operand fshl(x, x, r)
    // (lowers to ordinary roll/ror without x86-64 shldl or `and #0x1e` beacons
    // since fshl.i32 reduces r mod 32 implicitly, so `S | 1` is always odd)
    // followed by 3-round cross-half GF(2)-linear Feistel diffusion under
    // dynamic runtime rotations and independent L/R re-masking keys.
    auto DynRot32 = [&](Value *Src64, unsigned Shift, const char *Tag) {
      Value *S = Shift == 0
                     ? B.CreateTrunc(Src64, I32, "vm.eq.rt")
                     : B.CreateTrunc(
                           B.CreateLShr(Src64, ConstantInt::get(I64, Shift),
                                        "vm.eq.frs"),
                           I32, "vm.eq.frt");
      return B.CreateOr(S, ConstantInt::get(I32, 1), Tag);
    };
    Value *RotLo = DynRot32(DynEnt64, 0, "vm.eq.rot");
    Value *RotHi = DynRot32(EntHi64, 3, "vm.eq.roth");
    Function *Fshl32 =
        Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {I32});
    Value *La0 = B.CreateCall(Fshl32, {PALo, PALo, RotLo}, "vm.eq.rla0");
    Value *La1 = B.CreateCall(Fshl32, {PAHi, PAHi, RotHi}, "vm.eq.rla1");
    Value *Lb0 = B.CreateCall(Fshl32, {PBLo, PBLo, RotLo}, "vm.eq.rlb0");
    Value *Lb1 = B.CreateCall(Fshl32, {PBHi, PBHi, RotHi}, "vm.eq.rlb1");
    Value *Ra0 = B.CreateCall(Fshl32, {QALo, QALo, RotLo}, "vm.eq.rra0");
    Value *Ra1 = B.CreateCall(Fshl32, {QAHi, QAHi, RotHi}, "vm.eq.rra1");
    Value *Rb0 = B.CreateCall(Fshl32, {QBLo, QBLo, RotLo}, "vm.eq.rrb0");
    Value *Rb1 = B.CreateCall(Fshl32, {QBHi, QBHi, RotHi}, "vm.eq.rrb1");

    Value *FSh1 = DynRot32(DynEnt64, 7, "vm.eq.fs1");
    Value *FSh2 = DynRot32(DynEnt64, 15, "vm.eq.fs2");
    Value *FSh3 = DynRot32(EntHi64, 11, "vm.eq.fs3");
    auto DynMask32 = [&](Value *Src64) {
      Value *T = B.CreateTrunc(
          B.CreateMul(Src64,
                      ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)),
                      "vm.eq.fkm"),
          I32, "vm.eq.fkt");
      return B.CreateXor(
          T, ConstantInt::get(I32, nextRandom(SeedIn) & 0xffffffffULL),
          "vm.eq.fk");
    };
    Value *KL0 = DynMask32(DynEnt64);
    Value *KL1 = DynMask32(EntHi64);
    Value *KL2 = DynMask32(DynEnt64);
    Value *KL3 = DynMask32(EntHi64);
    Value *KR0 = DynMask32(EntHi64);
    Value *KR1 = DynMask32(DynEnt64);
    Value *KR2 = DynMask32(EntHi64);
    Value *KR3 = DynMask32(DynEnt64);
    auto FeistelMix = [&](Value *&H0, Value *&H1, Value *K0, Value *K1,
                          Value *K2, Value *K3) {
      H1 = MaskBarrier(
          B.CreateXor(
              H1,
              B.CreateXor(B.CreateCall(Fshl32, {H0, H0, FSh1}, "vm.eq.fm1"), K0,
                          "vm.eq.fx1"),
              "vm.eq.fh1"),
          "vm.eq.fb1");
      H0 = MaskBarrier(
          B.CreateXor(
              H0,
              B.CreateXor(B.CreateCall(Fshl32, {H1, H1, FSh2}, "vm.eq.fm2"), K1,
                          "vm.eq.fx2"),
              "vm.eq.fh2"),
          "vm.eq.fb2");
      H1 = MaskBarrier(
          B.CreateXor(
              H1,
              B.CreateXor(B.CreateCall(Fshl32, {H0, H0, FSh3}, "vm.eq.fm3"), K2,
                          "vm.eq.fx3"),
              "vm.eq.fh3"),
          "vm.eq.fb3");
      H0 = MaskBarrier(B.CreateXor(H0, K3, "vm.eq.fh4"), "vm.eq.fb4");
    };
    FeistelMix(La0, La1, KL0, KL1, KL2, KL3);
    FeistelMix(Lb0, Lb1, KL0, KL1, KL2, KL3);
    FeistelMix(Ra0, Ra1, KR0, KR1, KR2, KR3);
    FeistelMix(Rb0, Rb1, KR0, KR1, KR2, KR3);

    auto EmitLimbDiff32 = [&](Value *La, Value *Lb, Value *Ra, Value *Rb,
                              Value *Ent) -> std::pair<Value *, Value *> {
      uint64_t LMask = 0xffffffffULL;
      auto RandOdd = [&](uint64_t Fallback) -> uint64_t {
        uint64_t V = (nextRandom(SeedIn) | UINT64_C(1)) & LMask;
        return V == 1 ? (Fallback & LMask) : V;
      };
      Value *RLv = B.CreateAdd(
          B.CreateMul(Ent, ConstantInt::get(I32, RandOdd(3)), "vm.eq.rl0"),
          ConstantInt::get(I32, nextRandom(SeedIn) & LMask), "vm.eq.rl");
      Value *RRv = B.CreateMul(
          B.CreateXor(Ent, ConstantInt::get(I32, nextRandom(SeedIn) & LMask),
                      "vm.eq.rr0"),
          ConstantInt::get(I32, RandOdd(5)), "vm.eq.rr");
      Value *S0 =
          B.CreateMul(Ent, ConstantInt::get(I32, RandOdd(7)), "vm.eq.s0");
      Value *S1 = B.CreateXor(
          S0, B.CreateLShr(S0, ConstantInt::get(I32, 15), "vm.eq.s1"),
          "vm.eq.s2");
      Value *Scale = B.CreateOr(
          B.CreateMul(S1, ConstantInt::get(I32, RandOdd(11)), "vm.eq.s3"),
          ConstantInt::get(I32, 1), "vm.eq.s");
      Value *MaskM = B.CreateMul(
          B.CreateXor(Ent, ConstantInt::get(I32, nextRandom(SeedIn) & LMask),
                      "vm.eq.m0"),
          ConstantInt::get(I32, RandOdd(13)), "vm.eq.m");
      Value *AL = B.CreateAdd(B.CreateOr(La, Lb, "vm.eq.lo"), RLv, "vm.eq.a");
      Value *BL = B.CreateAdd(B.CreateAnd(La, Lb, "vm.eq.la"), RLv, "vm.eq.b");
      Value *CR = B.CreateAdd(B.CreateOr(Ra, Rb, "vm.eq.ro"), RRv, "vm.eq.c");
      Value *DR = B.CreateAdd(B.CreateAnd(Ra, Rb, "vm.eq.ra"), RRv, "vm.eq.d");
      Value *U = B.CreateAdd(
          B.CreateMul(B.CreateAdd(AL, DR, "vm.eq.ad"), Scale, "vm.eq.us"),
          MaskM, "vm.eq.u");
      Value *V = B.CreateAdd(
          B.CreateMul(B.CreateAdd(CR, BL, "vm.eq.cb"), Scale, "vm.eq.vs"),
          MaskM, "vm.eq.v");
      uint64_t C1O = RandOdd(3);
      uint64_t C1A = nextRandom(SeedIn) & LMask;
      uint64_t C1K = (nextRandom(SeedIn) | UINT64_C(5)) & LMask;
      uint64_t C2O = RandOdd(5);
      uint64_t C2A = nextRandom(SeedIn) & LMask;
      uint64_t C2K = (nextRandom(SeedIn) | UINT64_C(5)) & LMask;
      uint64_t C3O = RandOdd(7);
      auto EvalPi = [&](Value *Z) -> Value * {
        Value *T = B.CreateAdd(
            B.CreateMul(Z, ConstantInt::get(I32, C1O), "vm.eq.p1m"),
            ConstantInt::get(I32, C1A), "vm.eq.p1a");
        T = B.CreateAdd(
            T,
            B.CreateOr(B.CreateMul(T, T, "vm.eq.p1q"),
                       ConstantInt::get(I32, C1K), "vm.eq.p1k"),
            "vm.eq.p1t");
        T = B.CreateXor(
            T, B.CreateLShr(T, ConstantInt::get(I32, 15), "vm.eq.p1s"),
            "vm.eq.p1x");
        T = B.CreateAdd(
            B.CreateMul(T, ConstantInt::get(I32, C2O), "vm.eq.p2m"),
            ConstantInt::get(I32, C2A), "vm.eq.p2a");
        T = B.CreateAdd(
            T,
            B.CreateOr(B.CreateMul(T, T, "vm.eq.p2q"),
                       ConstantInt::get(I32, C2K), "vm.eq.p2k"),
            "vm.eq.p2t");
        T = B.CreateXor(
            T, B.CreateLShr(T, ConstantInt::get(I32, 10), "vm.eq.p2s"),
            "vm.eq.p2x");
        return B.CreateMul(T, ConstantInt::get(I32, C3O), "vm.eq.p3");
      };
      Value *P = EvalPi(U);
      Value *Q = EvalPi(V);
      Value *Sym = B.CreateAdd(P, Q, "vm.eq.sym");
      Value *KOut = B.CreateOr(
          B.CreateMul(B.CreateXor(Sym, Ent, "vm.eq.ko0"),
                      ConstantInt::get(I32, RandOdd(17)), "vm.eq.ko1"),
          ConstantInt::get(I32, 1), "vm.eq.k");
      Value *Diff =
          B.CreateMul(B.CreateSub(P, Q, "vm.eq.pq"), KOut, "vm.eq.df");
      return {Diff, Sym};
    };

    Value *Ent0 = B.CreateTrunc(DynEnt64, I32, "vm.eq.ent0");
    auto [Diff0, Sym0] = EmitLimbDiff32(La0, Lb0, Ra0, Rb0, Ent0);
    Value *Ent1 = B.CreateAdd(
        B.CreateXor(
            B.CreateMul(
                Sym0,
                ConstantInt::get(I32, (nextRandom(SeedIn) | UINT64_C(1)) &
                                          0xffffffffULL),
                "vm.eq.e1m"),
            B.CreateTrunc(
                B.CreateLShr(DynEnt64, ConstantInt::get(I64, 32), "vm.eq.ehs"),
                I32, "vm.eq.e1h"),
            "vm.eq.e1x"),
        ConstantInt::get(I32, nextRandom(SeedIn) & 0xffffffffULL),
        "vm.eq.ent1");
    auto [Diff1, Sym1] = EmitLimbDiff32(La1, Lb1, Ra1, Rb1, Ent1);
    (void)Sym1;
    Value *D32 = B.CreateOr(Diff0, Diff1, "vm.eq.dor");
    if (MaskState)
      MaskState = LocalMask;
    if (TagDelta32)
      D32 = B.CreateOr(D32, TagDelta32, "vm.eq.td");
    FunctionType *Bar32Ty = FunctionType::get(I32, {I32}, false);
    InlineAsm *Bar32 =
        InlineAsm::get(Bar32Ty, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *D32Bar = B.CreateCall(Bar32Ty, Bar32, {D32}, "vm.eq.dbar");
    D32Bar->setDoesNotAccessMemory();
    D32Bar->setDoesNotThrow();
    D32Bar->addFnAttr(Attribute::WillReturn);
    Value *D64 = B.CreateZExt(D32Bar, I64, "vm.eq.d64");
    Value *Sub =
        B.CreateAdd(D64, ConstantInt::get(I64, ~UINT64_C(0)), "vm.eq.sub");
    FunctionType *Bar64Ty = FunctionType::get(I64, {I64}, false);
    InlineAsm *Bar64 =
        InlineAsm::get(Bar64Ty, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *SubBar = B.CreateCall(Bar64Ty, Bar64, {Sub}, "vm.eq.sbar");
    SubBar->setDoesNotAccessMemory();
    SubBar->setDoesNotThrow();
    SubBar->addFnAttr(Attribute::WillReturn);
    Value *EqBit = B.CreateTrunc(
        B.CreateLShr(SubBar, ConstantInt::get(I64, 63), "vm.eq.shr"),
        B.getInt1Ty(), "vm.eq.bit");
    return Cmp->getPredicate() == ICmpInst::ICMP_NE
               ? B.CreateXor(EqBit, B.getInt1(true), "vm.eq.ne")
               : EqBit;
  };
  auto EmitMaskedAffEqCmp = [&](ICmpInst *Cmp, Value *X0, Value *B0, Value *X1,
                                Value *B1, uint64_t &SeedIn, bool UseCubic,
                                bool CheckIntegrity = false,
                                bool CompactLoop = false) -> Value * {
    Value *DummyState = nullptr;
    Value *TagDelta32 =
        (CheckIntegrity && UseRegMask) ? FoldDelta(EmitTagDelta(), I32) : nullptr;
    return EmitMaskedValEqCmp(Cmp, {X0, B0, false}, {X1, B1, false}, DummyState,
                              SeedIn, UseCubic, TagDelta32, CompactLoop);
  };
  auto HasFoldedConstICmp = [&](const Instruction *I, unsigned &VarOpIdx,
                                const ConstantInt *&CI) -> bool {
    if (!P.FoldConstICmp || !I)
      return false;
    for (unsigned O = 0; O != 2; ++O) {
      if (foldedConstICmpOperand(*I, O, P.FoldConstICmp)) {
        VarOpIdx = 1 - O;
        CI = cast<ConstantInt>(I->getOperand(O));
        return true;
      }
    }
    return false;
  };
  // Constant equality ICmp folding under `--vm-opaque-dispatch`:
  // - For non-trivial 32/64-bit constants (C > 255 and -C > 255) on supported
  //   64-bit targets, emits a 512-bit RSA trapdoor point-function check
  //   Mont(Pad(x)^65537 mod N) == T via shared helper `__lyra_pf_check`
  //   (two 256-bit primes p, q generated and immediately discarded at compile
  //   time; zero false positives by CRT; dual-share VarMV masked directly into
  //   L0 = zext(x) ^ P0 so plaintext x never materializes).
  // - For narrow/small constants or once the per-function trapdoor budget is
  //   reached, retains the 7-step Klimov-Shamir quadratic + xorshift bijection
  //   Pi(x) == Pi(C) directly over dual-share masked VarMV.
  constexpr unsigned MaxTrapdoorSitesPerFunc = 8;
  auto EmitFoldedConstICmp =
      [&](const ICmpInst *Cmp, MaskedVal VarMV, const ConstantInt *CI,
          uint64_t &DivSeedRef, bool CompactLoop = false,
          DarkProof *OutDark = nullptr) -> Value * {
    auto *ITy = cast<IntegerType>(CI->getType());
    unsigned W = ITy->getBitWidth();
    uint64_t Mask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
    if (CanBarrier &&
        lyra::pfEligibleConstant(W, CI->getZExtValue()) &&
        Out.TrapdoorSites < MaxTrapdoorSitesPerFunc) {
      bool CreatedPf = false;
      if (Function *PfFn =
              lyra::getOrCreatePointFunctionHelper(M, Seed, CreatedPf)) {
        if (CreatedPf)
          Out.CreatedPfHelper = PfFn;
        uint64_t P0 = 0;
        SmallVector<uint64_t, 48> Table;
        lyra::pfBuildParams(PfFn, CI->getZExtValue() & Mask, DivSeedRef, P0, Table);
        GlobalVariable *ParamGV = lyra::pfCreateParamGlobal(
            M, P.Name + ".lyra.pf." + std::to_string(Out.TrapdoorSites),
            Table);
        Out.ExtraGlobals.push_back(ParamGV);
        ++Out.TrapdoorSites;

        uint64_t P0Lo = P0 & Mask;
        uint64_t P0Hi = P0 & ~Mask;
        Value *P0LoVal = emitBlindedInt(B, ITy, P0Lo, KeySeed, "vm.pf.p0l.op",
                                        "vm.pf.p0l");
        Value *MaskedX = nullptr;
        if (VarMV.IsAdd) {
          MaskedVal BoolMV = ToBoolWithMask(VarMV, P0LoVal);
          MaskedX = BoolMV.A;
        } else {
          Value *AF = B.CreateFreeze(VarMV.A, "vm.pf.af");
          Value *BF = B.CreateFreeze(VarMV.B, "vm.pf.bf");
          MaskedX =
              B.CreateXor(B.CreateXor(AF, P0LoVal, "vm.pf.m1"), BF, "vm.pf.m2");
        }
        Value *L0 = nullptr;
        if (W == 64) {
          L0 = MaskedX;
        } else {
          Value *P0HiVal = emitBlindedInt(B, I64, P0Hi, KeySeed, "vm.pf.p0h.op",
                                          "vm.pf.p0h");
          L0 = B.CreateXor(B.CreateZExt(MaskedX, I64, "vm.pf.z"), P0HiVal,
                           "vm.pf.l0");
        }
        if (P.EnableKeyedBytecode && CanBarrier)
          ++P.BlindedVmConstants;
        if (UseThreadedDispatch && OutDark) {
          // Tier 71 dark-branch one-way preimage binding: compute Delta64
          // directly from L0 = (X & Mask) ^ P0 so flipping `Eq` or `CSEL`
          // without knowing C scrambles the Match PC into InvalidSlot + tag.
          uint64_t DarkSalt = nextRandom(ThreadSeed) | UINT64_C(1);
          uint64_t ExpectL0 = (CI->getZExtValue() & Mask) ^ P0;
          uint64_t ExpectKey = evalDarkBranchKey64(ExpectL0, DarkSalt);
          Value *ActualKey = emitDarkBranchKey64(B, L0, DarkSalt);
          Value *ExpectVal = emitBlindedInt(B, I64, ExpectKey, ThreadSeed,
                                            "vm.dk.exp.op", "vm.dk.exp");
          OutDark->Delta64 = MaskBarrier(
              B.CreateXor(ActualKey, ExpectVal, "vm.dk.d"), "vm.dk.db");
          OutDark->MatchIsTrue = (Cmp->getPredicate() == ICmpInst::ICMP_EQ);
        }
        CallInst *Eq = B.CreateCall(PfFn, {L0, ParamGV}, "vm.pf.eq");
        Eq->setCallingConv(PfFn->getCallingConv());
        return Cmp->getPredicate() == ICmpInst::ICMP_NE
                   ? B.CreateXor(Eq, B.getInt1(true), "vm.pf.ne")
                   : static_cast<Value *>(Eq);
      }
    }
    if ((CompactLoop || CI->isZero()) &&
        !lyra::pfEligibleConstant(W, CI->getZExtValue()) &&
        UseRegMask && CanBarrier) {
      // Tier 24 lean in-loop blinded small-constant check: keeps target
      // constant blinded behind emitBlindedInt, avoids 42-op Klimov-Shamir +
      // cubic perm + Kogge-Stone on loop `== 0` / small-int counters.
      uint64_t K1 = nextRandom(DivSeedRef) & Mask;
      if (K1 == 0)
        K1 = 0x5a & Mask;
      uint64_t ScaleC = (nextRandom(DivSeedRef) | UINT64_C(1)) & Mask;
      if (ScaleC == 1)
        ScaleC = 3 & Mask;
      Value *PcMix64 = GetPcMix64();
      Value *TagCur64 = B.CreateXor(CurTagVal, PcMix64, "vm.bij.tag");
      Value *Ent = TruncOrSame(B.CreateXor(CurStepVal, TagCur64, "vm.bij.e1"),
                               ITy, "vm.bij.ent");
      Value *Scale = B.CreateOr(
          B.CreateMul(Ent, ConstantInt::get(ITy, ScaleC), "vm.bij.s0"),
          ConstantInt::get(ITy, 1), "vm.bij.s");
      uint64_t CVal = CI->getZExtValue() & Mask;
      Value *PA = nullptr;
      Value *QA = nullptr;
      if (VarMV.IsAdd) {
        uint64_t TargetBits = (CVal + K1) & Mask;
        Value *TargetVal = emitBlindedInt(B, ITy, TargetBits, KeySeed,
                                          "vm.bij.tgt.op", "vm.bij.tgt");
        if (P.EnableKeyedBytecode && CanBarrier)
          ++P.BlindedVmConstants;
        Value *UF = B.CreateFreeze(VarMV.A, "vm.bij.af");
        Value *WF = B.CreateFreeze(VarMV.B, "vm.bij.bf");
        PA = MaskBarrier(
            B.CreateAdd(B.CreateAdd(UF, ConstantInt::get(ITy, K1), "vm.bij.a0"),
                        Ent, "vm.bij.pa"),
            "vm.bij.pab");
        QA = MaskBarrier(
            B.CreateAdd(B.CreateSub(TargetVal, WF, "vm.bij.q0"), Ent,
                        "vm.bij.qa"),
            "vm.bij.qab");
      } else {
        uint64_t TargetBits = (CVal ^ K1) & Mask;
        Value *TargetVal = emitBlindedInt(B, ITy, TargetBits, KeySeed,
                                          "vm.bij.tgt.op", "vm.bij.tgt");
        if (P.EnableKeyedBytecode && CanBarrier)
          ++P.BlindedVmConstants;
        Value *AF = B.CreateFreeze(VarMV.A, "vm.bij.af");
        Value *BF = B.CreateFreeze(VarMV.B, "vm.bij.bf");
        PA = MaskBarrier(
            B.CreateXor(B.CreateXor(AF, ConstantInt::get(ITy, K1), "vm.bij.a0"),
                        Ent, "vm.bij.pa"),
            "vm.bij.pab");
        QA = MaskBarrier(
            B.CreateXor(B.CreateXor(BF, TargetVal, "vm.bij.q0"), Ent,
                        "vm.bij.qa"),
            "vm.bij.qab");
      }
      Value *Diff = MaskBarrier(
          B.CreateMul(B.CreateSub(PA, QA, "vm.bij.pq"), Scale, "vm.bij.df"),
          "vm.bij.dbar");
      return B.CreateICmp(Cmp->getPredicate(), Diff, ConstantInt::get(ITy, 0),
                          "vm.bij.cmp");
    }
    uint64_t M1 = (nextRandom(DivSeedRef) | UINT64_C(1)) & Mask;
    uint64_t M2 = (nextRandom(DivSeedRef) | UINT64_C(1)) & Mask;
    uint64_t M3 = (nextRandom(DivSeedRef) | UINT64_C(1)) & Mask;
    if (M1 == 1)
      M1 = 3 & Mask;
    if (M2 == 1)
      M2 = 5 & Mask;
    if (M3 == 1)
      M3 = 7 & Mask;
    uint64_t K1 = nextRandom(DivSeedRef) & Mask;
    uint64_t K2 = nextRandom(DivSeedRef) & Mask;
    uint64_t K3 = nextRandom(DivSeedRef) & Mask;
    uint64_t C1 = (nextRandom(DivSeedRef) | UINT64_C(5)) & Mask;
    uint64_t C2 = (nextRandom(DivSeedRef) | UINT64_C(5)) & Mask;
    unsigned S1 = W / 2 - 1;
    unsigned S2 = W / 3;
    auto EvalBij = [&](uint64_t V) -> uint64_t {
      V = ((V * M1) + K1) & Mask;
      V = (V + (((V * V) | C1) & Mask)) & Mask;
      V ^= (V >> S1);
      V = ((V * M2) + K2) & Mask;
      V = (V + (((V * V) | C2) & Mask)) & Mask;
      V ^= (V >> S2);
      V = ((V * M3) + K3) & Mask;
      return V;
    };
    uint64_t TargetBits = EvalBij(CI->getZExtValue());
    Value *TargetVal = emitBlindedInt(B, ITy, TargetBits, KeySeed,
                                      "vm.bij.tgt.op", "vm.bij.tgt");
    if (P.EnableKeyedBytecode && CanBarrier)
      ++P.BlindedVmConstants;
    Value *M1Val =
        emitBlindedInt(B, ITy, M1, KeySeed, "vm.bij.m1.op", "vm.bij.m1v");
    Value *M2Val =
        emitBlindedInt(B, ITy, M2, KeySeed, "vm.bij.m2.op", "vm.bij.m2v");
    Value *M3Val =
        emitBlindedInt(B, ITy, M3, KeySeed, "vm.bij.m3.op", "vm.bij.m3v");
    Value *K1C = ConstantInt::get(ITy, K1);
    Value *Y = nullptr;
    if (VarMV.IsAdd) {
      Y = B.CreateAdd(B.CreateAdd(B.CreateMul(VarMV.A, M1Val, "vm.bij.um"),
                                  K1C, "vm.bij.uk"),
                      B.CreateMul(VarMV.B, M1Val, "vm.bij.mm"), "vm.bij.a1");
    } else {
      Value *VF = B.CreateFreeze(VarMV.A, "vm.bij.vf");
      Value *MF = B.CreateFreeze(VarMV.B, "vm.bij.mf");
      Value *Carry = B.CreateShl(B.CreateAnd(VF, MF, "vm.bij.and"),
                                 ConstantInt::get(ITy, 1), "vm.bij.c");
      Value *U = B.CreateSub(VF, Carry, "vm.bij.u");
      Y = B.CreateAdd(B.CreateAdd(B.CreateMul(U, M1Val, "vm.bij.um"), K1C,
                                  "vm.bij.uk"),
                      B.CreateMul(MF, M1Val, "vm.bij.mm"), "vm.bij.a1");
    }
    Value *YFrz1 = B.CreateFreeze(Y, "vm.bij.f1");
    Y = B.CreateAdd(
        YFrz1,
        B.CreateOr(B.CreateMul(YFrz1, YFrz1, "vm.bij.sq1"),
                   ConstantInt::get(ITy, C1), "vm.bij.ks1"),
        "vm.bij.t1");
    Y = B.CreateXor(Y, B.CreateLShr(Y, ConstantInt::get(ITy, S1), "vm.bij.s1"),
                    "vm.bij.x1");
    Y = B.CreateAdd(B.CreateMul(Y, M2Val, "vm.bij.m2"),
                    ConstantInt::get(ITy, K2), "vm.bij.a2");
    Value *YFrz2 = B.CreateFreeze(Y, "vm.bij.f2");
    Y = B.CreateAdd(
        YFrz2,
        B.CreateOr(B.CreateMul(YFrz2, YFrz2, "vm.bij.sq2"),
                   ConstantInt::get(ITy, C2), "vm.bij.ks2"),
        "vm.bij.t2");
    Y = B.CreateXor(Y, B.CreateLShr(Y, ConstantInt::get(ITy, S2), "vm.bij.s2"),
                    "vm.bij.x2");
    Y = B.CreateAdd(B.CreateMul(Y, M3Val, "vm.bij.m3"),
                    ConstantInt::get(ITy, K3), "vm.bij.a3");
    return P.EnableHandlerNonlinear
               ? emitCubicEqICmp(B, Cmp->getPredicate(), Y, TargetVal,
                                 DivSeedRef, /*FreezeOperands=*/true)
               : B.CreateICmp(Cmp->getPredicate(), Y, TargetVal, "vm.bij.cmp");
  };
  auto EmitMaskedAnd =
      [&](MaskedVal X, MaskedVal Y, Value *MOut, bool Diversify,
          uint64_t &DivSeedRef, const std::array<int64_t, 16> *Avoid,
          std::array<int64_t, 16> *OutCoeffs) -> MaskedVal {
    // Cross-share split Boolean AND:
    //   S_A = ((X.A & Y.A) ^ MOut) ^ (X.B & Y.B)
    //   S_B = ((X.A & Y.B) ^ MOut) ^ (X.B & Y.A)
    // S_A ^ S_B == (X.A ^ X.B) & (Y.A ^ Y.B) == X & Y, while neither share
    // contains a common factor (`X.A & (Y.A ^ Y.B)`), preventing VTIL +
    // `opt -O3` from factoring out constant `Y.A ^ Y.B == C`.
    Value *AA = B.CreateXor(MOut, B.CreateAnd(X.A, Y.A, "vm.mand.vv"),
                            "vm.mand.0");
    Value *BB = B.CreateAnd(X.B, Y.B, "vm.mand.mm");
    Value *SA = Diversify
                    ? emitDiversifiedBinary(B, Instruction::Xor, AA, BB,
                                            DivSeedRef, Avoid, OutCoeffs,
                                            P.EnableHandlerNonlinear,
                                            &P.NonlinearDiversifiedHandlers,
                                            /*FreezeOperands=*/true)
                    : B.CreateXor(AA, BB, "vm.mand.v");
    Value *AB = B.CreateXor(MOut, B.CreateAnd(X.A, Y.B, "vm.mand.vm"),
                            "vm.mand.1");
    Value *BA = B.CreateAnd(X.B, Y.A, "vm.mand.mv");
    Value *SB = B.CreateXor(AB, BA, "vm.mand.b");
    return {SA, SB, false};
  };
  // Tier 73 mid-execution data-indexed split-share re-masking: routes BOTH
  // Boolean shares (A, B) independently through the private 256-byte `.rodata`
  // tables `SplitA`/`SplitB` (`SplitA[x] ^ SplitB[x] == x`) without ever
  // recombining plaintext `A ^ B`:
  //   SA_i = SplitA[a_i] ^ SplitA[b_i],  SB_i = SplitB[a_i] ^ SplitB[b_i]
  //   => SA_i ^ SB_i == a_i ^ b_i == byte(A ^ B, i).
  auto ReMaskShareViaTables = [&](Value *ShareA, Value *ShareB, Value *MOut,
                                  unsigned MaxBytes)
      -> std::pair<Value *, Value *> {
    EnsureSplitTables();
    auto *ITy = cast<IntegerType>(ShareA->getType());
    unsigned W = ITy->getBitWidth();
    unsigned NB = std::min<unsigned>(W / 8, MaxBytes);
    Type *IdxTy = M.getDataLayout().getIndexType(PointerType::get(C, 0));
    Value *SA = ConstantInt::get(ITy, 0);
    Value *SB = ConstantInt::get(ITy, 0);
    for (unsigned Bi = 0; Bi != NB; ++Bi) {
      Value *AShr = Bi == 0 ? ShareA
                            : B.CreateLShr(ShareA, ConstantInt::get(ITy, Bi * 8),
                                           "vm.rtbl.ashr");
      Value *BShr = Bi == 0 ? ShareB
                            : B.CreateLShr(ShareB, ConstantInt::get(ITy, Bi * 8),
                                           "vm.rtbl.bshr");
      Value *ByteA = B.CreateTrunc(AShr, B.getInt8Ty(), "vm.rtbl.ba");
      Value *ByteB = B.CreateTrunc(BShr, B.getInt8Ty(), "vm.rtbl.bb");
      auto [AA, BA] = LookupSplitBytePair(ByteA, IdxTy);
      auto [AB, BB] = LookupSplitBytePair(ByteB, IdxTy);
      Value *XA = B.CreateZExt(B.CreateXor(AA, AB, "vm.rtbl.xa"), ITy, "vm.rtbl.xae");
      Value *XB = B.CreateZExt(B.CreateXor(BA, BB, "vm.rtbl.xb"), ITy, "vm.rtbl.xbe");
      if (Bi > 0) {
        XA = B.CreateShl(XA, ConstantInt::get(ITy, Bi * 8), "vm.rtbl.xas");
        XB = B.CreateShl(XB, ConstantInt::get(ITy, Bi * 8), "vm.rtbl.xbs");
      }
      SA = Bi == 0 ? XA : B.CreateOr(SA, XA, "vm.rtbl.sa");
      SB = Bi == 0 ? XB : B.CreateOr(SB, XB, "vm.rtbl.sb");
    }
    if (NB * 8 < W) {
      uint64_t LowMask = (UINT64_C(1) << (NB * 8)) - 1;
      uint64_t FullMask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
      Value *HiMaskV = ConstantInt::get(ITy, FullMask & ~LowMask);
      SA = B.CreateOr(B.CreateAnd(ShareA, HiMaskV, "vm.rtbl.ahi"), SA, "vm.rtbl.ca");
      SB = B.CreateOr(B.CreateAnd(ShareB, HiMaskV, "vm.rtbl.bhi"), SB, "vm.rtbl.cb");
    }
    Value *NewA = MaskBarrier(B.CreateXor(SA, MOut, "vm.rtbl.na"), "vm.rtbl.nab");
    Value *NewB = B.CreateXor(SB, MOut, "vm.rtbl.nb");
    return {NewA, NewB};
  };
  unsigned DualCheckBranchCount = 0;
  unsigned DualCheckSelectCount = 0;
  // Tier 78: Zero-plaintext split-share ordered integer comparison (ult/ule/
  // ugt/uge/slt/sle/sgt/sge) for i8..i64 under `--vm-threaded-dispatch`.
  // Reduces every predicate to `u < v` (signed via MSB flip on one share) and
  // computes the exact unsigned W-bit borrow-out bit purely on split shares:
  //   d = (u - v) mod 2^W (via additive split-share Sub + Kogge-Stone A2B),
  //   borrow = msb((~u & v) | ((~u ^ v) & d))
  // using EmitMaskedAnd + masked XOR/NOT so neither plaintext operand nor raw
  // threshold constants ever materialize in registers or traces.
  auto CanEmitMaskedOrdCmp = [&](const ICmpInst *Cmp) -> bool {
    if (!Cmp || !UseThreadedDispatch || !UseRegMask || !CanBarrier)
      return false;
    ICmpInst::Predicate Pred = Cmp->getPredicate();
    if (Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE)
      return false;
    auto *ITy = dyn_cast<IntegerType>(Cmp->getOperand(0)->getType());
    if (!ITy)
      return false;
    unsigned W = ITy->getBitWidth();
    return W >= 8 && W <= 64 && IsAffType(ITy);
  };
  auto EmitMaskedValOrdCmp = [&](ICmpInst::Predicate Pred, MaskedVal LHS,
                                 MaskedVal RHS, Value *&MaskState,
                                 uint64_t &DivSeedRef,
                                 bool CompactLoop = false) -> Value * {
    Type *OpTy = LHS.A->getType();
    unsigned W = cast<IntegerType>(OpTy)->getBitWidth();
    uint64_t SignBit = UINT64_C(1) << (W - 1);
    bool IsSigned = ICmpInst::isSigned(Pred);
    bool Invert = false;
    bool Swap = false;
    switch (Pred) {
    case ICmpInst::ICMP_ULT:
    case ICmpInst::ICMP_SLT:
      break;
    case ICmpInst::ICMP_UGT:
    case ICmpInst::ICMP_SGT:
      Swap = true;
      break;
    case ICmpInst::ICMP_UGE:
    case ICmpInst::ICMP_SGE:
      Invert = true;
      break;
    case ICmpInst::ICMP_ULE:
    case ICmpInst::ICMP_SLE:
      Swap = true;
      Invert = true;
      break;
    default:
      llvm_unreachable("expected ordered integer predicate");
    }
    MaskedVal UIn = Swap ? RHS : LHS;
    MaskedVal VIn = Swap ? LHS : RHS;
    MaskedVal UB = EnsureBool(UIn, MaskState, CompactLoop);
    MaskedVal VB = EnsureBool(VIn, MaskState, CompactLoop);
    if (IsSigned) {
      Value *SbV = ConstantInt::get(OpTy, SignBit);
      UB = {B.CreateXor(UB.A, SbV, "vm.mord.us"), UB.B, false};
      VB = {B.CreateXor(VB.A, SbV, "vm.mord.vs"), VB.B, false};
    }
    // Re-mask U and V into additive domain and compute d = u - v mod 2^W
    // directly in additive shares, then convert back to Boolean shares.
    MaskedVal UA = ToAdd(UB, MaskState);
    MaskedVal VA = ToAdd(VB, MaskState);
    Value *MR = NextDynMask(MaskState, OpTy);
    Value *DA = B.CreateAdd(B.CreateSub(UA.A, VA.A, "vm.mord.da0"), MR,
                            "vm.mord.da");
    Value *DB = B.CreateSub(B.CreateSub(UA.B, VA.B, "vm.mord.db0"), MR,
                            "vm.mord.db");
    MaskedVal DBool = EnsureBool({DA, DB, true}, MaskState, CompactLoop);
    // Split-share borrow bit:
    //   NuV = (~u) & v
    //   Eq  = (~u) ^ v
    //   EqD = Eq & d
    //   Brw = NuV ^ EqD   (since NuV & Eq == 0 bitwise, OR == XOR!)
    // Using XOR instead of OR eliminates a third EmitMaskedAnd completely.
    MaskedVal NotU{B.CreateNot(UB.A, "vm.mord.nu"), UB.B, false};
    MaskedVal NuV =
        EmitMaskedAnd(NotU, VB, NextDynMask(MaskState, OpTy),
                      /*Diversify=*/false, DivSeedRef, nullptr, nullptr);
    MaskedVal Eq{B.CreateXor(NotU.A, VB.A, "vm.mord.eqa"),
                 B.CreateXor(NotU.B, VB.B, "vm.mord.eqb"), false};
    MaskedVal EqD =
        EmitMaskedAnd(Eq, DBool, NextDynMask(MaskState, OpTy),
                      /*Diversify=*/false, DivSeedRef, nullptr, nullptr);
    // Extract MSB of (NuV ^ EqD) via masked shift right by (W - 1), then
    // collapse the two 1-bit Boolean shares directly to the i1 condition bit.
    Value *BrwA = B.CreateXor(NuV.A, EqD.A, "vm.mord.ba");
    Value *BrwB = B.CreateXor(NuV.B, EqD.B, "vm.mord.bb");
    Value *ShAmt = ConstantInt::get(OpTy, W - 1);
    Value *BitA = B.CreateTrunc(B.CreateLShr(BrwA, ShAmt, "vm.mord.sa"),
                                B.getInt1Ty(), "vm.mord.b1a");
    Value *BitB = B.CreateTrunc(B.CreateLShr(BrwB, ShAmt, "vm.mord.sb"),
                                B.getInt1Ty(), "vm.mord.b1b");
    Value *BrwBit = B.CreateXor(BitA, BitB, "vm.mord.bit");
    return Invert ? B.CreateXor(BrwBit, B.getInt1(true), "vm.mord.inv")
                  : BrwBit;
  };
  // Tier 79: Zero-plaintext split-share anti-concolic dual-check predicate
  // re-derivation. Takes MaskedVal shares directly and NEVER unmasks plaintext
  // operands or emits raw plaintext FoldCI immediates:
  // - For folded equality (`eq`/`ne`), transforms `(L.A, L.B)` in additive
  //   domain into `(L.A + SaltK) * Odd` vs `((C + SaltK) * Odd) - L.B * Odd`
  //   across MaskBarrier (`L.A + L.B == C` iff LHS == RHS mod 2^W).
  // - For general two-operand equality (`eq`/`ne`), transforms additive shares
  //   into `(L.A - R.B + SaltK) * Odd` vs `(R.A - L.B + SaltK) * Odd` across
  //   MaskBarrier (cross-paired shares: `L.A + L.B == R.A + R.B` iff
  //   `L.A - R.B == R.A - L.B`, so neither `L` nor `R` ever materializes!).
  // - For ordered comparisons (`ult`..`sge`, width 8..64), evaluates
  //   `swapped_pred(~L, ~R)` on complemented Boolean shares `(~L.A, L.B)` and
  //   `(~R.A, R.B)` through `EmitMaskedValOrdCmp` with a fresh dynamic mask
  //   state and seed, so the dual check stays 100% zero-plaintext and shares no
  //   intermediate SSA nodes with the primary borrow-MBA evaluation.
  auto EmitBlindedDualCheck =
      [&](const ICmpInst *Cmp, MaskedVal LhsMV, MaskedVal RhsMV,
          const ConstantInt *FoldCI, unsigned FoldVarIdx, Value *&MaskState,
          uint64_t &DivSeedRef, bool CompactLoop,
          const char *Tag) -> Value * {
    if (!Cmp || !CanBarrier || !LhsMV.A || !LhsMV.B)
      return nullptr;
    auto *ITy = dyn_cast<IntegerType>(Cmp->getOperand(0)->getType());
    if (!ITy)
      return nullptr;
    unsigned W = ITy->getBitWidth();
    uint64_t WMask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
    ICmpInst::Predicate Pred = Cmp->getPredicate();
    Value *LocalMS = MaskState ? MaskState : InitDynMaskState();
    if (FoldCI) {
      // Folded constants are always EQ / NE (see foldedConstICmpOperand).
      uint64_t SaltK = nextRandom(ThreadSeed) & WMask;
      uint64_t OddM = (nextRandom(ThreadSeed) | UINT64_C(1)) & WMask;
      if (OddM == 1)
        OddM = 3 & WMask;
      uint64_t CVal = FoldCI->getZExtValue() & WMask;
      uint64_t ExpImg = ((CVal + SaltK) * OddM) & WMask;
      MaskedVal LA = ToAdd(LhsMV, LocalMS);
      Value *SaltV = emitBlindedInt(B, ITy, SaltK, ThreadSeed, "vm.dchk.sk.op",
                                    "vm.dchk.sk");
      Value *OddV = ConstantInt::get(ITy, OddM);
      Value *LhsImg = MaskBarrier(
          B.CreateMul(B.CreateAdd(LA.A, SaltV, "vm.dchk.la"), OddV,
                      "vm.dchk.lm"),
          "vm.dchk.lb");
      Value *ExpV = emitBlindedInt(B, ITy, ExpImg, ThreadSeed, "vm.dchk.ex.op",
                                   "vm.dchk.ex");
      Value *RhsImg = MaskBarrier(
          B.CreateSub(ExpV, B.CreateMul(LA.B, OddV, "vm.dchk.bm"),
                      "vm.dchk.rs"),
          "vm.dchk.rb");
      return FoldVarIdx == 0 ? B.CreateICmp(Pred, LhsImg, RhsImg, Tag)
                             : B.CreateICmp(Pred, RhsImg, LhsImg, Tag);
    }
    if (!RhsMV.A || !RhsMV.B)
      return nullptr;
    if (Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE) {
      uint64_t SaltK = nextRandom(ThreadSeed) & WMask;
      uint64_t OddM = (nextRandom(ThreadSeed) | UINT64_C(1)) & WMask;
      if (OddM == 1)
        OddM = 3 & WMask;
      MaskedVal LA = ToAdd(LhsMV, LocalMS);
      MaskedVal RA = ToAdd(RhsMV, LocalMS);
      Value *SaltV = ConstantInt::get(ITy, SaltK);
      Value *OddV = ConstantInt::get(ITy, OddM);
      // Cross-paired shares: (L.A - R.B + SaltK)*Odd == (R.A - L.B + SaltK)*Odd
      // iff L.A + L.B == R.A + R.B (mod 2^W); neither L nor R materializes.
      Value *LI = MaskBarrier(
          B.CreateMul(
              B.CreateAdd(B.CreateSub(LA.A, RA.B, "vm.dchk.l0"), SaltV,
                          "vm.dchk.lx"),
              OddV, "vm.dchk.lm"),
          "vm.dchk.lb");
      Value *RI = MaskBarrier(
          B.CreateMul(
              B.CreateAdd(B.CreateSub(RA.A, LA.B, "vm.dchk.r0"), SaltV,
                          "vm.dchk.rx"),
              OddV, "vm.dchk.rm"),
          "vm.dchk.rb");
      return B.CreateICmp(Pred, LI, RI, Tag);
    }
    // Ordered predicates: `cmp(L, R) == swapped_pred(~L, ~R)` holds identically
    // for all signed and unsigned W-bit integers. For width 8..64 (supported by
    // EmitMaskedValOrdCmp), run the complemented Boolean shares through the
    // zero-plaintext split-share borrow-MBA with fresh barriered shares so
    // neither plaintext operand ever appears in registers.
    if (CanEmitMaskedOrdCmp(Cmp)) {
      MaskedVal LB = EnsureBool(LhsMV, LocalMS, CompactLoop);
      MaskedVal RB = EnsureBool(RhsMV, LocalMS, CompactLoop);
      Value *ML = NextDynMask(LocalMS, ITy);
      Value *MR = NextDynMask(LocalMS, ITy);
      MaskedVal NotL{
          MaskBarrier(B.CreateXor(B.CreateNot(LB.A, "vm.dchk.nla"), ML,
                                  "vm.dchk.nlx"),
                      "vm.dchk.nlb"),
          MaskBarrier(B.CreateXor(LB.B, ML, "vm.dchk.nly"), "vm.dchk.nlc"),
          false};
      MaskedVal NotR{
          MaskBarrier(B.CreateXor(B.CreateNot(RB.A, "vm.dchk.nra"), MR,
                                  "vm.dchk.nrx"),
                      "vm.dchk.nrb"),
          MaskBarrier(B.CreateXor(RB.B, MR, "vm.dchk.nry"), "vm.dchk.nrc"),
          false};
      uint64_t DualSeed = DivSeedRef ^ nextRandom(ThreadSeed);
      return EmitMaskedValOrdCmp(ICmpInst::getSwappedPredicate(Pred), NotL,
                                 NotR, LocalMS, DualSeed, CompactLoop);
    }
    // Fallback for narrow (i1..i7) ordered predicates: barriered complement.
    Value *NL =
        MaskBarrier(B.CreateNot(UnmaskShare(LhsMV), "vm.dchk.nl"), "vm.dchk.nlb");
    Value *NR =
        MaskBarrier(B.CreateNot(UnmaskShare(RhsMV), "vm.dchk.nr"), "vm.dchk.nrb");
    return B.CreateICmp(ICmpInst::getSwappedPredicate(Pred), NL, NR, Tag);
  };
  auto EmitMaskedInst =
      [&](Instruction *Inst, ArrayRef<MaskedVal> Ops, bool Diversify,
          bool CubicICmp, Value *&MaskState, uint64_t &DivSeedRef,
          const std::array<int64_t, 16> *Avoid,
          std::array<int64_t, 16> *OutCoeffs, bool CheckIntegrity = false,
          Value **SharedTagDelta32 = nullptr,
          bool CompactLoop = false, DarkProof *OutDark = nullptr,
          const DarkProof *CondDark = nullptr,
          const ICmpInst *CondCmpInst = nullptr,
          ArrayRef<MaskedVal> CondCmpArgs = {},
          Value **OutFlipCorrupt64 = nullptr) -> MaskedVal {
    Type *DstTy = Inst->getType();
    unsigned Opc = Inst->getOpcode();
    switch (Opc) {
    case Instruction::Xor: {
      // Under --vm-threaded-dispatch, evaluate 32/64-bit XOR across mixed
      // additive + Boolean masked shares via `x ^ y = (x + y) - 2*(x & y)`.
      // This prevents VTIL + LLVM `opt -O3` from reassociating linear XOR
      // masks `(x ^ m1) ^ (C ^ m2) ^ m1 ^ m2 -> x ^ C` and recovering secret
      // constants verbatim in lifted traces.
      if (UseThreadedDispatch && cast<IntegerType>(DstTy)->getBitWidth() >= 32) {
        MaskedVal XA = ToAdd(Ops[0], MaskState);
        MaskedVal YA = ToAdd(Ops[1], MaskState);
        Value *SumU = Diversify
                          ? emitDiversifiedBinary(
                                B, Instruction::Add, XA.A, YA.A, DivSeedRef,
                                Avoid, OutCoeffs, P.EnableHandlerNonlinear,
                                &P.NonlinearDiversifiedHandlers,
                                /*FreezeOperands=*/true)
                          : B.CreateAdd(XA.A, YA.A, "vm.mxa.su");
        Value *SumW = B.CreateAdd(XA.B, YA.B, "vm.mxa.sw");
        MaskedVal XB = EnsureBool(Ops[0], MaskState, CompactLoop);
        MaskedVal YB = EnsureBool(Ops[1], MaskState, CompactLoop);
        MaskedVal AndB = EmitMaskedAnd(
            XB, YB, NextDynMask(MaskState, DstTy), /*Diversify=*/false,
            DivSeedRef, Avoid, OutCoeffs);
        MaskedVal AndA = ToAdd(AndB, MaskState);
        Value *TwoAndU =
            B.CreateShl(AndA.A, ConstantInt::get(DstTy, 1), "vm.mxa.au");
        Value *TwoAndW =
            B.CreateShl(AndA.B, ConstantInt::get(DstTy, 1), "vm.mxa.aw");
        Value *R = NextDynMask(MaskState, DstTy);
        Value *OutU = B.CreateAdd(B.CreateSub(SumU, TwoAndU, "vm.mxa.u0"), R,
                                  "vm.mxa.u");
        Value *OutW = B.CreateSub(B.CreateSub(SumW, TwoAndW, "vm.mxa.w0"), R,
                                  "vm.mxa.w");
        return {OutU, OutW, true};
      }
      MaskedVal X = EnsureBool(Ops[0], MaskState, CompactLoop);
      MaskedVal Y = EnsureBool(Ops[1], MaskState, CompactLoop);
      Value *V = Diversify
                     ? emitDiversifiedBinary(B, Instruction::Xor, X.A, Y.A,
                                             DivSeedRef, Avoid, OutCoeffs,
                                             P.EnableHandlerNonlinear,
                                             &P.NonlinearDiversifiedHandlers,
                                             /*FreezeOperands=*/true)
                     : B.CreateXor(X.A, Y.A, "vm.mxor.v");
      Value *M = B.CreateXor(X.B, Y.B, "vm.mxor.m");
      return {V, M, false};
    }
    case Instruction::And: {
      MaskedVal X = EnsureBool(Ops[0], MaskState, CompactLoop);
      MaskedVal Y = EnsureBool(Ops[1], MaskState, CompactLoop);
      return EmitMaskedAnd(X, Y, NextDynMask(MaskState, DstTy), Diversify,
                           DivSeedRef, Avoid, OutCoeffs);
    }
    case Instruction::Or: {
      MaskedVal X = EnsureBool(Ops[0], MaskState, CompactLoop);
      MaskedVal Y = EnsureBool(Ops[1], MaskState, CompactLoop);
      if (LLVMGetIsDisjoint(wrap(Inst)) != 0) {
        Value *V = Diversify
                       ? emitDiversifiedBinary(B, Instruction::Xor, X.A, Y.A,
                                               DivSeedRef, Avoid, OutCoeffs,
                                               P.EnableHandlerNonlinear,
                                               &P.NonlinearDiversifiedHandlers,
                                               /*FreezeOperands=*/true)
                       : B.CreateXor(X.A, Y.A, "vm.mor.dv");
        return {V, B.CreateXor(X.B, Y.B, "vm.mor.dm"), false};
      }
      MaskedVal NX{B.CreateNot(X.A, "vm.mor.nx"), X.B, false};
      MaskedVal NY{B.CreateNot(Y.A, "vm.mor.ny"), Y.B, false};
      MaskedVal A = EmitMaskedAnd(NX, NY, NextDynMask(MaskState, DstTy),
                                  Diversify, DivSeedRef, Avoid, OutCoeffs);
      return {B.CreateNot(A.A, "vm.mor.v"), A.B, false};
    }
    case Instruction::Add: {
      MaskedVal X = ToAdd(Ops[0], MaskState);
      MaskedVal Y = ToAdd(Ops[1], MaskState);
      Value *U = Diversify
                     ? emitDiversifiedBinary(B, Instruction::Add, X.A, Y.A,
                                             DivSeedRef, Avoid, OutCoeffs,
                                             P.EnableHandlerNonlinear,
                                             &P.NonlinearDiversifiedHandlers,
                                             /*FreezeOperands=*/true)
                     : B.CreateAdd(X.A, Y.A, "vm.aff.add");
      Value *W = B.CreateAdd(X.B, Y.B, "vm.aff.add.b");
      return {U, W, true};
    }
    case Instruction::Sub: {
      MaskedVal X = ToAdd(Ops[0], MaskState);
      MaskedVal Y = ToAdd(Ops[1], MaskState);
      Value *U = Diversify
                     ? emitDiversifiedBinary(B, Instruction::Sub, X.A, Y.A,
                                             DivSeedRef, Avoid, OutCoeffs,
                                             P.EnableHandlerNonlinear,
                                             &P.NonlinearDiversifiedHandlers,
                                             /*FreezeOperands=*/true)
                     : B.CreateSub(X.A, Y.A, "vm.aff.sub");
      Value *W = B.CreateSub(X.B, Y.B, "vm.aff.sub.b");
      return {U, W, true};
    }
    case Instruction::Mul: {
      // Cross-share regrouping: U = (X.A*Y.A + X.B*Y.B) + R,
      // W = (X.A*Y.B + X.B*Y.A) - R. Zero extra multiplications, and neither
      // share contains a common factor (`X.A*(Y.A+Y.B)`), preventing VTIL +
      // `opt -O3` from factoring out `Y.A + Y.B == C` and exposing secret
      // multiplicative constants.
      MaskedVal X = ToAdd(Ops[0], MaskState);
      MaskedVal Y = ToAdd(Ops[1], MaskState);
      Value *R = NextDynMask(MaskState, DstTy);
      Value *U = B.CreateAdd(
          B.CreateAdd(B.CreateMul(X.A, Y.A, "vm.mmul.uu"),
                      B.CreateMul(X.B, Y.B, "vm.mmul.ww"), "vm.mmul.u1"),
          R, "vm.aff.mul.s");
      Value *W = B.CreateSub(
          B.CreateAdd(B.CreateMul(X.A, Y.B, "vm.mmul.uw"),
                      B.CreateMul(X.B, Y.A, "vm.mmul.wu"), "vm.mmul.w1"),
          R, "vm.mmul.w");
      return {U, W, true};
    }
    case Instruction::Shl: {
      unsigned W = cast<IntegerType>(DstTy)->getBitWidth();
      if (UseThreadedDispatch && Ops.size() > 1 &&
          (W == 8 || W == 16 || W == 32 || W == 64)) {
        // Tier 84: Zero-plaintext masked barrel shift for dynamic shift amount
        // `amt = AmtB.A ^ AmtB.B` (no unmasking of X or shift amount).
        MaskedVal AmtB = EnsureBool(Ops[1], MaskState, CompactLoop);
        Value *CurA = Ops[0].A;
        Value *CurB = Ops[0].B;
        unsigned Stages = (W == 8) ? 3 : (W == 16) ? 4 : (W == 32) ? 5 : 6;
        for (unsigned Bit = 0; Bit != Stages; ++Bit) {
          Value *ShBit = ConstantInt::get(DstTy, Bit);
          Value *BA = B.CreateTrunc(
              B.CreateLShr(AmtB.A, ShBit, "vm.bsh.ba"), B.getInt1Ty(),
              "vm.bsh.b1a");
          Value *BB = B.CreateTrunc(
              B.CreateLShr(AmtB.B, ShBit, "vm.bsh.bb"), B.getInt1Ty(),
              "vm.bsh.b1b");
          Value *SM = B.CreateXor(
              MaskBarrier(B.CreateSExt(BA, DstTy, "vm.bsh.sa"), "vm.bsh.bar"),
              B.CreateSExt(BB, DstTy, "vm.bsh.sb"), "vm.bsh.m");
          Value *StepC = ConstantInt::get(DstTy, UINT64_C(1) << Bit);
          Value *NextA = B.CreateShl(CurA, StepC, "vm.bsh.na");
          Value *NextB = B.CreateShl(CurB, StepC, "vm.bsh.nb");
          CurA = B.CreateXor(
              CurA,
              B.CreateAnd(SM, B.CreateXor(NextA, CurA, "vm.bsh.da"),
                          "vm.bsh.aa"),
              "vm.bsh.ra");
          CurB = B.CreateXor(
              CurB,
              B.CreateAnd(SM, B.CreateXor(NextB, CurB, "vm.bsh.db"),
                          "vm.bsh.ab"),
              "vm.bsh.rb");
        }
        return {CurA, CurB, Ops[0].IsAdd};
      }
      Value *Amt = Ops.size() > 1 ? UnmaskShare(Ops[1]) : Inst->getOperand(1);
      // (A + B) << s == (A << s) + (B << s) (mod 2^W), so Shl stays in the
      // additive domain without a Kogge-Stone A2B conversion.
      return {B.CreateShl(Ops[0].A, Amt, "vm.mshl.v"),
              B.CreateShl(Ops[0].B, Amt, "vm.mshl.m"), Ops[0].IsAdd};
    }
    case Instruction::LShr:
    case Instruction::AShr: {
      MaskedVal X = EnsureBool(Ops[0], MaskState, CompactLoop);
      unsigned W = cast<IntegerType>(DstTy)->getBitWidth();
      if (UseThreadedDispatch && Ops.size() > 1 &&
          (W == 8 || W == 16 || W == 32 || W == 64)) {
        // Tier 84: Zero-plaintext masked barrel right shift (logical or
        // arithmetic — both are exact linear operators over GF(2) on Boolean
        // shares `(CurA, CurB)`).
        MaskedVal AmtB = EnsureBool(Ops[1], MaskState, CompactLoop);
        Value *CurA = X.A;
        Value *CurB = X.B;
        unsigned Stages = (W == 8) ? 3 : (W == 16) ? 4 : (W == 32) ? 5 : 6;
        for (unsigned Bit = 0; Bit != Stages; ++Bit) {
          Value *ShBit = ConstantInt::get(DstTy, Bit);
          Value *BA = B.CreateTrunc(
              B.CreateLShr(AmtB.A, ShBit, "vm.brsh.ba"), B.getInt1Ty(),
              "vm.brsh.b1a");
          Value *BB = B.CreateTrunc(
              B.CreateLShr(AmtB.B, ShBit, "vm.brsh.bb"), B.getInt1Ty(),
              "vm.brsh.b1b");
          Value *SM = B.CreateXor(
              MaskBarrier(B.CreateSExt(BA, DstTy, "vm.brsh.sa"), "vm.brsh.bar"),
              B.CreateSExt(BB, DstTy, "vm.brsh.sb"), "vm.brsh.m");
          Value *StepC = ConstantInt::get(DstTy, UINT64_C(1) << Bit);
          Value *NextA =
              (Opc == Instruction::LShr)
                  ? B.CreateLShr(CurA, StepC, "vm.brsh.na")
                  : B.CreateAShr(CurA, StepC, "vm.brsh.na");
          Value *NextB =
              (Opc == Instruction::LShr)
                  ? B.CreateLShr(CurB, StepC, "vm.brsh.nb")
                  : B.CreateAShr(CurB, StepC, "vm.brsh.nb");
          CurA = B.CreateXor(
              CurA,
              B.CreateAnd(SM, B.CreateXor(NextA, CurA, "vm.brsh.da"),
                          "vm.brsh.aa"),
              "vm.brsh.ra");
          CurB = B.CreateXor(
              CurB,
              B.CreateAnd(SM, B.CreateXor(NextB, CurB, "vm.brsh.db"),
                          "vm.brsh.ab"),
              "vm.brsh.rb");
        }
        return {CurA, CurB, false};
      }
      Value *Amt = Ops.size() > 1 ? UnmaskShare(Ops[1]) : Inst->getOperand(1);
      if (Opc == Instruction::LShr)
        return {B.CreateLShr(X.A, Amt, "vm.mlshr.v"),
                B.CreateLShr(X.B, Amt, "vm.mlshr.m"), false};
      return {B.CreateAShr(X.A, Amt, "vm.mashr.v"),
              B.CreateAShr(X.B, Amt, "vm.mashr.m"), false};
    }
    case Instruction::Trunc: {
      Value *TA = B.CreateTrunc(Ops[0].A, DstTy, "vm.mtrunc.a");
      Value *TB = B.CreateTrunc(Ops[0].B, DstTy, "vm.mtrunc.b");
      if (UseThreadedDispatch && CanBarrier &&
          cast<IntegerType>(DstTy)->getBitWidth() >= 2) {
        // Tier 93: Re-mask across width truncation via a pure tied-register
        // barrier so GAMBA/mixed-width simplifiers cannot cancel masks across
        // width boundaries.
        Value *M = NextDynMask(MaskState, DstTy);
        Value *BarA = MaskBarrier(TA, "vm.mtrunc.bar");
        if (Ops[0].IsAdd)
          return {B.CreateAdd(BarA, M, "vm.mtrunc.ra"),
                  B.CreateSub(TB, M, "vm.mtrunc.rb"), true};
        return {B.CreateXor(BarA, M, "vm.mtrunc.ra"),
                B.CreateXor(TB, M, "vm.mtrunc.rb"), false};
      }
      return {TA, TB, Ops[0].IsAdd};
    }
    case Instruction::Freeze:
      return {B.CreateFreeze(Ops[0].A, "vm.mfrz.a"),
              B.CreateFreeze(Ops[0].B, "vm.mfrz.b"), Ops[0].IsAdd};
    case Instruction::ZExt: {
      MaskedVal X = EnsureBool(Ops[0], MaskState, CompactLoop);
      Value *ZA = B.CreateZExt(X.A, DstTy, "vm.mzext.v");
      Value *ZB = B.CreateZExt(X.B, DstTy, "vm.mzext.m");
      if (UseThreadedDispatch && CanBarrier) {
        // Tier 93: Mask all zero-extended upper bits [SrcW..DstW) with live
        // dynamic full-width mask `M` across MaskBarrier so upper bits never
        // leak plaintext zero patterns to GAMBA/bit-taint analyzers.
        Value *M = NextDynMask(MaskState, DstTy);
        return {B.CreateXor(MaskBarrier(ZA, "vm.mzext.bar"), M, "vm.mzext.ra"),
                B.CreateXor(ZB, M, "vm.mzext.rb"), false};
      }
      return {ZA, ZB, false};
    }
    case Instruction::SExt: {
      MaskedVal X = EnsureBool(Ops[0], MaskState, CompactLoop);
      Value *SA = B.CreateSExt(X.A, DstTy, "vm.msext.v");
      Value *SB = B.CreateSExt(X.B, DstTy, "vm.msext.m");
      if (UseThreadedDispatch && CanBarrier) {
        // Tier 93: Mask all sign-extended upper bits [SrcW..DstW) with live
        // dynamic full-width mask `M` across MaskBarrier.
        Value *M = NextDynMask(MaskState, DstTy);
        return {B.CreateXor(MaskBarrier(SA, "vm.msext.bar"), M, "vm.msext.ra"),
                B.CreateXor(SB, M, "vm.msext.rb"), false};
      }
      return {SA, SB, false};
    }
    case Instruction::ICmp: {
      auto *Cmp = cast<ICmpInst>(Inst);
      unsigned VarOpIdx = 0;
      const ConstantInt *FoldCI = nullptr;
      Value *Cond = nullptr;
      if (HasFoldedConstICmp(Cmp, VarOpIdx, FoldCI)) {
        Cond = EmitFoldedConstICmp(Cmp, Ops[0], FoldCI, DivSeedRef, CompactLoop,
                                   OutDark);
      } else {
        ICmpInst::Predicate Pred = Cmp->getPredicate();
        if ((Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE) &&
            Cmp->getOperand(0)->getType()->isIntegerTy()) {
          Value *TD32 = nullptr;
          if (CheckIntegrity && UseRegMask) {
            if (SharedTagDelta32 && *SharedTagDelta32) {
              TD32 = *SharedTagDelta32;
            } else {
              TD32 = FoldDelta(EmitTagDelta(), I32);
              if (SharedTagDelta32)
                *SharedTagDelta32 = TD32;
            }
          }
          Cond = EmitMaskedValEqCmp(Cmp, Ops[0], Ops[1], MaskState, DivSeedRef,
                                    CubicICmp, TD32, CompactLoop);
        } else if (CanEmitMaskedOrdCmp(Cmp)) {
          Cond = EmitMaskedValOrdCmp(Pred, Ops[0], Ops[1], MaskState,
                                     DivSeedRef, CompactLoop);
        } else {
          Cond = B.CreateICmp(Pred, UnmaskShare(Ops[0]), UnmaskShare(Ops[1]),
                              "vm.mcmp.p");
        }
      }
      Value *M1 = NextDynMask(MaskState, B.getInt1Ty());
      return {B.CreateXor(Cond, M1, "vm.mcmp.v"), M1, false};
    }
    case Instruction::Select: {
      if (UseThreadedDispatch && DstTy->isIntegerTy()) {
        // Tier 84: Zero-plaintext branchless split-share selection — derive the
        // full-width selection mask `SMask = MaskBarrier(sext(CA)) ^ sext(CB)`
        // directly from the 1-bit Boolean shares `(CA, CB)` without ever
        // forming plaintext `CondPlain = CA ^ CB` or emitting `select`/`CSEL`.
        unsigned SW = cast<IntegerType>(DstTy)->getBitWidth();
        Value *SMask = nullptr;
        if (SW == 1) {
          SMask = B.CreateXor(Ops[0].A, Ops[0].B, "vm.bsel.m1");
        } else {
          Value *SA = B.CreateSExt(Ops[0].A, DstTy, "vm.bsel.sa");
          Value *SB = B.CreateSExt(Ops[0].B, DstTy, "vm.bsel.sb");
          SMask =
              B.CreateXor(MaskBarrier(SA, "vm.bsel.sbar"), SB, "vm.bsel.m");
        }
        Value *MOut = NextDynMask(MaskState, DstTy);
        MaskedVal TV = ToBoolWithMask(Ops[1], MOut, CompactLoop);
        MaskedVal FV = ToBoolWithMask(Ops[2], MOut, CompactLoop);
        if (CondDark && CondDark->Delta64) {
          // Tier 71+84 dark-select one-way preimage encryption combined with
          // zero-plaintext branchless share selection (no CSEL).
          Value *DarkD = TruncOrSame(CondDark->Delta64, DstTy, "vm.dk.sel.d");
          if (CondDark->MatchIsTrue)
            TV.A = B.CreateXor(TV.A, DarkD, "vm.dk.sel.tv");
          else
            FV.A = B.CreateXor(FV.A, DarkD, "vm.dk.sel.fv");
          Value *SelA = B.CreateXor(
              FV.A,
              B.CreateAnd(SMask, B.CreateXor(TV.A, FV.A, "vm.dk.bsel.d"),
                          "vm.dk.bsel.a"),
              "vm.dk.bsel.r");
          ++Out.DarkBoundBranches;
          return {SelA, MOut, false};
        }
        Value *SelA = B.CreateXor(
            FV.A,
            B.CreateAnd(SMask, B.CreateXor(TV.A, FV.A, "vm.bsel.d"),
                        "vm.bsel.a"),
            "vm.bsel.r");
        if (CondCmpInst && !CondCmpArgs.empty() && OutFlipCorrupt64 &&
            DualCheckSelectCount < 6) {
          unsigned VarIdx = 0;
          const ConstantInt *FoldCI = nullptr;
          Value *CondCheck = nullptr;
          if (HasFoldedConstICmp(CondCmpInst, VarIdx, FoldCI)) {
            CondCheck = EmitBlindedDualCheck(
                CondCmpInst, CondCmpArgs[0], MaskedVal{}, FoldCI, VarIdx,
                MaskState, DivSeedRef, CompactLoop, "vm.csel.cmp");
          } else if (CondCmpArgs.size() >= 2) {
            CondCheck = EmitBlindedDualCheck(
                CondCmpInst, CondCmpArgs[0], CondCmpArgs[1], nullptr, 0,
                MaskState, DivSeedRef, CompactLoop, "vm.csel.cmp");
          }
          if (CondCheck) {
            // Compute mismatch `(CA ^ CB) ^ CondCheck` as
            // `(CA ^ CondCheck) ^ CB` so plaintext `CA ^ CB` is never formed.
            Value *Mis1 = B.CreateXor(
                B.CreateXor(Ops[0].A, CondCheck, "vm.csel.m0"), Ops[0].B,
                "vm.csel.mx");
            Value *Mis64 = B.CreateZExt(Mis1, I64, "vm.csel.mz");
            uint64_t FlipTag64 = nextRandom(ThreadSeed) | UINT64_C(1);
            Value *Pen64 = B.CreateMul(MaskBarrier(Mis64, "vm.csel.mb"),
                                       ConstantInt::get(I64, FlipTag64),
                                       "vm.csel.pen");
            *OutFlipCorrupt64 =
                *OutFlipCorrupt64
                    ? B.CreateXor(*OutFlipCorrupt64, Pen64, "vm.csel.acc")
                    : Pen64;
            if (UseRegMask && CurTagVal)
              CurTagVal = B.CreateXor(CurTagVal, Pen64, "vm.csel.tag");
            SelA = B.CreateXor(SelA, TruncOrSame(Pen64, DstTy, "vm.csel.sp"),
                               "vm.csel.sa");
            ++DualCheckSelectCount;
            ++Out.DarkBoundBranches;
          }
        }
        return {SelA, MOut, false};
      }
      Value *CondPlain = UnmaskShare(Ops[0]);
      if (Ops[1].IsAdd || Ops[2].IsAdd) {
        MaskedVal TV = Ops[1].IsAdd ? Ops[1] : ToAdd(Ops[1], MaskState);
        MaskedVal FV = Ops[2].IsAdd ? Ops[2] : ToAdd(Ops[2], MaskState);
        return {B.CreateSelect(CondPlain, TV.A, FV.A, "vm.aff.sel"),
                B.CreateSelect(CondPlain, TV.B, FV.B, "vm.aff.sel.b"), true};
      }
      Value *MOut = NextDynMask(MaskState, DstTy);
      MaskedVal TV = ToBoolWithMask(Ops[1], MOut, CompactLoop);
      MaskedVal FV = ToBoolWithMask(Ops[2], MOut, CompactLoop);
      return {B.CreateSelect(CondPlain, TV.A, FV.A, "vm.aff.sel"), MOut, false};
    }
    case Instruction::Call: {
      auto *Call = cast<CallInst>(Inst);
      if (lyraPureScalarBarrier(*Call)) {
        auto *Clone = cast<CallInst>(Call->clone());
        Clone->setDebugLoc(DebugLoc());
        Clone->dropDbgRecords();
        Clone->setArgOperand(0, Ops[0].A);
        Clone->setAttributes(callAttributes(*Call));
        if (Clone->getTailCallKind() == CallInst::TCK_Tail)
          Clone->setTailCallKind(CallInst::TCK_None);
        B.Insert(Clone);
        return {Clone, Ops[0].B, Ops[0].IsAdd};
      }
      Intrinsic::ID ID = scalarIntegerIntrinsic(*Call);
      if (ID == Intrinsic::fshl || ID == Intrinsic::fshr) {
        MaskedVal X = EnsureBool(Ops[0], MaskState, CompactLoop);
        MaskedVal Y = EnsureBool(Ops[1], MaskState, CompactLoop);
        Function *IntrFn = Intrinsic::getOrInsertDeclaration(&M, ID, {DstTy});
        unsigned W = cast<IntegerType>(DstTy)->getBitWidth();
        if (UseThreadedDispatch && Ops.size() > 2 &&
            (W == 8 || W == 16 || W == 32 || W == 64)) {
          // Tier 84: Zero-plaintext masked barrel funnel-shift / rotate for
          // dynamic shift amount `amt = AmtB.A ^ AmtB.B` (exact mod W).
          MaskedVal AmtB = EnsureBool(Ops[2], MaskState, CompactLoop);
          unsigned Stages = (W == 8) ? 3 : (W == 16) ? 4 : (W == 32) ? 5 : 6;
          bool IsRotate = Call->getArgOperand(0) == Call->getArgOperand(1);
          Value *HiA = X.A, *HiB = X.B;
          Value *LoA = Y.A, *LoB = Y.B;
          for (unsigned Bit = 0; Bit != Stages; ++Bit) {
            Value *ShBit = ConstantInt::get(DstTy, Bit);
            Value *BA = B.CreateTrunc(
                B.CreateLShr(AmtB.A, ShBit, "vm.bfsh.ba"), B.getInt1Ty(),
                "vm.bfsh.b1a");
            Value *BB = B.CreateTrunc(
                B.CreateLShr(AmtB.B, ShBit, "vm.bfsh.bb"), B.getInt1Ty(),
                "vm.bfsh.b1b");
            Value *SM = B.CreateXor(
                MaskBarrier(B.CreateSExt(BA, DstTy, "vm.bfsh.sa"),
                            "vm.bfsh.bar"),
                B.CreateSExt(BB, DstTy, "vm.bfsh.sb"), "vm.bfsh.m");
            Value *StepC = ConstantInt::get(DstTy, UINT64_C(1) << Bit);
            if (IsRotate) {
              Value *NA = B.CreateCall(IntrFn, {HiA, HiA, StepC}, "vm.bfsh.na");
              Value *NB = B.CreateCall(IntrFn, {HiB, HiB, StepC}, "vm.bfsh.nb");
              HiA = B.CreateXor(
                  HiA,
                  B.CreateAnd(SM, B.CreateXor(NA, HiA, "vm.bfsh.da"),
                              "vm.bfsh.aa"),
                  "vm.bfsh.ra");
              HiB = B.CreateXor(
                  HiB,
                  B.CreateAnd(SM, B.CreateXor(NB, HiB, "vm.bfsh.db"),
                              "vm.bfsh.ab"),
                  "vm.bfsh.rb");
            } else if (ID == Intrinsic::fshl) {
              Value *NHiA =
                  B.CreateCall(IntrFn, {HiA, LoA, StepC}, "vm.bfsh.nha");
              Value *NHiB =
                  B.CreateCall(IntrFn, {HiB, LoB, StepC}, "vm.bfsh.nhb");
              Value *NLoA = B.CreateShl(LoA, StepC, "vm.bfsh.nla");
              Value *NLoB = B.CreateShl(LoB, StepC, "vm.bfsh.nlb");
              HiA = B.CreateXor(
                  HiA,
                  B.CreateAnd(SM, B.CreateXor(NHiA, HiA, "vm.bfsh.dha"),
                              "vm.bfsh.aha"),
                  "vm.bfsh.rha");
              HiB = B.CreateXor(
                  HiB,
                  B.CreateAnd(SM, B.CreateXor(NHiB, HiB, "vm.bfsh.dhb"),
                              "vm.bfsh.ahb"),
                  "vm.bfsh.rhb");
              LoA = B.CreateXor(
                  LoA,
                  B.CreateAnd(SM, B.CreateXor(NLoA, LoA, "vm.bfsh.dla"),
                              "vm.bfsh.ala"),
                  "vm.bfsh.rla");
              LoB = B.CreateXor(
                  LoB,
                  B.CreateAnd(SM, B.CreateXor(NLoB, LoB, "vm.bfsh.dlb"),
                              "vm.bfsh.alb"),
                  "vm.bfsh.rlb");
            } else {
              Value *NLoA =
                  B.CreateCall(IntrFn, {HiA, LoA, StepC}, "vm.bfsh.nla");
              Value *NLoB =
                  B.CreateCall(IntrFn, {HiB, LoB, StepC}, "vm.bfsh.nlb");
              Value *NHiA = B.CreateLShr(HiA, StepC, "vm.bfsh.nha");
              Value *NHiB = B.CreateLShr(HiB, StepC, "vm.bfsh.nhb");
              LoA = B.CreateXor(
                  LoA,
                  B.CreateAnd(SM, B.CreateXor(NLoA, LoA, "vm.bfsh.dla"),
                              "vm.bfsh.ala"),
                  "vm.bfsh.rla");
              LoB = B.CreateXor(
                  LoB,
                  B.CreateAnd(SM, B.CreateXor(NLoB, LoB, "vm.bfsh.dlb"),
                              "vm.bfsh.alb"),
                  "vm.bfsh.rlb");
              HiA = B.CreateXor(
                  HiA,
                  B.CreateAnd(SM, B.CreateXor(NHiA, HiA, "vm.bfsh.dha"),
                              "vm.bfsh.aha"),
                  "vm.bfsh.rha");
              HiB = B.CreateXor(
                  HiB,
                  B.CreateAnd(SM, B.CreateXor(NHiB, HiB, "vm.bfsh.dhb"),
                              "vm.bfsh.ahb"),
                  "vm.bfsh.rhb");
            }
          }
          if (IsRotate || ID == Intrinsic::fshl)
            return {HiA, HiB, false};
          return {LoA, LoB, false};
        }
        Value *Amt =
            Ops.size() > 2 ? UnmaskShare(Ops[2]) : Call->getArgOperand(2);
        return {B.CreateCall(IntrFn, {X.A, Y.A, Amt}, "vm.mfsh.v"),
                B.CreateCall(IntrFn, {X.B, Y.B, Amt}, "vm.mfsh.m"), false};
      }
      if (ID == Intrinsic::bswap || ID == Intrinsic::bitreverse) {
        MaskedVal X = EnsureBool(Ops[0], MaskState, CompactLoop);
        Function *IntrFn = Intrinsic::getOrInsertDeclaration(&M, ID, {DstTy});
        return {B.CreateCall(IntrFn, {X.A}, "vm.mbit.v"),
                B.CreateCall(IntrFn, {X.B}, "vm.mbit.m"), false};
      }
      // Tier 79: Zero-plaintext masked evaluation of smin/smax/umin/umax/abs
      // for i8..i64 under --vm-threaded-dispatch via EmitMaskedValOrdCmp +
      // branchless split-share selection (never unmasking clamped/abs values).
      if (UseThreadedDispatch && DstTy->isIntegerTy() && IsAffType(DstTy) &&
          cast<IntegerType>(DstTy)->getBitWidth() >= 8 &&
          cast<IntegerType>(DstTy)->getBitWidth() <= 64) {
        if (ID == Intrinsic::smin || ID == Intrinsic::smax ||
            ID == Intrinsic::umin || ID == Intrinsic::umax) {
          ICmpInst::Predicate PPred =
              (ID == Intrinsic::smin)   ? ICmpInst::ICMP_SLT
              : (ID == Intrinsic::smax) ? ICmpInst::ICMP_SGT
              : (ID == Intrinsic::umin) ? ICmpInst::ICMP_ULT
                                        : ICmpInst::ICMP_UGT;
          Value *TakeX = EmitMaskedValOrdCmp(PPred, Ops[0], Ops[1], MaskState,
                                             DivSeedRef, CompactLoop);
          Value *SelMask = B.CreateSub(
              ConstantInt::get(DstTy, 0),
              B.CreateZExt(TakeX, DstTy, "vm.mmm.z"), "vm.mmm.m");
          Value *MOut = NextDynMask(MaskState, DstTy);
          MaskedVal XB = ToBoolWithMask(Ops[0], MOut, CompactLoop);
          MaskedVal YB = ToBoolWithMask(Ops[1], MOut, CompactLoop);
          Value *OutA = B.CreateXor(
              YB.A,
              B.CreateAnd(SelMask, B.CreateXor(XB.A, YB.A, "vm.mmm.d"),
                          "vm.mmm.a"),
              "vm.mmm.r");
          return {OutA, MOut, false};
        }
        if (ID == Intrinsic::abs) {
          // For x in i8..i64: if x <s 0, return -x (mod 2^W, which matches
          // both is_int_min_poison=false and true on all non-poison inputs).
          // Compute `NegX = 0 - x` purely in additive shares (`(-A, -B)`) and
          // select via the arithmetic sign-bit masks of Boolean shares
          // `MaskBarrier(ashr(XB.A, W-1)) ^ ashr(XB.B, W-1)` without unmasking.
          MaskedVal XB = EnsureBool(Ops[0], MaskState, CompactLoop);
          MaskedVal XA = ToAdd(XB, MaskState);
          MaskedVal NegX{B.CreateSub(ConstantInt::get(DstTy, 0), XA.A,
                                     "vm.mabs.na"),
                         B.CreateSub(ConstantInt::get(DstTy, 0), XA.B,
                                     "vm.mabs.nb"),
                         true};
          unsigned W = cast<IntegerType>(DstTy)->getBitWidth();
          Value *ShAmt = ConstantInt::get(DstTy, W - 1);
          Value *NegMask = B.CreateXor(
              MaskBarrier(B.CreateAShr(XB.A, ShAmt, "vm.mabs.sa"),
                          "vm.mabs.sbar"),
              B.CreateAShr(XB.B, ShAmt, "vm.mabs.sb"), "vm.mabs.m");
          Value *MOut = NextDynMask(MaskState, DstTy);
          MaskedVal PosB = ToBoolWithMask(XB, MOut, CompactLoop);
          MaskedVal NegB = ToBoolWithMask(NegX, MOut, CompactLoop);
          Value *OutA = B.CreateXor(
              PosB.A,
              B.CreateAnd(NegMask, B.CreateXor(NegB.A, PosB.A, "vm.mabs.d"),
                          "vm.mabs.a"),
              "vm.mabs.r");
          return {OutA, MOut, false};
        }
        if (ID == Intrinsic::uadd_sat || ID == Intrinsic::usub_sat) {
          // Tier 84: Zero-plaintext unsigned saturating add/sub in split shares.
          MaskedVal XA = ToAdd(Ops[0], MaskState);
          MaskedVal YA = ToAdd(Ops[1], MaskState);
          MaskedVal ResAdd =
              (ID == Intrinsic::uadd_sat)
                  ? MaskedVal{B.CreateAdd(XA.A, YA.A, "vm.msat.a"),
                              B.CreateAdd(XA.B, YA.B, "vm.msat.b"), true}
                  : MaskedVal{B.CreateSub(XA.A, YA.A, "vm.msat.a"),
                              B.CreateSub(XA.B, YA.B, "vm.msat.b"), true};
          Value *SatCond =
              (ID == Intrinsic::uadd_sat)
                  ? EmitMaskedValOrdCmp(ICmpInst::ICMP_ULT, ResAdd, Ops[0],
                                        MaskState, DivSeedRef, CompactLoop)
                  : EmitMaskedValOrdCmp(ICmpInst::ICMP_ULT, Ops[0], Ops[1],
                                        MaskState, DivSeedRef, CompactLoop);
          Value *SatMask = B.CreateSExt(SatCond, DstTy, "vm.msat.m");
          Value *MOut = NextDynMask(MaskState, DstTy);
          MaskedVal ResB = ToBoolWithMask(ResAdd, MOut, CompactLoop);
          Value *SatVal = (ID == Intrinsic::uadd_sat)
                              ? ConstantInt::getAllOnesValue(DstTy)
                              : ConstantInt::get(DstTy, 0);
          Value *SatA = B.CreateXor(SatVal, MOut, "vm.msat.sv");
          Value *OutA = B.CreateXor(
              ResB.A,
              B.CreateAnd(SatMask, B.CreateXor(SatA, ResB.A, "vm.msat.d"),
                          "vm.msat.aa"),
              "vm.msat.r");
          return {OutA, MOut, false};
        }
        if (ID == Intrinsic::sadd_sat || ID == Intrinsic::ssub_sat) {
          // Tier 84: Zero-plaintext signed saturating add/sub in split shares.
          // Signed overflow bit is MSB of `(X ^ S) & (Y ^ S)` for sadd_sat and
          // `(X ^ Y) & (X ^ D)` for ssub_sat; saturated limit is
          // `SMAX ^ ashr(X, W-1)` (`SMAX` when X >= 0, `SMIN` when X < 0).
          unsigned W = cast<IntegerType>(DstTy)->getBitWidth();
          MaskedVal XB = EnsureBool(Ops[0], MaskState, CompactLoop);
          MaskedVal YB = EnsureBool(Ops[1], MaskState, CompactLoop);
          MaskedVal XA = ToAdd(XB, MaskState);
          MaskedVal YA = ToAdd(YB, MaskState);
          MaskedVal ResAdd =
              (ID == Intrinsic::sadd_sat)
                  ? MaskedVal{B.CreateAdd(XA.A, YA.A, "vm.mssat.a"),
                              B.CreateAdd(XA.B, YA.B, "vm.mssat.b"), true}
                  : MaskedVal{B.CreateSub(XA.A, YA.A, "vm.mssat.a"),
                              B.CreateSub(XA.B, YA.B, "vm.mssat.b"), true};
          Value *MOut = NextDynMask(MaskState, DstTy);
          MaskedVal ResB = ToBoolWithMask(ResAdd, MOut, CompactLoop);
          MaskedVal T0{B.CreateXor(XB.A,
                                   (ID == Intrinsic::sadd_sat) ? ResB.A : YB.A,
                                   "vm.mssat.t0a"),
                       B.CreateXor(XB.B,
                                   (ID == Intrinsic::sadd_sat) ? ResB.B : YB.B,
                                   "vm.mssat.t0b"),
                       false};
          MaskedVal T1{B.CreateXor((ID == Intrinsic::sadd_sat) ? YB.A : XB.A,
                                   ResB.A, "vm.mssat.t1a"),
                       B.CreateXor((ID == Intrinsic::sadd_sat) ? YB.B : XB.B,
                                   ResB.B, "vm.mssat.t1b"),
                       false};
          MaskedVal Ov = EmitMaskedAnd(T0, T1, NextDynMask(MaskState, DstTy),
                                       false, DivSeedRef, nullptr, nullptr);
          Value *ShAmt = ConstantInt::get(DstTy, W - 1);
          Value *OvMask = B.CreateXor(
              MaskBarrier(B.CreateAShr(Ov.A, ShAmt, "vm.mssat.oa"),
                          "vm.mssat.obar"),
              B.CreateAShr(Ov.B, ShAmt, "vm.mssat.ob"), "vm.mssat.om");
          uint64_t SMaxBits = (UINT64_C(1) << (W - 1)) - 1;
          Value *XSignA = B.CreateAShr(XB.A, ShAmt, "vm.mssat.xsa");
          Value *XSignB = B.CreateAShr(XB.B, ShAmt, "vm.mssat.xsb");
          MaskedVal SatB = ToBoolWithMask(
              MaskedVal{B.CreateXor(ConstantInt::get(DstTy, SMaxBits), XSignA,
                                    "vm.mssat.sva"),
                        XSignB, false},
              MOut, CompactLoop);
          Value *OutA = B.CreateXor(
              ResB.A,
              B.CreateAnd(OvMask, B.CreateXor(SatB.A, ResB.A, "vm.mssat.d"),
                          "vm.mssat.aa"),
              "vm.mssat.r");
          return {OutA, MOut, false};
        }
      }
      if (UseThreadedDispatch && ID == Intrinsic::ctpop &&
          DstTy->isIntegerTy() && IsAffType(DstTy)) {
        // Tier 84: Zero-plaintext popcount via exact Boolean-share identity:
        // `ctpop(A ^ B) == ctpop(A) + ctpop(B) - 2 * ctpop(A & B) (mod 2^W)`
        // for every width W in 2..64 (and identity for W == 1).
        unsigned W = cast<IntegerType>(DstTy)->getBitWidth();
        if (W == 1)
          return Ops[0];
        MaskedVal XB = EnsureBool(Ops[0], MaskState, CompactLoop);
        Value *A = MaskBarrier(XB.A, "vm.mctp.ba");
        Function *CtFn =
            Intrinsic::getOrInsertDeclaration(&M, Intrinsic::ctpop, {DstTy});
        Value *PA = B.CreateCall(CtFn, {A}, "vm.mctp.a");
        Value *PB = B.CreateCall(CtFn, {XB.B}, "vm.mctp.b");
        Value *PAB = B.CreateCall(
            CtFn, {B.CreateAnd(A, XB.B, "vm.mctp.ab")}, "vm.mctp.pab");
        Value *Pop = B.CreateSub(
            B.CreateAdd(PA, PB, "vm.mctp.s"),
            B.CreateShl(PAB, ConstantInt::get(DstTy, 1), "vm.mctp.2"),
            "vm.mctp.r");
        Value *MOut = NextDynMask(MaskState, DstTy);
        return {B.CreateXor(Pop, MOut, "vm.mctp.v"), MOut, false};
      }
      break;
    }
    default:
      break;
    }
    Instruction *Clone = Inst->clone();
    Clone->setDebugLoc(DebugLoc());
    Clone->dropDbgRecords();
    unsigned RefPos = 0;
    for (unsigned O = 0; O != Clone->getNumOperands(); ++O)
      if (!fixedOperand(*Inst, O) &&
          !foldedConstICmpOperand(*Inst, O, P.FoldConstICmp))
        Clone->setOperand(O, UnmaskShare(Ops[RefPos++]));
    if (auto *Call = dyn_cast<CallInst>(Clone)) {
      Call->setAttributes(callAttributes(cast<CallInst>(*Inst)));
      if (Call->getTailCallKind() == CallInst::TCK_Tail)
        Call->setTailCallKind(CallInst::TCK_None);
    }
    B.Insert(Clone);
    Value *MOut = NextDynMask(MaskState, DstTy);
    return {B.CreateXor(Clone, MOut, "vm.mfall.v"), MOut, false};
  };
  auto CanEmitMaskedOperation = [&](const Instruction *I) -> bool {
    if (!UseRegMask || !I || !I->getType()->isIntegerTy())
      return false;
    for (unsigned O = 0; O != I->getNumOperands(); ++O)
      if (!fixedOperand(*I, O) && !I->getOperand(O)->getType()->isIntegerTy())
        return false;
    unsigned Opc = I->getOpcode();
    if (Opc == Instruction::Add || Opc == Instruction::Sub ||
        Opc == Instruction::Mul || Opc == Instruction::Xor ||
        Opc == Instruction::And || Opc == Instruction::Or ||
        Opc == Instruction::Shl || Opc == Instruction::LShr ||
        Opc == Instruction::AShr || Opc == Instruction::Trunc ||
        Opc == Instruction::ZExt || Opc == Instruction::SExt ||
        Opc == Instruction::Select)
      return true;
    if (auto *C = dyn_cast<CallInst>(I)) {
      if (lyraPureScalarBarrier(*C))
        return true;
      Intrinsic::ID ID = scalarIntegerIntrinsic(*C);
      if (ID == Intrinsic::fshl || ID == Intrinsic::fshr ||
          ID == Intrinsic::bswap || ID == Intrinsic::bitreverse)
        return true;
      if (UseThreadedDispatch && IsAffType(I->getType()) &&
          ((cast<IntegerType>(I->getType())->getBitWidth() >= 8 &&
            cast<IntegerType>(I->getType())->getBitWidth() <= 64 &&
            (ID == Intrinsic::smin || ID == Intrinsic::smax ||
             ID == Intrinsic::umin || ID == Intrinsic::umax ||
             ID == Intrinsic::abs || ID == Intrinsic::uadd_sat ||
             ID == Intrinsic::usub_sat || ID == Intrinsic::sadd_sat ||
             ID == Intrinsic::ssub_sat)) ||
           ID == Intrinsic::ctpop))
        return true;
      return false;
    }
    return false;
  };
  auto Initialize = [&](Value *Source, Value *ValueToStore,
                        bool TableSplitArg = false) {
    Register R = P.Registers.lookup(Source);
    uint32_t PhysIdx = UseRegMask ? RegLogToPhys[R.Pool][R.Index] : R.Index;
    Type *Ty = Source->getType();
    if (TableSplitArg && UseThreadedDispatch && UseRegMask &&
        Ty->isIntegerTy() && IsMaskedPoolType(Ty)) {
      unsigned W = cast<IntegerType>(Ty)->getBitWidth();
      if (W == 8 || W == 16 || W == 32 || W == 64) {
        auto [SA, SB] = SplitViaTables(ValueToStore);
        AffWrite WRec = BeginWriteB(Ty, B.getInt32(PhysIdx), /*IsInit=*/true);
        Value *EncV = B.CreateXor(
            B.CreateXor(SA, WRec.BW, "vm.tbl.sa.m"), SB, "vm.tbl.enc");
        FinishWriteX(Ty, B.getInt32(PhysIdx), EncV, WRec.BiasedBNT,
                     WRec.CurStep, /*AdvanceStep=*/false, WRec.SlotKey,
                     WRec.AddM, nullptr, WRec.Rot);
        return;
      }
    }
    WriteRegCore(Ty, B.getInt32(PhysIdx), ValueToStore, /*IsInit=*/true);
  };
  auto EmitI32Param = [&](uint32_t V, const char *OpName,
                          const char *DecName) -> Value * {
    return CanBarrier ? emitBlindedInt(B, cast<IntegerType>(I32), V, KeySeed,
                                       OpName, DecName)
                      : B.getInt32(V);
  };
  Value *InvocKeyVal = nullptr;
  Value *PcAddVal = nullptr;
  Value *PcMulInvVal = nullptr;
  Value *PcTQuadVal = nullptr;
  Value *PcStrideVal = nullptr;
  Value *NextSaltVal = nullptr;
  Value *OpMulVal = nullptr;
  Value *OpMulInvVal = nullptr;
  Value *OpAddVal = nullptr;
  Value *OpTQuadVal = nullptr;
  Value *OpXorVal = nullptr;
  Value *OpCombinedXorVal = nullptr;
  Value *InitPcVal = B.getInt32(0);
  Value *DynVpcKey = nullptr;
  Value *InvocDynKeyVal = nullptr;
  Value *PathBaseVal = nullptr;
  Value *PathStrideVal = nullptr;
  Value *InitPathVal = nullptr;
  Value *RelOffBiasVal =
      UseRelHandlerTable
          ? EmitI32Param(RelOffBias, "vm.rel.bias.op", "vm.rel.bias")
          : nullptr;
  AllocaInst *StackCodeAlloca = nullptr;
  AllocaInst *StackNextAlloca = nullptr;
  Value *StackCodeKey = nullptr;
  Value *ActiveCodePtr = Out.Code;
  Value *ActiveNextPtr = Out.NextTable;
  if (P.EnableKeyedBytecode) {
    BaseKeyVal = EmitI32Param(BaseKey, "vm.key.opaque", "vm.key.base");
    if (PoolCtxInitAnchor) {
      if (auto *BKInst = dyn_cast_or_null<Instruction>(BaseKeyVal))
        PoolCtxInitAnchor = BKInst;
    }
  }
  if (P.EnableOpaqueDispatch) {
    InvocKeyVal = EmitI32Param(InvocKey, "vm.pc.invoc.opaque", "vm.pc.invoc");
    PcAddVal = EmitI32Param(PcAdd, "vm.pc.add.opaque", "vm.pc.add");
    PcMulInvVal = EmitI32Param(PcMulInv, "vm.pc.mulinv.opaque", "vm.pc.mulinv");
    if (PcTQuad != 0u)
      PcTQuadVal = EmitI32Param(PcTQuad, "vm.pc.tquad.opaque", "vm.pc.tquad");
    PcStrideVal = EmitI32Param(PcStride, "vm.pc.stride.opaque", "vm.pc.stride");
    NextSaltVal = EmitI32Param(NextSalt, "vm.next.salt.opaque", "vm.next.salt");
    if (UseIndirectDispatch) {
      OpMulInvVal =
          EmitI32Param(OpMulInv, "vm.op.mulinv.opaque", "vm.op.mulinv");
      if (OpTQuad != 0u)
        OpTQuadVal = EmitI32Param(OpTQuad, "vm.op.tquad.opaque", "vm.op.tquad");
    } else {
      OpMulVal = EmitI32Param(OpMul, "vm.op.mul.opaque", "vm.op.mul");
    }
    OpAddVal = EmitI32Param(OpAdd, "vm.op.add.opaque", "vm.op.add");
    if (UseIndirectDispatch && P.EnableKeyedBytecode) {
      OpCombinedXorVal = EmitI32Param(BaseKey ^ OpXor, "vm.op.cxor.opaque",
                                      "vm.op.cxor");
    } else {
      OpXorVal = EmitI32Param(OpXor, "vm.op.xor.opaque", "vm.op.xor");
    }
    InitPcVal =
        EmitI32Param(EncodePhysPc(LogToPhys[0]), "vm.pc.init.opaque", "vm.pc.init");
    if (UsePathEntangledVpc) {
      DynVpcKey = B.CreateTrunc(
          B.CreateXor(RegSaltVal, RegSaltShrVal, "vm.vpc.dk64"), I32,
          "vm.vpc.dk");
      InvocDynKeyVal = MaskBarrier(
          B.CreateXor(InvocKeyVal, DynVpcKey, "vm.pc.idyn"), "vm.pc.idyn.b");
      PathBaseVal =
          EmitI32Param(PathKeyBase, "vm.path.base.op", "vm.path.base");
      PathStrideVal =
          EmitI32Param(PathKeyStride, "vm.path.stride.op", "vm.path.stride");
      InitPathVal = B.CreateXor(
          EmitI32Param(RecordPathKey[0], "vm.path.init.op", "vm.path.init.c"),
          DynVpcKey, "vm.path.init");
      B.CreateStore(InitPathVal, ThPathSlot);
      InitPcVal = B.CreateXor(InitPcVal, DynVpcKey, "vm.pc.init.dyn");
    }
  }
  // Upgrade 5C (`--vm-stack-bytecode`): Unpack immutable `.rodata` bytecode
  // (and `NextTable`) onto a per-invocation stack window re-keyed by live
  // `RegSaltVal`, folding `StackCodeKey` into `BaseKeyVal` & `OpCombinedXorVal`
  // for zero hot-path decode overhead, and volatile-zeroizing on every exit.
  if (UseStackBytecode) {
    IRBuilder<> AB(&T.getEntryBlock(), T.getEntryBlock().begin());
    StackCodeAlloca = AB.CreateAlloca(CodeTy, nullptr, "vm.scode");
    StackCodeAlloca->setAlignment(Align(16));
    if (NextTy) {
      StackNextAlloca = AB.CreateAlloca(NextTy, nullptr, "vm.snext");
      StackNextAlloca->setAlignment(Align(16));
    }
    uint64_t SkMul = nextRandom(DecoySeed) | UINT64_C(1);
    uint64_t SkSalt = nextRandom(DecoySeed) | UINT64_C(1);
    Value *SkSrc =
        RegSaltVal
            ? B.CreateTrunc(
                  B.CreateXor(B.CreateMul(RegSaltVal, ConstantInt::get(I64, SkMul)),
                              ConstantInt::get(I64, SkSalt)),
                  I32, "vm.sc.k0")
            : B.CreateXor(BaseKeyVal,
                          ConstantInt::get(I32, static_cast<uint32_t>(SkSalt)),
                          "vm.sc.k0");
    StackCodeKey = MaskBarrier(SkSrc, "vm.sc.key");
    BaseKeyVal = B.CreateXor(BaseKeyVal, StackCodeKey, "vm.sc.bk");
    if (PoolCtxInitAnchor)
      if (auto *BKInst = dyn_cast_or_null<Instruction>(BaseKeyVal))
        PoolCtxInitAnchor = BKInst;
    if (OpCombinedXorVal)
      OpCombinedXorVal = B.CreateXor(OpCombinedXorVal, StackCodeKey, "vm.sc.cx");

    const uint32_t TotalCodeWords = PhysNumRecords * PhysRecordWords;
    BasicBlock *ScPre = B.GetInsertBlock();
    BasicBlock *ScLoop = BasicBlock::Create(C, "vm.sc.loop", &T);
    BasicBlock *ScDone = BasicBlock::Create(C, "vm.sc.done", &T);
    B.CreateBr(ScLoop);
    B.SetInsertPoint(ScLoop);
    PHINode *WI = B.CreatePHI(I32, 2, "vm.sc.i");
    WI->addIncoming(B.getInt32(0), ScPre);
    Value *SrcP = B.CreateInBoundsGEP(I32, Out.Code, WI, "vm.sc.sp");
    Value *DstP = B.CreateInBoundsGEP(I32, StackCodeAlloca, WI, "vm.sc.dp");
    LoadInst *RW = B.CreateLoad(I32, SrcP, "vm.sc.rw");
    RW->setAlignment(Align(4));
    StoreInst *SW = B.CreateStore(B.CreateXor(RW, StackCodeKey, "vm.sc.ew"), DstP);
    SW->setAlignment(Align(4));
    Value *WN = B.CreateAdd(WI, B.getInt32(1), "vm.sc.ni");
    WI->addIncoming(WN, ScLoop);
    B.CreateCondBr(B.CreateICmpULT(WN, B.getInt32(TotalCodeWords), "vm.sc.c"),
                   ScLoop, ScDone);
    B.SetInsertPoint(ScDone);

    if (StackNextAlloca && Out.NextTable) {
      BasicBlock *SnPre = B.GetInsertBlock();
      BasicBlock *SnLoop = BasicBlock::Create(C, "vm.sn.loop", &T);
      BasicBlock *SnDone = BasicBlock::Create(C, "vm.sn.done", &T);
      B.CreateBr(SnLoop);
      B.SetInsertPoint(SnLoop);
      PHINode *NI = B.CreatePHI(I32, 2, "vm.sn.i");
      NI->addIncoming(B.getInt32(0), SnPre);
      Value *NSrc = B.CreateInBoundsGEP(I32, Out.NextTable, NI, "vm.sn.sp");
      Value *NDst = B.CreateInBoundsGEP(I32, StackNextAlloca, NI, "vm.sn.dp");
      LoadInst *NRW = B.CreateLoad(I32, NSrc, "vm.sn.rw");
      NRW->setAlignment(Align(4));
      StoreInst *NSW =
          B.CreateStore(B.CreateXor(NRW, StackCodeKey, "vm.sn.ew"), NDst);
      NSW->setAlignment(Align(4));
      Value *NN = B.CreateAdd(NI, B.getInt32(1), "vm.sn.ni");
      NI->addIncoming(NN, SnLoop);
      B.CreateCondBr(B.CreateICmpULT(NN, B.getInt32(PhysNumRecords), "vm.sn.c"),
                     SnLoop, SnDone);
      B.SetInsertPoint(SnDone);
      ActiveNextPtr = StackNextAlloca;
    }
    ActiveCodePtr = StackCodeAlloca;
  }
  if (UseRegMask) {
    CurTagVal = ConstantInt::get(I64, 0);
    for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
      if (!NonceStorage[PoolIdx])
        continue;
      uint32_t NSize = NoncePoolMask[PoolIdx] + 1;
      if (!InlineAllVRegAccess && ReadCtxInitAnchor &&
          IsMaskedPoolType(P.Pools[PoolIdx].Ty)) {
        unsigned PW = MaskIntTy(P.Pools[PoolIdx].Ty)->getBitWidth();
        if (PW == 8 || PW == 16 || PW == 32 || PW == 64) {
          bool CreatedNew = false;
          Function *ZInitFn = getOrCreateVmZInitHelper(M, PW, CreatedNew);
          if (CreatedNew)
            Out.CreatedVmHelpers.push_back(ZInitFn);
          CallInst *ZCall = B.CreateCall(
              ZInitFn, {Storage[PoolIdx], NonceStorage[PoolIdx],
                        B.getInt32(NSize)});
          ZCall->setCallingConv(CallingConv::Fast);
          continue;
        }
      }
      auto *ArrTy = cast<ArrayType>(NonceStorage[PoolIdx]->getAllocatedType());
      Type *NTy = ArrTy->getElementType();
      auto *SArrTy = cast<ArrayType>(Storage[PoolIdx]->getAllocatedType());
      Type *STy = SArrTy->getElementType();
      BasicBlock *PreBB = B.GetInsertBlock();
      BasicBlock *LoopBB = BasicBlock::Create(C, "vm.zinit.loop", &T);
      BasicBlock *ExitBB = BasicBlock::Create(C, "vm.zinit.exit", &T);
      B.CreateBr(LoopBB);
      B.SetInsertPoint(LoopBB);
      PHINode *IdxPhi = B.CreatePHI(I32, 2, "vm.zinit.i");
      IdxPhi->addIncoming(B.getInt32(0), PreBB);
      unsigned Step = NSize >= 4 ? 4u : (NSize >= 2 ? 2u : 1u);
      for (unsigned U = 0; U != Step; ++U) {
        Value *SlotIdx = U == 0 ? static_cast<Value *>(IdxPhi)
                                : B.CreateOr(IdxPhi, B.getInt32(U), "vm.zinit.u");
        B.CreateStore(
            ConstantInt::get(NTy, 0),
            B.CreateInBoundsGEP(ArrTy, NonceStorage[PoolIdx],
                                {B.getInt32(0), SlotIdx}, "vm.zinit.np"));
        B.CreateStore(
            ConstantInt::get(STy, 0),
            B.CreateInBoundsGEP(SArrTy, Storage[PoolIdx],
                                {B.getInt32(0), SlotIdx}, "vm.zinit.sp"));
      }
      Value *NextI = B.CreateAdd(IdxPhi, B.getInt32(Step), "vm.zinit.in");
      IdxPhi->addIncoming(NextI, LoopBB);
      B.CreateCondBr(
          B.CreateICmpEQ(NextI, B.getInt32(NSize), "vm.zinit.done"), ExitBB,
          LoopBB);
      B.SetInsertPoint(ExitBB);
    }
  }
  // Tier 94: Bounded cold-entry implicit-flow anti-taint nibble propagation
  // (Tigress AntiTaintAnalysis). Reconstructs the low 4 bits of the first
  // `noundef` scalar integer argument via two 4-way private `indirectbr`
  // crumb-dispatch tables whose arms carry zero data-flow use of the argument
  // (combining only nonlinear `RegSalt` + blinded constants). Pure SSA PHIs +
  // immutable `.rodata` tables: 100% `memory(none)` / Itanium / MSVC EH safe,
  // zero loop cost, and breaks straight-line data-flow VTIL generalization.
  bool EmittedImplicitFlowArg = false;
  auto EmitImplicitNibbleProp = [&](Value *ArgV) -> Value * {
    auto *ITy = cast<IntegerType>(ArgV->getType());
    unsigned AW = ITy->getBitWidth();
    uint64_t WMask = AW == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << AW) - 1);
    Type *PtrTy = PointerType::get(C, 0);
    Type *IfIdxTy = M.getDataLayout().getIndexType(PtrTy);
    Value *SaltTy = TruncOrSame(RegSaltVal, ITy, "vm.if.salt");
    auto PropCrumb = [&](unsigned ShiftBits) -> Value * {
      uint64_t OddM = (nextRandom(ThreadSeed) | UINT64_C(1)) & WMask;
      if (OddM == 1u)
        OddM = 3u & WMask;
      uint64_t BaseSalt = (nextRandom(ThreadSeed) | UINT64_C(1)) & WMask;
      unsigned ShR = AW >= 16 ? (5u + static_cast<unsigned>(nextRandom(ThreadSeed) % (AW - 7u))) : 3u;
      Value *Shifted = ShiftBits == 0u
                           ? ArgV
                           : B.CreateLShr(ArgV, ConstantInt::get(ITy, ShiftBits),
                                          "vm.if.sh");
      Value *Crumb = B.CreateAnd(Shifted, ConstantInt::get(ITy, 3u), "vm.if.c");
      Value *CrumbIdx =
          B.CreateZExtOrTrunc(Crumb, IfIdxTy, "vm.if.idx");
      BasicBlock *JoinBB = BasicBlock::Create(C, "vm.if.join", &T);
      SmallVector<BasicBlock *, 4> ArmBBs;
      SmallVector<Constant *, 4> ArmAddrs;
      for (unsigned J = 0; J != 4u; ++J) {
        BasicBlock *Arm = BasicBlock::Create(C, "vm.if.arm", &T);
        ArmBBs.push_back(Arm);
        ArmAddrs.push_back(BlockAddress::get(&T, Arm));
      }
      ArrayType *TblTy = ArrayType::get(PtrTy, 4u);
      auto *IfTbl = new GlobalVariable(
          M, TblTy, /*isConstant=*/true, GlobalValue::PrivateLinkage,
          ConstantArray::get(TblTy, ArmAddrs),
          P.Name + ".lyra.vm.if." + std::to_string(ShiftBits));
      IfTbl->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
      IfTbl->setAlignment(M.getDataLayout().getPointerABIAlignment(0));
      Out.ExtraGlobals.push_back(IfTbl);
      Value *AddrPtr = B.CreateInBoundsGEP(
          TblTy, IfTbl, {ConstantInt::get(IfIdxTy, 0), CrumbIdx}, "vm.if.ap");
      Value *Target = B.CreateLoad(PtrTy, AddrPtr, "vm.if.tgt");
      IndirectBrInst *IB = B.CreateIndirectBr(Target, 4u);
      for (BasicBlock *Arm : ArmBBs)
        IB->addDestination(Arm);
      PHINode *Phi = nullptr;
      {
        IRBuilder<> JB(JoinBB);
        Phi = JB.CreatePHI(ITy, 4u, "vm.if.phi");
      }
      for (unsigned J = 0; J != 4u; ++J) {
        B.SetInsertPoint(ArmBBs[J]);
        Value *Xr = B.CreateXor(
            SaltTy, B.CreateLShr(SaltTy, ConstantInt::get(ITy, ShR), "vm.if.sr"),
            "vm.if.xr");
        Value *Nl = B.CreateMul(Xr, ConstantInt::get(ITy, OddM), "vm.if.nl");
        uint64_t ArmConst = (BaseSalt ^ (static_cast<uint64_t>(J) << ShiftBits)) & WMask;
        Value *CVal = emitBlindedInt(B, ITy, ArmConst, ThreadSeed, "vm.if.op",
                                     "vm.if.cval");
        Value *ArmOut = B.CreateXor(Nl, CVal, "vm.if.out");
        Phi->addIncoming(ArmOut, ArmBBs[J]);
        B.CreateBr(JoinBB);
      }
      B.SetInsertPoint(JoinBB);
      Value *XrJ = B.CreateXor(
          SaltTy, B.CreateLShr(SaltTy, ConstantInt::get(ITy, ShR), "vm.if.jsr"),
          "vm.if.jxr");
      Value *NlJ = B.CreateMul(XrJ, ConstantInt::get(ITy, OddM), "vm.if.jnl");
      Value *UnmBase = emitBlindedInt(B, ITy, BaseSalt, ThreadSeed, "vm.if.uop",
                                      "vm.if.ubase");
      Value *Unm = MaskBarrier(B.CreateXor(NlJ, UnmBase, "vm.if.unm"),
                               "vm.if.ubar");
      return B.CreateXor(Phi, Unm, "vm.if.crumb");
    };
    Value *LoC = PropCrumb(0u);
    Value *HiC = PropCrumb(2u);
    Value *ImpNib = B.CreateOr(LoC, HiC, "vm.if.nib");
    Value *HiBits =
        B.CreateAnd(ArgV, ConstantInt::get(ITy, (~UINT64_C(0xF)) & WMask),
                    "vm.if.hi");
    return B.CreateOr(HiBits, ImpNib, "vm.if.arg");
  };
  for (Argument &A : F.args())
    if (!safeFlatAggregateType(A.getType(), P.EnableOpaqueDispatch) &&
        !(P.EnableOpaqueDispatch && A.getType()->isIntegerTy(128))) {
      bool IsNoUndef = F.hasParamAttribute(A.getArgNo(), Attribute::NoUndef);
      Value *ArgIn = T.getArg(A.getArgNo());
      if (!EmittedImplicitFlowArg && UseThreadedDispatch && UseRegMask &&
          CanBarrier && InlineAllVRegAccess && IsNoUndef &&
          A.getType()->isIntegerTy()) {
        unsigned AW = cast<IntegerType>(A.getType())->getBitWidth();
        if (AW >= 8 && AW <= 64) {
          ArgIn = EmitImplicitNibbleProp(ArgIn);
          EmittedImplicitFlowArg = true;
        }
      }
      Initialize(&A, ArgIn, /*TableSplitArg=*/IsNoUndef);
    }
  for (ExtractValueInst *AE : P.ArgExtracts) {
    auto *Arg = cast<Argument>(AE->getAggregateOperand());
    Value *Field = B.CreateExtractValue(T.getArg(Arg->getArgNo()),
                                        AE->getIndices(), "vm.arg.ext");
    Initialize(AE, Field);
  }
  for (const auto &Entry : P.I128ArgInits) {
    Value *ArgV = T.getArg(Entry.second.ArgNo);
    Value *Half = Entry.second.High
                      ? B.CreateTrunc(
                            B.CreateLShr(ArgV,
                                         ConstantInt::get(ArgV->getType(), 64),
                                         "vm.i128.arg.sh"),
                            I64, "vm.i128.arg.hi")
                      : B.CreateTrunc(ArgV, I64, "vm.i128.arg.lo");
    Initialize(Entry.first, Half);
  }
  for (size_t I = 0; I != P.Allocas.size(); ++I)
    Initialize(P.Allocas[I], ClonedAllocas[I]);
  SmallVector<Constant *, 32> OrderedConstants(P.Constants.begin(),
                                               P.Constants.end());
  if (UseRegMask && OrderedConstants.size() > 1) {
    for (size_t I = OrderedConstants.size(); I > 1; --I) {
      size_t J = static_cast<size_t>(nextRandom(OpaqueSeed) % I);
      std::swap(OrderedConstants[I - 1], OrderedConstants[J]);
    }
  }
  struct PooledConstEntry {
    Constant *K;
    uint64_t RawBits;
  };
  SmallVector<SmallVector<PooledConstEntry, 32>, 16> PooledConstInits(
      P.Pools.size());
  SmallVector<Constant *, 32> InlineConstants;
  for (Constant *K : OrderedConstants) {
    if (auto *CI = dyn_cast<ConstantInt>(K); CI && IsAffType(CI->getType())) {
      unsigned Width = CI->getBitWidth();
      if (Width == 8 || Width == 16 || Width == 32 || Width == 64) {
        PooledConstInits[PoolIndex(CI->getType())].push_back(
            {CI, CI->getZExtValue()});
        continue;
      }
    } else if (auto *CFP = dyn_cast<ConstantFP>(K);
               CFP && IsMaskedFpType(CFP->getType())) {
      APInt Bits = CFP->getValueAPF().bitcastToAPInt();
      if (Bits.getBitWidth() == 32 || Bits.getBitWidth() == 64) {
        PooledConstInits[PoolIndex(CFP->getType())].push_back(
            {CFP, Bits.getZExtValue()});
        continue;
      }
    }
    InlineConstants.push_back(K);
  }
  for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
    auto &List = PooledConstInits[PoolIdx];
    if (List.size() < 2) {
      for (const PooledConstEntry &Entry : List)
        InlineConstants.push_back(Entry.K);
      List.clear();
    }
  }
  for (Constant *K : InlineConstants) {
    if (auto *CI = dyn_cast<ConstantInt>(K); CI && IsAffType(CI->getType())) {
      auto *ITy = cast<IntegerType>(CI->getType());
      unsigned Width = ITy->getBitWidth();
      uint64_t Mask =
          Width == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
      uint64_t Scaled = (CI->getZExtValue() ^ AffA64) & Mask;
      Value *ScaledVal = ConstantInt::get(ITy, Scaled);
      if (P.EnableKeyedBytecode && CanBarrier &&
          (Width == 8 || Width == 16 || Width == 32 || Width == 64)) {
        ScaledVal = emitBlindedInt(B, ITy, Scaled, KeySeed, "vm.const.opaque",
                                   "vm.const.dec");
        ++P.BlindedVmConstants;
      }
      Register R = P.Registers.lookup(K);
      uint32_t PhysIdx = UseRegMask ? RegLogToPhys[R.Pool][R.Index] : R.Index;
      Value *IdxVal = B.getInt32(PhysIdx);
      Value *InitMix = B.CreateXor(
          RegSaltVal, ConstantInt::get(I64, nextRandom(OpaqueSeed)),
          "vm.rm.init.b");
      if (OutlinedInitShares(ITy, IdxVal, ScaledVal, AffA(ITy), InitMix))
        continue;
      if (NoncePoolMask[PoolIndex(ITy)] != 0)
        EmittedInlineInit = true;
      AffWrite W = BeginWriteB(ITy, IdxVal, /*IsInit=*/true);
      Value *EncConst = B.CreateXor(B.CreateXor(ScaledVal, W.BW, "vm.msk.c1"),
                                    AffA(ITy), "vm.aff.const");
      FinishWriteX(ITy, IdxVal, EncConst, W.BiasedBNT, W.CurStep,
                   /*AdvanceStep=*/false, W.SlotKey, W.AddM, nullptr, W.Rot);
      continue;
    }
    if (auto *CFP = dyn_cast<ConstantFP>(K);
        CFP && IsMaskedFpType(CFP->getType())) {
      APInt Bits = CFP->getValueAPF().bitcastToAPInt();
      IntegerType *MTy = MaskIntTy(CFP->getType());
      unsigned Width = MTy->getBitWidth();
      uint64_t Mask =
          Width == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
      uint64_t Scaled = (Bits.getZExtValue() ^ AffA64) & Mask;
      Value *ScaledVal = ConstantInt::get(MTy, Scaled);
      if (P.EnableKeyedBytecode && CanBarrier) {
        ScaledVal = emitBlindedInt(B, MTy, Scaled, KeySeed, "vm.fconst.opaque",
                                   "vm.fconst.dec");
        ++P.BlindedVmConstants;
      }
      Register R = P.Registers.lookup(K);
      uint32_t PhysIdx = RegLogToPhys[R.Pool][R.Index];
      Value *IdxVal = B.getInt32(PhysIdx);
      Value *InitMix = B.CreateXor(
          RegSaltVal, ConstantInt::get(I64, nextRandom(OpaqueSeed)),
          "vm.rm.init.b");
      if (OutlinedInitShares(CFP->getType(), IdxVal, ScaledVal, AffA(MTy),
                             InitMix))
        continue;
      if (NoncePoolMask[PoolIndex(CFP->getType())] != 0)
        EmittedInlineInit = true;
      AffWrite W = BeginWriteB(CFP->getType(), IdxVal, /*IsInit=*/true);
      Value *EncConst = B.CreateXor(B.CreateXor(ScaledVal, W.BW, "vm.msk.c1"),
                                    AffA(MTy), "vm.aff.const");
      FinishWriteX(CFP->getType(), IdxVal, EncConst, W.BiasedBNT, W.CurStep,
                   /*AdvanceStep=*/false, W.SlotKey, W.AddM, nullptr, W.Rot);
      continue;
    }
    Value *InitVal = K;
    if (P.EnableKeyedBytecode && CanBarrier) {
      if (auto *CI = dyn_cast<ConstantInt>(K)) {
        unsigned Width = CI->getBitWidth();
        if (Width == 8 || Width == 16 || Width == 32 || Width == 64) {
          InitVal = emitBlindedInt(B, cast<IntegerType>(CI->getType()),
                                   CI->getZExtValue(), KeySeed,
                                   "vm.const.opaque", "vm.const.dec");
          ++P.BlindedVmConstants;
        }
      } else if (auto *CFP = dyn_cast<ConstantFP>(K)) {
        APInt Bits = CFP->getValueAPF().bitcastToAPInt();
        unsigned Width = Bits.getBitWidth();
        if (Width == 32 || Width == 64) {
          IntegerType *IntTy = IntegerType::get(C, Width);
          Value *DecodedBits = emitBlindedInt(
              B, IntTy, Bits.getZExtValue(), KeySeed, "vm.fconst.opaque",
              "vm.fconst.dec");
          InitVal =
              B.CreateBitCast(DecodedBits, CFP->getType(), "vm.fconst.fp");
          ++P.BlindedVmConstants;
        }
      }
    }
    Initialize(K, InitVal);
  }
  for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
    const auto &List = PooledConstInits[PoolIdx];
    if (List.empty())
      continue;
    Type *PoolTy = P.Pools[PoolIdx].Ty;
    IntegerType *ITy = MaskIntTy(PoolTy);
    unsigned Width = ITy->getBitWidth();
    uint64_t Mask = Width == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
    uint32_t N = static_cast<uint32_t>(List.size());
    uint32_t IdxKey = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    uint32_t IdxStride = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    uint64_t ValStride64 = nextRandom(OpaqueSeed) | UINT64_C(1);
    uint64_t NonceBase64 = nextRandom(OpaqueSeed) | UINT64_C(1);
    uint64_t NonceStride64 = nextRandom(OpaqueSeed) | UINT64_C(1);
    SmallVector<Constant *, 32> EncIdxs;
    SmallVector<Constant *, 32> EncVals;
    EncIdxs.reserve(N);
    EncVals.reserve(N);
    for (uint32_t K = 0; K != N; ++K) {
      const PooledConstEntry &Entry = List[K];
      Register R = P.Registers.lookup(Entry.K);
      uint32_t PhysIdx = RegLogToPhys[R.Pool][R.Index];
      uint32_t EncIdx = PhysIdx ^ static_cast<uint32_t>(IdxKey + K * IdxStride);
      uint64_t EntryKey =
          (AffA64 ^ (static_cast<uint64_t>(K) * ValStride64)) & Mask;
      uint64_t EncVal = (Entry.RawBits ^ EntryKey) & Mask;
      EncIdxs.push_back(ConstantInt::get(I32, EncIdx));
      EncVals.push_back(ConstantInt::get(ITy, EncVal));
    }
    ArrayType *IdxArrTy = ArrayType::get(I32, N);
    ArrayType *ValArrTy = ArrayType::get(ITy, N);
    auto *IdxGV = new GlobalVariable(
        M, IdxArrTy, true, GlobalValue::PrivateLinkage,
        ConstantArray::get(IdxArrTy, EncIdxs),
        P.Name + ".lyra.vm.cidx." + std::to_string(PoolIdx));
    IdxGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    IdxGV->setAlignment(Align(4));
    Out.ExtraGlobals.push_back(IdxGV);
    auto *ValGV = new GlobalVariable(
        M, ValArrTy, true, GlobalValue::PrivateLinkage,
        ConstantArray::get(ValArrTy, EncVals),
        P.Name + ".lyra.vm.cval." + std::to_string(PoolIdx));
    ValGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    ValGV->setAlignment(Align(Width / 8));
    Out.ExtraGlobals.push_back(ValGV);
    if (P.EnableKeyedBytecode && CanBarrier)
      P.BlindedVmConstants += N;
    if (ReadCtxInitAnchor &&
        (Width == 8 || Width == 16 || Width == 32 || Width == 64)) {
      bool CreatedNew = false;
      Function *CInitFn = getOrCreateVmCInitHelper(M, Width, HP, CreatedNew);
      if (CreatedNew)
        Out.CreatedVmHelpers.push_back(CInitFn);
      ArrayType *MetaArrTy = ArrayType::get(I64, 6);
      Constant *MetaVals[6] = {
          ConstantInt::get(I64, N),
          ConstantInt::get(I64, IdxKey),
          ConstantInt::get(I64, IdxStride),
          ConstantInt::get(I64, ValStride64),
          ConstantInt::get(I64, NonceBase64),
          ConstantInt::get(I64, NonceStride64),
      };
      auto *MetaGV = new GlobalVariable(
          M, MetaArrTy, true, GlobalValue::PrivateLinkage,
          ConstantArray::get(MetaArrTy, MetaVals),
          P.Name + ".lyra.vm.cmeta." + std::to_string(PoolIdx));
      MetaGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
      MetaGV->setAlignment(Align(8));
      Out.ExtraGlobals.push_back(MetaGV);
      CallInst *NextTagCall = B.CreateCall(
          CInitFn,
          {GetPoolCtx(PoolIdx), IdxGV, ValGV, MetaGV, CurTagVal},
          "vm.cinit.tagn");
      NextTagCall->setCallingConv(CallingConv::Fast);
      CurTagVal = NextTagCall;
      continue;
    }
    BasicBlock *PreBB = B.GetInsertBlock();
    Value *TagInit = CurTagVal;
    BasicBlock *LoopBB = BasicBlock::Create(C, "vm.cinit.loop", &T);
    BasicBlock *ExitBB = BasicBlock::Create(C, "vm.cinit.exit", &T);
    B.CreateBr(LoopBB);
    B.SetInsertPoint(LoopBB);
    PHINode *IdxPhi = B.CreatePHI(I32, 2, "vm.cinit.i");
    IdxPhi->addIncoming(B.getInt32(0), PreBB);
    PHINode *TagPhi = B.CreatePHI(I64, 2, "vm.cinit.tag");
    TagPhi->addIncoming(TagInit, PreBB);
    Value *RawIdx = B.CreateLoad(
        I32, B.CreateInBoundsGEP(IdxArrTy, IdxGV, {B.getInt32(0), IdxPhi},
                                 "vm.cinit.ip"),
        "vm.cinit.ri");
    Value *IdxMask = B.CreateAdd(
        B.getInt32(IdxKey),
        B.CreateMul(IdxPhi, B.getInt32(IdxStride), "vm.cinit.is"),
        "vm.cinit.im");
    Value *PhysIdx = B.CreateXor(RawIdx, IdxMask, "vm.cinit.pi");
    Value *EncC = B.CreateLoad(
        ITy, B.CreateInBoundsGEP(ValArrTy, ValGV, {B.getInt32(0), IdxPhi},
                                 "vm.cinit.vp"),
        "vm.cinit.rv");
    Value *I64Idx = B.CreateZExt(IdxPhi, I64, "vm.cinit.i64");
    Value *ITyIdx = TruncOrSame(I64Idx, ITy, "vm.cinit.ity");
    Value *EntryKey = B.CreateXor(
        AffA(ITy),
        B.CreateMul(ITyIdx, ConstantInt::get(ITy, ValStride64 & Mask),
                    "vm.cinit.ks"),
        "vm.cinit.key");
    Value *InitMix = B.CreateXor(
        RegSaltVal,
        B.CreateAdd(
            ConstantInt::get(I64, NonceBase64),
            B.CreateMul(I64Idx, ConstantInt::get(I64, NonceStride64),
                        "vm.cinit.ns"),
            "vm.cinit.nb"),
        "vm.rm.init.b");
    // Keep vm.cinit.loop's single loop body inline so repeated per-call
    // constant initialization pays zero function-call overhead per constant.
    Value *NextTagVal = TagPhi;
    bool Wide = Width > 32;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *SlotKey = ComputeSlotKey(Wide, PhysIdx);
    Value *BNT = TruncOrSame(InitMix, NTy, "vm.rm.bnt");
    auto [BW, AddM] = DeriveSlotMasks(ITy, BNT, SlotKey);
    Value *BiasedBNT =
        emitVmBiasedBNT(B, BNT, SlotKey, Wide, HP, "vm.rm");
    Value *Rot =
        (Width == 8 || Width == 16 || Width == 32 || Width == 64)
            ? emitVmRot(B, BNT, SlotKey, ITy, Wide, HP, "vm.rm")
            : nullptr;
    Value *EncConst = B.CreateXor(B.CreateXor(EncC, BW, "vm.msk.c1"),
                                  EntryKey, "vm.aff.const");
    FinishWriteX(PoolTy, PhysIdx, EncConst, BiasedBNT, nullptr,
                 /*AdvanceStep=*/false, SlotKey, AddM, &NextTagVal, Rot);
    Value *NextI = B.CreateAdd(IdxPhi, B.getInt32(1), "vm.cinit.next");
    IdxPhi->addIncoming(NextI, LoopBB);
    TagPhi->addIncoming(NextTagVal, LoopBB);
    B.CreateCondBr(B.CreateICmpEQ(NextI, B.getInt32(N), "vm.cinit.done"),
                   ExitBB, LoopBB);
    B.SetInsertPoint(ExitBB);
    CurTagVal = NextTagVal;
  }
  BasicBlock *EntryTail = B.GetInsertBlock();
  B.CreateBr(Dispatch);

  B.SetInsertPoint(Dispatch);
  PHINode *PC = B.CreatePHI(I32, P.Handlers.size() + 1, "vm.pc");
  PC->addIncoming(InitPcVal, EntryTail);
  PHINode *DispCnt =
      UseRegMask ? B.CreatePHI(I32, P.Handlers.size() + 1, "vm.disp.cnt")
                 : nullptr;
  PHINode *StepPhi =
      UseRegMask ? B.CreatePHI(I64, P.Handlers.size() + 1, "vm.rm.step")
                 : nullptr;
  PHINode *TagPhi =
      UseRegMask ? B.CreatePHI(I64, P.Handlers.size() + 1, "vm.tag.acc")
                 : nullptr;
  PHINode *PrevPhysPhi =
      UsePathEntangledVpc
          ? B.CreatePHI(I32, P.Handlers.size() + 1, "vm.prev.phys")
          : nullptr;
  PHINode *PathPhi =
      UsePathEntangledVpc
          ? B.CreatePHI(I32, P.Handlers.size() + 1, "vm.path.acc")
          : nullptr;
  Value *NextDisp = nullptr;
  if (DispCnt) {
    DispCnt->addIncoming(B.getInt32(0), EntryTail);
    NextDisp = B.CreateAdd(DispCnt, B.getInt32(1), "vm.disp.next");
  }
  if (UseRegMask) {
    StepPhi->addIncoming(CurStepVal, EntryTail);
    TagPhi->addIncoming(CurTagVal, EntryTail);
    CurStepVal = StepPhi;
    CurTagVal = TagPhi;
  }
  if (UsePathEntangledVpc) {
    PrevPhysPhi->addIncoming(B.getInt32(LogToPhys[0]), EntryTail);
    PathPhi->addIncoming(InitPathVal, EntryTail);
  }
  Value *PhysSlot = PC;
  Value *DispPcOk = nullptr;
  auto UndoNl32 = [&](Value *V, uint32_t Kind, Value *ParamVal, uint32_t Shift,
                      const char *Tag) -> Value * {
    if (!ParamVal)
      return V;
    Value *Sq = B.CreateMul(V, V, Tag);
    if (Kind == 0u) {
      Value *Scaled = B.CreateMul(Sq, ParamVal, Tag);
      Value *Sh = B.CreateShl(Scaled, B.getInt32(Shift), Tag);
      return B.CreateXor(V, Sh, Tag);
    }
    Value *Mix = B.CreateOr(Sq, ParamVal, Tag);
    if (Kind == 1u)
      return B.CreateAdd(V, Mix, Tag);
    if (Kind == 2u)
      return B.CreateXor(V, Mix, Tag);
    return B.CreateSub(V, Mix, Tag);
  };
  if (P.EnableOpaqueDispatch) {
    Value *PcUnx = B.CreateXor(
        PC, UsePathEntangledVpc ? InvocDynKeyVal : InvocKeyVal, "vm.pc.unx");
    PcUnx = UndoNl32(PcUnx, PcNlKind, PcTQuadVal, PcNlShift, "vm.pc.nl");
    Value *PcSub = B.CreateSub(PcUnx, PcAddVal, "vm.pc.sub");
    PhysSlot = B.CreateMul(PcSub, PcMulInvVal, "vm.pc.phys");
    if (UseThreadedDispatch) {
      // Mask out-of-range PhysSlot to 0 branchlessly via bitmask (`(0 - zext(ok)) & PhysSlot`)
      // rather than emitting a raw `cmp/csel` that a concolic branch-flipper could
      // toggle cleanly to execute record 0.
      DispPcOk = B.CreateICmpULT(PhysSlot, B.getInt32(PhysNumRecords), "vm.pc.ok");
      Value *DispMask = B.CreateSub(
          B.getInt32(0), B.CreateZExt(DispPcOk, I32, "vm.pc.okz"), "vm.pc.okm");
      PhysSlot = B.CreateAnd(PhysSlot, DispMask, "vm.pc.safe");
    }
  }
  Value *DispRowPtrOrig = B.CreateInBoundsGEP(
      CodeTy, ActiveCodePtr,
      {B.getInt32(0), PhysSlot, B.getInt32(RecordBaseOffset)}, "vm.row");
  DispatchRowPtr = DispRowPtrOrig;
  auto ReadPathKeyAt = [&](Value *PhysIdx32, Value *RowPtrOrNull,
                           const char *Tag) -> Value * {
    Value *PPtr = nullptr;
    if (RowPtrOrNull) {
      PPtr = B.CreateInBoundsGEP(I32, RowPtrOrNull, B.getInt32(-1), Tag);
    } else {
      Type *PIdxTy = M.getDataLayout().getIndexType(PointerType::get(C, 0));
      Value *PIdx =
          PIdxTy == I32 ? PhysIdx32 : B.CreateZExt(PhysIdx32, PIdxTy, Tag);
      PPtr = B.CreateInBoundsGEP(
          CodeTy, ActiveCodePtr,
          {ConstantInt::get(PIdxTy, 0), PIdx,
           ConstantInt::get(PIdxTy, RecordBaseOffset - 1u)},
          Tag);
    }
    LoadInst *PRaw = B.CreateLoad(I32, PPtr, Tag);
    PRaw->setAlignment(Align(4));
    Value *PWord = StackCodeKey ? B.CreateXor(PRaw, StackCodeKey, Tag)
                                : static_cast<Value *>(PRaw);
    Value *PMask = B.CreateAdd(B.CreateMul(PhysIdx32, PathStrideVal, Tag),
                               PathBaseVal, Tag);
    return B.CreateXor(PWord, PMask, Tag);
  };
  Value *DispNextPath = nullptr;
  if (UsePathEntangledVpc) {
    Value *OldPK = ReadPathKeyAt(PrevPhysPhi, nullptr, "vm.path.old");
    Value *NewPK = ReadPathKeyAt(PhysSlot, DispRowPtrOrig, "vm.path.new");
    DispNextPath = B.CreateXor(B.CreateXor(PathPhi, OldPK, "vm.path.u0"), NewPK,
                               "vm.path.u1");
  }
  Value *PcKey = P.EnableKeyedBytecode
                     ? B.CreateMul(PhysSlot,
                                   P.EnableOpaqueDispatch ? PcStrideVal
                                                          : B.getInt32(PcStride),
                                   "vm.key.pc")
                     : nullptr;
  DispatchPcKey = PcKey;
  DispatchCntVal = DispCnt;
  CurPhysSlot = PhysSlot;
  CurNextDisp = NextDisp;
  Value *DispPcMix64Orig = nullptr;
  Value *DispPcMix32Orig = nullptr;
  Value *DispCommitMask64Orig = nullptr;
  if (UseRegMask && PcKey) {
    DispPcMix64Orig = B.CreateXor(B.CreateZExt(PcKey, I64, "vm.disp.pc64"),
                                  RegSaltShrVal, "vm.disp.pm64");
    DispPcMix32Orig = B.CreateTrunc(DispPcMix64Orig, I32, "vm.disp.pm32");
    if (DispatchCntVal) {
      DispCommitMask64Orig =
          ComputeCommitMask64(DispatchCntVal, DispPcMix64Orig, "vm.disp");
    }
    DispatchPcMix64 = DispPcMix64Orig;
    DispatchPcMix32 = DispPcMix32Orig;
    DispatchCommitMask64 = DispCommitMask64Orig;
  }
  auto EffBaseKey = [&]() -> Value * {
    if (!UseMemberBcKey || !BaseKeyVal)
      return BaseKeyVal;
    Value *CurK = B.CreateLoad(I32, BcKeySlot, "vm.bck.ld");
    return B.CreateXor(BaseKeyVal, CurK, "vm.bck.bk");
  };
  auto EffOpCombined = [&]() -> Value * {
    if (!UseMemberBcKey || !OpCombinedXorVal)
      return OpCombinedXorVal;
    Value *CurK = B.CreateLoad(I32, BcKeySlot, "vm.bck.ld");
    return B.CreateXor(OpCombinedXorVal, CurK, "vm.bck.oc");
  };
  auto Field = [&](unsigned N) -> Value * {
    Value *Ptr = N == 0 ? DispatchRowPtr
                        : B.CreateInBoundsGEP(I32, DispatchRowPtr,
                                              {B.getInt32(N)}, "vm.field");
    Value *Word = B.CreateLoad(I32, Ptr, "vm.word");
    if (P.EnableKeyedBytecode) {
      Value *Slot =
          N == 0 ? DispatchPcKey
                 : B.CreateAdd(DispatchPcKey, B.getInt32(N * FieldStride),
                               "vm.key.slot");
      Value *MaskVal = B.CreateXor(Slot, EffBaseKey(), "vm.key.mask");
      Word = B.CreateXor(Word, MaskVal, "vm.word.dec");
    }
    return Word;
  };
  auto ReadAffField = [&](Type *Ty,
                          unsigned FieldIdx) -> std::pair<Value *, Value *> {
    unsigned N = PoolIndex(Ty);
    IntegerType *MTy = MaskIntTy(Ty);
    unsigned W = MTy->getBitWidth();
    if (!InlineAllVRegAccess && EmittedInlineRead && PoolCtxInitAnchor &&
        DispatchRowPtr && !CurrentHandlerInLoop &&
        (W == 8 || W == 16 || W == 32 || W == 64)) {
      unsigned Variant = M.getFunction(vmReadFieldHelperName(W, 0))
                             ? static_cast<unsigned>(nextRandom(ThreadSeed) % 3)
                             : 0u;
      bool CreatedNew = false;
      bool ReadCreatedNew = false;
      Function *FReadFn = getOrCreateVmReadFieldHelper(
          M, W, Variant, HP, CreatedNew, ReadCreatedNew);
      if (ReadCreatedNew) {
        if (Function *ReadFn = M.getFunction(vmReadHelperName(W, Variant)))
          Out.CreatedVmHelpers.push_back(ReadFn);
      }
      if (CreatedNew)
        Out.CreatedVmHelpers.push_back(FReadFn);
      Value *KeyPc32 = DispatchPcKey ? DispatchPcKey : B.getInt32(0);
      Value *FieldIdx32 = B.getInt32(FieldIdx);
      Value *BaseK32 = (P.EnableKeyedBytecode && BaseKeyVal)
                           ? EffBaseKey()
                           : ConstantInt::get(I32, 0);
      Value *SaltN = (W > 32) ? RegSaltVal : RegSalt32;
      Value *TKey = emitVmFieldTransportKey(B, W, Variant, KeyPc32, FieldIdx32,
                                            BaseK32, SaltN, HP);
      CallInst *Res = B.CreateCall(
          FReadFn, {GetPoolCtx(N), DispatchRowPtr, FieldIdx32, KeyPc32},
          "vm.rd");
      Res->setCallingConv(CallingConv::Fast);
      Value *Raw0 = B.CreateExtractValue(Res, {0}, "vm.rd.o0");
      Value *Raw1 = B.CreateExtractValue(Res, {1}, "vm.rd.o1");
      Value *EffKey = emitVmReadEffectiveKey(B, W, Variant, TKey, SaltN, HP);
      Function *FshrFn =
          Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshr, {MTy});
      if (Variant == 0) {
        Value *RotC = ConstantInt::get(MTy, HP.readRot(0, W));
        Value *MulC = ConstantInt::get(MTy, HP.readMul(0, W));
        Value *A = B.CreateCall(FshrFn, {Raw0, Raw0, RotC}, "vm.rm.rdec");
        Value *B0 = B.CreateSub(Raw1, B.CreateMul(EffKey, MulC, "vm.tk.um0"),
                                "vm.tk.ub0");
        Value *BB = B.CreateXor(B0, EffKey, "vm.aff.b");
        return {A, BB};
      }
      if (Variant == 1) {
        Value *RotC = ConstantInt::get(MTy, HP.readRot(1, W));
        Value *MulInvC = ConstantInt::get(
            MTy, vmReadModInvOdd(HP.readMul(1, W), W));
        Value *A = B.CreateMul(Raw0, MulInvC, "vm.rm.rdec");
        Value *B0 = B.CreateSub(
            B.CreateCall(FshrFn, {Raw1, Raw1, RotC}, "vm.tk.ur1"), EffKey,
            "vm.tk.ub1");
        Value *BB = B.CreateXor(B0, EffKey, "vm.aff.b");
        return {A, BB};
      }
      Value *MulC = ConstantInt::get(MTy, HP.readMul(2, W));
      Value *AddC = ConstantInt::get(MTy, HP.readAdd(2, W));
      Value *A = B.CreateAdd(Raw1, AddC, "vm.rm.rdec");
      Value *B0 = B.CreateXor(Raw0, B.CreateMul(EffKey, MulC, "vm.tk.um2"),
                              "vm.tk.ub2");
      Value *BB = B.CreateXor(B0, EffKey, "vm.aff.b");
      return {A, BB};
    }
    return ReadAff(Ty, Field(FieldIdx));
  };
  auto ReadRegField = [&](Type *Ty, unsigned FieldIdx) -> Value * {
    if (!IsMaskedPoolType(Ty))
      return B.CreateLoad(Ty, Address(Ty, Field(FieldIdx)), "vm.value");
    auto [V, BW] = ReadAffField(Ty, FieldIdx);
    Value *Bits = B.CreateXor(V, BW, "vm.reg.dec");
    return IsMaskedFpType(Ty) ? B.CreateBitCast(Bits, Ty, "vm.freg.dec") : Bits;
  };
  auto FallthroughNext = [&]() -> Value * {
    if (!P.EnableOpaqueDispatch)
      return B.CreateAdd(PC, B.getInt32(1), "vm.next");
    Value *NextPtr = B.CreateInBoundsGEP(NextTy, ActiveNextPtr,
                                         {B.getInt32(0), CurPhysSlot},
                                         "vm.next.ptr");
    Value *NextRaw = B.CreateLoad(I32, NextPtr, "vm.next.raw");
    Value *NextSlot = B.CreateAdd(DispatchPcKey, NextSaltVal, "vm.next.slot");
    Value *NextMask = B.CreateXor(NextSlot, EffBaseKey(), "vm.next.mask");
    return B.CreateXor(NextRaw, NextMask, "vm.next");
  };
  auto SelectPC = [&](Value *Cond, Value *TruePC, Value *FalsePC) -> Value * {
    if (!P.EnableOpaqueDispatch)
      return B.CreateSelect(Cond, TruePC, FalsePC, "vm.next");
    // Use `0 - zext(i1)` rather than `sext i1`: LLVM 23.1.6 AArch64 FastISel
    // under `-O0 -code-model=large` miscompiles `sext i1 (load i1) to i32` to
    // `+1` instead of `-1`.
    Value *CondExt = B.CreateZExt(Cond, I32, "vm.br.zext");
    Value *Mask = B.CreateSub(B.getInt32(0), CondExt, "vm.br.mask");
    Value *Diff = B.CreateXor(TruePC, FalsePC, "vm.br.diff");
    Value *Masked = B.CreateAnd(Mask, Diff, "vm.br.masked");
    return B.CreateXor(FalsePC, Masked, "vm.next");
  };
  FallthroughNextFn = FallthroughNext;
  SelectPCFn = SelectPC;
  EmitNextTransition = [&](Value *NextPcVal, Value *NextDispVal,
                           Value *NextStepVal, Value *NextTagVal,
                           bool AllowThreaded, bool PathEntangled) {
    Value *DynNextPc = NextPcVal;
    if (UsePathEntangledVpc) {
      DynNextPc =
          PathEntangled
              ? B.CreateXor(NextPcVal, CurPathVal, "vm.th.pc.path")
              : B.CreateXor(NextPcVal, DynVpcKey, "vm.th.pc.dyn");
    }
    if (!UseThreadedDispatch || !AllowThreaded) {
      BasicBlock *FromBB = B.GetInsertBlock();
      B.CreateBr(Dispatch);
      PC->addIncoming(DynNextPc, FromBB);
      if (DispCnt)
        DispCnt->addIncoming(NextDispVal, FromBB);
      if (UseRegMask) {
        StepPhi->addIncoming(NextStepVal, FromBB);
        TagPhi->addIncoming(NextTagVal, FromBB);
      }
      if (UsePathEntangledVpc) {
        PrevPhysPhi->addIncoming(CurPhysSlot, FromBB);
        PathPhi->addIncoming(CurPathVal, FromBB);
      }
      return;
    }
    if (DispCnt) {
      BasicBlock *FromBB = B.GetInsertBlock();
      BasicBlock *FastBB = BasicBlock::Create(C, "vm.th.go", &T);
      Value *PhaseVal =
          B.CreateAnd(NextDispVal, B.getInt32(TagCheckMask), "vm.th.phase");
      B.CreateCondBr(
          B.CreateICmpEQ(PhaseVal, B.getInt32(TagCheckPhase), "vm.th.chk"),
          Dispatch, FastBB);
      PC->addIncoming(DynNextPc, FromBB);
      DispCnt->addIncoming(NextDispVal, FromBB);
      if (UseRegMask) {
        StepPhi->addIncoming(NextStepVal, FromBB);
        TagPhi->addIncoming(NextTagVal, FromBB);
      }
      if (UsePathEntangledVpc) {
        PrevPhysPhi->addIncoming(CurPhysSlot, FromBB);
        PathPhi->addIncoming(CurPathVal, FromBB);
      }
      B.SetInsertPoint(FastBB);
    }
    Value *NextPcUnx = B.CreateXor(
        DynNextPc, UsePathEntangledVpc ? InvocDynKeyVal : InvocKeyVal,
        "vm.th.pc.unx");
    NextPcUnx = UndoNl32(NextPcUnx, PcNlKind, PcTQuadVal, PcNlShift, "vm.th.pc.nl");
    Value *NextPcSub = B.CreateSub(NextPcUnx, PcAddVal, "vm.th.pc.sub");
    Value *NextPhys = B.CreateMul(NextPcSub, PcMulInvVal, "vm.th.phys");
    // Bounds-clamp decoded PC & handler slot to InvalidSlot (silent integrity
    // exit for scalar/void returns, trap for pointer/opaque returns) so
    // dark-branch key corruption on a concolic flip never reads OOB.
    Value *PcOk =
        B.CreateICmpULT(NextPhys, B.getInt32(PhysNumRecords), "vm.th.pcok");
    Value *PcOkMask = B.CreateSub(
        B.getInt32(0), B.CreateZExt(PcOk, I32, "vm.th.pcokz"), "vm.th.pcokm");
    Value *SafePhys = B.CreateAnd(NextPhys, PcOkMask, "vm.th.sphys");
    Value *NextRow = B.CreateInBoundsGEP(
        CodeTy, ActiveCodePtr,
        {B.getInt32(0), SafePhys, B.getInt32(RecordBaseOffset)}, "vm.th.row");
    Value *NextPcKey =
        P.EnableKeyedBytecode
            ? B.CreateMul(SafePhys, PcStrideVal, "vm.th.pck")
            : nullptr;
    B.CreateStore(SafePhys, ThPhysSlot);
    B.CreateStore(NextRow, ThRowSlot);
    if (ThPcKeySlot && NextPcKey)
      B.CreateStore(NextPcKey, ThPcKeySlot);
    if (UseRegMask) {
      B.CreateStore(NextDispVal, ThDispSlot);
      B.CreateStore(NextStepVal, ThStepSlot);
      B.CreateStore(NextTagVal, ThTagSlot);
    }
    if (UsePathEntangledVpc) {
      Value *OldPK = ReadPathKeyAt(CurPhysSlot, DispatchRowPtr, "vm.th.pold");
      Value *NewPK = ReadPathKeyAt(SafePhys, NextRow, "vm.th.pnew");
      Value *NextPathVal = B.CreateXor(
          B.CreateXor(CurPathVal, OldPK, "vm.th.pu0"), NewPK, "vm.th.pu1");
      B.CreateStore(NextPathVal, ThPathSlot);
    }
    // Polymorphic per-handler-tail opcode decode with a unique seeded 32-bit
    // salt across a pure register barrier so LLVM BranchFolding/TailMerge
    // retains distinct indirectbr instructions per handler.
    Value *RawOp = B.CreateLoad(I32, NextRow, "vm.th.word");
    uint32_t SiteSalt = static_cast<uint32_t>(nextRandom(ThreadSeed)) | 1u;
    Value *SaltVal = B.getInt32(SiteSalt);
    Value *OpUnx = nullptr;
    if (OpCombinedXorVal) {
      Value *MixKey =
          MaskBarrier(B.CreateXor(EffOpCombined(), SaltVal, "vm.th.sm"),
                      "vm.th.smb");
      Value *RowX = B.CreateXor(RawOp, NextPcKey, "vm.th.rx");
      OpUnx = B.CreateXor(B.CreateXor(RowX, SaltVal, "vm.th.rs"), MixKey,
                          "vm.th.unx");
    } else {
      Value *WordDec = RawOp;
      if (P.EnableKeyedBytecode && NextPcKey)
        WordDec = B.CreateXor(
            RawOp, B.CreateXor(NextPcKey, EffBaseKey(), "vm.th.km"),
            "vm.th.wd");
      Value *MixKey =
          MaskBarrier(B.CreateXor(OpXorVal, SaltVal, "vm.th.sm"), "vm.th.smb");
      OpUnx = B.CreateXor(B.CreateXor(WordDec, SaltVal, "vm.th.rs"), MixKey,
                          "vm.th.unx");
    }
    OpUnx = UndoNl32(OpUnx, OpNlKind, OpTQuadVal, OpNlShift, "vm.th.op.nl");
    Value *OpSub = B.CreateSub(OpUnx, OpAddVal, "vm.th.sub");
    Value *SlotIdx = B.CreateMul(OpSub, OpMulInvVal, "vm.th.slot");
    Value *SlotOk = B.CreateAnd(
        PcOk,
        B.CreateICmpULT(SlotIdx, B.getInt32(HandlerTableLen), "vm.th.slok"),
        "vm.th.allok");
    Value *SlotOkMask = B.CreateSub(
        B.getInt32(0), B.CreateZExt(SlotOk, I32, "vm.th.slokz"), "vm.th.slokm");
    Value *SafeSlot = B.CreateXor(
        B.getInt32(InvalidSlot),
        B.CreateAnd(SlotOkMask,
                    B.CreateXor(SlotIdx, B.getInt32(InvalidSlot), "vm.th.slxd"),
                    "vm.th.slxa"),
        "vm.th.sslot");
    Type *PtrTy = PointerType::get(C, 0);
    Type *IdxTy = M.getDataLayout().getIndexType(PtrTy);
    Value *SlotExt =
        IdxTy == I32 ? SafeSlot : B.CreateZExt(SafeSlot, IdxTy, "vm.th.ext");
    Value *HdlPtr = B.CreateInBoundsGEP(
        HandlerTblTy, Out.HandlerTable, {ConstantInt::get(IdxTy, 0), SlotExt},
        "vm.th.hptr");
    Value *TargetAddr = nullptr;
    if (UseRelHandlerTable) {
      LoadInst *RawOff = B.CreateLoad(I32, HdlPtr, "vm.th.off");
      RawOff->setAlignment(Align(4));
      Value *DecOff = B.CreateSub(RawOff, RelOffBiasVal, "vm.th.doff");
      Value *OffExt =
          IdxTy == I32 ? DecOff : B.CreateSExt(DecOff, IdxTy, "vm.th.sext");
      TargetAddr = B.CreateGEP(B.getInt8Ty(), BlockAddress::get(&T, Dispatch),
                               OffExt, "vm.th.addr");
    } else {
      TargetAddr = B.CreateLoad(PtrTy, HdlPtr, "vm.th.addr");
    }
    IndirectBrInst *TIBr = B.CreateIndirectBr(TargetAddr, HandlerTableLen);
    ThreadedIBrs.push_back(TIBr);
  };
  SmallPtrSet<const BasicBlock *, 8> DispatchOnlyBlocks;
  DispatchOnlyBlocks.insert(Dispatch);
  Value *DispatchTagMask = nullptr;
  bool RetNeedsTag =
      UseRegMask && !F.getReturnType()->isVoidTy() &&
      ((F.getReturnType()->isIntegerTy() &&
        cast<IntegerType>(F.getReturnType())->getBitWidth() <= 64) ||
       IsMaskedFpType(F.getReturnType()));
  if (RetNeedsTag)
    EmittedInlineTag = true;
  if (DispCnt) {
    BasicBlock *PreBB = B.GetInsertBlock();
    BasicBlock *CheckBB = BasicBlock::Create(C, "vm.tag.chk", &T);
    BasicBlock *JoinBB = BasicBlock::Create(C, "vm.tag.join", &T);
    DispatchOnlyBlocks.insert(CheckBB);
    DispatchOnlyBlocks.insert(JoinBB);
    Value *PhaseVal =
        B.CreateAnd(DispCnt, B.getInt32(TagCheckMask), "vm.tag.phase");
    B.CreateCondBr(
        B.CreateICmpEQ(PhaseVal, B.getInt32(TagCheckPhase), "vm.tag.go"),
        CheckBB, JoinBB);
    B.SetInsertPoint(CheckBB);
    SmallPtrSet<const BasicBlock *, 16> PreCheckBlocks;
    for (const BasicBlock &ExistingBB : T)
      PreCheckBlocks.insert(&ExistingBB);
    Value *Delta = EmitTagDelta(/*Compact=*/true, /*ForceInline=*/false,
                                /*AlwaysFull=*/true);
    for (const BasicBlock &MaybeNewBB : T)
      if (!PreCheckBlocks.contains(&MaybeNewBB))
        DispatchOnlyBlocks.insert(&MaybeNewBB);
    Value *MaskVal = FoldDelta(Delta, I32);
    BasicBlock *CheckEndBB = B.GetInsertBlock();
    B.CreateBr(JoinBB);
    B.SetInsertPoint(JoinBB);
    PHINode *MaskPhi = B.CreatePHI(I32, 2, "vm.tag.dm");
    MaskPhi->addIncoming(B.getInt32(0), PreBB);
    MaskPhi->addIncoming(MaskVal, CheckEndBB);
    DispatchTagMask = MaskPhi;
  }
  SwitchInst *Switch = nullptr;
  IndirectBrInst *IBr = nullptr;
  if (UseIndirectDispatch) {
    Value *OpUnx = nullptr;
    if (OpCombinedXorVal) {
      Value *RawOpPtr = B.CreateInBoundsGEP(
          CodeTy, ActiveCodePtr,
          {B.getInt32(0), PhysSlot, B.getInt32(RecordBaseOffset)},
          "vm.field");
      Value *RawOp = B.CreateLoad(I32, RawOpPtr, "vm.word");
      Value *MaskVal = B.CreateXor(PcKey, EffOpCombined(), "vm.op.cmask");
      OpUnx = B.CreateXor(RawOp, MaskVal, "vm.op.unx");
      if (DispatchTagMask)
        OpUnx = B.CreateXor(OpUnx, DispatchTagMask, "vm.disp.tag");
    } else {
      Value *DispatchKey = Field(0);
      if (DispatchTagMask)
        DispatchKey = B.CreateXor(DispatchKey, DispatchTagMask, "vm.disp.tag");
      OpUnx = B.CreateXor(DispatchKey, OpXorVal, "vm.op.unx");
    }
    OpUnx = UndoNl32(OpUnx, OpNlKind, OpTQuadVal, OpNlShift, "vm.op.nl");
    Value *OpSub = B.CreateSub(OpUnx, OpAddVal, "vm.op.sub");
    Value *SlotIdx = B.CreateMul(OpSub, OpMulInvVal, "vm.op.disp");
    if (UseThreadedDispatch) {
      Value *SlotOk =
          B.CreateICmpULT(SlotIdx, B.getInt32(HandlerTableLen), "vm.op.slok");
      if (DispPcOk)
        SlotOk = B.CreateAnd(DispPcOk, SlotOk, "vm.op.allok");
      SlotIdx = B.CreateSelect(SlotOk, SlotIdx, B.getInt32(InvalidSlot),
                               "vm.op.sslot");
    }
    Type *PtrTy = PointerType::get(C, 0);
    Type *IdxTy = M.getDataLayout().getIndexType(PtrTy);
    Value *SlotExt = IdxTy == I32 ? SlotIdx : B.CreateZExt(SlotIdx, IdxTy, "vm.hdl.ext");
    Value *HdlPtr = B.CreateInBoundsGEP(HandlerTblTy, Out.HandlerTable,
                                        {ConstantInt::get(IdxTy, 0), SlotExt},
                                        "vm.hdl.ptr");
    Value *TargetAddr = nullptr;
    if (UseRelHandlerTable) {
      LoadInst *RawOff = B.CreateLoad(I32, HdlPtr, "vm.hdl.off");
      RawOff->setAlignment(Align(4));
      Value *DecOff = B.CreateSub(RawOff, RelOffBiasVal, "vm.hdl.doff");
      Value *OffExt =
          IdxTy == I32 ? DecOff : B.CreateSExt(DecOff, IdxTy, "vm.hdl.sext");
      TargetAddr = B.CreateGEP(B.getInt8Ty(), BlockAddress::get(&T, Dispatch),
                               OffExt, "vm.hdl.addr");
    } else {
      TargetAddr = B.CreateLoad(PtrTy, HdlPtr, "vm.hdl.addr");
    }
    if (UseThreadedDispatch) {
      B.CreateStore(PhysSlot, ThPhysSlot);
      B.CreateStore(DispRowPtrOrig, ThRowSlot);
      if (ThPcKeySlot && PcKey)
        B.CreateStore(PcKey, ThPcKeySlot);
      if (UseRegMask) {
        B.CreateStore(DispCnt, ThDispSlot);
        B.CreateStore(StepPhi, ThStepSlot);
        B.CreateStore(TagPhi, ThTagSlot);
      }
      if (UsePathEntangledVpc && DispNextPath)
        B.CreateStore(DispNextPath, ThPathSlot);
    }
    IBr = B.CreateIndirectBr(TargetAddr, HandlerTableLen);
    IBr->addDestination(Invalid);
    Out.HandlerSlots[InvalidSlot] = Invalid;
  } else {
    Value *DispatchKey = Field(0);
    if (DispatchTagMask)
      DispatchKey = B.CreateXor(DispatchKey, DispatchTagMask, "vm.disp.tag");
    if (P.EnableOpaqueDispatch) {
      Value *OpScaled = B.CreateMul(DispatchKey, OpMulVal, "vm.op.scaled");
      Value *OpBiased = B.CreateAdd(OpScaled, OpAddVal, "vm.op.biased");
      DispatchKey = B.CreateXor(OpBiased, OpXorVal, "vm.op.disp");
    }
    Switch = B.CreateSwitch(DispatchKey, Invalid, P.Handlers.size());
  }

  uint64_t DivSeed = Seed ^ UINT64_C(0x564d484449563130);
  if (P.EnableHandlerDiversify)
    nextRandom(DivSeed);
  std::vector<std::array<int64_t, 16>> HandlerCoeffs(P.Handlers.size());
  std::vector<bool> HasCoeffs(P.Handlers.size(), false);

  BasicBlock *SharedRetTagBB = nullptr;
  PHINode *SharedRetTagValPhi = nullptr;
  PHINode *SharedRetTagCurPhi = nullptr;
  BasicBlock *SharedRetFoldBB = nullptr;
  PHINode *SharedRetValPhi = nullptr;
  PHINode *SharedRetDeltaPhi = nullptr;

  auto EnsureSharedRetFoldBB = [&]() {
    if (SharedRetFoldBB)
      return;
    SharedRetFoldBB = BasicBlock::Create(C, "vm.ret.epilogue", &T);
    IRBuilder<> EB(SharedRetFoldBB);
    if (!F.getReturnType()->isVoidTy())
      SharedRetValPhi = EB.CreatePHI(F.getReturnType(), 2, "vm.ret.v");
    if (RetNeedsTag)
      SharedRetDeltaPhi = EB.CreatePHI(I64, 2, "vm.ret.td");
  };
  // Tier 91: Silent data-bound integrity exit for scalar/void returns under
  // `--vm-threaded-dispatch` — folds live invocation state into a plausible
  // corrupted return value via `SharedRetFoldBB` with ZERO `@llvm.trap()`
  // crash-oracle landmarks. Pointer/non-scalar returns remain fail-closed.
  auto isSilentScalarReturnType = [](Type *RTy) -> bool {
    if (RTy->isVoidTy() || RTy->isIntegerTy() || RTy->isFloatTy() ||
        RTy->isDoubleTy())
      return true;
    if (auto *ST = dyn_cast<StructType>(RTy)) {
      if (ST->isOpaque() || ST->getNumElements() == 0 ||
          ST->getNumElements() > RecordWords - 2u)
        return false;
      for (Type *ET : ST->elements())
        if (!ET->isIntegerTy() && !ET->isFloatTy() && !ET->isDoubleTy())
          return false;
      return true;
    }
    if (auto *AT = dyn_cast<ArrayType>(RTy)) {
      Type *ET = AT->getElementType();
      return AT->getNumElements() >= 1 &&
             AT->getNumElements() <= RecordWords - 2u &&
             (ET->isIntegerTy() || ET->isFloatTy() || ET->isDoubleTy());
    }
    return false;
  };
  const bool UseSilentIntegrity =
      (UseThreadedDispatch || P.EnableOpaqueDispatch) &&
      !F.hasFnAttribute(Attribute::NoReturn) &&
      isSilentScalarReturnType(F.getReturnType());
  B.SetInsertPoint(Invalid);
  if (UseSilentIntegrity) {
    Value *S0 = ThStepSlot
                    ? static_cast<Value *>(
                          B.CreateLoad(I64, ThStepSlot, "vm.si.s"))
                    : (RegSaltVal ? RegSaltVal
                                  : ConstantInt::get(I64, nextRandom(ThreadSeed)));
    Value *S1 = ThTagSlot
                    ? static_cast<Value *>(
                          B.CreateLoad(I64, ThTagSlot, "vm.si.t"))
                    : ConstantInt::get(I64, nextRandom(ThreadSeed));
    Value *S2 = ThPhysSlot
                    ? B.CreateZExt(B.CreateLoad(I32, ThPhysSlot, "vm.si.p"),
                                   I64, "vm.si.p64")
                    : ConstantInt::get(I64, 0);
    uint64_t SilentMul = nextRandom(ThreadSeed) | UINT64_C(1);
    uint64_t SilentXor = nextRandom(ThreadSeed) | UINT64_C(1);
    Value *Mix = B.CreateXor(
        B.CreateXor(S0, S1, "vm.si.x0"),
        B.CreateShl(S2, ConstantInt::get(I64, 29), "vm.si.sh"), "vm.si.x1");
    Value *Corrupt64 = B.CreateXor(
        B.CreateMul(Mix, ConstantInt::get(I64, SilentMul), "vm.si.m"),
        ConstantInt::get(I64, SilentXor), "vm.si.v");
    auto MakeSilentScalar = [&](Type *ETy, Value *Seed64) -> Value * {
      if (ETy->isFloatTy() || ETy->isDoubleTy())
        return B.CreateSIToFP(Seed64, ETy, "vm.si.fp");
      unsigned EW = cast<IntegerType>(ETy)->getBitWidth();
      if (EW <= 64)
        return TruncOrSame(Seed64, ETy, "vm.si.i");
      Value *Hi = B.CreateMul(
          Seed64, ConstantInt::get(I64, nextRandom(ThreadSeed) | UINT64_C(1)),
          "vm.si.hi");
      return B.CreateOr(
          B.CreateZExt(Seed64, ETy, "vm.si.lo"),
          B.CreateShl(B.CreateZExt(Hi, ETy, "vm.si.hiz"),
                      ConstantInt::get(ETy, 64), "vm.si.his"),
          "vm.si.i128");
    };
    Type *RTy = F.getReturnType();
    Value *SilentRet = nullptr;
    if (!RTy->isVoidTy()) {
      if (auto *ST = dyn_cast<StructType>(RTy)) {
        SilentRet = PoisonValue::get(RTy);
        for (unsigned K = 0; K != ST->getNumElements(); ++K) {
          Value *Elem64 =
              K == 0 ? Corrupt64
                     : B.CreateXor(Corrupt64,
                                   ConstantInt::get(I64, nextRandom(ThreadSeed)),
                                   "vm.si.se");
          SilentRet = B.CreateInsertValue(
              SilentRet, MakeSilentScalar(ST->getElementType(K), Elem64), {K},
              "vm.si.sv");
        }
      } else if (auto *AT = dyn_cast<ArrayType>(RTy)) {
        SilentRet = PoisonValue::get(RTy);
        for (unsigned K = 0; K != AT->getNumElements(); ++K) {
          Value *Elem64 =
              K == 0 ? Corrupt64
                     : B.CreateXor(Corrupt64,
                                   ConstantInt::get(I64, nextRandom(ThreadSeed)),
                                   "vm.si.ae");
          SilentRet = B.CreateInsertValue(
              SilentRet, MakeSilentScalar(AT->getElementType(), Elem64), {K},
              "vm.si.av");
        }
      } else {
        SilentRet = MakeSilentScalar(RTy, Corrupt64);
      }
    }
    EnsureSharedRetFoldBB();
    if (SharedRetValPhi)
      SharedRetValPhi->addIncoming(SilentRet, Invalid);
    if (SharedRetDeltaPhi)
      SharedRetDeltaPhi->addIncoming(
          B.CreateLShr(Corrupt64, ConstantInt::get(I64, 17), "vm.si.d"),
          Invalid);
    B.CreateBr(SharedRetFoldBB);
  } else {
    // All PC transitions and operands are validated compiler-generated state.
    // No source value can create an arbitrary PC or modify immutable bytecode.
    if (UseIndirectDispatch)
      B.CreateCall(Intrinsic::getOrInsertDeclaration(&M, Intrinsic::trap));
    B.CreateUnreachable();
  }
  auto EnsureSharedRetTagBB = [&]() {
    if (SharedRetTagBB)
      return;
    EnsureSharedRetFoldBB();
    SharedRetTagBB = BasicBlock::Create(C, "vm.ret.tagchk", &T);
    IRBuilder<> TB(SharedRetTagBB);
    SharedRetTagValPhi = TB.CreatePHI(F.getReturnType(), 2, "vm.ret.tv");
    SharedRetTagCurPhi = TB.CreatePHI(I64, 2, "vm.ret.tcur");
  };

  auto EmitReturnCore = [&](Value *RetVal, Type *RetTy,
                            Value *PreTagDelta64 = nullptr) {
    (void)RetTy;
    BasicBlock *FromBB = B.GetInsertBlock();
    if (RetNeedsTag && !PreTagDelta64) {
      EnsureSharedRetTagBB();
      SharedRetTagValPhi->addIncoming(RetVal, FromBB);
      SharedRetTagCurPhi->addIncoming(CurTagVal, FromBB);
      B.CreateBr(SharedRetTagBB);
    } else {
      EnsureSharedRetFoldBB();
      if (SharedRetValPhi)
        SharedRetValPhi->addIncoming(RetVal, FromBB);
      if (SharedRetDeltaPhi)
        SharedRetDeltaPhi->addIncoming(PreTagDelta64, FromBB);
      B.CreateBr(SharedRetFoldBB);
    }
  };

  for (unsigned HIdx = 0; HIdx != P.Handlers.size(); ++HIdx) {
    const Handler &H = P.Handlers[HIdx];
    CurrentHandlerInLoop = H.InHotLoop;
    const char *Name = H.K == Kind::SuperDag ? "vm.super.dag" :
                       H.K == Kind::SuperDagBranch ? "vm.super.dagbr" :
                       H.K == Kind::SuperDagRet ? "vm.super.dagret" :
                       H.K == Kind::SuperBinary ? "vm.super.binary" :
                       H.K == Kind::SuperBranch ? "vm.super.branch" :
                       H.K == Kind::SuperSelect ? "vm.super.select" :
                       H.K == Kind::VLoadMaskedTable ? "vm.mload" :
                       H.K == Kind::SuperLoad ? "vm.super.load" :
                       H.K == Kind::SuperStore ? "vm.super.store" :
                       H.K == Kind::SuperLoadImm ? "vm.super.loadi" :
                       H.K == Kind::SuperStoreImm ? "vm.super.storei" :
                       H.K == Kind::SuperGepCast ? "vm.super.gepc" :
                       H.K == Kind::SuperMemPostInc ? "vm.super.rmw" :
                       H.K == Kind::SuperLoadBranch ? "vm.super.lbr" :
                       H.K == Kind::SuperLoad2Branch ? "vm.super.l2br" :
                       H.K == Kind::SwitchDense ? "vm.sw.dense" :
                       H.K == Kind::BcKeyJump ? "vm.bck.jmp" :
                       H.K == Kind::Invoke ? "vm.invoke" :
                       H.K == Kind::Resume ? "vm.resume" :
                       (H.K == Kind::Operation && H.DiversifyFirst)
                           ? "vm.handler.div"
                           : "vm.handler";
    BasicBlock *Block = BasicBlock::Create(C, Name, &T);
    HandlerBlocks.push_back(Block);
    if (UseIndirectDispatch) {
      IBr->addDestination(Block);
      Out.HandlerSlots[HandlerSlot[HIdx]] = Block;
    } else {
      uint32_t SwitchCaseVal =
          P.EnableOpaqueDispatch ? EncodeOpcode(H.Opcode) : H.Opcode;
      Switch->addCase(B.getInt32(SwitchCaseVal), Block);
    }
    B.SetInsertPoint(Block);
    if (UseThreadedDispatch) {
      CurPhysSlot = B.CreateLoad(I32, ThPhysSlot, "vm.th.phys.ld");
      DispatchRowPtr =
          B.CreateLoad(PointerType::get(C, 0), ThRowSlot, "vm.th.row.ld");
      DispatchPcKey = ThPcKeySlot
                          ? B.CreateLoad(I32, ThPcKeySlot, "vm.th.pck.ld")
                          : nullptr;
      if (UsePathEntangledVpc)
        CurPathVal = B.CreateLoad(I32, ThPathSlot, "vm.th.path.ld");
      if (UseRegMask) {
        DispatchCntVal = B.CreateLoad(I32, ThDispSlot, "vm.th.dc.ld");
        CurNextDisp = B.CreateAdd(DispatchCntVal, B.getInt32(1), "vm.th.dn");
        CurStepVal = B.CreateLoad(I64, ThStepSlot, "vm.th.st.ld");
        CurTagVal = B.CreateLoad(I64, ThTagSlot, "vm.th.tg.ld");
        DispatchPcMix64 = nullptr;
        DispatchPcMix32 = nullptr;
        DispatchCommitMask64 = nullptr;
        if (DispatchPcKey) {
          DispatchPcMix64 = B.CreateXor(
              B.CreateZExt(DispatchPcKey, I64, "vm.th.pc64"), RegSaltShrVal,
              "vm.th.pm64");
          DispatchPcMix32 = B.CreateTrunc(DispatchPcMix64, I32, "vm.th.pm32");
          DispatchCommitMask64 =
              ComputeCommitMask64(DispatchCntVal, DispatchPcMix64, "vm.th");
        }
      }
    } else {
      CurPhysSlot = PhysSlot;
      DispatchRowPtr = DispRowPtrOrig;
      DispatchPcKey = PcKey;
      DispatchCntVal = DispCnt;
      CurNextDisp = NextDisp;
      DispatchPcMix64 = DispPcMix64Orig;
      DispatchPcMix32 = DispPcMix32Orig;
      DispatchCommitMask64 = DispCommitMask64Orig;
      if (UseRegMask) {
        CurStepVal = StepPhi;
        CurTagVal = TagPhi;
      }
    }
    Value *Next = nullptr;
    switch (H.K) {
    case Kind::SuperDag:
    case Kind::SuperDagBranch:
    case Kind::SuperDagRet: {
      if (UseRegMask) {
        // Tier 21: hoist tag integrity verification before ReadAff / Dag.Ops
        // (Storage/NonceStorage/TagCell are unmodified until CommitMaskedStore)
        // so intermediate 64-bit masked shares are never spilled across
        // vm.tag.loop.
        bool NeedTagDelta = false;
        for (const DagOp &Op : H.Dag.Ops) {
          if (!Op.CheckIntegrity)
            continue;
          if (auto *Cmp = dyn_cast<ICmpInst>(Op.Inst)) {
            unsigned UnusedVar = 0;
            const ConstantInt *UnusedCI = nullptr;
            ICmpInst::Predicate Pred = Cmp->getPredicate();
            if (!HasFoldedConstICmp(Cmp, UnusedVar, UnusedCI) &&
                (Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE) &&
                Cmp->getOperand(0)->getType()->isIntegerTy()) {
              NeedTagDelta = true;
              break;
            }
          }
        }
        Value *DagTagDelta64 =
            NeedTagDelta ? EmitTagDelta(/*Compact=*/true, /*ForceInline=*/true)
                         : nullptr;
        Value *DagTagDelta32 =
            DagTagDelta64 ? FoldDelta(DagTagDelta64, I32) : nullptr;

        // Tier 21: detect internal 64-bit dynamic equality comparisons whose
        // operands are single-use internal `(zext(hi32) << 32) | zext(lo32)`
        // packers, so we skip emitting 64-bit shares entirely and compare via
        // 32-bit cross-rotated halves (EmitMaskedValEqCmp64Halves).
        struct DagHalvesEqInfo {
          bool Active = false;
          bool Packed[2] = {false, false};
          int32_t LoRef[2] = {0, 0};
          int32_t HiRef[2] = {0, 0};
        };
        SmallVector<bool, MaxSuperDagOps> SkipDagOp(H.Dag.Ops.size(), false);
        SmallVector<DagHalvesEqInfo, MaxSuperDagOps> HalvesEq(H.Dag.Ops.size());
        if (P.EnableOpaqueDispatch && CanBarrier) {
          SmallVector<unsigned, MaxSuperDagOps> InternalUses(H.Dag.Ops.size(),
                                                             0);
          for (const DagOp &Op : H.Dag.Ops) {
            for (int32_t Ref : Op.OperandRef) {
              if (Ref < 0)
                ++InternalUses[static_cast<size_t>(-1 - Ref)];
            }
          }
          if (!H.Dag.Ops.empty())
            ++InternalUses[H.Dag.Ops.size() - 1];
          for (uint32_t OutIdx : H.Dag.OutputOpIdxs)
            ++InternalUses[OutIdx];

          auto MatchDagPack64 = [&](int32_t Ref, int32_t &LoRef, int32_t &HiRef,
                                    SmallVectorImpl<size_t> &PackNodes) -> bool {
            if (Ref >= 0)
              return false;
            size_t PackIdx = static_cast<size_t>(-1 - Ref);
            if (InternalUses[PackIdx] != 1)
              return false;
            const DagOp &PO = H.Dag.Ops[PackIdx];
            unsigned Opc = PO.Inst->getOpcode();
            if ((Opc != Instruction::Or && Opc != Instruction::Add) ||
                !PO.Inst->getType()->isIntegerTy(64) ||
                PO.OperandRef.size() != 2)
              return false;
            for (unsigned Order = 0; Order != 2; ++Order) {
              int32_t LoZRef = PO.OperandRef[Order];
              int32_t HiShlRef = PO.OperandRef[1 - Order];
              if (LoZRef >= 0 || HiShlRef >= 0)
                continue;
              size_t LoZIdx = static_cast<size_t>(-1 - LoZRef);
              size_t HiShlIdx = static_cast<size_t>(-1 - HiShlRef);
              if (InternalUses[LoZIdx] != 1 || InternalUses[HiShlIdx] != 1)
                continue;
              const DagOp &LoZOp = H.Dag.Ops[LoZIdx];
              if (!isa<ZExtInst>(LoZOp.Inst) || LoZOp.OperandRef.size() != 1 ||
                  !LoZOp.Inst->getOperand(0)->getType()->isIntegerTy(32))
                continue;
              const DagOp &HiShlOp = H.Dag.Ops[HiShlIdx];
              if (HiShlOp.Inst->getOpcode() != Instruction::Shl ||
                  HiShlOp.OperandRef.size() != 1)
                continue;
              auto *Amt = dyn_cast<ConstantInt>(HiShlOp.Inst->getOperand(1));
              if (!Amt || !Amt->equalsInt(32))
                continue;
              int32_t HiZRef = HiShlOp.OperandRef[0];
              if (HiZRef >= 0)
                continue;
              size_t HiZIdx = static_cast<size_t>(-1 - HiZRef);
              if (InternalUses[HiZIdx] != 1)
                continue;
              const DagOp &HiZOp = H.Dag.Ops[HiZIdx];
              if (!isa<ZExtInst>(HiZOp.Inst) || HiZOp.OperandRef.size() != 1 ||
                  !HiZOp.Inst->getOperand(0)->getType()->isIntegerTy(32))
                continue;
              LoRef = LoZOp.OperandRef[0];
              HiRef = HiZOp.OperandRef[0];
              PackNodes.assign({PackIdx, LoZIdx, HiShlIdx, HiZIdx});
              return true;
            }
            return false;
          };

          for (size_t Idx = 0; Idx != H.Dag.Ops.size(); ++Idx) {
            const DagOp &Op = H.Dag.Ops[Idx];
            auto *Cmp = dyn_cast<ICmpInst>(Op.Inst);
            if (!Cmp)
              continue;
            unsigned UnusedVar = 0;
            const ConstantInt *UnusedCI = nullptr;
            if (HasFoldedConstICmp(Cmp, UnusedVar, UnusedCI))
              continue;
            ICmpInst::Predicate Pred = Cmp->getPredicate();
            if ((Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE) ||
                !Cmp->getOperand(0)->getType()->isIntegerTy(64) ||
                Op.OperandRef.size() != 2)
              continue;
            DagHalvesEqInfo Info;
            SmallVector<size_t, 8> AllSkip;
            for (unsigned Side = 0; Side != 2; ++Side) {
              SmallVector<size_t, 4> SideSkip;
              if (MatchDagPack64(Op.OperandRef[Side], Info.LoRef[Side],
                                 Info.HiRef[Side], SideSkip)) {
                Info.Packed[Side] = true;
                Info.Active = true;
                AllSkip.append(SideSkip.begin(), SideSkip.end());
              }
            }
            if (Info.Active) {
              HalvesEq[Idx] = Info;
              for (size_t S : AllSkip)
                SkipDagOp[S] = true;
            }
          }
        }

        const size_t NumOuts = H.Dag.OutputOpIdxs.size();
        Value *MaskState = InitDynMaskState();
        SmallVector<MaskedVal, MaxSuperDagInputs> ExtVals;
        SmallVector<MaskedVal, MaxSuperDagInputs> ExtAddCache;
        ExtVals.reserve(H.Dag.InputTypes.size());
        ExtAddCache.resize(H.Dag.InputTypes.size());
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K) {
          auto [Vk, Bk] = ReadAffField(H.Dag.InputTypes[K],
                                       1 + static_cast<unsigned>(NumOuts + K));
          ExtVals.push_back({Vk, Bk, false});
        }
        SmallVector<MaskedVal, MaxSuperDagOps> IntVals;
        SmallVector<MaskedVal, MaxSuperDagOps> IntBoolCache;
        SmallVector<MaskedVal, MaxSuperDagOps> IntAddCache;
        IntVals.reserve(H.Dag.Ops.size());
        IntBoolCache.resize(H.Dag.Ops.size());
        IntAddCache.resize(H.Dag.Ops.size());
        auto NeedsAddInput = [](const Instruction *Inst, unsigned ArgIdx) {
          unsigned Opc = Inst->getOpcode();
          return (Opc == Instruction::Add || Opc == Instruction::Sub ||
                  Opc == Instruction::Mul) &&
                 ArgIdx < 2;
        };
        auto NeedsBoolInput = [](const Instruction *Inst, unsigned ArgIdx) {
          unsigned Opc = Inst->getOpcode();
          if (Opc == Instruction::Xor || Opc == Instruction::And ||
              Opc == Instruction::Or || Opc == Instruction::ZExt ||
              Opc == Instruction::SExt)
            return true;
          if (Opc == Instruction::LShr || Opc == Instruction::AShr)
            return ArgIdx == 0;
          if (auto *C = dyn_cast<CallInst>(Inst)) {
            Intrinsic::ID ID = scalarIntegerIntrinsic(*C);
            if (ID == Intrinsic::fshl || ID == Intrinsic::fshr)
              return ArgIdx < 2;
            if (ID == Intrinsic::bswap || ID == Intrinsic::bitreverse)
              return ArgIdx == 0;
          }
          return false;
        };
        auto ResolveRaw = [&](int32_t Ref) -> MaskedVal {
          return Ref >= 0 ? ExtVals[static_cast<size_t>(Ref)]
                          : IntVals[static_cast<size_t>(-1 - Ref)];
        };
        auto ResolveFor = [&](int32_t Ref, const Instruction *Consumer,
                              unsigned ArgIdx, bool InLoop) -> MaskedVal {
          if (Ref >= 0) {
            size_t Idx = static_cast<size_t>(Ref);
            if (NeedsAddInput(Consumer, ArgIdx)) {
              if (!ExtAddCache[Idx].A)
                ExtAddCache[Idx] = ToAdd(ExtVals[Idx], MaskState);
              return ExtAddCache[Idx];
            }
            return ExtVals[Idx];
          }
          size_t Idx = static_cast<size_t>(-1 - Ref);
          MaskedVal Base = IntVals[Idx];
          if (NeedsAddInput(Consumer, ArgIdx) && !Base.IsAdd) {
            if (!IntAddCache[Idx].A)
              IntAddCache[Idx] = ToAdd(Base, MaskState);
            return IntAddCache[Idx];
          }
          if (NeedsBoolInput(Consumer, ArgIdx) && Base.IsAdd) {
            if (!IntBoolCache[Idx].A)
              IntBoolCache[Idx] = EnsureBool(Base, MaskState, InLoop);
            return IntBoolCache[Idx];
          }
          return Base;
        };
        DarkProof BranchDarkProof;
        SmallVector<DarkProof, MaxSuperDagOps> IntDarkProofs(H.Dag.Ops.size());
        SmallVector<SmallVector<MaskedVal, 2>, MaxSuperDagOps> IntCmpArgs(
            H.Dag.Ops.size());
        SmallVector<MaskedVal, 4> LastBranchArgs;
        Value *DagFlipCorrupt64 = nullptr;
        for (size_t Idx = 0; Idx != H.Dag.Ops.size(); ++Idx) {
          if (SkipDagOp[Idx]) {
            IntVals.push_back({nullptr, nullptr, false});
            continue;
          }
          const DagOp &Op = H.Dag.Ops[Idx];
          if (HalvesEq[Idx].Active) {
            const DagHalvesEqInfo &Info = HalvesEq[Idx];
            auto ExtractHalves =
                [&](unsigned Side) -> std::pair<MaskedVal, MaskedVal> {
              if (Info.Packed[Side]) {
                return {ResolveRaw(Info.LoRef[Side]),
                        ResolveRaw(Info.HiRef[Side])};
              }
              MaskedVal Full = ResolveRaw(Op.OperandRef[Side]);
              if (Full.IsAdd)
                Full = ToBoolWithMask(Full, NextDynMask(MaskState, I64),
                                      /*Unroll=*/true);
              MaskedVal Lo{B.CreateTrunc(Full.A, I32, "vm.eq.slo"),
                           B.CreateTrunc(Full.B, I32, "vm.eq.smlo"), false};
              MaskedVal Hi{
                  B.CreateTrunc(
                      B.CreateLShr(Full.A, ConstantInt::get(I64, 32),
                                   "vm.eq.shis"),
                      I32, "vm.eq.shi"),
                  B.CreateTrunc(
                      B.CreateLShr(Full.B, ConstantInt::get(I64, 32),
                                   "vm.eq.smhis"),
                      I32, "vm.eq.smhi"),
                  false};
              return {Lo, Hi};
            };
            auto [LLo, LHi] = ExtractHalves(0);
            auto [RLo, RHi] = ExtractHalves(1);
            Value *Cond = EmitMaskedValEqCmp64Halves(
                cast<ICmpInst>(Op.Inst), LLo, LHi, RLo, RHi, MaskState, DivSeed,
                Op.CheckIntegrity ? DagTagDelta32 : nullptr, Op.InLoop);
            Value *M1 = NextDynMask(MaskState, B.getInt1Ty());
            IntVals.push_back(
                {B.CreateXor(Cond, M1, "vm.mcmp.v"), M1, false});
            continue;
          }
          SmallVector<MaskedVal, 4> OpArgs;
          OpArgs.reserve(Op.OperandRef.size());
          bool OpCompact = Op.InLoop || H.InLoop;
          for (unsigned K = 0; K != Op.OperandRef.size(); ++K)
            OpArgs.push_back(ResolveFor(Op.OperandRef[K], Op.Inst, K, OpCompact));
          bool IsTermBranchCmp =
              (H.K == Kind::SuperDagBranch) && (Idx + 1 == H.Dag.Ops.size());
          if (IsTermBranchCmp)
            LastBranchArgs = OpArgs;
          if (isa<ICmpInst>(Op.Inst)) {
            for (const MaskedVal &A : OpArgs) {
              if (IntCmpArgs[Idx].size() < 2)
                IntCmpArgs[Idx].push_back(A);
            }
          }
          const DarkProof *CondDarkPtr = nullptr;
          const ICmpInst *CondCmpPtr = nullptr;
          ArrayRef<MaskedVal> CondCmpArgRef;
          if (isa<SelectInst>(Op.Inst) && !Op.OperandRef.empty() &&
              Op.OperandRef[0] < 0) {
            size_t CIdx = static_cast<size_t>(-1 - Op.OperandRef[0]);
            if (CIdx < IntDarkProofs.size() && IntDarkProofs[CIdx].Delta64)
              CondDarkPtr = &IntDarkProofs[CIdx];
            else if (CIdx < H.Dag.Ops.size() &&
                     isa<ICmpInst>(H.Dag.Ops[CIdx].Inst) &&
                     !IntCmpArgs[CIdx].empty()) {
              CondCmpPtr = cast<ICmpInst>(H.Dag.Ops[CIdx].Inst);
              CondCmpArgRef = IntCmpArgs[CIdx];
            }
          }
          DarkProof *EmitDarkOut =
              IsTermBranchCmp
                  ? &BranchDarkProof
                  : (isa<ICmpInst>(Op.Inst) ? &IntDarkProofs[Idx] : nullptr);
          const std::array<int64_t, 16> *DagAvoid =
              (Op.Diversify && H.Variant > 0 && HasCoeffs[H.PrimaryHandler])
                  ? &HandlerCoeffs[H.PrimaryHandler]
                  : nullptr;
          std::array<int64_t, 16> *DagOutC =
              (Op.Diversify && !HasCoeffs[HIdx]) ? &HandlerCoeffs[HIdx]
                                                 : nullptr;
          IntVals.push_back(EmitMaskedInst(
              Op.Inst, OpArgs, Op.Diversify, Op.CubicICmp, MaskState, DivSeed,
              DagAvoid, DagOutC, Op.CheckIntegrity, &DagTagDelta32, OpCompact,
              EmitDarkOut, CondDarkPtr, CondCmpPtr, CondCmpArgRef,
              &DagFlipCorrupt64));
          if (DagOutC)
            HasCoeffs[HIdx] = true;
        }
        if (H.K == Kind::SuperDagBranch) {
          Value *Cond = UnmaskShare(IntVals.back());
          unsigned TrueW =
              1 + static_cast<unsigned>(NumOuts + H.Dag.InputTypes.size());
          Value *RawTruePC = Field(TrueW);
          Value *RawFalsePC = Field(TrueW + 1);
          Value *BranchNext = nullptr;
          if (UseThreadedDispatch && BranchDarkProof.Delta64) {
            // Tier 71 dark-branch one-way key binding: encrypt the Match PC
            // with the one-way digest delta BEFORE SelectPC so any concolic
            // flip (in lyra_pf_check OR at SelectPC) without C yields a
            // garbage PC that traps at InvalidSlot and corrupts CurTagVal.
            Value *DarkDelta32 =
                B.CreateTrunc(BranchDarkProof.Delta64, I32, "vm.dk.d32");
            Value *BoundTruePC =
                BranchDarkProof.MatchIsTrue
                    ? B.CreateXor(RawTruePC, DarkDelta32, "vm.dk.tpc")
                    : RawTruePC;
            Value *BoundFalsePC =
                !BranchDarkProof.MatchIsTrue
                    ? B.CreateXor(RawFalsePC, DarkDelta32, "vm.dk.fpc")
                    : RawFalsePC;
            BranchNext = SelectPC(Cond, BoundTruePC, BoundFalsePC);
            Value *MatchTaken =
                BranchDarkProof.MatchIsTrue
                    ? Cond
                    : B.CreateXor(Cond, B.getInt1(true), "vm.dk.mt");
            Value *MatchMask64 = B.CreateSub(
                ConstantInt::get(I64, 0),
                B.CreateZExt(MatchTaken, I64, "vm.dk.mz"), "vm.dk.mm");
            if (UseRegMask && CurTagVal) {
              CurTagVal = B.CreateXor(
                  CurTagVal,
                  B.CreateAnd(MatchMask64, BranchDarkProof.Delta64, "vm.dk.tm"),
                  "vm.dk.tag");
            }
            ++Out.DarkBoundBranches;
          } else if (UseThreadedDispatch &&
                     isa<ICmpInst>(H.Dag.Ops.back().Inst) &&
                     DualCheckBranchCount < 8 && LastBranchArgs.size() >= 1) {
            // Tier 71 dual-check anti-concolic guard on non-PF branches:
            // re-derive the predicate across MaskBarrier and compare two
            // independent SelectPC results so a single-instruction flip on
            // Cond, CondCheck, or SelectPC scrambles Next -> InvalidSlot.
            auto *TermCmp = cast<ICmpInst>(H.Dag.Ops.back().Inst);
            Value *Next1 = SelectPC(Cond, RawTruePC, RawFalsePC);
            unsigned VarIdx = 0;
            const ConstantInt *FoldCI = nullptr;
            Value *CondCheck = nullptr;
            if (HasFoldedConstICmp(TermCmp, VarIdx, FoldCI)) {
              CondCheck = EmitBlindedDualCheck(
                  TermCmp, LastBranchArgs[0], MaskedVal{}, FoldCI, VarIdx,
                  MaskState, DivSeed, H.InLoop, "vm.chk.cmp");
            } else if (LastBranchArgs.size() >= 2) {
              CondCheck = EmitBlindedDualCheck(
                  TermCmp, LastBranchArgs[0], LastBranchArgs[1], nullptr, 0,
                  MaskState, DivSeed, H.InLoop, "vm.chk.cmp");
            }
            if (CondCheck) {
              Value *Next2 = SelectPC(
                  CondCheck, MaskBarrier(RawTruePC, "vm.chk.tp"),
                  MaskBarrier(RawFalsePC, "vm.chk.fp"));
              Value *FlipDelta =
                  MaskBarrier(B.CreateXor(Next1, Next2, "vm.chk.dx"),
                              "vm.chk.dxb");
              uint32_t FlipMul32 =
                  static_cast<uint32_t>(nextRandom(ThreadSeed)) | 3u;
              uint64_t FlipTag64 = nextRandom(ThreadSeed) | UINT64_C(1);
              BranchNext = B.CreateXor(
                  Next1,
                  B.CreateMul(FlipDelta, B.getInt32(FlipMul32), "vm.chk.sc"),
                  "vm.chk.next");
              if (UseRegMask && CurTagVal) {
                CurTagVal = B.CreateXor(
                    CurTagVal,
                    B.CreateMul(B.CreateZExt(FlipDelta, I64, "vm.chk.dz"),
                                ConstantInt::get(I64, FlipTag64), "vm.chk.tm"),
                    "vm.chk.tag");
              }
              ++DualCheckBranchCount;
              ++Out.DarkBoundBranches;
            } else {
              BranchNext = Next1;
            }
          } else {
            BranchNext = SelectPC(Cond, RawTruePC, RawFalsePC);
          }
          if (DagFlipCorrupt64) {
            BranchNext = B.CreateXor(
                BranchNext, B.CreateTrunc(DagFlipCorrupt64, I32, "vm.csel.bn"),
                "vm.csel.bnx");
          }
          if (NumOuts == 0) {
            Next = BranchNext;
          } else {
            for (size_t J = 0; J + 1 < NumOuts; ++J) {
              InlineMaskedStore(H.Dag.OutputTypes[J],
                                Field(1 + static_cast<unsigned>(J)),
                                IntVals[H.Dag.OutputOpIdxs[J]]);
            }
            size_t LastOutIdx = H.Dag.OutputOpIdxs.back();
            MaskedVal LastOutMV = IntVals[LastOutIdx];
            if (UseThreadedDispatch && CanBarrier && !H.InLoop &&
                Out.TableReencodeSites < 3 &&
                H.Dag.OutputTypes.back()->isIntegerTy()) {
              unsigned OW =
                  cast<IntegerType>(H.Dag.OutputTypes.back())->getBitWidth();
              if (OW >= 16 && OW <= 64 && (OW % 8) == 0) {
                MaskedVal BShare = EnsureBool(LastOutMV, MaskState, H.InLoop);
                auto [NA, NB] = ReMaskShareViaTables(
                    BShare.A, BShare.B,
                    NextDynMask(MaskState, H.Dag.OutputTypes.back()), 2);
                LastOutMV = {NA, NB, false};
                ++Out.TableReencodeSites;
              }
            }
            unsigned LastOpc = H.Dag.Ops[LastOutIdx].Inst->getOpcode();
            const char *FixName = LastOpc == Instruction::Mul ? "vm.aff.mul.fix"
                                  : LastOpc == Instruction::Add ? "vm.aff.add.fix"
                                  : LastOpc == Instruction::Sub ? "vm.aff.sub.fix"
                                                                : "vm.reg.enc";
            CommitMaskedStore(H.Dag.OutputTypes.back(),
                              Field(static_cast<unsigned>(NumOuts)),
                              LastOutMV, FixName, B.getInt1(true),
                              BranchNext);
          }
        } else if (H.K == Kind::SuperDagRet) {
          MaskedVal RetMV = IntVals.back();
          if (UseThreadedDispatch && CanBarrier &&
              Out.TableReencodeSites < 4 && H.Ty->isIntegerTy()) {
            unsigned RW = cast<IntegerType>(H.Ty)->getBitWidth();
            if (RW >= 16 && RW <= 64 && (RW % 8) == 0) {
              MaskedVal BShare = EnsureBool(RetMV, MaskState, H.InLoop);
              auto [NA, NB] = ReMaskShareViaTables(
                  BShare.A, BShare.B, NextDynMask(MaskState, H.Ty), 4);
              RetMV = {NA, NB, false};
              ++Out.TableReencodeSites;
            }
          }
          Value *RetVal = UnmaskShare(RetMV);
          if (DagFlipCorrupt64) {
            if (DagTagDelta64) {
              DagTagDelta64 =
                  B.CreateXor(DagTagDelta64, DagFlipCorrupt64, "vm.csel.rtd");
            } else if (H.Ty->isIntegerTy()) {
              RetVal = B.CreateXor(
                  RetVal, TruncOrSame(DagFlipCorrupt64, H.Ty, "vm.csel.rv"),
                  "vm.csel.rvx");
            }
          }
          EmitReturnCore(RetVal, H.Ty, DagTagDelta64);
          continue;
        } else {
          for (size_t J = 0; J + 1 < NumOuts; ++J) {
            InlineMaskedStore(H.Dag.OutputTypes[J],
                              Field(1 + static_cast<unsigned>(J)),
                              IntVals[H.Dag.OutputOpIdxs[J]]);
          }
          size_t LastOutIdx = H.Dag.OutputOpIdxs.back();
          MaskedVal LastOutMV = IntVals[LastOutIdx];
          if (UseThreadedDispatch && CanBarrier && !H.InLoop &&
              Out.TableReencodeSites < 3 &&
              H.Dag.OutputTypes.back()->isIntegerTy()) {
            unsigned OW =
                cast<IntegerType>(H.Dag.OutputTypes.back())->getBitWidth();
            if (OW >= 16 && OW <= 64 && (OW % 8) == 0) {
              MaskedVal BShare = EnsureBool(LastOutMV, MaskState, H.InLoop);
              auto [NA, NB] = ReMaskShareViaTables(
                  BShare.A, BShare.B,
                  NextDynMask(MaskState, H.Dag.OutputTypes.back()), 2);
              LastOutMV = {NA, NB, false};
              ++Out.TableReencodeSites;
            }
          }
          unsigned LastOpc = H.Dag.Ops[LastOutIdx].Inst->getOpcode();
          const char *FixName = LastOpc == Instruction::Mul ? "vm.aff.mul.fix"
                                : LastOpc == Instruction::Add ? "vm.aff.add.fix"
                                : LastOpc == Instruction::Sub ? "vm.aff.sub.fix"
                                                              : "vm.reg.enc";
          if (DagFlipCorrupt64) {
            Value *CorruptNext = B.CreateXor(
                FallthroughNext(),
                B.CreateTrunc(DagFlipCorrupt64, I32, "vm.csel.dn"),
                "vm.csel.dnx");
            CommitMaskedStore(H.Dag.OutputTypes.back(),
                              Field(static_cast<unsigned>(NumOuts)),
                              LastOutMV, FixName, B.getInt1(true),
                              CorruptNext);
          } else {
            CommitMaskedStore(H.Dag.OutputTypes.back(),
                              Field(static_cast<unsigned>(NumOuts)),
                              LastOutMV, FixName);
          }
        }
      } else {
        const size_t NumOuts = H.Dag.OutputOpIdxs.size();
        SmallVector<Value *, MaxSuperDagInputs> ExtVals;
        ExtVals.reserve(H.Dag.InputTypes.size());
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          ExtVals.push_back(
              ReadRegField(H.Dag.InputTypes[K],
                           1 + static_cast<unsigned>(NumOuts + K)));
        SmallVector<Value *, MaxSuperDagOps> IntVals;
        IntVals.reserve(H.Dag.Ops.size());
        auto Resolve = [&](int32_t Ref) -> Value * {
          return Ref >= 0 ? ExtVals[static_cast<size_t>(Ref)]
                          : IntVals[static_cast<size_t>(-1 - Ref)];
        };
        for (const DagOp &Op : H.Dag.Ops) {
          Value *Res = nullptr;
          if (Op.Diversify) {
            Res = emitDiversifiedBinary(B, Op.Inst->getOpcode(),
                                        Resolve(Op.OperandRef[0]),
                                        Resolve(Op.OperandRef[1]), DivSeed,
                                        nullptr, nullptr,
                                        P.EnableHandlerNonlinear,
                                        &P.NonlinearDiversifiedHandlers,
                                        /*FreezeOperands=*/true);
          } else if (Op.CubicICmp) {
            auto *Cmp = cast<ICmpInst>(Op.Inst);
            Res = emitCubicEqICmp(B, Cmp->getPredicate(),
                                  Resolve(Op.OperandRef[0]),
                                  Resolve(Op.OperandRef[1]), DivSeed,
                                  /*FreezeOperands=*/true);
          } else {
            Instruction *Clone = Op.Inst->clone();
            Clone->setDebugLoc(DebugLoc());
            Clone->dropDbgRecords();
            if (isMaskedDagOp(*Op.Inst)) {
              Clone->dropPoisonGeneratingFlags();
              Clone->dropUnknownNonDebugMetadata();
            }
            unsigned RefPos = 0;
            for (unsigned O = 0; O != Clone->getNumOperands(); ++O) {
              if (!fixedOperand(*Op.Inst, O) &&
                  !fixedDagShiftOperand(*Op.Inst, O))
                Clone->setOperand(O, Resolve(Op.OperandRef[RefPos++]));
            }
            if (auto *Call = dyn_cast<CallInst>(Clone)) {
              Call->setAttributes(callAttributes(cast<CallInst>(*Op.Inst)));
              if (Call->getTailCallKind() == CallInst::TCK_Tail)
                Call->setTailCallKind(CallInst::TCK_None);
            }
            B.Insert(Clone);
            Res = Clone;
          }
          IntVals.push_back(Res);
        }
        if (H.K == Kind::SuperDagBranch) {
          for (size_t J = 0; J != NumOuts; ++J) {
            WriteRegCore(H.Dag.OutputTypes[J],
                         Field(1 + static_cast<unsigned>(J)),
                         IntVals[H.Dag.OutputOpIdxs[J]], /*IsInit=*/false);
          }
          unsigned TrueW =
              1 + static_cast<unsigned>(NumOuts + H.Dag.InputTypes.size());
          Next = SelectPC(IntVals.back(), Field(TrueW), Field(TrueW + 1));
        } else if (H.K == Kind::SuperDagRet) {
          EmitReturnCore(IntVals.back(), H.Ty);
          continue;
        } else {
          for (size_t J = 0; J + 1 < NumOuts; ++J) {
            WriteRegCore(H.Dag.OutputTypes[J],
                         Field(1 + static_cast<unsigned>(J)),
                         IntVals[H.Dag.OutputOpIdxs[J]], /*IsInit=*/false);
          }
          if (!WriteReg(H.Dag.OutputTypes.back(),
                        Field(static_cast<unsigned>(NumOuts)),
                        IntVals[H.Dag.OutputOpIdxs.back()]))
            Next = FallthroughNext();
        }
      }
      break;
    }
    case Kind::SuperBinary:
    case Kind::SuperBranch:
    case Kind::SuperSelect: {
      if (H.K == Kind::SuperBinary && UseRegMask) {
        Type *Ty = H.Source->getType();
        Value *MaskState = InitDynMaskState();
        auto [V0, B0] = ReadAffField(Ty, 2);
        auto [V1, B1] = ReadAffField(Ty, 3);
        MaskedVal FirstMV = EmitMaskedInst(
            H.Source, {{V0, B0, false}, {V1, B1, false}}, H.DiversifyFirst,
            false, MaskState, DivSeed, nullptr, nullptr);
        auto [VO, BO] = ReadAffField(Ty, 4);
        MaskedVal OtherMV{VO, BO, false};
        MaskedVal LMV = (H.Forward == 0) ? FirstMV : OtherMV;
        MaskedVal RMV = (H.Forward == 0) ? OtherMV : FirstMV;
        MaskedVal OutMV = EmitMaskedInst(H.Second, {LMV, RMV},
                                         H.DiversifySecond, false, MaskState,
                                         DivSeed, nullptr, nullptr);
        unsigned SecOpc = H.Second->getOpcode();
        const char *FixName = SecOpc == Instruction::Mul ? "vm.aff.mul.fix"
                              : SecOpc == Instruction::Add ? "vm.aff.add.fix"
                              : SecOpc == Instruction::Sub ? "vm.aff.sub.fix"
                                                           : "vm.reg.enc";
        CommitMaskedStore(H.Second->getType(), Field(1), OutMV, FixName);
        break;
      }
      Value *FirstVal = nullptr;
      unsigned FoldVarOpIdx = 0;
      const ConstantInt *FoldCI = nullptr;
      DarkProof SuperDarkProof;
      MaskedVal SuperCmpMV0;
      MaskedVal SuperCmpMV1;
      Value *SuperMaskState = nullptr;
      bool SuperCmpIsFoldConst = false;
      auto WrapPlainAsMV = [&](Value *PlainVal) -> MaskedVal {
        if (!SuperMaskState)
          SuperMaskState = InitDynMaskState();
        Value *M = NextDynMask(SuperMaskState, PlainVal->getType());
        return {B.CreateXor(PlainVal, M, "vm.sup.pm"), M, false};
      };
      if (H.K == Kind::SuperBinary && H.DiversifyFirst) {
        Value *Op0 = ReadRegField(H.Source->getOperand(0)->getType(), 2);
        Value *Op1 = ReadRegField(H.Source->getOperand(1)->getType(), 3);
        FirstVal = emitDiversifiedBinary(B, H.Source->getOpcode(), Op0, Op1,
                                         DivSeed, nullptr, nullptr,
                                         P.EnableHandlerNonlinear,
                                         &P.NonlinearDiversifiedHandlers,
                                         P.EnableOpaqueDispatch);
      } else if (HasFoldedConstICmp(H.Source, FoldVarOpIdx, FoldCI)) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        auto [XV, BV] = ReadAffField(OpTy, 2 + FoldVarOpIdx);
        SuperCmpIsFoldConst = true;
        SuperCmpMV0 = {XV, BV, false};
        FirstVal = EmitFoldedConstICmp(
            Cmp, SuperCmpMV0, FoldCI, DivSeed, H.InLoop,
            UseThreadedDispatch ? &SuperDarkProof : nullptr);
      } else if (H.CubicICmp) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        if (IsAffEqCmp(Cmp)) {
          if (Value *RawHom = TryEmitVmRawSlotHomDynEq(
                  Cmp, Field(2), Field(3), DivSeed, H.CheckIntegrity, H.InLoop)) {
            FirstVal = RawHom;
          } else {
            auto [X0, B0] = ReadAffField(OpTy, 2);
            auto [X1, B1] = ReadAffField(OpTy, 3);
            SuperCmpMV0 = {X0, B0, false};
            SuperCmpMV1 = {X1, B1, false};
            FirstVal = EmitMaskedAffEqCmp(Cmp, X0, B0, X1, B1, DivSeed,
                                          /*UseCubic=*/true, H.CheckIntegrity,
                                          H.InLoop);
          }
        } else {
          Value *Op0 = ReadRegField(OpTy, 2);
          Value *Op1 = ReadRegField(OpTy, 3);
          if (UseThreadedDispatch && CanBarrier) {
            SuperCmpMV0 = WrapPlainAsMV(Op0);
            SuperCmpMV1 = WrapPlainAsMV(Op1);
          }
          FirstVal = emitCubicEqICmp(B, Cmp->getPredicate(), Op0, Op1, DivSeed,
                                     P.EnableOpaqueDispatch);
        }
      } else if (IsAffEqCmp(H.Source)) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        if (Value *RawHom = TryEmitVmRawSlotHomDynEq(
                Cmp, Field(2), Field(3), DivSeed, H.CheckIntegrity, H.InLoop)) {
          FirstVal = RawHom;
        } else {
          auto [X0, B0] = ReadAffField(OpTy, 2);
          auto [X1, B1] = ReadAffField(OpTy, 3);
          SuperCmpMV0 = {X0, B0, false};
          SuperCmpMV1 = {X1, B1, false};
          FirstVal = EmitMaskedAffEqCmp(Cmp, X0, B0, X1, B1, DivSeed,
                                        /*UseCubic=*/false, H.CheckIntegrity,
                                        H.InLoop);
        }
      } else if (auto *OrdCmp = dyn_cast<ICmpInst>(H.Source);
                 CanEmitMaskedOrdCmp(OrdCmp)) {
        Type *OpTy = OrdCmp->getOperand(0)->getType();
        auto [X0, B0] = ReadAffField(OpTy, 2);
        auto [X1, B1] = ReadAffField(OpTy, 3);
        SuperMaskState = InitDynMaskState();
        SuperCmpMV0 = {X0, B0, false};
        SuperCmpMV1 = {X1, B1, false};
        FirstVal = EmitMaskedValOrdCmp(
            OrdCmp->getPredicate(), SuperCmpMV0, SuperCmpMV1,
            SuperMaskState, DivSeed, H.InLoop);
      } else {
        Instruction *First = H.Source->clone();
        First->setDebugLoc(DebugLoc());
        First->dropDbgRecords();
        Value *OpsRead[2] = {nullptr, nullptr};
        for (unsigned O = 0; O != 2; ++O) {
          OpsRead[O] =
              ReadRegField(H.Source->getOperand(O)->getType(), 2 + O);
          First->setOperand(O, OpsRead[O]);
        }
        if (UseThreadedDispatch && CanBarrier && isa<ICmpInst>(H.Source) &&
            H.Source->getOperand(0)->getType()->isIntegerTy()) {
          SuperCmpMV0 = WrapPlainAsMV(OpsRead[0]);
          SuperCmpMV1 = WrapPlainAsMV(OpsRead[1]);
        }
        B.Insert(First);
        FirstVal = First;
      }
      auto EmitSuperDualCmp = [&]() -> Value * {
        auto *TermCmp = dyn_cast<ICmpInst>(H.Source);
        if (!TermCmp || !CanBarrier || !SuperCmpMV0.A ||
            !TermCmp->getOperand(0)->getType()->isIntegerTy())
          return nullptr;
        if (SuperCmpIsFoldConst && FoldCI)
          return EmitBlindedDualCheck(TermCmp, SuperCmpMV0, MaskedVal{}, FoldCI,
                                      FoldVarOpIdx, SuperMaskState, DivSeed,
                                      H.InLoop, "vm.schk.cmp");
        if (SuperCmpMV1.A)
          return EmitBlindedDualCheck(TermCmp, SuperCmpMV0, SuperCmpMV1,
                                      nullptr, 0, SuperMaskState, DivSeed,
                                      H.InLoop, "vm.schk.cmp");
        return nullptr;
      };
      if (H.K == Kind::SuperBinary) {
        Value *Other = ReadRegField(H.Second->getType(), 4);
        Value *ResVal = nullptr;
        if (H.DiversifySecond) {
          Value *LHS = (H.Forward == 0) ? FirstVal : Other;
          Value *RHS = (H.Forward == 0) ? Other : FirstVal;
          ResVal = emitDiversifiedBinary(B, H.Second->getOpcode(), LHS, RHS,
                                         DivSeed, nullptr, nullptr,
                                         P.EnableHandlerNonlinear,
                                         &P.NonlinearDiversifiedHandlers,
                                         P.EnableOpaqueDispatch);
        } else {
          Instruction *Second = H.Second->clone();
          Second->setDebugLoc(DebugLoc());
          Second->dropDbgRecords();
          Second->setOperand(H.Forward, FirstVal);
          Second->setOperand(1 - H.Forward, Other);
          B.Insert(Second);
          ResVal = Second;
        }
        if (!WriteReg(H.Second->getType(), Field(1), ResVal))
          Next = FallthroughNext();
      } else if (H.K == Kind::SuperSelect) {
        Type *SelTy = H.Second->getType();
        if (IsAffType(SelTy) || IsMaskedFpType(SelTy)) {
          auto [TV, TB] = ReadAffField(SelTy, 4);
          auto [FV, FB] = ReadAffField(SelTy, 5);
          if (UseThreadedDispatch && SelTy->isIntegerTy()) {
            // Tier 76: eliminate raw CSEL in SuperSelect via branchless
            // bitmask selection + dark-select preimage binding or independent
            // dual-check predicate guard.
            if (SuperDarkProof.Delta64) {
              Value *DarkD =
                  TruncOrSame(SuperDarkProof.Delta64, SelTy, "vm.ssel.dk");
              if (SuperDarkProof.MatchIsTrue)
                TV = B.CreateXor(TV, DarkD, "vm.ssel.dkt");
              else
                FV = B.CreateXor(FV, DarkD, "vm.ssel.dkf");
              if (UseRegMask && CurTagVal) {
                Value *MatchCond = SuperDarkProof.MatchIsTrue
                                       ? FirstVal
                                       : B.CreateNot(FirstVal, "vm.ssel.nm");
                Value *MatchMask64 = B.CreateSub(
                    ConstantInt::get(I64, 0),
                    B.CreateZExt(MatchCond, I64, "vm.ssel.mz"), "vm.ssel.mm");
                CurTagVal = B.CreateXor(
                    CurTagVal,
                    B.CreateAnd(MatchMask64, SuperDarkProof.Delta64,
                                "vm.ssel.tm"),
                    "vm.ssel.tg");
              }
              ++Out.DarkBoundBranches;
            }
            Value *SMask = B.CreateSub(
                ConstantInt::get(SelTy, 0),
                B.CreateZExt(FirstVal, SelTy, "vm.bsel.z"), "vm.bsel.m");
            Value *SelA = B.CreateXor(
                FV,
                B.CreateAnd(SMask, B.CreateXor(TV, FV, "vm.bsel.da"),
                            "vm.bsel.aa"),
                "vm.bsel.r");
            Value *SelB = B.CreateXor(
                FB,
                B.CreateAnd(SMask, B.CreateXor(TB, FB, "vm.bsel.db"),
                            "vm.bsel.ab"),
                "vm.bsel.rb");
            if (!SuperDarkProof.Delta64 && DualCheckSelectCount < 8) {
              if (Value *CondCheck = EmitSuperDualCmp()) {
                Value *FlipBit = B.CreateXor(FirstVal, CondCheck, "vm.csel.fx");
                Value *FlipMask = MaskBarrier(
                    B.CreateSub(ConstantInt::get(I64, 0),
                                B.CreateZExt(FlipBit, I64, "vm.csel.fz"),
                                "vm.csel.fm"),
                    "vm.csel.fmb");
                uint64_t PenTag = nextRandom(ThreadSeed) | UINT64_C(1);
                uint64_t PenVal = nextRandom(ThreadSeed) | UINT64_C(1);
                Value *Corrupt64 = B.CreateAnd(
                    FlipMask, ConstantInt::get(I64, PenTag), "vm.csel.pen");
                if (UseRegMask && CurTagVal)
                  CurTagVal = B.CreateXor(CurTagVal, Corrupt64, "vm.csel.tag");
                SelA = B.CreateXor(
                    SelA,
                    TruncOrSame(B.CreateAnd(FlipMask,
                                            ConstantInt::get(I64, PenVal),
                                            "vm.csel.sv"),
                                SelTy, "vm.csel.svt"),
                    "vm.csel.sa");
                ++DualCheckSelectCount;
                ++Out.DarkBoundBranches;
              }
            }
            EmitBoolCommitJump(SelTy, Field(1), SelA, SelB);
          } else {
            Value *SelA = B.CreateSelect(FirstVal, TV, FV, "vm.aff.sel");
            Value *SelB = B.CreateSelect(FirstVal, TB, FB, "vm.aff.selb");
            EmitBoolCommitJump(SelTy, Field(1), SelA, SelB);
          }
        } else {
          Instruction *Second = H.Second->clone();
          Second->setDebugLoc(DebugLoc());
          Second->dropDbgRecords();
          Second->setOperand(0, FirstVal);
          Second->setOperand(1, ReadRegField(SelTy, 4));
          Second->setOperand(2, ReadRegField(SelTy, 5));
          B.Insert(Second);
          if (!WriteReg(SelTy, Field(1), Second))
            Next = FallthroughNext();
        }
      } else if (P.EnableOpaqueDispatch) {
        Value *TruePC = Field(4);
        Value *FalsePC = Field(5);
        if (UseThreadedDispatch && SuperDarkProof.Delta64) {
          Value *DarkDelta32 =
              B.CreateTrunc(SuperDarkProof.Delta64, I32, "vm.dk.d32");
          Value *BoundTruePC =
              SuperDarkProof.MatchIsTrue
                  ? B.CreateXor(TruePC, DarkDelta32, "vm.dk.tpc")
                  : TruePC;
          Value *BoundFalsePC =
              !SuperDarkProof.MatchIsTrue
                  ? B.CreateXor(FalsePC, DarkDelta32, "vm.dk.fpc")
                  : FalsePC;
          Next = SelectPC(FirstVal, BoundTruePC, BoundFalsePC);
          if (UseRegMask && CurTagVal) {
            Value *MatchCond = SuperDarkProof.MatchIsTrue
                                   ? FirstVal
                                   : B.CreateNot(FirstVal, "vm.dk.nm");
            Value *MatchMask64 = B.CreateSub(
                ConstantInt::get(I64, 0),
                B.CreateZExt(MatchCond, I64, "vm.dk.mz"), "vm.dk.mm");
            CurTagVal = B.CreateXor(
                CurTagVal,
                B.CreateAnd(MatchMask64, SuperDarkProof.Delta64, "vm.dk.tm"),
                "vm.dk.tag");
          }
          ++Out.DarkBoundBranches;
        } else if (UseThreadedDispatch && DualCheckBranchCount < 10) {
          Value *Next1 = SelectPC(FirstVal, TruePC, FalsePC);
          if (Value *CondCheck = EmitSuperDualCmp()) {
            Value *Next2 = SelectPC(
                CondCheck, MaskBarrier(TruePC, "vm.chk.tp"),
                MaskBarrier(FalsePC, "vm.chk.fp"));
            Value *FlipDelta =
                MaskBarrier(B.CreateXor(Next1, Next2, "vm.chk.dx"),
                            "vm.chk.dxb");
            uint32_t FlipMul32 =
                static_cast<uint32_t>(nextRandom(ThreadSeed)) | 3u;
            uint64_t FlipTag64 = nextRandom(ThreadSeed) | UINT64_C(1);
            Next = B.CreateXor(
                Next1,
                B.CreateMul(FlipDelta, B.getInt32(FlipMul32), "vm.chk.sc"),
                "vm.chk.next");
            if (UseRegMask && CurTagVal) {
              CurTagVal = B.CreateXor(
                  CurTagVal,
                  B.CreateMul(B.CreateZExt(FlipDelta, I64, "vm.chk.dz"),
                              ConstantInt::get(I64, FlipTag64), "vm.chk.tm"),
                  "vm.chk.tag");
            }
            ++DualCheckBranchCount;
            ++Out.DarkBoundBranches;
          } else {
            Next = Next1;
          }
        } else {
          Next = SelectPC(FirstVal, TruePC, FalsePC);
        }
      } else {
        Instruction *Second = H.Second->clone();
        Second->setDebugLoc(DebugLoc());
        Second->dropDbgRecords();
        Value *TruePC = Field(4);
        Value *FalsePC = Field(5);
        auto *Branch = cast<CondBrInst>(Second);
        Branch->setCondition(FirstVal);
        BasicBlock *Taken = BasicBlock::Create(C, "vm.taken", &T);
        BasicBlock *NotTaken = BasicBlock::Create(C, "vm.not_taken", &T);
        Branch->setSuccessor(0, Taken);
        Branch->setSuccessor(1, NotTaken);
        B.Insert(Branch);
        B.SetInsertPoint(Taken);
        B.CreateBr(Dispatch);
        PC->addIncoming(TruePC, Taken);
        B.SetInsertPoint(NotTaken);
        B.CreateBr(Dispatch);
        PC->addIncoming(FalsePC, NotTaken);
        continue;
      }
      break;
    }
    case Kind::VLoadMaskedTable: {
      const MaskedTableDesc &Desc = P.MaskedTables[H.Forward];
      IntegerType *ElemITy = Desc.ElemTy;
      unsigned EW = ElemITy->getBitWidth();
      uint64_t EMask = EW >= 64 ? ~uint64_t{0} : ((uint64_t{1} << EW) - 1u);
      uint32_t OrigLen = static_cast<uint32_t>(Desc.PlainEntries.size());
      uint32_t P2 = 2u;
      while (P2 < OrigLen && P2 < 256u)
        P2 <<= 1u;
      uint32_t RowMask = P2 - 1u;

      uint64_t TSeed = Seed ^ (uint64_t{H.Forward + 1u} * UINT64_C(0x9e3779b97f4a7c15)) ^
                       UINT64_C(0x4d5441424c453641);
      uint32_t RowMul = static_cast<uint32_t>(nextRandom(TSeed)) | 1u;
      uint32_t RowAdd = static_cast<uint32_t>(nextRandom(TSeed));
      uint32_t RowXor = static_cast<uint32_t>(nextRandom(TSeed));
      uint64_t KeyMul = nextRandom(TSeed) | UINT64_C(1);
      uint64_t KeySalt = nextRandom(TSeed) | UINT64_C(1);
      uint64_t RowNonce = nextRandom(TSeed) | UINT64_C(1);
      uint64_t OutMul = nextRandom(TSeed) | UINT64_C(1);
      uint64_t OutSalt = nextRandom(TSeed) | UINT64_C(1);

      // Build permuted, per-row nonlinear index-coupled encrypted `.rodata` table.
      SmallVector<uint64_t, 64> EncRows(P2, 0u);
      SmallVector<bool, 64> Filled(P2, false);
      auto HostRowKey = [&](uint32_t PR) -> uint64_t {
        uint64_t X = (uint64_t{PR} * KeyMul) ^ KeySalt;
        uint64_t TVal = (X * (2u * X + 1u)) ^ (X >> 13u);
        return (TVal ^ RowNonce) & EMask;
      };
      for (uint32_t K = 0; K != OrigLen; ++K) {
        uint32_t PR = ((K * RowMul + RowAdd) ^ RowXor) & RowMask;
        EncRows[PR] = (Desc.PlainEntries[K] ^ HostRowKey(PR)) & EMask;
        Filled[PR] = true;
      }
      for (uint32_t PR = 0; PR != P2; ++PR) {
        if (!Filled[PR])
          EncRows[PR] = nextRandom(TSeed) & EMask;
      }
      SmallVector<Constant *, 64> ConstRows;
      ConstRows.reserve(P2);
      for (uint32_t PR = 0; PR != P2; ++PR)
        ConstRows.push_back(ConstantInt::get(ElemITy, EncRows[PR]));
      ArrayType *MTblTy = ArrayType::get(ElemITy, P2);
      std::string MTName =
          "__rt_mt_" + utohexstr(static_cast<uint32_t>(nextRandom(TSeed)), true);
      auto *MTGV = new GlobalVariable(M, MTblTy, true, GlobalValue::PrivateLinkage,
                                      ConstantArray::get(MTblTy, ConstRows), MTName);
      MTGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
      MTGV->setAlignment(M.getDataLayout().getABITypeAlign(ElemITy));
      Out.ExtraGlobals.push_back(MTGV);

      Value *DstIdx = Field(1);
      Value *RawIdx = ReadReg(H.Ty2, Field(2));
      Value *Idx32 = RawIdx->getType() == I32
                         ? RawIdx
                         : (cast<IntegerType>(RawIdx->getType())->getBitWidth() < 32
                                ? B.CreateZExt(RawIdx, I32, "vm.mt.iz")
                                : B.CreateTrunc(RawIdx, I32, "vm.mt.it"));
      Value *InB = B.CreateICmpULT(Idx32, B.getInt32(OrigLen), "vm.mt.ok");
      Value *InBMask =
          B.CreateSub(B.getInt32(0), B.CreateZExt(InB, I32, "vm.mt.okz"), "vm.mt.okm");
      Value *SafeIdx = B.CreateAnd(Idx32, InBMask, "vm.mt.sidx");

      Value *RMulV = MaskBarrier(B.getInt32(RowMul), "vm.mt.rm");
      Value *RAddV = MaskBarrier(B.getInt32(RowAdd), "vm.mt.ra");
      Value *RXorV = MaskBarrier(B.getInt32(RowXor), "vm.mt.rx");
      Value *PR32 = B.CreateAnd(
          B.CreateXor(B.CreateAdd(B.CreateMul(SafeIdx, RMulV, "vm.mt.p0"), RAddV,
                                  "vm.mt.p1"),
                      RXorV, "vm.mt.p2"),
          B.getInt32(RowMask), "vm.mt.pr");
      Type *PIdxTy = M.getDataLayout().getIndexType(PointerType::get(C, 0));
      Value *PRIdx = PIdxTy == I32 ? PR32 : B.CreateZExt(PR32, PIdxTy, "vm.mt.pi");
      Value *EPtr = B.CreateInBoundsGEP(
          MTblTy, MTGV, {ConstantInt::get(PIdxTy, 0), PRIdx}, "vm.mt.ep");
      LoadInst *EncVal = B.CreateLoad(ElemITy, EPtr, "vm.mt.ev");
      EncVal->setAlignment(M.getDataLayout().getABITypeAlign(ElemITy));

      Value *PR64 = B.CreateZExt(PR32, I64, "vm.mt.pr64");
      Value *KMulV = MaskBarrier(ConstantInt::get(I64, KeyMul), "vm.mt.km");
      Value *KSaltV = MaskBarrier(ConstantInt::get(I64, KeySalt), "vm.mt.ks");
      Value *RNonceV = MaskBarrier(ConstantInt::get(I64, RowNonce), "vm.mt.rn");
      Value *XV = B.CreateXor(B.CreateMul(PR64, KMulV, "vm.mt.x0"), KSaltV, "vm.mt.x1");
      Value *TwoX1 = B.CreateAdd(B.CreateShl(XV, ConstantInt::get(I64, 1)),
                                 ConstantInt::get(I64, 1), "vm.mt.2x1");
      Value *TVal = B.CreateXor(B.CreateMul(XV, TwoX1, "vm.mt.t0"),
                                B.CreateLShr(XV, ConstantInt::get(I64, 13)), "vm.mt.t1");
      Value *RowKey64 = B.CreateXor(TVal, RNonceV, "vm.mt.rk64");
      Value *RowKey = TruncOrSame(RowKey64, ElemITy, "vm.mt.rk");

      if (IsMaskedPoolType(ElemITy) && RegSaltVal) {
        Value *FreshM64 = MaskBarrier(
            B.CreateXor(B.CreateMul(RegSaltVal, ConstantInt::get(I64, OutMul)),
                        ConstantInt::get(I64, OutSalt)),
            "vm.mt.fm");
        Value *FreshM = TruncOrSame(FreshM64, ElemITy, "vm.mt.fmt");
        Value *ShareA = B.CreateXor(EncVal, FreshM, "vm.mt.sa");
        Value *ShareB = B.CreateXor(RowKey, FreshM, "vm.mt.sb");
        EmitBoolCommitJump(ElemITy, DstIdx, ShareA, ShareB);
        continue;
      }
      Value *PlainV = B.CreateXor(EncVal, RowKey, "vm.mt.pl");
      if (WriteReg(ElemITy, DstIdx, PlainV))
        continue;
      EmitNextTransition(FallthroughNext(), CurNextDisp, CurStepVal, CurTagVal,
                         /*AllowThreaded=*/true, /*PathEntangled=*/true);
      continue;
    }
    case Kind::SuperLoad:
    case Kind::SuperStore: {
      Instruction *GepClone = H.Source->clone();
      GepClone->setDebugLoc(DebugLoc());
      GepClone->dropDbgRecords();
      GepClone->dropUnknownNonDebugMetadata();
      if (H.PreBinOp) {
        GepClone->setOperand(
            0, ReadReg(H.Source->getOperand(0)->getType(), Field(2)));
        Value *Lhs = ReadReg(H.PreBinOp->getOperand(0)->getType(), Field(3));
        Value *Rhs = ReadReg(H.PreBinOp->getOperand(1)->getType(), Field(4));
        Instruction *BoClone = H.PreBinOp->clone();
        BoClone->setDebugLoc(DebugLoc());
        BoClone->dropDbgRecords();
        BoClone->dropPoisonGeneratingFlags();
        BoClone->dropUnknownNonDebugMetadata();
        BoClone->setOperand(0, Lhs);
        BoClone->setOperand(1, Rhs);
        B.Insert(BoClone);
        Value *IdxVal = BoClone;
        if (H.PreCast) {
          Instruction *CastClone = H.PreCast->clone();
          CastClone->setDebugLoc(DebugLoc());
          CastClone->dropDbgRecords();
          CastClone->dropPoisonGeneratingFlags();
          CastClone->dropUnknownNonDebugMetadata();
          CastClone->setOperand(0, BoClone);
          B.Insert(CastClone);
          IdxVal = CastClone;
        }
        GepClone->setOperand(1, IdxVal);
      } else {
        for (unsigned O = 0; O != GepClone->getNumOperands(); ++O)
          if (!fixedOperand(*H.Source, O)) {
            if (O == 1 && H.PreCast) {
              Instruction *CastClone = H.PreCast->clone();
              CastClone->setDebugLoc(DebugLoc());
              CastClone->dropDbgRecords();
              CastClone->dropPoisonGeneratingFlags();
              CastClone->dropUnknownNonDebugMetadata();
              CastClone->setOperand(
                  0, ReadReg(H.PreCast->getOperand(0)->getType(), Field(3)));
              B.Insert(CastClone);
              GepClone->setOperand(1, CastClone);
            } else {
              GepClone->setOperand(
                  O, ReadReg(H.Source->getOperand(O)->getType(), Field(2 + O)));
            }
          }
      }
      B.Insert(GepClone);
      Instruction *MemClone = H.Second->clone();
      MemClone->setDebugLoc(DebugLoc());
      MemClone->dropDbgRecords();
      MemClone->dropUnknownNonDebugMetadata();
      if (H.K == Kind::SuperLoad) {
        MemClone->setOperand(0, GepClone);
        B.Insert(MemClone);
        Value *OutVal = MemClone;
        if (H.PostCast) {
          Instruction *PostClone = H.PostCast->clone();
          PostClone->setDebugLoc(DebugLoc());
          PostClone->dropDbgRecords();
          PostClone->dropPoisonGeneratingFlags();
          PostClone->dropUnknownNonDebugMetadata();
          PostClone->setOperand(0, MemClone);
          B.Insert(PostClone);
          OutVal = PostClone;
        }
        if (!WriteReg(OutVal->getType(), Field(1), OutVal))
          Next = FallthroughNext();
      } else {
        auto *St = cast<StoreInst>(H.Second);
        MemClone->setOperand(
            0, ReadReg(St->getValueOperand()->getType(), Field(1)));
        MemClone->setOperand(1, GepClone);
        B.Insert(MemClone);
        Next = FallthroughNext();
      }
      break;
    }
    case Kind::SuperLoadImm:
    case Kind::SuperStoreImm: {
      Instruction *GepClone = H.Source->clone();
      GepClone->setDebugLoc(DebugLoc());
      GepClone->dropDbgRecords();
      GepClone->dropUnknownNonDebugMetadata();
      GepClone->setOperand(
          0, ReadReg(H.Source->getOperand(0)->getType(), Field(2)));
      Value *OffImm = B.CreateSExtOrTrunc(
          Field(3), H.Source->getOperand(1)->getType(), "vm.gep.off");
      GepClone->setOperand(1, OffImm);
      B.Insert(GepClone);
      Instruction *MemClone = H.Second->clone();
      MemClone->setDebugLoc(DebugLoc());
      MemClone->dropDbgRecords();
      MemClone->dropUnknownNonDebugMetadata();
      if (H.K == Kind::SuperLoadImm) {
        MemClone->setOperand(0, GepClone);
        B.Insert(MemClone);
        Value *OutVal = MemClone;
        if (H.PostCast) {
          Instruction *PostClone = H.PostCast->clone();
          PostClone->setDebugLoc(DebugLoc());
          PostClone->dropDbgRecords();
          PostClone->dropUnknownNonDebugMetadata();
          PostClone->setOperand(0, MemClone);
          B.Insert(PostClone);
          OutVal = PostClone;
        }
        if (!WriteReg(OutVal->getType(), Field(1), OutVal))
          Next = FallthroughNext();
      } else {
        auto *St = cast<StoreInst>(H.Second);
        MemClone->setOperand(
            0, ReadReg(St->getValueOperand()->getType(), Field(1)));
        MemClone->setOperand(1, GepClone);
        B.Insert(MemClone);
        Next = FallthroughNext();
      }
      break;
    }
    case Kind::SuperGepCast: {
      Value *BasePtr = ReadReg(H.Second->getOperand(0)->getType(), Field(2));
      Value *RawIdx = ReadReg(H.Source->getOperand(0)->getType(), Field(3));
      Instruction *CastClone = H.Source->clone();
      CastClone->setDebugLoc(DebugLoc());
      CastClone->dropDbgRecords();
      CastClone->dropUnknownNonDebugMetadata();
      CastClone->setOperand(0, RawIdx);
      B.Insert(CastClone);
      Instruction *GepClone = H.Second->clone();
      GepClone->setDebugLoc(DebugLoc());
      GepClone->dropDbgRecords();
      GepClone->dropUnknownNonDebugMetadata();
      GepClone->setOperand(0, BasePtr);
      GepClone->setOperand(1, CastClone);
      B.Insert(GepClone);
      if (!WriteReg(GepClone->getType(), Field(1), GepClone))
        Next = FallthroughNext();
      break;
    }
    case Kind::SuperMemPostInc: {
      Value *Ptr = ReadReg(H.Ty2, Field(2));
      Value *OldVal =
          B.CreateAlignedLoad(H.Ty, Ptr, Align(H.LoadAlign), "vm.rmw.ld");
      Value *Delta = B.CreateSExtOrTrunc(Field(3), H.Ty, "vm.rmw.imm");
      Value *NewVal = B.CreateAdd(OldVal, Delta, "vm.rmw.add");
      B.CreateAlignedStore(NewVal, Ptr, Align(H.LoadAlign));
      if (!WriteReg(H.Ty, Field(1), OldVal))
        Next = FallthroughNext();
      break;
    }
    case Kind::SuperLoadBranch:
    case Kind::SuperLoad2Branch: {
      Type *IdxTy = M.getDataLayout().getIndexType(H.Ty2);
      auto EmitByteOffLoad = [&](Value *BaseRegIdx, Value *OffWord) -> Value * {
        Value *BasePtr = ReadReg(H.Ty2, BaseRegIdx);
        Value *OffIdx = B.CreateSExtOrTrunc(OffWord, IdxTy, "vm.lbr.off");
        Value *Addr = B.CreateGEP(B.getInt8Ty(), BasePtr, OffIdx, "vm.lbr.gep");
        return B.CreateAlignedLoad(H.Ty, Addr, Align(H.LoadAlign), "vm.lbr.ld");
      };
      auto *Cmp = cast<ICmpInst>(H.Source);
      Value *Cond = nullptr;
      if (H.K == Kind::SuperLoad2Branch) {
        Value *V0 = EmitByteOffLoad(Field(1), Field(2));
        Value *V1 = EmitByteOffLoad(Field(3), Field(4));
        Value *Lbr2MaskState = nullptr;
        MaskedVal Lbr2MV0;
        MaskedVal Lbr2MV1;
        if (IsAffEqCmp(Cmp)) {
          bool LeanMask = H.InLoop && !H.CheckIntegrity &&
                          cast<IntegerType>(H.Ty)->getBitWidth() <= 16;
          Lbr2MaskState = LeanMask ? nullptr : InitDynMaskState();
          Value *M0 = LeanMask ? TruncOrSame(CurStepVal, H.Ty, "vm.lbr.m0")
                               : NextDynMask(Lbr2MaskState, H.Ty);
          Value *M1 = LeanMask ? TruncOrSame(GetPcMix64(), H.Ty, "vm.lbr.m1")
                               : NextDynMask(Lbr2MaskState, H.Ty);
          Lbr2MV0 = {B.CreateXor(V0, M0, "vm.lbr.l"), M0, false};
          Lbr2MV1 = {B.CreateXor(V1, M1, "vm.lbr.r"), M1, false};
          Value *TD32 = (H.CheckIntegrity && UseRegMask)
                            ? FoldDelta(EmitTagDelta(), I32)
                            : nullptr;
          Cond = EmitMaskedValEqCmp(Cmp, Lbr2MV0, Lbr2MV1, Lbr2MaskState,
                                    DivSeed, H.CubicICmp, TD32, H.InLoop);
        } else if (CanEmitMaskedOrdCmp(Cmp)) {
          Lbr2MaskState = InitDynMaskState();
          Value *M0 = NextDynMask(Lbr2MaskState, H.Ty);
          Value *M1 = NextDynMask(Lbr2MaskState, H.Ty);
          Lbr2MV0 = {B.CreateXor(V0, M0, "vm.lbr.ol"), M0, false};
          Lbr2MV1 = {B.CreateXor(V1, M1, "vm.lbr.or"), M1, false};
          Cond = EmitMaskedValOrdCmp(Cmp->getPredicate(), Lbr2MV0, Lbr2MV1,
                                     Lbr2MaskState, DivSeed, H.InLoop);
        } else if (H.CubicICmp) {
          Cond = emitCubicEqICmp(B, Cmp->getPredicate(), V0, V1, DivSeed,
                                 P.EnableOpaqueDispatch);
        } else {
          Cond = B.CreateICmp(Cmp->getPredicate(), V0, V1, "vm.lbr.cmp");
        }
        Value *TruePC = Field(5);
        Value *FalsePC = Field(6);
        if (UseThreadedDispatch && CanBarrier && H.Ty->isIntegerTy() &&
            DualCheckBranchCount < 12) {
          if (!Lbr2MV0.A) {
            if (!Lbr2MaskState)
              Lbr2MaskState = InitDynMaskState();
            Value *M0 = NextDynMask(Lbr2MaskState, H.Ty);
            Value *M1 = NextDynMask(Lbr2MaskState, H.Ty);
            Lbr2MV0 = {B.CreateXor(V0, M0, "vm.lbr.dl"), M0, false};
            Lbr2MV1 = {B.CreateXor(V1, M1, "vm.lbr.dr"), M1, false};
          }
          Value *Next1 = SelectPC(Cond, TruePC, FalsePC);
          Value *CondCheck = EmitBlindedDualCheck(
              Cmp, Lbr2MV0, Lbr2MV1, nullptr, 0, Lbr2MaskState, DivSeed,
              H.InLoop, "vm.lbr.chk.c");
          if (CondCheck) {
            Value *Next2 = SelectPC(CondCheck, MaskBarrier(TruePC, "vm.lbr.tp"),
                                    MaskBarrier(FalsePC, "vm.lbr.fp"));
            Value *FlipDelta = MaskBarrier(
                B.CreateXor(Next1, Next2, "vm.lbr.dx"), "vm.lbr.dxb");
            uint32_t FlipMul32 =
                static_cast<uint32_t>(nextRandom(ThreadSeed)) | 3u;
            uint64_t FlipTag64 = nextRandom(ThreadSeed) | UINT64_C(1);
            Next = B.CreateXor(
                Next1,
                B.CreateMul(FlipDelta, B.getInt32(FlipMul32), "vm.lbr.sc"),
                "vm.lbr.next");
            if (UseRegMask && CurTagVal) {
              CurTagVal = B.CreateXor(
                  CurTagVal,
                  B.CreateMul(B.CreateZExt(FlipDelta, I64, "vm.lbr.dz"),
                              ConstantInt::get(I64, FlipTag64), "vm.lbr.tm"),
                  "vm.lbr.tag");
            }
            ++DualCheckBranchCount;
            ++Out.DarkBoundBranches;
          } else {
            Next = Next1;
          }
        } else {
          Next = SelectPC(Cond, TruePC, FalsePC);
        }
      } else {
        Value *VL = EmitByteOffLoad(Field(1), Field(2));
        unsigned FoldVarOpIdx = 0;
        const ConstantInt *FoldCI = nullptr;
        DarkProof LbrDarkProof;
        MaskedVal LbrMV0;
        MaskedVal LbrMV1;
        Value *LbrMaskState = nullptr;
        bool LbrIsFoldConst = false;
        if (HasFoldedConstICmp(Cmp, FoldVarOpIdx, FoldCI)) {
          bool LeanMask =
              H.InLoop &&
              !lyra::pfEligibleConstant(
                  cast<IntegerType>(H.Ty)->getBitWidth(),
                  FoldCI->getZExtValue()) &&
              UseRegMask && CanBarrier;
          LbrMaskState = LeanMask ? nullptr : InitDynMaskState();
          Value *M0 = LeanMask ? TruncOrSame(CurStepVal, H.Ty, "vm.lbr.m0")
                               : NextDynMask(LbrMaskState, H.Ty);
          LbrIsFoldConst = true;
          LbrMV0 = {B.CreateXor(VL, M0, "vm.lbr.l"), M0, false};
          Cond = EmitFoldedConstICmp(
              Cmp, LbrMV0, FoldCI, DivSeed, H.InLoop,
              UseThreadedDispatch ? &LbrDarkProof : nullptr);
        } else if (IsAffEqCmp(Cmp)) {
          auto [OX, OB] = ReadAff(H.Ty, Field(3));
          bool LeanMask = H.InLoop && !H.CheckIntegrity &&
                          cast<IntegerType>(H.Ty)->getBitWidth() <= 16;
          LbrMaskState = LeanMask ? nullptr : InitDynMaskState();
          Value *M0 = LeanMask ? TruncOrSame(CurStepVal, H.Ty, "vm.lbr.m0")
                               : NextDynMask(LbrMaskState, H.Ty);
          MaskedVal LMV{B.CreateXor(VL, M0, "vm.lbr.l"), M0, false};
          MaskedVal OMV{OX, OB, false};
          LbrMV0 = H.Forward == 0 ? LMV : OMV;
          LbrMV1 = H.Forward == 0 ? OMV : LMV;
          Value *TD32 = (H.CheckIntegrity && UseRegMask)
                            ? FoldDelta(EmitTagDelta(), I32)
                            : nullptr;
          Cond = EmitMaskedValEqCmp(Cmp, LbrMV0, LbrMV1, LbrMaskState, DivSeed,
                                    H.CubicICmp, TD32, H.InLoop);
        } else if (CanEmitMaskedOrdCmp(Cmp)) {
          auto [OX, OB] = ReadAff(H.Ty, Field(3));
          LbrMaskState = InitDynMaskState();
          Value *M0 = NextDynMask(LbrMaskState, H.Ty);
          MaskedVal LMV{B.CreateXor(VL, M0, "vm.lbr.ol"), M0, false};
          MaskedVal OMV{OX, OB, false};
          LbrMV0 = H.Forward == 0 ? LMV : OMV;
          LbrMV1 = H.Forward == 0 ? OMV : LMV;
          Cond = EmitMaskedValOrdCmp(Cmp->getPredicate(), LbrMV0, LbrMV1,
                                     LbrMaskState, DivSeed, H.InLoop);
        } else {
          Value *Other = ReadReg(H.Ty, Field(3));
          Value *LHS = H.Forward == 0 ? VL : Other;
          Value *RHS = H.Forward == 0 ? Other : VL;
          if (UseThreadedDispatch && CanBarrier && H.Ty->isIntegerTy()) {
            LbrMaskState = InitDynMaskState();
            Value *M0 = NextDynMask(LbrMaskState, H.Ty);
            Value *M1 = NextDynMask(LbrMaskState, H.Ty);
            LbrMV0 = {B.CreateXor(LHS, M0, "vm.lbr.pl"), M0, false};
            LbrMV1 = {B.CreateXor(RHS, M1, "vm.lbr.pr"), M1, false};
          }
          Cond = H.CubicICmp
                     ? emitCubicEqICmp(B, Cmp->getPredicate(), LHS, RHS,
                                       DivSeed, P.EnableOpaqueDispatch)
                     : B.CreateICmp(Cmp->getPredicate(), LHS, RHS,
                                    "vm.lbr.cmp");
        }
        Value *TruePC = Field(4);
        Value *FalsePC = Field(5);
        if (UseThreadedDispatch && LbrDarkProof.Delta64) {
          Value *DarkDelta32 =
              B.CreateTrunc(LbrDarkProof.Delta64, I32, "vm.lbr.dk32");
          Value *BoundTruePC =
              LbrDarkProof.MatchIsTrue
                  ? B.CreateXor(TruePC, DarkDelta32, "vm.lbr.dkt")
                  : TruePC;
          Value *BoundFalsePC =
              !LbrDarkProof.MatchIsTrue
                  ? B.CreateXor(FalsePC, DarkDelta32, "vm.lbr.dkf")
                  : FalsePC;
          Next = SelectPC(Cond, BoundTruePC, BoundFalsePC);
          if (UseRegMask && CurTagVal) {
            Value *MatchCond = LbrDarkProof.MatchIsTrue
                                   ? Cond
                                   : B.CreateNot(Cond, "vm.lbr.dknm");
            Value *MatchMask64 = B.CreateSub(
                ConstantInt::get(I64, 0),
                B.CreateZExt(MatchCond, I64, "vm.lbr.dkmz"), "vm.lbr.dkmm");
            CurTagVal = B.CreateXor(
                CurTagVal,
                B.CreateAnd(MatchMask64, LbrDarkProof.Delta64, "vm.lbr.dktm"),
                "vm.lbr.dktag");
          }
          ++Out.DarkBoundBranches;
        } else if (UseThreadedDispatch && CanBarrier && H.Ty->isIntegerTy() &&
                   DualCheckBranchCount < 12 && LbrMV0.A) {
          Value *Next1 = SelectPC(Cond, TruePC, FalsePC);
          Value *CondCheck = nullptr;
          if (LbrIsFoldConst && FoldCI) {
            CondCheck = EmitBlindedDualCheck(Cmp, LbrMV0, MaskedVal{}, FoldCI,
                                             FoldVarOpIdx, LbrMaskState,
                                             DivSeed, H.InLoop,
                                             "vm.lbr.chk.cmp");
          } else if (LbrMV1.A) {
            CondCheck = EmitBlindedDualCheck(Cmp, LbrMV0, LbrMV1, nullptr, 0,
                                             LbrMaskState, DivSeed, H.InLoop,
                                             "vm.lbr.chk.cmp");
          }
          if (CondCheck) {
            Value *Next2 = SelectPC(CondCheck, MaskBarrier(TruePC, "vm.lbr.tp"),
                                    MaskBarrier(FalsePC, "vm.lbr.fp"));
            Value *FlipDelta = MaskBarrier(
                B.CreateXor(Next1, Next2, "vm.lbr.dx"), "vm.lbr.dxb");
            uint32_t FlipMul32 =
                static_cast<uint32_t>(nextRandom(ThreadSeed)) | 3u;
            uint64_t FlipTag64 = nextRandom(ThreadSeed) | UINT64_C(1);
            Next = B.CreateXor(
                Next1,
                B.CreateMul(FlipDelta, B.getInt32(FlipMul32), "vm.lbr.sc"),
                "vm.lbr.next");
            if (UseRegMask && CurTagVal) {
              CurTagVal = B.CreateXor(
                  CurTagVal,
                  B.CreateMul(B.CreateZExt(FlipDelta, I64, "vm.lbr.dz"),
                              ConstantInt::get(I64, FlipTag64), "vm.lbr.tm"),
                  "vm.lbr.tag");
            }
            ++DualCheckBranchCount;
            ++Out.DarkBoundBranches;
          } else {
            Next = Next1;
          }
        } else {
          Next = SelectPC(Cond, TruePC, FalsePC);
        }
      }
      break;
    }
    case Kind::Operation: {
      if (CanEmitMaskedOperation(H.Source)) {
        Value *MaskState = InitDynMaskState();
        SmallVector<MaskedVal, 4> OpArgs;
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O) {
          if (!fixedOperand(*H.Source, O)) {
            auto [VO, BO] =
                ReadAffField(H.Source->getOperand(O)->getType(), 2 + O);
            OpArgs.push_back({VO, BO, false});
          }
        }
        const std::array<int64_t, 16> *Avoid =
            (H.DiversifyFirst && H.Variant > 0 && HasCoeffs[H.PrimaryHandler])
                ? &HandlerCoeffs[H.PrimaryHandler]
                : nullptr;
        MaskedVal Res = EmitMaskedInst(
            H.Source, OpArgs, H.DiversifyFirst, false, MaskState, DivSeed,
            Avoid, H.DiversifyFirst ? &HandlerCoeffs[HIdx] : nullptr);
        if (H.DiversifyFirst)
          HasCoeffs[HIdx] = true;
        unsigned Opc = H.Source->getOpcode();
        const char *FixName = Opc == Instruction::Mul ? "vm.aff.mul.fix"
                              : Opc == Instruction::Add ? "vm.aff.add.fix"
                              : Opc == Instruction::Sub ? "vm.aff.sub.fix"
                                                        : "vm.reg.enc";
        CommitMaskedStore(H.Source->getType(), Field(1), Res, FixName);
        break;
      }
      if (H.DiversifyFirst) {
        Value *LHS = ReadRegField(H.Source->getOperand(0)->getType(), 2);
        Value *RHS = ReadRegField(H.Source->getOperand(1)->getType(), 3);
        const std::array<int64_t, 16> *Avoid =
            (H.Variant > 0 && HasCoeffs[H.PrimaryHandler])
                ? &HandlerCoeffs[H.PrimaryHandler]
                : nullptr;
        Value *Res = emitDiversifiedBinary(B, H.Source->getOpcode(), LHS, RHS,
                                           DivSeed, Avoid,
                                           &HandlerCoeffs[HIdx],
                                           P.EnableHandlerNonlinear,
                                           &P.NonlinearDiversifiedHandlers,
                                           P.EnableOpaqueDispatch);
        HasCoeffs[HIdx] = true;
        if (!WriteReg(H.Source->getType(), Field(1), Res))
          Next = FallthroughNext();
        break;
      }
      {
        unsigned FoldVarOpIdx = 0;
        const ConstantInt *FoldCI = nullptr;
        if (HasFoldedConstICmp(H.Source, FoldVarOpIdx, FoldCI)) {
          auto *Cmp = cast<ICmpInst>(H.Source);
          Type *OpTy = Cmp->getOperand(0)->getType();
          auto [XV, BV] = ReadAffField(OpTy, 2 + FoldVarOpIdx);
          Value *Res = EmitFoldedConstICmp(Cmp, {XV, BV, false}, FoldCI,
                                           DivSeed, H.InLoop);
          if (!WriteReg(Cmp->getType(), Field(1), Res))
            Next = FallthroughNext();
          break;
        }
      }
      if (H.CubicICmp) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        Value *Res = nullptr;
        if (IsAffEqCmp(Cmp)) {
          if (Value *RawHom = TryEmitVmRawSlotHomDynEq(
                  Cmp, Field(2), Field(3), DivSeed, H.CheckIntegrity, H.InLoop)) {
            Res = RawHom;
          } else {
            auto [X0, B0] = ReadAffField(OpTy, 2);
            auto [X1, B1] = ReadAffField(OpTy, 3);
            Res = EmitMaskedAffEqCmp(Cmp, X0, B0, X1, B1, DivSeed,
                                     /*UseCubic=*/true, H.CheckIntegrity,
                                     H.InLoop);
          }
        } else {
          Value *LHS = ReadRegField(OpTy, 2);
          Value *RHS = ReadRegField(OpTy, 3);
          Res = emitCubicEqICmp(B, Cmp->getPredicate(), LHS, RHS, DivSeed,
                                P.EnableOpaqueDispatch);
        }
        if (!WriteReg(Cmp->getType(), Field(1), Res))
          Next = FallthroughNext();
        break;
      }
      if (IsAffEqCmp(H.Source)) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        Value *Res = TryEmitVmRawSlotHomDynEq(Cmp, Field(2), Field(3), DivSeed,
                                              H.CheckIntegrity, H.InLoop);
        if (!Res) {
          auto [X0, B0] = ReadAffField(OpTy, 2);
          auto [X1, B1] = ReadAffField(OpTy, 3);
          Res = EmitMaskedAffEqCmp(Cmp, X0, B0, X1, B1, DivSeed,
                                   /*UseCubic=*/false, H.CheckIntegrity,
                                   H.InLoop);
        }
        if (!WriteReg(Cmp->getType(), Field(1), Res))
          Next = FallthroughNext();
        break;
      }
      if (auto *OrdCmp = dyn_cast<ICmpInst>(H.Source);
          CanEmitMaskedOrdCmp(OrdCmp)) {
        Type *OpTy = OrdCmp->getOperand(0)->getType();
        auto [X0, B0] = ReadAffField(OpTy, 2);
        auto [X1, B1] = ReadAffField(OpTy, 3);
        Value *OrdMaskState = InitDynMaskState();
        Value *Res = EmitMaskedValOrdCmp(
            OrdCmp->getPredicate(), {X0, B0, false}, {X1, B1, false},
            OrdMaskState, DivSeed, H.InLoop);
        if (!WriteReg(OrdCmp->getType(), Field(1), Res))
          Next = FallthroughNext();
        break;
      }
      // Anti-trace scaled division/remainder for 8/16/32-bit `udiv`/`urem`/
      // `sdiv`/`srem`: widen to `i64` and apply a live per-invocation, per-PC
      // random odd 15-bit scale `s` (plus 15-bit quotient shift `k` for
      // unsigned) so neither `rax` (dividend) nor `rcx` (divisor) ever holds
      // plaintext at the hardware `div`/`idiv` instruction (`0` overflow for
      // all `u32`/`i32` inputs; exact divide-by-zero semantics when `d == 0`).
      if (UseRegMask && CanBarrier && isa<BinaryOperator>(H.Source) &&
          (H.Source->getOpcode() == Instruction::UDiv ||
           H.Source->getOpcode() == Instruction::URem ||
           H.Source->getOpcode() == Instruction::SDiv ||
           H.Source->getOpcode() == Instruction::SRem) &&
          IsAffType(H.Source->getType()) &&
          cast<IntegerType>(H.Source->getType())->getBitWidth() <= 32) {
        auto *DivTy = cast<IntegerType>(H.Source->getType());
        unsigned Opc = H.Source->getOpcode();
        bool IsUnsigned =
            (Opc == Instruction::UDiv || Opc == Instruction::URem);
        bool IsRem = (Opc == Instruction::URem || Opc == Instruction::SRem);
        auto [XA, XB] = ReadAffField(DivTy, 2);
        auto [DA, DB] = ReadAffField(DivTy, 3);
        Value *XPlain = B.CreateXor(XA, XB, "vm.div.xp");
        Value *DPlain = B.CreateXor(DA, DB, "vm.div.dp");
        Value *PcMix64 = GetPcMix64();
        uint64_t MixM1 = nextRandom(DivSeed) | UINT64_C(1);
        uint64_t MixM2 = nextRandom(DivSeed) | UINT64_C(1);
        Value *SBase = B.CreateXor(
            B.CreateMul(RegSaltVal, ConstantInt::get(I64, MixM1), "vm.div.sm"),
            PcMix64, "vm.div.sb");
        Value *Scale = MaskBarrier(
            B.CreateOr(B.CreateAnd(SBase, ConstantInt::get(I64, 0x7fff),
                                   "vm.div.sa"),
                       ConstantInt::get(I64, 1), "vm.div.s"),
            "vm.div.sbar");
        Value *Res = nullptr;
        if (IsUnsigned) {
          Value *KBase = B.CreateXor(
              B.CreateLShr(B.CreateMul(RegSaltVal, ConstantInt::get(I64, MixM2),
                                       "vm.div.km"),
                           ConstantInt::get(I64, 17), "vm.div.ks"),
              PcMix64, "vm.div.kb");
          Value *ShiftK = MaskBarrier(
              B.CreateOr(B.CreateAnd(KBase, ConstantInt::get(I64, 0x7fff),
                                     "vm.div.ka"),
                         ConstantInt::get(I64, 1), "vm.div.k"),
              "vm.div.kbar");
          Value *X64 = B.CreateZExt(XPlain, I64, "vm.div.x64");
          Value *D64 = B.CreateZExt(DPlain, I64, "vm.div.d64");
          Value *DScaled =
              MaskBarrier(B.CreateMul(D64, Scale, "vm.div.ds"), "vm.div.dsb");
          Value *XScaled = MaskBarrier(
              B.CreateAdd(B.CreateMul(X64, Scale, "vm.div.xs"),
                          B.CreateMul(ShiftK, DScaled, "vm.div.kd"),
                          "vm.div.xn"),
              "vm.div.xnb");
          Value *QShift = B.CreateUDiv(XScaled, DScaled, "vm.div.qs");
          Value *Q64 = B.CreateSub(QShift, ShiftK, "vm.div.q64");
          Value *Q = B.CreateTrunc(Q64, DivTy, "vm.div.q");
          Res = IsRem ? B.CreateSub(XPlain, B.CreateMul(Q, DPlain, "vm.div.qd"),
                                    "vm.div.r")
                      : Q;
        } else {
          Value *X64 = B.CreateSExt(XPlain, I64, "vm.div.x64");
          Value *D64 = B.CreateSExt(DPlain, I64, "vm.div.d64");
          Value *DScaled =
              MaskBarrier(B.CreateMul(D64, Scale, "vm.div.ds"), "vm.div.dsb");
          Value *XScaled =
              MaskBarrier(B.CreateMul(X64, Scale, "vm.div.xs"), "vm.div.xsb");
          Value *Q64 = B.CreateSDiv(XScaled, DScaled, "vm.div.q64");
          Value *Q = B.CreateTrunc(Q64, DivTy, "vm.div.q");
          Res = IsRem ? B.CreateSub(XPlain, B.CreateMul(Q, DPlain, "vm.div.qd"),
                                    "vm.div.r")
                      : Q;
        }
        if (!WriteReg(DivTy, Field(1), Res))
          Next = FallthroughNext();
        break;
      }
      Instruction *Clone = H.Source->clone();
      Clone->setDebugLoc(DebugLoc());
      Clone->dropDbgRecords();
      for (unsigned O = 0; O != Clone->getNumOperands(); ++O)
        if (!fixedOperand(*H.Source, O, P.EnableOpaqueDispatch))
          Clone->setOperand(
              O, ReadRegField(H.Source->getOperand(O)->getType(), 2 + O));
      if (auto *Call = dyn_cast<CallInst>(Clone)) {
        Call->setAttributes(callAttributes(cast<CallInst>(*H.Source)));
        if (Call->getTailCallKind() == CallInst::TCK_Tail)
          Call->setTailCallKind(CallInst::TCK_None);
      }
      B.Insert(Clone);
      if (Clone->getType()->isVoidTy() ||
          !WriteReg(Clone->getType(), Field(1), Clone))
        Next = FallthroughNext();
      break;
    }
    case Kind::AggCall: {
      Instruction *Clone = H.Source->clone();
      Clone->setDebugLoc(DebugLoc());
      Clone->dropDbgRecords();
      auto *Call = cast<CallInst>(Clone);
      unsigned DstCount = aggFlatCount(Call->getType(), P.EnableOpaqueDispatch);
      unsigned WordPos = 1 + DstCount;
      for (unsigned O = 0; O != Call->getNumOperands(); ++O) {
        if (fixedOperand(*H.Source, O, P.EnableOpaqueDispatch))
          continue;
        Type *OpTy = H.Source->getOperand(O)->getType();
        if (safeFlatAggregateType(OpTy, P.EnableOpaqueDispatch)) {
          Value *Agg = PoisonValue::get(OpTy);
          for (unsigned K = 0; K != aggNumElements(OpTy); ++K) {
            Value *FV = ReadRegField(aggElementType(OpTy, K), WordPos++);
            Agg = B.CreateInsertValue(Agg, FV, {K}, "vm.acall.arg");
          }
          Call->setOperand(O, Agg);
        } else {
          Call->setOperand(O, ReadRegField(OpTy, WordPos++));
        }
      }
      Call->setAttributes(callAttributes(cast<CallInst>(*H.Source)));
      if (Call->getTailCallKind() == CallInst::TCK_Tail)
        Call->setTailCallKind(CallInst::TCK_None);
      B.Insert(Call);
      if (Call->getType()->isVoidTy()) {
        Next = FallthroughNext();
      } else if (safeFlatAggregateType(Call->getType(),
                                       P.EnableOpaqueDispatch)) {
        unsigned N = aggNumElements(Call->getType());
        for (unsigned K = 0; K + 1 < N; ++K) {
          Value *FV = B.CreateExtractValue(Call, {K}, "vm.acall.ret");
          WriteRegCore(aggElementType(Call->getType(), K), Field(1 + K), FV,
                       /*IsInit=*/false);
        }
        Value *LastFV = B.CreateExtractValue(Call, {N - 1}, "vm.acall.ret");
        if (!WriteReg(aggElementType(Call->getType(), N - 1), Field(1 + N - 1),
                      LastFV))
          Next = FallthroughNext();
      } else {
        if (!WriteReg(Call->getType(), Field(1), Call))
          Next = FallthroughNext();
      }
      break;
    }
    case Kind::Copy: {
      if (IsAffType(H.Ty) || IsMaskedFpType(H.Ty)) {
        auto [SV, SB] = ReadAffField(H.Ty, 2);
        EmitBoolCommitJump(H.Ty, Field(1), SV, SB);
      } else {
        Value *V = ReadRegField(H.Ty, 2);
        if (!WriteReg(H.Ty, Field(1), V))
          Next = FallthroughNext();
      }
      break;
    }
    case Kind::CopyJump: {
      if (IsAffType(H.Ty) || IsMaskedFpType(H.Ty)) {
        auto [SV, SB] = ReadAffField(H.Ty, 2);
        EmitBoolCommitJump(H.Ty, Field(1), SV, SB);
      } else {
        Value *V = ReadRegField(H.Ty, 2);
        if (!WriteReg(H.Ty, Field(1), V))
          Next = Field(3);
      }
      break;
    }
    case Kind::Copy2:
    case Kind::Copy2Jump: {
      Value *Dst0 = Field(1);
      Value *Dst1 = Field(3);
      Value *S0A = nullptr, *S0B = nullptr, *V0 = nullptr;
      Value *S1A = nullptr, *S1B = nullptr, *V1 = nullptr;
      if (IsAffType(H.Ty) || IsMaskedFpType(H.Ty))
        std::tie(S0A, S0B) = ReadAffField(H.Ty, 2);
      else
        V0 = ReadRegField(H.Ty, 2);
      if (IsAffType(H.Ty2) || IsMaskedFpType(H.Ty2))
        std::tie(S1A, S1B) = ReadAffField(H.Ty2, 4);
      else
        V1 = ReadRegField(H.Ty2, 4);
      if (S0A) {
        if (!OutlinedWriteShares(H.Ty, Dst0, S0A, S0B)) {
          AffWrite W0 = BeginWriteB(H.Ty, Dst0, /*IsInit=*/false);
          Value *M0 =
              MaskBarrier(B.CreateXor(S0A, W0.BW, "vm.cp2.m1"), "vm.cp2.m1b");
          Value *Enc0 = B.CreateXor(M0, S0B, "vm.reg.enc");
          FinishWriteX(H.Ty, Dst0, Enc0, W0.BiasedBNT, W0.CurStep,
                       /*AdvanceStep=*/true, W0.SlotKey, W0.AddM, nullptr,
                       W0.Rot);
        }
      } else {
        WriteRegCore(H.Ty, Dst0, V0, /*IsInit=*/false);
      }
      if (S1A) {
        EmitBoolCommitJump(H.Ty2, Dst1, S1A, S1B);
      } else if (!WriteReg(H.Ty2, Dst1, V1)) {
        Next = (H.K == Kind::Copy2Jump) ? Field(5) : FallthroughNext();
      }
      break;
    }
    case Kind::Copy3:
    case Kind::Copy3Jump: {
      Value *Dst0 = Field(1);
      Value *Dst1 = Field(3);
      Value *Dst2 = Field(5);
      Value *S0A = nullptr, *S0B = nullptr, *V0 = nullptr;
      Value *S1A = nullptr, *S1B = nullptr, *V1 = nullptr;
      Value *S2A = nullptr, *S2B = nullptr, *V2 = nullptr;
      if (IsAffType(H.Ty) || IsMaskedFpType(H.Ty))
        std::tie(S0A, S0B) = ReadAffField(H.Ty, 2);
      else
        V0 = ReadRegField(H.Ty, 2);
      if (IsAffType(H.Ty2) || IsMaskedFpType(H.Ty2))
        std::tie(S1A, S1B) = ReadAffField(H.Ty2, 4);
      else
        V1 = ReadRegField(H.Ty2, 4);
      if (IsAffType(H.Ty3) || IsMaskedFpType(H.Ty3))
        std::tie(S2A, S2B) = ReadAffField(H.Ty3, 6);
      else
        V2 = ReadRegField(H.Ty3, 6);
      if (S0A) {
        if (!OutlinedWriteShares(H.Ty, Dst0, S0A, S0B)) {
          AffWrite W0 = BeginWriteB(H.Ty, Dst0, /*IsInit=*/false);
          Value *M0 =
              MaskBarrier(B.CreateXor(S0A, W0.BW, "vm.cp3.m0"), "vm.cp3.m0b");
          Value *Enc0 = B.CreateXor(M0, S0B, "vm.reg.enc");
          FinishWriteX(H.Ty, Dst0, Enc0, W0.BiasedBNT, W0.CurStep,
                       /*AdvanceStep=*/true, W0.SlotKey, W0.AddM, nullptr,
                       W0.Rot);
        }
      } else {
        WriteRegCore(H.Ty, Dst0, V0, /*IsInit=*/false);
      }
      if (S1A) {
        if (!OutlinedWriteShares(H.Ty2, Dst1, S1A, S1B)) {
          AffWrite W1 = BeginWriteB(H.Ty2, Dst1, /*IsInit=*/false);
          Value *M1 =
              MaskBarrier(B.CreateXor(S1A, W1.BW, "vm.cp3.m1"), "vm.cp3.m1b");
          Value *Enc1 = B.CreateXor(M1, S1B, "vm.reg.enc");
          FinishWriteX(H.Ty2, Dst1, Enc1, W1.BiasedBNT, W1.CurStep,
                       /*AdvanceStep=*/true, W1.SlotKey, W1.AddM, nullptr,
                       W1.Rot);
        }
      } else {
        WriteRegCore(H.Ty2, Dst1, V1, /*IsInit=*/false);
      }
      if (S2A) {
        EmitBoolCommitJump(H.Ty3, Dst2, S2A, S2B);
      } else if (!WriteReg(H.Ty3, Dst2, V2)) {
        Next = (H.K == Kind::Copy3Jump) ? Field(7) : FallthroughNext();
      }
      break;
    }
    case Kind::Jump:
      Next = Field(2);
      break;
    case Kind::BcKeyJump: {
      Value *OpKind = Field(1);
      Value *Imm = Field(2);
      Value *TargetPC = Field(3);
      if (UseMemberBcKey) {
        BasicBlock *LoadBB = BasicBlock::Create(C, "vm.bck.ent", &T);
        BasicBlock *ClrBB = BasicBlock::Create(C, "vm.bck.clr", &T);
        BasicBlock *PushBB = BasicBlock::Create(C, "vm.bck.push", &T);
        BasicBlock *PopBB = BasicBlock::Create(C, "vm.bck.pop", &T);
        BasicBlock *DoneBB = BasicBlock::Create(C, "vm.bck.done", &T);
        SwitchInst *KSw = B.CreateSwitch(OpKind, ClrBB, 4);
        KSw->addCase(B.getInt32(0), LoadBB);
        KSw->addCase(B.getInt32(1), ClrBB);
        KSw->addCase(B.getInt32(2), PushBB);
        KSw->addCase(B.getInt32(3), PopBB);

        B.SetInsertPoint(LoadBB);
        Value *EntK = T.getArg(3);
        B.CreateBr(DoneBB);

        B.SetInsertPoint(ClrBB);
        Value *ZeroK = B.getInt32(0);
        B.CreateBr(DoneBB);

        B.SetInsertPoint(PushBB);
        Value *CurK = B.CreateLoad(I32, BcKeySlot, "vm.bck.cur.ld");
        Value *Dep = B.CreateLoad(I32, BcKeyDepth, "vm.bck.dep.ld");
        Value *Idx = B.CreateAnd(Dep, B.getInt32(15), "vm.bck.idx");
        Value *StkPtr = B.CreateInBoundsGEP(
            BcKeyStack->getAllocatedType(), BcKeyStack,
            {B.getInt32(0), Idx}, "vm.bck.sp");
        B.CreateStore(CurK, StkPtr);
        B.CreateStore(B.CreateAdd(Dep, B.getInt32(1), "vm.bck.dn"), BcKeyDepth);
        Value *PushK = B.CreateXor(CurK, Imm, "vm.bck.px");
        B.CreateBr(DoneBB);

        B.SetInsertPoint(PopBB);
        Value *PDep = B.CreateLoad(I32, BcKeyDepth, "vm.bck.pdep");
        Value *NDep = B.CreateSub(PDep, B.getInt32(1), "vm.bck.nd");
        B.CreateStore(NDep, BcKeyDepth);
        Value *PIdx = B.CreateAnd(NDep, B.getInt32(15), "vm.bck.pidx");
        Value *PStkPtr = B.CreateInBoundsGEP(
            BcKeyStack->getAllocatedType(), BcKeyStack,
            {B.getInt32(0), PIdx}, "vm.bck.psp");
        Value *PopK = B.CreateLoad(I32, PStkPtr, "vm.bck.popk");
        B.CreateBr(DoneBB);

        B.SetInsertPoint(DoneBB);
        PHINode *NewKPhi = B.CreatePHI(I32, 4, "vm.bck.new");
        NewKPhi->addIncoming(EntK, LoadBB);
        NewKPhi->addIncoming(ZeroK, ClrBB);
        NewKPhi->addIncoming(PushK, PushBB);
        NewKPhi->addIncoming(PopK, PopBB);
        BcKeyPoolUpdateAnchor = B.CreateStore(NewKPhi, BcKeySlot);
        BcKeyPoolUpdateVal = NewKPhi;
      }
      Next = TargetPC;
      break;
    }
    case Kind::Branch: {
      Value *TruePC = Field(3);
      Value *FalsePC = Field(4);
      if (UseThreadedDispatch && CanBarrier && UseRegMask &&
          DualCheckBranchCount < 12) {
        // Tier 80: standalone Kind::Branch dual-check + CurTagVal coupling.
        // Reads the masked i1 VReg as two Boolean shares (CA, CB), computes
        // Cond1 = CA ^ CB and an independent barriered Cond2 = (~CA) ^ (~CB),
        // then scrambles Next -> InvalidSlot and CurTagVal on any flip.
        auto [CA, CB] = ReadAff(B.getInt1Ty(), Field(2));
        Value *Cond1 = B.CreateXor(CA, CB, "vm.br.c1");
        Value *Next1 = SelectPC(Cond1, TruePC, FalsePC);
        Value *Cond2 = B.CreateXor(
            MaskBarrier(B.CreateNot(CA, "vm.br.na"), "vm.br.nab"),
            MaskBarrier(B.CreateNot(CB, "vm.br.nb"), "vm.br.nbb"), "vm.br.c2");
        Value *Next2 = SelectPC(Cond2, MaskBarrier(TruePC, "vm.br.tp"),
                                MaskBarrier(FalsePC, "vm.br.fp"));
        Value *FlipDelta =
            MaskBarrier(B.CreateXor(Next1, Next2, "vm.br.dx"), "vm.br.dxb");
        uint32_t FlipMul32 =
            static_cast<uint32_t>(nextRandom(ThreadSeed)) | 3u;
        uint64_t FlipTag64 = nextRandom(ThreadSeed) | UINT64_C(1);
        Next = B.CreateXor(
            Next1, B.CreateMul(FlipDelta, B.getInt32(FlipMul32), "vm.br.sc"),
            "vm.br.next");
        if (CurTagVal) {
          CurTagVal = B.CreateXor(
              CurTagVal,
              B.CreateMul(B.CreateZExt(FlipDelta, I64, "vm.br.dz"),
                          ConstantInt::get(I64, FlipTag64), "vm.br.tm"),
              "vm.br.tag");
        }
        ++DualCheckBranchCount;
        ++Out.DarkBoundBranches;
      } else {
        Value *Condition = ReadReg(B.getInt1Ty(), Field(2));
        Next = SelectPC(Condition, TruePC, FalsePC);
      }
      break;
    }
    case Kind::SwitchCase: {
      Value *Selector = nullptr;
      Value *SelB = nullptr;
      if (IsAffType(H.Ty)) {
        std::tie(Selector, SelB) = ReadAff(H.Ty, Field(2));
      } else {
        Selector = ReadReg(H.Ty, Field(2));
      }
      Value *Low = B.CreateZExt(Field(3), B.getInt64Ty());
      Value *High = B.CreateZExt(Field(4), B.getInt64Ty());
      Value *Bits = B.CreateOr(Low, B.CreateShl(High, B.getInt64(32)));
      Value *Immediate = B.CreateZExtOrTrunc(Bits, H.Ty);
      Value *RawLhs = Selector;
      Value *RawImm = Immediate;
      if (SelB) {
        Selector = B.CreateXor(Selector, Immediate, "vm.aff.sw.lhs");
        Immediate = B.CreateXor(SelB, AffA(H.Ty), "vm.aff.sw.imm");
      }
      Value *Matches =
          (P.EnableHandlerNonlinear && P.EnableOpaqueDispatch &&
           H.Ty->isIntegerTy() &&
           cast<IntegerType>(H.Ty)->getBitWidth() >= 8 &&
           cast<IntegerType>(H.Ty)->getBitWidth() <= 64)
              ? emitCubicEqICmp(B, ICmpInst::ICMP_EQ, Selector, Immediate,
                                DivSeed, /*FreezeOperands=*/true)
              : B.CreateICmpEQ(Selector, Immediate);
      Value *MatchPC = Field(5);
      Value *MissPC = Field(6);
      if (UseThreadedDispatch && CanBarrier && H.Ty->isIntegerTy() &&
          DualCheckBranchCount < 12) {
        // Tier 79: zero-plaintext split-share affine dual-check on SwitchCase
        // (`(A + SaltK)*Odd == (Imm + SaltK)*Odd - B*Odd` mod 2^W) so neither
        // PlainSel nor RawImm unmasks while flipping scrambles Next -> trap.
        Value *Next1 = SelectPC(Matches, MatchPC, MissPC);
        auto *SwITy = cast<IntegerType>(H.Ty);
        unsigned SW = SwITy->getBitWidth();
        uint64_t SWMask = SW == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << SW) - 1);
        uint64_t SaltK = nextRandom(ThreadSeed) & SWMask;
        uint64_t OddM = (nextRandom(ThreadSeed) | UINT64_C(1)) & SWMask;
        if (OddM == 1)
          OddM = 3 & SWMask;
        Value *SwMS = InitDynMaskState();
        MaskedVal SelMV =
            SelB ? MaskedVal{RawLhs, B.CreateXor(SelB, AffA(H.Ty), "vm.sw.b"),
                             false}
                 : MaskedVal{B.CreateXor(RawLhs, NextDynMask(SwMS, SwITy),
                                         "vm.sw.pa"),
                             nullptr, false};
        if (!SelMV.B) {
          Value *M = NextDynMask(SwMS, SwITy);
          SelMV = {B.CreateXor(RawLhs, M, "vm.sw.pa"), M, false};
        }
        MaskedVal SelA = ToAdd(SelMV, SwMS);
        Value *SaltV = ConstantInt::get(SwITy, SaltK);
        Value *OddV = ConstantInt::get(SwITy, OddM);
        Value *SI = MaskBarrier(
            B.CreateMul(B.CreateAdd(SelA.A, SaltV, "vm.sw.sx"), OddV,
                        "vm.sw.sm"),
            "vm.sw.sb");
        Value *II = MaskBarrier(
            B.CreateSub(
                B.CreateMul(B.CreateAdd(RawImm, SaltV, "vm.sw.ix"), OddV,
                            "vm.sw.im"),
                B.CreateMul(SelA.B, OddV, "vm.sw.bm"), "vm.sw.is"),
            "vm.sw.ib");
        Value *MatchCheck = B.CreateICmpEQ(SI, II, "vm.sw.chk");
        Value *Next2 = SelectPC(MatchCheck, MaskBarrier(MatchPC, "vm.sw.mp"),
                                MaskBarrier(MissPC, "vm.sw.xp"));
        Value *FlipDelta =
            MaskBarrier(B.CreateXor(Next1, Next2, "vm.sw.dx"), "vm.sw.dxb");
        uint32_t FlipMul32 =
            static_cast<uint32_t>(nextRandom(ThreadSeed)) | 3u;
        uint64_t FlipTag64 = nextRandom(ThreadSeed) | UINT64_C(1);
        Next = B.CreateXor(
            Next1,
            B.CreateMul(FlipDelta, B.getInt32(FlipMul32), "vm.sw.sc"),
            "vm.sw.next");
        if (UseRegMask && CurTagVal) {
          CurTagVal = B.CreateXor(
              CurTagVal,
              B.CreateMul(B.CreateZExt(FlipDelta, I64, "vm.sw.dz"),
                          ConstantInt::get(I64, FlipTag64), "vm.sw.tm"),
              "vm.sw.tag");
        }
        ++DualCheckBranchCount;
        ++Out.DarkBoundBranches;
      } else {
        Next = SelectPC(Matches, MatchPC, MissPC);
      }
      break;
    }
    case Kind::SwitchCasePf: {
      auto [SelV, SelB] = ReadAff(H.Ty, Field(2));
      Value *PfIdx = Field(3);
      Value *ParamPtr = B.CreateLoad(
          PointerType::get(C, 0),
          B.CreateInBoundsGEP(SwParamTblTy, SwParamTbl, {B.getInt32(0), PfIdx},
                              "vm.pf.swp.gep"),
          "vm.pf.swp");
      Value *EncP0 = B.CreateLoad(
          I64,
          B.CreateInBoundsGEP(SwP0TblTy, SwP0Tbl, {B.getInt32(0), PfIdx},
                              "vm.pf.sw0.gep"),
          "vm.pf.sw0.enc");
      Value *P0Val = B.CreateXor(EncP0, SwP0KeyVal, "vm.pf.sw0");
      unsigned W = cast<IntegerType>(H.Ty)->getBitWidth();
      Value *AF = B.CreateFreeze(SelV, "vm.pf.sw.af");
      Value *BF = B.CreateFreeze(SelB, "vm.pf.sw.bf");
      Value *L0 = nullptr;
      if (W == 64) {
        L0 = B.CreateXor(B.CreateXor(AF, P0Val, "vm.pf.sw.m1"), BF,
                         "vm.pf.sw.l0");
      } else {
        Value *P0Lo = B.CreateTrunc(P0Val, I32, "vm.pf.sw.p0l");
        Value *Masked32 = B.CreateXor(B.CreateXor(AF, P0Lo, "vm.pf.sw.m1"), BF,
                                      "vm.pf.sw.m2");
        Value *P0Hi = B.CreateAnd(
            P0Val, ConstantInt::get(I64, UINT64_C(0xffffffff00000000)),
            "vm.pf.sw.p0h");
        L0 = B.CreateXor(B.CreateZExt(Masked32, I64, "vm.pf.sw.z"), P0Hi,
                         "vm.pf.sw.l0");
      }
      CallInst *Matches = B.CreateCall(SwPfFn, {L0, ParamPtr}, "vm.pf.sw.eq");
      Matches->setCallingConv(SwPfFn->getCallingConv());
      Value *MatchPC = Field(5);
      Value *MissPC = Field(6);
      if (UseThreadedDispatch && SwDarkExpTbl && SwDarkKeyVal) {
        Value *EncExp = B.CreateLoad(
            I64,
            B.CreateInBoundsGEP(SwDarkExpTblTy, SwDarkExpTbl,
                                {B.getInt32(0), PfIdx}, "vm.dk.sw.gep"),
            "vm.dk.sw.enc");
        Value *ExpHash = B.CreateXor(EncExp, SwDarkKeyVal, "vm.dk.sw.exp");
        Value *ActHash = emitDarkBranchKey64(B, L0, SwDarkSalt);
        Value *DarkDelta64 = MaskBarrier(
            B.CreateXor(ActHash, ExpHash, "vm.dk.sw.d"), "vm.dk.sw.db");
        Value *DarkDelta32 = B.CreateTrunc(DarkDelta64, I32, "vm.dk.sw.d32");
        MatchPC = B.CreateXor(MatchPC, DarkDelta32, "vm.dk.sw.pc");
        if (UseRegMask && CurTagVal) {
          Value *MatchMask64 = B.CreateSub(
              ConstantInt::get(I64, 0),
              B.CreateZExt(Matches, I64, "vm.dk.sw.mz"), "vm.dk.sw.mm");
          CurTagVal = B.CreateXor(
              CurTagVal, B.CreateAnd(MatchMask64, DarkDelta64, "vm.dk.sw.tm"),
              "vm.dk.sw.tag");
        }
        ++Out.DarkBoundBranches;
      }
      Next = SelectPC(Matches, MatchPC, MissPC);
      break;
    }
    case Kind::SwitchDense: {
      Value *MinV = Field(1);
      Value *SpanV = Field(3);
      unsigned SwW = cast<IntegerType>(H.Ty)->getBitWidth();
      auto DecodeDenseSlot = [&](Value *SW, const char *Suffix) -> Value * {
        // Always index the current handler's bytecode row and PC key
        // (DispatchRowPtr / DispatchPcKey), never vm.dispatch's stale
        // PhysSlot / PcKey which go stale across direct-threaded edges.
        Value *TPtr = B.CreateInBoundsGEP(I32, DispatchRowPtr, SW,
                                          Twine("vm.swd.ptr") + Suffix);
        Value *Raw = B.CreateLoad(I32, TPtr, Twine("vm.swd.raw") + Suffix);
        Value *Off = B.CreateMul(SW, B.getInt32(FieldStride),
                                 Twine("vm.swd.off") + Suffix);
        Value *Msk = B.CreateXor(
            B.CreateAdd(DispatchPcKey, Off, Twine("vm.swd.sl") + Suffix),
            EffBaseKey(), Twine("vm.swd.mk") + Suffix);
        return B.CreateXor(Raw, Msk, Twine("vm.next") + Suffix);
      };
      // Zero-plaintext 2-share masked SwitchDense bounds check: keeps the
      // switch selector and `Rel = Sel - Min` in split additive/Boolean shares
      // and tests `Rel < Span` via `EmitMaskedValOrdCmp` so no plain
      // `cmpl span, rel` instruction appears anywhere in the VM engine.
      if (UseThreadedDispatch && UseRegMask && CanBarrier &&
          IsAffType(H.Ty) && SwW >= 8 && SwW <= 64) {
        auto [SelA, SelB] = ReadAff(H.Ty, Field(2));
        auto EvalMaskedDense = [&](Value *SA, Value *SB, Value *MinIn,
                                   Value *SpanIn,
                                   const char *Suffix) -> Value * {
          Value *SwMS = InitDynMaskState();
          MaskedVal Sel32MV{};
          Value *HiZero = nullptr;
          if (SwW == 32) {
            Sel32MV = {SA, SB, false};
          } else if (SwW < 32) {
            Sel32MV = {B.CreateZExt(SA, I32, Twine("vm.swd.za") + Suffix),
                       B.CreateZExt(SB, I32, Twine("vm.swd.zb") + Suffix),
                       false};
          } else {
            Sel32MV = {B.CreateTrunc(SA, I32, Twine("vm.swd.ta") + Suffix),
                       B.CreateTrunc(SB, I32, Twine("vm.swd.tb") + Suffix),
                       false};
            Value *HiA = B.CreateTrunc(
                B.CreateLShr(SA, ConstantInt::get(H.Ty, 32),
                             Twine("vm.swd.ha") + Suffix),
                I32, Twine("vm.swd.ht") + Suffix);
            Value *HiB = B.CreateTrunc(
                B.CreateLShr(SB, ConstantInt::get(H.Ty, 32),
                             Twine("vm.swd.hb") + Suffix),
                I32, Twine("vm.swd.hbt") + Suffix);
            // Zero-plaintext 32-bit equality check `HiA ^ HiB == 0` via
            // branchless OR-negate bit collapse.
            Value *HDiff = B.CreateXor(HiA, HiB, Twine("vm.swd.hd") + Suffix);
            Value *HNeg = B.CreateSub(B.getInt32(0), HDiff,
                                      Twine("vm.swd.hn") + Suffix);
            Value *HNz = B.CreateLShr(
                B.CreateOr(HDiff, HNeg, Twine("vm.swd.ho") + Suffix),
                B.getInt32(31), Twine("vm.swd.hz") + Suffix);
            HiZero = B.CreateXor(
                B.CreateTrunc(HNz, B.getInt1Ty(), Twine("vm.swd.h1") + Suffix),
                B.getInt1(true), Twine("vm.swd.hiz") + Suffix);
          }
          MaskedVal SelAdd = ToAdd(Sel32MV, SwMS);
          Value *MR = NextDynMask(SwMS, I32);
          MaskedVal RelMV{
              B.CreateAdd(B.CreateSub(SelAdd.A, MinIn,
                                      Twine("vm.swd.ra0") + Suffix),
                          MR, Twine("vm.swd.ra") + Suffix),
              B.CreateSub(SelAdd.B, MR, Twine("vm.swd.rb") + Suffix), true};
          Value *SpM = NextDynMask(SwMS, I32);
          MaskedVal SpanMV{
              B.CreateXor(SpanIn, SpM, Twine("vm.swd.spa") + Suffix), SpM,
              false};
          Value *InRange = EmitMaskedValOrdCmp(
              ICmpInst::ICMP_ULT, RelMV, SpanMV, SwMS, DivSeed,
              /*CompactLoop=*/true);
          if (HiZero)
            InRange =
                B.CreateAnd(InRange, HiZero, Twine("vm.swd.ok64") + Suffix);
          Value *InMask = B.CreateSub(
              B.getInt32(0),
              B.CreateZExt(InRange, I32, Twine("vm.swd.z") + Suffix),
              Twine("vm.swd.m") + Suffix);
          // Only materialize low 4 bits of Rel (`RelMod16`) for indexing.
          Value *RelMod16 = B.CreateAnd(
              B.CreateAdd(
                  B.CreateAnd(RelMV.A, B.getInt32(15),
                              Twine("vm.swd.la") + Suffix),
                  B.CreateAnd(RelMV.B, B.getInt32(15),
                              Twine("vm.swd.lb") + Suffix),
                  Twine("vm.swd.ls") + Suffix),
              B.getInt32(15), Twine("vm.swd.rm16") + Suffix);
          Value *CaseWord = B.CreateAnd(
              B.CreateAdd(RelMod16, B.getInt32(5), Twine("vm.swd.wi") + Suffix),
              B.getInt32(15), Twine("vm.swd.wc") + Suffix);
          Value *SlotWord = B.CreateXor(
              B.getInt32(4),
              B.CreateAnd(InMask,
                          B.CreateXor(CaseWord, B.getInt32(4),
                                      Twine("vm.swd.xd") + Suffix),
                          Twine("vm.swd.xa") + Suffix),
              Twine("vm.swd.idx") + Suffix);
          return DecodeDenseSlot(SlotWord, Suffix);
        };
        Value *Next1 = EvalMaskedDense(SelA, SelB, MinV, SpanV, "");
        if (DualCheckBranchCount < 12) {
          Value *ReM = MaskBarrier(
              TruncOrSame(RegSaltVal, H.Ty, "vm.swd.rem"), "vm.swd.remb");
          Value *SelA2 =
              MaskBarrier(B.CreateXor(SelA, ReM, "vm.swd.sa2"), "vm.swd.sa2b");
          Value *SelB2 =
              MaskBarrier(B.CreateXor(SelB, ReM, "vm.swd.sb2"), "vm.swd.sb2b");
          Value *Next2 = EvalMaskedDense(SelA2, SelB2,
                                         MaskBarrier(MinV, "vm.swd.m2"),
                                         MaskBarrier(SpanV, "vm.swd.p2"),
                                         ".chk");
          Value *FlipDelta = MaskBarrier(
              B.CreateXor(Next1, Next2, "vm.swd.chk"), "vm.swd.dxb");
          uint32_t FlipMul32 =
              static_cast<uint32_t>(nextRandom(ThreadSeed)) | 3u;
          uint64_t FlipTag64 = nextRandom(ThreadSeed) | UINT64_C(1);
          Next = B.CreateXor(
              Next1, B.CreateMul(FlipDelta, B.getInt32(FlipMul32), "vm.swd.sc"),
              "vm.swd.next");
          if (CurTagVal) {
            CurTagVal = B.CreateXor(
                CurTagVal,
                B.CreateMul(B.CreateZExt(FlipDelta, I64, "vm.swd.dz"),
                            ConstantInt::get(I64, FlipTag64), "vm.swd.tm"),
                "vm.swd.tag");
          }
          ++DualCheckBranchCount;
          ++Out.DarkBoundBranches;
        } else {
          Next = Next1;
        }
        break;
      }
      Value *SelVal = ReadReg(H.Ty, Field(2));
      Value *Sel32 = B.CreateZExtOrTrunc(SelVal, I32, "vm.swd.s32");
      Value *Rel = B.CreateSub(Sel32, MinV, "vm.swd.rel");
      Value *InRange = B.CreateICmpULT(Rel, SpanV, "vm.swd.ok");
      if (SwW > 32) {
        Value *HiZero = B.CreateICmpEQ(
            B.CreateLShr(SelVal, ConstantInt::get(H.Ty, 32), "vm.swd.hi"),
            ConstantInt::get(H.Ty, 0), "vm.swd.hiz");
        InRange = B.CreateAnd(InRange, HiZero, "vm.swd.ok64");
      }
      if (false) {
        Value *Next1 = DecodeDenseSlot(B.getInt32(4), "");
        Value *Next2 = Next1;
        Value *FlipDelta =
            MaskBarrier(B.CreateXor(Next1, Next2, "vm.swd.dx"), "vm.swd.dxb");
        uint32_t FlipMul32 =
            static_cast<uint32_t>(nextRandom(ThreadSeed)) | 3u;
        uint64_t FlipTag64 = nextRandom(ThreadSeed) | UINT64_C(1);
        Next = B.CreateXor(
            Next1,
            B.CreateMul(FlipDelta, B.getInt32(FlipMul32), "vm.swd.sc"),
            "vm.swd.chk");
        if (CurTagVal) {
          CurTagVal = B.CreateXor(
              CurTagVal,
              B.CreateMul(B.CreateZExt(FlipDelta, I64, "vm.swd.dz"),
                          ConstantInt::get(I64, FlipTag64), "vm.swd.tm"),
              "vm.swd.tag");
        }
        ++DualCheckBranchCount;
        ++Out.DarkBoundBranches;
      } else {
        Value *SlotWord = B.CreateSelect(
            InRange, B.CreateAdd(Rel, B.getInt32(5), "vm.swd.wi"),
            B.getInt32(4), "vm.swd.idx");
        Next = DecodeDenseSlot(SlotWord, "");
      }
      break;
    }
    case Kind::Return: {
      if (safeFlatAggregateType(H.Ty, P.EnableOpaqueDispatch)) {
        Value *Agg = PoisonValue::get(H.Ty);
        Value *RetDelta = UseRegMask ? EmitTagDelta() : nullptr;
        bool AppliedTag = false;
        for (unsigned I = 0; I != aggNumElements(H.Ty); ++I) {
          Type *FTy = aggElementType(H.Ty, I);
          Value *FV = ReadReg(FTy, Field(2 + I));
          if (RetDelta && !AppliedTag && FTy->isIntegerTy()) {
            FV = B.CreateXor(FV, FoldDelta(RetDelta, FTy), "vm.ret.tag");
            AppliedTag = true;
          } else if (RetDelta && !AppliedTag && IsMaskedFpType(FTy)) {
            IntegerType *MTy = MaskIntTy(FTy);
            Value *FBits = B.CreateBitCast(FV, MTy, "vm.ret.fbits");
            Value *FTag =
                B.CreateXor(FBits, FoldDelta(RetDelta, MTy), "vm.ret.tag");
            FV = B.CreateBitCast(FTag, FTy, "vm.ret.fp");
            AppliedTag = true;
          }
          Agg = B.CreateInsertValue(Agg, FV, {I}, "vm.ret.agg");
        }
        EmitReturnCore(Agg, H.Ty);
        continue;
      }
      if (P.EnableOpaqueDispatch && H.Ty->isIntegerTy(128)) {
        Value *Lo = ReadReg(I64, Field(2));
        Value *Hi = ReadReg(I64, Field(3));
        if (UseRegMask) {
          Value *RetDelta = EmitTagDelta();
          Lo = B.CreateXor(Lo, FoldDelta(RetDelta, I64), "vm.ret.tag");
        }
        Value *ZLo = B.CreateZExt(Lo, H.Ty, "vm.ret.i128.lo");
        Value *ZHi = B.CreateZExt(Hi, H.Ty, "vm.ret.i128.hi");
        Value *Packed = B.CreateOr(
            ZLo, B.CreateShl(ZHi, ConstantInt::get(H.Ty, 64), "vm.ret.i128.sh"),
            "vm.ret.i128");
        EmitReturnCore(Packed, H.Ty);
        continue;
      }
      Value *RetVal = nullptr;
      if (!H.Ty->isVoidTy()) {
        if (UseThreadedDispatch && CanBarrier && Out.TableReencodeSites < 4 &&
            IsAffType(H.Ty) && H.Ty->isIntegerTy()) {
          unsigned RW = cast<IntegerType>(H.Ty)->getBitWidth();
          if (RW >= 16 && RW <= 64 && (RW % 8) == 0) {
            auto [RA, RB] = ReadAff(H.Ty, Field(2));
            Value *MState = InitDynMaskState();
            auto [NA, NB] =
                ReMaskShareViaTables(RA, RB, NextDynMask(MState, H.Ty), 4);
            RetVal = B.CreateXor(NA, NB, "vm.rtbl.ret");
            ++Out.TableReencodeSites;
          }
        }
        if (!RetVal)
          RetVal = ReadReg(H.Ty, Field(2));
      }
      EmitReturnCore(RetVal, H.Ty);
      continue;
    }
    case Kind::Invoke: {
      const auto *OrigInv = cast<InvokeInst>(H.Source);
      const auto *OrigLP = dyn_cast_or_null<LandingPadInst>(H.Second);
      InvokeLayout L =
          computeInvokeLayout(*OrigInv, OrigLP, P.EnableOpaqueDispatch);
      Value *NormalPC = Field(1);
      Value *UnwindPC = OrigLP ? Field(2) : nullptr;
      SmallVector<Value *, 4> RetSlotVals;
      for (unsigned K = 0; K != L.RetCount; ++K)
        RetSlotVals.push_back(Field(L.RetStart + K));
      SmallVector<Value *, 2> LpSlotVals;
      for (unsigned K = 0; K != L.LpCount; ++K)
        LpSlotVals.push_back(Field(L.LpStart + K));
      Value *CalleeVal = L.CalleeWord != 0
                             ? ReadReg(OrigInv->getCalledOperand()->getType(),
                                       Field(L.CalleeWord))
                             : OrigInv->getCalledOperand();
      SmallVector<Value *, 8> CallArgs;
      CallArgs.reserve(OrigInv->arg_size());
      unsigned ArgWord = L.ArgsStart;
      for (unsigned A = 0; A != OrigInv->arg_size(); ++A) {
        Type *ArgTy = OrigInv->getArgOperand(A)->getType();
        if (safeFlatAggregateType(ArgTy, P.EnableOpaqueDispatch)) {
          Value *Agg = PoisonValue::get(ArgTy);
          for (unsigned K = 0; K != aggNumElements(ArgTy); ++K) {
            Value *FV = ReadReg(aggElementType(ArgTy, K), Field(ArgWord++));
            Agg = B.CreateInsertValue(Agg, FV, {K}, "vm.inv.arg");
          }
          CallArgs.push_back(Agg);
        } else {
          CallArgs.push_back(ReadReg(ArgTy, Field(ArgWord++)));
        }
      }
      BasicBlock *OkBB = BasicBlock::Create(C, "vm.inv.ok", &T);
      BasicBlock *UnwBB = BasicBlock::Create(
          C, OrigLP ? "vm.inv.lpad" : "vm.inv.cpad", &T);
      Value *PreStep = CurStepVal;
      Value *PreTag = CurTagVal;
      Value *PrePhys = CurPhysSlot;
      Value *PrePath = CurPathVal;
      InvokeInst *NewInv = B.CreateInvoke(OrigInv->getFunctionType(), CalleeVal,
                                          OkBB, UnwBB, CallArgs);
      NewInv->setCallingConv(OrigInv->getCallingConv());
      NewInv->setAttributes(callAttributes(*OrigInv));

      // Normal continuation: commit invoke result(s) and jump to NormalPC.
      B.SetInsertPoint(OkBB);
      CurStepVal = PreStep;
      CurTagVal = PreTag;
      CurPhysSlot = PrePhys;
      CurPathVal = PrePath;
      if (!OrigInv->getType()->isVoidTy()) {
        if (safeFlatAggregateType(OrigInv->getType(), P.EnableOpaqueDispatch)) {
          unsigned N = aggNumElements(OrigInv->getType());
          for (unsigned K = 0; K != N; ++K) {
            Value *FV = B.CreateExtractValue(NewInv, {K}, "vm.inv.ret");
            WriteRegCore(aggElementType(OrigInv->getType(), K), RetSlotVals[K],
                         FV, /*IsInit=*/false);
          }
        } else {
          WriteRegCore(OrigInv->getType(), RetSlotVals[0], NewInv,
                       /*IsInit=*/false);
        }
      }
      EmitNextTransition(NormalPC, CurNextDisp, CurStepVal, CurTagVal,
                         /*AllowThreaded=*/false, /*PathEntangled=*/true);

      // Unwind continuation: Itanium landingpad or MSVC terminal cleanuppad.
      B.SetInsertPoint(UnwBB);
      CurStepVal = PreStep;
      CurTagVal = PreTag;
      CurPhysSlot = PrePhys;
      CurPathVal = PrePath;
      if (OrigLP) {
        auto *ClonedLP = cast<LandingPadInst>(OrigLP->clone());
        ClonedLP->setDebugLoc(DebugLoc());
        ClonedLP->dropDbgRecords();
        B.Insert(ClonedLP);
        if (safeFlatAggregateType(OrigLP->getType(), P.EnableOpaqueDispatch)) {
          unsigned N = aggNumElements(OrigLP->getType());
          for (unsigned K = 0; K != N; ++K) {
            Value *FV = B.CreateExtractValue(ClonedLP, {K}, "vm.inv.lp");
            WriteRegCore(aggElementType(OrigLP->getType(), K), LpSlotVals[K],
                         FV, /*IsInit=*/false);
          }
        } else {
          WriteRegCore(OrigLP->getType(), LpSlotVals[0], ClonedLP,
                       /*IsInit=*/false);
        }
        EmitNextTransition(UnwindPC, CurNextDisp, CurStepVal, CurTagVal,
                           /*AllowThreaded=*/false, /*PathEntangled=*/true);
      } else {
        // Windows MSVC SEH unwind DAG: recursively clone chained cleanuppad
        // regions, catchswitch blocks, and single- or multi-block catchpad
        // funclets while routing every catchret through an entry-color bridge
        // block back into the VM dispatcher.
        DominatorTree OrigDT(P.F);
        DenseMap<const BasicBlock *, BasicBlock *> UnwindTargetMap;
        std::function<BasicBlock *(const BasicBlock *, BasicBlock *)>
            CloneUnwindTarget = [&](const BasicBlock *OrigTarget,
                                    BasicBlock *PreCreated) -> BasicBlock * {
          if (auto It = UnwindTargetMap.find(OrigTarget);
              It != UnwindTargetMap.end())
            return It->second;
          const Instruction *First = &*OrigTarget->getFirstNonPHIIt();
          if (const auto *OrigCS = dyn_cast<CatchSwitchInst>(First)) {
            BasicBlock *CSBB =
                PreCreated ? PreCreated
                           : BasicBlock::Create(C, "vm.inv.csw", &T);
            CSBB->setName("vm.inv.csw");
            UnwindTargetMap[OrigTarget] = CSBB;
            BasicBlock *ClonedUnwDest =
                OrigCS->hasUnwindDest()
                    ? CloneUnwindTarget(OrigCS->getUnwindDest(), nullptr)
                    : nullptr;
            CatchSwitchInst *NewCS = CatchSwitchInst::Create(
                ConstantTokenNone::get(C), ClonedUnwDest,
                OrigCS->getNumHandlers(), "vm.inv.cs", CSBB);
            for (const BasicBlock *OrigCatchPadBB : OrigCS->handlers()) {
              const auto &Region =
                  P.MsvcLayout.CatchRegionBlocks.lookup(OrigCatchPadBB);
              ValueToValueMapTy CMap;
              CMap[OrigCS] = NewCS;
              for (unsigned A = 0; A != P.F.arg_size(); ++A)
                CMap[P.F.getArg(A)] = T.getArg(A);
              for (unsigned I = 0; I != P.Allocas.size(); ++I)
                CMap[P.Allocas[I]] = ClonedAllocas[I];
              SmallVector<BasicBlock *, 16> ClonedRegion;
              ClonedRegion.reserve(Region.size());
              for (size_t BI = 0; BI != Region.size(); ++BI) {
                BasicBlock *ClBB = BasicBlock::Create(
                    C, BI == 0 ? "vm.inv.cpad" : "vm.inv.cblk", &T);
                CMap[Region[BI]] = ClBB;
                ClonedRegion.push_back(ClBB);
              }
              NewCS->addHandler(ClonedRegion[0]);
              const auto *OrigCP =
                  cast<CatchPadInst>(&*OrigCatchPadBB->getFirstNonPHIIt());
              for (size_t BI = 0; BI != Region.size(); ++BI) {
                IRBuilder<> CB(ClonedRegion[BI]);
                for (const Instruction &OrigI : *Region[BI]) {
                  if (isa<CatchReturnInst>(&OrigI))
                    continue;
                  Instruction *CI = OrigI.clone();
                  CI->setDebugLoc(DebugLoc());
                  CI->dropDbgRecords();
                  CMap[&OrigI] = CI;
                  CB.Insert(CI);
                }
              }
              for (BasicBlock *ClBB : ClonedRegion) {
                for (Instruction &CI : *ClBB)
                  RemapInstruction(&CI, CMap,
                                   RF_NoModuleLevelChanges |
                                       RF_IgnoreMissingLocals);
              }
              auto *NewCP = cast<CatchPadInst>(CMap[OrigCP]);
              for (size_t BI = 0; BI != Region.size(); ++BI) {
                const BasicBlock *OrigB = Region[BI];
                const auto *OrigCR =
                    dyn_cast<CatchReturnInst>(OrigB->getTerminator());
                if (!OrigCR)
                  continue;
                BasicBlock *ClBB = ClonedRegion[BI];
                BasicBlock *DestBB = OrigCR->getSuccessor();
                BasicBlock *BridgeBB =
                    BasicBlock::Create(C, "vm.inv.cret", &T);
                IRBuilder<> CB(ClBB);
                SmallVector<std::pair<const Instruction *, AllocaInst *>, 4>
                    Spills;
                DenseMap<const Value *, AllocaInst *> SpillMap;
                auto EnsureSpill = [&](const Instruction *OrigDef) -> AllocaInst * {
                  if (auto It = SpillMap.find(OrigDef); It != SpillMap.end())
                    return It->second;
                  IRBuilder<> EB(&T.getEntryBlock(), T.getEntryBlock().begin());
                  AllocaInst *Slot = EB.CreateAlloca(OrigDef->getType(),
                                                     nullptr, "vm.eh.spill");
                  CB.CreateStore(CMap[OrigDef], Slot);
                  SpillMap[OrigDef] = Slot;
                  Spills.push_back({OrigDef, Slot});
                  return Slot;
                };
                for (const BasicBlock *RB : Region) {
                  for (const Instruction &OrigI : *RB) {
                    if (&OrigI == OrigCP || OrigI.isTerminator())
                      continue;
                    if (P.Registers.count(&OrigI) &&
                        OrigDT.dominates(&OrigI, OrigCR))
                      EnsureSpill(&OrigI);
                  }
                }
                for (const PHINode &PN : DestBB->phis()) {
                  if (!P.Registers.count(&PN))
                    continue;
                  const Value *InV = PN.getIncomingValueForBlock(OrigB);
                  if (const auto *InI = dyn_cast<Instruction>(InV);
                      InI && CMap.count(InI))
                    EnsureSpill(InI);
                }
                CatchReturnInst::Create(NewCP, BridgeBB, ClBB);

                B.SetInsertPoint(BridgeBB);
                CurStepVal = PreStep;
                CurTagVal = PreTag;
                DenseMap<const Value *, Value *> LoadedSpills;
                for (auto &[OrigDef, Slot] : Spills) {
                  LoadedSpills[OrigDef] =
                      B.CreateLoad(OrigDef->getType(), Slot, "vm.eh.reload");
                }
                SmallVector<std::pair<const PHINode *, Value *>, 4> PhiMoves;
                for (const PHINode &PN : DestBB->phis()) {
                  if (!P.Registers.count(&PN))
                    continue;
                  const Value *InV = PN.getIncomingValueForBlock(OrigB);
                  Value *Resolved = nullptr;
                  if (auto It = LoadedSpills.find(InV);
                      It != LoadedSpills.end()) {
                    Resolved = It->second;
                  } else if (const auto *Arg = dyn_cast<Argument>(InV)) {
                    Resolved = T.getArg(Arg->getArgNo());
                  } else if (const auto *AI = dyn_cast<AllocaInst>(InV)) {
                    for (unsigned I = 0; I != P.Allocas.size(); ++I) {
                      if (P.Allocas[I] == AI) {
                        Resolved = ClonedAllocas[I];
                        break;
                      }
                    }
                  } else if (const auto *KC = dyn_cast<Constant>(InV)) {
                    Resolved = isa<PoisonValue, UndefValue>(KC)
                                   ? Constant::getNullValue(PN.getType())
                                   : const_cast<Constant *>(KC);
                  }
                  if (Resolved)
                    PhiMoves.push_back({&PN, Resolved});
                }
                for (auto &[OrigDef, Slot] : Spills) {
                  auto RegIt = P.Registers.find(OrigDef);
                  if (RegIt == P.Registers.end())
                    continue;
                  uint32_t PhysSlot =
                      PermuteSlot(OrigDef->getType(), RegIt->second.Index);
                  WriteRegCore(OrigDef->getType(), B.getInt32(PhysSlot),
                               LoadedSpills[OrigDef], /*IsInit=*/false);
                }
                for (auto &[PN, Val] : PhiMoves) {
                  uint32_t PhysSlot =
                      PermuteSlot(PN->getType(), P.Registers.lookup(PN).Index);
                  WriteRegCore(PN->getType(), B.getInt32(PhysSlot), Val,
                               /*IsInit=*/false);
                }
                uint32_t LogDestPC = P.BlockPC.lookup(DestBB);
                uint32_t EncDestPC = P.EnableOpaqueDispatch
                                         ? EncodePhysPc(LogToPhys[LogDestPC])
                                         : LogDestPC;
                if (UsePathEntangledVpc) {
                  CurPhysSlot =
                      B.CreateLoad(I32, ThPhysSlot, "vm.eh.phys.ld");
                  CurPathVal =
                      B.CreateLoad(I32, ThPathSlot, "vm.eh.path.ld");
                }
                EmitNextTransition(B.getInt32(EncDestPC), CurNextDisp,
                                   CurStepVal, CurTagVal,
                                   /*AllowThreaded=*/false,
                                   /*PathEntangled=*/false);
              }
            }
            return CSBB;
          }
          // CleanupPad region (single- or multi-block, terminal or chained).
          const auto &Region =
              P.MsvcLayout.CleanupRegionBlocks.lookup(OrigTarget);
          BasicBlock *PadBB =
              PreCreated ? PreCreated
                         : BasicBlock::Create(C, "vm.inv.cpad", &T);
          PadBB->setName("vm.inv.cpad");
          UnwindTargetMap[OrigTarget] = PadBB;
          ValueToValueMapTy ClMap;
          for (unsigned A = 0; A != P.F.arg_size(); ++A)
            ClMap[P.F.getArg(A)] = T.getArg(A);
          for (unsigned I = 0; I != P.Allocas.size(); ++I)
            ClMap[P.Allocas[I]] = ClonedAllocas[I];
          SmallVector<BasicBlock *, 8> ClonedRegion;
          ClonedRegion.reserve(Region.size());
          ClonedRegion.push_back(PadBB);
          ClMap[Region[0]] = PadBB;
          for (size_t BI = 1; BI != Region.size(); ++BI) {
            BasicBlock *ClBB = BasicBlock::Create(C, "vm.inv.clblk", &T);
            ClMap[Region[BI]] = ClBB;
            ClonedRegion.push_back(ClBB);
          }
          for (size_t BI = 0; BI != Region.size(); ++BI) {
            IRBuilder<> ClB(ClonedRegion[BI]);
            for (const Instruction &OrigI : *Region[BI]) {
              if (const auto *OrigCR = dyn_cast<CleanupReturnInst>(&OrigI)) {
                BasicBlock *NextUnw =
                    OrigCR->hasUnwindDest()
                        ? CloneUnwindTarget(OrigCR->getUnwindDest(), nullptr)
                        : nullptr;
                auto *NewCP =
                    cast<CleanupPadInst>(ClMap[OrigCR->getCleanupPad()]);
                CleanupReturnInst::Create(NewCP, NextUnw, ClonedRegion[BI]);
                continue;
              }
              Instruction *CI = OrigI.clone();
              CI->setDebugLoc(DebugLoc());
              CI->dropDbgRecords();
              ClMap[&OrigI] = CI;
              ClB.Insert(CI);
            }
          }
          for (BasicBlock *ClBB : ClonedRegion) {
            for (Instruction &CI : *ClBB)
              RemapInstruction(&CI, ClMap,
                               RF_NoModuleLevelChanges |
                                   RF_IgnoreMissingLocals);
          }
          return PadBB;
        };
        CloneUnwindTarget(H.UnwindCleanupBB, UnwBB);
      }
      continue;
    }
    case Kind::Resume: {
      Value *ResVal = nullptr;
      if (safeFlatAggregateType(H.Ty, P.EnableOpaqueDispatch)) {
        ResVal = PoisonValue::get(H.Ty);
        for (unsigned I = 0; I != aggNumElements(H.Ty); ++I) {
          Type *FTy = aggElementType(H.Ty, I);
          Value *FV = ReadReg(FTy, Field(2 + I));
          ResVal = B.CreateInsertValue(ResVal, FV, {I}, "vm.res.agg");
        }
      } else {
        ResVal = ReadReg(H.Ty, Field(2));
      }
      if (UseRegMask && F.getMemoryEffects() == MemoryEffects::unknown() &&
          !F.hasFnAttribute(Attribute::Speculatable)) {
        const DataLayout &DL = M.getDataLayout();
        for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
          if (!IsMaskedPoolType(P.Pools[PoolIdx].Ty))
            continue;
          uint64_t Bytes =
              DL.getTypeAllocSize(Storage[PoolIdx]->getAllocatedType());
          if (Bytes != 0)
            B.CreateMemSetInline(Storage[PoolIdx], Storage[PoolIdx]->getAlign(),
                                 B.getInt8(0), ConstantInt::get(I64, Bytes),
                                 /*IsVolatile=*/true);
          if (NonceStorage[PoolIdx]) {
            uint64_t NBytes =
                DL.getTypeAllocSize(NonceStorage[PoolIdx]->getAllocatedType());
            if (NBytes != 0)
              B.CreateMemSetInline(NonceStorage[PoolIdx],
                                   NonceStorage[PoolIdx]->getAlign(),
                                   B.getInt8(0), ConstantInt::get(I64, NBytes),
                                   /*IsVolatile=*/true);
          }
        }
        if (ReadCtx32)
          B.CreateMemSetInline(ReadCtx32, ReadCtx32->getAlign(), B.getInt8(0),
                               ConstantInt::get(I64, 32), /*IsVolatile=*/true);
        if (ReadCtx64)
          B.CreateMemSetInline(ReadCtx64, ReadCtx64->getAlign(), B.getInt8(0),
                               ConstantInt::get(I64, 64), /*IsVolatile=*/true);
        for (AllocaInst *WC : WriteCtx) {
          if (WC)
            B.CreateMemSetInline(WC, WC->getAlign(), B.getInt8(0),
                                 ConstantInt::get(I64, 48),
                                 /*IsVolatile=*/true);
        }
        uint64_t PoolCtxBytes = DL.getTypeAllocSize(PoolCtxTy);
        for (AllocaInst *PC : PoolCtx) {
          if (PC)
            B.CreateMemSetInline(PC, PC->getAlign(), B.getInt8(0),
                                 ConstantInt::get(I64, PoolCtxBytes),
                                 /*IsVolatile=*/true);
        }
      }
      B.CreateResume(ResVal);
      continue;
    }
    case Kind::Unreachable:
      B.CreateUnreachable();
      continue;
    }
    if (!Next)
      continue;
    EmitNextTransition(Next, CurNextDisp, CurStepVal, CurTagVal,
                       /*AllowThreaded=*/true, /*PathEntangled=*/true);
  }
  if (SharedRetTagBB) {
    B.SetInsertPoint(SharedRetTagBB);
    CurTagVal = SharedRetTagCurPhi;
    Value *ComputedDelta = EmitTagDelta(/*Compact=*/true, /*ForceInline=*/true);
    BasicBlock *TagExitBB = B.GetInsertBlock();
    SharedRetValPhi->addIncoming(SharedRetTagValPhi, TagExitBB);
    SharedRetDeltaPhi->addIncoming(ComputedDelta, TagExitBB);
    B.CreateBr(SharedRetFoldBB);
  }
  if (SharedRetFoldBB) {
    B.SetInsertPoint(SharedRetFoldBB);
    Value *OutRet = SharedRetValPhi;
    if (RetNeedsTag && OutRet) {
      if (IsMaskedFpType(F.getReturnType())) {
        IntegerType *MTy = MaskIntTy(F.getReturnType());
        Value *RetBits = B.CreateBitCast(OutRet, MTy, "vm.ret.fbits");
        Value *Tagged = B.CreateXor(
            RetBits, FoldDelta(SharedRetDeltaPhi, MTy), "vm.ret.tag");
        OutRet = B.CreateBitCast(Tagged, F.getReturnType(), "vm.ret.fp");
      } else {
        OutRet = B.CreateXor(
            OutRet, FoldDelta(SharedRetDeltaPhi, F.getReturnType()),
            "vm.ret.tag");
      }
    }
    if (UseRegMask && F.getMemoryEffects() == MemoryEffects::unknown() &&
        !F.hasFnAttribute(Attribute::Speculatable)) {
      const DataLayout &DL = M.getDataLayout();
      for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
        if (!IsMaskedPoolType(P.Pools[PoolIdx].Ty))
          continue;
        uint64_t Bytes =
            DL.getTypeAllocSize(Storage[PoolIdx]->getAllocatedType());
        if (Bytes != 0) {
          B.CreateMemSetInline(Storage[PoolIdx], Storage[PoolIdx]->getAlign(),
                               B.getInt8(0), ConstantInt::get(I64, Bytes),
                               /*IsVolatile=*/true);
        }
        if (NonceStorage[PoolIdx]) {
          uint64_t NBytes =
              DL.getTypeAllocSize(NonceStorage[PoolIdx]->getAllocatedType());
          if (NBytes != 0) {
            B.CreateMemSetInline(NonceStorage[PoolIdx],
                                 NonceStorage[PoolIdx]->getAlign(),
                                 B.getInt8(0), ConstantInt::get(I64, NBytes),
                                 /*IsVolatile=*/true);
          }
        }
      }
      if (ReadCtx32)
        B.CreateMemSetInline(ReadCtx32, ReadCtx32->getAlign(), B.getInt8(0),
                             ConstantInt::get(I64, 32), /*IsVolatile=*/true);
      if (ReadCtx64)
        B.CreateMemSetInline(ReadCtx64, ReadCtx64->getAlign(), B.getInt8(0),
                             ConstantInt::get(I64, 64), /*IsVolatile=*/true);
      for (AllocaInst *WC : WriteCtx) {
        if (WC)
          B.CreateMemSetInline(WC, WC->getAlign(), B.getInt8(0),
                               ConstantInt::get(I64, 48), /*IsVolatile=*/true);
      }
      uint64_t PoolCtxBytes = DL.getTypeAllocSize(PoolCtxTy);
      for (AllocaInst *PC : PoolCtx) {
        if (PC)
          B.CreateMemSetInline(PC, PC->getAlign(), B.getInt8(0),
                               ConstantInt::get(I64, PoolCtxBytes),
                               /*IsVolatile=*/true);
      }
      if (BcKeySlot)
        B.CreateMemSetInline(BcKeySlot, BcKeySlot->getAlign(), B.getInt8(0),
                             ConstantInt::get(I64, 4), /*IsVolatile=*/true);
      if (BcKeyStack)
        B.CreateMemSetInline(BcKeyStack, BcKeyStack->getAlign(), B.getInt8(0),
                             ConstantInt::get(I64, 64), /*IsVolatile=*/true);
    }
    if (OutRet)
      B.CreateRet(OutRet);
    else
      B.CreateRetVoid();
  }
  for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
    CommitTarget &CT = CommitTargets[PoolIdx];
    Type *Ty = P.Pools[PoolIdx].Ty;
    if (!IsMaskedPoolType(Ty))
      continue;
    IntegerType *MTy = MaskIntTy(Ty);
    unsigned WBits = MTy->getBitWidth();
    bool FullPoly =
        UseRegMask && (WBits == 8 || WBits == 16 || WBits == 32 || WBits == 64);
    for (unsigned ALaneIdx = 0; ALaneIdx != kMaxAddCommitLanes; ++ALaneIdx) {
      AddCommitLane &ALane = CT.AddLanes[ALaneIdx];
      if (!ALane.AddBB)
        continue;
      B.SetInsertPoint(ALane.AddBB);
      CurStepVal = ALane.AddStepPhi;
      CurTagVal = ALane.AddTagPhi;
      if (UseThreadedDispatch) {
        CurPhysSlot = B.CreateLoad(I32, ThPhysSlot, "vm.cma.phys");
        DispatchRowPtr =
            B.CreateLoad(PointerType::get(C, 0), ThRowSlot, "vm.cma.row");
        DispatchPcKey = ThPcKeySlot
                            ? B.CreateLoad(I32, ThPcKeySlot, "vm.cma.pck")
                            : nullptr;
        DispatchCntVal =
            ThDispSlot ? B.CreateLoad(I32, ThDispSlot, "vm.cma.dc") : nullptr;
        if (UsePathEntangledVpc)
          CurPathVal = B.CreateLoad(I32, ThPathSlot, "vm.cma.path");
        DispatchPcMix64 = nullptr;
        DispatchPcMix32 = nullptr;
        DispatchCommitMask64 = nullptr;
      } else {
        CurPhysSlot = PhysSlot;
        DispatchPcKey = PcKey;
        DispatchCntVal = DispCnt;
        DispatchPcMix64 = DispPcMix64Orig;
        DispatchPcMix32 = DispPcMix32Orig;
        DispatchCommitMask64 = DispCommitMask64Orig;
      }
      Value *Mix = TruncOrSame(GetPcMix64(), Ty, "vm.cma.mix");
      Value *UIn = ALane.AddUPhi;
      Value *WIn = ALane.AddWPhi;
      Value *CB = CommitBlind(Ty, ALane.AddIdxPhi);
      if (CB) {
        Value *KU = B.CreateAdd(
            B.CreateMul(CB, ConstantInt::get(Ty, ALane.MulU), "vm.cma.mu"),
            ConstantInt::get(Ty, ALane.BiasU), "vm.cma.ku");
        Value *KW = B.CreateAdd(
            B.CreateMul(CB, ConstantInt::get(Ty, ALane.MulW), "vm.cma.mw"),
            ConstantInt::get(Ty, ALane.BiasW), "vm.cma.kw");
        UIn = MaskBarrier(B.CreateAdd(UIn, Mix, "vm.cma.re1"), "vm.cma.re1b");
        UIn = B.CreateSub(UIn, KU, "vm.cma.u2");
        WIn = MaskBarrier(B.CreateSub(WIn, Mix, "vm.cma.w2"), "vm.cma.w2b");
        WIn = B.CreateSub(WIn, KW, "vm.cma.w3");
      }
      Value *MOut = B.CreateXor(WIn, Mix, "vm.cma.m");
      CurrentHandlerInLoop = ALane.HasLoopWriter;
      MaskedVal BoolOut =
          ToBoolWithMask({UIn, WIn, true}, MOut, /*Unroll=*/ALane.HasLoopWriter,
                         /*BarrierMasked=*/false,
                         /*ForceInline=*/ALane.HasLoopWriter);
      CurrentHandlerInLoop = false;
      EmitBoolCommitJump(Ty, ALane.AddIdxPhi, BoolOut.A, BoolOut.B,
                         ALane.AddUsePcPhi, ALane.AddOverridePcPhi, CB);
    }
    for (unsigned LaneIdx = 0; LaneIdx != kMaxBoolCommitLanes; ++LaneIdx) {
      BoolCommitLane &Lane = CT.BoolLanes[LaneIdx];
      if (!Lane.BB)
        continue;
      B.SetInsertPoint(Lane.BB);
      CurStepVal = Lane.StepPhi;
      CurTagVal = Lane.TagPhi;
      if (UseThreadedDispatch) {
        CurPhysSlot = B.CreateLoad(I32, ThPhysSlot, "vm.cm.phys");
        DispatchRowPtr =
            B.CreateLoad(PointerType::get(C, 0), ThRowSlot, "vm.cm.row");
        DispatchPcKey = ThPcKeySlot
                            ? B.CreateLoad(I32, ThPcKeySlot, "vm.cm.pck")
                            : nullptr;
        DispatchCntVal =
            ThDispSlot ? B.CreateLoad(I32, ThDispSlot, "vm.cm.dc") : nullptr;
        CurNextDisp =
            DispatchCntVal
                ? B.CreateAdd(DispatchCntVal, B.getInt32(1), "vm.cm.dn")
                : nullptr;
        if (UsePathEntangledVpc)
          CurPathVal = B.CreateLoad(I32, ThPathSlot, "vm.cm.path");
        DispatchPcMix64 = nullptr;
        DispatchPcMix32 = nullptr;
        DispatchCommitMask64 = nullptr;
      } else {
        CurPhysSlot = PhysSlot;
        DispatchPcKey = PcKey;
        DispatchCntVal = DispCnt;
        CurNextDisp = NextDisp;
        DispatchPcMix64 = DispPcMix64Orig;
        DispatchPcMix32 = DispPcMix32Orig;
        DispatchCommitMask64 = DispCommitMask64Orig;
      }
      auto UntwistLaneA = [&](Value *RawA, Value *RawB, Value *CB) -> Value * {
        if (!CB || !FullPoly)
          return RawA;
        Value *KA = LaneKeyA(Lane, MTy, CB);
        Function *FshrFn =
            Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshr, {MTy});
        switch (Lane.Mode) {
        case 0:
          return B.CreateXor(
              B.CreateCall(FshrFn,
                           {RawA, RawA, ConstantInt::get(MTy, Lane.RotA)},
                           "vm.cm.ua0"),
              KA, "vm.cm.ua");
        case 1:
          return B.CreateXor(
              B.CreateMul(RawA, ConstantInt::get(MTy, Lane.InvOddMul),
                          "vm.cm.ua1"),
              KA, "vm.cm.ua");
        case 2:
          return B.CreateXor(
              B.CreateSub(RawB, ConstantInt::get(MTy, Lane.AddB), "vm.cm.ua2"),
              KA, "vm.cm.ua");
        case 3:
          return B.CreateSub(B.CreateXor(RawA, KA, "vm.cm.ua3"),
                             ConstantInt::get(MTy, Lane.AddA), "vm.cm.ua");
        default:
          return B.CreateMul(
              B.CreateXor(B.CreateAdd(RawB, ConstantInt::get(MTy, Lane.AddB),
                                      "vm.cm.ua4"),
                          KA, "vm.cm.ua4x"),
              ConstantInt::get(MTy, Lane.InvOddMul), "vm.cm.ua");
        }
      };
      auto UntwistLaneB = [&](Value *RawA, Value *RawB, Value *CB) -> Value * {
        if (!CB)
          return RawB;
        if (!FullPoly)
          return B.CreateXor(RawB, CB, "vm.cm.bwadj");
        Value *KB = LaneKeyB(Lane, MTy, CB);
        Function *FshlFn =
            Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {MTy});
        Function *FshrFn =
            Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshr, {MTy});
        switch (Lane.Mode) {
        case 0:
          return B.CreateSub(RawB, KB, "vm.cm.bwadj");
        case 1:
          return B.CreateXor(
              B.CreateCall(FshlFn,
                           {RawB, RawB, ConstantInt::get(MTy, Lane.RotB)},
                           "vm.cm.ub1"),
              KB, "vm.cm.bwadj");
        case 2:
          return B.CreateAdd(
              B.CreateXor(RawA, ConstantInt::get(MTy, Lane.AddA), "vm.cm.ub2"),
              KB, "vm.cm.bwadj");
        case 3:
          return B.CreateXor(
              B.CreateMul(RawB, ConstantInt::get(MTy, Lane.InvOddMul),
                          "vm.cm.ub3"),
              KB, "vm.cm.bwadj");
        default:
          return B.CreateSub(
              B.CreateCall(FshrFn,
                           {RawA, RawA, ConstantInt::get(MTy, Lane.RotB)},
                           "vm.cm.ub4"),
              KB, "vm.cm.bwadj");
        }
      };
      CurrentHandlerInLoop = Lane.HasLoopWriter;
      bool OutlinedCommit = false;
      if (EmittedInlineCommit && !Lane.HasLoopWriter) {
        Value *CB = CommitBlind(Ty, Lane.IdxPhi);
        Value *UA = MaskBarrier(UntwistLaneA(Lane.APhi, Lane.BPhi, CB),
                                "vm.cm.m1b");
        Value *UB = MaskBarrier(UntwistLaneB(Lane.APhi, Lane.BPhi, CB),
                                "vm.cm.m2b");
        OutlinedCommit = OutlinedWriteShares(Ty, Lane.IdxPhi, UA, UB);
      }
      if (!OutlinedCommit) {
        EmittedInlineCommit = true;
        AffWrite W = BeginWriteB(Ty, Lane.IdxPhi, /*IsInit=*/false);
        Value *CB = CommitBlind(Ty, Lane.IdxPhi, W.IdxMul);
        Value *UA = UntwistLaneA(Lane.APhi, Lane.BPhi, CB);
        // Barrier M1 = ShareA ^ W.BW before touching ShareB so backend
        // DAGCombiner/scheduling never reassociates ShareA ^ ShareB into
        // plaintext V before applying W.BW.
        Value *M1 =
            MaskBarrier(B.CreateXor(UA, W.BW, "vm.cm.m1"), "vm.cm.m1b");
        if (FullPoly && W.Rot) {
          // Split rotation across a zero-instruction =r,0,r scheduling fence:
          //   rol((ShareA ^ W.BW) ^ ShareB, Rot)
          //     == rol(ShareA ^ W.BW, Rot) ^ rol(ShareB, Rot)
          // so W.BW is dead before ShareB is untwisted and unrotated
          // Plaintext ^ W.BW never materializes at any PC.
          Function *FshlFn =
              Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {MTy});
          Value *M1Rot = MaskBarrier(
              B.CreateCall(FshlFn, {M1, M1, W.Rot}, "vm.cm.r1"), "vm.cm.r1b");
          bool Swapped = (Lane.Mode == 2 || Lane.Mode == 4);
          Value *RawBSrc = Swapped ? Lane.APhi : Lane.BPhi;
          FunctionType *OrdFT = FunctionType::get(MTy, {MTy, MTy}, false);
          InlineAsm *OrdIA = InlineAsm::get(OrdFT, "", "=r,0,r", false);
          CallInst *OrdCI = B.CreateCall(OrdIA, {RawBSrc, M1Rot}, "vm.cm.ord");
          OrdCI->addFnAttr(Attribute::NoUnwind);
          OrdCI->addFnAttr(Attribute::WillReturn);
          OrdCI->setDoesNotAccessMemory();
          Value *OrdA = Swapped ? static_cast<Value *>(OrdCI)
                                : static_cast<Value *>(Lane.APhi);
          Value *OrdB = Swapped ? static_cast<Value *>(Lane.BPhi)
                                : static_cast<Value *>(OrdCI);
          Value *UB = MaskBarrier(UntwistLaneB(OrdA, OrdB, CB), "vm.cm.m2b");
          Value *M2Rot = B.CreateCall(FshlFn, {UB, UB, W.Rot}, "vm.cm.r2");
          Value *VRot = B.CreateXor(M1Rot, M2Rot, "vm.rm.renc");
          FinishWriteX(Ty, Lane.IdxPhi, VRot, W.BiasedBNT, W.CurStep,
                       /*AdvanceStep=*/true, W.SlotKey, W.AddM, nullptr, W.Rot,
                       /*PreRotated=*/true);
        } else {
          Value *M2 =
              MaskBarrier(UntwistLaneB(Lane.APhi, Lane.BPhi, CB), "vm.cm.m2b");
          Value *EncV = B.CreateXor(M1, M2, "vm.reg.enc");
          FinishWriteX(Ty, Lane.IdxPhi, EncV, W.BiasedBNT, W.CurStep,
                       /*AdvanceStep=*/true, W.SlotKey, W.AddM, nullptr, W.Rot);
        }
      }
      CurrentHandlerInLoop = false;
      Value *Next = FallthroughNext();
      if (Lane.UsePcPhi)
        Next = SelectPC(Lane.UsePcPhi, Lane.OverridePcPhi, Next);
      EmitNextTransition(Next, CurNextDisp, CurStepVal, CurTagVal,
                         /*AllowThreaded=*/true, /*PathEntangled=*/true);
    }
  }
  // Upgrade 5B: Emit cloned polymorphic decoy handlers into their permuted
  // `Out.HandlerSlots` positions, routing silently into `Invalid` (`Traps == 0`).
  for (uint32_t D = 0; D != DecoyHdlCount; ++D) {
    BasicBlock *DBlock =
        BasicBlock::Create(C, "vm.dh." + std::to_string(D), &T);
    HandlerBlocks.push_back(DBlock);
    IBr->addDestination(DBlock);
    Out.HandlerSlots[DecoyHandlerSlots[D]] = DBlock;
    B.SetInsertPoint(DBlock);
    Value *DW0 =
        UseThreadedDispatch && ThPhysSlot
            ? static_cast<Value *>(B.CreateLoad(I32, ThPhysSlot, "vm.dh.p"))
            : static_cast<Value *>(ConstantInt::get(
                  I32, static_cast<uint32_t>(nextRandom(DecoySeed))));
    Value *DMul = MaskBarrier(
        B.getInt32(static_cast<uint32_t>(nextRandom(DecoySeed)) | 1u), "vm.dh.m");
    Value *DXor = MaskBarrier(
        B.getInt32(static_cast<uint32_t>(nextRandom(DecoySeed)) | 1u), "vm.dh.x");
    Value *DMix = B.CreateXor(B.CreateMul(DW0, DMul, "vm.dh.a"), DXor, "vm.dh.b");
    if (UseThreadedDispatch && ThStepSlot) {
      Value *OS = B.CreateLoad(I64, ThStepSlot, "vm.dh.os");
      B.CreateStore(B.CreateXor(OS, B.CreateZExt(DMix, I64, "vm.dh.z"), "vm.dh.ns"),
                    ThStepSlot);
    }
    B.CreateBr(Invalid);
  }
  if (BcKeyPoolUpdateAnchor && BcKeyPoolUpdateVal && BaseKeyVal) {
    IRBuilder<> PUB(BcKeyPoolUpdateAnchor->getParent(),
                    std::next(BcKeyPoolUpdateAnchor->getIterator()));
    Value *NewBase =
        PUB.CreateXor(BaseKeyVal, BcKeyPoolUpdateVal, "vm.bck.pnb");
    Value *EncBase = emitVmEncodeScalar(PUB, NewBase, HP.PCtxXor[2],
                                        HP.PCtxMul[2], HP.PCtxAdd[2],
                                        "vm.bck.enc");
    for (AllocaInst *PC : PoolCtx) {
      if (!PC)
        continue;
      Value *Slot = PUB.CreateInBoundsGEP(
          PoolCtxTy, PC, {PUB.getInt32(0), PUB.getInt32(6)}, "vm.bck.ps");
      PUB.CreateStore(EncBase, Slot);
    }
  }
  for (IndirectBrInst *TIBr : ThreadedIBrs) {
    TIBr->addDestination(Invalid);
    for (BasicBlock *BB : HandlerBlocks)
      TIBr->addDestination(BB);
  }
  Out.ThreadedDispatchSites = ThreadedIBrs.size();
  // Upgrade 5C: Unconditionally volatile-zeroize the stack bytecode window on
  // EVERY function exit (`ReturnInst` / `ResumeInst`), preventing dead-store
  // elimination and leaving zero bytecode on the stack after invocation.
  if (UseStackBytecode && StackCodeAlloca) {
    const uint64_t CodeBytes =
        static_cast<uint64_t>(PhysNumRecords) * PhysRecordWords * 4u;
    const uint64_t NextBytes = static_cast<uint64_t>(PhysNumRecords) * 4u;
    Function *MemsetFn = Intrinsic::getOrInsertDeclaration(
        &M, Intrinsic::memset_inline, {PointerType::get(C, 0), I64});
    for (BasicBlock &BB : T) {
      Instruction *Term = BB.getTerminator();
      if (isa_and_nonnull<ReturnInst, ResumeInst>(Term)) {
        IRBuilder<> ZB(Term);
        ZB.CreateCall(MemsetFn,
                      {StackCodeAlloca, ZB.getInt8(0),
                       ConstantInt::get(I64, CodeBytes), ZB.getInt1(true)});
        if (StackNextAlloca) {
          ZB.CreateCall(MemsetFn,
                        {StackNextAlloca, ZB.getInt8(0),
                         ConstantInt::get(I64, NextBytes), ZB.getInt1(true)});
        }
      }
    }
  }
  if (UseIndirectDispatch) {
    SmallVector<Constant *, 64> CandidateEntries;
    CandidateEntries.reserve(HandlerTableLen);
    if (UseRelHandlerTable) {
      Constant *AnchorI64 =
          ConstantExpr::getPtrToInt(BlockAddress::get(&T, Dispatch), I64);
      for (BasicBlock *BB : Out.HandlerSlots) {
        Constant *BBI64 =
            ConstantExpr::getPtrToInt(BlockAddress::get(&T, BB), I64);
        Constant *Diff32 =
            ConstantExpr::getTrunc(ConstantExpr::getSub(BBI64, AnchorI64), I32);
        CandidateEntries.push_back(
            ConstantExpr::getAdd(Diff32, ConstantInt::get(I32, RelOffBias)));
      }
    } else {
      for (BasicBlock *BB : Out.HandlerSlots)
        CandidateEntries.push_back(BlockAddress::get(&T, BB));
    }
    Out.HandlerTable->setInitializer(
        ConstantArray::get(HandlerTblTy, CandidateEntries));
  }
  // Fail-closed invariant: under direct-threaded dispatch, handlers bypass
  // vm.dispatch via vm.th.go* edges. Any instruction outside DispatchOnlyBlocks
  // referencing an SSA value defined inside DispatchOnlyBlocks would read a
  // stale PC/row/key from an earlier dispatch iteration.
  if (UseThreadedDispatch) {
    for (const BasicBlock &BB : T) {
      if (DispatchOnlyBlocks.contains(&BB))
        continue;
      for (const Instruction &I : BB) {
        for (const Value *Op : I.operands()) {
          if (const auto *Def = dyn_cast<Instruction>(Op)) {
            if (DispatchOnlyBlocks.contains(Def->getParent())) {
              Out.ThreadedDispatchInvalid = true;
              break;
            }
          }
        }
        if (Out.ThreadedDispatchInvalid)
          break;
      }
      if (Out.ThreadedDispatchInvalid)
        break;
    }
  }
}

bool isPureSpeculatableDiamondInst(const Instruction &I) {
  if (isa<PHINode>(I) || I.isTerminator() || I.hasMetadataOtherThanDebugLoc() ||
      I.mayHaveSideEffects() || I.mayReadOrWriteMemory())
    return false;
  if (!I.getType()->isIntegerTy() || !safeType(I.getType()))
    return false;
  if (const auto *C = dyn_cast<CallInst>(&I)) {
    if (C->hasOperandBundles())
      return false;
    switch (scalarIntegerIntrinsic(*C)) {
    case Intrinsic::bswap:
    case Intrinsic::bitreverse:
    case Intrinsic::ctpop:
    case Intrinsic::fshl:
    case Intrinsic::fshr:
    case Intrinsic::smin:
    case Intrinsic::smax:
    case Intrinsic::umin:
    case Intrinsic::umax:
    case Intrinsic::uadd_sat:
    case Intrinsic::usub_sat:
    case Intrinsic::sadd_sat:
    case Intrinsic::ssub_sat:
      return true;
    default:
      return false;
    }
  }
  switch (I.getOpcode()) {
  case Instruction::Add:
  case Instruction::Sub:
  case Instruction::Mul:
  case Instruction::And:
  case Instruction::Or:
  case Instruction::Xor:
  case Instruction::Freeze:
    return true;
  case Instruction::Trunc:
  case Instruction::ZExt:
  case Instruction::SExt:
  case Instruction::ICmp:
    return I.getOperand(0)->getType()->isIntegerTy() &&
           safeType(I.getOperand(0)->getType());
  case Instruction::Select:
    return I.getOperand(0)->getType()->isIntegerTy(1) &&
           I.getOperand(1)->getType()->isIntegerTy() &&
           safeType(I.getOperand(1)->getType());
  case Instruction::Shl:
  case Instruction::LShr:
  case Instruction::AShr: {
    const auto *Amt = dyn_cast<ConstantInt>(I.getOperand(1));
    unsigned W = cast<IntegerType>(I.getType())->getBitWidth();
    return Amt && Amt->getValue().ult(W);
  }
  default:
    return false;
  }
}

struct PureIfConvMatch {
  BasicBlock *Pred = nullptr;
  BasicBlock *ThenBB = nullptr; // non-null for diamond; equals ArmBB if ThenIsArm
  BasicBlock *ElseBB = nullptr; // non-null for diamond; nullptr for triangle
  BasicBlock *MergeBB = nullptr;
  bool IsTriangle = false;
  bool ThenIsArm = true;
  unsigned MergePreds = 0;
};

bool matchPureDiamondOrTriangle(BasicBlock *Pred, PureIfConvMatch &Out) {
  Out = PureIfConvMatch{};
  auto *Br = dyn_cast<CondBrInst>(Pred->getTerminator());
  if (!Br || Pred->isEHPad())
    return false;
  BasicBlock *Succ0 = Br->getSuccessor(0);
  BasicBlock *Succ1 = Br->getSuccessor(1);
  if (Succ0 == Succ1 || Succ0 == Pred || Succ1 == Pred)
    return false;

  auto IsPureArm = [&](BasicBlock *Arm, BasicBlock *MergeBB,
                       unsigned &OutCount) -> bool {
    if (Arm->isEHPad() || Arm->hasAddressTaken() ||
        Arm->getSinglePredecessor() != Pred || !Arm->phis().empty())
      return false;
    auto *UB = dyn_cast<UncondBrInst>(Arm->getTerminator());
    if (!UB || UB->getSuccessor() != MergeBB)
      return false;
    constexpr unsigned MaxArmInsts = 28;
    OutCount = 0;
    for (const Instruction &I : *Arm) {
      if (I.isTerminator())
        continue;
      if (++OutCount > MaxArmInsts || !isPureSpeculatableDiamondInst(I))
        return false;
      for (const User *U : I.users()) {
        const auto *UI = dyn_cast<Instruction>(U);
        if (!UI)
          return false;
        if (UI->getParent() == Arm)
          continue;
        if (UI->getParent() == MergeBB && isa<PHINode>(UI))
          continue;
        return false;
      }
    }
    return true;
  };

  auto CheckMergePhis = [&](BasicBlock *MergeBB, BasicBlock *IncA,
                            BasicBlock *IncB, unsigned &OutPreds) -> bool {
    if (MergeBB == Pred || MergeBB == IncA || MergeBB == IncB ||
        MergeBB->isEHPad() || MergeBB->hasAddressTaken() ||
        MergeBB == &Pred->getParent()->getEntryBlock())
      return false;
    OutPreds = 0;
    unsigned CountA = 0, CountB = 0, CountPred = 0;
    for (BasicBlock *P : predecessors(MergeBB)) {
      ++OutPreds;
      if (P == IncA)
        ++CountA;
      if (P == IncB)
        ++CountB;
      if (P == Pred)
        ++CountPred;
    }
    if (OutPreds < 2 || OutPreds > 8 || CountA != 1 || CountB != 1)
      return false;
    // For partial diamond collapse (`IncA != Pred && IncB != Pred`), `Pred`
    // must not already be a direct predecessor of `MergeBB`.
    if (IncA != Pred && IncB != Pred && CountPred != 0)
      return false;
    unsigned NumPhis = 0;
    for (const PHINode &Phi : MergeBB->phis()) {
      if (!Phi.getType()->isIntegerTy() || !safeType(Phi.getType()) ||
          Phi.getNumIncomingValues() != OutPreds ||
          Phi.hasMetadataOtherThanDebugLoc())
        return false;
      ++NumPhis;
    }
    return NumPhis >= 1 && NumPhis <= 4;
  };

  // Case A: Symmetric diamond (`Pred -> {Succ0, Succ1} -> MergeBB`, with
  // `MergePreds >= 2`, enabling bottom-up collapse of 2..=6 block else-if and
  // nested diamond chains!).
  if (auto *UB0 = dyn_cast<UncondBrInst>(Succ0->getTerminator())) {
    BasicBlock *MergeBB = UB0->getSuccessor();
    unsigned C0 = 0, C1 = 0, MP = 0;
    if (IsPureArm(Succ0, MergeBB, C0) && IsPureArm(Succ1, MergeBB, C1) &&
        C0 + C1 <= 28 && CheckMergePhis(MergeBB, Succ0, Succ1, MP)) {
      Out.Pred = Pred;
      Out.ThenBB = Succ0;
      Out.ElseBB = Succ1;
      Out.MergeBB = MergeBB;
      Out.IsTriangle = false;
      Out.MergePreds = MP;
      return true;
    }
  }

  // Case B: Asymmetric triangle (`Pred -> {Arm, MergeBB}` where `Arm -> MergeBB`).
  for (bool ThenIsArm : {true, false}) {
    BasicBlock *Arm = ThenIsArm ? Succ0 : Succ1;
    BasicBlock *MergeBB = ThenIsArm ? Succ1 : Succ0;
    unsigned CA = 0, MP = 0;
    if (IsPureArm(Arm, MergeBB, CA) && CA <= 24 &&
        CheckMergePhis(MergeBB, Arm, Pred, MP)) {
      Out.Pred = Pred;
      Out.ThenBB = Arm;
      Out.ElseBB = nullptr;
      Out.MergeBB = MergeBB;
      Out.IsTriangle = true;
      Out.ThenIsArm = ThenIsArm;
      Out.MergePreds = MP;
      return true;
    }
  }

  return false;
}

bool hasPureDiamond(Function &F) {
  for (BasicBlock &BB : F) {
    PureIfConvMatch M;
    if (matchPureDiamondOrTriangle(&BB, M))
      return true;
  }
  return false;
}

// Collapses pure, non-trapping, poison-free integer branch diamonds,
// asymmetric triangles, nested diamonds, and cascading 2..=6 block
// if/else-if/match chains bottom-up on a temporary clone before VM DAG
// selection so multi-block pure control flow folds directly into branchless
// 2-share masked SuperDags with zero conditional VM branches.
unsigned ifConvertPureDiamonds(Function &WorkF) {
  SmallPtrSet<const BasicBlock *, 32> MsvcNonEntry;
  collectMsvcNonEntryBlocks(WorkF, MsvcNonEntry);
  constexpr unsigned MaxConversions = 16;
  unsigned Converted = 0;
  bool Changed = true;
  while (Changed && Converted < MaxConversions) {
    Changed = false;
    for (BasicBlock &BB : WorkF) {
      if (MsvcNonEntry.contains(&BB))
        continue;
      PureIfConvMatch M;
      if (!matchPureDiamondOrTriangle(&BB, M))
        continue;
      if (MsvcNonEntry.contains(M.ThenBB) ||
          (M.ElseBB && MsvcNonEntry.contains(M.ElseBB)) ||
          MsvcNonEntry.contains(M.MergeBB))
        continue;
      auto *CondBr = cast<CondBrInst>(BB.getTerminator());
      MDNode *BaseMemberMD = CondBr->getMetadata("lyra.vm.member");
      auto SameMember = [&](const BasicBlock *Other) -> bool {
        const Instruction *T = Other ? Other->getTerminator() : nullptr;
        return (T ? T->getMetadata("lyra.vm.member") : nullptr) == BaseMemberMD;
      };
      if (!SameMember(M.ThenBB) || (M.ElseBB && !SameMember(M.ElseBB)) ||
          (M.MergePreds == 2 && !SameMember(M.MergeBB)))
        continue;
      Value *Cond = CondBr->getCondition();
      auto SpliceArm = [&](BasicBlock *Arm) {
        for (Instruction &I : *Arm) {
          if (I.isTerminator())
            continue;
          I.dropPoisonGeneratingFlags();
          if (auto *Call = dyn_cast<CallInst>(&I))
            Call->setAttributes(AttributeList());
        }
        BB.splice(CondBr->getIterator(), Arm, Arm->begin(),
                  Arm->getTerminator()->getIterator());
      };
      SpliceArm(M.ThenBB);
      if (M.ElseBB)
        SpliceArm(M.ElseBB);

      IRBuilder<> IB(CondBr);
      SmallVector<PHINode *, 4> Phis;
      for (PHINode &Phi : M.MergeBB->phis())
        Phis.push_back(&Phi);
      for (PHINode *Phi : Phis) {
        Value *TV = nullptr;
        Value *FV = nullptr;
        if (!M.IsTriangle) {
          TV = Phi->getIncomingValueForBlock(M.ThenBB);
          FV = Phi->getIncomingValueForBlock(M.ElseBB);
        } else {
          Value *ArmV = Phi->getIncomingValueForBlock(M.ThenBB);
          Value *PredV = Phi->getIncomingValueForBlock(&BB);
          TV = M.ThenIsArm ? ArmV : PredV;
          FV = M.ThenIsArm ? PredV : ArmV;
        }
        Value *Sel = IB.CreateSelect(Cond, TV, FV, "vm.ifconv");
        if (M.MergePreds == 2) {
          Phi->replaceAllUsesWith(Sel);
          Phi->eraseFromParent();
        } else if (!M.IsTriangle) {
          Phi->removeIncomingValue(M.ThenBB, /*DeletePHIIfEmpty=*/false);
          Phi->removeIncomingValue(M.ElseBB, /*DeletePHIIfEmpty=*/false);
          Phi->addIncoming(Sel, &BB);
        } else {
          Phi->removeIncomingValue(M.ThenBB, /*DeletePHIIfEmpty=*/false);
          Phi->setIncomingValueForBlock(&BB, Sel);
        }
      }

      if (M.MergePreds == 2) {
        CondBr->eraseFromParent();
        SmallPtrSet<BasicBlock *, 4> UpdatedSuccs;
        for (BasicBlock *Succ : successors(M.MergeBB)) {
          if (UpdatedSuccs.insert(Succ).second)
            Succ->replacePhiUsesWith(M.MergeBB, &BB);
        }
        BB.splice(BB.end(), M.MergeBB);
        M.ThenBB->eraseFromParent();
        if (M.ElseBB)
          M.ElseBB->eraseFromParent();
        M.MergeBB->eraseFromParent();
      } else {
        auto *NewBr = IB.CreateBr(M.MergeBB);
        if (BaseMemberMD)
          NewBr->setMetadata("lyra.vm.member", BaseMemberMD);
        CondBr->eraseFromParent();
        M.ThenBB->eraseFromParent();
        if (M.ElseBB)
          M.ElseBB->eraseFromParent();
      }
      ++Converted;
      Changed = true;
      break;
    }
  }
  return Converted;
}

// Upgrade 3B: Bounded transactional inlining of small local non-recursive leaf
// callees directly into `WorkF` before VM planning so orchestrator helpers
// disappear into VM bytecode (and can fuse into multi-block SuperDags).
static bool hasInlineableVmCallee(const Function &F, const Function &OrigF,
                                  const SmallPtrSetImpl<const Value *> &StartupSet,
                                  bool IsSharedPre) {
  const uint64_t MaxWorkInsns = IsSharedPre ? 1600u : 450u;
  const size_t MaxWorkBBs = IsSharedPre ? 220u : 56u;
  for (const BasicBlock &BB : F) {
    for (const Instruction &I : BB) {
      const auto *CI = dyn_cast<CallInst>(&I);
      if (!CI || CI->hasOperandBundles() || CI->isMustTailCall())
        continue;
      const Function *Cal = CI->getCalledFunction();
      if (!Cal || Cal == &F || Cal == &OrigF || Cal->isDeclaration() ||
          Cal->empty() || !Cal->hasLocalLinkage() || Cal->isVarArg() ||
          Cal->hasPersonalityFn() || Cal->hasSection() || Cal->hasComdat())
        continue;
      if (StartupSet.contains(Cal) || Cal->hasFnAttribute("lyra.vm") ||
          Cal->hasFnAttribute("lyra.no_vm") ||
          Cal->hasFnAttribute("lyra.no_obfuscate") ||
          Cal->hasFnAttribute("lyra.runtime") ||
          Cal->hasFnAttribute("lyra.hot_loop_outline") ||
          Cal->hasFnAttribute("lyra.vm.native_island") ||
          Cal->hasFnAttribute(Attribute::NoDuplicate) ||
          Cal->hasFnAttribute(Attribute::ReturnsTwice) ||
          Cal->hasFnAttribute(Attribute::Convergent) ||
          Cal->hasFnAttribute(Attribute::Naked) ||
          Cal->hasFnAttribute(Attribute::OptimizeNone))
        continue;
      if (Cal->size() > 4 || Cal->getInstructionCount() > 48)
        continue;
      if (F.getInstructionCount() + Cal->getInstructionCount() > MaxWorkInsns ||
          F.size() + Cal->size() > MaxWorkBBs)
        continue;
      // Reject direct recursion or call back to OrigF.
      bool Rec = false;
      for (const BasicBlock &CBB : *Cal) {
        for (const Instruction &CInst : CBB) {
          if (const auto *CCI = dyn_cast<CallBase>(&CInst)) {
            if (const Function *CC = CCI->getCalledFunction();
                CC == Cal || CC == &OrigF || CC == &F) {
              Rec = true;
              break;
            }
          }
        }
        if (Rec)
          break;
      }
      if (!Rec)
        return true;
    }
  }
  return false;
}

static uint64_t inlineSmallVmCallees(Function &WorkF, const Function &OrigF,
                                     bool IsSharedPre) {
  SmallVector<const Value *, 16> Roots;
  SmallPtrSet<const Value *, 32> StartupSet;
  lyra::startupRoots(*WorkF.getParent(), "lyra.no_obfuscate", Roots);
  lyra::reachable(Roots, StartupSet);

  const uint64_t MaxWorkInsns = IsSharedPre ? 1600u : 450u;
  const size_t MaxWorkBBs = IsSharedPre ? 220u : 56u;
  uint64_t Inlined = 0;
  constexpr uint64_t MaxInlines = 4;
  while (Inlined < MaxInlines) {
    CallInst *TargetCI = nullptr;
    for (BasicBlock &BB : WorkF) {
      for (Instruction &I : BB) {
        auto *CI = dyn_cast<CallInst>(&I);
        if (!CI || CI->hasOperandBundles() || CI->isMustTailCall())
          continue;
        Function *Cal = CI->getCalledFunction();
        if (!Cal || Cal == &WorkF || Cal == &OrigF || Cal->isDeclaration() ||
            Cal->empty() || !Cal->hasLocalLinkage() || Cal->isVarArg() ||
            Cal->hasPersonalityFn() || Cal->hasSection() || Cal->hasComdat())
          continue;
        if (StartupSet.contains(Cal) || Cal->hasFnAttribute("lyra.vm") ||
            Cal->hasFnAttribute("lyra.no_vm") ||
            Cal->hasFnAttribute("lyra.no_obfuscate") ||
            Cal->hasFnAttribute("lyra.runtime") ||
            Cal->hasFnAttribute("lyra.hot_loop_outline") ||
            Cal->hasFnAttribute("lyra.vm.native_island") ||
            Cal->hasFnAttribute(Attribute::NoDuplicate) ||
            Cal->hasFnAttribute(Attribute::ReturnsTwice) ||
            Cal->hasFnAttribute(Attribute::Convergent) ||
            Cal->hasFnAttribute(Attribute::Naked) ||
            Cal->hasFnAttribute(Attribute::OptimizeNone))
          continue;
        if (Cal->size() > 4 || Cal->getInstructionCount() > 48)
          continue;
        if (WorkF.getInstructionCount() + Cal->getInstructionCount() >
                MaxWorkInsns ||
            WorkF.size() + Cal->size() > MaxWorkBBs)
          continue;
        bool Rec = false;
        for (const BasicBlock &CBB : *Cal) {
          for (const Instruction &CInst : CBB) {
            if (const auto *CCI = dyn_cast<CallBase>(&CInst)) {
              if (const Function *CC = CCI->getCalledFunction();
                  CC == Cal || CC == &OrigF || CC == &WorkF) {
                Rec = true;
                break;
              }
            }
          }
          if (Rec)
            break;
        }
        if (Rec)
          continue;
        TargetCI = CI;
        break;
      }
      if (TargetCI)
        break;
    }
    if (!TargetCI)
      break;
    InlineFunctionInfo IFI;
    InlineResult Res = InlineFunction(*TargetCI, IFI);
    if (!Res.isSuccess())
      break;
    for (BasicBlock &BB : WorkF) {
      for (Instruction &I : BB) {
        I.setDebugLoc(DebugLoc());
        I.dropDbgRecords();
      }
    }
    ++Inlined;
  }
  return Inlined;
}

bool hasNormalizableScalarUndefOrPoison(const Instruction &I, bool AllowFP) {
  auto IsNorm = [&](const Value *V) {
    return isa<UndefValue, PoisonValue>(V) && safeType(V->getType(), AllowFP);
  };
  if (const auto *PN = dyn_cast<PHINode>(&I)) {
    for (unsigned K = 0; K != PN->getNumIncomingValues(); ++K)
      if (IsNorm(PN->getIncomingValue(K)))
        return true;
    return false;
  }
  if (const auto *Sel = dyn_cast<SelectInst>(&I))
    return IsNorm(Sel->getTrueValue()) || IsNorm(Sel->getFalseValue());
  if (const auto *IV = dyn_cast<InsertValueInst>(&I))
    return IsNorm(IV->getInsertedValueOperand());
  if (const auto *Ret = dyn_cast<ReturnInst>(&I))
    return Ret->getReturnValue() && IsNorm(Ret->getReturnValue());
  return false;
}

// Soundly refines scalar undef/poison values in PHI, select, insertvalue, and
// scalar return positions (e.g. Rust `Option<u32>` / `Result<T, E>` payload
// lanes on the uninitialized variant arm) to concrete zero/null constants.
// In LLVM IR semantics, replacing undef/poison with a concrete constant is
// always a valid refinement; arithmetic, switch, call, and metadata operands
// are intentionally left untouched.
void normalizeScalarUndefPoison(Function &WorkF, bool AllowFP) {
  SmallPtrSet<const BasicBlock *, 32> MsvcNonEntry;
  collectMsvcNonEntryBlocks(WorkF, MsvcNonEntry);
  auto Refine = [&](Value *V) -> Value * {
    if (isa<UndefValue, PoisonValue>(V) && safeType(V->getType(), AllowFP))
      return Constant::getNullValue(V->getType());
    return nullptr;
  };
  for (BasicBlock &BB : WorkF) {
    if (MsvcNonEntry.contains(&BB))
      continue;
    for (Instruction &I : BB) {
      if (auto *PN = dyn_cast<PHINode>(&I)) {
        for (unsigned K = 0; K != PN->getNumIncomingValues(); ++K) {
          if (Value *R = Refine(PN->getIncomingValue(K)))
            PN->setIncomingValue(K, R);
        }
      } else if (auto *Sel = dyn_cast<SelectInst>(&I)) {
        if (Value *R = Refine(Sel->getTrueValue()))
          Sel->setTrueValue(R);
        if (Value *R = Refine(Sel->getFalseValue()))
          Sel->setFalseValue(R);
      } else if (auto *IV = dyn_cast<InsertValueInst>(&I)) {
        if (Value *R = Refine(IV->getInsertedValueOperand()))
          IV->setOperand(1, R);
      } else if (auto *Ret = dyn_cast<ReturnInst>(&I)) {
        if (Ret->getReturnValue()) {
          if (Value *R = Refine(Ret->getReturnValue()))
            Ret->setOperand(0, R);
        }
      }
    }
  }
}

bool needsPreNormalization(const Function &F) {
  const DataLayout &DL = F.getParent()->getDataLayout();
  if (safeFlatAggregateType(F.getReturnType(), /*AllowFP=*/true) ||
      F.getReturnType()->isIntegerTy(128))
    return true;
  for (const Argument &A : F.args())
    if (safeFlatAggregateType(A.getType(), /*AllowFP=*/true) ||
        A.getType()->isIntegerTy(128))
      return true;
  SmallPtrSet<const BasicBlock *, 32> MsvcNonEntry;
  collectMsvcNonEntryBlocks(F, MsvcNonEntry);
  for (const BasicBlock &BB : F) {
    if (MsvcNonEntry.contains(&BB))
      continue;
    for (const Instruction &I : BB) {
      if (const auto *Sw = dyn_cast<SwitchInst>(&I)) {
        if (Sw->getNumCases() > MaxSwitchCases &&
            Sw->getNumCases() <= MaxSplitSwitchCases)
          return true;
      }
      if (auto *C = dyn_cast<CallInst>(&I)) {
        if (isIgnorableHintIntrinsic(*C) || isTransparentExpectIntrinsic(*C) ||
            overflowIntrinsic(*C) != Intrinsic::not_intrinsic)
          return true;
      }
      if (hasNormalizableScalarUndefOrPoison(I, /*AllowFP=*/true))
        return true;
      if (isa<ExtractValueInst, InsertValueInst>(&I) ||
          safeFlatAggregateType(I.getType(), /*AllowFP=*/true) ||
          safeSmallFixedVectorType(I.getType(), DL) ||
          I.getType()->isIntegerTy(128))
        return true;
      for (const Use &U : I.operands())
        if (safeFlatAggregateType(U->getType(), /*AllowFP=*/true) ||
            safeSmallFixedVectorType(U->getType(), DL) ||
            U->getType()->isIntegerTy(128))
          return true;
    }
  }
  return false;
}

std::pair<Value *, Value *> emitUMul64Overflow(IRBuilder<> &B, Value *A,
                                               Value *BV) {
  Type *I64 = A->getType();
  Value *Mask32 = ConstantInt::get(I64, UINT64_C(0xFFFFFFFF));
  Value *C32 = ConstantInt::get(I64, 32);
  Value *Zero = ConstantInt::get(I64, 0);
  Value *Res = B.CreateMul(A, BV, "vm.umul64.res");
  Value *ALo = B.CreateAnd(A, Mask32, "vm.umul64.al");
  Value *AHi = B.CreateLShr(A, C32, "vm.umul64.ah");
  Value *BLo = B.CreateAnd(BV, Mask32, "vm.umul64.bl");
  Value *BHi = B.CreateLShr(BV, C32, "vm.umul64.bh");
  Value *BothHi = B.CreateAnd(B.CreateICmpNE(AHi, Zero, "vm.umul64.ahn"),
                              B.CreateICmpNE(BHi, Zero, "vm.umul64.bhn"),
                              "vm.umul64.both");
  Value *LoCarry = B.CreateLShr(B.CreateMul(ALo, BLo, "vm.umul64.ll"), C32,
                                "vm.umul64.lc");
  Value *Mid = B.CreateAdd(
      B.CreateAdd(LoCarry, B.CreateMul(AHi, BLo, "vm.umul64.hl"),
                  "vm.umul64.m1"),
      B.CreateMul(ALo, BHi, "vm.umul64.lh"), "vm.umul64.mid");
  Value *MidHi = B.CreateICmpNE(B.CreateLShr(Mid, C32, "vm.umul64.mh"), Zero,
                                "vm.umul64.mov");
  Value *Ov = B.CreateOr(BothHi, MidHi, "vm.umul64.ov");
  return {Res, Ov};
}

std::pair<Value *, Value *> emitOverflowScalar(CallInst *C, Intrinsic::ID ID) {
  IRBuilder<> B(C);
  Value *A = C->getArgOperand(0);
  Value *BV = C->getArgOperand(1);
  auto *ITy = cast<IntegerType>(A->getType());
  unsigned W = ITy->getBitWidth();
  Value *Zero = ConstantInt::get(ITy, 0);
  switch (ID) {
  case Intrinsic::uadd_with_overflow: {
    Value *Res = B.CreateAdd(A, BV, "vm.uadd.res");
    Value *Ov = B.CreateICmpULT(Res, A, "vm.uadd.ov");
    return {Res, Ov};
  }
  case Intrinsic::usub_with_overflow: {
    Value *Res = B.CreateSub(A, BV, "vm.usub.res");
    Value *Ov = B.CreateICmpULT(A, BV, "vm.usub.ov");
    return {Res, Ov};
  }
  case Intrinsic::sadd_with_overflow: {
    Value *Res = B.CreateAdd(A, BV, "vm.sadd.res");
    Value *Ov = B.CreateICmpSLT(
        B.CreateAnd(B.CreateXor(Res, A, "vm.sadd.xa"),
                    B.CreateXor(Res, BV, "vm.sadd.xb"), "vm.sadd.m"),
        Zero, "vm.sadd.ov");
    return {Res, Ov};
  }
  case Intrinsic::ssub_with_overflow: {
    Value *Res = B.CreateSub(A, BV, "vm.ssub.res");
    Value *Ov = B.CreateICmpSLT(
        B.CreateAnd(B.CreateXor(A, BV, "vm.ssub.xab"),
                    B.CreateXor(A, Res, "vm.ssub.xar"), "vm.ssub.m"),
        Zero, "vm.ssub.ov");
    return {Res, Ov};
  }
  case Intrinsic::umul_with_overflow: {
    if (W <= 32) {
      Type *I64 = B.getInt64Ty();
      Value *AW = B.CreateZExt(A, I64, "vm.umul.aw");
      Value *BW = B.CreateZExt(BV, I64, "vm.umul.bw");
      Value *PW = B.CreateMul(AW, BW, "vm.umul.pw");
      Value *Res = B.CreateTrunc(PW, ITy, "vm.umul.res");
      Value *Hi = B.CreateLShr(PW, ConstantInt::get(I64, W), "vm.umul.hi");
      Value *Ov = B.CreateICmpNE(Hi, ConstantInt::get(I64, 0), "vm.umul.ov");
      return {Res, Ov};
    }
    return emitUMul64Overflow(B, A, BV);
  }
  case Intrinsic::smul_with_overflow: {
    if (W <= 32) {
      Type *I64 = B.getInt64Ty();
      Value *AW = B.CreateSExt(A, I64, "vm.smul.aw");
      Value *BW = B.CreateSExt(BV, I64, "vm.smul.bw");
      Value *PW = B.CreateMul(AW, BW, "vm.smul.pw");
      Value *Res = B.CreateTrunc(PW, ITy, "vm.smul.res");
      Value *Check = B.CreateSExt(Res, I64, "vm.smul.chk");
      Value *Ov = B.CreateICmpNE(Check, PW, "vm.smul.ov");
      return {Res, Ov};
    }
    Value *Res = B.CreateMul(A, BV, "vm.smul64.res");
    Value *ANeg = B.CreateICmpSLT(A, Zero, "vm.smul64.an");
    Value *BNeg = B.CreateICmpSLT(BV, Zero, "vm.smul64.bn");
    Value *UA = B.CreateSelect(ANeg, B.CreateSub(Zero, A, "vm.smul64.na"), A,
                               "vm.smul64.ua");
    Value *UB = B.CreateSelect(BNeg, B.CreateSub(Zero, BV, "vm.smul64.nb"), BV,
                               "vm.smul64.ub");
    auto [UMag, UOv] = emitUMul64Overflow(B, UA, UB);
    Value *ProdNeg = B.CreateXor(ANeg, BNeg, "vm.smul64.pn");
    Value *Limit = B.CreateSelect(
        ProdNeg, ConstantInt::get(ITy, UINT64_C(0x8000000000000000)),
        ConstantInt::get(ITy, UINT64_C(0x7FFFFFFFFFFFFFFF)), "vm.smul64.lim");
    Value *Ov = B.CreateOr(UOv, B.CreateICmpUGT(UMag, Limit, "vm.smul64.gt"),
                           "vm.smul64.ov");
    return {Res, Ov};
  }
  default:
    llvm_unreachable("unexpected overflow intrinsic");
  }
}

void stripHintsAndExpects(Function &WorkF) {
  SmallVector<CallInst *, 16> Hints;
  SmallVector<CallInst *, 8> Expects;
  for (BasicBlock &BB : WorkF) {
    for (Instruction &I : BB) {
      if (auto *C = dyn_cast<CallInst>(&I)) {
        if (isIgnorableHintIntrinsic(*C))
          Hints.push_back(C);
        else if (isTransparentExpectIntrinsic(*C))
          Expects.push_back(C);
      }
    }
  }
  for (CallInst *C : Expects) {
    C->replaceAllUsesWith(C->getArgOperand(0));
    C->eraseFromParent();
  }
  for (CallInst *C : Hints)
    C->eraseFromParent();
}

// Split large switches (16 < NumCases <= MaxSplitSwitchCases) into a balanced
// binary tree of unsigned `icmp ult` pivots whose leaf switches each have at
// most MaxSwitchCases (16) cases, preserving exact PHI incoming multiplicity.
Reason splitLargeSwitches(Function &WorkF) {
  SmallPtrSet<const BasicBlock *, 32> MsvcNonEntry;
  collectMsvcNonEntryBlocks(WorkF, MsvcNonEntry);
  SmallVector<SwitchInst *, 4> LargeSwitches;
  for (BasicBlock &BB : WorkF) {
    if (MsvcNonEntry.contains(&BB))
      continue;
    if (auto *S = dyn_cast<SwitchInst>(BB.getTerminator())) {
      if (S->getNumCases() > MaxSwitchCases) {
        if (S->getNumCases() > MaxSplitSwitchCases)
          return SwitchCaseBudget;
        LargeSwitches.push_back(S);
      }
    }
  }
  if (LargeSwitches.empty())
    return Success;

  for (SwitchInst *S : LargeSwitches) {
    BasicBlock *OrigBB = S->getParent();
    BasicBlock *DefaultBB = S->getDefaultDest();
    Value *Cond = S->getCondition();
    SmallVector<std::pair<ConstantInt *, BasicBlock *>, 64> Cases;
    Cases.reserve(S->getNumCases());
    for (auto C : S->cases())
      Cases.emplace_back(C.getCaseValue(), C.getCaseSuccessor());
    std::sort(Cases.begin(), Cases.end(),
              [](const auto &A, const auto &B) {
                return A.first->getValue().ult(B.first->getValue());
              });

    SmallPtrSet<BasicBlock *, 32> UniqueSuccs;
    DenseMap<BasicBlock *, SmallVector<std::pair<PHINode *, Value *>, 4>> PhiVals;
    for (BasicBlock *Succ : successors(OrigBB)) {
      if (!UniqueSuccs.insert(Succ).second)
        continue;
      auto &Entry = PhiVals[Succ];
      for (PHINode &PN : Succ->phis())
        Entry.emplace_back(&PN, PN.getIncomingValueForBlock(OrigBB));
    }
    for (BasicBlock *Succ : UniqueSuccs) {
      for (PHINode &PN : Succ->phis()) {
        for (int Idx = PN.getBasicBlockIndex(OrigBB); Idx != -1;
             Idx = PN.getBasicBlockIndex(OrigBB))
          PN.removeIncomingValue(Idx, /*DeletePHIIfEmpty=*/false);
      }
    }
    S->eraseFromParent();

    std::function<void(BasicBlock *, size_t, size_t)> EmitSubtree =
        [&](BasicBlock *CurBB, size_t Lo, size_t Hi) {
          if (Hi - Lo <= MaxSwitchCases) {
            IRBuilder<> B(CurBB);
            SwitchInst *Leaf = B.CreateSwitch(
                Cond, DefaultBB, static_cast<unsigned>(Hi - Lo));
            for (size_t K = Lo; K != Hi; ++K)
              Leaf->addCase(Cases[K].first, Cases[K].second);
            for (BasicBlock *Succ : successors(CurBB)) {
              auto It = PhiVals.find(Succ);
              if (It == PhiVals.end())
                continue;
              for (auto [PN, Val] : It->second)
                PN->addIncoming(Val, CurBB);
            }
            return;
          }
          size_t Mid = Lo + (Hi - Lo) / 2;
          BasicBlock *LoBB =
              BasicBlock::Create(WorkF.getContext(), "vm.sw.lo", &WorkF);
          BasicBlock *HiBB =
              BasicBlock::Create(WorkF.getContext(), "vm.sw.hi", &WorkF);
          IRBuilder<> B(CurBB);
          Value *IsLo = B.CreateICmpULT(Cond, Cases[Mid].first, "vm.sw.cmp");
          B.CreateCondBr(IsLo, LoBB, HiBB);
          EmitSubtree(LoBB, Lo, Mid);
          EmitSubtree(HiBB, Mid, Hi);
        };
    EmitSubtree(OrigBB, 0, Cases.size());
  }
  return Success;
}

// Scalarize small fixed-width (up to 128-bit closed SLP, including <16 x i8>,
// <8 x i16>, <4 x i32>/<4 x float>, <2 x i64>/<2 x double>) vectors on a
// temporary clone before VM planning. Fails closed on ABI vectors, scalable
// vectors, i1 vectors, >64 vector instructions, or unsupported vector ops.
Reason scalarizeSmallFixedVectors(Function &WorkF) {
  const DataLayout &DL = WorkF.getParent()->getDataLayout();
  if (WorkF.getReturnType()->isVectorTy())
    return UnsupportedType;
  for (const Argument &A : WorkF.args())
    if (A.getType()->isVectorTy())
      return UnsupportedType;

  auto IsSupportedVecConst = [&](const Value *V) -> bool {
    const auto *C = dyn_cast<Constant>(V);
    if (!C)
      return false;
    auto *VTy = dyn_cast<FixedVectorType>(C->getType());
    if (!VTy || !safeSmallFixedVectorType(VTy, DL))
      return false;
    unsigned N = VTy->getNumElements();
    for (unsigned I = 0; I != N; ++I)
      if (!C->getAggregateElement(I))
        return false;
    return true;
  };

  SmallPtrSet<const BasicBlock *, 32> MsvcNonEntry;
  collectMsvcNonEntryBlocks(WorkF, MsvcNonEntry);
  SmallVector<Instruction *, 32> VecInsts;
  SmallPtrSet<const Instruction *, 32> VecInstSet;
  for (BasicBlock &BB : WorkF) {
    if (MsvcNonEntry.contains(&BB))
      continue;
    for (Instruction &I : BB) {
      bool TouchesVec = I.getType()->isVectorTy();
      if (!TouchesVec) {
        for (const Use &U : I.operands()) {
          if (U->getType()->isVectorTy()) {
            TouchesVec = true;
            break;
          }
        }
      }
      if (!TouchesVec)
        continue;
      if (VecInsts.size() >= 64)
        return UnsupportedType;
      bool Supported = false;
      if (auto *SI = dyn_cast<StoreInst>(&I)) {
        Supported = !SI->isVolatile() && !SI->isAtomic() &&
                    SI->getPointerAddressSpace() == 0 &&
                    safeSmallFixedVectorType(SI->getValueOperand()->getType(), DL);
      } else if (auto *LI = dyn_cast<LoadInst>(&I)) {
        Supported = !LI->isVolatile() && !LI->isAtomic() &&
                    LI->getPointerAddressSpace() == 0 &&
                    safeSmallFixedVectorType(LI->getType(), DL);
      } else if (auto *IE = dyn_cast<InsertElementInst>(&I)) {
        auto *IdxCI = dyn_cast<ConstantInt>(IE->getOperand(2));
        auto *VTy = dyn_cast<FixedVectorType>(IE->getType());
        Supported = VTy && safeSmallFixedVectorType(VTy, DL) && IdxCI &&
                    IdxCI->getValue().ult(VTy->getNumElements());
      } else if (auto *EE = dyn_cast<ExtractElementInst>(&I)) {
        auto *IdxCI = dyn_cast<ConstantInt>(EE->getIndexOperand());
        auto *VTy = dyn_cast<FixedVectorType>(EE->getVectorOperandType());
        Supported = VTy && safeSmallFixedVectorType(VTy, DL) && IdxCI &&
                    IdxCI->getValue().ult(VTy->getNumElements());
      } else if (auto *SV = dyn_cast<ShuffleVectorInst>(&I)) {
        auto *OutTy = dyn_cast<FixedVectorType>(SV->getType());
        auto *SrcTy = dyn_cast<FixedVectorType>(SV->getOperand(0)->getType());
        Supported = OutTy && SrcTy && safeSmallFixedVectorType(OutTy, DL) &&
                    safeSmallFixedVectorType(SrcTy, DL) &&
                    OutTy->getElementType() == SrcTy->getElementType();
      } else if (auto *Sel = dyn_cast<SelectInst>(&I)) {
        Supported = safeSmallFixedVectorType(Sel->getType(), DL) &&
                    Sel->getCondition()->getType()->isIntegerTy(1);
      } else if (auto *PN = dyn_cast<PHINode>(&I)) {
        Supported = safeSmallFixedVectorType(PN->getType(), DL);
      } else if (auto *UO = dyn_cast<UnaryOperator>(&I)) {
        Supported = UO->getOpcode() == Instruction::FNeg &&
                    safeSmallFixedVectorType(UO->getType(), DL) &&
                    (UO->getType()->getScalarType()->isFloatTy() ||
                     UO->getType()->getScalarType()->isDoubleTy());
      } else if (auto *BO = dyn_cast<BinaryOperator>(&I)) {
        bool IntVec = BO->getType()->getScalarType()->isIntegerTy() &&
                      (BO->getOpcode() == Instruction::Add ||
                       BO->getOpcode() == Instruction::Sub ||
                       BO->getOpcode() == Instruction::Mul ||
                       BO->getOpcode() == Instruction::And ||
                       BO->getOpcode() == Instruction::Or ||
                       BO->getOpcode() == Instruction::Xor ||
                       BO->getOpcode() == Instruction::Shl ||
                       BO->getOpcode() == Instruction::LShr ||
                       BO->getOpcode() == Instruction::AShr);
        bool FpVec = (BO->getType()->getScalarType()->isFloatTy() ||
                      BO->getType()->getScalarType()->isDoubleTy()) &&
                     (BO->getOpcode() == Instruction::FAdd ||
                      BO->getOpcode() == Instruction::FSub ||
                      BO->getOpcode() == Instruction::FMul ||
                      BO->getOpcode() == Instruction::FDiv ||
                      BO->getOpcode() == Instruction::FRem);
        Supported = safeSmallFixedVectorType(BO->getType(), DL) &&
                    (IntVec || FpVec);
      } else if (auto *CI = dyn_cast<CastInst>(&I)) {
        auto *DstTy = dyn_cast<FixedVectorType>(CI->getType());
        auto *SrcTy = dyn_cast<FixedVectorType>(CI->getSrcTy());
        if (DstTy && SrcTy && safeSmallFixedVectorType(DstTy, DL) &&
            safeSmallFixedVectorType(SrcTy, DL) &&
            DstTy->getNumElements() == SrcTy->getNumElements()) {
          unsigned Opc = CI->getOpcode();
          bool SameElemWidth =
              DL.getTypeSizeInBits(DstTy->getElementType()) ==
              DL.getTypeSizeInBits(SrcTy->getElementType());
          Supported =
              Opc == Instruction::ZExt || Opc == Instruction::SExt ||
              Opc == Instruction::Trunc || Opc == Instruction::FPTrunc ||
              Opc == Instruction::FPExt || Opc == Instruction::SIToFP ||
              Opc == Instruction::UIToFP || Opc == Instruction::FPToSI ||
              Opc == Instruction::FPToUI ||
              (Opc == Instruction::BitCast && SameElemWidth &&
               !DstTy->getElementType()->isPointerTy() &&
               !SrcTy->getElementType()->isPointerTy());
        }
      } else if (auto *Call = dyn_cast<CallInst>(&I)) {
        const auto *Callee = dyn_cast<Function>(Call->getCalledOperand());
        if (Callee && Callee->isIntrinsic() && !Call->hasOperandBundles() &&
            !Call->isMustTailCall() &&
            Callee->getFunctionType() == Call->getFunctionType()) {
          Intrinsic::ID ID = Callee->getIntrinsicID();
          if (auto *VTy = dyn_cast<FixedVectorType>(Call->getType());
              VTy && safeSmallFixedVectorType(VTy, DL) &&
              VTy->getElementType()->isIntegerTy()) {
            unsigned ElemBits =
                cast<IntegerType>(VTy->getElementType())->getBitWidth();
            switch (ID) {
            case Intrinsic::fshl:
            case Intrinsic::fshr:
              Supported = Call->arg_size() == 3 &&
                          Call->getArgOperand(0)->getType() == VTy &&
                          Call->getArgOperand(1)->getType() == VTy &&
                          Call->getArgOperand(2)->getType() == VTy;
              break;
            case Intrinsic::bswap:
              Supported = Call->arg_size() == 1 && (ElemBits % 16 == 0) &&
                          Call->getArgOperand(0)->getType() == VTy;
              break;
            case Intrinsic::bitreverse:
            case Intrinsic::ctpop:
              Supported = Call->arg_size() == 1 &&
                          Call->getArgOperand(0)->getType() == VTy;
              break;
            case Intrinsic::smin:
            case Intrinsic::smax:
            case Intrinsic::umin:
            case Intrinsic::umax:
              Supported = Call->arg_size() == 2 &&
                          Call->getArgOperand(0)->getType() == VTy &&
                          Call->getArgOperand(1)->getType() == VTy;
              break;
            case Intrinsic::abs:
              Supported = Call->arg_size() == 2 &&
                          Call->getArgOperand(0)->getType() == VTy &&
                          Call->getArgOperand(1)->getType()->isIntegerTy(1) &&
                          isa<ConstantInt>(Call->getArgOperand(1));
              break;
            default:
              break;
            }
          } else if (auto *VTy = dyn_cast<FixedVectorType>(Call->getType());
                     VTy && safeSmallFixedVectorType(VTy, DL) &&
                     (VTy->getElementType()->isFloatTy() ||
                      VTy->getElementType()->isDoubleTy())) {
            switch (ID) {
            case Intrinsic::fabs:
            case Intrinsic::sqrt:
            case Intrinsic::floor:
            case Intrinsic::ceil:
            case Intrinsic::trunc:
            case Intrinsic::round:
            case Intrinsic::roundeven:
            case Intrinsic::rint:
            case Intrinsic::nearbyint:
              Supported = Call->arg_size() == 1 &&
                          Call->getArgOperand(0)->getType() == VTy;
              break;
            case Intrinsic::copysign:
            case Intrinsic::minnum:
            case Intrinsic::maxnum:
            case Intrinsic::minimum:
            case Intrinsic::maximum:
              Supported = Call->arg_size() == 2 &&
                          Call->getArgOperand(0)->getType() == VTy &&
                          Call->getArgOperand(1)->getType() == VTy;
              break;
            case Intrinsic::fma:
            case Intrinsic::fmuladd:
              Supported = Call->arg_size() == 3 &&
                          Call->getArgOperand(0)->getType() == VTy &&
                          Call->getArgOperand(1)->getType() == VTy &&
                          Call->getArgOperand(2)->getType() == VTy;
              break;
            default:
              break;
            }
          } else if (Call->arg_size() == 1) {
            auto *SrcTy =
                dyn_cast<FixedVectorType>(Call->getArgOperand(0)->getType());
            if (SrcTy && safeSmallFixedVectorType(SrcTy, DL) &&
                SrcTy->getElementType()->isIntegerTy() &&
                Call->getType() == SrcTy->getElementType()) {
              switch (ID) {
              case Intrinsic::vector_reduce_add:
              case Intrinsic::vector_reduce_mul:
              case Intrinsic::vector_reduce_and:
              case Intrinsic::vector_reduce_or:
              case Intrinsic::vector_reduce_xor:
              case Intrinsic::vector_reduce_smin:
              case Intrinsic::vector_reduce_smax:
              case Intrinsic::vector_reduce_umin:
              case Intrinsic::vector_reduce_umax:
                Supported = true;
                break;
              default:
                break;
              }
            }
          }
        }
      }
      if (!Supported)
        return UnsupportedType;
      VecInsts.push_back(&I);
      VecInstSet.insert(&I);
    }
  }
  if (VecInsts.empty())
    return Success;

  for (Instruction *I : VecInsts) {
    for (const Use &U : I->operands()) {
      if (!U->getType()->isVectorTy())
        continue;
      if (auto *OpI = dyn_cast<Instruction>(U.get())) {
        if (!VecInstSet.contains(OpI))
          return UnsupportedType;
      } else if (!IsSupportedVecConst(U.get())) {
        return UnsupportedType;
      }
    }
  }

  DenseMap<const Value *, SmallVector<Value *, 16>> VecMap;
  SmallVector<PHINode *, 8> VecPhis;
  for (Instruction *I : VecInsts) {
    if (auto *PN = dyn_cast<PHINode>(I)) {
      auto *VTy = cast<FixedVectorType>(PN->getType());
      unsigned N = VTy->getNumElements();
      Type *ElemTy = VTy->getElementType();
      IRBuilder<> PB(PN);
      SmallVector<Value *, 16> Lanes;
      Lanes.reserve(N);
      for (unsigned K = 0; K != N; ++K)
        Lanes.push_back(PB.CreatePHI(ElemTy, PN->getNumIncomingValues(),
                                     "vm.vphi." + std::to_string(K)));
      VecMap[PN] = std::move(Lanes);
      VecPhis.push_back(PN);
    }
  }

  auto GetLanes = [&](Value *V) -> SmallVector<Value *, 16> {
    auto It = VecMap.find(V);
    if (It != VecMap.end())
      return It->second;
    auto *C = cast<Constant>(V);
    unsigned N = cast<FixedVectorType>(C->getType())->getNumElements();
    SmallVector<Value *, 16> Lanes;
    Lanes.reserve(N);
    for (unsigned K = 0; K != N; ++K)
      Lanes.push_back(C->getAggregateElement(K));
    return Lanes;
  };

  Type *I8 = Type::getInt8Ty(WorkF.getContext());
  Type *I64 = Type::getInt64Ty(WorkF.getContext());
  auto LanePtr = [&](IRBuilder<> &B, Value *BasePtr, uint64_t Offset) -> Value * {
    if (Offset == 0)
      return BasePtr;
    return B.CreateInBoundsGEP(I8, BasePtr, ConstantInt::get(I64, Offset),
                               "vm.vgep");
  };

  ReversePostOrderTraversal<Function *> RPOT(&WorkF);
  for (BasicBlock *BB : RPOT) {
    for (Instruction &I : llvm::make_early_inc_range(*BB)) {
      if (!VecInstSet.contains(&I) || isa<PHINode>(&I))
        continue;
      IRBuilder<> B(&I);
      if (auto *LI = dyn_cast<LoadInst>(&I)) {
        auto *VTy = cast<FixedVectorType>(LI->getType());
        unsigned N = VTy->getNumElements();
        Type *ElemTy = VTy->getElementType();
        uint64_t ElemSize = DL.getTypeStoreSize(ElemTy);
        SmallVector<Value *, 8> Lanes;
        Lanes.reserve(N);
        for (unsigned K = 0; K != N; ++K) {
          uint64_t Off = K * ElemSize;
          Value *Ptr = LanePtr(B, LI->getPointerOperand(), Off);
          Lanes.push_back(B.CreateAlignedLoad(
              ElemTy, Ptr, commonAlignment(LI->getAlign(), Off),
              "vm.vld." + std::to_string(K)));
        }
        VecMap[LI] = std::move(Lanes);
      } else if (auto *SI = dyn_cast<StoreInst>(&I)) {
        auto *VTy = cast<FixedVectorType>(SI->getValueOperand()->getType());
        unsigned N = VTy->getNumElements();
        uint64_t ElemSize = DL.getTypeStoreSize(VTy->getElementType());
        auto Lanes = GetLanes(SI->getValueOperand());
        for (unsigned K = 0; K != N; ++K) {
          uint64_t Off = K * ElemSize;
          Value *Ptr = LanePtr(B, SI->getPointerOperand(), Off);
          B.CreateAlignedStore(Lanes[K], Ptr,
                               commonAlignment(SI->getAlign(), Off));
        }
      } else if (auto *IE = dyn_cast<InsertElementInst>(&I)) {
        auto Lanes = GetLanes(IE->getOperand(0));
        unsigned Idx =
            static_cast<unsigned>(cast<ConstantInt>(IE->getOperand(2))->getZExtValue());
        Lanes[Idx] = IE->getOperand(1);
        VecMap[IE] = std::move(Lanes);
      } else if (auto *EE = dyn_cast<ExtractElementInst>(&I)) {
        auto Lanes = GetLanes(EE->getVectorOperand());
        unsigned Idx = static_cast<unsigned>(
            cast<ConstantInt>(EE->getIndexOperand())->getZExtValue());
        EE->replaceAllUsesWith(Lanes[Idx]);
      } else if (auto *SV = dyn_cast<ShuffleVectorInst>(&I)) {
        auto *OutTy = cast<FixedVectorType>(SV->getType());
        Type *ElemTy = OutTy->getElementType();
        auto L0 = GetLanes(SV->getOperand(0));
        auto L1 = GetLanes(SV->getOperand(1));
        int SrcN = static_cast<int>(L0.size());
        SmallVector<Value *, 8> Out;
        Out.reserve(OutTy->getNumElements());
        for (int MaskIdx : SV->getShuffleMask()) {
          if (MaskIdx < 0)
            Out.push_back(PoisonValue::get(ElemTy));
          else if (MaskIdx < SrcN)
            Out.push_back(L0[static_cast<size_t>(MaskIdx)]);
          else
            Out.push_back(L1[static_cast<size_t>(MaskIdx - SrcN)]);
        }
        VecMap[SV] = std::move(Out);
      } else if (auto *Sel = dyn_cast<SelectInst>(&I)) {
        auto L = GetLanes(Sel->getTrueValue());
        auto R = GetLanes(Sel->getFalseValue());
        SmallVector<Value *, 8> Out;
        Out.reserve(L.size());
        for (size_t K = 0; K != L.size(); ++K)
          Out.push_back(B.CreateSelect(Sel->getCondition(), L[K], R[K],
                                       "vm.vsel." + std::to_string(K)));
        VecMap[Sel] = std::move(Out);
      } else if (auto *UO = dyn_cast<UnaryOperator>(&I)) {
        auto Src = GetLanes(UO->getOperand(0));
        SmallVector<Value *, 8> Out;
        Out.reserve(Src.size());
        for (size_t K = 0; K != Src.size(); ++K) {
          Value *V = B.CreateUnOp(UO->getOpcode(), Src[K],
                                  "vm.vun." + std::to_string(K));
          if (auto *NewI = dyn_cast<Instruction>(V))
            NewI->copyIRFlags(UO);
          Out.push_back(V);
        }
        VecMap[UO] = std::move(Out);
      } else if (auto *BO = dyn_cast<BinaryOperator>(&I)) {
        auto L = GetLanes(BO->getOperand(0));
        auto R = GetLanes(BO->getOperand(1));
        SmallVector<Value *, 8> Out;
        Out.reserve(L.size());
        for (size_t K = 0; K != L.size(); ++K) {
          Value *V = B.CreateBinOp(BO->getOpcode(), L[K], R[K],
                                   "vm.vbin." + std::to_string(K));
          if (auto *NewI = dyn_cast<Instruction>(V))
            NewI->copyIRFlags(BO);
          Out.push_back(V);
        }
        VecMap[BO] = std::move(Out);
      } else if (auto *CI = dyn_cast<CastInst>(&I)) {
        auto Src = GetLanes(CI->getOperand(0));
        Type *DstElemTy = cast<FixedVectorType>(CI->getType())->getElementType();
        SmallVector<Value *, 8> Out;
        Out.reserve(Src.size());
        for (size_t K = 0; K != Src.size(); ++K)
          Out.push_back(B.CreateCast(CI->getOpcode(), Src[K], DstElemTy,
                                     "vm.vcast." + std::to_string(K)));
        VecMap[CI] = std::move(Out);
      } else if (auto *Call = dyn_cast<CallInst>(&I)) {
        Module *M = WorkF.getParent();
        Intrinsic::ID ID =
            cast<Function>(Call->getCalledOperand())->getIntrinsicID();
        if (auto *VTy = dyn_cast<FixedVectorType>(Call->getType())) {
          Type *ElemTy = VTy->getElementType();
          Function *ScalarDecl =
              Intrinsic::getOrInsertDeclaration(M, ID, {ElemTy});
          SmallVector<Value *, 8> Out;
          Out.reserve(VTy->getNumElements());
          auto EmitLaneCall = [&](ArrayRef<Value *> Args, size_t K) {
            CallInst *CI2 =
                B.CreateCall(ScalarDecl, Args, "vm.vint." + std::to_string(K));
            CI2->copyIRFlags(Call);
            Out.push_back(CI2);
          };
          if (ID == Intrinsic::fshl || ID == Intrinsic::fshr ||
              ID == Intrinsic::fma || ID == Intrinsic::fmuladd) {
            auto L0 = GetLanes(Call->getArgOperand(0));
            auto L1 = GetLanes(Call->getArgOperand(1));
            auto L2 = GetLanes(Call->getArgOperand(2));
            for (size_t K = 0; K != L0.size(); ++K)
              EmitLaneCall({L0[K], L1[K], L2[K]}, K);
          } else if (Call->arg_size() == 1) {
            auto L0 = GetLanes(Call->getArgOperand(0));
            for (size_t K = 0; K != L0.size(); ++K)
              EmitLaneCall({L0[K]}, K);
          } else if (ID == Intrinsic::abs) {
            auto L0 = GetLanes(Call->getArgOperand(0));
            Value *PoisonFlag = Call->getArgOperand(1);
            for (size_t K = 0; K != L0.size(); ++K)
              EmitLaneCall({L0[K], PoisonFlag}, K);
          } else {
            auto L0 = GetLanes(Call->getArgOperand(0));
            auto L1 = GetLanes(Call->getArgOperand(1));
            for (size_t K = 0; K != L0.size(); ++K)
              EmitLaneCall({L0[K], L1[K]}, K);
          }
          VecMap[Call] = std::move(Out);
        } else {
          auto Lanes = GetLanes(Call->getArgOperand(0));
          Type *ElemTy = Call->getType();
          Value *Acc = Lanes[0];
          for (size_t K = 1; K != Lanes.size(); ++K) {
            switch (ID) {
            case Intrinsic::vector_reduce_add:
              Acc = B.CreateAdd(Acc, Lanes[K], "vm.vred");
              break;
            case Intrinsic::vector_reduce_mul:
              Acc = B.CreateMul(Acc, Lanes[K], "vm.vred");
              break;
            case Intrinsic::vector_reduce_and:
              Acc = B.CreateAnd(Acc, Lanes[K], "vm.vred");
              break;
            case Intrinsic::vector_reduce_or:
              Acc = B.CreateOr(Acc, Lanes[K], "vm.vred");
              break;
            case Intrinsic::vector_reduce_xor:
              Acc = B.CreateXor(Acc, Lanes[K], "vm.vred");
              break;
            case Intrinsic::vector_reduce_smin:
              Acc = B.CreateCall(
                  Intrinsic::getOrInsertDeclaration(M, Intrinsic::smin,
                                                    {ElemTy}),
                  {Acc, Lanes[K]}, "vm.vred");
              break;
            case Intrinsic::vector_reduce_smax:
              Acc = B.CreateCall(
                  Intrinsic::getOrInsertDeclaration(M, Intrinsic::smax,
                                                    {ElemTy}),
                  {Acc, Lanes[K]}, "vm.vred");
              break;
            case Intrinsic::vector_reduce_umin:
              Acc = B.CreateCall(
                  Intrinsic::getOrInsertDeclaration(M, Intrinsic::umin,
                                                    {ElemTy}),
                  {Acc, Lanes[K]}, "vm.vred");
              break;
            case Intrinsic::vector_reduce_umax:
              Acc = B.CreateCall(
                  Intrinsic::getOrInsertDeclaration(M, Intrinsic::umax,
                                                    {ElemTy}),
                  {Acc, Lanes[K]}, "vm.vred");
              break;
            default:
              llvm_unreachable("unexpected vector reduction intrinsic");
            }
          }
          Call->replaceAllUsesWith(Acc);
        }
      }
    }
  }

  for (PHINode *PN : VecPhis) {
    auto &ScalarPhis = VecMap[PN];
    for (unsigned In = 0, E = PN->getNumIncomingValues(); In != E; ++In) {
      BasicBlock *InBB = PN->getIncomingBlock(In);
      auto InLanes = GetLanes(PN->getIncomingValue(In));
      for (size_t K = 0; K != ScalarPhis.size(); ++K)
        cast<PHINode>(ScalarPhis[K])->addIncoming(InLanes[K], InBB);
    }
  }

  for (Instruction *I : VecInsts)
    I->dropAllReferences();
  for (Instruction *I : VecInsts)
    I->eraseFromParent();
  return Success;
}

// Portable zero-libcall 128-bit division/remainder helper (`__lyra_vm_divrem128`)
// implemented purely in 64-bit integer arithmetic so Linux, macOS, and Windows
// MSVC never emit `__udivti3` / `__divti3` / `__umodti3` / `__modti3` calls.
// `Op`: 0 = udiv, 1 = urem, 2 = sdiv, 3 = srem.
static Function *getOrCreateI128DivRemHelper(Module &M, bool &CreatedNew) {
  CreatedNew = false;
  if (Function *Existing = M.getFunction("__lyra_vm_divrem128"))
    return Existing;

  LLVMContext &C = M.getContext();
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  StructType *RetTy = StructType::get(C, {I64, I64});
  FunctionType *FT =
      FunctionType::get(RetTy, {I64, I64, I64, I64, I32}, /*isVarArg=*/false);
  Function *Fn = Function::Create(FT, GlobalValue::InternalLinkage,
                                  "__lyra_vm_divrem128", &M);
  Fn->setCallingConv(CallingConv::Fast);
  Fn->addFnAttr(Attribute::NoInline);
  Fn->addFnAttr(Attribute::NoUnwind);
  Fn->addFnAttr(Attribute::WillReturn);
  Fn->addFnAttr(Attribute::getWithMemoryEffects(C, MemoryEffects::none()));
  Fn->addFnAttr("lyra.runtime");

  BasicBlock *Entry = BasicBlock::Create(C, "entry", Fn);
  BasicBlock *Fast64BB = BasicBlock::Create(C, "div.fast64", Fn);
  BasicBlock *SlowChkBB = BasicBlock::Create(C, "div.slowchk", Fn);
  BasicBlock *PrepLoopBB = BasicBlock::Create(C, "div.preploop", Fn);
  BasicBlock *LoopBB = BasicBlock::Create(C, "div.loop", Fn);
  BasicBlock *ExitBB = BasicBlock::Create(C, "div.exit", Fn);

  Value *Zero64 = ConstantInt::get(I64, 0);
  Value *One64 = ConstantInt::get(I64, 1);
  Value *C63 = ConstantInt::get(I64, 63);
  Value *C64 = ConstantInt::get(I64, 64);
  Value *C127 = ConstantInt::get(I64, 127);
  Function *Ctlz64 =
      Intrinsic::getOrInsertDeclaration(&M, Intrinsic::ctlz, {I64});

  IRBuilder<> B(Entry);
  Value *ALo = Fn->getArg(0);
  Value *AHi = Fn->getArg(1);
  Value *BLo = Fn->getArg(2);
  Value *BHi = Fn->getArg(3);
  Value *Op = Fn->getArg(4);

  auto EmitNeg128 = [&](Value *Lo, Value *Hi,
                        const char *Tag) -> std::pair<Value *, Value *> {
    Value *NLo = B.CreateSub(Zero64, Lo, Twine(Tag) + ".lo");
    Value *Bw = B.CreateZExt(B.CreateICmpNE(Lo, Zero64, Twine(Tag) + ".nz"),
                             I64, Twine(Tag) + ".bw");
    Value *NHi = B.CreateSub(B.CreateSub(Zero64, Hi, Twine(Tag) + ".hi0"), Bw,
                             Twine(Tag) + ".hi");
    return {NLo, NHi};
  };

  Value *IsSigned =
      B.CreateICmpUGE(Op, ConstantInt::get(I32, 2), "div.signed");
  Value *ANeg =
      B.CreateAnd(IsSigned, B.CreateICmpSLT(AHi, Zero64, "div.asgn"), "div.an");
  Value *BNeg =
      B.CreateAnd(IsSigned, B.CreateICmpSLT(BHi, Zero64, "div.bsgn"), "div.bn");
  auto [NegALo, NegAHi] = EmitNeg128(ALo, AHi, "div.na");
  auto [NegBLo, NegBHi] = EmitNeg128(BLo, BHi, "div.nb");
  Value *UALo = B.CreateSelect(ANeg, NegALo, ALo, "div.ualo");
  Value *UAHi = B.CreateSelect(ANeg, NegAHi, AHi, "div.uahi");
  Value *UBLo = B.CreateSelect(BNeg, NegBLo, BLo, "div.ublo");
  Value *UBHi = B.CreateSelect(BNeg, NegBHi, BHi, "div.ubhi");

  // Guard division by zero and take hardware 64-bit udiv/urem when both
  // unsigned operands fit in 64 bits.
  Value *BIsZero = B.CreateICmpEQ(B.CreateOr(UBLo, UBHi, "div.bor"), Zero64,
                                  "div.bzero");
  Value *Both64 = B.CreateAnd(
      B.CreateNot(BIsZero, "div.bnz"),
      B.CreateICmpEQ(B.CreateOr(UAHi, UBHi, "div.hior"), Zero64, "div.hi0"),
      "div.both64");
  B.CreateCondBr(Both64, Fast64BB, SlowChkBB);

  B.SetInsertPoint(Fast64BB);
  Value *FastQ64 = B.CreateUDiv(UALo, UBLo, "div.f64.q");
  Value *FastR64 = B.CreateURem(UALo, UBLo, "div.f64.r");
  B.CreateBr(ExitBB);

  B.SetInsertPoint(SlowChkBB);
  Value *HiLt = B.CreateICmpULT(UAHi, UBHi, "div.hlt");
  Value *HiEq0 = B.CreateICmpEQ(UAHi, UBHi, "div.heq0");
  Value *LoLt = B.CreateICmpULT(UALo, UBLo, "div.llt");
  Value *ALtB = B.CreateOr(HiLt, B.CreateAnd(HiEq0, LoLt, "div.eqlt"),
                           "div.altb");
  Value *SkipLoop = B.CreateOr(BIsZero, ALtB, "div.skiploop");
  Value *SkipRLo = B.CreateSelect(BIsZero, Zero64, UALo, "div.skiprlo");
  Value *SkipRHi = B.CreateSelect(BIsZero, Zero64, UAHi, "div.skiprhi");
  B.CreateCondBr(SkipLoop, ExitBB, PrepLoopBB);

  // General 128-bit restoring division aligned via hardware `llvm.ctlz.i64`:
  // only `K + 1 = (lz(UB) - lz(UA)) + 1` iterations run (1..=128) instead of
  // unconditionally iterating 128 times, with UB-free 128-bit pre-shifts.
  B.SetInsertPoint(PrepLoopBB);
  Value *LzAHi =
      B.CreateCall(Ctlz64, {UAHi, B.getInt1(false)}, "div.lz.ahi");
  Value *LzALo =
      B.CreateCall(Ctlz64, {UALo, B.getInt1(false)}, "div.lz.alo");
  Value *LzA = B.CreateSelect(B.CreateICmpEQ(UAHi, Zero64, "div.ahiz"),
                              B.CreateAdd(LzALo, C64, "div.lza.lo"), LzAHi,
                              "div.lza");
  Value *LzBHi =
      B.CreateCall(Ctlz64, {UBHi, B.getInt1(false)}, "div.lz.bhi");
  Value *LzBLo =
      B.CreateCall(Ctlz64, {UBLo, B.getInt1(false)}, "div.lz.blo");
  Value *LzB = B.CreateSelect(B.CreateICmpEQ(UBHi, Zero64, "div.bhiz"),
                              B.CreateAdd(LzBLo, C64, "div.lzb.lo"), LzBHi,
                              "div.lzb");
  Value *K64 = B.CreateSub(LzB, LzA, "div.k");
  Value *TotalIters =
      B.CreateTrunc(B.CreateAdd(K64, One64, "div.iters64"), I32, "div.iters");
  Value *Skip64 = B.CreateSub(C127, K64, "div.skip");
  Value *SkipZero = B.CreateICmpEQ(Skip64, Zero64, "div.skipz");

  // InitQ = UA << Skip64 (Skip64 in 0..=127, UB-free).
  Value *ShlMod = B.CreateAnd(Skip64, C63, "div.sl.mod");
  Value *ShlGe64 = B.CreateICmpUGE(Skip64, C64, "div.sl.ge64");
  Value *ShlModZ = B.CreateICmpEQ(ShlMod, Zero64, "div.sl.mz");
  Value *ShlInv = B.CreateAnd(B.CreateSub(C64, ShlMod, "div.sl.inv0"), C63,
                              "div.sl.inv");
  Value *ShlCarry = B.CreateSelect(
      ShlModZ, Zero64, B.CreateLShr(UALo, ShlInv, "div.sl.c0"), "div.sl.c");
  Value *InitQLo = B.CreateSelect(
      ShlGe64, Zero64, B.CreateShl(UALo, ShlMod, "div.sl.lo"), "div.iqlo");
  Value *InitQHi = B.CreateSelect(
      ShlGe64, B.CreateShl(UALo, ShlMod, "div.sl.hige"),
      B.CreateOr(B.CreateShl(UAHi, ShlMod, "div.sl.hi0"), ShlCarry,
                 "div.sl.hilt"),
      "div.iqhi");

  // InitR = (Skip64 == 0) ? 0 : (UA >> (K64 + 1)), with shift clamped to 1..=127.
  Value *RShiftRaw = B.CreateSelect(
      SkipZero, One64, B.CreateAdd(K64, One64, "div.rs.raw"), "div.rs");
  Value *ShrMod = B.CreateAnd(RShiftRaw, C63, "div.sr.mod");
  Value *ShrGe64 = B.CreateICmpUGE(RShiftRaw, C64, "div.sr.ge64");
  Value *ShrModZ = B.CreateICmpEQ(ShrMod, Zero64, "div.sr.mz");
  Value *ShrInv = B.CreateAnd(B.CreateSub(C64, ShrMod, "div.sr.inv0"), C63,
                              "div.sr.inv");
  Value *ShrCarry = B.CreateSelect(
      ShrModZ, Zero64, B.CreateShl(UAHi, ShrInv, "div.sr.c0"), "div.sr.c");
  Value *RawInitRLo = B.CreateSelect(
      ShrGe64, B.CreateLShr(UAHi, ShrMod, "div.sr.loge"),
      B.CreateOr(B.CreateLShr(UALo, ShrMod, "div.sr.lo0"), ShrCarry,
                 "div.sr.lolt"),
      "div.sr.rlo");
  Value *RawInitRHi = B.CreateSelect(
      ShrGe64, Zero64, B.CreateLShr(UAHi, ShrMod, "div.sr.hi"), "div.sr.rhi");
  Value *InitRLo = B.CreateSelect(SkipZero, Zero64, RawInitRLo, "div.irlo");
  Value *InitRHi = B.CreateSelect(SkipZero, Zero64, RawInitRHi, "div.irhi");
  B.CreateBr(LoopBB);

  B.SetInsertPoint(LoopBB);
  PHINode *Idx = B.CreatePHI(I32, 2, "div.i");
  PHINode *QLo = B.CreatePHI(I64, 2, "div.qlo");
  PHINode *QHi = B.CreatePHI(I64, 2, "div.qhi");
  PHINode *RLo = B.CreatePHI(I64, 2, "div.rlo");
  PHINode *RHi = B.CreatePHI(I64, 2, "div.rhi");
  Idx->addIncoming(ConstantInt::get(I32, 0), PrepLoopBB);
  QLo->addIncoming(InitQLo, PrepLoopBB);
  QHi->addIncoming(InitQHi, PrepLoopBB);
  RLo->addIncoming(InitRLo, PrepLoopBB);
  RHi->addIncoming(InitRHi, PrepLoopBB);

  Value *TopQ = B.CreateLShr(QHi, C63, "div.tq");
  Value *RHi1 = B.CreateOr(B.CreateShl(RHi, One64, "div.rh1"),
                           B.CreateLShr(RLo, C63, "div.rlc"), "div.rhi1");
  Value *RLo1 = B.CreateOr(B.CreateShl(RLo, One64, "div.rl1"), TopQ, "div.rlo1");
  Value *QHi1 = B.CreateOr(B.CreateShl(QHi, One64, "div.qh1"),
                           B.CreateLShr(QLo, C63, "div.qlc"), "div.qhi1");
  Value *QLo1 = B.CreateShl(QLo, One64, "div.qlo1");

  Value *HiGt = B.CreateICmpUGT(RHi1, UBHi, "div.hgt");
  Value *HiEq = B.CreateICmpEQ(RHi1, UBHi, "div.heq");
  Value *LoGe = B.CreateICmpUGE(RLo1, UBLo, "div.lge");
  Value *Ge = B.CreateOr(HiGt, B.CreateAnd(HiEq, LoGe, "div.el"), "div.ge");

  Value *SubLo = B.CreateSub(RLo1, UBLo, "div.slo");
  Value *SubBw =
      B.CreateZExt(B.CreateICmpULT(RLo1, UBLo, "div.sbw1"), I64, "div.sbw");
  Value *SubHi =
      B.CreateSub(B.CreateSub(RHi1, UBHi, "div.shi0"), SubBw, "div.shi");

  Value *NextRLo = B.CreateSelect(Ge, SubLo, RLo1, "div.nrlo");
  Value *NextRHi = B.CreateSelect(Ge, SubHi, RHi1, "div.nrhi");
  Value *NextQLo =
      B.CreateSelect(Ge, B.CreateOr(QLo1, One64, "div.qlset"), QLo1, "div.nqlo");
  Value *NextIdx = B.CreateAdd(Idx, ConstantInt::get(I32, 1), "div.ni");
  Idx->addIncoming(NextIdx, LoopBB);
  QLo->addIncoming(NextQLo, LoopBB);
  QHi->addIncoming(QHi1, LoopBB);
  RLo->addIncoming(NextRLo, LoopBB);
  RHi->addIncoming(NextRHi, LoopBB);
  B.CreateCondBr(B.CreateICmpEQ(NextIdx, TotalIters, "div.done"),
                 ExitBB, LoopBB);

  B.SetInsertPoint(ExitBB);
  PHINode *FinQLo = B.CreatePHI(I64, 3, "div.fqlo");
  PHINode *FinQHi = B.CreatePHI(I64, 3, "div.fqhi");
  PHINode *FinRLo = B.CreatePHI(I64, 3, "div.frlo");
  PHINode *FinRHi = B.CreatePHI(I64, 3, "div.frhi");
  FinQLo->addIncoming(FastQ64, Fast64BB);
  FinQHi->addIncoming(Zero64, Fast64BB);
  FinRLo->addIncoming(FastR64, Fast64BB);
  FinRHi->addIncoming(Zero64, Fast64BB);
  FinQLo->addIncoming(Zero64, SlowChkBB);
  FinQHi->addIncoming(Zero64, SlowChkBB);
  FinRLo->addIncoming(SkipRLo, SlowChkBB);
  FinRHi->addIncoming(SkipRHi, SlowChkBB);
  FinQLo->addIncoming(NextQLo, LoopBB);
  FinQHi->addIncoming(QHi1, LoopBB);
  FinRLo->addIncoming(NextRLo, LoopBB);
  FinRHi->addIncoming(NextRHi, LoopBB);
  Value *WantRem = B.CreateICmpNE(
      B.CreateAnd(Op, ConstantInt::get(I32, 1), "div.rembit"),
      ConstantInt::get(I32, 0), "div.wantrem");
  Value *RawLo = B.CreateSelect(WantRem, FinRLo, FinQLo, "div.rawlo");
  Value *RawHi = B.CreateSelect(WantRem, FinRHi, FinQHi, "div.rawhi");
  Value *NegRes =
      B.CreateSelect(WantRem, ANeg, B.CreateXor(ANeg, BNeg, "div.qneg"),
                     "div.negres");
  auto [NegOutLo, NegOutHi] = EmitNeg128(RawLo, RawHi, "div.nout");
  Value *OutLo = B.CreateSelect(NegRes, NegOutLo, RawLo, "div.outlo");
  Value *OutHi = B.CreateSelect(NegRes, NegOutHi, RawHi, "div.outhi");
  Value *Agg0 = B.CreateInsertValue(PoisonValue::get(RetTy), OutLo, {0}, "div.r0");
  Value *Agg1 = B.CreateInsertValue(Agg0, OutHi, {1}, "div.r1");
  B.CreateRet(Agg1);

  CreatedNew = true;
  return Fn;
}

// Scalarize `i128` arithmetic (including portable zero-libcall div/rem via
// `@__lyra_vm_divrem128`), memory, ABI parameters, and `ret i128` into exact
// `(i64 lo, i64 hi)` pairs on a temporary clone under `--vm-opaque-dispatch`.
// Fails closed on `i128` external calls (other than `llvm.abs.i128`),
// big-endian memory ops, volatile/atomic loads or stores, non-constant shifts,
// switches on `i128`, or graphs exceeding 64 instructions.
Reason scalarizeInternalI128(Function &WorkF, NormalizedAggInfo &Out,
                             Function *&OutCreatedDivRem) {
  const DataLayout &DL = WorkF.getParent()->getDataLayout();

  auto IsSupportedI128Const = [](const Value *V) -> bool {
    return V->getType()->isIntegerTy(128) &&
           (isa<ConstantInt, PoisonValue, UndefValue>(V));
  };

  SmallPtrSet<const BasicBlock *, 32> MsvcNonEntry;
  collectMsvcNonEntryBlocks(WorkF, MsvcNonEntry);
  SmallVector<Instruction *, 32> I128Insts;
  SmallPtrSet<const Instruction *, 32> I128Set;
  for (BasicBlock &BB : WorkF) {
    if (MsvcNonEntry.contains(&BB))
      continue;
    for (Instruction &I : BB) {
      bool Touches = I.getType()->isIntegerTy(128);
      if (!Touches) {
        for (const Use &U : I.operands()) {
          if (U->getType()->isIntegerTy(128)) {
            Touches = true;
            break;
          }
        }
      }
      if (!Touches)
        continue;
      if (I128Insts.size() >= 64)
        return UnsupportedType;
      bool Supported = false;
      if (auto *LI = dyn_cast<LoadInst>(&I)) {
        Supported = DL.isLittleEndian() && !LI->isVolatile() &&
                    !LI->isAtomic() && LI->getPointerAddressSpace() == 0 &&
                    LI->getType()->isIntegerTy(128);
      } else if (auto *SI = dyn_cast<StoreInst>(&I)) {
        Supported = DL.isLittleEndian() && !SI->isVolatile() &&
                    !SI->isAtomic() && SI->getPointerAddressSpace() == 0 &&
                    SI->getValueOperand()->getType()->isIntegerTy(128);
      } else if (auto *ZE = dyn_cast<ZExtInst>(&I)) {
        auto *SrcTy = dyn_cast<IntegerType>(ZE->getSrcTy());
        Supported = ZE->getType()->isIntegerTy(128) && SrcTy &&
                    SrcTy->getBitWidth() >= 1 && SrcTy->getBitWidth() <= 64;
      } else if (auto *SE = dyn_cast<SExtInst>(&I)) {
        auto *SrcTy = dyn_cast<IntegerType>(SE->getSrcTy());
        Supported = SE->getType()->isIntegerTy(128) && SrcTy &&
                    SrcTy->getBitWidth() >= 1 && SrcTy->getBitWidth() <= 64;
      } else if (auto *TR = dyn_cast<TruncInst>(&I)) {
        auto *DstTy = dyn_cast<IntegerType>(TR->getType());
        Supported = TR->getSrcTy()->isIntegerTy(128) && DstTy &&
                    DstTy->getBitWidth() >= 1 && DstTy->getBitWidth() <= 64;
      } else if (auto *FI = dyn_cast<FreezeInst>(&I)) {
        Supported = FI->getType()->isIntegerTy(128);
      } else if (auto *Sel = dyn_cast<SelectInst>(&I)) {
        Supported = Sel->getType()->isIntegerTy(128) &&
                    Sel->getCondition()->getType()->isIntegerTy(1);
      } else if (auto *PN = dyn_cast<PHINode>(&I)) {
        Supported = PN->getType()->isIntegerTy(128);
      } else if (auto *Ret = dyn_cast<ReturnInst>(&I)) {
        Supported = WorkF.getReturnType()->isIntegerTy(128) &&
                    Ret->getReturnValue() &&
                    Ret->getReturnValue()->getType()->isIntegerTy(128);
      } else if (auto *BO = dyn_cast<BinaryOperator>(&I)) {
        if (BO->getType()->isIntegerTy(128)) {
          switch (BO->getOpcode()) {
          case Instruction::Add:
          case Instruction::Sub:
          case Instruction::Mul:
          case Instruction::UDiv:
          case Instruction::SDiv:
          case Instruction::URem:
          case Instruction::SRem:
          case Instruction::And:
          case Instruction::Or:
          case Instruction::Xor:
            Supported = true;
            break;
          case Instruction::Shl:
          case Instruction::LShr:
          case Instruction::AShr:
            if (auto *ShCI = dyn_cast<ConstantInt>(BO->getOperand(1)))
              Supported = ShCI->getValue().ult(128);
            break;
          default:
            break;
          }
        }
      } else if (auto *Cmp = dyn_cast<ICmpInst>(&I)) {
        Supported = Cmp->getOperand(0)->getType()->isIntegerTy(128) &&
                    Cmp->getType()->isIntegerTy(1);
      } else if (auto *Call = dyn_cast<CallInst>(&I)) {
        const auto *Callee = dyn_cast<Function>(Call->getCalledOperand());
        Supported = Callee && Callee->getIntrinsicID() == Intrinsic::abs &&
                    Call->getType()->isIntegerTy(128) && Call->arg_size() == 2 &&
                    Call->getArgOperand(0)->getType()->isIntegerTy(128) &&
                    Call->getArgOperand(1)->getType()->isIntegerTy(1) &&
                    isa<ConstantInt>(Call->getArgOperand(1));
      }
      if (!Supported)
        return UnsupportedType;
      I128Insts.push_back(&I);
      I128Set.insert(&I);
    }
  }
  if (I128Insts.empty())
    return Success;

  for (Instruction *I : I128Insts) {
    for (const Use &U : I->operands()) {
      if (!U->getType()->isIntegerTy(128))
        continue;
      if (auto *OpI = dyn_cast<Instruction>(U.get())) {
        if (!I128Set.contains(OpI))
          return UnsupportedType;
      } else if (!isa<Argument>(U.get()) && !IsSupportedI128Const(U.get())) {
        return UnsupportedType;
      }
    }
  }

  Type *I8 = Type::getInt8Ty(WorkF.getContext());
  Type *I64 = Type::getInt64Ty(WorkF.getContext());
  Value *Zero64 = ConstantInt::get(I64, 0);

  DenseMap<const Value *, std::pair<Value *, Value *>> PairMap;
  BasicBlock &Entry = WorkF.getEntryBlock();
  Instruction *ArgAnchor = &*Entry.getFirstInsertionPt();
  while (isa<AllocaInst>(ArgAnchor) && ArgAnchor->getNextNode())
    ArgAnchor = ArgAnchor->getNextNode();
  IRBuilder<> ArgB(ArgAnchor);
  for (Argument &A : WorkF.args()) {
    if (!A.getType()->isIntegerTy(128) || A.use_empty())
      continue;
    auto *Lo = cast<Instruction>(ArgB.CreateTrunc(&A, I64, "vm.i128.arg.lo"));
    auto *Sh = cast<Instruction>(ArgB.CreateLShr(
        &A, ConstantInt::get(A.getType(), 64), "vm.i128.arg.sh"));
    auto *Hi = cast<Instruction>(ArgB.CreateTrunc(Sh, I64, "vm.i128.arg.hi"));
    Out.I128ArgParts[Lo] = {A.getArgNo(), false};
    Out.I128ArgParts[Hi] = {A.getArgNo(), true};
    Out.GlueSkipped.insert(Sh);
    PairMap[&A] = {Lo, Hi};
  }

  SmallVector<PHINode *, 8> I128Phis;
  for (Instruction *I : I128Insts) {
    if (auto *PN = dyn_cast<PHINode>(I)) {
      IRBuilder<> PB(PN);
      PHINode *Lo =
          PB.CreatePHI(I64, PN->getNumIncomingValues(), "vm.i128.phi.lo");
      PHINode *Hi =
          PB.CreatePHI(I64, PN->getNumIncomingValues(), "vm.i128.phi.hi");
      PairMap[PN] = {Lo, Hi};
      I128Phis.push_back(PN);
    }
  }

  auto GetPair = [&](Value *V) -> std::pair<Value *, Value *> {
    auto It = PairMap.find(V);
    if (It != PairMap.end())
      return It->second;
    if (auto *CI = dyn_cast<ConstantInt>(V)) {
      const APInt &Val = CI->getValue();
      uint64_t Lo = Val.extractBitsAsZExtValue(64, 0);
      uint64_t Hi = Val.extractBitsAsZExtValue(64, 64);
      return {ConstantInt::get(I64, Lo), ConstantInt::get(I64, Hi)};
    }
    if (isa<PoisonValue>(V))
      return {PoisonValue::get(I64), PoisonValue::get(I64)};
    return {UndefValue::get(I64), UndefValue::get(I64)};
  };

  ReversePostOrderTraversal<Function *> RPOT(&WorkF);
  for (BasicBlock *BB : RPOT) {
    for (Instruction &I : llvm::make_early_inc_range(*BB)) {
      if (!I128Set.contains(&I) || isa<PHINode>(&I))
        continue;
      IRBuilder<> B(&I);
      if (auto *LI = dyn_cast<LoadInst>(&I)) {
        Value *Base = LI->getPointerOperand();
        Value *Lo = B.CreateAlignedLoad(I64, Base, LI->getAlign(),
                                        "vm.i128.ld.lo");
        Value *HiPtr = B.CreateInBoundsGEP(I8, Base, ConstantInt::get(I64, 8),
                                           "vm.i128.ld.gep");
        Value *Hi = B.CreateAlignedLoad(
            I64, HiPtr, commonAlignment(LI->getAlign(), 8), "vm.i128.ld.hi");
        PairMap[LI] = {Lo, Hi};
      } else if (auto *SI = dyn_cast<StoreInst>(&I)) {
        auto [Lo, Hi] = GetPair(SI->getValueOperand());
        Value *Base = SI->getPointerOperand();
        B.CreateAlignedStore(Lo, Base, SI->getAlign());
        Value *HiPtr = B.CreateInBoundsGEP(I8, Base, ConstantInt::get(I64, 8),
                                           "vm.i128.st.gep");
        B.CreateAlignedStore(Hi, HiPtr, commonAlignment(SI->getAlign(), 8));
      } else if (auto *ZE = dyn_cast<ZExtInst>(&I)) {
        Value *Src = ZE->getOperand(0);
        Value *Lo = Src->getType()->isIntegerTy(64)
                        ? Src
                        : B.CreateZExt(Src, I64, "vm.i128.zext");
        PairMap[ZE] = {Lo, Zero64};
      } else if (auto *SE = dyn_cast<SExtInst>(&I)) {
        Value *Src = SE->getOperand(0);
        Value *Lo = Src->getType()->isIntegerTy(64)
                        ? Src
                        : B.CreateSExt(Src, I64, "vm.i128.sext");
        Value *Hi = B.CreateAShr(Lo, ConstantInt::get(I64, 63), "vm.i128.sgn");
        PairMap[SE] = {Lo, Hi};
      } else if (auto *TR = dyn_cast<TruncInst>(&I)) {
        auto [Lo, Hi] = GetPair(TR->getOperand(0));
        (void)Hi;
        Value *Out = TR->getType()->isIntegerTy(64)
                         ? Lo
                         : B.CreateTrunc(Lo, TR->getType(), "vm.i128.trunc");
        TR->replaceAllUsesWith(Out);
      } else if (auto *FI = dyn_cast<FreezeInst>(&I)) {
        auto [Lo, Hi] = GetPair(FI->getOperand(0));
        PairMap[FI] = {B.CreateFreeze(Lo, "vm.i128.frz.lo"),
                       B.CreateFreeze(Hi, "vm.i128.frz.hi")};
      } else if (auto *Sel = dyn_cast<SelectInst>(&I)) {
        auto [TLo, THi] = GetPair(Sel->getTrueValue());
        auto [FLo, FHi] = GetPair(Sel->getFalseValue());
        Value *C = Sel->getCondition();
        PairMap[Sel] = {B.CreateSelect(C, TLo, FLo, "vm.i128.sel.lo"),
                        B.CreateSelect(C, THi, FHi, "vm.i128.sel.hi")};
      } else if (auto *BO = dyn_cast<BinaryOperator>(&I)) {
        auto [ALo, AHi] = GetPair(BO->getOperand(0));
        switch (BO->getOpcode()) {
        case Instruction::And:
        case Instruction::Or:
        case Instruction::Xor: {
          auto [BLo, BHi] = GetPair(BO->getOperand(1));
          PairMap[BO] = {B.CreateBinOp(BO->getOpcode(), ALo, BLo, "vm.i128.lo"),
                         B.CreateBinOp(BO->getOpcode(), AHi, BHi, "vm.i128.hi")};
          break;
        }
        case Instruction::Add: {
          auto [BLo, BHi] = GetPair(BO->getOperand(1));
          Value *Lo = B.CreateAdd(ALo, BLo, "vm.i128.add.lo");
          Value *Carry = B.CreateZExt(B.CreateICmpULT(Lo, ALo, "vm.i128.cy"),
                                      I64, "vm.i128.cy64");
          Value *Hi = B.CreateAdd(B.CreateAdd(AHi, BHi, "vm.i128.add.hi0"),
                                  Carry, "vm.i128.add.hi");
          PairMap[BO] = {Lo, Hi};
          break;
        }
        case Instruction::Sub: {
          auto [BLo, BHi] = GetPair(BO->getOperand(1));
          Value *Lo = B.CreateSub(ALo, BLo, "vm.i128.sub.lo");
          Value *Borrow = B.CreateZExt(B.CreateICmpULT(ALo, BLo, "vm.i128.bw"),
                                       I64, "vm.i128.bw64");
          Value *Hi = B.CreateSub(B.CreateSub(AHi, BHi, "vm.i128.sub.hi0"),
                                  Borrow, "vm.i128.sub.hi");
          PairMap[BO] = {Lo, Hi};
          break;
        }
        case Instruction::Mul: {
          auto [BLo, BHi] = GetPair(BO->getOperand(1));
          Value *Mask32 = ConstantInt::get(I64, UINT64_C(0xFFFFFFFF));
          Value *C32 = ConstantInt::get(I64, 32);
          Value *A0 = B.CreateAnd(ALo, Mask32, "vm.i128.mul.a0");
          Value *A1 = B.CreateLShr(ALo, C32, "vm.i128.mul.a1");
          Value *B0 = B.CreateAnd(BLo, Mask32, "vm.i128.mul.b0");
          Value *B1 = B.CreateLShr(BLo, C32, "vm.i128.mul.b1");
          Value *P00 = B.CreateMul(A0, B0, "vm.i128.mul.p00");
          Value *P01 = B.CreateMul(A0, B1, "vm.i128.mul.p01");
          Value *P10 = B.CreateMul(A1, B0, "vm.i128.mul.p10");
          Value *P11 = B.CreateMul(A1, B1, "vm.i128.mul.p11");
          Value *P00Hi = B.CreateLShr(P00, C32, "vm.i128.mul.p00h");
          Value *P01Lo = B.CreateAnd(P01, Mask32, "vm.i128.mul.p01l");
          Value *P10Lo = B.CreateAnd(P10, Mask32, "vm.i128.mul.p10l");
          Value *Mid = B.CreateAdd(B.CreateAdd(P00Hi, P01Lo, "vm.i128.mul.m0"),
                                   P10Lo, "vm.i128.mul.m");
          Value *Lo = B.CreateOr(B.CreateAnd(P00, Mask32, "vm.i128.mul.p00l"),
                                 B.CreateShl(Mid, C32, "vm.i128.mul.ml"),
                                 "vm.i128.mul.lo");
          Value *P01Hi = B.CreateLShr(P01, C32, "vm.i128.mul.p01h");
          Value *P10Hi = B.CreateLShr(P10, C32, "vm.i128.mul.p10h");
          Value *MidHi = B.CreateLShr(Mid, C32, "vm.i128.mul.mh");
          Value *LoProdHi = B.CreateAdd(
              B.CreateAdd(P11, P01Hi, "vm.i128.mul.h0"),
              B.CreateAdd(P10Hi, MidHi, "vm.i128.mul.h1"), "vm.i128.mul.hlo");
          Value *Cross = B.CreateAdd(B.CreateMul(ALo, BHi, "vm.i128.mul.ab"),
                                     B.CreateMul(AHi, BLo, "vm.i128.mul.ba"),
                                     "vm.i128.mul.cr");
          Value *Hi = B.CreateAdd(LoProdHi, Cross, "vm.i128.mul.hi");
          PairMap[BO] = {Lo, Hi};
          break;
        }
        case Instruction::UDiv:
        case Instruction::URem:
        case Instruction::SDiv:
        case Instruction::SRem: {
          auto [BLo, BHi] = GetPair(BO->getOperand(1));
          bool CreatedNow = false;
          Function *DivFn =
              getOrCreateI128DivRemHelper(*WorkF.getParent(), CreatedNow);
          if (CreatedNow && !OutCreatedDivRem)
            OutCreatedDivRem = DivFn;
          uint32_t OpCode =
              BO->getOpcode() == Instruction::UDiv   ? 0u
              : BO->getOpcode() == Instruction::URem ? 1u
              : BO->getOpcode() == Instruction::SDiv ? 2u
                                                     : 3u;
          CallInst *ResAgg = B.CreateCall(
              DivFn,
              {ALo, AHi, BLo, BHi, ConstantInt::get(B.getInt32Ty(), OpCode)},
              "vm.i128.div");
          ResAgg->setCallingConv(DivFn->getCallingConv());
          Value *Lo = B.CreateExtractValue(ResAgg, {0}, "vm.i128.div.lo");
          Value *Hi = B.CreateExtractValue(ResAgg, {1}, "vm.i128.div.hi");
          PairMap[BO] = {Lo, Hi};
          break;
        }
        case Instruction::Shl: {
          unsigned S = static_cast<unsigned>(
              cast<ConstantInt>(BO->getOperand(1))->getZExtValue());
          if (S == 0) {
            PairMap[BO] = {ALo, AHi};
          } else if (S < 64) {
            Value *Lo = B.CreateShl(ALo, ConstantInt::get(I64, S), "vm.i128.shl.lo");
            Value *Hi = B.CreateOr(
                B.CreateShl(AHi, ConstantInt::get(I64, S), "vm.i128.shl.hi0"),
                B.CreateLShr(ALo, ConstantInt::get(I64, 64 - S), "vm.i128.shl.c"),
                "vm.i128.shl.hi");
            PairMap[BO] = {Lo, Hi};
          } else if (S == 64) {
            PairMap[BO] = {Zero64, ALo};
          } else {
            PairMap[BO] = {Zero64,
                           B.CreateShl(ALo, ConstantInt::get(I64, S - 64),
                                       "vm.i128.shl.hi")};
          }
          break;
        }
        case Instruction::LShr: {
          unsigned S = static_cast<unsigned>(
              cast<ConstantInt>(BO->getOperand(1))->getZExtValue());
          if (S == 0) {
            PairMap[BO] = {ALo, AHi};
          } else if (S < 64) {
            Value *Lo = B.CreateOr(
                B.CreateLShr(ALo, ConstantInt::get(I64, S), "vm.i128.lshr.lo0"),
                B.CreateShl(AHi, ConstantInt::get(I64, 64 - S), "vm.i128.lshr.c"),
                "vm.i128.lshr.lo");
            Value *Hi =
                B.CreateLShr(AHi, ConstantInt::get(I64, S), "vm.i128.lshr.hi");
            PairMap[BO] = {Lo, Hi};
          } else if (S == 64) {
            PairMap[BO] = {AHi, Zero64};
          } else {
            PairMap[BO] = {B.CreateLShr(AHi, ConstantInt::get(I64, S - 64),
                                        "vm.i128.lshr.lo"),
                           Zero64};
          }
          break;
        }
        case Instruction::AShr: {
          unsigned S = static_cast<unsigned>(
              cast<ConstantInt>(BO->getOperand(1))->getZExtValue());
          if (S == 0) {
            PairMap[BO] = {ALo, AHi};
          } else if (S < 64) {
            Value *Lo = B.CreateOr(
                B.CreateLShr(ALo, ConstantInt::get(I64, S), "vm.i128.ashr.lo0"),
                B.CreateShl(AHi, ConstantInt::get(I64, 64 - S), "vm.i128.ashr.c"),
                "vm.i128.ashr.lo");
            Value *Hi =
                B.CreateAShr(AHi, ConstantInt::get(I64, S), "vm.i128.ashr.hi");
            PairMap[BO] = {Lo, Hi};
          } else if (S == 64) {
            PairMap[BO] = {AHi, B.CreateAShr(AHi, ConstantInt::get(I64, 63),
                                             "vm.i128.ashr.sgn")};
          } else {
            PairMap[BO] = {B.CreateAShr(AHi, ConstantInt::get(I64, S - 64),
                                        "vm.i128.ashr.lo"),
                           B.CreateAShr(AHi, ConstantInt::get(I64, 63),
                                        "vm.i128.ashr.sgn")};
          }
          break;
        }
        default:
          llvm_unreachable("unexpected i128 binary op");
        }
      } else if (auto *Cmp = dyn_cast<ICmpInst>(&I)) {
        auto [ALo, AHi] = GetPair(Cmp->getOperand(0));
        auto [BLo, BHi] = GetPair(Cmp->getOperand(1));
        Value *Res = nullptr;
        switch (Cmp->getPredicate()) {
        case ICmpInst::ICMP_EQ:
          Res = B.CreateAnd(B.CreateICmpEQ(ALo, BLo, "vm.i128.eq.lo"),
                            B.CreateICmpEQ(AHi, BHi, "vm.i128.eq.hi"),
                            "vm.i128.eq");
          break;
        case ICmpInst::ICMP_NE:
          Res = B.CreateOr(B.CreateICmpNE(ALo, BLo, "vm.i128.ne.lo"),
                           B.CreateICmpNE(AHi, BHi, "vm.i128.ne.hi"),
                           "vm.i128.ne");
          break;
        default: {
          ICmpInst::Predicate HiPred;
          ICmpInst::Predicate LoPred;
          switch (Cmp->getPredicate()) {
          case ICmpInst::ICMP_ULT:
            HiPred = ICmpInst::ICMP_ULT;
            LoPred = ICmpInst::ICMP_ULT;
            break;
          case ICmpInst::ICMP_ULE:
            HiPred = ICmpInst::ICMP_ULT;
            LoPred = ICmpInst::ICMP_ULE;
            break;
          case ICmpInst::ICMP_UGT:
            HiPred = ICmpInst::ICMP_UGT;
            LoPred = ICmpInst::ICMP_UGT;
            break;
          case ICmpInst::ICMP_UGE:
            HiPred = ICmpInst::ICMP_UGT;
            LoPred = ICmpInst::ICMP_UGE;
            break;
          case ICmpInst::ICMP_SLT:
            HiPred = ICmpInst::ICMP_SLT;
            LoPred = ICmpInst::ICMP_ULT;
            break;
          case ICmpInst::ICMP_SLE:
            HiPred = ICmpInst::ICMP_SLT;
            LoPred = ICmpInst::ICMP_ULE;
            break;
          case ICmpInst::ICMP_SGT:
            HiPred = ICmpInst::ICMP_SGT;
            LoPred = ICmpInst::ICMP_UGT;
            break;
          case ICmpInst::ICMP_SGE:
            HiPred = ICmpInst::ICMP_SGT;
            LoPred = ICmpInst::ICMP_UGE;
            break;
          default:
            llvm_unreachable("unexpected i128 icmp predicate");
          }
          Value *HiEq = B.CreateICmpEQ(AHi, BHi, "vm.i128.cmp.heq");
          Value *LoCmp = B.CreateICmp(LoPred, ALo, BLo, "vm.i128.cmp.lo");
          Value *HiCmp = B.CreateICmp(HiPred, AHi, BHi, "vm.i128.cmp.hi");
          Res = B.CreateSelect(HiEq, LoCmp, HiCmp, "vm.i128.cmp");
          break;
        }
        }
        Cmp->replaceAllUsesWith(Res);
      } else if (auto *Call = dyn_cast<CallInst>(&I)) {
        auto [ALo, AHi] = GetPair(Call->getArgOperand(0));
        Value *IsNeg = B.CreateICmpSLT(AHi, Zero64, "vm.i128.abs.neg");
        Value *NegLo = B.CreateSub(Zero64, ALo, "vm.i128.abs.nlo");
        Value *Borrow = B.CreateZExt(
            B.CreateICmpNE(ALo, Zero64, "vm.i128.abs.nz"), I64,
            "vm.i128.abs.bw");
        Value *NegHi = B.CreateSub(B.CreateSub(Zero64, AHi, "vm.i128.abs.nh0"),
                                   Borrow, "vm.i128.abs.nhi");
        PairMap[Call] = {B.CreateSelect(IsNeg, NegLo, ALo, "vm.i128.abs.lo"),
                         B.CreateSelect(IsNeg, NegHi, AHi, "vm.i128.abs.hi")};
      } else if (auto *Ret = dyn_cast<ReturnInst>(&I)) {
        auto [Lo, Hi] = GetPair(Ret->getReturnValue());
        Out.I128RetParts[Ret] = {Lo, Hi};
        Type *I128 = WorkF.getReturnType();
        Value *ZLo = B.CreateZExt(Lo, I128, "vm.i128.ret.zlo");
        Value *ZHi = B.CreateZExt(Hi, I128, "vm.i128.ret.zhi");
        Value *SHi =
            B.CreateShl(ZHi, ConstantInt::get(I128, 64), "vm.i128.ret.shi");
        Value *Packed = B.CreateOr(ZLo, SHi, "vm.i128.ret.pack");
        for (Value *G : {ZLo, ZHi, SHi, Packed})
          if (auto *GI = dyn_cast<Instruction>(G))
            Out.GlueSkipped.insert(GI);
        Ret->setOperand(0, Packed);
      }
    }
  }

  for (PHINode *PN : I128Phis) {
    auto [PhiLo, PhiHi] = PairMap[PN];
    for (unsigned In = 0, E = PN->getNumIncomingValues(); In != E; ++In) {
      BasicBlock *InBB = PN->getIncomingBlock(In);
      auto [InLo, InHi] = GetPair(PN->getIncomingValue(In));
      cast<PHINode>(PhiLo)->addIncoming(InLo, InBB);
      cast<PHINode>(PhiHi)->addIncoming(InHi, InBB);
    }
  }

  for (Instruction *I : I128Insts)
    if (!isa<ReturnInst>(I))
      I->dropAllReferences();
  for (Instruction *I : I128Insts)
    if (!isa<ReturnInst>(I))
      I->eraseFromParent();
  return Success;
}

// Scalarize flat scalar aggregates (up to 4 integer/pointer/IEEE-754 fields)
// plus checked-overflow intrinsics on a temporary clone before VM planning,
// preserving exact ABI and semantics.
Reason scalarizeFlatAggregates(Function &WorkF, bool EnableOpaqueDispatch,
                               NormalizedAggInfo &Out) {
  const bool AllowFP = EnableOpaqueDispatch;
  bool HasAggregates = safeFlatAggregateType(WorkF.getReturnType(), AllowFP);
  for (Argument &A : WorkF.args())
    HasAggregates |= safeFlatAggregateType(A.getType(), AllowFP);
  SmallPtrSet<const BasicBlock *, 32> MsvcNonEntry;
  collectMsvcNonEntryBlocks(WorkF, MsvcNonEntry);
  if (!HasAggregates) {
    for (BasicBlock &BB : WorkF) {
      if (MsvcNonEntry.contains(&BB))
        continue;
      for (Instruction &I : BB) {
        if (isa<ExtractValueInst, InsertValueInst>(&I) ||
            safeFlatAggregateType(I.getType(), AllowFP)) {
          HasAggregates = true;
          break;
        }
        for (const Use &U : I.operands()) {
          if (safeFlatAggregateType(U->getType(), AllowFP)) {
            HasAggregates = true;
            break;
          }
        }
        if (HasAggregates)
          break;
      }
      if (HasAggregates)
        break;
    }
  }
  if (!HasAggregates)
    return Success;

  if (!WorkF.getReturnType()->isVoidTy() &&
      !safeType(WorkF.getReturnType(), AllowFP) &&
      !safeFlatAggregateType(WorkF.getReturnType(), AllowFP) &&
      !(EnableOpaqueDispatch && WorkF.getReturnType()->isIntegerTy(128)))
    return UnsupportedType;
  for (Argument &A : WorkF.args())
    if (!safeType(A.getType(), AllowFP) &&
        !safeFlatAggregateType(A.getType(), AllowFP) &&
        !(EnableOpaqueDispatch && A.getType()->isIntegerTy(128)))
      return UnsupportedType;

  const DataLayout &DL = WorkF.getParent()->getDataLayout();
  DenseMap<Value *, SmallVector<Value *, 4>> ScalarMap;
  SmallVector<Instruction *, 32> ToErase;

  BasicBlock &Entry = WorkF.getEntryBlock();
  Instruction *ArgAnchor = &*Entry.getFirstInsertionPt();
  while (isa<AllocaInst>(ArgAnchor) && ArgAnchor->getNextNode())
    ArgAnchor = ArgAnchor->getNextNode();
  IRBuilder<> ArgB(ArgAnchor);
  for (Argument &A : WorkF.args()) {
    if (!safeFlatAggregateType(A.getType(), AllowFP))
      continue;
    unsigned N = aggNumElements(A.getType());
    SmallVector<Value *, 4> Comps;
    Comps.reserve(N);
    for (unsigned I = 0; I != N; ++I) {
      auto *EV = cast<ExtractValueInst>(
          ArgB.CreateExtractValue(&A, {I}, "vm.arg.f"));
      Out.ArgExtractSet.insert(EV);
      Comps.push_back(EV);
    }
    ScalarMap[&A] = std::move(Comps);
  }

  SmallVector<PHINode *, 8> AggPhis;
  for (BasicBlock &BB : WorkF) {
    if (MsvcNonEntry.contains(&BB))
      continue;
    for (PHINode &PN : BB.phis()) {
      if (safeType(PN.getType(), AllowFP))
        continue;
      if (!safeFlatAggregateType(PN.getType(), AllowFP))
        return UnsupportedType;
      unsigned N = aggNumElements(PN.getType());
      IRBuilder<> PB(&PN);
      SmallVector<Value *, 4> Comps;
      Comps.reserve(N);
      for (unsigned I = 0; I != N; ++I) {
        Comps.push_back(PB.CreatePHI(aggElementType(PN.getType(), I),
                                     PN.getNumIncomingValues(), "vm.phi.f"));
      }
      ScalarMap[&PN] = std::move(Comps);
      AggPhis.push_back(&PN);
      ToErase.push_back(&PN);
    }
  }

  auto getComponents = [&](Value *V, Type *AggTy,
                           SmallVectorImpl<Value *> &Comps) -> bool {
    Comps.clear();
    auto It = ScalarMap.find(V);
    if (It != ScalarMap.end()) {
      Comps.assign(It->second.begin(), It->second.end());
      return true;
    }
    unsigned N = aggNumElements(AggTy);
    if (isa<PoisonValue, UndefValue>(V)) {
      for (unsigned I = 0; I != N; ++I)
        Comps.push_back(Constant::getNullValue(aggElementType(AggTy, I)));
      return true;
    }
    if (auto *C = dyn_cast<Constant>(V);
        C && isa<ConstantAggregate, ConstantAggregateZero,
                 ConstantDataSequential>(C)) {
      for (unsigned I = 0; I != N; ++I) {
        Constant *Elem = C->getAggregateElement(I);
        if (!Elem)
          return false;
        if (isa<PoisonValue, UndefValue>(Elem))
          Elem = Constant::getNullValue(aggElementType(AggTy, I));
        SmallPtrSet<const Constant *, 16> Seen;
        if (!safeConstant(Elem, DL, Seen, AllowFP))
          return false;
        Comps.push_back(Elem);
      }
      return true;
    }
    return false;
  };

  auto emitCanonicalPack = [&](IRBuilder<> &B, Type *AggTy,
                               ArrayRef<Value *> Comps) -> Value * {
    Value *Agg = PoisonValue::get(AggTy);
    for (unsigned I = 0; I != Comps.size(); ++I) {
      Value *Ins = B.CreateInsertValue(Agg, Comps[I], {I}, "vm.agg.pack");
      if (auto *Inst = dyn_cast<Instruction>(Ins))
        Out.GlueSkipped.insert(Inst);
      Agg = Ins;
    }
    return Agg;
  };

  ReversePostOrderTraversal<Function *> RPOT(&WorkF);
  for (BasicBlock *BB : RPOT) {
    if (MsvcNonEntry.contains(BB))
      continue;
    for (auto It = BB->begin(); It != BB->end();) {
      Instruction &I = *It++;
      if (isa<PHINode>(&I) || Out.ArgExtractSet.contains(&I) ||
          Out.GlueSkipped.contains(&I) || Out.I128ArgParts.count(&I))
        continue;
      if (auto *LP = dyn_cast<LandingPadInst>(&I)) {
        if (safeFlatAggregateType(LP->getType(), AllowFP)) {
          IRBuilder<> AfterB(LP->getNextNode());
          unsigned N = aggNumElements(LP->getType());
          SmallVector<Value *, 4> LpComps;
          LpComps.reserve(N);
          for (unsigned K = 0; K != N; ++K) {
            auto *EV = cast<ExtractValueInst>(
                AfterB.CreateExtractValue(LP, {K}, "vm.lpad.f"));
            Out.GlueSkipped.insert(EV);
            LpComps.push_back(EV);
          }
          Out.LandingPadSlots[LP] = LpComps;
          ScalarMap[LP] = std::move(LpComps);
        }
        continue;
      }
      if (auto *Inv = dyn_cast<InvokeInst>(&I)) {
        bool RetAgg = safeFlatAggregateType(Inv->getType(), AllowFP);
        bool ArgAgg = false;
        for (unsigned A = 0; A != Inv->arg_size(); ++A)
          ArgAgg |=
              safeFlatAggregateType(Inv->getArgOperand(A)->getType(), AllowFP);
        if (RetAgg || ArgAgg) {
          if (unsafeInvokeBase(*Inv))
            return UnsupportedInstruction;
          if (!Inv->getType()->isVoidTy() && !safeType(Inv->getType(), AllowFP) &&
              !RetAgg)
            return UnsupportedType;
          SmallVector<SmallVector<Value *, 4>, 8> ArgSlots(Inv->arg_size());
          IRBuilder<> CallB(Inv);
          for (unsigned A = 0; A != Inv->arg_size(); ++A) {
            Value *Op = Inv->getArgOperand(A);
            if (safeFlatAggregateType(Op->getType(), AllowFP)) {
              SmallVector<Value *, 4> Comps;
              if (!getComponents(Op, Op->getType(), Comps))
                return UnsupportedType;
              if (!isa<Argument, Constant>(Op))
                Inv->setArgOperand(A, emitCanonicalPack(CallB, Op->getType(), Comps));
              ArgSlots[A] = std::move(Comps);
            } else if (safeType(Op->getType(), AllowFP)) {
              ArgSlots[A].push_back(Op);
            } else {
              return UnsupportedType;
            }
          }
          Out.InvokeArgSlots[Inv] = std::move(ArgSlots);
          if (RetAgg) {
            BasicBlock *NormBB = Inv->getNormalDest();
            if (NormBB->getSinglePredecessor() != Inv->getParent() ||
                !NormBB->phis().empty())
              return UnsupportedInstruction;
            IRBuilder<> AfterB(&*NormBB->getFirstInsertionPt());
            unsigned N = aggNumElements(Inv->getType());
            SmallVector<Value *, 4> RetComps;
            RetComps.reserve(N);
            for (unsigned K = 0; K != N; ++K) {
              auto *EV = cast<ExtractValueInst>(
                  AfterB.CreateExtractValue(Inv, {K}, "vm.inv.r"));
              Out.GlueSkipped.insert(EV);
              RetComps.push_back(EV);
            }
            Out.InvokeRetSlots[Inv] = RetComps;
            ScalarMap[Inv] = std::move(RetComps);
          }
          continue;
        }
      }
      if (auto *C = dyn_cast<CallInst>(&I)) {
        Intrinsic::ID OvID = overflowIntrinsic(*C);
        if (OvID != Intrinsic::not_intrinsic) {
          auto [Res, Ov] = emitOverflowScalar(C, OvID);
          ScalarMap[C] = {Res, Ov};
          ToErase.push_back(C);
          continue;
        }
        bool RetAgg = safeFlatAggregateType(C->getType(), AllowFP);
        bool ArgAgg = false;
        for (const Use &U : C->operands())
          ArgAgg |= safeFlatAggregateType(U->getType(), AllowFP);
        if (RetAgg || ArgAgg) {
          if (unsafeCall(*C, EnableOpaqueDispatch))
            return UnsupportedInstruction;
          if (!C->getType()->isVoidTy() && !safeType(C->getType(), AllowFP) &&
              !RetAgg)
            return UnsupportedType;
          SmallVector<SmallVector<Value *, 4>, 8> ArgSlots(C->getNumOperands());
          IRBuilder<> CallB(C);
          for (unsigned O = 0; O != C->getNumOperands(); ++O) {
            if (fixedCallOperand(*C, O, AllowFP))
              continue;
            Value *Op = C->getOperand(O);
            if (safeFlatAggregateType(Op->getType(), AllowFP)) {
              SmallVector<Value *, 4> Comps;
              if (!getComponents(Op, Op->getType(), Comps))
                return UnsupportedType;
              if (!isa<Argument, Constant>(Op))
                C->setOperand(O, emitCanonicalPack(CallB, Op->getType(), Comps));
              ArgSlots[O] = std::move(Comps);
            } else if (safeType(Op->getType(), AllowFP)) {
              ArgSlots[O].push_back(Op);
            } else {
              return UnsupportedType;
            }
          }
          Out.AggCallArgSlots[C] = std::move(ArgSlots);
          if (RetAgg) {
            if (C->getTailCallKind() == CallInst::TCK_Tail)
              C->setTailCallKind(CallInst::TCK_None);
            IRBuilder<> AfterB(C->getNextNode());
            unsigned N = aggNumElements(C->getType());
            SmallVector<Value *, 4> RetComps;
            RetComps.reserve(N);
            for (unsigned K = 0; K != N; ++K) {
              auto *EV = cast<ExtractValueInst>(
                  AfterB.CreateExtractValue(C, {K}, "vm.acall.r"));
              Out.GlueSkipped.insert(EV);
              RetComps.push_back(EV);
            }
            Out.AggCallRetSlots[C] = RetComps;
            ScalarMap[C] = std::move(RetComps);
          }
          continue;
        }
      }
      if (auto *IV = dyn_cast<InsertValueInst>(&I)) {
        if (!safeFlatAggregateType(IV->getType(), AllowFP) ||
            IV->getNumIndices() != 1)
          return UnsupportedType;
        SmallVector<Value *, 4> Comps;
        if (!getComponents(IV->getAggregateOperand(), IV->getType(), Comps))
          return UnsupportedType;
        unsigned Idx = IV->getIndices()[0];
        if (Idx >= Comps.size())
          return UnsupportedType;
        Comps[Idx] = IV->getInsertedValueOperand();
        ScalarMap[IV] = std::move(Comps);
        ToErase.push_back(IV);
        continue;
      }
      if (auto *EV = dyn_cast<ExtractValueInst>(&I)) {
        Type *SrcTy = EV->getAggregateOperand()->getType();
        if (!safeFlatAggregateType(SrcTy, AllowFP) || EV->getNumIndices() != 1)
          return UnsupportedType;
        SmallVector<Value *, 4> Comps;
        if (!getComponents(EV->getAggregateOperand(), SrcTy, Comps))
          return UnsupportedType;
        unsigned Idx = EV->getIndices()[0];
        if (Idx >= Comps.size())
          return UnsupportedType;
        EV->replaceAllUsesWith(Comps[Idx]);
        for (auto &RetEntry : Out.I128RetParts) {
          if (RetEntry.second.first == EV)
            RetEntry.second.first = Comps[Idx];
          if (RetEntry.second.second == EV)
            RetEntry.second.second = Comps[Idx];
        }
        ToErase.push_back(EV);
        continue;
      }
      if (auto *Sel = dyn_cast<SelectInst>(&I);
          Sel && safeFlatAggregateType(Sel->getType(), AllowFP)) {
        if (!Sel->getCondition()->getType()->isIntegerTy(1))
          return UnsupportedType;
        SmallVector<Value *, 4> TComps, FComps;
        if (!getComponents(Sel->getTrueValue(), Sel->getType(), TComps) ||
            !getComponents(Sel->getFalseValue(), Sel->getType(), FComps))
          return UnsupportedType;
        IRBuilder<> SB(Sel);
        SmallVector<Value *, 4> OutComps;
        OutComps.reserve(TComps.size());
        for (unsigned K = 0; K != TComps.size(); ++K) {
          OutComps.push_back(SB.CreateSelect(Sel->getCondition(), TComps[K],
                                             FComps[K], "vm.sel.f"));
        }
        ScalarMap[Sel] = std::move(OutComps);
        ToErase.push_back(Sel);
        continue;
      }
      if (auto *Ret = dyn_cast<ReturnInst>(&I);
          Ret && Ret->getReturnValue() &&
          safeFlatAggregateType(WorkF.getReturnType(), AllowFP)) {
        SmallVector<Value *, 4> Comps;
        if (!getComponents(Ret->getReturnValue(), WorkF.getReturnType(), Comps))
          return UnsupportedType;
        Out.RetFields[Ret] = Comps;
        IRBuilder<> RB(Ret);
        Ret->setOperand(0, emitCanonicalPack(RB, WorkF.getReturnType(), Comps));
        continue;
      }
      if (auto *Res = dyn_cast<ResumeInst>(&I);
          Res && safeFlatAggregateType(Res->getValue()->getType(), AllowFP)) {
        SmallVector<Value *, 4> Comps;
        if (!getComponents(Res->getValue(), Res->getValue()->getType(), Comps))
          return UnsupportedType;
        Out.ResumeFields[Res] = Comps;
        IRBuilder<> RB(Res);
        Res->setOperand(0,
                        emitCanonicalPack(RB, Res->getValue()->getType(), Comps));
        continue;
      }
      if (isa<StructType, ArrayType>(I.getType()))
        return UnsupportedType;
      for (const Use &U : I.operands())
        if (isa<StructType, ArrayType>(U->getType()))
          return UnsupportedType;
    }
  }

  for (PHINode *PN : AggPhis) {
    const auto &DstComps = ScalarMap[PN];
    for (unsigned In = 0; In != PN->getNumIncomingValues(); ++In) {
      SmallVector<Value *, 4> InComps;
      if (!getComponents(PN->getIncomingValue(In), PN->getType(), InComps))
        return UnsupportedType;
      BasicBlock *Pred = PN->getIncomingBlock(In);
      for (unsigned K = 0; K != DstComps.size(); ++K)
        cast<PHINode>(DstComps[K])->addIncoming(InComps[K], Pred);
    }
  }

  SmallPtrSet<const Instruction *, 32> EraseSet(ToErase.begin(), ToErase.end());
  for (Instruction *I : ToErase) {
    for (const User *U : I->users()) {
      const auto *UI = dyn_cast<Instruction>(U);
      if (!UI || !EraseSet.contains(UI))
        return UnsupportedType;
    }
  }
  for (Instruction *I : ToErase)
    I->dropAllReferences();
  for (Instruction *I : ToErase)
    I->eraseFromParent();
  return Success;
}
} // namespace

static int32_t lyra_virtualize_function_impl(
    LLVMValueRef FunctionRef, uint64_t Seed, uint32_t EnableSuperinstructions,
    uint32_t EnableHandlerDiversify, uint32_t EnableKeyedBytecode,
    uint32_t EnableHandlerNonlinear, uint32_t EnableOpaqueDispatch,
    uint32_t EnableThreadedDispatch, uint32_t EnableInlineCallees,
    uint32_t EnableStackBytecode, uint32_t MaxFunctions,
    ArrayRef<uint32_t> MemberBcKeys, VirtualizationStats *Stats) {
  if (!Stats)
    return -1;
  *Stats = {};
  if (!FunctionRef || EnableSuperinstructions > 1 ||
      EnableHandlerDiversify > 1 || EnableKeyedBytecode > 1 ||
      EnableHandlerNonlinear > 1 || EnableOpaqueDispatch > 1 ||
      EnableThreadedDispatch > 1 || EnableInlineCallees > 1 ||
      EnableStackBytecode > 1 ||
      MaxFunctions == 0 || MaxFunctions > 16 ||
      (EnableHandlerNonlinear && !EnableHandlerDiversify) ||
      (EnableOpaqueDispatch && !EnableKeyedBytecode) ||
      (EnableThreadedDispatch && !EnableOpaqueDispatch) ||
      (EnableStackBytecode && !EnableKeyedBytecode))
    return -1;
  auto *F = dyn_cast<Function>(unwrap(FunctionRef));
  if (!F || !F->getParent() || F->isDeclaration())
    return -1;
  auto Skip = [&](Reason R) {
    Stats->reason = R;
    return int32_t{0};
  };
  if (unsafeFunction(*F, EnableOpaqueDispatch != 0,
                     /*AllowMsvcDemote=*/EnableOpaqueDispatch != 0) ||
      !pred_empty(&F->getEntryBlock()) || !F->getEntryBlock().phis().empty())
    return Skip(UnsafeFunction);
  const bool IsSharedPre = F->hasFnAttribute("lyra.vm.shared_engine_pre");
  const unsigned MaxBlocks =
      IsSharedPre ? 256u
                  : (EnableOpaqueDispatch ? MaxBlocksOpaque : MaxBlocksLegacy);
  if (F->size() > MaxBlocks)
    return Skip(BlockBudget);
  const uint64_t MaxInsts =
      IsSharedPre
          ? 2048u
          : (EnableOpaqueDispatch ? MaxInstructionsOpaque : MaxInstructionsLegacy);
  const uint64_t RawBefore = F->getInstructionCount();
  uint64_t Before = RawBefore;
  if (EnableOpaqueDispatch) {
    if (RawBefore > MaxInsts * 2)
      return Skip(InstructionBudget);
    uint64_t Barriers = 0;
    for (const BasicBlock &BB : *F)
      for (const Instruction &I : BB)
        if (const auto *C = dyn_cast<CallInst>(&I))
          if (lyraPureScalarBarrier(*C))
            ++Barriers;
    Before = RawBefore - Barriers;
  }
  const uint64_t MinInsts = F->hasFnAttribute("lyra.vm.force") ? 1u : 4u;
  if (Before < MinInsts || Before > MaxInsts)
    return Skip(InstructionBudget);
  unsigned Transformed = 0;
  for (const Function &Other : *F->getParent())
    Transformed += Other.hasFnAttribute("lyra.vm");
  // Bound cumulative virtualized functions per module (default 4, max 16),
  // even for direct callers of this C ABI.
  if (!IsSharedPre && Transformed >= MaxFunctions)
    return Skip(ModuleBudget);

  SmallPtrSet<BasicBlock *, 32> Reachable;
  SmallVector<BasicBlock *, 32> Work{&F->getEntryBlock()};
  while (!Work.empty()) {
    BasicBlock *BB = Work.pop_back_val();
    if (!Reachable.insert(BB).second)
      continue;
    if (!BB->getTerminator())
      return Skip(UnsupportedInstruction);
    if (auto *S = dyn_cast<SwitchInst>(BB->getTerminator())) {
      if (!safeType(S->getCondition()->getType()))
        return Skip(UnsupportedType);
      const unsigned MaxAllowedCases =
          EnableOpaqueDispatch ? MaxSplitSwitchCases : MaxSwitchCases;
      if (S->getNumCases() > MaxAllowedCases)
        return Skip(SwitchCaseBudget);
    }
    for (BasicBlock *Next : successors(BB))
      Work.push_back(Next);
  }
  if (Reachable.size() != F->size())
    return Skip(UnreachableBlock);

  struct TempWorkFunction {
    Function *Fn = nullptr;
    Function *CreatedDivRem = nullptr;
    ~TempWorkFunction() {
      if (Fn) {
        Fn->removeDeadConstantUsers();
        Fn->eraseFromParent();
      }
      if (CreatedDivRem && CreatedDivRem->use_empty()) {
        CreatedDivRem->removeDeadConstantUsers();
        CreatedDivRem->eraseFromParent();
      }
    }
  } WorkGuard;
  Function *PlanF = F;
  NormalizedAggInfo AggInfo;
  bool NeedAggInfo = false;
  bool NeedMsvcDemote = EnableOpaqueDispatch &&
                        classifyEhMode(*F, true) == EhMode::Unsupported &&
                        hasDemotableMsvcFuncletCaptures(*F);
  bool NeedNorm = EnableOpaqueDispatch && needsPreNormalization(*F);
  bool NeedInline = false;
  if (EnableInlineCallees) {
    SmallVector<const Value *, 16> Roots;
    SmallPtrSet<const Value *, 32> StartupSet;
    lyra::startupRoots(*F->getParent(), "lyra.no_obfuscate", Roots);
    lyra::reachable(Roots, StartupSet);
    NeedInline = hasInlineableVmCallee(*F, *F, StartupSet, IsSharedPre);
  }
  uint64_t InlinedCalleesCount = 0;
  uint64_t PredicatedMergesCount = 0;
  if (NeedMsvcDemote || NeedNorm || NeedInline ||
      (EnableSuperinstructions && EnableOpaqueDispatch && hasPureDiamond(*F))) {
    Function *WorkF = Function::Create(
        F->getFunctionType(), GlobalValue::InternalLinkage, F->getAddressSpace(),
        "", F->getParent());
    WorkGuard.Fn = WorkF;
    WorkF->setCallingConv(F->getCallingConv());
    WorkF->setAttributes(F->getAttributes());
    if (F->hasPersonalityFn())
      WorkF->setPersonalityFn(F->getPersonalityFn());
    ValueToValueMapTy VMap;
    for (auto OldIt = F->arg_begin(), NewIt = WorkF->arg_begin();
         OldIt != F->arg_end(); ++OldIt, ++NewIt) {
      VMap[&*OldIt] = &*NewIt;
    }
    SmallVector<ReturnInst *, 8> ClonedReturns;
    CloneFunctionInto(WorkF, F, VMap, CloneFunctionChangeType::LocalChangesOnly,
                      ClonedReturns);
    WorkF->setLinkage(GlobalValue::InternalLinkage);
    WorkF->setVisibility(GlobalValue::DefaultVisibility);
    WorkF->setDLLStorageClass(GlobalValue::DefaultStorageClass);
    WorkF->setDSOLocal(true);
    WorkF->setComdat(nullptr);
    WorkF->clearMetadata();
    for (BasicBlock &BB : *WorkF) {
      for (Instruction &I : BB) {
        I.setDebugLoc(DebugLoc());
        I.dropDbgRecords();
      }
    }
    if (NeedMsvcDemote) {
      if (!demoteMsvcFuncletCaptures(*WorkF) ||
          classifyEhMode(*WorkF, true) != EhMode::MsvcEH)
        return Skip(UnsafeFunction);
      NeedNorm = NeedNorm || needsPreNormalization(*WorkF);
    }
    if (NeedInline) {
      InlinedCalleesCount = inlineSmallVmCallees(*WorkF, *F, IsSharedPre);
      if (InlinedCalleesCount > 0 && EnableOpaqueDispatch)
        NeedNorm = NeedNorm || needsPreNormalization(*WorkF);
    }
    if (NeedNorm)
      stripHintsAndExpects(*WorkF);
    if (EnableSuperinstructions && EnableOpaqueDispatch && hasPureDiamond(*WorkF))
      PredicatedMergesCount = ifConvertPureDiamonds(*WorkF);
    if (NeedNorm) {
      Reason SwR = splitLargeSwitches(*WorkF);
      if (SwR != Success)
        return Skip(SwR);
      Reason VecR = scalarizeSmallFixedVectors(*WorkF);
      if (VecR != Success)
        return Skip(VecR);
      Reason I128R =
          scalarizeInternalI128(*WorkF, AggInfo, WorkGuard.CreatedDivRem);
      if (I128R != Success)
        return Skip(I128R);
      normalizeScalarUndefPoison(*WorkF, EnableOpaqueDispatch != 0);
      Reason NormR = scalarizeFlatAggregates(*WorkF, EnableOpaqueDispatch != 0,
                                             AggInfo);
      if (NormR != Success)
        return Skip(NormR);
      NeedAggInfo = !AggInfo.ArgExtractSet.empty() ||
                    !AggInfo.GlueSkipped.empty() ||
                    !AggInfo.I128ArgParts.empty() ||
                    !AggInfo.I128RetParts.empty() ||
                    !AggInfo.RetFields.empty() ||
                    !AggInfo.ResumeFields.empty() ||
                    !AggInfo.LandingPadSlots.empty() ||
                    !AggInfo.AggCallRetSlots.empty() ||
                    !AggInfo.AggCallArgSlots.empty() ||
                    !AggInfo.InvokeRetSlots.empty() ||
                    !AggInfo.InvokeArgSlots.empty();
    }
    if (verifyFunction(*WorkF, &errs()))
      return -1;
    PlanF = WorkF;
  }

  Plan P(*PlanF, EnableHandlerDiversify != 0, EnableKeyedBytecode != 0,
         EnableHandlerNonlinear != 0, EnableOpaqueDispatch != 0, F->getName(),
         NeedAggInfo ? &AggInfo : nullptr);
  P.EnableThreadedDispatch = EnableThreadedDispatch != 0;
  P.EnableStackBytecode = EnableStackBytecode != 0;
  P.IsSharedEngine = IsSharedPre;
  if (IsSharedPre && EnableKeyedBytecode != 0 && !MemberBcKeys.empty())
    P.MemberBcKeys.assign(MemberBcKeys.begin(), MemberBcKeys.end());
  P.computeLoopBlocks();
  P.computeDeadSkipped();
  if (EnableHandlerDiversify)
    P.computeDefined();
  if (EnableOpaqueDispatch)
    P.selectMaskedTables();
  if (EnableSuperinstructions) {
    if (EnableOpaqueDispatch) {
      P.selectSuperLoadBranches();
      P.selectSuperLoadStore();
      P.selectSuperDags();
    }
    P.selectSuperinstructions();
  }
  Reason R = P.prepare();
  if (R != Success)
    return Skip(R);
  if (!P.validate())
    return -1;
  Candidate C;
  buildCandidate(P, Seed, C);
  uint64_t After = C.Body->getInstructionCount();
  uint64_t Added = After > Before ? After - Before : 0;
  const uint64_t MaxAdded = IsSharedPre
                                ? 65536u
                                : (EnableThreadedDispatch
                                       ? 16384u
                                       : (EnableOpaqueDispatch ? 8192u : 4096u));
  if (Added > MaxAdded)
    return Skip(GrowthBudget);
  if (C.ThreadedDispatchInvalid || verifyFunction(*C.Body, &errs()))
    return -1;

  // Commit only now. Erase blocks explicitly: Function::deleteBody also changes
  // linkage, and must not erase the original symbol's ABI or other properties.
  for (Argument &A : C.Body->args())
    A.replaceAllUsesWith(F->getArg(A.getArgNo()));
  for (BasicBlock &BB : *F)
    BB.dropAllReferences();
  while (!F->empty())
    F->begin()->eraseFromParent();
  F->splice(F->end(), C.Body);
  if (DISubprogram *SP = F->getSubprogram()) {
    DILocation *SynthLoc = DILocation::get(F->getContext(), 0, 0, SP);
    for (BasicBlock &BB : *F) {
      for (Instruction &I : BB) {
        if (auto *Call = dyn_cast<CallBase>(&I)) {
          if (Function *Callee = Call->getCalledFunction()) {
            if (!Call->getDebugLoc() &&
                (Callee->getSubprogram() != nullptr || Callee->isIntrinsic()))
              Call->setDebugLoc(SynthLoc);
          }
        }
      }
    }
  }
  if (C.HandlerTable) {
    SmallVector<Constant *, 64> FinalEntries;
    FinalEntries.reserve(C.HandlerSlots.size());
    if (C.UseRelHandlerTable && C.RelAnchor) {
      BlockAddress *NewAnchor = BlockAddress::get(F, C.RelAnchor);
      C.HandlerTable->setInitializer(nullptr);
      for (BasicBlock &BB : *F) {
        for (Instruction &Inst : BB) {
          for (Use &U : Inst.operands()) {
            if (auto *BA = dyn_cast<BlockAddress>(U.get());
                BA && BA->getBasicBlock() == C.RelAnchor &&
                BA != NewAnchor) {
              U.set(NewAnchor);
            }
          }
        }
      }
      Type *I32 = Type::getInt32Ty(F->getContext());
      Type *I64 = Type::getInt64Ty(F->getContext());
      Constant *AnchorI64 = ConstantExpr::getPtrToInt(NewAnchor, I64);
      for (BasicBlock *BB : C.HandlerSlots) {
        Constant *BBI64 =
            ConstantExpr::getPtrToInt(BlockAddress::get(F, BB), I64);
        Constant *Diff32 =
            ConstantExpr::getTrunc(ConstantExpr::getSub(BBI64, AnchorI64), I32);
        FinalEntries.push_back(
            ConstantExpr::getAdd(Diff32, ConstantInt::get(I32, C.RelOffBias)));
      }
    } else {
      for (BasicBlock *BB : C.HandlerSlots)
        FinalEntries.push_back(BlockAddress::get(F, BB));
    }
    auto *TblTy = cast<ArrayType>(C.HandlerTable->getValueType());
    C.HandlerTable->setInitializer(ConstantArray::get(TblTy, FinalEntries));
  }
  C.Body->removeDeadConstantUsers();
  C.Body->eraseFromParent();
  C.Body = nullptr;
  C.CreatedPfHelper = nullptr;
  C.CreatedDynEqHelper = nullptr;
  C.CreatedVmHelpers.clear();
  WorkGuard.CreatedDivRem = nullptr;
  C.Code = nullptr;
  C.NextTable = nullptr;
  C.HandlerTable = nullptr;
  C.ExtraGlobals.clear();
  if (verifyFunction(*F, &errs()))
    return -1;
  F->removeFnAttr(Attribute::AlwaysInline);
  F->addFnAttr(Attribute::NoInline);
  F->addFnAttr("lyra.vm");
  if (P.Superinstructions)
    F->addFnAttr("lyra.vm.superinstructions", std::to_string(P.Superinstructions));
  if (P.DiversifiedHandlers)
    F->addFnAttr("lyra.vm.diversified_handlers",
                 std::to_string(P.DiversifiedHandlers));
  if (P.EnableKeyedBytecode)
    F->addFnAttr("lyra.vm.keyed_bytecode");
  if (P.EnableOpaqueDispatch)
    F->addFnAttr("lyra.vm.opaque_dispatch");
  if (P.NonlinearDiversifiedHandlers)
    F->addFnAttr("lyra.vm.nonlinear_handlers",
                 std::to_string(P.NonlinearDiversifiedHandlers));
  Stats->bytecode_records = P.Records.size();
  Stats->register_slots = P.Slots;
  Stats->handlers = P.Handlers.size();
  Stats->instructions_added = Added;
  Stats->switches = P.Switches;
  Stats->switch_cases = P.SwitchCases;
  Stats->superinstructions = P.Superinstructions;
  Stats->superinstruction_handlers = P.SuperinstructionHandlers;
  Stats->unfused_bytecode_records = P.Records.size() + P.FusedInstructionsSaved;
  Stats->bswap_calls = P.BswapCalls;
  Stats->bitreverse_calls = P.BitreverseCalls;
  Stats->ctpop_calls = P.CtpopCalls;
  Stats->diversified_handlers = P.DiversifiedHandlers;
  Stats->diversified_variants = P.DiversifiedVariants;
  Stats->diversified_sites = P.DiversifiedSites;
  Stats->funnel_shift_calls = P.FunnelShiftCalls;
  Stats->minmax_calls = P.MinMaxCalls;
  Stats->abs_calls = P.AbsCalls;
  Stats->bit_scan_calls = P.BitScanCalls;
  Stats->sat_arith_calls = P.SatArithCalls;
  Stats->keyed_bytecode_words = P.KeyedBytecodeWords;
  Stats->blinded_vm_constants = P.BlindedVmConstants;
  Stats->nonlinear_diversified_handlers = P.NonlinearDiversifiedHandlers;
  Stats->opaque_dispatch_functions = P.EnableOpaqueDispatch ? 1 : 0;
  Stats->threaded_dispatch_sites = C.ThreadedDispatchSites;
  Stats->dark_bound_branches = C.DarkBoundBranches;
  Stats->table_reencode_sites = C.TableReencodeSites;
  Stats->inlined_vm_callees = InlinedCalleesCount;
  Stats->predicated_superdag_merges = PredicatedMergesCount;
  Stats->rel_handler_tables = C.RelHandlerTables;
  Stats->decoy_records = C.DecoyRecords;
  Stats->decoy_handlers = C.DecoyHandlers;
  Stats->stack_bytecode_functions = C.StackBytecodeFunctions;
  Stats->masked_table_loads = P.MaskedTableLoadCount;
  return 1;
}

extern "C" int32_t lyra_virtualize_function(LLVMValueRef FunctionRef,
                                           uint64_t Seed,
                                           uint32_t EnableSuperinstructions,
                                           uint32_t EnableHandlerDiversify,
                                           uint32_t EnableKeyedBytecode,
                                           uint32_t EnableHandlerNonlinear,
                                           uint32_t EnableOpaqueDispatch,
                                           uint32_t EnableThreadedDispatch,
                                           uint32_t EnableInlineCallees,
                                           uint32_t EnableStackBytecode,
                                           uint32_t MaxFunctions,
                                           VirtualizationStats *Stats) {
  return lyra_virtualize_function_impl(
      FunctionRef, Seed, EnableSuperinstructions, EnableHandlerDiversify,
      EnableKeyedBytecode, EnableHandlerNonlinear, EnableOpaqueDispatch,
      EnableThreadedDispatch, EnableInlineCallees, EnableStackBytecode,
      MaxFunctions, {}, Stats);
}

struct FunctionLoopSummary {
  LoopClass Class = LoopNone;
  uint32_t LoopCount = 0;
  uint32_t MaxLoopDepth = 0;
  uint64_t MaxBoundedTripCount = 0;
};

static bool functionHasEhInstructions(const Function &F) {
  for (const BasicBlock &BB : F) {
    for (const Instruction &I : BB) {
      if (isa<InvokeInst>(&I) || isa<LandingPadInst>(&I) ||
          isa<FuncletPadInst>(&I) || isa<ResumeInst>(&I) ||
          isa<CatchSwitchInst>(&I) || isa<CatchReturnInst>(&I) ||
          isa<CleanupReturnInst>(&I))
        return true;
    }
  }
  return false;
}

static DenseMap<const Function *, FunctionLoopSummary>
classifyModuleLoops(const Module &M) {
  DenseMap<const Function *, FunctionLoopSummary> Summaries;
  SmallPtrSet<const Function *, 32> HotLoopFns;
  SmallPtrSet<const Function *, 32> InHotLoopCallees;
  SmallVector<const Function *, 32> Worklist;
  lyra::VtableSlotIndex VtableIdx(M);

  auto EnqueueHotCallee = [&](const Function *Callee) {
    if (Callee && !Callee->isDeclaration() &&
        InHotLoopCallees.insert(Callee).second)
      Worklist.push_back(Callee);
  };

  for (const Function &F : M) {
    if (F.isDeclaration() || F.empty())
      continue;
    FunctionLoopSummary S;
    bool WellTerminated = true;
    for (const BasicBlock &BB : F) {
      if (!BB.getTerminator()) {
        WellTerminated = false;
        break;
      }
    }
    if (!WellTerminated) {
      Summaries[&F] = S;
      continue;
    }
    DominatorTree DT(const_cast<Function &>(F));
    LoopInfo LI(DT);
    if (LI.empty()) {
      Summaries[&F] = S;
      continue;
    }

    SmallPtrSet<const Loop *, 8> SmallBoundedLoops;
    SmallVector<const Loop *, 8> Stack(LI.begin(), LI.end());
    uint64_t TotalBoundedTrips = 0;
    uint64_t MaxBoundedTrips = 0;
    bool HasHotLoop = false;
    while (!Stack.empty()) {
      const Loop *L = Stack.pop_back_val();
      ++S.LoopCount;
      S.MaxLoopDepth = std::max<uint32_t>(S.MaxLoopDepth, L->getLoopDepth());
      for (const Loop *Sub : L->getSubLoops())
        Stack.push_back(Sub);
    }
    for (const Loop *Top : LI) {
      if (auto Trips = lyra::computeSmallBoundedTripCount(Top)) {
        SmallBoundedLoops.insert(Top);
        TotalBoundedTrips += *Trips;
        MaxBoundedTrips = std::max(MaxBoundedTrips, *Trips);
      } else {
        HasHotLoop = true;
      }
    }
    if (TotalBoundedTrips > MaxFunctionBoundedTrips)
      HasHotLoop = true;

    if (HasHotLoop) {
      S.Class = LoopUnboundedOrNested;
      HotLoopFns.insert(&F);
      for (const BasicBlock &BB : F) {
        const Loop *BL = LI.getLoopFor(&BB);
        if (!BL)
          continue;
        // Propagate callees from any hot loop (or when total bounded loop
        // work in F exceeds MaxFunctionBoundedTrips).
        if (SmallBoundedLoops.contains(BL) &&
            TotalBoundedTrips <= MaxFunctionBoundedTrips)
          continue;
        for (const Instruction &I : BB) {
          auto *CB = dyn_cast<CallBase>(&I);
          if (!CB)
            continue;
          SmallVector<const Function *, 8> Targets;
          bool ResolvedAny = false;
          lyra::resolveCallTargets(CB, M, VtableIdx, Targets, ResolvedAny);
          for (const Function *Callee : Targets)
            EnqueueHotCallee(Callee);
        }
      }
    } else {
      S.Class = LoopBoundedSmall;
      S.MaxBoundedTripCount = MaxBoundedTrips;
    }
    Summaries[&F] = S;
  }

  while (!Worklist.empty()) {
    const Function *Cur = Worklist.pop_back_val();
    for (const BasicBlock &BB : *Cur) {
      for (const Instruction &I : BB) {
        auto *CB = dyn_cast<CallBase>(&I);
        if (!CB)
          continue;
        SmallVector<const Function *, 8> Targets;
        bool ResolvedAny = false;
        lyra::resolveCallTargets(CB, M, VtableIdx, Targets, ResolvedAny);
        for (const Function *Callee : Targets)
          EnqueueHotCallee(Callee);
      }
    }
  }

  for (const Function *Callee : InHotLoopCallees) {
    auto It = Summaries.find(Callee);
    if (It != Summaries.end() && !HotLoopFns.contains(Callee)) {
      It->second.Class = LoopInHotCallee;
      It->second.MaxBoundedTripCount = 0;
    }
  }
  return Summaries;
}

// Read-only eligibility check sharing exact planning/validation rules with
// lyra_virtualize_function without modifying F or creating module globals.
static Reason checkVirtualizePlanOnly(Function &F, uint32_t EnableSuperinstructions,
                                      uint32_t EnableHandlerDiversify,
                                      uint32_t EnableKeyedBytecode,
                                      uint32_t EnableHandlerNonlinear,
                                      uint32_t EnableOpaqueDispatch) {
  if (unsafeFunction(F, EnableOpaqueDispatch != 0,
                     /*AllowMsvcDemote=*/EnableOpaqueDispatch != 0) ||
      !pred_empty(&F.getEntryBlock()) || !F.getEntryBlock().phis().empty())
    return UnsafeFunction;
  const unsigned MaxBlocks =
      EnableOpaqueDispatch ? MaxBlocksOpaque : MaxBlocksLegacy;
  if (F.size() > MaxBlocks)
    return BlockBudget;
  const uint64_t MaxInsts =
      EnableOpaqueDispatch ? MaxInstructionsOpaque : MaxInstructionsLegacy;
  const uint64_t RawBefore = F.getInstructionCount();
  uint64_t Before = RawBefore;
  if (EnableOpaqueDispatch) {
    if (RawBefore > MaxInsts * 2)
      return InstructionBudget;
    uint64_t Barriers = 0;
    for (const BasicBlock &BB : F)
      for (const Instruction &I : BB)
        if (const auto *C = dyn_cast<CallInst>(&I))
          if (lyraPureScalarBarrier(*C))
            ++Barriers;
    Before = RawBefore - Barriers;
  }
  const uint64_t MinInsts = F.hasFnAttribute("lyra.vm.force") ? 1u : 4u;
  if (Before < MinInsts || Before > MaxInsts)
    return InstructionBudget;

  SmallPtrSet<BasicBlock *, 32> Reachable;
  SmallVector<BasicBlock *, 32> Work{&F.getEntryBlock()};
  while (!Work.empty()) {
    BasicBlock *BB = Work.pop_back_val();
    if (!Reachable.insert(BB).second)
      continue;
    if (!BB->getTerminator())
      return UnsupportedInstruction;
    if (auto *S = dyn_cast<SwitchInst>(BB->getTerminator())) {
      if (!safeType(S->getCondition()->getType()))
        return UnsupportedType;
      const unsigned MaxAllowedCases =
          EnableOpaqueDispatch ? MaxSplitSwitchCases : MaxSwitchCases;
      if (S->getNumCases() > MaxAllowedCases)
        return SwitchCaseBudget;
    }
    for (BasicBlock *Next : successors(BB))
      Work.push_back(Next);
  }
  if (Reachable.size() != F.size())
    return UnreachableBlock;

  struct TempWorkFunction {
    Function *Fn = nullptr;
    Function *CreatedDivRem = nullptr;
    ~TempWorkFunction() {
      if (Fn) {
        Fn->removeDeadConstantUsers();
        Fn->eraseFromParent();
      }
      if (CreatedDivRem && CreatedDivRem->use_empty()) {
        CreatedDivRem->removeDeadConstantUsers();
        CreatedDivRem->eraseFromParent();
      }
    }
  } WorkGuard;
  Function *PlanF = &F;
  NormalizedAggInfo AggInfo;
  bool NeedAggInfo = false;
  bool NeedMsvcDemote = EnableOpaqueDispatch &&
                        classifyEhMode(F, true) == EhMode::Unsupported &&
                        hasDemotableMsvcFuncletCaptures(F);
  bool NeedNorm = EnableOpaqueDispatch && needsPreNormalization(F);
  if (NeedMsvcDemote || NeedNorm ||
      (EnableSuperinstructions && EnableOpaqueDispatch && hasPureDiamond(F))) {
    Function *WorkF = Function::Create(
        F.getFunctionType(), GlobalValue::InternalLinkage, F.getAddressSpace(),
        "", F.getParent());
    WorkGuard.Fn = WorkF;
    WorkF->setCallingConv(F.getCallingConv());
    WorkF->setAttributes(F.getAttributes());
    if (F.hasPersonalityFn())
      WorkF->setPersonalityFn(F.getPersonalityFn());
    ValueToValueMapTy VMap;
    for (auto OldIt = F.arg_begin(), NewIt = WorkF->arg_begin();
         OldIt != F.arg_end(); ++OldIt, ++NewIt) {
      VMap[&*OldIt] = &*NewIt;
    }
    SmallVector<ReturnInst *, 8> ClonedReturns;
    CloneFunctionInto(WorkF, &F, VMap, CloneFunctionChangeType::LocalChangesOnly,
                      ClonedReturns);
    WorkF->setLinkage(GlobalValue::InternalLinkage);
    WorkF->setVisibility(GlobalValue::DefaultVisibility);
    WorkF->setDLLStorageClass(GlobalValue::DefaultStorageClass);
    WorkF->setDSOLocal(true);
    WorkF->setComdat(nullptr);
    WorkF->clearMetadata();
    for (BasicBlock &BB : *WorkF) {
      for (Instruction &I : BB) {
        I.setDebugLoc(DebugLoc());
        I.dropDbgRecords();
      }
    }
    if (NeedMsvcDemote) {
      if (!demoteMsvcFuncletCaptures(*WorkF) ||
          classifyEhMode(*WorkF, true) != EhMode::MsvcEH)
        return UnsafeFunction;
      NeedNorm = NeedNorm || needsPreNormalization(*WorkF);
    }
    if (NeedNorm)
      stripHintsAndExpects(*WorkF);
    if (EnableSuperinstructions && EnableOpaqueDispatch && hasPureDiamond(*WorkF))
      ifConvertPureDiamonds(*WorkF);
    if (NeedNorm) {
      Reason SwR = splitLargeSwitches(*WorkF);
      if (SwR != Success)
        return SwR;
      Reason VecR = scalarizeSmallFixedVectors(*WorkF);
      if (VecR != Success)
        return VecR;
      Reason I128R =
          scalarizeInternalI128(*WorkF, AggInfo, WorkGuard.CreatedDivRem);
      if (I128R != Success)
        return I128R;
      normalizeScalarUndefPoison(*WorkF, EnableOpaqueDispatch != 0);
      Reason NormR = scalarizeFlatAggregates(*WorkF, EnableOpaqueDispatch != 0,
                                             AggInfo);
      if (NormR != Success)
        return NormR;
      NeedAggInfo = !AggInfo.ArgExtractSet.empty() ||
                    !AggInfo.GlueSkipped.empty() ||
                    !AggInfo.I128ArgParts.empty() ||
                    !AggInfo.I128RetParts.empty() ||
                    !AggInfo.RetFields.empty() ||
                    !AggInfo.ResumeFields.empty() ||
                    !AggInfo.LandingPadSlots.empty() ||
                    !AggInfo.AggCallRetSlots.empty() ||
                    !AggInfo.AggCallArgSlots.empty() ||
                    !AggInfo.InvokeRetSlots.empty() ||
                    !AggInfo.InvokeArgSlots.empty();
    }
    if (verifyFunction(*WorkF, &errs()))
      return UnsafeFunction;
    PlanF = WorkF;
  }

  Plan P(*PlanF, EnableHandlerDiversify != 0, EnableKeyedBytecode != 0,
         EnableHandlerNonlinear != 0, EnableOpaqueDispatch != 0, F.getName(),
         NeedAggInfo ? &AggInfo : nullptr);
  P.computeLoopBlocks();
  P.computeDeadSkipped();
  if (EnableHandlerDiversify)
    P.computeDefined();
  if (EnableSuperinstructions) {
    if (EnableOpaqueDispatch) {
      P.selectSuperLoadBranches();
      P.selectSuperLoadStore();
      P.selectSuperDags();
    }
    P.selectSuperinstructions();
  }
  Reason R = P.prepare();
  if (R != Success)
    return R;
  return P.validate() ? Success : UnsafeFunction;
}

// Collects every defined function in the module that either contains a hot
// natural loop (unbounded, nested, > MaxSmallLoopTrips, or exceeding
// MaxFunctionBoundedTrips total bounded trips) or is transitively directly
// called from inside any hot loop in the module. Cold functions with only
// small constant-bounded loops (<= 16 trips, depth 1, <= 32 total trips) and
// callees invoked only outside hot loops remain eligible under --vm-skip-loops.
extern "C" int32_t lyra_collect_loop_hot_functions(LLVMModuleRef ModuleRef,
                                                   LLVMValueRef *OutFns,
                                                   size_t Capacity,
                                                   size_t *OutCount) {
  if (!ModuleRef || !OutCount)
    return -1;
  *OutCount = 0;
  auto *M = unwrap(ModuleRef);
  auto Summaries = classifyModuleLoops(*M);
  size_t Written = 0;
  for (Function &F : *M) {
    auto It = Summaries.find(&F);
    if (It == Summaries.end())
      continue;
    if (It->second.Class != LoopUnboundedOrNested &&
        It->second.Class != LoopInHotCallee)
      continue;
    if (Written >= Capacity || !OutFns)
      return -1;
    OutFns[Written++] = wrap(&F);
  }
  *OutCount = Written;
  return 0;
}

// Read-only module inspection bridge used by `lyra inspect`. Reports exact
// loop classification, EH presence, and opaque-dispatch VM planning eligibility
// for every defined function without mutating the module.
extern "C" int32_t lyra_inspect_module_functions(LLVMModuleRef ModuleRef,
                                                 FunctionInspectInfo *OutInfo,
                                                 size_t Capacity,
                                                 size_t *OutCount) {
  if (!ModuleRef || !OutCount)
    return -1;
  *OutCount = 0;
  auto *M = unwrap(ModuleRef);
  auto Summaries = classifyModuleLoops(*M);
  size_t Written = 0;
  for (Function &F : *M) {
    if (F.isDeclaration() || F.empty())
      continue;
    if (Written >= Capacity || !OutInfo)
      return -1;
    const FunctionLoopSummary S = Summaries.lookup(&F);
    Reason VmR = checkVirtualizePlanOnly(F, /*Super=*/1, /*Div=*/1, /*Keyed=*/1,
                                         /*Nonlinear=*/1, /*Opaque=*/1);
    FunctionInspectInfo Info{};
    Info.fn = wrap(&F);
    Info.basic_blocks = F.size();
    Info.instructions = F.getInstructionCount();
    Info.max_bounded_trip_count = S.MaxBoundedTripCount;
    Info.loop_class = static_cast<uint32_t>(S.Class);
    Info.loop_count = S.LoopCount;
    Info.max_loop_depth = S.MaxLoopDepth;
    Info.has_eh = functionHasEhInstructions(F) ? 1u : 0u;
    Info.vm_hardened_eligible = (VmR == Success) ? 1u : 0u;
    Info.vm_hardened_reason = static_cast<uint64_t>(VmR);
    OutInfo[Written++] = Info;
  }
  *OutCount = Written;
  return 0;
}

// Tier 98B: Outlines eligible hot inner natural loops (`1..=16` blocks,
// `2..=128` non-PHI/non-terminator instructions, `<= 8` inputs, `<= 2` outputs,
// EH/alloca/indirectbr/ret-free) out of `F` into private `noinline` native
// helpers tagged `"lyra.no_vm"` + `"lyra.hot_loop_outline"` using LLVM's
// `CodeExtractor`. Runs before VM loop classification / selection when
// `--vm-outline-loops` is enabled so cold outer policy/auth code runs inside
// the hardened VM while the O(N) inner loop stays native machine code.
extern "C" int32_t lyra_outline_hot_loops_for_vm(LLVMValueRef FnRef,
                                                 uint32_t MaxLoops,
                                                 uint32_t *OutOutlined) {
  if (!FnRef || !OutOutlined)
    return -1;
  *OutOutlined = 0;
  auto *F = unwrap<Function>(FnRef);
  if (!F || F->isDeclaration() || F->empty() || MaxLoops == 0)
    return 0;
  if (F->hasPersonalityFn() || F->hasFnAttribute(Attribute::Naked) ||
      F->hasFnAttribute(Attribute::OptimizeNone) ||
      F->hasFnAttribute(Attribute::AlwaysInline) ||
      F->hasFnAttribute(Attribute::ReturnsTwice) ||
      F->hasFnAttribute(Attribute::Convergent) ||
      F->hasFnAttribute("lyra.vm") || F->hasFnAttribute("lyra.no_vm") ||
      F->hasFnAttribute("lyra.no_obfuscate") ||
      F->hasFnAttribute("lyra.runtime") ||
      F->hasFnAttribute("lyra.hot_loop_outline"))
    return 0;
  for (const BasicBlock &BB : *F)
    if (!BB.getTerminator())
      return 0;

  const DataLayout &DL = F->getDataLayout();
  auto SafeBoundaryTy = [&](Type *Ty) -> bool {
    if (!Ty || Ty->isTokenTy() || Ty->isLabelTy() || Ty->isMetadataTy() ||
        Ty->isScalableTargetExtTy() || !Ty->isSized() ||
        DL.getTypeAllocSize(Ty).isScalable())
      return false;
    if (Ty->isIntegerTy()) {
      unsigned W = Ty->getIntegerBitWidth();
      return W >= 1u && W <= 64u;
    }
    if (auto *PT = dyn_cast<PointerType>(Ty))
      return PT->getAddressSpace() == 0;
    return Ty->isFloatTy() || Ty->isDoubleTy();
  };

  uint32_t OutlinedCount = 0;
  for (uint32_t Step = 0; Step < MaxLoops; ++Step) {
    DominatorTree DT(*F);
    LoopInfo LI(DT);
    if (LI.empty())
      break;

    SmallVector<BasicBlock *, 16> ChosenBlocks;
    for (Loop *Top : LI) {
      if (lyra::computeSmallBoundedTripCount(Top).has_value())
        continue;
      auto LBlocks = Top->getBlocks();
      if (LBlocks.empty() || LBlocks.size() > 16)
        continue;
      SmallPtrSet<const BasicBlock *, 16> InLoop(LBlocks.begin(), LBlocks.end());
      if (InLoop.contains(&F->getEntryBlock()))
        continue;

      unsigned LoopInsns = 0;
      unsigned OuterInsns = 0;
      bool LoopSafe = true;
      for (BasicBlock &BB : *F) {
        const bool Inside = InLoop.contains(&BB);
        for (Instruction &I : BB) {
          if (isa<PHINode>(&I) || I.isTerminator()) {
            if (Inside && (isa<IndirectBrInst, ReturnInst, ResumeInst,
                               InvokeInst, CatchSwitchInst, CatchReturnInst,
                               CleanupReturnInst>(&I))) {
              LoopSafe = false;
              break;
            }
            continue;
          }
          if (Inside) {
            ++LoopInsns;
            if (isa<AllocaInst, VAArgInst, LandingPadInst, FuncletPadInst>(&I)) {
              LoopSafe = false;
              break;
            }
            if (auto *CB = dyn_cast<CallBase>(&I)) {
              if (CB->isInlineAsm() || CB->isMustTailCall() ||
                  CB->cannotDuplicate() ||
                  CB->hasFnAttr(Attribute::ReturnsTwice) ||
                  CB->hasFnAttr(Attribute::Convergent)) {
                LoopSafe = false;
                break;
              }
            }
          } else {
            ++OuterInsns;
          }
        }
        if (!LoopSafe)
          break;
      }
      if (!LoopSafe || LoopInsns < 2 || LoopInsns > 128 || OuterInsns < 4)
        continue;

      // CodeExtractor requires the loop header first in the region list.
      SmallVector<BasicBlock *, 16> Region;
      BasicBlock *Header = Top->getHeader();
      Region.push_back(Header);
      for (BasicBlock *B : LBlocks)
        if (B != Header)
          Region.push_back(B);

      CodeExtractor CE(Region, &DT, /*aggregateArgs=*/false, nullptr, nullptr,
                       nullptr, /*allowVarArgs=*/false, /*allowAlloca=*/false,
                       nullptr, {}, "lyra_vm_loop");
      if (!CE.isEligible())
        continue;
      SetVector<Value *> Inputs, Outputs, Allocas;
      CE.findInputsOutputs(Inputs, Outputs, Allocas);
      if (Inputs.size() > 8 || Outputs.size() > 2)
        continue;
      bool TypesOK = true;
      for (Value *V : Inputs)
        TypesOK &= SafeBoundaryTy(V->getType()) && !V->isSwiftError();
      for (Value *V : Outputs)
        TypesOK &= SafeBoundaryTy(V->getType());
      if (!TypesOK)
        continue;

      ChosenBlocks = std::move(Region);
      break;
    }

    if (ChosenBlocks.empty())
      break;

    CodeExtractor CE(ChosenBlocks, &DT, /*aggregateArgs=*/false, nullptr,
                     nullptr, nullptr, /*allowVarArgs=*/false,
                     /*allowAlloca=*/false, nullptr, {}, "lyra_vm_loop");
    CodeExtractorAnalysisCache Cache(*F);
    Function *Helper = CE.extractCodeRegion(Cache);
    if (!Helper)
      break;
    Helper->setLinkage(GlobalValue::InternalLinkage);
    Helper->setPersonalityFn(nullptr);
    Helper->removeFnAttr(Attribute::AlwaysInline);
    Helper->removeFnAttr(Attribute::InlineHint);
    Helper->addFnAttr(Attribute::NoInline);
    Helper->addFnAttr("lyra.no_vm");
    Helper->addFnAttr("lyra.hot_loop_outline");
    if (verifyFunction(*Helper, &errs()) || verifyFunction(*F, &errs()))
      return -1;
    ++OutlinedCount;
  }

  *OutOutlined = OutlinedCount;
  return 0;
}

// ============================================================================
// Upgrade 1: Shared Multi-Function / Inter-Procedural VM Engine
// (`--vm-shared-engine`) + Upgrade 2B: Caller-Entangled `CtxKey` Boundaries
// ============================================================================

struct SharedEngineStats {
  uint64_t shared_engines = 0;
  uint64_t shared_engine_functions = 0;
  uint64_t vcall_sites = 0;
  uint64_t deleted_internal_vm_callees = 0;
};

static bool hasUnsupportedClusterParamAttr(const AttributeList &AL,
                                           unsigned NumParams) {
  auto Bad = [](AttributeSet AS) {
    return AS.hasAttribute(Attribute::ByVal) ||
           AS.hasAttribute(Attribute::StructRet) ||
           AS.hasAttribute(Attribute::InAlloca) ||
           AS.hasAttribute(Attribute::Preallocated) ||
           AS.hasAttribute(Attribute::SwiftSelf) ||
           AS.hasAttribute(Attribute::SwiftError) ||
           AS.hasAttribute(Attribute::SwiftAsync) ||
           AS.hasAttribute(Attribute::Nest);
  };
  if (Bad(AL.getRetAttrs()))
    return true;
  for (unsigned I = 0; I != NumParams; ++I)
    if (Bad(AL.getParamAttrs(I)))
      return true;
  return false;
}

static bool isSharedClusterMemberEligible(Function &F, bool AllowFP) {
  if (F.isDeclaration() || F.empty() || F.isVarArg() || F.hasPersonalityFn())
    return false;
  if (F.hasFnAttribute("lyra.vm") || F.hasFnAttribute("lyra.no_vm") ||
      F.hasFnAttribute("lyra.no_obfuscate") ||
      F.hasFnAttribute("lyra.runtime") ||
      F.hasFnAttribute("lyra.hot_loop_outline"))
    return false;
  if (unsafeFunction(F, AllowFP, /*AllowMsvcDemote=*/false))
    return false;
  if (!pred_empty(&F.getEntryBlock()) || !F.getEntryBlock().phis().empty())
    return false;
  if (F.arg_size() > 6)
    return false;
  if (hasUnsupportedClusterParamAttr(F.getAttributes(), F.arg_size()))
    return false;
  Type *RTy = F.getReturnType();
  if (!RTy->isVoidTy() && !safeType(RTy, AllowFP))
    return false;
  for (const Argument &A : F.args())
    if (!safeType(A.getType(), AllowFP))
      return false;
  // Require every block reachable with ordinary non-EH terminators.
  SmallPtrSet<BasicBlock *, 32> Reach;
  SmallVector<BasicBlock *, 32> Work{&F.getEntryBlock()};
  while (!Work.empty()) {
    BasicBlock *BB = Work.pop_back_val();
    if (!Reach.insert(BB).second)
      continue;
    Instruction *Term = BB->getTerminator();
    if (!Term || !isa<UncondBrInst, CondBrInst, SwitchInst, ReturnInst,
                      UnreachableInst>(Term))
      return false;
    for (BasicBlock *S : successors(BB))
      Work.push_back(S);
  }
  return Reach.size() == F.size();
}

static Value *emitWidenToI64(IRBuilder<> &B, Value *V, const Twine &Name) {
  Type *I64 = B.getInt64Ty();
  Type *Ty = V->getType();
  if (Ty == I64)
    return V;
  if (Ty->isIntegerTy())
    return B.CreateZExt(V, I64, Name);
  if (Ty->isFloatTy())
    return B.CreateZExt(B.CreateBitCast(V, B.getInt32Ty()), I64, Name);
  if (Ty->isDoubleTy())
    return B.CreateBitCast(V, I64, Name);
  llvm_unreachable("unexpected scalar type for widen to i64");
}

static Value *emitNarrowFromI64(IRBuilder<> &B, Value *V64, Type *DstTy,
                                const Twine &Name) {
  if (DstTy == B.getInt64Ty())
    return V64;
  if (DstTy->isIntegerTy())
    return B.CreateTrunc(V64, DstTy, Name);
  if (DstTy->isFloatTy())
    return B.CreateBitCast(B.CreateTrunc(V64, B.getInt32Ty()), DstTy, Name);
  if (DstTy->isDoubleTy())
    return B.CreateBitCast(V64, DstTy, Name);
  llvm_unreachable("unexpected scalar type for narrow from i64");
}

static Value *emitSharedScalarBarrier(IRBuilder<> &B, Value *V, bool CanBarrier,
                                      const Twine &Name) {
  if (!CanBarrier || !V->getType()->isIntegerTy())
    return V;
  Type *Ty = V->getType();
  FunctionType *AsmTy = FunctionType::get(Ty, {Ty}, false);
  InlineAsm *Asm = InlineAsm::get(AsmTy, "", "=r,0", /*hasSideEffects=*/false);
  CallInst *CI = B.CreateCall(Asm, {V}, Name);
  CI->setDoesNotAccessMemory();
  CI->setDoesNotThrow();
  CI->addFnAttr(Attribute::WillReturn);
  return CI;
}

static uint64_t modInv64Odd(uint64_t A) {
  uint64_t X = 1;
  for (int I = 0; I != 6; ++I)
    X *= 2u - A * X;
  return X;
}

static uint32_t modInv32Odd(uint32_t A) {
  uint32_t X = 1;
  for (int I = 0; I != 5; ++I)
    X *= 2u - A * X;
  return X;
}

static uint64_t modInvWidthOdd(uint64_t A, unsigned Width) {
  uint64_t Mask = Width >= 64 ? ~uint64_t{0} : ((uint64_t{1} << Width) - 1u);
  uint64_t Inv = modInv64Odd(A | 1u);
  return Inv & Mask;
}

// Builds ONE shared multi-function interpreter engine `@__lyra_vm_engine_*`
// merging a call-graph cluster of 2..=16 eligible functions into ONE
// interleaved bytecode table, ONE shared polymorphic handler pool, and ONE
// bounded virtual call stack (`VCall`/`VRet`) transferring scalar arguments
// and return values exclusively in 2-share `(A, B)` masked form with live
// invocation salt/path threading. Deletes purely internal VM callees cleanly
// and replaces externally reachable cluster entries with thin entry stubs.
extern "C" int32_t lyra_virtualize_shared_cluster(
    LLVMModuleRef ModuleRef, LLVMValueRef *CandFns, size_t CandCount,
    uint64_t Seed, uint32_t EnableSuperinstructions,
    uint32_t EnableHandlerDiversify, uint32_t EnableKeyedBytecode,
    uint32_t EnableHandlerNonlinear, uint32_t EnableOpaqueDispatch,
    uint32_t EnableThreadedDispatch, uint32_t EnableStackBytecode,
    uint32_t MaxClusterFns, VirtualizationStats *Stats,
    SharedEngineStats *SharedStats, LLVMValueRef *OutMergedFns,
    size_t *OutMergedCount) {
  if (!ModuleRef || !CandFns || !Stats || !SharedStats || !OutMergedFns ||
      !OutMergedCount)
    return -1;
  *Stats = VirtualizationStats{};
  *SharedStats = SharedEngineStats{};
  *OutMergedCount = 0;
  Module *M = unwrap(ModuleRef);
  LLVMContext &C = M->getContext();
  const bool AllowFP = EnableOpaqueDispatch != 0;
  const bool CanBarrier = supportedBarrierTarget(*M);
  const size_t Cap = std::min<size_t>(std::max<uint32_t>(MaxClusterFns, 2u), 16u);

  // 1. Collect eligible candidates and build induced call graph.
  SmallVector<Function *, 16> Pool;
  SmallPtrSet<Function *, 32> PoolSet;
  for (size_t I = 0; I != CandCount; ++I) {
    auto *F = dyn_cast_or_null<Function>(unwrap(CandFns[I]));
    if (!F || PoolSet.contains(F))
      continue;
    if (!isSharedClusterMemberEligible(*F, AllowFP))
      continue;
    Pool.push_back(F);
    PoolSet.insert(F);
  }
  if (Pool.size() < 2)
    return 0;

  // Map direct non-vararg, non-bundle call edges within Pool.
  DenseMap<Function *, SmallVector<Function *, 8>> CalleesOf;
  DenseMap<Function *, unsigned> EdgeDegree;
  for (Function *F : Pool) {
    for (BasicBlock &BB : *F) {
      for (Instruction &I : BB) {
        auto *CI = dyn_cast<CallInst>(&I);
        if (!CI || CI->hasOperandBundles() || CI->isMustTailCall())
          continue;
        Function *Callee = CI->getCalledFunction();
        if (Callee && PoolSet.contains(Callee)) {
          CalleesOf[F].push_back(Callee);
          ++EdgeDegree[F];
          ++EdgeDegree[Callee];
        }
      }
    }
  }

  // Prioritize functions connected by VM->VM call edges first, keeping the
  // selected cluster strictly DAG-acyclic and within engine IR budgets.
  SmallVector<Function *, 16> Ordered(Pool.begin(), Pool.end());
  std::stable_sort(Ordered.begin(), Ordered.end(),
                   [&](Function *A, Function *B) {
                     return EdgeDegree.lookup(A) > EdgeDegree.lookup(B);
                   });

  SmallVector<Function *, 16> Cluster;
  SmallPtrSet<Function *, 16> ClusterSet;
  uint64_t EstInsns = 40;
  size_t EstBlocks = 4;

  auto WouldCreateCycle = [&](Function *Cand) -> bool {
    // Self-call is a cycle.
    for (Function *Cal : CalleesOf.lookup(Cand))
      if (Cal == Cand)
        return true;
    // Check if Cand can reach itself through existing Cluster members.
    SmallPtrSet<Function *, 16> Vis;
    SmallVector<Function *, 16> Stk;
    for (Function *Cal : CalleesOf.lookup(Cand))
      if (ClusterSet.contains(Cal))
        Stk.push_back(Cal);
    while (!Stk.empty()) {
      Function *Cur = Stk.pop_back_val();
      if (!Vis.insert(Cur).second)
        continue;
      for (Function *Next : CalleesOf.lookup(Cur)) {
        if (Next == Cand)
          return true;
        if (ClusterSet.contains(Next))
          Stk.push_back(Next);
      }
    }
    return false;
  };

  for (Function *F : Ordered) {
    if (Cluster.size() >= Cap)
      break;
    uint64_t FI = F->getInstructionCount();
    size_t FB = F->size();
    // Conservative reserve for VCall/VRet glue + entry dispatch.
    if (EstInsns + FI + 48 > 1400 || EstBlocks + FB + 6 > 180)
      continue;
    if (WouldCreateCycle(F))
      continue;
    Cluster.push_back(F);
    ClusterSet.insert(F);
    EstInsns += FI + 48;
    EstBlocks += FB + 6;
  }
  if (Cluster.size() < 2)
    return 0;

  // Classify purely internal VM callees (all callers strictly inside Cluster,
  // local linkage, not address-taken) vs externally reachable entries.
  SmallVector<bool, 16> IsInternalCallee(Cluster.size(), false);
  bool AnyExternalEntry = false;
  for (size_t I = 0; I != Cluster.size(); ++I) {
    Function *F = Cluster[I];
    bool AllUsesInCluster = F->hasLocalLinkage() && !F->hasAddressTaken() &&
                            !F->use_empty();
    if (AllUsesInCluster) {
      for (const Use &U : F->uses()) {
        auto *CI = dyn_cast<CallInst>(U.getUser());
        if (!CI || CI->getCalledOperand() != F || CI->hasOperandBundles() ||
            CI->isMustTailCall() || !ClusterSet.contains(CI->getFunction())) {
          AllUsesInCluster = false;
          break;
        }
      }
    }
    IsInternalCallee[I] = AllUsesInCluster;
    if (!AllUsesInCluster)
      AnyExternalEntry = true;
  }
  if (!AnyExternalEntry) {
    for (size_t I = 0; I != Cluster.size(); ++I)
      IsInternalCallee[I] = false;
  }

  // Verify total VCall sites stay within switch budget (<= 48).
  struct VCallSiteInfo {
    size_t CallerIdx;
    size_t CalleeIdx;
    uint32_t SiteId; // 1-based
    CallInst *ClonedCall = nullptr;
    BasicBlock *ContBB = nullptr;
  };
  size_t PlannedVCalls = 0;
  for (Function *F : Cluster) {
    for (BasicBlock &BB : *F) {
      for (Instruction &I : BB) {
        if (auto *CI = dyn_cast<CallInst>(&I)) {
          Function *Cal = CI->getCalledFunction();
          if (Cal && ClusterSet.contains(Cal) && !CI->hasOperandBundles() &&
              !CI->isMustTailCall())
            ++PlannedVCalls;
        }
      }
    }
  }
  const size_t MaxPlannedVCalls = EnableOpaqueDispatch ? 48u : 16u;
  if (PlannedVCalls > MaxPlannedVCalls)
    return 0;

  // 2. Synthesize ONE shared engine function `@__lyra_vm_engine_<hex>`.
  uint64_t Rng = Seed ^ UINT64_C(0x534841524544564d);
  auto NextRng = [&]() -> uint64_t { return nextRandom(Rng); };
  Type *I32 = Type::getInt32Ty(C);
  Type *I64 = Type::getInt64Ty(C);
  Type *PtrTy = PointerType::get(C, 0);
  Type *VoidTy = Type::getVoidTy(C);
  ArrayType *IoFrameTy = ArrayType::get(I64, 20);

  uint32_t EngineHex = static_cast<uint32_t>(NextRng());
  std::string EngineName = "__rt_disp_" + utohexstr(EngineHex, true);
  // Returning an `i64` integrity tag lets `buildCandidate` route all invalid
  // dispatch/XOM checks through `SharedRetFoldBB` with ZERO `@llvm.trap()`,
  // and lets stubs silently fold any tamper delta into scalar returns.
  const bool UseSharedMemberKeys = EnableKeyedBytecode != 0;
  SmallVector<uint32_t, 16> MemberBcKeys;
  if (UseSharedMemberKeys) {
    MemberBcKeys.reserve(Cluster.size());
    for (size_t I = 0; I != Cluster.size(); ++I)
      MemberBcKeys.push_back(static_cast<uint32_t>(NextRng() | 1u));
  }
  Function *BcKeyMarker = nullptr;
  if (UseSharedMemberKeys) {
    BcKeyMarker = Function::Create(
        FunctionType::get(VoidTy, {I32, I32}, false),
        GlobalValue::PrivateLinkage, "__lyra_vm_bckey_op", M);
  }
  SmallVector<Type *, 4> EngParamTys = {I32, I64, PtrTy};
  if (UseSharedMemberKeys)
    EngParamTys.push_back(I32);
  FunctionType *EngineFT = FunctionType::get(I64, EngParamTys, false);
  Function *Engine = Function::Create(EngineFT, GlobalValue::InternalLinkage, 0,
                                      EngineName, M);
  Engine->setCallingConv(CallingConv::Fast);
  Engine->addFnAttr(Attribute::NoInline);
  Engine->addFnAttr("lyra.vm.shared_engine_pre");
  // Mark pointer parameter noalias + noundef; scalar args noundef.
  Engine->addParamAttr(0, Attribute::NoUndef);
  Engine->addParamAttr(1, Attribute::NoUndef);
  Engine->addParamAttr(2, Attribute::NoUndef);
  if (UseSharedMemberKeys)
    Engine->addParamAttr(3, Attribute::NoUndef);

  Argument *TokArg = Engine->getArg(0);
  Argument *SaltArg = Engine->getArg(1);
  Argument *IoArg = Engine->getArg(2);

  // Entry token odd-affine/XOR encoding parameters (non-sequential tokens).
  uint32_t TokMul = static_cast<uint32_t>(NextRng()) | 1u;
  uint32_t TokMulInv = modInv32Odd(TokMul);
  uint32_t TokXor = static_cast<uint32_t>(NextRng()) | 1u;
  uint32_t TokAdd = static_cast<uint32_t>(NextRng());
  auto EncodeTok = [&](uint32_t Idx) -> uint32_t {
    return ((Idx + TokAdd) * TokMul) ^ TokXor;
  };
  const uint64_t InitLiveSaltXor = NextRng() | 1u;
  const uint64_t StepMulConst = NextRng() | 1u;
  const uint64_t OutMaskMul = NextRng() | 1u;
  const uint64_t OutMaskSalt = NextRng() | 1u;
  const uint64_t OutTagMul = NextRng() | 1u;
  const uint64_t OutTagSalt = NextRng() | 1u;

  SmallVector<uint64_t, 6> StubArgMul(6), StubArgSalt(6);
  for (unsigned P = 0; P != 6; ++P) {
    StubArgMul[P] = NextRng() | 1u;
    StubArgSalt[P] = NextRng() | 1u;
  }

  // Create engine entry, invalid exit, and shared VRet dispatcher blocks.
  BasicBlock *EngEntry = BasicBlock::Create(C, "veng.entry", Engine);
  BasicBlock *EngInvalid = BasicBlock::Create(C, "veng.invalid", Engine);
  BasicBlock *EngVRetDisp = BasicBlock::Create(C, "veng.vret", Engine);
  BasicBlock *EngTopExit = BasicBlock::Create(C, "veng.exit", Engine);

  IRBuilder<> EB(EngEntry);
  constexpr uint32_t kMaxDepth = 16;
  AllocaInst *VsDepth = EB.CreateAlloca(I32, nullptr, "vs.depth");
  VsDepth->setAlignment(Align(4));
  AllocaInst *VsRetSite =
      EB.CreateAlloca(ArrayType::get(I32, kMaxDepth), nullptr, "vs.rsite");
  VsRetSite->setAlignment(Align(4));
  AllocaInst *VsPath =
      EB.CreateAlloca(ArrayType::get(I64, kMaxDepth), nullptr, "vs.path");
  VsPath->setAlignment(Align(8));
  AllocaInst *VsLiveSalt = EB.CreateAlloca(I64, nullptr, "vs.salt");
  VsLiveSalt->setAlignment(Align(8));
  ArrayType *ArgRowTy = ArrayType::get(I64, 6);
  ArrayType *PtrRowTy = ArrayType::get(PtrTy, 6);
  AllocaInst *VsArgA = EB.CreateAlloca(ArrayType::get(ArgRowTy, kMaxDepth),
                                       nullptr, "vs.arga");
  VsArgA->setAlignment(Align(8));
  AllocaInst *VsArgB = EB.CreateAlloca(ArrayType::get(ArgRowTy, kMaxDepth),
                                       nullptr, "vs.argb");
  VsArgB->setAlignment(Align(8));
  AllocaInst *VsArgP = EB.CreateAlloca(ArrayType::get(PtrRowTy, kMaxDepth),
                                       nullptr, "vs.argp");
  VsArgP->setAlignment(Align(8));
  AllocaInst *VsRetA = EB.CreateAlloca(I64, nullptr, "vs.reta");
  VsRetA->setAlignment(Align(8));
  AllocaInst *VsRetB = EB.CreateAlloca(I64, nullptr, "vs.retb");
  VsRetB->setAlignment(Align(8));
  AllocaInst *VsRetP = EB.CreateAlloca(PtrTy, nullptr, "vs.retp");
  VsRetP->setAlignment(Align(8));

  // Initialize depth=0, ret_site[0]=0, live_salt = ctx_salt ^ InitLiveSaltXor,
  // and return slots cleanly so no slot is ever uninitialized.
  EB.CreateStore(EB.getInt32(0), VsDepth);
  EB.CreateStore(EB.getInt32(0),
                 EB.CreateInBoundsGEP(VsRetSite->getAllocatedType(), VsRetSite,
                                      {EB.getInt32(0), EB.getInt32(0)}));
  EB.CreateStore(EB.CreateXor(SaltArg, ConstantInt::get(I64, InitLiveSaltXor)),
                 VsLiveSalt);
  EB.CreateStore(ConstantInt::get(I64, 0), VsRetA);
  EB.CreateStore(ConstantInt::get(I64, 0), VsRetB);
  EB.CreateStore(ConstantPointerNull::get(cast<PointerType>(PtrTy)), VsRetP);

  // Build silent invalid exit (corrupts io_frame return shares without trap).
  {
    IRBuilder<> IB(EngInvalid);
    Value *LS = IB.CreateLoad(I64, VsLiveSalt, "vi.ls");
    Value *CorA = IB.CreateXor(LS, ConstantInt::get(I64, NextRng() | 1u));
    Value *CorB = IB.CreateMul(SaltArg, ConstantInt::get(I64, NextRng() | 1u));
    IB.CreateStore(CorA, IB.CreateInBoundsGEP(IoFrameTy, IoArg,
                                              {IB.getInt32(0), IB.getInt32(18)}));
    IB.CreateStore(CorB, IB.CreateInBoundsGEP(IoFrameTy, IoArg,
                                              {IB.getInt32(0), IB.getInt32(19)}));
    IB.CreateRet(IB.CreateXor(CorA, CorB, "vi.tag"));
  }

  // Top-level return exit: re-masks `(VsRetA, VsRetB)` against `SaltArg` so
  // return values stay in 2-share `(A, B)` masked form across the engine exit.
  {
    IRBuilder<> XB(EngTopExit);
    Value *RA = XB.CreateLoad(I64, VsRetA, "vx.ra");
    Value *RB = XB.CreateLoad(I64, VsRetB, "vx.rb");
    Value *RP = XB.CreateLoad(PtrTy, VsRetP, "vx.rp");
    Value *OutM = XB.CreateXor(
        XB.CreateMul(SaltArg, ConstantInt::get(I64, OutMaskMul)),
        ConstantInt::get(I64, OutMaskSalt), "vx.om");
    Value *RA2 = XB.CreateXor(RA, OutM, "vx.ra2");
    Value *RB2 = XB.CreateXor(RB, OutM, "vx.rb2");
    // Store pointer return at slot 17 (native ptr) and masked scalar at 18/19.
    XB.CreateStore(RP, XB.CreateInBoundsGEP(IoFrameTy, IoArg,
                                            {XB.getInt32(0), XB.getInt32(17)}));
    XB.CreateStore(RA2, XB.CreateInBoundsGEP(IoFrameTy, IoArg,
                                             {XB.getInt32(0), XB.getInt32(18)}));
    XB.CreateStore(RB2, XB.CreateInBoundsGEP(IoFrameTy, IoArg,
                                             {XB.getInt32(0), XB.getInt32(19)}));
    Value *OutTag = XB.CreateXor(
        XB.CreateMul(SaltArg, ConstantInt::get(I64, OutTagMul)),
        ConstantInt::get(I64, OutTagSalt), "vx.tag");
    XB.CreateRet(OutTag);
  }

  // Decode `%entry_tok` and dispatch to each external entry's unpack block.
  Value *TokDec = EB.CreateSub(
      EB.CreateMul(EB.CreateXor(TokArg, EB.getInt32(TokXor)),
                   EB.getInt32(TokMulInv)),
      EB.getInt32(TokAdd), "veng.idx");
  SwitchInst *EntrySw = EB.CreateSwitch(TokDec, EngInvalid, Cluster.size());

  SmallVector<BasicBlock *, 16> FnEntryBBs(Cluster.size(), nullptr);
  SmallVector<BasicBlock *, 16> StubUnpackBBs(Cluster.size(), nullptr);
  DenseMap<Function *, size_t> ClusterIndex;
  for (size_t I = 0; I != Cluster.size(); ++I) {
    ClusterIndex[Cluster[I]] = I;
    FnEntryBBs[I] =
        BasicBlock::Create(C, "vfn.enter." + std::to_string(I), Engine);
    if (!IsInternalCallee[I]) {
      StubUnpackBBs[I] =
          BasicBlock::Create(C, "vfn.stub." + std::to_string(I), Engine);
      EntrySw->addCase(EB.getInt32(static_cast<uint32_t>(I)), StubUnpackBBs[I]);
      IRBuilder<> UB(StubUnpackBBs[I]);
      Function *F = Cluster[I];
      for (unsigned P = 0; P != F->arg_size(); ++P) {
        Type *PTy = F->getArg(P)->getType();
        if (PTy->isPointerTy()) {
          Value *Pv = UB.CreateLoad(
              PtrTy, UB.CreateInBoundsGEP(IoFrameTy, IoArg,
                                          {UB.getInt32(0), UB.getInt32(12 + P)}));
          UB.CreateStore(
              Pv, UB.CreateInBoundsGEP(VsArgP->getAllocatedType(), VsArgP,
                                       {UB.getInt32(0), UB.getInt32(0),
                                        UB.getInt32(P)}));
        } else {
          Value *Av = UB.CreateLoad(
              I64, UB.CreateInBoundsGEP(IoFrameTy, IoArg,
                                        {UB.getInt32(0), UB.getInt32(P)}));
          Value *Bv = UB.CreateLoad(
              I64, UB.CreateInBoundsGEP(IoFrameTy, IoArg,
                                        {UB.getInt32(0), UB.getInt32(6 + P)}));
          UB.CreateStore(
              Av, UB.CreateInBoundsGEP(VsArgA->getAllocatedType(), VsArgA,
                                       {UB.getInt32(0), UB.getInt32(0),
                                        UB.getInt32(P)}));
          UB.CreateStore(
              Bv, UB.CreateInBoundsGEP(VsArgB->getAllocatedType(), VsArgB,
                                       {UB.getInt32(0), UB.getInt32(0),
                                        UB.getInt32(P)}));
        }
      }
      if (BcKeyMarker)
        UB.CreateCall(BcKeyMarker, {UB.getInt32(0), UB.getInt32(0)});
      UB.CreateBr(FnEntryBBs[I]);
    }
  }

  // Clone each cluster member into `Engine`, hoisting entry allocas and
  // collecting cloned VCall sites and ReturnInsts.
  SmallVector<VCallSiteInfo, 32> VCalls;
  struct ClonedRetInfo {
    size_t MemberIdx;
    ReturnInst *Ret;
  };
  SmallVector<ClonedRetInfo, 32> ClonedRets;
  SmallVector<AllocaInst *, 16> HoistedAllocas;
  SmallVector<SmallVector<BasicBlock *, 16>, 16> MemberBlocks(Cluster.size());
  SmallVector<bool, 16> MemberHasVCall(Cluster.size(), false);
  SmallPtrSet<Instruction *, 32> VCallInstSet;

  for (size_t I = 0; I != Cluster.size(); ++I) {
    Function *F = Cluster[I];
    MemberBlocks[I].push_back(FnEntryBBs[I]);
    IRBuilder<> FB(FnEntryBBs[I]);
    Value *CurD = FB.CreateLoad(I32, VsDepth, "vf.d");
    ValueToValueMapTy VMap;
    for (unsigned P = 0; P != F->arg_size(); ++P) {
      Argument *Arg = F->getArg(P);
      Type *PTy = Arg->getType();
      Value *Loaded = nullptr;
      if (PTy->isPointerTy()) {
        Loaded = FB.CreateLoad(
            PtrTy,
            FB.CreateInBoundsGEP(VsArgP->getAllocatedType(), VsArgP,
                                 {FB.getInt32(0), CurD, FB.getInt32(P)}),
            "vf.ap");
      } else {
        Value *Av = FB.CreateLoad(
            I64,
            FB.CreateInBoundsGEP(VsArgA->getAllocatedType(), VsArgA,
                                 {FB.getInt32(0), CurD, FB.getInt32(P)}),
            "vf.aa");
        Value *Bv = FB.CreateLoad(
            I64,
            FB.CreateInBoundsGEP(VsArgB->getAllocatedType(), VsArgB,
                                 {FB.getInt32(0), CurD, FB.getInt32(P)}),
            "vf.ab");
        // Recombined strictly inside VM bytecode (2-share masked XOR handler).
        Value *Val64 = FB.CreateXor(Av, Bv, "vf.av");
        Loaded = emitNarrowFromI64(FB, Val64, PTy, "vf.arg");
      }
      VMap[Arg] = Loaded;
    }

    // Clone basic blocks of F into Engine.
    SmallVector<BasicBlock *, 16> NewBBs;
    for (BasicBlock &OrigBB : *F) {
      BasicBlock *NBB = BasicBlock::Create(
          C, "vfn." + std::to_string(I) + "." + OrigBB.getName(), Engine);
      VMap[&OrigBB] = NBB;
      NewBBs.push_back(NBB);
      MemberBlocks[I].push_back(NBB);
    }
    FB.CreateBr(cast<BasicBlock>(VMap[&F->getEntryBlock()]));

    for (BasicBlock &OrigBB : *F) {
      BasicBlock *NBB = cast<BasicBlock>(VMap[&OrigBB]);
      for (Instruction &Inst : OrigBB) {
        Instruction *Cloned = Inst.clone();
        Cloned->setDebugLoc(DebugLoc());
        Cloned->dropDbgRecords();
        if (auto *AI = dyn_cast<AllocaInst>(Cloned)) {
          // Hoist static entry allocas into Engine entry block.
          AI->insertBefore(EngEntry->getTerminator()->getIterator());
          HoistedAllocas.push_back(AI);
        } else {
          Cloned->insertInto(NBB, NBB->end());
        }
        VMap[&Inst] = Cloned;
      }
    }
    for (BasicBlock *NBB : NewBBs) {
      for (Instruction &Inst : *NBB)
        RemapInstruction(&Inst, VMap,
                         RF_NoModuleLevelChanges | RF_IgnoreMissingLocals);
    }
    for (AllocaInst *AI : HoistedAllocas)
      RemapInstruction(AI, VMap,
                       RF_NoModuleLevelChanges | RF_IgnoreMissingLocals);

    // Collect direct VM->VM CallInsts and ReturnInsts in this cloned member.
    for (BasicBlock *NBB : NewBBs) {
      for (Instruction &Inst : *NBB) {
        if (auto *CI = dyn_cast<CallInst>(&Inst)) {
          Function *Cal = CI->getCalledFunction();
          if (Cal && ClusterSet.contains(Cal) && !CI->hasOperandBundles() &&
              !CI->isMustTailCall()) {
            VCallSiteInfo Info;
            Info.CallerIdx = I;
            Info.CalleeIdx = ClusterIndex[Cal];
            Info.SiteId = static_cast<uint32_t>(VCalls.size() + 1);
            Info.ClonedCall = CI;
            VCalls.push_back(Info);
            MemberHasVCall[I] = true;
            VCallInstSet.insert(CI);
          }
        } else if (auto *RI = dyn_cast<ReturnInst>(&Inst)) {
          ClonedRets.push_back({I, RI});
        }
      }
    }
  }

  // Preserve strict SSA dominance across VCall splits: because `VRet` resumes
  // `ContBB` from the shared `EngVRetDisp` dispatcher rather than directly from
  // `CallBB`, demote PHIs and any value used across blocks or past a VCall in
  // members containing VCalls into per-invocation entry allocas in `EngEntry`.
  // Since `Cluster` is strictly DAG-acyclic, each member has at most one active
  // frame per `Engine` invocation, and concurrent/recursive external calls get
  // separate native `Engine` stack frames.
  for (size_t I = 0; I != Cluster.size(); ++I) {
    if (!MemberHasVCall[I])
      continue;
    SmallVector<PHINode *, 16> PhisToDemote;
    for (BasicBlock *BB : MemberBlocks[I])
      for (PHINode &PN : BB->phis())
        PhisToDemote.push_back(&PN);
    for (PHINode *PN : PhisToDemote)
      DemotePHIToStack(PN, EngEntry->getTerminator()->getIterator());

    SmallVector<Instruction *, 64> InstsToDemote;
    for (BasicBlock *BB : MemberBlocks[I]) {
      // Assign monotonically increasing positions within BB so we can detect
      // uses occurring after any VCall in the same block.
      DenseMap<const Instruction *, unsigned> Pos;
      SmallVector<unsigned, 4> VCallPos;
      unsigned PIdx = 0;
      for (Instruction &Inst : *BB) {
        Pos[&Inst] = PIdx;
        if (VCallInstSet.contains(&Inst))
          VCallPos.push_back(PIdx);
        ++PIdx;
      }
      for (Instruction &Inst : *BB) {
        if (Inst.getType()->isVoidTy() || isa<AllocaInst, PHINode>(Inst))
          continue;
        unsigned DefP = Pos[&Inst];
        bool NeedsSpill = false;
        for (const User *U : Inst.users()) {
          const auto *UI = dyn_cast<Instruction>(U);
          if (!UI || UI->getParent() != BB) {
            NeedsSpill = true;
            break;
          }
          unsigned UseP = Pos.lookup(UI);
          for (unsigned VP : VCallPos) {
            // Spill if a VCall falls strictly between DefP and UseP (or if
            // Def is itself a VCall and another VCall intervenes before UseP).
            if (DefP < VP && VP < UseP) {
              NeedsSpill = true;
              break;
            }
          }
          if (NeedsSpill)
            break;
        }
        if (NeedsSpill)
          InstsToDemote.push_back(&Inst);
      }
    }
    for (Instruction *Inst : InstsToDemote)
      DemoteRegToStack(*Inst, /*VolatileLoads=*/false,
                       EngEntry->getTerminator()->getIterator());
  }

  // 3. Rewrite every cloned VM->VM CallInst into a masked VCall transition
  //    (zero native `call` instructions, live salt/path threading!).
  for (VCallSiteInfo &VC : VCalls) {
    CallInst *CI = VC.ClonedCall;
    BasicBlock *CallBB = CI->getParent();
    BasicBlock *ContBB = CallBB->splitBasicBlock(
        CI->getIterator(), "vcall.cont." + std::to_string(VC.SiteId));
    VC.ContBB = ContBB;
    // Remove auto-created unconditional branch at end of CallBB.
    CallBB->getTerminator()->eraseFromParent();

    IRBuilder<> CB(CallBB);
    Value *CurD = CB.CreateLoad(I32, VsDepth, "vc.d");
    Value *LiveSalt = CB.CreateLoad(I64, VsLiveSalt, "vc.ls");
    Value *DepthOk = CB.CreateICmpULT(CurD, CB.getInt32(kMaxDepth - 1), "vc.dok");
    BasicBlock *PushBB = BasicBlock::Create(
        C, "vcall.push." + std::to_string(VC.SiteId), Engine);
    MemberBlocks[VC.CallerIdx].push_back(PushBB);
    MemberBlocks[VC.CallerIdx].push_back(ContBB);
    BasicBlock *OvfDest = EngInvalid;
    if (BcKeyMarker) {
      BasicBlock *OvfBB = BasicBlock::Create(
          C, "vcall.ovf." + std::to_string(VC.SiteId), Engine);
      MemberBlocks[VC.CallerIdx].push_back(OvfBB);
      IRBuilder<> OB(OvfBB);
      OB.CreateCall(BcKeyMarker, {OB.getInt32(1), OB.getInt32(0)});
      OB.CreateBr(EngInvalid);
      OvfDest = OvfBB;
    }
    CB.CreateCondBr(DepthOk, PushBB, OvfDest);

    IRBuilder<> PB(PushBB);
    uint64_t SitePathKey = NextRng() | 1u;
    Value *NextD = PB.CreateAdd(CurD, PB.getInt32(1), "vc.nd");
    PB.CreateStore(
        PB.getInt32(VC.SiteId),
        PB.CreateInBoundsGEP(VsRetSite->getAllocatedType(), VsRetSite,
                             {PB.getInt32(0), CurD}));
    PB.CreateStore(
        PB.CreateXor(LiveSalt, ConstantInt::get(I64, SitePathKey)),
        PB.CreateInBoundsGEP(VsPath->getAllocatedType(), VsPath,
                             {PB.getInt32(0), CurD}));
    PB.CreateStore(NextD, VsDepth);

    for (unsigned A = 0; A != CI->arg_size(); ++A) {
      Value *ArgV = CI->getArgOperand(A);
      if (ArgV->getType()->isPointerTy()) {
        PB.CreateStore(
            ArgV, PB.CreateInBoundsGEP(VsArgP->getAllocatedType(), VsArgP,
                                       {PB.getInt32(0), NextD, PB.getInt32(A)}));
      } else {
        Value *V64 = emitWidenToI64(PB, ArgV, "vc.w");
        uint64_t AMul = NextRng() | 1u;
        uint64_t ASalt = NextRng() | 1u;
        Value *Mask = PB.CreateXor(
            PB.CreateMul(LiveSalt, ConstantInt::get(I64, AMul)),
            ConstantInt::get(I64, ASalt), "vc.m");
        Value *ShareA = PB.CreateXor(V64, Mask, "vc.sa");
        PB.CreateStore(
            ShareA, PB.CreateInBoundsGEP(VsArgA->getAllocatedType(), VsArgA,
                                         {PB.getInt32(0), NextD, PB.getInt32(A)}));
        PB.CreateStore(
            Mask, PB.CreateInBoundsGEP(VsArgB->getAllocatedType(), VsArgB,
                                       {PB.getInt32(0), NextD, PB.getInt32(A)}));
      }
    }
    // Thread live invocation salt/path across VCall.
    Value *MulSalt = PB.CreateMul(LiveSalt, ConstantInt::get(I64, StepMulConst));
    Value *RolSalt = PB.CreateXor(
        MulSalt, PB.CreateLShr(MulSalt, ConstantInt::get(I64, 19)));
    PB.CreateStore(PB.CreateXor(RolSalt, ConstantInt::get(I64, SitePathKey)),
                   VsLiveSalt);
    if (BcKeyMarker) {
      uint32_t KeyDelta =
          MemberBcKeys[VC.CallerIdx] ^ MemberBcKeys[VC.CalleeIdx];
      PB.CreateCall(BcKeyMarker, {PB.getInt32(2), PB.getInt32(KeyDelta)});
    }
    PB.CreateBr(FnEntryBBs[VC.CalleeIdx]);

    // In ContBB, unpack masked 2-share return directly inside VM bytecode.
    IRBuilder<> RB(ContBB, CI->getIterator());
    if (!CI->getType()->isVoidTy()) {
      Value *RetVal = nullptr;
      if (CI->getType()->isPointerTy()) {
        RetVal = RB.CreateLoad(PtrTy, VsRetP, "vc.rp");
      } else {
        Value *RA = RB.CreateLoad(I64, VsRetA, "vc.ra");
        Value *RBv = RB.CreateLoad(I64, VsRetB, "vc.rb");
        RetVal = emitNarrowFromI64(RB, RB.CreateXor(RA, RBv, "vc.rv"),
                                   CI->getType(), "vc.ret");
      }
      CI->replaceAllUsesWith(RetVal);
    }
    CI->eraseFromParent();
  }

  // 4. Rewrite every cloned ReturnInst into a masked VRet -> EngVRetDisp.
  for (const ClonedRetInfo &CR : ClonedRets) {
    ReturnInst *RI = CR.Ret;
    IRBuilder<> RB(RI);
    Value *LiveSalt = RB.CreateLoad(I64, VsLiveSalt, "vr.ls");
    if (Value *RV = RI->getReturnValue()) {
      if (RV->getType()->isPointerTy()) {
        RB.CreateStore(RV, VsRetP);
      } else {
        Value *V64 = emitWidenToI64(RB, RV, "vr.w");
        uint64_t RMul = NextRng() | 1u;
        uint64_t RSalt = NextRng() | 1u;
        Value *Mask = RB.CreateXor(
            RB.CreateMul(LiveSalt, ConstantInt::get(I64, RMul)),
            ConstantInt::get(I64, RSalt), "vr.m");
        RB.CreateStore(RB.CreateXor(V64, Mask, "vr.sa"), VsRetA);
        RB.CreateStore(Mask, VsRetB);
      }
    }
    if (BcKeyMarker)
      RB.CreateCall(BcKeyMarker, {RB.getInt32(1), RB.getInt32(0)});
    RB.CreateBr(EngVRetDisp);
    RI->eraseFromParent();
  }

  // Build shared VRet dispatcher: depth == 0 -> EngTopExit, else pop frame,
  // entangle caller's live_salt with callee's path, and resume ContBB[ret_site].
  {
    IRBuilder<> VB(EngVRetDisp);
    Value *CurD = VB.CreateLoad(I32, VsDepth, "vret.d");
    Value *IsTop = VB.CreateICmpEQ(CurD, VB.getInt32(0), "vret.top");
    BasicBlock *PopBB = BasicBlock::Create(C, "veng.vret.pop", Engine);
    VB.CreateCondBr(IsTop, EngTopExit, PopBB);

    IRBuilder<> PB(PopBB);
    Value *PrevD = PB.CreateSub(CurD, PB.getInt32(1), "vret.pd");
    PB.CreateStore(PrevD, VsDepth);
    Value *SiteId = PB.CreateLoad(
        I32, PB.CreateInBoundsGEP(VsRetSite->getAllocatedType(), VsRetSite,
                                  {PB.getInt32(0), PrevD}),
        "vret.sid");
    Value *SavedPath = PB.CreateLoad(
        I64, PB.CreateInBoundsGEP(VsPath->getAllocatedType(), VsPath,
                                  {PB.getInt32(0), PrevD}),
        "vret.sp");
    Value *CurSalt = PB.CreateLoad(I64, VsLiveSalt, "vret.ls");
    uint64_t RetMixKey = NextRng() | 1u;
    PB.CreateStore(
        PB.CreateXor(PB.CreateXor(SavedPath, CurSalt),
                     ConstantInt::get(I64, RetMixKey)),
        VsLiveSalt);
    SwitchInst *RetSw = PB.CreateSwitch(SiteId, EngInvalid, VCalls.size());
    for (const VCallSiteInfo &VC : VCalls) {
      if (BcKeyMarker) {
        BasicBlock *PopKeyBB = BasicBlock::Create(
            C, "vret.keypop." + std::to_string(VC.SiteId), Engine);
        IRBuilder<> KB(PopKeyBB);
        KB.CreateCall(BcKeyMarker, {KB.getInt32(3), KB.getInt32(0)});
        KB.CreateBr(VC.ContBB);
        RetSw->addCase(PB.getInt32(VC.SiteId), PopKeyBB);
      } else {
        RetSw->addCase(PB.getInt32(VC.SiteId), VC.ContBB);
      }
    }
  }
  if (UseSharedMemberKeys) {
    for (size_t I = 0; I != Cluster.size(); ++I) {
      MDNode *MemberMD = MDNode::get(
          C, {ConstantAsMetadata::get(
                 ConstantInt::get(I32, static_cast<uint32_t>(I)))});
      for (BasicBlock *MBB : MemberBlocks[I])
        if (Instruction *Term = MBB->getTerminator())
          Term->setMetadata("lyra.vm.member", MemberMD);
    }
  }

  if (verifyFunction(*Engine, &errs())) {
    Engine->removeDeadConstantUsers();
    Engine->eraseFromParent();
    return 0;
  }

  // 5. Virtualize the unified `@__lyra_vm_engine_*` through the full hardened
  //    VM pipeline (ONE interleaved bytecode table, ONE shared handler pool!).
  //    Because `Engine` has zero users until step 6 rewrites the stubs, propagate
  //    interprocedural hot-loop / recursive-cycle status from `Cluster` members
  //    onto `Engine` so shared handlers never invoke RSA-512 point functions on
  //    hot inner-loop calls.
  bool ClusterHotForPointFunc = false;
  {
    SmallPtrSet<const Function *, 32> PfHotCallees;
    lyra::collectPointFunctionHotCallees(*M, PfHotCallees);
    for (Function *Member : Cluster) {
      if (Member->hasFnAttribute("lyra.pf.hot_callee") ||
          Member->hasFnAttribute("lyra.hot_loop_callee") ||
          PfHotCallees.contains(Member)) {
        ClusterHotForPointFunc = true;
        break;
      }
      for (const User *U : Member->users()) {
        const auto *CB = dyn_cast<CallBase>(U);
        if (!CB || CB->getCalledOperand()->stripPointerCasts() != Member)
          continue;
        auto *Caller = const_cast<Function *>(CB->getFunction());
        if (!Caller || Caller->isDeclaration())
          continue;
        DominatorTree DT(*Caller);
        LoopInfo LI(DT);
        if (LI.getLoopFor(CB->getParent()) != nullptr) {
          ClusterHotForPointFunc = true;
          break;
        }
      }
      if (ClusterHotForPointFunc)
        break;
    }
  }
  if (ClusterHotForPointFunc)
    Engine->addFnAttr("lyra.pf.hot_callee");

  VirtualizationStats EngStats{};
  int32_t VmRc = lyra_virtualize_function_impl(
      wrap(Engine), Seed ^ UINT64_C(0x454e47494e45564d), EnableSuperinstructions,
      EnableHandlerDiversify, EnableKeyedBytecode, EnableHandlerNonlinear,
      EnableOpaqueDispatch, EnableThreadedDispatch, /*EnableInlineCallees=*/1,
      EnableStackBytecode, /*MaxFunctions=*/16, MemberBcKeys, &EngStats);
  Engine->removeFnAttr("lyra.pf.hot_callee");
  if (BcKeyMarker) {
    BcKeyMarker->removeDeadConstantUsers();
    BcKeyMarker->eraseFromParent();
  }
  if (VmRc != 1) {
    Engine->removeDeadConstantUsers();
    Engine->eraseFromParent();
    return 0;
  }
  Engine->removeFnAttr("lyra.vm.shared_engine_pre");
  Engine->addFnAttr("lyra.vm.shared_engine");
  Engine->addFnAttr("lyra.vm.shared_members", std::to_string(Cluster.size()));

  // 6. Commit atomically in two passes: FIRST drop all references and erase
  //    old basic blocks across every cluster member so internal VM callees
  //    have zero remaining live uses before erasing them (preventing Use-list
  //    UAF when callers appear later in `Cluster`), THEN erase internal callees
  //    and emit thin masked entry stubs for externally reachable entries.
  for (Function *F : Cluster) {
    for (BasicBlock &BB : *F)
      BB.dropAllReferences();
    while (!F->empty())
      F->begin()->eraseFromParent();
  }
  // Emit a single non-tail return-address barrier trampoline (`__rt_hop_*`) so
  // every thin entry stub enters `Engine` from ONE identical return address
  // (`[rsp]` at `Engine` entry no longer separates individual source rules).
  const uint32_t HopTokXor = static_cast<uint32_t>(NextRng() | 1u);
  const uint32_t HopKeyXor = static_cast<uint32_t>(NextRng() | 1u);
  const uint64_t HopTagXor = NextRng() | UINT64_C(1);
  char HopNameBuf[48];
  std::snprintf(HopNameBuf, sizeof(HopNameBuf), "__rt_hop_%08x",
                static_cast<uint32_t>(NextRng()));
  Function *HopGate = Function::Create(
      Engine->getFunctionType(), GlobalValue::InternalLinkage, HopNameBuf, M);
  HopGate->setCallingConv(CallingConv::Fast);
  HopGate->addFnAttr(Attribute::NoInline);
  HopGate->addFnAttr("lyra.runtime");
  HopGate->addFnAttr("lyra.vm.shared_engine_gate");
  if (Engine->doesNotThrow())
    HopGate->addFnAttr(Attribute::NoUnwind);
  {
    BasicBlock *HBB = BasicBlock::Create(C, "entry", HopGate);
    IRBuilder<> HB(HBB);
    Value *DecTok =
        HB.CreateXor(HopGate->getArg(0), HB.getInt32(HopTokXor), "hop.tok");
    SmallVector<Value *, 4> HopArgs = {DecTok, HopGate->getArg(1),
                                       HopGate->getArg(2)};
    if (UseSharedMemberKeys)
      HopArgs.push_back(
          HB.CreateXor(HopGate->getArg(3), HB.getInt32(HopKeyXor), "hop.bck"));
    CallInst *EC = HB.CreateCall(Engine, HopArgs);
    EC->setCallingConv(CallingConv::Fast);
    EC->setTailCallKind(CallInst::TCK_NoTail);
    Value *HopRet = HB.CreateXor(EC, ConstantInt::get(I64, HopTagXor), "hop.t");
    HB.CreateRet(HopRet);
  }

  uint64_t DeletedInternal = 0;
  for (size_t I = 0; I != Cluster.size(); ++I) {
    Function *F = Cluster[I];
    if (IsInternalCallee[I]) {
      F->removeDeadConstantUsers();
      F->eraseFromParent();
      ++DeletedInternal;
      continue;
    }

    BasicBlock *StubBB = BasicBlock::Create(C, "vm.stub.entry", F);
    IRBuilder<> SB(StubBB);
    AllocaInst *IoFrame = SB.CreateAlloca(IoFrameTy, nullptr, "vm.io");
    IoFrame->setAlignment(Align(8));

    // Derive live per-invocation StubSalt from scalar arguments + seeded mix.
    Value *StubSalt = ConstantInt::get(I64, NextRng() | 1u);
    for (unsigned P = 0; P != F->arg_size(); ++P) {
      Argument *A = F->getArg(P);
      if (!A->getType()->isPointerTy()) {
        Value *W64 = emitWidenToI64(SB, A, "vs.a64");
        uint64_t SMul = NextRng() | 1u;
        StubSalt = SB.CreateXor(
            SB.CreateMul(StubSalt, ConstantInt::get(I64, SMul)), W64, "vs.mix");
      }
    }
    StubSalt = emitSharedScalarBarrier(SB, StubSalt, CanBarrier, "vs.salt");

    // Pack arguments directly into 2-share masked `(A, B)` slots in IoFrame.
    for (unsigned P = 0; P != F->arg_size(); ++P) {
      Argument *A = F->getArg(P);
      if (A->getType()->isPointerTy()) {
        SB.CreateStore(
            A, SB.CreateInBoundsGEP(IoFrameTy, IoFrame,
                                    {SB.getInt32(0), SB.getInt32(12 + P)}));
      } else {
        Value *W64 = emitWidenToI64(SB, A, "vs.p64");
        Value *Mask = SB.CreateXor(
            SB.CreateMul(StubSalt, ConstantInt::get(I64, StubArgMul[P])),
            ConstantInt::get(I64, StubArgSalt[P]), "vs.pm");
        Value *ShareA = SB.CreateXor(W64, Mask, "vs.pa");
        SB.CreateStore(
            ShareA, SB.CreateInBoundsGEP(IoFrameTy, IoFrame,
                                         {SB.getInt32(0), SB.getInt32(P)}));
        SB.CreateStore(
            Mask, SB.CreateInBoundsGEP(IoFrameTy, IoFrame,
                                       {SB.getInt32(0), SB.getInt32(6 + P)}));
      }
    }

    Value *TokVal = emitSharedScalarBarrier(
        SB, SB.getInt32(EncodeTok(static_cast<uint32_t>(I)) ^ HopTokXor),
        CanBarrier, "vs.tok");
    SmallVector<Value *, 4> StubCallArgs = {TokVal, StubSalt, IoFrame};
    if (UseSharedMemberKeys) {
      Value *BcKeyVal = emitSharedScalarBarrier(
          SB, SB.getInt32(MemberBcKeys[I] ^ HopKeyXor), CanBarrier, "vs.bck");
      StubCallArgs.push_back(BcKeyVal);
    }
    CallInst *EngCall = SB.CreateCall(HopGate, StubCallArgs);
    EngCall->setCallingConv(CallingConv::Fast);

    Type *RTy = F->getReturnType();
    if (RTy->isVoidTy()) {
      SB.CreateRetVoid();
    } else if (RTy->isPointerTy()) {
      Value *RP = SB.CreateLoad(
          PtrTy, SB.CreateInBoundsGEP(IoFrameTy, IoFrame,
                                      {SB.getInt32(0), SB.getInt32(17)}),
          "vs.rp");
      SB.CreateRet(RP);
    } else {
      Value *RA = SB.CreateLoad(
          I64, SB.CreateInBoundsGEP(IoFrameTy, IoFrame,
                                    {SB.getInt32(0), SB.getInt32(18)}),
          "vs.ra");
      Value *RB = SB.CreateLoad(
          I64, SB.CreateInBoundsGEP(IoFrameTy, IoFrame,
                                    {SB.getInt32(0), SB.getInt32(19)}),
          "vs.rb");
      Value *ExpTag = SB.CreateXor(
          SB.CreateXor(
              SB.CreateMul(StubSalt, ConstantInt::get(I64, OutTagMul)),
              ConstantInt::get(I64, OutTagSalt), "vs.etag0"),
          ConstantInt::get(I64, HopTagXor), "vs.etag");
      Value *TagDelta = SB.CreateXor(EngCall, ExpTag, "vs.td");
      Value *Ret64 = SB.CreateXor(SB.CreateXor(RA, RB, "vs.ret64"), TagDelta,
                                  "vs.retf");
      SB.CreateRet(emitNarrowFromI64(SB, Ret64, RTy, "vs.ret"));
    }

    F->removeFnAttr(Attribute::AlwaysInline);
    F->addFnAttr(Attribute::NoInline);
    F->addFnAttr("lyra.vm");
    F->addFnAttr("lyra.vm.entry_stub");
    if (verifyFunction(*F, &errs()))
      return -1;
    OutMergedFns[(*OutMergedCount)++] = wrap(F);
  }

  *Stats = EngStats;
  SharedStats->shared_engines = 1;
  SharedStats->shared_engine_functions = Cluster.size();
  SharedStats->vcall_sites = VCalls.size();
  SharedStats->deleted_internal_vm_callees = DeletedInternal;
  return 1;
}

// Upgrade 2B: Caller-Entangled Context Threading (`CtxKey`) for local VM
// functions and shared-engine entry stubs. Appends a hidden `i64 %lyra.ctx_key`
// parameter derived from live caller state, encodes scalar args & returns with
// `CtxKey`-coupled bijections, and folds `CtxDelta = CtxKey ^ ExpectedCtxKey`
// silently into `StubSalt`/inputs/return so out-of-context calls produce
// corrupted output with ZERO `@llvm.trap()` landmarks (`Traps == 0`).
extern "C" int32_t lyra_entangle_vm_caller_boundaries(
    LLVMModuleRef ModuleRef, uint64_t Seed, uint32_t *OutEntangledFns,
    uint32_t *OutEntangledCalls) {
  if (!ModuleRef || !OutEntangledFns || !OutEntangledCalls)
    return -1;
  *OutEntangledFns = 0;
  *OutEntangledCalls = 0;
  Module *M = unwrap(ModuleRef);
  LLVMContext &C = M->getContext();
  Type *I64 = Type::getInt64Ty(C);
  const bool CanBarrier = supportedBarrierTarget(*M);

  SmallVector<const Value *, 32> Roots;
  SmallPtrSet<const Value *, 32> StartupSet;
  lyra::startupRoots(*M, "lyra.no_obfuscate", Roots);
  lyra::reachable(Roots, StartupSet);

  SmallVector<Function *, 16> Targets;
  for (Function &F : *M) {
    if (F.isDeclaration() || F.empty() || F.isVarArg() || F.hasPersonalityFn())
      continue;
    if (!F.hasLocalLinkage() || F.hasAddressTaken())
      continue;
    if (!F.hasFnAttribute("lyra.vm") ||
        F.hasFnAttribute("lyra.vm.shared_engine") ||
        F.hasFnAttribute("lyra.vm.ctx_entangled") ||
        F.hasFnAttribute("lyra.no_obfuscate") ||
        F.hasFnAttribute("lyra.runtime") || StartupSet.contains(&F))
      continue;
    if (F.getCallingConv() != CallingConv::C &&
        F.getCallingConv() != CallingConv::Fast &&
        F.getCallingConv() != CallingConv::Cold)
      continue;
    if (hasUnsupportedClusterParamAttr(F.getAttributes(), F.arg_size()))
      continue;
    Type *RTy = F.getReturnType();
    if (!RTy->isVoidTy() && !safeType(RTy, /*AllowFP=*/true))
      continue;
    bool ParamsOk = true;
    for (const Argument &A : F.args())
      ParamsOk &= safeType(A.getType(), /*AllowFP=*/true);
    if (!ParamsOk)
      continue;
    SmallVector<CallInst *, 8> Calls;
    bool UsesOk = !F.use_empty();
    for (const Use &U : F.uses()) {
      auto *CI = dyn_cast<CallInst>(U.getUser());
      if (!CI || CI->getCalledOperand() != &F || CI->hasOperandBundles() ||
          CI->isMustTailCall()) {
        UsesOk = false;
        break;
      }
      Function *Caller = CI->getFunction();
      if (!Caller || StartupSet.contains(Caller) ||
          Caller->hasFnAttribute("lyra.no_obfuscate") ||
          Caller->hasFnAttribute("lyra.runtime")) {
        UsesOk = false;
        break;
      }
      Calls.push_back(CI);
    }
    if (!UsesOk || Calls.empty())
      continue;
    Targets.push_back(&F);
  }

  uint64_t Rng = Seed ^ UINT64_C(0x4354584b4559564d);
  auto NextRng = [&]() -> uint64_t { return nextRandom(Rng); };
  unsigned ArgEncMDKind = C.getMDKindID("lyra.arg_encode");
  MDNode *ArgEncMD = MDNode::get(C, {});
  auto MarkRange = [&](BasicBlock *BB, Instruction *AfterInst,
                       Instruction *StopInst, Instruction *SkipInst = nullptr) {
    Instruction *Cur = AfterInst ? AfterInst->getNextNode()
                                 : (BB->empty() ? nullptr : &BB->front());
    while (Cur && Cur != StopInst) {
      if (Cur != SkipInst && !isa<AllocaInst>(Cur) && !Cur->isTerminator())
        Cur->setMetadata(ArgEncMDKind, ArgEncMD);
      Cur = Cur->getNextNode();
    }
  };

  uint32_t EntFns = 0;
  uint32_t EntCalls = 0;

  for (Function *OldF : Targets) {
    if (EntFns >= 16)
      break;
    uint64_t ExpectedCtxKey = NextRng() | 1u;
    uint64_t CorruptOdd = NextRng() | 1u;
    uint64_t RetOddMul = NextRng() | 1u;
    uint64_t RetCtxSalt = NextRng() | 1u;

    SmallVector<Type *, 8> NewParamTys;
    SmallVector<uint64_t, 8> ArgOddMul;
    SmallVector<uint64_t, 8> ArgCtxSalt;
    for (const Argument &A : OldF->args()) {
      NewParamTys.push_back(A.getType());
      ArgOddMul.push_back(NextRng() | 1u);
      ArgCtxSalt.push_back(NextRng() | 1u);
    }
    NewParamTys.push_back(I64); // Hidden trailing `i64 %lyra.ctx_key`.

    FunctionType *NewFT =
        FunctionType::get(OldF->getReturnType(), NewParamTys, false);
    Function *NewF = Function::Create(NewFT, OldF->getLinkage(),
                                      OldF->getAddressSpace(), "", M);
    NewF->takeName(OldF);
    NewF->setCallingConv(OldF->getCallingConv());
    NewF->setVisibility(OldF->getVisibility());
    NewF->setDSOLocal(OldF->isDSOLocal());

    // Copy function & existing parameter/return attributes, stripping
    // value-range constraints (`range(...)`) from bijectively encoded scalar
    // integer parameters and returns so LLVM never assumes plaintext ranges on
    // CtxKey-encoded values.
    AttributeList OldAL = OldF->getAttributes();
    SmallVector<AttributeSet, 8> ParamAttrs;
    for (unsigned P = 0; P != OldF->arg_size(); ++P) {
      Type *PTy = OldF->getArg(P)->getType();
      AttributeSet AS = OldAL.getParamAttrs(P);
      if (PTy->isIntegerTy() && cast<IntegerType>(PTy)->getBitWidth() >= 2 &&
          AS.hasAttribute(Attribute::Range)) {
        AttrBuilder AB(C, AS);
        AB.removeAttribute(Attribute::Range);
        AS = AttributeSet::get(C, AB);
      }
      ParamAttrs.push_back(AS);
    }
    ParamAttrs.push_back(
        AttributeSet::get(C, {Attribute::get(C, Attribute::NoUndef)}));
    AttributeSet RetAttrs = OldAL.getRetAttrs();
    if (OldF->getReturnType()->isIntegerTy() &&
        cast<IntegerType>(OldF->getReturnType())->getBitWidth() >= 2 &&
        RetAttrs.hasAttribute(Attribute::Range)) {
      AttrBuilder RAB(C, RetAttrs);
      RAB.removeAttribute(Attribute::Range);
      RetAttrs = AttributeSet::get(C, RAB);
    }
    NewF->setAttributes(
        AttributeList::get(C, OldAL.getFnAttrs(), RetAttrs, ParamAttrs));
    NewF->addFnAttr("lyra.vm.ctx_entangled");

    // Splice OldF's blocks directly into NewF.
    NewF->splice(NewF->end(), OldF);
    for (unsigned P = 0; P != OldF->arg_size(); ++P)
      OldF->getArg(P)->replaceAllUsesWith(NewF->getArg(P));

    // Prepend entry block that computes CtxDelta = CtxKey ^ ExpectedCtxKey
    // (silently — zero trap/branch!) and decodes scalar arguments.
    BasicBlock *OrigEntry = &NewF->getEntryBlock();
    BasicBlock *CtxEntry =
        BasicBlock::Create(C, "vm.ctx.entry", NewF, OrigEntry);
    // Hoist static entry-block allocas from OrigEntry into CtxEntry so they
    // remain static entry allocas (no dynamic stack adjustment, and eligible
    // for downstream `--function-merge` stub collapsing).
    SmallVector<AllocaInst *, 8> OrigAllocas;
    for (Instruction &Inst : *OrigEntry) {
      if (auto *AI = dyn_cast<AllocaInst>(&Inst)) {
        if (isa<ConstantInt>(AI->getArraySize()) && !AI->isUsedWithInAlloca() &&
            !AI->isSwiftError())
          OrigAllocas.push_back(AI);
      }
    }
    for (AllocaInst *AI : OrigAllocas)
      AI->moveBefore(*CtxEntry, CtxEntry->end());
    IRBuilder<> CB(CtxEntry);
    Argument *CtxArg = NewF->getArg(OldF->arg_size());
    uint64_t BlindMask = NextRng() | 1u;
    Value *ExpBlind = emitSharedScalarBarrier(
        CB, ConstantInt::get(I64, ExpectedCtxKey ^ BlindMask), CanBarrier,
        "ctx.eb");
    Value *ExpKey =
        CB.CreateXor(ExpBlind, ConstantInt::get(I64, BlindMask), "ctx.exp");
    Value *CtxDelta = CB.CreateXor(CtxArg, ExpKey, "ctx.delta");
    Value *DeltaMix = CB.CreateMul(CtxDelta, ConstantInt::get(I64, CorruptOdd),
                                   "ctx.dmix");

    for (unsigned P = 0; P != OldF->arg_size(); ++P) {
      Argument *Arg = NewF->getArg(P);
      Type *PTy = Arg->getType();
      if (!PTy->isIntegerTy() || cast<IntegerType>(PTy)->getBitWidth() < 2)
        continue;
      unsigned W = cast<IntegerType>(PTy)->getBitWidth();
      uint64_t MulInv = modInvWidthOdd(ArgOddMul[P], W);
      Value *CtxMix = CB.CreateXor(
          CB.CreateMul(CtxArg, ConstantInt::get(I64, ArgCtxSalt[P])),
          ConstantInt::get(I64, ArgOddMul[P]), "ctx.am");
      Value *CtxMixT = emitNarrowFromI64(CB, CtxMix, PTy, "ctx.amt");
      Value *DeltaT = emitNarrowFromI64(CB, DeltaMix, PTy, "ctx.dt");
      Value *Unx = CB.CreateXor(Arg, CtxMixT, "ctx.ux");
      Value *Dec = CB.CreateXor(
          CB.CreateMul(Unx, ConstantInt::get(PTy, MulInv), "ctx.um"), DeltaT,
          "ctx.dec");
      // Replace uses inside OrigEntry..end (excluding CtxEntry's own use!).
      SmallVector<Use *, 8> UsesToFix;
      for (Use &U : Arg->uses())
        if (auto *UI = dyn_cast<Instruction>(U.getUser());
            UI && UI->getParent() != CtxEntry)
          UsesToFix.push_back(&U);
      for (Use *U : UsesToFix)
        U->set(Dec);
    }

    // If NewF is a shared-engine entry stub, fold CtxDelta directly into the
    // engine's `StubSalt` argument so an invalid CtxKey silently corrupts the
    // shared VM's RegSaltVal and CurPathVal!
    if (NewF->hasFnAttribute("lyra.vm.entry_stub")) {
      for (BasicBlock &BB : *NewF) {
        if (&BB == CtxEntry)
          continue;
        for (Instruction &Inst : BB) {
          if (auto *CI = dyn_cast<CallInst>(&Inst)) {
            if (Function *Cal = CI->getCalledFunction();
                Cal &&
                (Cal->hasFnAttribute("lyra.vm.shared_engine") ||
                 Cal->hasFnAttribute("lyra.vm.shared_engine_gate")) &&
                CI->arg_size() >= 3) {
              IRBuilder<> EB2(CI);
              Value *OrigSalt = CI->getArgOperand(1);
              CI->setArgOperand(1, EB2.CreateXor(OrigSalt, DeltaMix, "ctx.es"));
              if (CI->arg_size() >= 4 &&
                  CI->getArgOperand(3)->getType()->isIntegerTy(32)) {
                Value *OrigBcK = CI->getArgOperand(3);
                Value *Delta32 = EB2.CreateTrunc(
                    DeltaMix, Type::getInt32Ty(C), "ctx.bck.d");
                CI->setArgOperand(
                    3, EB2.CreateXor(OrigBcK, Delta32, "ctx.bck.x"));
              }
            }
          }
        }
      }
    }

    CB.CreateBr(OrigEntry);
    MarkRange(CtxEntry, nullptr, CtxEntry->getTerminator());

    // Encode scalar integer return values with CtxKey + silent CtxDelta fold.
    Type *RTy = NewF->getReturnType();
    if (RTy->isIntegerTy() && cast<IntegerType>(RTy)->getBitWidth() >= 2) {
      unsigned RW = cast<IntegerType>(RTy)->getBitWidth();
      uint64_t RMask = RW >= 64 ? ~uint64_t{0} : ((uint64_t{1} << RW) - 1u);
      uint64_t RMul = RetOddMul & RMask;
      if ((RMul & 1u) == 0)
        RMul |= 1u;
      for (BasicBlock &BB : *NewF) {
        if (&BB == CtxEntry)
          continue;
        if (auto *RI = dyn_cast<ReturnInst>(BB.getTerminator())) {
          Instruction *PrevRet = RI->getPrevNode();
          IRBuilder<> RB(RI);
          Value *RV = RI->getReturnValue();
          Value *DeltaR = emitNarrowFromI64(RB, DeltaMix, RTy, "ctx.dr");
          Value *RCtxMix = RB.CreateXor(
              RB.CreateMul(CtxArg, ConstantInt::get(I64, RetCtxSalt)),
              ConstantInt::get(I64, RetOddMul), "ctx.rm");
          Value *RCtxMixT = emitNarrowFromI64(RB, RCtxMix, RTy, "ctx.rmt");
          Value *EncR = RB.CreateXor(
              RB.CreateMul(RB.CreateXor(RV, DeltaR, "ctx.rpert"),
                           ConstantInt::get(RTy, RMul), "ctx.rmul"),
              RCtxMixT, "ctx.renc");
          RI->setOperand(0, EncR);
          MarkRange(&BB, PrevRet, RI);
        }
      }
    }

    // Rewrite every authorized in-module CallInst in callers to derive
    // PassedCtxKey from live caller scalar state + encode args + decode ret.
    SmallVector<CallInst *, 8> OldCalls;
    for (User *U : OldF->users())
      OldCalls.push_back(cast<CallInst>(U));

    for (CallInst *CI : OldCalls) {
      Function *Caller = CI->getFunction();
      BasicBlock *CallerBB = CI->getParent();
      Instruction *PrevCall = CI->getPrevNode();
      IRBuilder<> KB(CI);

      // Find a live caller integer value to entangle the CtxKey transport.
      Value *LiveCallerVal = ConstantInt::get(I64, NextRng() | 1u);
      for (Argument &CA : Caller->args()) {
        if (CA.getType()->isIntegerTy() && CA.hasAttribute(Attribute::NoUndef)) {
          LiveCallerVal = emitWidenToI64(KB, &CA, "ctx.clive");
          break;
        }
      }
      uint64_t SiteMul = NextRng() | 1u;
      uint64_t SiteSalt = NextRng() | 1u;
      Value *LiveMask = emitSharedScalarBarrier(
          KB,
          KB.CreateXor(KB.CreateMul(LiveCallerVal, ConstantInt::get(I64, SiteMul)),
                       ConstantInt::get(I64, SiteSalt)),
          CanBarrier, "ctx.lm");
      Value *KeyBlind = emitSharedScalarBarrier(
          KB, KB.CreateXor(ConstantInt::get(I64, ExpectedCtxKey), LiveMask),
          CanBarrier, "ctx.kb");
      Value *PassedCtxKey = KB.CreateXor(KeyBlind, LiveMask, "ctx.pass");

      SmallVector<Value *, 8> NewArgs;
      for (unsigned P = 0; P != CI->arg_size(); ++P) {
        Value *AV = CI->getArgOperand(P);
        Type *PTy = AV->getType();
        if (PTy->isIntegerTy() && cast<IntegerType>(PTy)->getBitWidth() >= 2) {
          unsigned W = cast<IntegerType>(PTy)->getBitWidth();
          uint64_t MaskW = W >= 64 ? ~uint64_t{0} : ((uint64_t{1} << W) - 1u);
          uint64_t MulW = (ArgOddMul[P] & MaskW) | 1u;
          Value *CtxMix = KB.CreateXor(
              KB.CreateMul(PassedCtxKey, ConstantInt::get(I64, ArgCtxSalt[P])),
              ConstantInt::get(I64, ArgOddMul[P]), "ctx.cm");
          Value *CtxMixT = emitNarrowFromI64(KB, CtxMix, PTy, "ctx.cmt");
          Value *EncA = KB.CreateXor(
              KB.CreateMul(AV, ConstantInt::get(PTy, MulW), "ctx.amul"),
              CtxMixT, "ctx.aenc");
          NewArgs.push_back(EncA);
        } else {
          NewArgs.push_back(AV);
        }
      }
      NewArgs.push_back(PassedCtxKey);

      CallInst *NewCI = KB.CreateCall(NewF, NewArgs);
      NewCI->setCallingConv(CI->getCallingConv());
      NewCI->setTailCallKind(CallInst::TCK_None);
      NewCI->setDebugLoc(CI->getDebugLoc());

      if (!RTy->isVoidTy()) {
        Value *DecodedRet = NewCI;
        if (RTy->isIntegerTy() && cast<IntegerType>(RTy)->getBitWidth() >= 2) {
          unsigned RW = cast<IntegerType>(RTy)->getBitWidth();
          uint64_t RMask = RW >= 64 ? ~uint64_t{0} : ((uint64_t{1} << RW) - 1u);
          uint64_t RMul = (RetOddMul & RMask) | 1u;
          uint64_t RMulInv = modInvWidthOdd(RMul, RW);
          Value *RCtxMix = KB.CreateXor(
              KB.CreateMul(PassedCtxKey, ConstantInt::get(I64, RetCtxSalt)),
              ConstantInt::get(I64, RetOddMul), "ctx.crm");
          Value *RCtxMixT = emitNarrowFromI64(KB, RCtxMix, RTy, "ctx.crmt");
          DecodedRet = KB.CreateMul(KB.CreateXor(NewCI, RCtxMixT, "ctx.crux"),
                                    ConstantInt::get(RTy, RMulInv), "ctx.crdec");
        }
        CI->replaceAllUsesWith(DecodedRet);
      }
      MarkRange(CallerBB, PrevCall, CI, NewCI);
      CI->eraseFromParent();
      ++EntCalls;
    }

    OldF->removeDeadConstantUsers();
    OldF->eraseFromParent();
    if (verifyFunction(*NewF, &errs()))
      return -1;
    ++EntFns;
  }

  *OutEntangledFns = EntFns;
  *OutEntangledCalls = EntCalls;
  return 0;
}

// Upgrade 3C: Generalized `CodeExtractor` native-island outlining for
// orchestrator functions. Outlines eligible unsupported non-entry blocks
// (containing vararg calls, unsupported intrinsics, complex `sret`/wide-agg
// calls, unsupported vector/aggregate types, or non-barrier inline asm) into
// internal fingerprint-free `noinline` helpers (`__rt_nat_*`, tagged
// `lyra.no_vm` + `lyra.vm.native_island`) so enclosing orchestrator policy and
// state-machine logic becomes VM-eligible.
extern "C" int32_t lyra_outline_vm_native_islands(LLVMValueRef FnRef,
                                                  uint64_t Seed,
                                                  uint32_t AllowFP,
                                                  uint32_t MaxIslands,
                                                  uint32_t *OutOutlined) {
  if (!FnRef || !OutOutlined)
    return -1;
  *OutOutlined = 0;
  auto *F = unwrap<Function>(FnRef);
  if (!F || F->isDeclaration() || F->empty() || MaxIslands == 0)
    return 0;
  if (F->hasPersonalityFn() || F->hasFnAttribute(Attribute::Naked) ||
      F->hasFnAttribute(Attribute::OptimizeNone) ||
      F->hasFnAttribute(Attribute::AlwaysInline) ||
      F->hasFnAttribute(Attribute::ReturnsTwice) ||
      F->hasFnAttribute(Attribute::Convergent) ||
      F->hasFnAttribute("lyra.vm") || F->hasFnAttribute("lyra.no_vm") ||
      F->hasFnAttribute("lyra.no_obfuscate") ||
      F->hasFnAttribute("lyra.runtime") ||
      F->hasFnAttribute("lyra.hot_loop_outline") ||
      F->hasFnAttribute("lyra.vm.native_island"))
    return 0;
  for (const BasicBlock &BB : *F)
    if (!BB.getTerminator())
      return 0;

  const DataLayout &DL = F->getDataLayout();
  const bool FP = AllowFP != 0;
  auto SafeBoundaryTy = [&](Type *Ty) -> bool {
    if (!Ty || Ty->isTokenTy() || Ty->isLabelTy() || Ty->isMetadataTy() ||
        Ty->isScalableTargetExtTy() || !Ty->isSized() ||
        DL.getTypeAllocSize(Ty).isScalable())
      return false;
    if (Ty->isIntegerTy()) {
      unsigned W = Ty->getIntegerBitWidth();
      return W >= 1u && W <= 64u;
    }
    if (auto *PT = dyn_cast<PointerType>(Ty))
      return PT->getAddressSpace() == 0;
    return FP && (Ty->isFloatTy() || Ty->isDoubleTy());
  };

  auto InstUnsupportedByVm = [&](const Instruction &I) -> bool {
    if (isa<PHINode>(&I) || I.isTerminator())
      return false;
    if (const auto *CI = dyn_cast<CallInst>(&I)) {
      if (isIgnorableHintIntrinsic(*CI) || isTransparentExpectIntrinsic(*CI) ||
          lyraPureScalarBarrier(*CI) ||
          memoryTransferIntrinsic(*CI) != Intrinsic::not_intrinsic ||
          overflowIntrinsic(*CI) != Intrinsic::not_intrinsic ||
          scalarIntegerIntrinsic(*CI) != Intrinsic::not_intrinsic)
        return false;
      if (unsafeCall(*CI, FP))
        return true;
      Type *RTy = CI->getType();
      if (!RTy->isVoidTy() && !safeType(RTy, FP) &&
          !(FP && safeFlatAggregateType(RTy, FP)) &&
          !(FP && RTy->isIntegerTy(128)))
        return true;
      for (const Use &U : CI->args()) {
        Type *AT = U->getType();
        if (!safeType(AT, FP) && !(FP && safeFlatAggregateType(AT, FP)) &&
            !(FP && AT->isIntegerTy(128)))
          return true;
      }
      return false;
    }
    Type *Ty = I.getType();
    if (!Ty->isVoidTy() && !safeType(Ty, FP) &&
        !(FP && (safeFlatAggregateType(Ty, FP) || Ty->isIntegerTy(128) ||
                 safeSmallFixedVectorType(Ty, DL))))
      return true;
    for (const Use &U : I.operands()) {
      if (isa<BasicBlock, Function>(U.get()))
        continue;
      Type *OT = U->getType();
      if (!OT->isVoidTy() && !safeType(OT, FP) &&
          !(FP && (safeFlatAggregateType(OT, FP) || OT->isIntegerTy(128) ||
                   safeSmallFixedVectorType(OT, DL))))
        return true;
    }
    if (!isa<PHINode, SwitchInst>(I) && I.getNumOperands() > MaxOperands)
      return true;
    return false;
  };

  auto BlockCanBeOutlinedIsland = [&](const BasicBlock &BB) -> bool {
    if (&BB == &F->getEntryBlock() || BB.isEHPad() || BB.hasAddressTaken())
      return false;
    bool HasUnsupported = false;
    unsigned Count = 0;
    for (const Instruction &I : BB) {
      if (I.isTerminator()) {
        if (isa<IndirectBrInst, ReturnInst, ResumeInst, InvokeInst,
                CatchSwitchInst, CatchReturnInst, CleanupReturnInst>(&I))
          return false;
        continue;
      }
      if (isa<PHINode>(&I))
        continue;
      ++Count;
      if (isa<AllocaInst, VAArgInst, LandingPadInst, FuncletPadInst>(&I))
        return false;
      if (const auto *CB = dyn_cast<CallBase>(&I)) {
        if (CB->isMustTailCall() || CB->cannotDuplicate() ||
            CB->hasFnAttr(Attribute::ReturnsTwice) ||
            CB->hasFnAttr(Attribute::Convergent) || CB->hasOperandBundles())
          return false;
      }
      if (InstUnsupportedByVm(I))
        HasUnsupported = true;
    }
    return HasUnsupported && Count >= 1 && Count <= 96;
  };

  uint64_t Rng = Seed ^ UINT64_C(0x4e415449534c414e);
  uint32_t OutlinedCount = 0;
  for (uint32_t Step = 0; Step < MaxIslands; ++Step) {
    DominatorTree DT(*F);
    BasicBlock *Chosen = nullptr;
    for (BasicBlock &BB : *F) {
      if (!BlockCanBeOutlinedIsland(BB))
        continue;
      // Ensure enough outer VM logic remains outside the native island.
      unsigned OuterInsns = 0;
      for (const BasicBlock &Other : *F) {
        if (&Other == &BB)
          continue;
        for (const Instruction &I : Other)
          if (!isa<PHINode>(&I) && !I.isTerminator())
            ++OuterInsns;
      }
      if (OuterInsns < 4)
        continue;

      SmallVector<BasicBlock *, 2> Region{&BB};
      CodeExtractor CE(Region, &DT, /*aggregateArgs=*/false, nullptr, nullptr,
                       nullptr, /*allowVarArgs=*/false, /*allowAlloca=*/false,
                       nullptr, {}, "rt_nat");
      if (!CE.isEligible())
        continue;
      SetVector<Value *> Inputs, Outputs, Allocas;
      CE.findInputsOutputs(Inputs, Outputs, Allocas);
      if (Inputs.size() > 8 || Outputs.size() > 2)
        continue;
      bool TypesOK = true;
      for (Value *V : Inputs)
        TypesOK &= SafeBoundaryTy(V->getType()) && !V->isSwiftError();
      for (Value *V : Outputs)
        TypesOK &= SafeBoundaryTy(V->getType());
      if (!TypesOK)
        continue;
      Chosen = &BB;
      break;
    }
    if (!Chosen)
      break;

    SmallVector<BasicBlock *, 2> Region{Chosen};
    CodeExtractor CE(Region, &DT, /*aggregateArgs=*/false, nullptr, nullptr,
                     nullptr, /*allowVarArgs=*/false, /*allowAlloca=*/false,
                     nullptr, {}, "rt_nat");
    CodeExtractorAnalysisCache Cache(*F);
    Function *Helper = CE.extractCodeRegion(Cache);
    if (!Helper)
      break;
    uint32_t Tag = static_cast<uint32_t>(nextRandom(Rng));
    Helper->setName("__rt_nat_" + utohexstr(Tag, true));
    Helper->setLinkage(GlobalValue::InternalLinkage);
    Helper->setPersonalityFn(nullptr);
    Helper->removeFnAttr(Attribute::AlwaysInline);
    Helper->removeFnAttr(Attribute::InlineHint);
    Helper->addFnAttr(Attribute::NoInline);
    Helper->addFnAttr("lyra.no_vm");
    Helper->addFnAttr("lyra.vm.native_island");
    if (verifyFunction(*Helper, &errs()) || verifyFunction(*F, &errs()))
      return -1;
    ++OutlinedCount;
  }

  *OutOutlined = OutlinedCount;
  return 0;
}
