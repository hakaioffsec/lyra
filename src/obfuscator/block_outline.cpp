// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "llvm-c/Core.h"
#include "llvm/ADT/SCCIterator.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/EHPersonalities.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Transforms/Utils/CodeExtractor.h"
#include <cstdint>

using namespace llvm;

namespace {
// Keep the order and layout in sync with block_outline.rs. Counts describe
// original blocks; CodeExtractor's split/replacement blocks are never counted.
enum Reason : unsigned {
  UnsafeFunction, Entry, Unreachable, Cyclic, Terminator, RegionInstruction,
  TooSmall, BoundaryType, BoundaryBudget, ExtractorIneligible, SelectionBudget,
  ReasonCount
};
struct OutlineStats {
  uint64_t eligible;
  uint64_t outlined_blocks;
  uint64_t multi_block_regions;
  uint64_t skipped[ReasonCount];
};

constexpr unsigned kMinRegionInstructions = 8;
constexpr unsigned kMaxRegionBlocks = 4;
constexpr unsigned kMaxRegionInstructions = 64;
constexpr unsigned kMaxRegionExits = 2;
constexpr unsigned kMaxInputs = 6;
constexpr unsigned kMaxOutputs = 2;
constexpr uint64_t kMultiRegionSeedDomain = UINT64_C(0x6d756c7469626c6b);

bool unsafeFunction(const Function &F) {
  if (F.getCallingConv() != CallingConv::C &&
      F.getCallingConv() != CallingConv::Fast &&
      F.getCallingConv() != CallingConv::Cold)
    return true;
  if (F.isVarArg() || F.hasGC() ||
      F.getAddressSpace() != 0 || F.hasFnAttribute(Attribute::Naked) ||
      F.hasFnAttribute(Attribute::ReturnsTwice) ||
      F.hasFnAttribute(Attribute::Convergent) ||
      F.hasFnAttribute(Attribute::PresplitCoroutine) ||
      F.hasFnAttribute("thunk"))
    return true;
  // These ABI values cannot simply become ordinary scalar helper arguments.
  for (const Argument &A : F.args())
    if (A.hasAttribute(Attribute::InAlloca) ||
        A.hasAttribute(Attribute::Preallocated) ||
        A.hasAttribute(Attribute::SwiftError) ||
        A.hasAttribute(Attribute::SwiftAsync) ||
        A.hasAttribute(Attribute::Nest))
      return true;
  for (const BasicBlock &BB : F) {
    if (BB.hasAddressTaken())
      return true;
    for (const Instruction &I : BB) {
      if (isa<IndirectBrInst, CallBrInst>(I))
        return true;
      if (const auto *A = dyn_cast<AllocaInst>(&I))
        if (A->isUsedWithInAlloca() || A->isSwiftError())
          return true;
      const auto *CB = dyn_cast<CallBase>(&I);
      if (!CB)
        continue;
      if (CB->isInlineAsm() || CB->hasFnAttr(Attribute::ReturnsTwice) ||
          CB->isConvergent())
        return true;
      if (CB->hasOperandBundles()) {
        for (unsigned BIdx = 0, BE = CB->getNumOperandBundles(); BIdx != BE;
             ++BIdx) {
          if (CB->getOperandBundleAt(BIdx).getTagID() !=
              LLVMContext::OB_funclet)
            return true;
        }
      }
      if (const auto *CI = dyn_cast<CallInst>(CB))
        if (CI->isMustTailCall())
          return true;
      if (const Function *Callee = CB->getCalledFunction()) {
        if (Callee->hasFnAttribute(Attribute::ReturnsTwice))
          return true;
        StringRef N = Callee->getName();
        // Frame identity, nonlocal control flow, stack lifetime and statepoint
        // conventions are function-wide constraints, not just region checks.
        // Allow pure `llvm.eh.typeid.for` in EH-bearing functions while keeping
        // SJLJ / other EH runtime intrinsics excluded.
        if (N.starts_with("llvm.coro.") ||
            (N.starts_with("llvm.eh.") && !N.starts_with("llvm.eh.typeid.for")) ||
            N.starts_with("llvm.gc") || N.starts_with("llvm.experimental.gc.") ||
            N.starts_with("llvm.experimental.deoptimize") ||
            N.starts_with("llvm.experimental.guard") ||
            N.starts_with("llvm.experimental.stackmap") ||
            N.starts_with("llvm.experimental.patchpoint.") ||
            N.starts_with("llvm.experimental.convergence.") ||
            N.starts_with("llvm.frameaddress") ||
            N.starts_with("llvm.returnaddress") ||
            N.starts_with("llvm.addressofreturnaddress") ||
            N.starts_with("llvm.localaddress") ||
            N.starts_with("llvm.get.dynamic.area.offset") ||
            N.starts_with("llvm.stackaddress") || N.starts_with("llvm.stackguard") ||
            N.starts_with("llvm.read_volatile_register") ||
            N.starts_with("llvm.localescape") || N.starts_with("llvm.localrecover") ||
            N.starts_with("llvm.stacksave") || N.starts_with("llvm.stackrestore") ||
            N.starts_with("llvm.stackprotector") || N.starts_with("llvm.sponentry") ||
            N.starts_with("llvm.read_register") || N.starts_with("llvm.write_register"))
          return true;
      }
    }
  }
  return false;
}

bool boundaryType(Type *T, const DataLayout &DL) {
  if (auto *IT = dyn_cast<IntegerType>(T))
    return IT->getBitWidth() <= 128;
  if (T->isFloatTy() || T->isDoubleTy())
    return true;
  if (auto *PT = dyn_cast<PointerType>(T))
    return PT->getAddressSpace() == 0 && !DL.isNonIntegralPointerType(PT);
  return false;
}

// SplitMix64 and rejection sampling select uniformly without a candidate-order
// dependency on pointer addresses or another pass's random stream.
uint64_t nextRandom(uint64_t &State) {
  uint64_t Z = (State += UINT64_C(0x9e3779b97f4a7c15));
  Z = (Z ^ (Z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  Z = (Z ^ (Z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return Z ^ (Z >> 31);
}
} // namespace

// Returns 0 (no eligible region), 1..=4 (outlined block count for one helper),
// or -1 (unexpected failure). FRef is a live defined Function.
extern "C" int32_t lyra_outline_function(LLVMValueRef FRef, uint64_t Seed,
                                         OutlineStats *Stats) {
  if (Stats)
    *Stats = {};
  auto *F = dyn_cast<Function>(unwrap(FRef));
  if (!F || F->isDeclaration())
    return -1;
  const bool SingleBlock = F->getEntryBlock().getNextNode() == nullptr;
  if (SingleBlock && !Stats)
    return 0; // No non-entry candidate; skip safety/CFG analysis when unreported.
  auto Skip = [&](Reason R, uint64_t N = 1) {
    if (Stats)
      Stats->skipped[R] += N;
  };
  // Output slots must live in the ordinary stack address space. Unusual
  // targets require their own ABI evidence, not a host-derived assumption.
  if (unsafeFunction(*F) || F->getDataLayout().getAllocaAddrSpace() != 0) {
    Skip(UnsafeFunction, F->size());
    return 0;
  }
  if (SingleBlock) {
    Skip(Entry);
    return 0;
  }
  DominatorTree DT(*F);
  DenseMap<BasicBlock *, ColorVector> BlockColors;
  if (F->hasPersonalityFn()) {
    bool HasFuncletPad = false;
    for (const BasicBlock &BB : *F) {
      if (BB.isEHPad() &&
          isa<FuncletPadInst, CatchSwitchInst>(BB.getFirstNonPHIIt())) {
        HasFuncletPad = true;
        break;
      }
    }
    if (HasFuncletPad)
      BlockColors = colorEHFunclets(*F);
  }
  auto isInsideEhFunclet = [&](BasicBlock *BB) -> bool {
    if (BB->isEHPad())
      return true;
    if (BlockColors.empty())
      return false;
    auto It = BlockColors.find(BB);
    return It == BlockColors.end() || It->second.size() != 1 ||
           It->second[0] != &F->getEntryBlock();
  };
  SmallPtrSet<BasicBlock *, 32> Cycles;
  // SCC iteration covers irreducible multi-entry cycles as well as natural
  // loops. Unreachable blocks are separately rejected using dominance.
  for (auto SI = scc_begin(F); !SI.isAtEnd(); ++SI)
    if (SI.hasCycle())
      for (BasicBlock *BB : *SI)
        Cycles.insert(BB);

  BasicBlock *Selected = nullptr;
  uint64_t Eligible = 0;
  const DataLayout &DL = F->getDataLayout();
  // Track safe acyclic blocks and per-block skip reasons so bounded
  // multi-block regions only run when no single-block region qualified.
  DenseMap<BasicBlock *, unsigned> SafeInsns;
  DenseMap<BasicBlock *, Reason> SkipReason;
  auto RecordSkip = [&](BasicBlock *BB, Reason R) {
    Skip(R);
    SkipReason[BB] = R;
  };
  for (BasicBlock &BB : *F) {
    if (&BB == &F->getEntryBlock()) {
      RecordSkip(&BB, Entry);
      continue;
    }
    if (!DT.isReachableFromEntry(&BB)) {
      RecordSkip(&BB, Unreachable);
      continue;
    }
    if (Cycles.contains(&BB)) {
      RecordSkip(&BB, Cyclic);
      continue;
    }
    if (isInsideEhFunclet(&BB)) {
      RecordSkip(&BB, RegionInstruction);
      continue;
    }
    if (!isa<BranchInst>(BB.getTerminator())) {
      RecordSkip(&BB, Terminator);
      continue;
    }
    unsigned Instructions = 0;
    bool Unsupported = false;
    for (Instruction &I : BB) {
      if (isa<CallBase, AllocaInst, VAArgInst>(I) || I.getType()->isTokenTy() ||
          isa<ScalableVectorType>(I.getType())) {
        Unsupported = true;
        break;
      }
      if (!isa<PHINode>(I) && !I.isTerminator())
        ++Instructions;
    }
    if (Unsupported) {
      RecordSkip(&BB, RegionInstruction);
      continue;
    }
    SafeInsns[&BB] = Instructions;
    if (Instructions < kMinRegionInstructions) {
      RecordSkip(&BB, TooSmall);
      continue;
    }
    CodeExtractor CE({&BB}, &DT, false, nullptr, nullptr, nullptr, false,
                     false, nullptr, {}, "lyra_outline");
    if (!CE.isEligible()) {
      RecordSkip(&BB, ExtractorIneligible);
      continue;
    }
    SetVector<Value *> Inputs, Outputs, Allocas;
    CE.findInputsOutputs(Inputs, Outputs, Allocas);
    // With multiple predecessors CodeExtractor leaves entry PHIs in the
    // caller. Include those prospective inputs as well. Counting their old
    // operands too is conservative, never understates the six-input cap.
    for (PHINode &PN : BB.phis())
      if (PN.getNumIncomingValues() > 1)
        Inputs.insert(&PN);
    bool TypesOK = true;
    for (Value *V : Inputs)
      TypesOK &= boundaryType(V->getType(), DL) && !V->isSwiftError();
    for (Value *V : Outputs)
      TypesOK &= boundaryType(V->getType(), DL);
    if (!TypesOK) {
      RecordSkip(&BB, BoundaryType);
      continue;
    }
    if (Inputs.size() > kMaxInputs || Outputs.size() > kMaxOutputs) {
      RecordSkip(&BB, BoundaryBudget);
      continue;
    }
    ++Eligible;
    if (Eligible == 1) {
      Selected = &BB;
    } else {
      // Reservoir selection needs no candidate vector, even for large CFGs.
      uint64_t R;
      do {
        R = nextRandom(Seed);
      } while (R < -Eligible % Eligible);
      if (R % Eligible == 0)
        Selected = &BB;
    }
  }
  if (Selected) {
    if (Stats) {
      Stats->eligible = Eligible;
      Stats->outlined_blocks = 1;
    }
    Skip(SelectionBudget, Eligible - 1);
    CodeExtractor CE({Selected}, &DT, false, nullptr, nullptr, nullptr, false,
                     false, nullptr, {}, "lyra_outline");
    CodeExtractorAnalysisCache Cache(*F);
    Function *Helper = CE.extractCodeRegion(Cache);
    if (!Helper)
      return -1;
    Helper->setLinkage(GlobalValue::InternalLinkage);
    Helper->setPersonalityFn(nullptr);
    Helper->removeFnAttr(Attribute::AlwaysInline);
    Helper->removeFnAttr(Attribute::InlineHint);
    Helper->addFnAttr(Attribute::NoInline);
    // LLVM creates both helper and call with the default C convention. It does
    // not copy caller parameter/return attributes, in particular noundef,
    // noalias, signext, or zeroext. Do not infer such promises for live values:
    // poison/undef can cross this boundary without becoming immediate UB.
    return 1;
  }

  // Fallback: bounded single-entry acyclic multi-block regions (2..=4 blocks,
  // 8..=64 non-PHI/non-terminator instructions, 1..=2 external exits).
  SmallVector<BasicBlock *, kMaxRegionBlocks> SelectedRegion;
  uint64_t MultiEligible = 0;
  uint64_t MultiSeed = Seed ^ kMultiRegionSeedDomain;
  if (SafeInsns.size() >= 2) {
    for (BasicBlock &Header : *F) {
      auto It = SafeInsns.find(&Header);
      if (It == SafeInsns.end() || It->second > kMaxRegionInstructions)
        continue;
      SmallVector<BasicBlock *, kMaxRegionBlocks> Region;
      SmallPtrSet<BasicBlock *, kMaxRegionBlocks> InRegion;
      Region.push_back(&Header);
      InRegion.insert(&Header);
      unsigned TotalInsns = It->second;

      // Deterministic fixed-point closure adding successors whose predecessors
      // all lie inside the current region (single-entry acyclic subgraph).
      bool Changed = true;
      while (Changed && Region.size() < kMaxRegionBlocks) {
        Changed = false;
        for (size_t Idx = 0;
             Idx < Region.size() && Region.size() < kMaxRegionBlocks; ++Idx) {
          BasicBlock *Cur = Region[Idx];
          for (BasicBlock *Succ : successors(Cur)) {
            if (Region.size() >= kMaxRegionBlocks)
              break;
            if (InRegion.contains(Succ))
              continue;
            auto SIt = SafeInsns.find(Succ);
            if (SIt == SafeInsns.end())
              continue;
            if (TotalInsns + SIt->second > kMaxRegionInstructions)
              continue;
            bool AllPredsInRegion = true;
            for (BasicBlock *Pred : predecessors(Succ)) {
              if (!InRegion.contains(Pred)) {
                AllPredsInRegion = false;
                break;
              }
            }
            if (!AllPredsInRegion)
              continue;
            Region.push_back(Succ);
            InRegion.insert(Succ);
            TotalInsns += SIt->second;
            Changed = true;
          }
        }
      }

      if (Region.size() < 2 || TotalInsns < kMinRegionInstructions)
        continue;
      SmallPtrSet<BasicBlock *, 4> Exits;
      for (BasicBlock *BB : Region)
        for (BasicBlock *Succ : successors(BB))
          if (!InRegion.contains(Succ))
            Exits.insert(Succ);
      if (Exits.empty() || Exits.size() > kMaxRegionExits)
        continue;

      CodeExtractor CE(Region, &DT, false, nullptr, nullptr, nullptr, false,
                       false, nullptr, {}, "lyra_outline");
      if (!CE.isEligible())
        continue;
      SetVector<Value *> Inputs, Outputs, Allocas;
      CE.findInputsOutputs(Inputs, Outputs, Allocas);
      if (!Allocas.empty())
        continue;
      for (PHINode &PN : Header.phis())
        if (PN.getNumIncomingValues() > 1)
          Inputs.insert(&PN);
      bool TypesOK = true;
      for (Value *V : Inputs)
        TypesOK &= boundaryType(V->getType(), DL) && !V->isSwiftError();
      for (Value *V : Outputs)
        TypesOK &= boundaryType(V->getType(), DL);
      if (!TypesOK || Inputs.size() > kMaxInputs || Outputs.size() > kMaxOutputs)
        continue;

      ++MultiEligible;
      if (MultiEligible == 1) {
        SelectedRegion = Region;
      } else {
        uint64_t R;
        do {
          R = nextRandom(MultiSeed);
        } while (R < -MultiEligible % MultiEligible);
        if (R % MultiEligible == 0)
          SelectedRegion = Region;
      }
    }
  }

  if (SelectedRegion.empty())
    return 0;

  CodeExtractor CE(SelectedRegion, &DT, false, nullptr, nullptr, nullptr, false,
                   false, nullptr, {}, "lyra_outline");
  CodeExtractorAnalysisCache Cache(*F);
  Function *Helper = CE.extractCodeRegion(Cache);
  if (!Helper)
    return -1;
  Helper->setLinkage(GlobalValue::InternalLinkage);
  Helper->setPersonalityFn(nullptr);
  Helper->removeFnAttr(Attribute::AlwaysInline);
  Helper->removeFnAttr(Attribute::InlineHint);
  Helper->addFnAttr(Attribute::NoInline);

  if (Stats) {
    for (BasicBlock *BB : SelectedRegion) {
      auto RIt = SkipReason.find(BB);
      if (RIt != SkipReason.end() && Stats->skipped[RIt->second] > 0)
        --Stats->skipped[RIt->second];
    }
    Stats->eligible = SelectedRegion.size();
    Stats->outlined_blocks = SelectedRegion.size();
    Stats->multi_block_regions = 1;
  }
  return static_cast<int32_t>(SelectedRegion.size());
}

// Collects basic blocks of F that are safe for un-bundled calls under
// Windows MSVC EH: non-EHPad blocks whose sole funclet color is F's entry
// block. Returns 0 when F has no Windows EH pads (no funclet filtering
// required), the count of entry-only-colored blocks otherwise, or -1 on
// invalid/un-personalitied Windows EH functions (fail-closed).
extern "C" int32_t lyra_collect_windows_entry_blocks(
    LLVMValueRef FRef, LLVMBasicBlockRef *OutBlocks, uint32_t Capacity) {
  auto *F = dyn_cast_or_null<Function>(unwrap(FRef));
  if (!F || F->isDeclaration())
    return -1;
  bool HasWinEH = false;
  for (const BasicBlock &BB : *F) {
    if (BB.isEHPad() &&
        isa<FuncletPadInst, CatchSwitchInst>(BB.getFirstNonPHIIt())) {
      HasWinEH = true;
      break;
    }
  }
  if (!HasWinEH)
    return 0;
  if (!F->hasPersonalityFn())
    return -1;
  DenseMap<BasicBlock *, ColorVector> Colors = colorEHFunclets(*F);
  uint32_t Written = 0;
  BasicBlock *Entry = &F->getEntryBlock();
  for (BasicBlock &BB : *F) {
    if (BB.isEHPad())
      continue;
    auto It = Colors.find(&BB);
    if (It == Colors.end() || It->second.size() != 1 || It->second[0] != Entry)
      continue;
    if (OutBlocks && Written < Capacity)
      OutBlocks[Written] = wrap(&BB);
    ++Written;
  }
  return static_cast<int32_t>(Written);
}
