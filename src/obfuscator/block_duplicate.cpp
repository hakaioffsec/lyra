// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "llvm-c/Core.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/EHPersonalities.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Transforms/Utils/Cloning.h"
#include "llvm/Transforms/Utils/ValueMapper.h"
#include <cstdint>

using namespace llvm;

namespace {
// Keep enum order and struct layout strictly in sync with block_duplicate.rs.
enum Reason : unsigned {
  UnsafeFunction,
  Entry,
  AlreadyDuplicated,
  Unreachable,
  SinglePredecessor,
  UnsupportedPredecessor,
  UnsupportedTerminator,
  UnsupportedInstruction,
  BlockSize,
  EscapeDominance,
  FunctionBudget,
  ModuleBudget,
  ReasonCount
};

struct BlockDupStats {
  uint64_t eligible;
  uint64_t duplicated;
  uint64_t edges_redirected;
  uint64_t instructions_cloned;
  uint64_t skipped[ReasonCount];
};

constexpr unsigned kMinBlockInstructions = 3;
constexpr unsigned kMaxBlockInstructions = 48;

uint64_t nextRandom(uint64_t &State) {
  uint64_t Z = (State += UINT64_C(0x9e3779b97f4a7c15));
  Z = (Z ^ (Z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  Z = (Z ^ (Z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return Z ^ (Z >> 31);
}

bool isLyraPureScalarBarrier(const CallBase &CB) {
  const auto *CI = dyn_cast<CallInst>(&CB);
  if (!CI || !CI->isInlineAsm() || CI->arg_size() != 1 ||
      CI->hasOperandBundles() || CI->isMustTailCall() ||
      CI->hasFnAttr(Attribute::ReturnsTwice) || CI->isConvergent())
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

bool unsafeFunction(const Function &F) {
  if (F.getCallingConv() != CallingConv::C &&
      F.getCallingConv() != CallingConv::Fast &&
      F.getCallingConv() != CallingConv::Cold)
    return true;
  if (F.isVarArg() || F.hasGC() || F.getAddressSpace() != 0 ||
      F.hasFnAttribute(Attribute::Naked) ||
      F.hasFnAttribute(Attribute::ReturnsTwice) ||
      F.hasFnAttribute(Attribute::Convergent) ||
      F.hasFnAttribute(Attribute::PresplitCoroutine) ||
      F.hasFnAttribute("thunk"))
    return true;
  for (const BasicBlock &BB : F) {
    if (BB.hasAddressTaken())
      return true;
    for (const Instruction &I : BB) {
      if (isa<IndirectBrInst, CallBrInst, VAArgInst>(I))
        return true;
      const auto *CB = dyn_cast<CallBase>(&I);
      if (!CB)
        continue;
      if ((CB->isInlineAsm() && !isLyraPureScalarBarrier(*CB)) ||
          CB->hasFnAttr(Attribute::ReturnsTwice) || CB->isConvergent())
        return true;
      if (const auto *CI = dyn_cast<CallInst>(CB))
        if (CI->isMustTailCall())
          return true;
      if (const Function *Callee = CB->getCalledFunction()) {
        if (Callee->hasFnAttribute(Attribute::ReturnsTwice))
          return true;
        StringRef N = Callee->getName();
        if (N.starts_with("llvm.coro.") ||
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

bool collectWindowsEntryBlocks(Function &F,
                               SmallPtrSetImpl<BasicBlock *> &Allowed,
                               bool &HasWinEH) {
  HasWinEH = false;
  for (const BasicBlock &BB : F) {
    if (BB.isEHPad() &&
        isa<FuncletPadInst, CatchSwitchInst>(BB.getFirstNonPHIIt())) {
      HasWinEH = true;
      break;
    }
  }
  if (!HasWinEH)
    return true;
  if (!F.hasPersonalityFn())
    return false;
  DenseMap<BasicBlock *, ColorVector> Colors = colorEHFunclets(F);
  BasicBlock *Entry = &F.getEntryBlock();
  for (BasicBlock &BB : F) {
    if (BB.isEHPad())
      continue;
    auto It = Colors.find(&BB);
    if (It != Colors.end() && It->second.size() == 1 && It->second[0] == Entry)
      Allowed.insert(&BB);
  }
  return !Allowed.empty();
}

bool collectUniquePredecessors(BasicBlock *BB, bool HasWinEH,
                               const SmallPtrSetImpl<BasicBlock *> &WinEntry,
                               SmallVectorImpl<BasicBlock *> &Preds,
                               Reason &RejectReason) {
  Preds.clear();
  SmallPtrSet<BasicBlock *, 8> Seen;
  for (BasicBlock *Pred : predecessors(BB)) {
    if (Pred == BB) {
      RejectReason = UnsupportedPredecessor;
      return false;
    }
    if (HasWinEH && !WinEntry.contains(Pred)) {
      RejectReason = UnsupportedPredecessor;
      return false;
    }
    if (!isa<BranchInst, SwitchInst>(Pred->getTerminator())) {
      RejectReason = UnsupportedPredecessor;
      return false;
    }
    if (Seen.insert(Pred).second)
      Preds.push_back(Pred);
  }
  if (Preds.size() < 2) {
    RejectReason = SinglePredecessor;
    return false;
  }
  return true;
}

bool preservesStrictSsaDominance(const BasicBlock *BB) {
  for (const Instruction &I : *BB) {
    for (const Use &U : I.uses()) {
      const auto *UserI = dyn_cast<Instruction>(U.getUser());
      if (!UserI)
        return false;
      if (UserI->getParent() == BB)
        continue;
      const auto *PN = dyn_cast<PHINode>(UserI);
      if (!PN || PN->getIncomingBlock(U) != BB)
        return false;
    }
  }
  return true;
}

bool validateCandidateBlock(BasicBlock *BB, const BasicBlock *EntryBB,
                            const DominatorTree &DT, unsigned MDKind,
                            bool HasWinEH,
                            const SmallPtrSetImpl<BasicBlock *> &WinEntry,
                            unsigned &TotalInsns, Reason &RejectReason) {
  if (BB == EntryBB) {
    RejectReason = Entry;
    return false;
  }
  if (BB->isEHPad() || (HasWinEH && !WinEntry.contains(BB))) {
    RejectReason = UnsupportedInstruction;
    return false;
  }
  if (BB->getTerminator()->getMetadata(MDKind) != nullptr) {
    RejectReason = AlreadyDuplicated;
    return false;
  }
  if (!DT.isReachableFromEntry(BB)) {
    RejectReason = Unreachable;
    return false;
  }
  if (!isa<BranchInst, SwitchInst, ReturnInst>(BB->getTerminator())) {
    RejectReason = UnsupportedTerminator;
    return false;
  }
  for (const BasicBlock *Succ : successors(BB)) {
    if (Succ->isEHPad() ||
        (HasWinEH && !WinEntry.contains(const_cast<BasicBlock *>(Succ)))) {
      RejectReason = UnsupportedTerminator;
      return false;
    }
  }
  unsigned NonPhiInsns = 0;
  TotalInsns = 0;
  for (const Instruction &I : *BB) {
    ++TotalInsns;
    if (isa<AllocaInst, VAArgInst, InvokeInst, CallBrInst, IndirectBrInst,
            ResumeInst, CatchReturnInst, CleanupReturnInst, CatchSwitchInst,
            LandingPadInst, CatchPadInst, CleanupPadInst>(I) ||
        I.getType()->isTokenTy() || isa<ScalableVectorType>(I.getType())) {
      RejectReason = UnsupportedInstruction;
      return false;
    }
    if (const auto *CB = dyn_cast<CallBase>(&I)) {
      if ((CB->isInlineAsm() && !isLyraPureScalarBarrier(*CB)) ||
          CB->isConvergent() || CB->hasFnAttr(Attribute::ReturnsTwice) ||
          CB->hasOperandBundles()) {
        RejectReason = UnsupportedInstruction;
        return false;
      }
      if (const Function *Callee = CB->getCalledFunction()) {
        if (Callee->getName().starts_with("llvm.eh.")) {
          RejectReason = UnsupportedInstruction;
          return false;
        }
      }
      if (const auto *CI = dyn_cast<CallInst>(CB))
        if (CI->isMustTailCall()) {
          RejectReason = UnsupportedInstruction;
          return false;
        }
    }
    if (!isa<PHINode>(I) && !I.isTerminator())
      ++NonPhiInsns;
  }
  if (NonPhiInsns < kMinBlockInstructions || NonPhiInsns > kMaxBlockInstructions) {
    RejectReason = BlockSize;
    return false;
  }
  SmallVector<BasicBlock *, 8> Preds;
  if (!collectUniquePredecessors(BB, HasWinEH, WinEntry, Preds, RejectReason))
    return false;
  if (!preservesStrictSsaDominance(BB)) {
    RejectReason = EscapeDominance;
    return false;
  }
  return true;
}
} // namespace

// Returns >= 0 (number of duplicated blocks in F), or -1 on invalid input.
extern "C" int32_t lyra_duplicate_blocks(
    LLVMValueRef FRef, uint64_t Seed, uint32_t MaxPerFunction,
    uint32_t RemainingModuleBlocks, uint32_t RemainingModuleInsns,
    LLVMBasicBlockRef *OutClonedBlocks, uint32_t *OutClonedCount,
    BlockDupStats *Stats) {
  if (OutClonedCount)
    *OutClonedCount = 0;
  if (Stats)
    *Stats = {};
  auto *F = dyn_cast<Function>(unwrap(FRef));
  if (!F || F->isDeclaration())
    return -1;

  auto Skip = [&](Reason R, uint64_t N = 1) {
    if (Stats)
      Stats->skipped[R] += N;
  };

  if (unsafeFunction(*F)) {
    Skip(UnsafeFunction, F->size());
    return 0;
  }

  SmallPtrSet<BasicBlock *, 16> WinEntry;
  bool HasWinEH = false;
  if (!collectWindowsEntryBlocks(*F, WinEntry, HasWinEH)) {
    Skip(UnsafeFunction, F->size());
    return 0;
  }

  // Snapshot original blocks before any mutation so newly duplicated blocks
  // are never revisited in the same invocation.
  SmallVector<BasicBlock *, 32> OriginalBlocks;
  OriginalBlocks.reserve(F->size());
  for (BasicBlock &BB : *F)
    OriginalBlocks.push_back(&BB);

  DominatorTree DT(*F);
  BasicBlock *EntryBB = &F->getEntryBlock();
  unsigned MDKind = F->getContext().getMDKindID("lyra.block_dup");
  MDNode *Marker = MDNode::get(F->getContext(), {});

  struct Candidate {
    BasicBlock *BB;
    unsigned TotalInsns;
  };
  SmallVector<Candidate, 16> Candidates;
  for (BasicBlock *BB : OriginalBlocks) {
    unsigned TotalInsns = 0;
    Reason Reject = BlockSize;
    if (!validateCandidateBlock(BB, EntryBB, DT, MDKind, HasWinEH, WinEntry,
                                TotalInsns, Reject)) {
      Skip(Reject);
      continue;
    }
    Candidates.push_back({BB, TotalInsns});
  }

  if (Stats)
    Stats->eligible = Candidates.size();
  if (Candidates.empty())
    return 0;

  // Deterministic Fisher-Yates shuffle of candidates using the seeded stream.
  for (size_t i = Candidates.size(); i > 1; --i) {
    uint64_t J = nextRandom(Seed) % i;
    std::swap(Candidates[i - 1], Candidates[J]);
  }

  uint32_t Duplicated = 0;
  uint32_t AddedInsns = 0;
  for (const Candidate &Cand : Candidates) {
    BasicBlock *BB = Cand.BB;
    if (Duplicated >= MaxPerFunction) {
      Skip(FunctionBudget);
      continue;
    }
    if (Duplicated >= RemainingModuleBlocks) {
      Skip(ModuleBudget);
      continue;
    }
    // Re-check live predecessors and strict SSA dominance in case an earlier
    // duplication in this function altered edges incident to BB.
    SmallVector<BasicBlock *, 8> Preds;
    Reason LiveReject = BlockSize;
    if (!collectUniquePredecessors(BB, HasWinEH, WinEntry, Preds, LiveReject)) {
      Skip(LiveReject);
      continue;
    }
    if (!preservesStrictSsaDominance(BB)) {
      Skip(EscapeDominance);
      continue;
    }
    unsigned LiveTotalInsns = static_cast<unsigned>(BB->size());
    if (AddedInsns + LiveTotalInsns > RemainingModuleInsns) {
      Skip(ModuleBudget);
      continue;
    }

    // Partition unique predecessors into two non-empty sets.
    for (size_t i = Preds.size(); i > 1; --i) {
      uint64_t J = nextRandom(Seed) % i;
      std::swap(Preds[i - 1], Preds[J]);
    }
    size_t SplitCount = Preds.size() / 2;
    SmallPtrSet<BasicBlock *, 8> DupPreds;
    SmallPtrSet<BasicBlock *, 8> KeepPreds;
    for (size_t i = 0; i < Preds.size(); ++i) {
      if (i < SplitCount)
        DupPreds.insert(Preds[i]);
      else
        KeepPreds.insert(Preds[i]);
    }

    ValueToValueMapTy VMap;
    BasicBlock *DupBB = CloneBasicBlock(BB, VMap, ".lyra.dup", F);
    if (HasWinEH)
      WinEntry.insert(DupBB);
    // Keep DupBB adjacent to BB in function block list; later shuffle/layout
    // passes can reorder freely.
    DupBB->moveAfter(BB);
    for (Instruction &I : *DupBB) {
      // Drop synthetic debug variable records on the clone while preserving
      // DebugLoc metadata so -g verification stays clean across LLVM 23.
      I.dropDbgRecords();
      RemapInstruction(&I, VMap,
                       RF_NoModuleLevelChanges | RF_IgnoreMissingLocals);
    }

    // Redirect all outgoing edges from DupPreds -> BB to DupBB.
    uint64_t Redirected = 0;
    for (BasicBlock *Pred : DupPreds) {
      Instruction *PTerm = Pred->getTerminator();
      for (unsigned idx = 0, e = PTerm->getNumSuccessors(); idx != e; ++idx) {
        if (PTerm->getSuccessor(idx) == BB) {
          PTerm->setSuccessor(idx, DupBB);
          ++Redirected;
        }
      }
    }

    // Partition PHI incoming edges on BB (keep KeepPreds) and DupBB (keep DupPreds).
    for (PHINode &PN : BB->phis()) {
      PN.removeIncomingValueIf(
          [&](unsigned Idx) { return DupPreds.contains(PN.getIncomingBlock(Idx)); },
          /*DeletePHIIfEmpty=*/false);
    }
    for (PHINode &PN : DupBB->phis()) {
      PN.removeIncomingValueIf(
          [&](unsigned Idx) { return KeepPreds.contains(PN.getIncomingBlock(Idx)); },
          /*DeletePHIIfEmpty=*/false);
    }

    // Append corresponding incoming entries to PHIs in every unique successor of BB.
    SmallPtrSet<BasicBlock *, 8> SeenSuccs;
    for (BasicBlock *Succ : successors(BB)) {
      if (!SeenSuccs.insert(Succ).second)
        continue;
      for (PHINode &PN : Succ->phis()) {
        SmallVector<Value *, 4> IncomingForBB;
        for (unsigned idx = 0, e = PN.getNumIncomingValues(); idx != e; ++idx) {
          if (PN.getIncomingBlock(idx) == BB)
            IncomingForBB.push_back(PN.getIncomingValue(idx));
        }
        for (Value *InVal : IncomingForBB) {
          Value *Mapped = VMap.lookup(InVal);
          PN.addIncoming(Mapped ? Mapped : InVal, DupBB);
        }
      }
    }

    BB->getTerminator()->setMetadata(MDKind, Marker);
    DupBB->getTerminator()->setMetadata(MDKind, Marker);

    if (OutClonedBlocks && Duplicated < MaxPerFunction)
      OutClonedBlocks[Duplicated] = wrap(DupBB);
    ++Duplicated;
    AddedInsns += LiveTotalInsns;
    if (Stats) {
      Stats->duplicated += 1;
      Stats->edges_redirected += Redirected;
      Stats->instructions_cloned += LiveTotalInsns;
    }
  }

  if (OutClonedCount)
    *OutClonedCount = Duplicated;
  return static_cast<int32_t>(Duplicated);
}
