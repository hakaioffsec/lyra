// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Shared hot-loop classification and transitive hot-loop callee analysis.
//
// A loop is considered "small bounded" iff it is a top-level (depth 1),
// single-latch loop with no subloops whose constant induction-variable trip
// count is provably <= kMaxSmallLoopTrips (16) by exact finite APInt stepping.
// Any nested, multi-latch, variable-bound, or > 16-trip loop fails closed and
// is classified as a hot loop.

#ifndef LYRA_LOOP_ANALYSIS_H
#define LYRA_LOOP_ANALYSIS_H

#include "llvm/ADT/APInt.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

#include <algorithm>
#include <cstdint>
#include <optional>

namespace lyra {

inline constexpr uint64_t kMaxSmallLoopTrips = 16;

// Exact constant-bounded small-loop trip-count analysis: returns the exact
// maximum body execution count if L is a single-latch, depth-1 loop with no
// subloops and a constant induction-variable start, step, and exit bound with
// iteration bound <= kMaxSmallLoopTrips. Supports both rotated (latch-exiting)
// and unrotated (header-exiting) loops via exact finite APInt stepping so
// wrap-around and signed/unsigned predicates are always sound.
// Any nested, multi-latch, non-constant, or > kMaxSmallLoopTrips loop returns
// std::nullopt (fail-closed -> treated as hot).
inline std::optional<uint64_t> computeSmallBoundedTripCount(const llvm::Loop *L) {
  using namespace llvm;
  if (!L || !L->getSubLoops().empty() || L->getLoopDepth() != 1)
    return std::nullopt;
  BasicBlock *Header = L->getHeader();
  BasicBlock *Latch = L->getLoopLatch();
  if (!Header || !Latch)
    return std::nullopt;

  auto TryAnalyzeExit = [&](BasicBlock *ExitBB,
                            bool HeaderExit) -> std::optional<uint64_t> {
    auto *Br = dyn_cast<CondBrInst>(ExitBB->getTerminator());
    if (!Br)
      return std::nullopt;
    BasicBlock *S0 = Br->getSuccessor(0);
    BasicBlock *S1 = Br->getSuccessor(1);
    bool TrueContinues = HeaderExit ? L->contains(S0) : (S0 == Header);
    bool FalseContinues = HeaderExit ? L->contains(S1) : (S1 == Header);
    if (TrueContinues == FalseContinues)
      return std::nullopt;
    BasicBlock *ExitSucc = TrueContinues ? S1 : S0;
    if (L->contains(ExitSucc))
      return std::nullopt;

    auto *Cond = dyn_cast<ICmpInst>(Br->getCondition());
    if (!Cond)
      return std::nullopt;
    ICmpInst::Predicate Pred = Cond->getPredicate();
    Value *IVVal = nullptr;
    const ConstantInt *BoundCI = nullptr;
    if (auto *C1 = dyn_cast<ConstantInt>(Cond->getOperand(1))) {
      IVVal = Cond->getOperand(0);
      BoundCI = C1;
    } else if (auto *C0 = dyn_cast<ConstantInt>(Cond->getOperand(0))) {
      Pred = Cond->getSwappedPredicate();
      IVVal = Cond->getOperand(1);
      BoundCI = C0;
    } else {
      return std::nullopt;
    }
    if (!IVVal->getType()->isIntegerTy() || BoundCI->getBitWidth() > 64)
      return std::nullopt;

    auto ExtractStep = [&](const Value *V, const PHINode *&OutPhi,
                           APInt &OutStep) -> bool {
      auto *BO = dyn_cast<BinaryOperator>(V);
      if (!BO)
        return false;
      if (BO->getOpcode() == Instruction::Add) {
        if (auto *P = dyn_cast<PHINode>(BO->getOperand(0))) {
          if (auto *C = dyn_cast<ConstantInt>(BO->getOperand(1))) {
            OutPhi = P;
            OutStep = C->getValue();
            return true;
          }
        }
        if (auto *P = dyn_cast<PHINode>(BO->getOperand(1))) {
          if (auto *C = dyn_cast<ConstantInt>(BO->getOperand(0))) {
            OutPhi = P;
            OutStep = C->getValue();
            return true;
          }
        }
      } else if (BO->getOpcode() == Instruction::Sub) {
        if (auto *P = dyn_cast<PHINode>(BO->getOperand(0))) {
          if (auto *C = dyn_cast<ConstantInt>(BO->getOperand(1))) {
            OutPhi = P;
            OutStep = -C->getValue();
            return true;
          }
        }
      }
      return false;
    };

    const PHINode *IVPhi = nullptr;
    APInt StepAP;
    bool CompareNext = false;
    if (!HeaderExit && ExtractStep(IVVal, IVPhi, StepAP)) {
      if (!IVPhi || IVPhi->getParent() != Header)
        return std::nullopt;
      if (IVPhi->getIncomingValueForBlock(Latch) != IVVal)
        return std::nullopt;
      CompareNext = true;
    } else if (auto *P = dyn_cast<PHINode>(IVVal)) {
      if (P->getParent() != Header)
        return std::nullopt;
      const PHINode *StepPhi = nullptr;
      if (!ExtractStep(P->getIncomingValueForBlock(Latch), StepPhi, StepAP) ||
          StepPhi != P)
        return std::nullopt;
      IVPhi = P;
      CompareNext = false;
    } else {
      return std::nullopt;
    }

    if (StepAP.isZero() || StepAP.getBitWidth() != BoundCI->getBitWidth())
      return std::nullopt;

    SmallVector<APInt, 4> InitVals;
    bool SawLatchEdge = false;
    for (unsigned I = 0, E = IVPhi->getNumIncomingValues(); I != E; ++I) {
      BasicBlock *PredBB = IVPhi->getIncomingBlock(I);
      if (L->contains(PredBB)) {
        if (PredBB != Latch)
          return std::nullopt;
        SawLatchEdge = true;
        continue;
      }
      auto *InitCI = dyn_cast<ConstantInt>(IVPhi->getIncomingValue(I));
      if (!InitCI || InitCI->getBitWidth() != BoundCI->getBitWidth())
        return std::nullopt;
      if (InitVals.size() >= 4)
        return std::nullopt;
      InitVals.push_back(InitCI->getValue());
    }
    if (!SawLatchEdge || InitVals.empty())
      return std::nullopt;

    const APInt &BoundAP = BoundCI->getValue();
    uint64_t MaxTrips = 0;
    for (const APInt &InitAP : InitVals) {
      APInt Cur = InitAP;
      bool Exited = false;
      if (HeaderExit) {
        for (uint64_t BodyIters = 0; BodyIters <= kMaxSmallLoopTrips;
             ++BodyIters) {
          bool CondRes = ICmpInst::compare(Cur, BoundAP, Pred);
          bool StaysInLoop = TrueContinues ? CondRes : !CondRes;
          if (!StaysInLoop) {
            MaxTrips = std::max(MaxTrips, BodyIters);
            Exited = true;
            break;
          }
          Cur += StepAP;
        }
      } else {
        for (uint64_t Exec = 1; Exec <= kMaxSmallLoopTrips; ++Exec) {
          APInt Next = Cur + StepAP;
          const APInt &CmpVal = CompareNext ? Next : Cur;
          bool CondRes = ICmpInst::compare(CmpVal, BoundAP, Pred);
          bool TakeBackedge = TrueContinues ? CondRes : !CondRes;
          if (!TakeBackedge) {
            MaxTrips = std::max(MaxTrips, Exec);
            Exited = true;
            break;
          }
          Cur = Next;
        }
      }
      if (!Exited)
        return std::nullopt;
    }
    return MaxTrips;
  };

  if (auto Trips = TryAnalyzeExit(Latch, /*HeaderExit=*/false))
    return Trips;
  if (Header != Latch) {
    if (auto Trips = TryAnalyzeExit(Header, /*HeaderExit=*/true))
      return Trips;
  }
  return std::nullopt;
}

// Returns true iff BB is inside a hot loop (loop depth > 1, or a depth-1 loop
// whose trip count cannot be proven <= kMaxSmallLoopTrips).
inline bool isHotLoopBlock(const llvm::BasicBlock *BB,
                           const llvm::LoopInfo &LI) {
  const llvm::Loop *L = LI.getLoopFor(BB);
  if (!L)
    return false;
  if (L->getLoopDepth() > 1)
    return true;
  return !computeSmallBoundedTripCount(L).has_value();
}

// Collects all basic blocks of F that reside inside hot loops.
inline void collectFunctionHotLoopBlocks(
    llvm::Function &F,
    llvm::SmallVectorImpl<llvm::BasicBlock *> &Out) {
  if (F.isDeclaration())
    return;
  llvm::DominatorTree DT(F);
  llvm::LoopInfo LI(DT);
  if (LI.empty())
    return;
  for (llvm::BasicBlock &BB : F) {
    if (isHotLoopBlock(&BB, LI))
      Out.push_back(&BB);
  }
}

// Transitive hot-loop callee discovery across M:
// Marks every defined function directly invoked (call or invoke) from a hot
// loop block in M, and transitively every defined function reachable through
// direct calls/invokes from those hot callees. Explicitly preserves functions
// carrying `"lyra.vm.force"` (user-annotated `#[lyra::vm]` / `LYRA_VM`).
inline void collectHotLoopCallees(
    llvm::Module &M,
    llvm::SmallPtrSetImpl<const llvm::Function *> &HotCallees) {
  llvm::SmallVector<const llvm::Function *, 32> Worklist;
  for (llvm::Function &Caller : M) {
    if (Caller.isDeclaration())
      continue;
    llvm::DominatorTree DT(Caller);
    llvm::LoopInfo LI(DT);
    if (LI.empty())
      continue;
    for (llvm::BasicBlock &BB : Caller) {
      if (!isHotLoopBlock(&BB, LI))
        continue;
      for (llvm::Instruction &I : BB) {
        const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I);
        if (!CB)
          continue;
        const llvm::Value *CalleeV = CB->getCalledOperand();
        if (!CalleeV)
          continue;
        const auto *Callee =
            llvm::dyn_cast<llvm::Function>(CalleeV->stripPointerCasts());
        if (!Callee || Callee->isDeclaration() ||
            Callee->hasFnAttribute("lyra.vm.force"))
          continue;
        if (HotCallees.insert(Callee).second)
          Worklist.push_back(Callee);
      }
    }
  }
  while (!Worklist.empty()) {
    const llvm::Function *Cur = Worklist.pop_back_val();
    for (const llvm::BasicBlock &BB : *Cur) {
      for (const llvm::Instruction &I : BB) {
        const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I);
        if (!CB)
          continue;
        const llvm::Value *CalleeV = CB->getCalledOperand();
        if (!CalleeV)
          continue;
        const auto *Callee =
            llvm::dyn_cast<llvm::Function>(CalleeV->stripPointerCasts());
        if (!Callee || Callee->isDeclaration() ||
            Callee->hasFnAttribute("lyra.vm.force"))
          continue;
        if (HotCallees.insert(Callee).second)
          Worklist.push_back(Callee);
      }
    }
  }
}

} // namespace lyra

#endif // LYRA_LOOP_ANALYSIS_H
