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
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"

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
// Mirrors collectHotLoopCallees: originally loop-free flattened functions
// (`lyra.flatten.acyclic`) and virtualized interpreter loops (`lyra.vm`)
// carry synthetic dispatcher back-edges that are not source hot loops.
inline void collectFunctionHotLoopBlocks(
    llvm::Function &F,
    llvm::SmallVectorImpl<llvm::BasicBlock *> &Out) {
  if (F.isDeclaration() || F.hasFnAttribute("lyra.flatten.acyclic") ||
      F.hasFnAttribute("lyra.vm"))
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

inline constexpr unsigned kMaxVtableWalkDepth = 4;
inline constexpr size_t kMaxVtableEntriesPerGlobal = 256;
inline constexpr size_t kMaxVtableAddressPoints = 16;
inline constexpr size_t kMaxVtableMatchesPerSite = 32;
inline constexpr unsigned kMaxProvenanceDepth = 6;
inline constexpr size_t kMaxProvenanceVisited = 32;
inline constexpr unsigned kMaxCallersPerLocalArg = 8;

inline bool isLyraSyntheticTableName(llvm::StringRef Name) {
  return Name.starts_with("llvm.") || Name.starts_with("lyra_") ||
         Name.starts_with(".lyra") || Name.starts_with("__lyra_");
}

// Strips pointer casts and constant-offset GEPs, returning the underlying base
// pointer and the accumulated constant byte offset (or std::nullopt if any
// traversed GEP uses a dynamic index).
inline std::pair<const llvm::Value *, std::optional<int64_t>>
stripConstByteOffset(const llvm::Value *Ptr, const llvm::DataLayout &DL) {
  using namespace llvm;
  int64_t TotalOff = 0;
  bool HasDynamic = false;
  for (unsigned Steps = 0; Steps < 16 && Ptr; ++Steps) {
    Ptr = Ptr->stripPointerCasts();
    if (const auto *GEP = dyn_cast<GEPOperator>(Ptr)) {
      unsigned IdxBits = DL.getIndexSizeInBits(GEP->getPointerAddressSpace());
      APInt StepOff(IdxBits, 0);
      if (!HasDynamic && GEP->accumulateConstantOffset(DL, StepOff) &&
          StepOff.getSignificantBits() <= 64) {
        int64_t Delta = StepOff.getSExtValue();
        if ((Delta > 0 && TotalOff > INT64_MAX - Delta) ||
            (Delta < 0 && TotalOff < INT64_MIN - Delta)) {
          HasDynamic = true;
        } else {
          TotalOff += Delta;
        }
      } else {
        HasDynamic = true;
      }
      Ptr = GEP->getPointerOperand();
      continue;
    }
    break;
  }
  if (HasDynamic)
    return {Ptr, std::nullopt};
  return {Ptr, TotalOff};
}

// Bounded read-only index of immutable module constant tables (Rust `dyn Trait`
// vtables, C++ Itanium `_ZTV` / MSVC `??_7` vtables, and constant function
// pointer tables) mapping byte offsets -> defined functions.
struct VtableSlotIndex {
  struct TableInfo {
    const llvm::GlobalVariable *GV = nullptr;
    llvm::SmallVector<uint64_t, 4> AddressPoints;
    llvm::SmallVector<std::pair<uint64_t, const llvm::Function *>, 16> Entries;
  };

  llvm::SmallVector<TableInfo, 32> Tables;
  llvm::DenseMap<const llvm::GlobalVariable *, size_t> ByGlobal;
  uint64_t PtrSize = 8;

  static void extractConstFunctions(
      const llvm::Constant *C, uint64_t BaseOff, const llvm::DataLayout &DL,
      llvm::SmallVectorImpl<std::pair<uint64_t, const llvm::Function *>> &Out,
      unsigned Depth) {
    using namespace llvm;
    if (!C || Depth > kMaxVtableWalkDepth ||
        Out.size() >= kMaxVtableEntriesPerGlobal)
      return;
    if (const auto *Fn = dyn_cast<Function>(C->stripPointerCasts())) {
      if (!Fn->isDeclaration())
        Out.emplace_back(BaseOff, Fn);
      return;
    }
    if (const auto *CS = dyn_cast<ConstantStruct>(C)) {
      const StructLayout *SL = DL.getStructLayout(CS->getType());
      for (unsigned I = 0, E = CS->getNumOperands(); I != E; ++I) {
        extractConstFunctions(CS->getOperand(I),
                              BaseOff + SL->getElementOffset(I), DL, Out,
                              Depth + 1);
        if (Out.size() >= kMaxVtableEntriesPerGlobal)
          break;
      }
      return;
    }
    if (const auto *CA = dyn_cast<ConstantArray>(C)) {
      uint64_t ElemSz = DL.getTypeAllocSize(CA->getType()->getElementType());
      unsigned E = std::min<unsigned>(CA->getNumOperands(), 256u);
      for (unsigned I = 0; I != E; ++I) {
        extractConstFunctions(CA->getOperand(I), BaseOff + I * ElemSz, DL, Out,
                              Depth + 1);
        if (Out.size() >= kMaxVtableEntriesPerGlobal)
          break;
      }
    }
  }

  static void addUniqueOff(llvm::SmallVectorImpl<uint64_t> &Vec, uint64_t Off) {
    if (Vec.size() >= kMaxVtableAddressPoints)
      return;
    if (std::find(Vec.begin(), Vec.end(), Off) == Vec.end())
      Vec.push_back(Off);
  }

  explicit VtableSlotIndex(const llvm::Module &M) {
    using namespace llvm;
    const DataLayout &DL = M.getDataLayout();
    PtrSize = DL.getPointerSize(0);
    if (PtrSize == 0)
      PtrSize = 8;

    for (const GlobalVariable &GV : M.globals()) {
      if (!GV.isConstant() || !GV.hasInitializer())
        continue;
      if (isLyraSyntheticTableName(GV.getName()))
        continue;
      if (GV.hasLocalLinkage() && GV.use_empty())
        continue;

      TableInfo Info;
      Info.GV = &GV;
      extractConstFunctions(GV.getInitializer(), 0, DL, Info.Entries, 0);
      if (Info.Entries.empty())
        continue;

      unsigned UserBudget = 128;
      for (const User *U : GV.users()) {
        if (UserBudget-- == 0)
          break;
        if (const auto *GEP = dyn_cast<GEPOperator>(U)) {
          if (GEP->getPointerOperand() == &GV) {
            unsigned IdxBits =
                DL.getIndexSizeInBits(GEP->getPointerAddressSpace());
            APInt Off(IdxBits, 0);
            if (GEP->accumulateConstantOffset(DL, Off) && !Off.isNegative() &&
                Off.getActiveBits() <= 64) {
              addUniqueOff(Info.AddressPoints, Off.getZExtValue());
              continue;
            }
          }
        }
        addUniqueOff(Info.AddressPoints, 0);
      }

      // Support cross-TU C++ Itanium (`_ZTV`) and MSVC (`??_7`) vtables even
      // when the constructor storing the vptr lives in another translation unit.
      StringRef Name = GV.getName();
      if (Name.starts_with("_ZTV") || Name.starts_with("__ZTV")) {
        uint64_t ItaniumBase = 2 * PtrSize;
        for (const auto &Entry : Info.Entries) {
          if (Entry.first >= ItaniumBase) {
            addUniqueOff(Info.AddressPoints, ItaniumBase);
            break;
          }
        }
      } else if (Name.starts_with("??_7")) {
        addUniqueOff(Info.AddressPoints, 0);
        addUniqueOff(Info.AddressPoints, PtrSize);
      }
      if (Info.AddressPoints.empty() && !GV.hasLocalLinkage())
        addUniqueOff(Info.AddressPoints, 0);
      if (Info.AddressPoints.empty())
        continue;

      ByGlobal[&GV] = Tables.size();
      Tables.push_back(std::move(Info));
    }
  }

  static const llvm::Function *lookupEntry(const TableInfo &TI,
                                           uint64_t ByteOff) {
    for (const auto &E : TI.Entries) {
      if (E.first == ByteOff)
        return E.second;
    }
    return nullptr;
  }

  bool matchVtableSlot(
      uint64_t SlotOff, const llvm::FunctionType *FTy,
      llvm::SmallVectorImpl<const llvm::Function *> &Out) const {
    if (!FTy)
      return false;
    llvm::SmallVector<const llvm::Function *, 8> Matches;
    llvm::SmallPtrSet<const llvm::Function *, 16> Seen;
    for (const TableInfo &TI : Tables) {
      for (uint64_t BaseOff : TI.AddressPoints) {
        if (BaseOff > UINT64_MAX - SlotOff)
          continue;
        if (const llvm::Function *Cand = lookupEntry(TI, BaseOff + SlotOff)) {
          if (Cand->getFunctionType() == FTy && Seen.insert(Cand).second) {
            Matches.push_back(Cand);
            if (Matches.size() > kMaxVtableMatchesPerSite)
              return false;
          }
        }
      }
    }
    if (Matches.empty())
      return false;
    Out.append(Matches.begin(), Matches.end());
    return true;
  }
};

// Trace a vtable base pointer backward through casts/GEPs, selects, PHIs,
// local-function call arguments, and local alloca stores to exact `(GV, Off)`
// pairs when statically known.
inline void traceKnownVtableBase(
    const llvm::Value *V, const llvm::DataLayout &DL,
    const VtableSlotIndex &Idx,
    llvm::SmallVectorImpl<std::pair<const llvm::GlobalVariable *, uint64_t>>
        &Out,
    unsigned Depth, llvm::SmallPtrSetImpl<const llvm::Value *> &Visited) {
  using namespace llvm;
  if (!V || Depth >= kMaxProvenanceDepth ||
      Visited.size() >= kMaxProvenanceVisited || !Visited.insert(V).second)
    return;
  auto [Base, OffOpt] = stripConstByteOffset(V, DL);
  if (!Base)
    return;
  if (const auto *GV = dyn_cast<GlobalVariable>(Base)) {
    if (OffOpt.has_value() && *OffOpt >= 0 && Idx.ByGlobal.count(GV))
      Out.emplace_back(GV, static_cast<uint64_t>(*OffOpt));
    return;
  }
  if (!OffOpt.has_value() || *OffOpt != 0)
    return;
  if (const auto *Sel = dyn_cast<SelectInst>(Base)) {
    traceKnownVtableBase(Sel->getTrueValue(), DL, Idx, Out, Depth + 1, Visited);
    traceKnownVtableBase(Sel->getFalseValue(), DL, Idx, Out, Depth + 1,
                         Visited);
    return;
  }
  if (const auto *Phi = dyn_cast<PHINode>(Base)) {
    unsigned Limit = std::min<unsigned>(Phi->getNumIncomingValues(), 8u);
    for (unsigned I = 0; I != Limit; ++I)
      traceKnownVtableBase(Phi->getIncomingValue(I), DL, Idx, Out, Depth + 1,
                           Visited);
    return;
  }
  if (const auto *Arg = dyn_cast<Argument>(Base)) {
    const Function *Parent = Arg->getParent();
    if (Parent && Parent->hasLocalLinkage()) {
      unsigned SeenCallers = 0;
      for (const User *U : Parent->users()) {
        const auto *CallerCB = dyn_cast<CallBase>(U);
        if (!CallerCB || CallerCB->getCalledFunction() != Parent)
          continue;
        if (Arg->getArgNo() < CallerCB->arg_size()) {
          traceKnownVtableBase(CallerCB->getArgOperand(Arg->getArgNo()), DL,
                               Idx, Out, Depth + 1, Visited);
        }
        if (++SeenCallers >= kMaxCallersPerLocalArg)
          break;
      }
    }
    return;
  }
  if (const auto *LI = dyn_cast<LoadInst>(Base)) {
    auto [SlotBase, SlotOff] =
        stripConstByteOffset(LI->getPointerOperand(), DL);
    if (const auto *AI = dyn_cast<AllocaInst>(SlotBase)) {
      if (SlotOff.has_value()) {
        unsigned Stores = 0;
        for (const User *U : AI->users()) {
          if (const auto *SI = dyn_cast<StoreInst>(U)) {
            if (SI->getPointerOperand()->stripPointerCasts() == AI &&
                *SlotOff == 0) {
              traceKnownVtableBase(SI->getValueOperand(), DL, Idx, Out,
                                   Depth + 1, Visited);
              if (++Stores >= 8)
                break;
            }
          } else if (const auto *GEP = dyn_cast<GEPOperator>(U)) {
            auto [GBase, GOff] = stripConstByteOffset(GEP, DL);
            if (GBase == AI && GOff == SlotOff) {
              for (const User *GU : GEP->users()) {
                if (const auto *SI = dyn_cast<StoreInst>(GU)) {
                  if (SI->getPointerOperand() == GEP) {
                    traceKnownVtableBase(SI->getValueOperand(), DL, Idx, Out,
                                         Depth + 1, Visited);
                    if (++Stores >= 8)
                      break;
                  }
                }
              }
            }
          }
          if (Stores >= 8)
            break;
        }
      }
    }
  }
}

// Resolve direct and bounded indirect call targets (select/PHI/alloca/local-arg
// callbacks, constant fn-ptr tables, and Rust `dyn Trait` / C++ `virtual`
// vtable slot loads). Sets `ResolvedAny = true` iff at least one target (even
// an external declaration) was resolved.
inline void resolveCallTargets(
    const llvm::CallBase *CB, const llvm::Module &M,
    const VtableSlotIndex &Idx,
    llvm::SmallVectorImpl<const llvm::Function *> &Out, bool &ResolvedAny) {
  using namespace llvm;
  ResolvedAny = false;
  if (!CB || CB->isInlineAsm() ||
      CB->getIntrinsicID() != Intrinsic::not_intrinsic)
    return;
  const Value *CalleeV = CB->getCalledOperand();
  if (!CalleeV)
    return;

  const DataLayout &DL = M.getDataLayout();
  const FunctionType *FTy = CB->getFunctionType();
  SmallPtrSet<const Function *, 8> SeenFns;
  auto AddFn = [&](const Function *F) {
    if (!F)
      return;
    ResolvedAny = true;
    if (!F->isDeclaration() && SeenFns.insert(F).second)
      Out.push_back(F);
  };

  SmallPtrSet<const Value *, 32> Visited;
  auto Trace = [&](auto &Self, const Value *V, unsigned Depth) -> void {
    if (!V || Depth >= kMaxProvenanceDepth ||
        Visited.size() >= kMaxProvenanceVisited || !Visited.insert(V).second)
      return;
    V = V->stripPointerCasts();
    if (const auto *Fn = dyn_cast<Function>(V)) {
      AddFn(Fn);
      return;
    }
    if (const auto *Sel = dyn_cast<SelectInst>(V)) {
      Self(Self, Sel->getTrueValue(), Depth + 1);
      Self(Self, Sel->getFalseValue(), Depth + 1);
      return;
    }
    if (const auto *Phi = dyn_cast<PHINode>(V)) {
      unsigned Limit = std::min<unsigned>(Phi->getNumIncomingValues(), 8u);
      for (unsigned I = 0; I != Limit; ++I)
        Self(Self, Phi->getIncomingValue(I), Depth + 1);
      return;
    }
    if (const auto *Arg = dyn_cast<Argument>(V)) {
      const Function *Parent = Arg->getParent();
      if (Parent && Parent->hasLocalLinkage()) {
        unsigned SeenCallers = 0;
        for (const User *U : Parent->users()) {
          const auto *CallerCB = dyn_cast<CallBase>(U);
          if (!CallerCB || CallerCB->getCalledFunction() != Parent)
            continue;
          if (Arg->getArgNo() < CallerCB->arg_size())
            Self(Self, CallerCB->getArgOperand(Arg->getArgNo()), Depth + 1);
          if (++SeenCallers >= kMaxCallersPerLocalArg)
            break;
        }
      }
      return;
    }
    if (const auto *LI = dyn_cast<LoadInst>(V)) {
      auto [Base, OffOpt] = stripConstByteOffset(LI->getPointerOperand(), DL);
      if (!Base)
        return;
      // Case A: direct or indexed load from a constant function-pointer table.
      if (const auto *GV = dyn_cast<GlobalVariable>(Base)) {
        auto It = Idx.ByGlobal.find(GV);
        if (It != Idx.ByGlobal.end()) {
          const auto &TI = Idx.Tables[It->second];
          if (OffOpt.has_value() && *OffOpt >= 0) {
            if (const Function *Fn =
                    VtableSlotIndex::lookupEntry(TI, static_cast<uint64_t>(*OffOpt))) {
              AddFn(Fn);
            }
          } else {
            // Dynamic index into a constant fn-ptr table (`fn_tbl[i]`).
            unsigned Added = 0;
            for (const auto &E : TI.Entries) {
              if (E.second->getFunctionType() == FTy) {
                AddFn(E.second);
                if (++Added >= kMaxVtableMatchesPerSite)
                  break;
              }
            }
          }
        }
        return;
      }
      // Case B: load from a local stack slot (`AllocaInst`).
      if (const auto *AI = dyn_cast<AllocaInst>(Base)) {
        if (OffOpt.has_value()) {
          unsigned Stores = 0;
          for (const User *U : AI->users()) {
            if (const auto *SI = dyn_cast<StoreInst>(U)) {
              if (SI->getPointerOperand()->stripPointerCasts() == AI &&
                  *OffOpt == 0) {
                Self(Self, SI->getValueOperand(), Depth + 1);
                if (++Stores >= 8)
                  break;
              }
            } else if (const auto *GEP = dyn_cast<GEPOperator>(U)) {
              auto [GBase, GOff] = stripConstByteOffset(GEP, DL);
              if (GBase == AI && GOff == OffOpt) {
                for (const User *GU : GEP->users()) {
                  if (const auto *SI = dyn_cast<StoreInst>(GU)) {
                    if (SI->getPointerOperand() == GEP) {
                      Self(Self, SI->getValueOperand(), Depth + 1);
                      if (++Stores >= 8)
                        break;
                    }
                  }
                }
              }
            }
            if (Stores >= 8)
              break;
          }
        }
        return;
      }
      // Case C: vtable slot load (`load ptr, gep %vptr, ConstByteOff`).
      if (OffOpt.has_value() && *OffOpt >= 0) {
        uint64_t SlotOff = static_cast<uint64_t>(*OffOpt);
        SmallVector<std::pair<const GlobalVariable *, uint64_t>, 4> KnownVts;
        SmallPtrSet<const Value *, 32> VtVisited;
        traceKnownVtableBase(Base, DL, Idx, KnownVts, 0, VtVisited);
        if (!KnownVts.empty()) {
          for (const auto &[GV, BaseOff] : KnownVts) {
            auto It = Idx.ByGlobal.find(GV);
            if (It == Idx.ByGlobal.end() || BaseOff > UINT64_MAX - SlotOff)
              continue;
            if (const Function *Fn = VtableSlotIndex::lookupEntry(
                    Idx.Tables[It->second], BaseOff + SlotOff)) {
              AddFn(Fn);
            }
          }
          return;
        }
        // Opaque vtable pointer (e.g., `&[Box<dyn Trait>]` slice load, C++
        // `load ptr, %obj`, or fat-pointer argument): match constant module
        // vtables at exact aligned byte offset + exact `FunctionType`.
        bool PlausibleVtableBase = isa<LoadInst>(Base) || isa<Argument>(Base) ||
                                   isa<ExtractValueInst>(Base) ||
                                   isa<PHINode>(Base) ||
                                   isa<SelectInst>(Base) || isa<CallBase>(Base);
        if (PlausibleVtableBase && (SlotOff % Idx.PtrSize) == 0) {
          SmallVector<const Function *, 8> Matches;
          if (Idx.matchVtableSlot(SlotOff, FTy, Matches)) {
            for (const Function *Cand : Matches)
              AddFn(Cand);
          }
        }
      }
    }
  };

  Trace(Trace, CalleeV, 0);
}

// Transitive hot-loop callee discovery across M:
// Marks every defined function invoked (directly, or through bounded vtable /
// constant-fn-ptr / local-callback provenance) from a hot loop block in M, and
// transitively every defined function reachable from those hot callees.
// Explicitly preserves functions carrying `"lyra.vm.force"` (`#[lyra::vm]` /
// `LYRA_VM`).
inline void collectHotLoopCallees(
    llvm::Module &M,
    llvm::SmallPtrSetImpl<const llvm::Function *> &HotCallees) {
  VtableSlotIndex Idx(M);
  llvm::SmallVector<const llvm::Function *, 32> Worklist;
  auto Enqueue = [&](const llvm::Function *Callee) {
    if (!Callee || Callee->isDeclaration() ||
        Callee->hasFnAttribute("lyra.vm.force"))
      return;
    if (HotCallees.insert(Callee).second)
      Worklist.push_back(Callee);
  };

  for (llvm::Function &Caller : M) {
    if (Caller.isDeclaration())
      continue;
    // Skip synthetic dispatcher/interpreter loops generated by flattening or
    // virtualization; genuine pre-VM source hot-loop callees are snapshotted
    // via `lyra.hot_loop_callee` / `lyra.pf.hot_callee` before virtualization.
    if (Caller.hasFnAttribute("lyra.flatten.acyclic") ||
        Caller.hasFnAttribute("lyra.vm"))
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
        llvm::SmallVector<const llvm::Function *, 8> Targets;
        bool ResolvedAny = false;
        resolveCallTargets(CB, M, Idx, Targets, ResolvedAny);
        for (const llvm::Function *Callee : Targets)
          Enqueue(Callee);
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
        llvm::SmallVector<const llvm::Function *, 8> Targets;
        bool ResolvedAny = false;
        resolveCallTargets(CB, M, Idx, Targets, ResolvedAny);
        for (const llvm::Function *Callee : Targets)
          Enqueue(Callee);
      }
    }
  }
}

// Transitive hot-loop AND recursive-cycle callee discovery for expensive
// RSA-512 point-function gating (`__lyra_pf_check`, `__lyra_pf_memeq`,
// `__lyra_pf_dyneq_spn`). Unlike `collectHotLoopCallees`, this intentionally
// includes `"lyra.vm.force"` functions (forcing virtualization must not force
// 512-bit modular exponentiation into an inner loop) and functions participating
// in or reachable from recursive call-graph cycles (e.g. recursive DFS).
inline void collectPointFunctionHotCallees(
    const llvm::Module &M,
    llvm::SmallPtrSetImpl<const llvm::Function *> &HotCallees) {
  VtableSlotIndex Idx(M);
  llvm::DenseMap<const llvm::Function *,
                 llvm::SmallVector<const llvm::Function *, 8>>
      Adj;
  llvm::SmallVector<const llvm::Function *, 32> Worklist;
  auto Enqueue = [&](const llvm::Function *Callee) {
    if (!Callee || Callee->isDeclaration())
      return;
    if (HotCallees.insert(Callee).second)
      Worklist.push_back(Callee);
  };

  for (const llvm::Function &Caller : M) {
    if (Caller.isDeclaration())
      continue;
    auto &Edges = Adj[&Caller];
    llvm::SmallPtrSet<const llvm::Function *, 8> SeenEdge;
    bool CheckLoops = !Caller.hasFnAttribute("lyra.flatten.acyclic") &&
                      !Caller.hasFnAttribute("lyra.vm");
    std::optional<llvm::DominatorTree> DT;
    std::optional<llvm::LoopInfo> LI;
    if (CheckLoops) {
      DT.emplace(const_cast<llvm::Function &>(Caller));
      LI.emplace(*DT);
      if (LI->empty())
        CheckLoops = false;
    }
    for (const llvm::BasicBlock &BB : Caller) {
      bool InHot = CheckLoops && isHotLoopBlock(&BB, *LI);
      for (const llvm::Instruction &I : BB) {
        const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I);
        if (!CB)
          continue;
        llvm::SmallVector<const llvm::Function *, 8> Targets;
        bool ResolvedAny = false;
        resolveCallTargets(CB, M, Idx, Targets, ResolvedAny);
        for (const llvm::Function *Callee : Targets) {
          if (!Callee || Callee->isDeclaration())
            continue;
          if (SeenEdge.insert(Callee).second)
            Edges.push_back(Callee);
          if (InHot)
            Enqueue(Callee);
        }
      }
    }
  }

  // Detect self- and mutual-recursion cycles via iterative 3-color DFS on the
  // resolved module call graph. Every node on a cycle (and everything it
  // transitively calls) executes repeatedly and must not incur RSA-512 cost.
  llvm::DenseMap<const llvm::Function *, uint8_t> Color;
  llvm::SmallVector<const llvm::Function *, 32> Stack;
  llvm::SmallVector<std::pair<const llvm::Function *, size_t>, 32> Frames;
  for (const llvm::Function &Root : M) {
    if (Root.isDeclaration() || Color.lookup(&Root) != 0)
      continue;
    Color[&Root] = 1;
    Stack.push_back(&Root);
    Frames.push_back({&Root, 0});
    while (!Frames.empty()) {
      auto &[Cur, NextIdx] = Frames.back();
      auto It = Adj.find(Cur);
      if (It == Adj.end() || NextIdx >= It->second.size()) {
        Color[Cur] = 2;
        Stack.pop_back();
        Frames.pop_back();
        continue;
      }
      const llvm::Function *Dst = It->second[NextIdx++];
      uint8_t DstColor = Color.lookup(Dst);
      if (DstColor == 1) {
        // Mark every function on the active cycle from `Dst` up to top of stack.
        for (size_t K = Stack.size(); K != 0; --K) {
          const llvm::Function *OnCycle = Stack[K - 1];
          Enqueue(OnCycle);
          if (OnCycle == Dst)
            break;
        }
      } else if (DstColor == 0) {
        Color[Dst] = 1;
        Stack.push_back(Dst);
        Frames.push_back({Dst, 0});
      }
    }
  }

  while (!Worklist.empty()) {
    const llvm::Function *Cur = Worklist.pop_back_val();
    auto It = Adj.find(Cur);
    if (It == Adj.end())
      continue;
    for (const llvm::Function *Callee : It->second)
      Enqueue(Callee);
  }
}

// Collect defined functions whose hot loops contain at least one indirect
// non-intrinsic, non-inline-asm call whose callee cannot be resolved by
// bounded local/vtable provenance (for `lyra inspect` advisories).
inline void collectUnresolvedHotLoopIndirectCallers(
    const llvm::Module &M,
    llvm::SmallPtrSetImpl<const llvm::Function *> &OutCallers) {
  VtableSlotIndex Idx(M);
  for (const llvm::Function &Caller : M) {
    if (Caller.isDeclaration())
      continue;
    llvm::DominatorTree DT(const_cast<llvm::Function &>(Caller));
    llvm::LoopInfo LI(DT);
    if (LI.empty())
      continue;
    bool FoundUnresolved = false;
    for (const llvm::BasicBlock &BB : Caller) {
      if (!isHotLoopBlock(&BB, LI))
        continue;
      for (const llvm::Instruction &I : BB) {
        const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I);
        if (!CB || CB->isInlineAsm() ||
            CB->getIntrinsicID() != llvm::Intrinsic::not_intrinsic)
          continue;
        const llvm::Value *CalleeV = CB->getCalledOperand();
        if (!CalleeV ||
            llvm::isa<llvm::Function>(CalleeV->stripPointerCasts()))
          continue;
        llvm::SmallVector<const llvm::Function *, 8> Targets;
        bool ResolvedAny = false;
        resolveCallTargets(CB, M, Idx, Targets, ResolvedAny);
        if (!ResolvedAny) {
          // Ignore trivial Rust/C++ vtable drop-slot calls (`void(ptr)` loaded
          // at offset 0 of a vtable pointer) when the module contains vtables
          // whose offset-0 drop slot is null (no non-trivial `Drop` impl).
          bool IsTrivialVtableDrop = false;
          if (!Idx.Tables.empty()) {
            const llvm::FunctionType *FTy = CB->getFunctionType();
            if (FTy && FTy->getReturnType()->isVoidTy() &&
                FTy->getNumParams() == 1 &&
                FTy->getParamType(0)->isPointerTy()) {
              if (const auto *LI =
                      llvm::dyn_cast<llvm::LoadInst>(CalleeV->stripPointerCasts())) {
                auto [Base, OffOpt] =
                    stripConstByteOffset(LI->getPointerOperand(), M.getDataLayout());
                if (OffOpt.has_value() && *OffOpt == 0 &&
                    (llvm::isa<llvm::LoadInst>(Base) ||
                     llvm::isa<llvm::Argument>(Base) ||
                     llvm::isa<llvm::ExtractValueInst>(Base))) {
                  IsTrivialVtableDrop = true;
                }
              }
            }
          }
          if (!IsTrivialVtableDrop) {
            FoundUnresolved = true;
            break;
          }
        }
      }
      if (FoundUnresolved)
        break;
    }
    if (FoundUnresolved)
      OutCallers.insert(&Caller);
  }
}

} // namespace lyra

#endif // LYRA_LOOP_ANALYSIS_H
