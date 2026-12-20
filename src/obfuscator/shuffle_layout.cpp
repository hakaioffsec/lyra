// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "startup_analysis.h"
#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/CBindingWrapping.h"
#include <cstdint>
#include <iterator>

using namespace llvm;

namespace {
constexpr size_t MaxShuffledFunctions = 64;
constexpr size_t MaxRunLength = 64;
constexpr uint64_t MaxMovedPerFunction = 256;
constexpr uint64_t MaxMovedPerModule = 2048;

struct ShuffleLayoutStats {
  uint64_t functions_reordered;
  uint64_t instructions_reordered;
  uint64_t runs_reordered;
};

uint64_t nextRand(uint64_t &State) {
  State += 0x9e3779b97f4a7c15ULL;
  uint64_t Z = State;
  Z = (Z ^ (Z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  Z = (Z ^ (Z >> 27)) * 0x94d049bb133111ebULL;
  return Z ^ (Z >> 31);
}

bool excludedName(StringRef Name) {
  return Name.starts_with("llvm.") || Name.starts_with("lyra_") ||
         Name.starts_with("__lyra");
}

bool eligibleFunctionForOrder(const Function &F,
                              const SmallPtrSetImpl<const Value *> &Startup) {
  if (F.isDeclaration() || F.hasComdat() || F.hasSection() ||
      F.isWeakForLinker() || F.hasAvailableExternallyLinkage() ||
      excludedName(F.getName()) || Startup.contains(&F))
    return false;
  if (F.hasFnAttribute("lyra.no_obfuscate") ||
      F.hasFnAttribute("lyra.runtime") || F.hasFnAttribute("lyra.vm") ||
      F.hasFnAttribute(Attribute::OptimizeNone))
    return false;
  return true;
}

bool eligibleFunctionForScheduling(const Function &F) {
  if (F.isDeclaration() || F.hasComdat() || F.isWeakForLinker() ||
      F.hasAvailableExternallyLinkage() || excludedName(F.getName()))
    return false;
  if (F.hasFnAttribute("lyra.no_obfuscate") ||
      F.hasFnAttribute("lyra.runtime") || F.hasFnAttribute("lyra.vm") ||
      F.hasFnAttribute("thunk") ||
      F.hasFnAttribute(Attribute::OptimizeNone) ||
      F.hasFnAttribute(Attribute::Naked) ||
      F.hasFnAttribute(Attribute::ReturnsTwice) ||
      F.hasFnAttribute(Attribute::Convergent) ||
      F.hasFnAttribute(Attribute::NoDuplicate) ||
      F.hasFnAttribute(Attribute::PresplitCoroutine))
    return false;
  return true;
}

bool isPureSchedulable(const Instruction &I) {
  if (I.hasDbgRecords() || I.mayHaveSideEffects() ||
      I.mayReadOrWriteMemory() || I.mayThrow())
    return false;
  Type *T = I.getType();
  if (!T->isIntegerTy() && !T->isPointerTy())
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
  case Instruction::ICmp:
  case Instruction::Select:
  case Instruction::ZExt:
  case Instruction::SExt:
  case Instruction::Trunc:
    return true;
  default:
    return false;
  }
}

uint64_t scheduleRun(SmallVectorImpl<Instruction *> &Run, uint64_t &Rng,
                     uint64_t Budget) {
  const size_t N = Run.size();
  if (N < 2 || N > MaxRunLength)
    return 0;

  SmallDenseMap<const Instruction *, unsigned, 64> IndexOf;
  for (unsigned I = 0; I < N; ++I)
    IndexOf.insert({Run[I], I});

  SmallVector<SmallVector<unsigned, 4>, 64> Dependents(N);
  SmallVector<unsigned, 64> InDegree(N, 0);
  for (unsigned U = 0; U < N; ++U) {
    SmallVector<unsigned, 4> SeenPreds;
    for (const Use &Op : Run[U]->operands()) {
      auto *Prod = dyn_cast<Instruction>(Op.get());
      if (!Prod)
        continue;
      auto It = IndexOf.find(Prod);
      if (It == IndexOf.end() || It->second >= U)
        continue;
      unsigned P = It->second;
      bool Dup = false;
      for (unsigned Prev : SeenPreds)
        if (Prev == P) {
          Dup = true;
          break;
        }
      if (!Dup) {
        SeenPreds.push_back(P);
        Dependents[P].push_back(U);
        ++InDegree[U];
      }
    }
  }

  SmallVector<unsigned, 64> Ready;
  for (unsigned I = 0; I < N; ++I)
    if (InDegree[I] == 0)
      Ready.push_back(I);

  SmallVector<unsigned, 64> Order;
  Order.reserve(N);
  while (!Ready.empty()) {
    size_t Pick = static_cast<size_t>(nextRand(Rng) % Ready.size());
    unsigned U = Ready[Pick];
    Ready.erase(Ready.begin() + Pick);
    Order.push_back(U);
    for (unsigned V : Dependents[U])
      if (--InDegree[V] == 0)
        Ready.push_back(V);
  }
  if (Order.size() != N)
    return 0;

  uint64_t Moved = 0;
  for (unsigned Pos = 0; Pos < N; ++Pos)
    if (Order[Pos] != Pos)
      ++Moved;
  if (Moved == 0 || Moved > Budget)
    return 0;

  // Run contains only non-terminator pure instructions, so std::next(back)
  // is always a valid anchor instruction (at worst the block's terminator).
  BasicBlock::iterator Anchor = std::next(Run.back()->getIterator());
  for (unsigned Idx : Order)
    Run[Idx]->moveBefore(Anchor);
  return Moved;
}
} // namespace

extern "C" int32_t lyra_shuffle_layout(LLVMModuleRef MRef, uint64_t Seed,
                                       ShuffleLayoutStats *Stats) {
  if (!MRef || !Stats)
    return -1;
  *Stats = {};
  Module &M = *unwrap(MRef);
  uint64_t Rng = Seed ^ 0xa0761d6478bd642fULL;

  // 1. Seeded module-level function-order permutation (preserving startup,
  // COMDAT, explicit-section, weak/ODR, runtime, and excluded functions).
  SmallVector<const Value *, 32> Roots;
  lyra::startupRoots(M, "lyra.no_shuffle_layout", Roots);
  SmallPtrSet<const Value *, 32> Startup;
  lyra::reachable(Roots, Startup);

  SmallVector<Function *, 64> AllFuncs;
  SmallVector<size_t, 64> EligibleSlots;
  SmallVector<Function *, 64> EligibleFuncs;
  for (Function &F : M) {
    const size_t Slot = AllFuncs.size();
    AllFuncs.push_back(&F);
    if (EligibleSlots.size() < MaxShuffledFunctions &&
        eligibleFunctionForOrder(F, Startup)) {
      EligibleSlots.push_back(Slot);
      EligibleFuncs.push_back(&F);
    }
  }
  if (EligibleFuncs.size() >= 2) {
    SmallVector<Function *, 64> Permuted = EligibleFuncs;
    for (size_t I = Permuted.size() - 1; I > 0; --I) {
      size_t J = static_cast<size_t>(nextRand(Rng) % (I + 1));
      std::swap(Permuted[I], Permuted[J]);
    }
    uint64_t MovedFns = 0;
    for (size_t I = 0; I < Permuted.size(); ++I) {
      if (Permuted[I] != EligibleFuncs[I])
        ++MovedFns;
      AllFuncs[EligibleSlots[I]] = Permuted[I];
    }
    if (MovedFns == 0) {
      std::swap(Permuted[0], Permuted[1]);
      AllFuncs[EligibleSlots[0]] = Permuted[0];
      AllFuncs[EligibleSlots[1]] = Permuted[1];
      MovedFns = 2;
    }
    auto &FnList = M.getFunctionList();
    for (Function *F : AllFuncs)
      FnList.splice(FnList.end(), FnList, F->getIterator());
    Stats->functions_reordered = MovedFns;
  }

  // 2. Bounded intra-block dependency-preserving instruction scheduling.
  uint64_t ModuleMoved = 0;
  for (Function &F : M) {
    if (ModuleMoved >= MaxMovedPerModule)
      break;
    if (!eligibleFunctionForScheduling(F))
      continue;
    uint64_t FnMoved = 0;
    for (BasicBlock &BB : F) {
      if (FnMoved >= MaxMovedPerFunction || ModuleMoved >= MaxMovedPerModule)
        break;
      if (BB.isEHPad())
        continue;
      SmallVector<Instruction *, 64> Run;
      auto Flush = [&]() {
        if (Run.size() >= 2) {
          uint64_t Remaining = std::min(MaxMovedPerFunction - FnMoved,
                                        MaxMovedPerModule - ModuleMoved);
          uint64_t Moved = scheduleRun(Run, Rng, Remaining);
          if (Moved > 0) {
            FnMoved += Moved;
            ModuleMoved += Moved;
            ++Stats->runs_reordered;
          }
        }
        Run.clear();
      };
      for (Instruction &I : BB) {
        if (isPureSchedulable(I)) {
          Run.push_back(&I);
          if (Run.size() == MaxRunLength)
            Flush();
        } else {
          Flush();
        }
      }
      Flush();
    }
  }
  Stats->instructions_reordered = ModuleMoved;
  return 0;
}
