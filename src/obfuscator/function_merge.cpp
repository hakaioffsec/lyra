// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "startup_analysis.h"
#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/EHPersonalities.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/Cloning.h"
#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

using namespace llvm;

namespace {
// Keep enum order and struct layout strictly in sync with function_merge.rs.
enum Reason : unsigned {
  PolicyExcluded = 0,
  NonlocalLinkage,
  StartupExcluded,
  UnsafeFunction,
  UnsupportedSignature,
  InstructionCount,
  UnsupportedUse,
  NoCalls,
  NoCompatiblePeer,
  ModuleBudget,
  ReasonCount
};

struct MergeStats {
  uint64_t considered;
  uint64_t eligible;
  uint64_t groups_created;
  uint64_t functions_merged;
  uint64_t calls_rewritten;
  uint64_t instructions_added;
  uint64_t heterogeneous_groups_created;
  uint64_t heterogeneous_functions_merged;
  uint64_t skipped[ReasonCount];
};

constexpr unsigned kMaxParams = 6;
constexpr unsigned kMaxStubParams = 10;
constexpr unsigned kMaxMergedParams = 8;
constexpr unsigned kMaxStubMergedParams = 12;
constexpr unsigned kMinInstructions = 2;
constexpr unsigned kMaxInstructions = 128;
constexpr unsigned kMaxStubInstructions = 384;
constexpr unsigned kMinGroupMembers = 2;
constexpr unsigned kMaxGroupMembers = 4;
constexpr unsigned kMaxStubGroupMembers = 8;
constexpr unsigned kMaxGroups = 4;
constexpr unsigned kMaxStubGroups = 6;
constexpr unsigned kMaxClonedInstructions = 1024;
constexpr unsigned kMaxStubClonedInstructions = 4096;

// Type-slot classification for heterogeneous signature unioning (zero bitcasts,
// zero ptrtoint/inttoptr).
constexpr unsigned kTypeSlotCount = 5;
bool isNarrowIntType(Type *T) {
  return T->isIntegerTy(1) || T->isIntegerTy(8) || T->isIntegerTy(16);
}

int typeSlotClass(Type *T, bool AllowNarrowInt = false) {
  if (T->isIntegerTy(32) || (AllowNarrowInt && isNarrowIntType(T)))
    return 0;
  if (T->isIntegerTy(64))
    return 1;
  if (T->isFloatTy())
    return 2;
  if (T->isDoubleTy())
    return 3;
  if (T->isPointerTy())
    return 4;
  return -1;
}

Type *slotClassType(LLVMContext &Ctx, unsigned Cls) {
  switch (Cls) {
  case 0:
    return Type::getInt32Ty(Ctx);
  case 1:
    return Type::getInt64Ty(Ctx);
  case 2:
    return Type::getFloatTy(Ctx);
  case 3:
    return Type::getDoubleTy(Ctx);
  case 4:
    return PointerType::get(Ctx, 0);
  default:
    llvm_unreachable("invalid slot class");
  }
}

std::string personalityTag(const Function &F) {
  if (!F.hasPersonalityFn())
    return "0";
  const Constant *Pers = F.getPersonalityFn();
  if (const auto *PF = dyn_cast<Function>(Pers->stripPointerCasts()))
    return std::string("p:") + PF->getName().str();
  std::string Out = "c:";
  raw_string_ostream OS(Out);
  Pers->printAsOperand(OS, false);
  return Out;
}

std::string returnTypeKey(const Function &F) {
  std::string Key;
  raw_string_ostream OS(Key);
  OS << static_cast<unsigned>(F.getCallingConv()) << ':' << personalityTag(F)
     << ':';
  // Promote narrow integer returns (i1/i8/i16) on internal VM entry stubs into
  // the i32 return bucket so boolean and u32 rule stubs merge together cleanly.
  if (F.hasFnAttribute("lyra.vm.entry_stub") &&
      isNarrowIntType(F.getReturnType())) {
    OS << "i32";
  } else {
    F.getReturnType()->print(OS);
  }
  return Key;
}

uint64_t nextRandom(uint64_t &State) {
  uint64_t Z = (State += UINT64_C(0x9e3779b97f4a7c15));
  Z = (Z ^ (Z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  Z = (Z ^ (Z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return Z ^ (Z >> 31);
}

bool supportedValueType(Type *T, bool AllowVoid, const DataLayout &DL,
                        bool AllowNarrowInt = false) {
  if (AllowVoid && T->isVoidTy())
    return true;
  if (T->isIntegerTy(32) || T->isIntegerTy(64) || T->isFloatTy() ||
      T->isDoubleTy() || (AllowNarrowInt && isNarrowIntType(T)))
    return true;
  if (auto *PT = dyn_cast<PointerType>(T))
    return PT->getAddressSpace() == 0 && !DL.isNonIntegralPointerType(PT);
  return false;
}

bool hasAbiParamAttr(const AttributeSet &Attrs, bool AllowExtAttrs = false) {
  return Attrs.hasAttribute(Attribute::ByVal) ||
         Attrs.hasAttribute(Attribute::StructRet) ||
         Attrs.hasAttribute(Attribute::InAlloca) ||
         Attrs.hasAttribute(Attribute::Preallocated) ||
         Attrs.hasAttribute(Attribute::SwiftError) ||
         Attrs.hasAttribute(Attribute::SwiftAsync) ||
         Attrs.hasAttribute(Attribute::Nest) ||
         (!AllowExtAttrs && Attrs.hasAttribute(Attribute::SExt)) ||
         (!AllowExtAttrs && Attrs.hasAttribute(Attribute::ZExt)) ||
         Attrs.hasAttribute(Attribute::InReg) ||
         Attrs.hasAttribute(Attribute::Returned);
}

bool supportedSignature(const Function &F, const DataLayout &DL) {
  const bool IsVmStub = F.hasFnAttribute("lyra.vm.entry_stub");
  const FunctionType *FT = F.getFunctionType();
  const unsigned ParamLimit = IsVmStub ? kMaxStubParams : kMaxParams;
  if (FT->isVarArg() || FT->getNumParams() > ParamLimit)
    return false;
  if (!supportedValueType(FT->getReturnType(), true, DL, IsVmStub))
    return false;
  const AttributeList &AL = F.getAttributes();
  if (hasAbiParamAttr(AL.getRetAttrs(), IsVmStub))
    return false;
  for (unsigned I = 0; I != FT->getNumParams(); ++I) {
    if (!supportedValueType(FT->getParamType(I), false, DL, IsVmStub))
      return false;
    if (hasAbiParamAttr(AL.getParamAttrs(I), IsVmStub))
      return false;
  }
  return true;
}

bool unsafeBody(const Function &F, unsigned &InstCount) {
  InstCount = 0;
  if (!F.hasExactDefinition() || F.isInterposable() || F.hasComdat() ||
      F.hasSection() || F.hasGC() || F.isVarArg() ||
      F.getAddressSpace() != 0 || F.hasPrefixData() || F.hasPrologueData() ||
      F.hasFnAttribute("lyra.no_obfuscate") ||
      F.hasFnAttribute("lyra.no_merge") ||
      (F.hasFnAttribute("lyra.vm") && !F.hasFnAttribute("lyra.vm.entry_stub")) ||
      F.hasFnAttribute("lyra.runtime") || F.hasFnAttribute("lyra.merge") ||
      F.getName().contains(".lyra_clone"))
    return true;
  if (F.getCallingConv() != CallingConv::C &&
      F.getCallingConv() != CallingConv::Fast &&
      F.getCallingConv() != CallingConv::Cold)
    return true;
  if (F.hasFnAttribute(Attribute::Naked) ||
      F.hasFnAttribute(Attribute::ReturnsTwice) ||
      F.hasFnAttribute(Attribute::Convergent) ||
      F.hasFnAttribute(Attribute::PresplitCoroutine) ||
      F.hasFnAttribute(Attribute::NoDuplicate) ||
      F.hasFnAttribute(Attribute::AlwaysInline) ||
      F.hasFnAttribute(Attribute::OptimizeNone) || F.hasFnAttribute("thunk"))
    return true;
  auto hasOnlyFuncletOrNoBundles = [](const CallBase &CB) -> bool {
    if (!CB.hasOperandBundles())
      return true;
    return CB.getNumOperandBundles() == 1 &&
           CB.getOperandBundleAt(0).getTagID() == LLVMContext::OB_funclet;
  };
  // Allow both Itanium EH (`landingpad`/`invoke`/`resume`) AND Windows MSVC
  // funclet EH (`catchswitch`/`catchpad`/`cleanuppad`/`catchret`/`cleanupret`
  // + `"funclet"` operand bundles) when all merged peers share the exact same
  // recognized personality function; unknown personalities and non-funclet
  // operand bundles remain fail-closed.
  bool IsFuncletPers = false;
  if (F.hasPersonalityFn()) {
    EHPersonality Pers = classifyEHPersonality(F.getPersonalityFn());
    if (Pers == EHPersonality::Unknown)
      return true;
    IsFuncletPers = isFuncletEHPersonality(Pers);
  }
  for (const BasicBlock &BB : F) {
    if (BB.hasAddressTaken())
      return true;
    if (BB.isEHPad()) {
      const Instruction *First = BB.getFirstNonPHI();
      if (!F.hasPersonalityFn())
        return true;
      if (IsFuncletPers) {
        if (!isa<FuncletPadInst, CatchSwitchInst>(First))
          return true;
      } else if (!isa<LandingPadInst>(First)) {
        return true;
      }
    }
    for (const Instruction &I : BB) {
      ++InstCount;
      if (isa<IndirectBrInst, CallBrInst, VAArgInst>(I))
        return true;
      if (isa<LandingPadInst, ResumeInst>(I) &&
          (!F.hasPersonalityFn() || IsFuncletPers))
        return true;
      if (isa<CatchPadInst, CleanupPadInst, CatchReturnInst, CleanupReturnInst,
              CatchSwitchInst>(I) &&
          (!F.hasPersonalityFn() || !IsFuncletPers))
        return true;
      if (isa<InvokeInst>(I) && !F.hasPersonalityFn())
        return true;
      if (const auto *A = dyn_cast<AllocaInst>(&I)) {
        if (!A->isStaticAlloca() || A->isUsedWithInAlloca() ||
            A->isSwiftError() || A->getAddressSpace() != 0)
          return true;
      }
      if (const auto *CB = dyn_cast<CallBase>(&I)) {
        bool PureLyraBarrier = false;
        if (CB->isInlineAsm()) {
          if (const auto *IA = dyn_cast<InlineAsm>(CB->getCalledOperand())) {
            PureLyraBarrier = IA->getAsmString().empty() &&
                              (IA->getConstraintString() == "=r,0" ||
                               IA->getConstraintString() == "=r,0,r") &&
                              !IA->hasSideEffects();
          }
        }
        if ((CB->isInlineAsm() && !PureLyraBarrier) ||
            CB->hasFnAttr(Attribute::ReturnsTwice) || CB->isConvergent() ||
            (CB->hasOperandBundles() &&
             (!IsFuncletPers || !hasOnlyFuncletOrNoBundles(*CB))))
          return true;
        if (const auto *CI = dyn_cast<CallInst>(CB))
          if (CI->isMustTailCall())
            return true;
        if (const Function *Callee = CB->getCalledFunction()) {
          if (Callee->hasFnAttribute(Attribute::ReturnsTwice))
            return true;
          StringRef N = Callee->getName();
          if (N.starts_with("llvm.coro.") || N.starts_with("llvm.eh.") ||
              N.starts_with("llvm.gc") ||
              N.starts_with("llvm.experimental.gc.") ||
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
              N.starts_with("llvm.stackaddress") ||
              N.starts_with("llvm.stackguard") ||
              N.starts_with("llvm.read_volatile_register") ||
              N.starts_with("llvm.localescape") ||
              N.starts_with("llvm.localrecover") ||
              N.starts_with("llvm.stacksave") ||
              N.starts_with("llvm.stackrestore") ||
              N.starts_with("llvm.stackprotector") ||
              N.starts_with("llvm.sponentry") ||
              N.starts_with("llvm.read_register") ||
              N.starts_with("llvm.write_register"))
            return true;
        }
      }
    }
  }
  return false;
}

Reason checkCallUses(const Function &F,
                     const SmallPtrSetImpl<const Function *> &ExcludedCallers,
                     const SmallPtrSetImpl<const Value *> &StartupExcluded) {
  unsigned CallCount = 0;
  for (const Use &U : F.uses()) {
    const auto *CB = dyn_cast<CallBase>(U.getUser());
    if (!CB || (!isa<CallInst>(CB) && !isa<InvokeInst>(CB)) ||
        !CB->isCallee(&U) || CB->getCalledFunction() != &F ||
        CB->getFunctionType() != F.getFunctionType() ||
        CB->getCallingConv() != F.getCallingConv() ||
        (isa<CallInst>(CB) && cast<CallInst>(CB)->isMustTailCall()) ||
        (CB->hasOperandBundles() &&
         !(CB->getNumOperandBundles() == 1 &&
           CB->getOperandBundleAt(0).getTagID() == LLVMContext::OB_funclet)) ||
        CB->isConvergent() || CB->hasFnAttr(Attribute::ReturnsTwice) ||
        CB->hasFnAttr(Attribute::NoDuplicate) ||
        CB->getMetadata(LLVMContext::MD_callees) ||
        CB->getMetadata(LLVMContext::MD_prof) ||
        CB->getMetadata(LLVMContext::MD_callee_type))
      return UnsupportedUse;
    const Function *Caller = CB->getFunction();
    if (!Caller || ExcludedCallers.contains(Caller) ||
        StartupExcluded.contains(Caller) ||
        Caller->hasFnAttribute("lyra.no_obfuscate") ||
        Caller->hasFnAttribute("lyra.no_merge") ||
        (Caller->hasFnAttribute("lyra.vm") &&
         !Caller->hasFnAttribute("lyra.vm.entry_stub")) ||
        Caller->hasFnAttribute("lyra.runtime") || Caller->hasComdat() ||
        (!Caller->hasLocalLinkage() && !Caller->hasExternalLinkage()))
      return UnsupportedUse;
    const AttributeList &CAL = CB->getAttributes();
    if (hasAbiParamAttr(CAL.getRetAttrs()))
      return UnsupportedUse;
    for (unsigned I = 0; I != CB->arg_size(); ++I)
      if (hasAbiParamAttr(CAL.getParamAttrs(I)))
        return UnsupportedUse;
    ++CallCount;
  }
  return CallCount > 0 ? ReasonCount : NoCalls;
}

std::string signatureKey(const Function &F) {
  std::string Key;
  raw_string_ostream OS(Key);
  OS << static_cast<unsigned>(F.getCallingConv()) << ':' << personalityTag(F)
     << ':';
  F.getFunctionType()->print(OS);
  return Key;
}

uint32_t nextUniqueTag(uint64_t &Seed, SmallVectorImpl<uint32_t> &Used) {
  for (;;) {
    uint32_t Tag = static_cast<uint32_t>(nextRandom(Seed));
    // Avoid small sequential integers 0..15 so selector tags are non-trivial.
    if (Tag < 16)
      continue;
    if (std::find(Used.begin(), Used.end(), Tag) == Used.end()) {
      Used.push_back(Tag);
      return Tag;
    }
  }
}

void stripDebugMetadata(Function &F) {
  F.setSubprogram(nullptr);
  for (BasicBlock &BB : F) {
    for (Instruction &I : BB) {
      I.dropDbgRecords();
      I.setDebugLoc(DebugLoc());
    }
  }
}
} // namespace

// Returns >= 0 (number of merged groups) or -1 on unexpected invariant failure.
extern "C" int32_t lyra_merge_functions(LLVMModuleRef MRef, uint64_t Seed,
                                        const LLVMValueRef *ExcludedPtr,
                                        uint64_t ExcludedLen,
                                        uint32_t EnableHeterogeneous,
                                        MergeStats *Stats) {
  if (Stats)
    *Stats = {};
  if (!MRef || EnableHeterogeneous > 1)
    return -1;
  auto *M = unwrap(MRef);
  if (!M)
    return -1;
  const DataLayout &DL = M->getDataLayout();
  if (DL.getAllocaAddrSpace() != 0)
    return 0;

  SmallPtrSet<const Function *, 32> ExcludedCallers;
  if (ExcludedPtr) {
    for (uint64_t I = 0; I != ExcludedLen; ++I) {
      if (auto *F = dyn_cast_or_null<Function>(unwrap(ExcludedPtr[I])))
        ExcludedCallers.insert(F);
    }
  }

  SmallVector<const Value *, 16> Roots;
  SmallPtrSet<const Value *, 32> StartupExcluded;
  lyra::startupRoots(*M, "lyra.no_merge", Roots);
  lyra::reachable(Roots, StartupExcluded);

  auto Skip = [&](Reason R, uint64_t N = 1) {
    if (Stats)
      Stats->skipped[R] += N;
  };

  struct Candidate {
    Function *Fn;
    unsigned Insts;
  };

  // Ordered deterministically by signature string, then original module order.
  std::map<std::string, std::vector<Candidate>> Buckets;
  std::vector<Candidate> StubHeteroCandidates;
  for (Function &F : *M) {
    if (F.isDeclaration())
      continue;
    if (Stats)
      ++Stats->considered;
    if (ExcludedCallers.contains(&F)) {
      Skip(PolicyExcluded);
      continue;
    }
    if (!F.hasLocalLinkage()) {
      Skip(NonlocalLinkage);
      continue;
    }
    if (StartupExcluded.contains(&F)) {
      Skip(Reason::StartupExcluded);
      continue;
    }
    unsigned Insts = 0;
    if (unsafeBody(F, Insts)) {
      Skip(UnsafeFunction);
      continue;
    }
    if (!supportedSignature(F, DL)) {
      Skip(UnsupportedSignature);
      continue;
    }
    const bool IsVmStub = F.hasFnAttribute("lyra.vm.entry_stub");
    const unsigned InstLimit =
        IsVmStub ? kMaxStubInstructions : kMaxInstructions;
    if (Insts < kMinInstructions || Insts > InstLimit) {
      Skip(InstructionCount);
      continue;
    }
    Reason UseCheck = checkCallUses(F, ExcludedCallers, StartupExcluded);
    if (UseCheck != ReasonCount) {
      Skip(UseCheck);
      continue;
    }
    if (Stats)
      ++Stats->eligible;
    if (IsVmStub && EnableHeterogeneous != 0)
      StubHeteroCandidates.push_back(Candidate{&F, Insts});
    else
      Buckets[signatureKey(F)].push_back(Candidate{&F, Insts});
  }

  // Build deterministic seeded merge groups from buckets with >= 2 peers.
  struct Group {
    std::vector<Candidate> Members;
    unsigned TotalInsts = 0;
    bool Heterogeneous = false;
  };
  std::vector<Group> Groups;
  std::vector<Candidate> Orphans;
  uint64_t TotalClonedInsts = 0;
  uint64_t StubClonedInsts = 0;

  auto unionSlotTotal = [](const std::vector<Candidate> &Members,
                           const Candidate &Extra) -> unsigned {
    unsigned MaxSlots[kTypeSlotCount] = {};
    auto account = [&](const Function *F) {
      unsigned Local[kTypeSlotCount] = {};
      bool AllowNarrow = F->hasFnAttribute("lyra.vm.entry_stub");
      for (Type *PT : F->getFunctionType()->params()) {
        int Cls = typeSlotClass(PT, AllowNarrow);
        if (Cls >= 0)
          ++Local[Cls];
      }
      for (unsigned I = 0; I != kTypeSlotCount; ++I)
        MaxSlots[I] = std::max(MaxSlots[I], Local[I]);
    };
    for (const Candidate &M : Members)
      account(M.Fn);
    account(Extra.Fn);
    unsigned Sum = 0;
    for (unsigned I = 0; I != kTypeSlotCount; ++I)
      Sum += MaxSlots[I];
    return Sum;
  };

  // Prioritize collapsing internal shared-VM `lyra.vm.entry_stub` wrappers
  // directly into heterogeneous 8-member super-dispatchers (using dedicated
  // stub budgets so entangled stubs never starve behind small helper groups).
  if (EnableHeterogeneous != 0 && !StubHeteroCandidates.empty()) {
    std::map<std::pair<unsigned, std::string>,
             std::map<std::string, std::vector<Candidate>>>
        StubByCCRet;
    for (const Candidate &C : StubHeteroCandidates) {
      unsigned CC = static_cast<unsigned>(C.Fn->getCallingConv());
      StubByCCRet[{CC, personalityTag(*C.Fn)}][returnTypeKey(*C.Fn)].push_back(
          C);
    }
    for (auto &[CCPers, RetBuckets] : StubByCCRet) {
      std::string VoidKey =
          std::to_string(CCPers.first) + ":" + CCPers.second + ":void";
      auto VoidIt = RetBuckets.find(VoidKey);
      if (VoidIt != RetBuckets.end() && !VoidIt->second.empty()) {
        for (auto &[RKey, List] : RetBuckets) {
          if (RKey == VoidKey || List.size() >= kMaxStubGroupMembers)
            continue;
          while (!VoidIt->second.empty() &&
                 List.size() < kMaxStubGroupMembers) {
            Candidate VoidCand = VoidIt->second.back();
            if (unionSlotTotal(List, VoidCand) > kMaxStubMergedParams)
              break;
            VoidIt->second.pop_back();
            List.push_back(VoidCand);
          }
        }
      }
      for (auto &[RKey, List] : RetBuckets) {
        if (List.size() < kMinGroupMembers) {
          for (const Candidate &C : List)
            Orphans.push_back(C);
          continue;
        }
        for (size_t I = List.size() - 1; I > 0; --I) {
          size_t J = static_cast<size_t>(nextRandom(Seed) % (I + 1));
          std::swap(List[I], List[J]);
        }
        std::vector<bool> Used(List.size(), false);
        for (size_t Start = 0; Start < List.size(); ++Start) {
          if (Used[Start])
            continue;
          if (Groups.size() >= kMaxStubGroups) {
            unsigned Left = 0;
            for (size_t K = Start; K < List.size(); ++K)
              Left += !Used[K];
            Skip(ModuleBudget, Left);
            break;
          }
          // Avoid stranding 1 leftover stub when remaining == cap + 1.
          size_t Rem = 0;
          for (size_t K = Start; K < List.size(); ++K)
            Rem += !Used[K];
          size_t TargetCap =
              Rem == kMaxStubGroupMembers + 1 ? kMaxStubGroupMembers - 1
                                              : kMaxStubGroupMembers;
          Group G;
          G.Heterogeneous = true;
          G.Members.push_back(List[Start]);
          unsigned Cost = List[Start].Insts;
          SmallVector<size_t, kMaxStubGroupMembers> Picked;
          Picked.push_back(Start);
          for (size_t Next = Start + 1;
               Next < List.size() && G.Members.size() < TargetCap; ++Next) {
            if (Used[Next])
              continue;
            if (StubClonedInsts + Cost + List[Next].Insts >
                kMaxStubClonedInstructions)
              continue;
            if (unionSlotTotal(G.Members, List[Next]) > kMaxStubMergedParams)
              continue;
            G.Members.push_back(List[Next]);
            Cost += List[Next].Insts;
            Picked.push_back(Next);
          }
          if (G.Members.size() >= kMinGroupMembers) {
            for (size_t Idx : Picked)
              Used[Idx] = true;
            G.TotalInsts = Cost;
            StubClonedInsts += Cost;
            Groups.push_back(std::move(G));
          } else {
            Used[Start] = true;
            Orphans.push_back(List[Start]);
          }
        }
      }
    }
  }

  for (auto &[Key, List] : Buckets) {
    if (List.size() < kMinGroupMembers) {
      if (EnableHeterogeneous != 0) {
        for (const Candidate &C : List)
          Orphans.push_back(C);
      } else {
        Skip(NoCompatiblePeer, List.size());
      }
      continue;
    }
    // Fisher-Yates shuffle using SplitMix64 seeded per module.
    for (size_t I = List.size() - 1; I > 0; --I) {
      size_t J = static_cast<size_t>(nextRandom(Seed) % (I + 1));
      std::swap(List[I], List[J]);
    }
    size_t Pos = 0;
    const bool AllStubs =
        !List.empty() &&
        std::all_of(List.begin(), List.end(), [](const Candidate &C) {
          return C.Fn->hasFnAttribute("lyra.vm.entry_stub");
        });
    const size_t GroupCap = AllStubs ? kMaxStubGroupMembers : kMaxGroupMembers;
    const size_t MaxGrp = AllStubs ? kMaxStubGroups : kMaxGroups;
    while (Pos + kMinGroupMembers <= List.size()) {
      if (Groups.size() >= MaxGrp) {
        Skip(ModuleBudget, List.size() - Pos);
        Pos = List.size();
        break;
      }
      size_t Remaining = List.size() - Pos;
      size_t Take = std::min<size_t>(Remaining, GroupCap);
      // Avoid stranding a single orphan if Remaining == GroupCap + 1.
      if (Remaining == GroupCap + 1)
        Take = GroupCap - 1;
      Group G;
      unsigned Cost = 0;
      for (size_t K = 0; K < Take; ++K) {
        if (TotalClonedInsts + Cost + List[Pos + K].Insts >
            kMaxClonedInstructions)
          break;
        Cost += List[Pos + K].Insts;
        G.Members.push_back(List[Pos + K]);
      }
      if (G.Members.size() < kMinGroupMembers) {
        Skip(ModuleBudget, List.size() - Pos);
        Pos = List.size();
        break;
      }
      G.TotalInsts = Cost;
      TotalClonedInsts += Cost;
      Pos += G.Members.size();
      Groups.push_back(std::move(G));
    }
    if (Pos < List.size()) {
      if (EnableHeterogeneous != 0) {
        for (size_t K = Pos; K < List.size(); ++K)
          Orphans.push_back(List[K]);
      } else {
        Skip(NoCompatiblePeer, List.size() - Pos);
      }
    }
  }

  // Second-stage heterogeneous grouping for remaining eligible orphans with
  // matching calling convention and compatible return types (same return type,
  // or void paired with one non-void return type) within kMaxMergedParams.
  if (EnableHeterogeneous != 0 && !Orphans.empty()) {
    std::map<std::pair<unsigned, std::string>,
             std::map<std::string, std::vector<Candidate>>>
        ByCCRet;
    for (const Candidate &C : Orphans) {
      unsigned CC = static_cast<unsigned>(C.Fn->getCallingConv());
      ByCCRet[{CC, personalityTag(*C.Fn)}][returnTypeKey(*C.Fn)].push_back(C);
    }

    for (auto &[CCPers, RetBuckets] : ByCCRet) {
      std::string VoidKey =
          std::to_string(CCPers.first) + ":" + CCPers.second + ":void";
      auto VoidIt = RetBuckets.find(VoidKey);
      // Pair single non-void orphans with available void orphans of the same CC.
      if (VoidIt != RetBuckets.end() && !VoidIt->second.empty()) {
        for (auto &[RKey, List] : RetBuckets) {
          if (RKey == VoidKey || List.size() != 1)
            continue;
          while (!VoidIt->second.empty() && List.size() < kMaxGroupMembers) {
            Candidate VoidCand = VoidIt->second.back();
            if (unionSlotTotal(List, VoidCand) > kMaxMergedParams)
              break;
            VoidIt->second.pop_back();
            List.push_back(VoidCand);
          }
        }
      }

      for (auto &[RKey, List] : RetBuckets) {
        if (List.size() < kMinGroupMembers) {
          Skip(NoCompatiblePeer, List.size());
          continue;
        }
        for (size_t I = List.size() - 1; I > 0; --I) {
          size_t J = static_cast<size_t>(nextRandom(Seed) % (I + 1));
          std::swap(List[I], List[J]);
        }
        std::vector<bool> Used(List.size(), false);
        for (size_t Start = 0; Start < List.size(); ++Start) {
          if (Used[Start])
            continue;
          const bool SeedIsStub =
              List[Start].Fn->hasFnAttribute("lyra.vm.entry_stub");
          const size_t HeteroGroupCap =
              SeedIsStub ? kMaxStubGroupMembers : kMaxGroupMembers;
          const size_t HeteroMaxGrp = SeedIsStub ? kMaxStubGroups : kMaxGroups;
          if (Groups.size() >= HeteroMaxGrp) {
            unsigned Left = 0;
            for (size_t K = Start; K < List.size(); ++K)
              Left += !Used[K];
            Skip(ModuleBudget, Left);
            break;
          }
          Group G;
          G.Heterogeneous = true;
          G.Members.push_back(List[Start]);
          unsigned Cost = List[Start].Insts;
          SmallVector<size_t, kMaxStubGroupMembers> Picked;
          Picked.push_back(Start);
          for (size_t Next = Start + 1;
               Next < List.size() && G.Members.size() < HeteroGroupCap;
               ++Next) {
            if (Used[Next])
              continue;
            if (TotalClonedInsts + Cost + List[Next].Insts >
                kMaxClonedInstructions)
              continue;
            if (unionSlotTotal(G.Members, List[Next]) > kMaxMergedParams)
              continue;
            Cost += List[Next].Insts;
            G.Members.push_back(List[Next]);
            Picked.push_back(Next);
          }
          if (G.Members.size() >= kMinGroupMembers) {
            for (size_t Idx : Picked)
              Used[Idx] = true;
            G.TotalInsts = Cost;
            TotalClonedInsts += Cost;
            Groups.push_back(std::move(G));
          } else {
            Used[Start] = true;
            Skip(NoCompatiblePeer, 1);
          }
        }
      }
    }
  }

  LLVMContext &Ctx = M->getContext();
  IntegerType *I32Ty = Type::getInt32Ty(Ctx);
  uint64_t GroupsCreated = 0;
  uint64_t FunctionsMerged = 0;
  uint64_t HeteroGroupsCreated = 0;
  uint64_t HeteroFunctionsMerged = 0;
  uint64_t CallsRewritten = 0;
  uint64_t InstructionsAdded = 0;

  for (size_t GIdx = 0; GIdx < Groups.size(); ++GIdx) {
    const Group &G = Groups[GIdx];
    Function *Proto = G.Members[0].Fn;
    SmallVector<Type *, 10> NewParams;
    NewParams.push_back(I32Ty);
    Type *MergedRetTy = Proto->getReturnType();
    unsigned SlotBase[kTypeSlotCount] = {};
    if (!G.Heterogeneous) {
      for (Type *PT : Proto->getFunctionType()->params())
        NewParams.push_back(PT);
    } else {
      unsigned MaxSlots[kTypeSlotCount] = {};
      for (const Candidate &C : G.Members) {
        bool AllowNarrow = C.Fn->hasFnAttribute("lyra.vm.entry_stub");
        if (!C.Fn->getReturnType()->isVoidTy()) {
          MergedRetTy = (AllowNarrow && isNarrowIntType(C.Fn->getReturnType()))
                            ? static_cast<Type *>(I32Ty)
                            : C.Fn->getReturnType();
        }
        unsigned Local[kTypeSlotCount] = {};
        for (Type *PT : C.Fn->getFunctionType()->params()) {
          int Cls = typeSlotClass(PT, AllowNarrow);
          if (Cls < 0)
            return -1;
          ++Local[Cls];
        }
        for (unsigned I = 0; I != kTypeSlotCount; ++I)
          MaxSlots[I] = std::max(MaxSlots[I], Local[I]);
      }
      for (unsigned Cls = 0; Cls != kTypeSlotCount; ++Cls) {
        SlotBase[Cls] = static_cast<unsigned>(NewParams.size());
        Type *SlotTy = slotClassType(Ctx, Cls);
        for (unsigned K = 0; K != MaxSlots[Cls]; ++K)
          NewParams.push_back(SlotTy);
      }
    }
    FunctionType *MergedFT =
        FunctionType::get(MergedRetTy, NewParams, false);
    Function *Merged = Function::Create(
        MergedFT, GlobalValue::InternalLinkage,
        "lyra.merged." + std::to_string(GIdx), M);
    Merged->setCallingConv(Proto->getCallingConv());
    if (Proto->hasPersonalityFn())
      Merged->setPersonalityFn(Proto->getPersonalityFn());
    Merged->getArg(0)->setName("lyra.merge.sel");

    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "lyra.merge.entry", Merged);
    BasicBlock *DefaultBB =
        BasicBlock::Create(Ctx, "lyra.merge.default", Merged);
    IRBuilder<> DefaultBuilder(DefaultBB);
    DefaultBuilder.CreateUnreachable();

    IRBuilder<> EntryBuilder(EntryBB);
    SwitchInst *Switch =
        EntryBuilder.CreateSwitch(Merged->getArg(0), DefaultBB,
                                  static_cast<unsigned>(G.Members.size()));

    SmallVector<uint32_t, 4> Tags;
    std::vector<SmallVector<unsigned, kMaxParams>> MemberArgSlots(
        G.Members.size());
    bool AllNoUnwind = true;
    bool CloneOk = true;
    for (size_t MIdx = 0; MIdx < G.Members.size(); ++MIdx) {
      Function *Member = G.Members[MIdx].Fn;
      if (Member->hasPersonalityFn() != Proto->hasPersonalityFn() ||
          (Member->hasPersonalityFn() &&
           Member->getPersonalityFn() != Proto->getPersonalityFn())) {
        CloneOk = false;
        break;
      }
      AllNoUnwind &= Member->doesNotThrow() && !Member->hasPersonalityFn();
      uint32_t Tag = nextUniqueTag(Seed, Tags);

      bool AllowNarrow = Member->hasFnAttribute("lyra.vm.entry_stub");
      BasicBlock *AdaptBB = nullptr;
      ValueToValueMapTy VMap;
      if (!G.Heterogeneous) {
        for (unsigned AIdx = 0; AIdx < Member->arg_size(); ++AIdx) {
          MemberArgSlots[MIdx].push_back(AIdx + 1);
          VMap[Member->getArg(AIdx)] = Merged->getArg(AIdx + 1);
        }
      } else {
        unsigned LocalUsed[kTypeSlotCount] = {};
        for (unsigned AIdx = 0; AIdx < Member->arg_size(); ++AIdx) {
          Type *OrigArgTy = Member->getArg(AIdx)->getType();
          int Cls = typeSlotClass(OrigArgTy, AllowNarrow);
          if (Cls < 0) {
            CloneOk = false;
            break;
          }
          unsigned Slot = SlotBase[Cls] + LocalUsed[Cls]++;
          MemberArgSlots[MIdx].push_back(Slot);
          Value *SlotArg = Merged->getArg(Slot);
          if (OrigArgTy != SlotArg->getType()) {
            if (!AdaptBB)
              AdaptBB = BasicBlock::Create(
                  Ctx, "lyra.merge.adapt." + std::to_string(MIdx), Merged);
            IRBuilder<> AB(AdaptBB);
            SlotArg = AB.CreateTrunc(SlotArg, OrigArgTy, "lyra.merge.tr");
          }
          VMap[Member->getArg(AIdx)] = SlotArg;
        }
        if (!CloneOk)
          break;
      }

      SmallVector<ReturnInst *, 8> Returns;
      std::string Suffix = ".m" + std::to_string(MIdx);
      CloneFunctionInto(Merged, Member, VMap,
                        CloneFunctionChangeType::LocalChangesOnly, Returns,
                        Suffix.c_str());

      // Upgrade `ret void` or narrow integer returns (`i1`/`i8`/`i16`) into
      // `MergedRetTy`.
      if (Member->getReturnType()->isVoidTy() && !MergedRetTy->isVoidTy()) {
        Value *NullRet = Constant::getNullValue(MergedRetTy);
        for (ReturnInst *RI : Returns) {
          ReturnInst::Create(Ctx, NullRet, RI->getIterator());
          RI->eraseFromParent();
        }
      } else if (Member->getReturnType() != MergedRetTy &&
                 isNarrowIntType(Member->getReturnType()) &&
                 MergedRetTy == I32Ty) {
        for (ReturnInst *RI : Returns) {
          IRBuilder<> RB(RI);
          Value *Wide =
              RB.CreateZExt(RI->getReturnValue(), MergedRetTy, "lyra.merge.rz");
          RI->setOperand(0, Wide);
        }
      }

      auto *ClonedEntry =
          dyn_cast_or_null<BasicBlock>(VMap[&Member->getEntryBlock()]);
      if (!ClonedEntry || ClonedEntry->getParent() != Merged) {
        CloneOk = false;
        break;
      }
      // Hoist static entry allocas from the cloned member entry into Merged's
      // entry block so LLVM never treats them as dynamic allocas.
      SmallVector<AllocaInst *, 8> EntryAllocas;
      for (Instruction &I : *ClonedEntry) {
        if (auto *AI = dyn_cast<AllocaInst>(&I))
          if (AI->isStaticAlloca())
            EntryAllocas.push_back(AI);
      }
      for (AllocaInst *AI : EntryAllocas)
        AI->moveBefore(Switch->getIterator());

      BasicBlock *CaseTarget = ClonedEntry;
      if (AdaptBB) {
        IRBuilder<> AB(AdaptBB);
        AB.CreateBr(ClonedEntry);
        CaseTarget = AdaptBB;
      }
      Switch->addCase(ConstantInt::get(I32Ty, Tag), CaseTarget);
    }

    // Reset attributes and strip conflicting debug metadata from synthetic
    // merged dispatcher before verifying.
    Merged->setAttributes(AttributeList());
    Merged->setCallingConv(Proto->getCallingConv());
    if (Proto->hasPersonalityFn())
      Merged->setPersonalityFn(Proto->getPersonalityFn());
    Merged->addFnAttr(Attribute::NoInline);
    Merged->addFnAttr("lyra.merge");
    if (G.Heterogeneous)
      Merged->addFnAttr("lyra.merge.heterogeneous");
    if (AllNoUnwind)
      Merged->addFnAttr(Attribute::NoUnwind);
    stripDebugMetadata(*Merged);

    if (!CloneOk || verifyFunction(*Merged, &errs())) {
      Merged->eraseFromParent();
      return -1;
    }

    // Snapshot live direct call sites outside doomed originals (including
    // self/mutual recursive calls cloned into Merged itself), then rewrite.
    SmallPtrSet<Function *, 4> GroupSet;
    for (const Candidate &C : G.Members)
      GroupSet.insert(C.Fn);
    for (size_t MIdx = 0; MIdx < G.Members.size(); ++MIdx) {
      Function *Member = G.Members[MIdx].Fn;
      uint32_t Tag = Tags[MIdx];
      SmallVector<CallBase *, 16> Calls;
      for (User *U : Member->users()) {
        auto *CB = dyn_cast<CallBase>(U);
        if (!CB || (!isa<CallInst>(CB) && !isa<InvokeInst>(CB)) ||
            CB->getCalledFunction() != Member)
          return -1;
        if (!GroupSet.contains(CB->getFunction()))
          Calls.push_back(CB);
      }
      for (CallBase *Call : Calls) {
        IRBuilder<> B(Call);
        SmallVector<Value *, 10> Args(MergedFT->getNumParams(), nullptr);
        Args[0] = ConstantInt::get(I32Ty, Tag);
        for (unsigned S = 1; S != MergedFT->getNumParams(); ++S)
          Args[S] = Constant::getNullValue(MergedFT->getParamType(S));
        for (unsigned AIdx = 0; AIdx != Call->arg_size(); ++AIdx) {
          unsigned Slot = MemberArgSlots[MIdx][AIdx];
          Value *AV = Call->getArgOperand(AIdx);
          Type *SlotTy = MergedFT->getParamType(Slot);
          if (AV->getType() != SlotTy)
            AV = B.CreateZExt(AV, SlotTy, "lyra.merge.az");
          Args[Slot] = AV;
        }
        SmallVector<OperandBundleDef, 1> Bundles;
        Call->getOperandBundlesAsDefs(Bundles);
        CallBase *NewCall = nullptr;
        if (auto *II = dyn_cast<InvokeInst>(Call)) {
          NewCall = B.CreateInvoke(MergedFT, Merged, II->getNormalDest(),
                                   II->getUnwindDest(), Args, Bundles);
        } else {
          NewCall = B.CreateCall(MergedFT, Merged, Args, Bundles);
        }
        NewCall->setCallingConv(Call->getCallingConv());
        NewCall->setDebugLoc(Call->getDebugLoc());
        if (AllNoUnwind && Call->doesNotThrow())
          NewCall->setDoesNotThrow();
        if (!Call->getType()->isVoidTy()) {
          Value *RepVal = NewCall;
          if (RepVal->getType() != Call->getType()) {
            if (auto *II = dyn_cast<InvokeInst>(NewCall)) {
              IRBuilder<> NB(II->getNormalDest(),
                             II->getNormalDest()->getFirstInsertionPt());
              RepVal = NB.CreateTrunc(NewCall, Call->getType(), "lyra.merge.rt");
            } else {
              RepVal = B.CreateTrunc(NewCall, Call->getType(), "lyra.merge.rt");
            }
          }
          RepVal->takeName(Call);
          Call->replaceAllUsesWith(RepVal);
        }
        Call->eraseFromParent();
        ++CallsRewritten;
      }
    }

    for (const Candidate &C : G.Members)
      C.Fn->dropAllReferences();
    for (const Candidate &C : G.Members) {
      if (!C.Fn->use_empty())
        return -1;
      C.Fn->eraseFromParent();
      ++FunctionsMerged;
      if (G.Heterogeneous)
        ++HeteroFunctionsMerged;
    }
    ++GroupsCreated;
    if (G.Heterogeneous)
      ++HeteroGroupsCreated;
    // Net added instructions for this dispatcher: switch + unreachable = 2.
    InstructionsAdded += 2;
  }

  if (Stats) {
    Stats->groups_created = GroupsCreated;
    Stats->functions_merged = FunctionsMerged;
    Stats->calls_rewritten = CallsRewritten;
    Stats->instructions_added = InstructionsAdded;
    Stats->heterogeneous_groups_created = HeteroGroupsCreated;
    Stats->heterogeneous_functions_merged = HeteroFunctionsMerged;
  }
  return static_cast<int32_t>(GroupsCreated);
}
