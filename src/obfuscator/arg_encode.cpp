// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "startup_analysis.h"
#include "llvm-c/Core.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Support/raw_ostream.h"
#include <cstdint>
#include <vector>

using namespace llvm;

namespace {
// Keep enum order and struct layout strictly in sync with arg_encode.rs.
enum Reason : unsigned {
  PolicyExcluded = 0,
  NonlocalLinkage,
  StartupExcluded,
  UnsafeFunction,
  UnsupportedUse,
  NoCalls,
  NoEligibleValue,
  ModuleBudget,
  ReasonCount
};

struct ArgEncodeStats {
  uint64_t considered;
  uint64_t eligible;
  uint64_t functions_encoded;
  uint64_t params_encoded;
  uint64_t returns_encoded;
  uint64_t calls_rewritten;
  uint64_t instructions_added;
  uint64_t skipped[ReasonCount];
};

constexpr unsigned kMaxFunctions = 16;
constexpr unsigned kMaxParamsPerFunction = 4;
constexpr unsigned kMaxCallsPerModule = 64;

uint64_t nextRandom(uint64_t &State) {
  uint64_t Z = (State += UINT64_C(0x9e3779b97f4a7c15));
  Z = (Z ^ (Z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  Z = (Z ^ (Z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return Z ^ (Z >> 31);
}

uint64_t widthMask(unsigned Width) {
  return Width == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
}

uint64_t modInverseOdd(uint64_t A, unsigned Width) {
  uint64_t Mask = widthMask(Width);
  uint64_t Inv = 1;
  for (int I = 0; I != 6; ++I)
    Inv = (Inv * (2 - A * Inv)) & Mask;
  return Inv & Mask;
}

struct AffineKey {
  uint64_t Mul;
  uint64_t MulInv;
  uint64_t Xor;
};

AffineKey pickKey(unsigned Width, uint64_t &Seed) {
  uint64_t Mask = widthMask(Width);
  uint64_t Mul = (nextRandom(Seed) | 1u) & Mask;
  if (Mul == 1)
    Mul = 3;
  uint64_t Xor = nextRandom(Seed) & Mask;
  if (Xor == 0)
    Xor = 1;
  return {Mul, modInverseOdd(Mul, Width), Xor};
}

bool supportedScalarInt(Type *T) {
  return T && (T->isIntegerTy(32) || T->isIntegerTy(64));
}

bool hasBlockedParamAttr(const AttributeSet &Attrs) {
  return Attrs.hasAttribute(Attribute::ByVal) ||
         Attrs.hasAttribute(Attribute::StructRet) ||
         Attrs.hasAttribute(Attribute::InAlloca) ||
         Attrs.hasAttribute(Attribute::Preallocated) ||
         Attrs.hasAttribute(Attribute::SwiftError) ||
         Attrs.hasAttribute(Attribute::SwiftAsync) ||
         Attrs.hasAttribute(Attribute::SwiftSelf) ||
         Attrs.hasAttribute(Attribute::Nest) ||
         Attrs.hasAttribute(Attribute::SExt) ||
         Attrs.hasAttribute(Attribute::ZExt) ||
         Attrs.hasAttribute(Attribute::InReg) ||
         Attrs.hasAttribute(Attribute::Returned) ||
         Attrs.hasAttribute(Attribute::ImmArg) ||
         Attrs.hasAttribute(Attribute::Range);
}

bool hasBlockedRetAttr(const AttributeSet &Attrs) {
  return Attrs.hasAttribute(Attribute::SExt) ||
         Attrs.hasAttribute(Attribute::ZExt) ||
         Attrs.hasAttribute(Attribute::InReg) ||
         Attrs.hasAttribute(Attribute::Range);
}

bool unsafeFunction(const Function &F) {
  if (!F.hasExactDefinition() || F.isInterposable() || F.hasComdat() ||
      F.hasSection() || F.hasGC() || F.hasPersonalityFn() || F.isVarArg() ||
      F.getAddressSpace() != 0 || F.hasPrefixData() || F.hasPrologueData() ||
      F.hasFnAttribute("lyra.vm") || F.hasFnAttribute("lyra.runtime") ||
      F.hasFnAttribute("lyra.arg_encode") || F.hasFnAttribute("thunk"))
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
      F.hasFnAttribute(Attribute::OptimizeNone))
    return true;
  if (F.empty())
    return true;
  return false;
}

bool unsafeCaller(const Function &Caller,
                  const SmallPtrSetImpl<const Value *> &StartupSet) {
  if (Caller.hasFnAttribute("lyra.no_obfuscate") ||
      Caller.hasFnAttribute(Attribute::Naked) ||
      Caller.hasFnAttribute(Attribute::OptimizeNone) ||
      Caller.hasFnAttribute("lyra.runtime") || StartupSet.contains(&Caller))
    return true;
  return false;
}

struct Plan {
  Function *Fn;
  SmallVector<CallInst *, 8> Calls;
  SmallVector<unsigned, kMaxParamsPerFunction> Params;
  SmallVector<ReturnInst *, 8> Returns;
  bool EncodeReturn = false;
};
} // namespace

extern "C" int32_t lyra_arg_encode_module(LLVMModuleRef ModuleRef,
                                          uint64_t Seed,
                                          ArgEncodeStats *Stats) {
  if (!ModuleRef || !Stats)
    return -1;
  *Stats = {};
  Module *M = unwrap(ModuleRef);
  if (!M)
    return -1;

  SmallVector<const Value *, 16> Roots;
  SmallPtrSet<const Value *, 32> StartupSet;
  lyra::startupRoots(*M, "lyra.no_arg_encode", Roots);
  lyra::reachable(Roots, StartupSet);

  std::vector<Plan> Plans;
  uint64_t PlannedCalls = 0;

  for (Function &F : *M) {
    if (F.isDeclaration())
      continue;
    ++Stats->considered;
    if (F.hasFnAttribute("lyra.no_obfuscate")) {
      ++Stats->skipped[PolicyExcluded];
      continue;
    }
    if (!F.hasLocalLinkage()) {
      ++Stats->skipped[NonlocalLinkage];
      continue;
    }
    if (StartupSet.contains(&F)) {
      ++Stats->skipped[StartupExcluded];
      continue;
    }
    if (unsafeFunction(F)) {
      ++Stats->skipped[UnsafeFunction];
      continue;
    }

    SmallVector<CallInst *, 8> Calls;
    bool BadUse = false;
    for (Use &U : F.uses()) {
      auto *CI = dyn_cast<CallInst>(U.getUser());
      if (!CI || !CI->isCallee(&U) || CI->isMustTailCall() ||
          CI->hasOperandBundles() ||
          CI->getCallingConv() != F.getCallingConv() ||
          CI->getFunctionType() != F.getFunctionType() || !CI->getFunction() ||
          unsafeCaller(*CI->getFunction(), StartupSet)) {
        BadUse = true;
        break;
      }
      Calls.push_back(CI);
    }
    if (BadUse) {
      ++Stats->skipped[UnsupportedUse];
      continue;
    }
    if (Calls.empty()) {
      ++Stats->skipped[NoCalls];
      continue;
    }

    const AttributeList &FnAttrs = F.getAttributes();
    SmallVector<unsigned, kMaxParamsPerFunction> EligibleParams;
    for (Argument &Arg : F.args()) {
      if (EligibleParams.size() == kMaxParamsPerFunction)
        break;
      unsigned Idx = Arg.getArgNo();
      if (!supportedScalarInt(Arg.getType()) || Arg.use_empty())
        continue;
      if (hasBlockedParamAttr(FnAttrs.getParamAttrs(Idx)))
        continue;
      bool CallBlocked = false;
      for (CallInst *CI : Calls) {
        if (hasBlockedParamAttr(CI->getAttributes().getParamAttrs(Idx))) {
          CallBlocked = true;
          break;
        }
      }
      if (!CallBlocked)
        EligibleParams.push_back(Idx);
    }

    SmallVector<ReturnInst *, 8> Returns;
    bool EncodeRet = false;
    if (supportedScalarInt(F.getReturnType()) &&
        !hasBlockedRetAttr(FnAttrs.getRetAttrs())) {
      bool RetBlocked = false;
      for (CallInst *CI : Calls) {
        if (hasBlockedRetAttr(CI->getAttributes().getRetAttrs())) {
          RetBlocked = true;
          break;
        }
      }
      if (!RetBlocked) {
        for (BasicBlock &BB : F) {
          if (auto *RI = dyn_cast<ReturnInst>(BB.getTerminator()))
            Returns.push_back(RI);
        }
        if (!Returns.empty())
          EncodeRet = true;
      }
    }

    if (EligibleParams.empty() && !EncodeRet) {
      ++Stats->skipped[NoEligibleValue];
      continue;
    }

    ++Stats->eligible;
    if (Plans.size() >= kMaxFunctions ||
        PlannedCalls + Calls.size() > kMaxCallsPerModule) {
      ++Stats->skipped[ModuleBudget];
      continue;
    }

    Plan P;
    P.Fn = &F;
    P.Calls = std::move(Calls);
    P.Params = std::move(EligibleParams);
    P.Returns = std::move(Returns);
    P.EncodeReturn = EncodeRet;
    PlannedCalls += P.Calls.size();
    Plans.push_back(std::move(P));
  }

  for (Plan &P : Plans) {
    Function &F = *P.Fn;
    // 1. Decode parameters at function entry and replace all existing uses.
    SmallVector<std::pair<unsigned, AffineKey>, kMaxParamsPerFunction>
        ParamKeys;
    IRBuilder<> EntryB(&F.getEntryBlock(),
                       F.getEntryBlock().getFirstInsertionPt());
    for (unsigned Idx : P.Params) {
      Argument *Arg = F.getArg(Idx);
      auto *ITy = cast<IntegerType>(Arg->getType());
      AffineKey Key = pickKey(ITy->getBitWidth(), Seed);
      ParamKeys.push_back({Idx, Key});
      SmallVector<Use *, 16> OrigUses;
      for (Use &U : Arg->uses())
        OrigUses.push_back(&U);
      Value *XorVal = EntryB.CreateXor(
          Arg, ConstantInt::get(ITy, Key.Xor), "lyra.arg.dec.xor");
      Value *DecVal = EntryB.CreateMul(
          XorVal, ConstantInt::get(ITy, Key.MulInv), "lyra.arg.dec");
      for (Use *U : OrigUses)
        U->set(DecVal);
      Stats->instructions_added += 2;
      ++Stats->params_encoded;
    }

    // 2. Encode arguments at every direct call site.
    for (CallInst *CI : P.Calls) {
      IRBuilder<> CallB(CI);
      for (const auto &Entry : ParamKeys) {
        unsigned Idx = Entry.first;
        const AffineKey &Key = Entry.second;
        Value *OrigArg = CI->getArgOperand(Idx);
        auto *ITy = cast<IntegerType>(OrigArg->getType());
        Value *MulVal = CallB.CreateMul(
            OrigArg, ConstantInt::get(ITy, Key.Mul), "lyra.arg.enc.mul");
        Value *EncVal = CallB.CreateXor(
            MulVal, ConstantInt::get(ITy, Key.Xor), "lyra.arg.enc");
        CI->setArgOperand(Idx, EncVal);
        Stats->instructions_added += 2;
      }
    }

    // 3. Decode return value at call sites (before encoding return instructions
    // so a direct `ret call` encodes the decoded result cleanly).
    if (P.EncodeReturn) {
      auto *RetTy = cast<IntegerType>(F.getReturnType());
      AffineKey RetKey = pickKey(RetTy->getBitWidth(), Seed);
      for (CallInst *CI : P.Calls) {
        if (CI->use_empty())
          continue;
        CI->setTailCallKind(CallInst::TCK_None);
        SmallVector<Use *, 16> OrigUses;
        for (Use &U : CI->uses())
          OrigUses.push_back(&U);
        IRBuilder<> AfterB(CI->getNextNode());
        Value *XorVal = AfterB.CreateXor(
            CI, ConstantInt::get(RetTy, RetKey.Xor), "lyra.ret.dec.xor");
        Value *DecVal = AfterB.CreateMul(
            XorVal, ConstantInt::get(RetTy, RetKey.MulInv), "lyra.ret.dec");
        for (Use *U : OrigUses)
          U->set(DecVal);
        Stats->instructions_added += 2;
      }

      // 4. Encode every return value inside F.
      for (ReturnInst *RI : P.Returns) {
        IRBuilder<> RetB(RI);
        Value *OrigRet = RI->getReturnValue();
        Value *MulVal = RetB.CreateMul(
            OrigRet, ConstantInt::get(RetTy, RetKey.Mul), "lyra.ret.enc.mul");
        Value *EncVal = RetB.CreateXor(
            MulVal, ConstantInt::get(RetTy, RetKey.Xor), "lyra.ret.enc");
        RI->setOperand(0, EncVal);
        Stats->instructions_added += 2;
      }
      ++Stats->returns_encoded;
    }

    F.removeFnAttr(Attribute::AlwaysInline);
    F.addFnAttr(Attribute::NoInline);
    F.addFnAttr("lyra.arg_encode");
    ++Stats->functions_encoded;
    Stats->calls_rewritten += P.Calls.size();
  }

  if (verifyModule(*M, &errs()))
    return -1;
  return 0;
}
