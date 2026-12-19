// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "startup_analysis.h"
#include "llvm-c/Core.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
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
  uint64_t param_pairs_packed;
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

bool supportedPackScalarInt(Type *T) {
  return T && (T->isIntegerTy(8) || T->isIntegerTy(16) || T->isIntegerTy(32));
}

bool hasBlockedPackParamAttr(const AttributeSet &Attrs) {
  return Attrs.hasAttribute(Attribute::ByVal) ||
         Attrs.hasAttribute(Attribute::StructRet) ||
         Attrs.hasAttribute(Attribute::InAlloca) ||
         Attrs.hasAttribute(Attribute::Preallocated) ||
         Attrs.hasAttribute(Attribute::SwiftError) ||
         Attrs.hasAttribute(Attribute::SwiftAsync) ||
         Attrs.hasAttribute(Attribute::SwiftSelf) ||
         Attrs.hasAttribute(Attribute::Nest) ||
         Attrs.hasAttribute(Attribute::InReg) ||
         Attrs.hasAttribute(Attribute::Returned) ||
         Attrs.hasAttribute(Attribute::ImmArg);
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

bool supportedBarrierTarget(const Module &M) {
  StringRef Arch = M.getTargetTriple().getArchName();
  return Arch == "x86_64" || Arch == "aarch64" || Arch == "arm64";
}

Value *emitVmAwareKey(IRBuilder<> &B, IntegerType *ITy, uint64_t Bits,
                      uint64_t &Seed, const Function *ParentFn,
                      bool CanBarrier, uint64_t &InstsAdded,
                      const char *OpaqueName, const char *DecodeName) {
  if (!CanBarrier || !ParentFn || !ParentFn->hasFnAttribute("lyra.vm"))
    return ConstantInt::get(ITy, Bits);
  unsigned Width = ITy->getBitWidth();
  uint64_t Mask = widthMask(Width);
  Bits &= Mask;
  uint64_t XMask = nextRandom(Seed) & Mask;
  if (XMask == 0 || XMask == Bits)
    XMask = (XMask + 1) & Mask;
  if (XMask == 0)
    XMask = 1;
  uint64_t AMask = nextRandom(Seed) & Mask;
  if (AMask == 0)
    AMask = 1;
  uint64_t Enc = ((Bits ^ XMask) - AMask) & Mask;
  FunctionType *BarrierTy = FunctionType::get(ITy, {ITy}, false);
  InlineAsm *Barrier =
      InlineAsm::get(BarrierTy, "", "=r,0", /*hasSideEffects=*/false);
  CallInst *Opaque = B.CreateCall(BarrierTy, Barrier,
                                  {ConstantInt::get(ITy, Enc)}, OpaqueName);
  Opaque->setDoesNotAccessMemory();
  Opaque->setDoesNotThrow();
  Opaque->addFnAttr(Attribute::WillReturn);
  Value *Added = B.CreateAdd(Opaque, ConstantInt::get(ITy, AMask), "lyra.arg.ka");
  Value *Decoded = B.CreateXor(Added, ConstantInt::get(ITy, XMask), DecodeName);
  InstsAdded += 3;
  return Decoded;
}

bool hasExceptionHandling(const Function &F) {
  for (const BasicBlock &BB : F) {
    for (const Instruction &I : BB) {
      if (isa<InvokeInst>(I) || isa<LandingPadInst>(I) ||
          isa<CleanupPadInst>(I) || isa<CatchPadInst>(I) ||
          isa<CatchSwitchInst>(I) || isa<ResumeInst>(I) ||
          isa<CatchReturnInst>(I) || isa<CleanupReturnInst>(I))
        return true;
    }
  }
  return false;
}

bool unsafeFunction(const Function &F) {
  if (!F.hasExactDefinition() || F.isInterposable() || F.hasComdat() ||
      F.hasSection() || F.hasGC() || hasExceptionHandling(F) || F.isVarArg() ||
      F.getAddressSpace() != 0 || F.hasPrefixData() || F.hasPrologueData() ||
      F.hasFnAttribute("lyra.runtime") ||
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
  bool HasPack = false;
  unsigned PackIdxA = 0;
  unsigned PackIdxB = 0;
};
} // namespace

extern "C" int32_t lyra_arg_encode_module(LLVMModuleRef ModuleRef,
                                          uint64_t Seed,
                                          uint32_t EnablePack,
                                          ArgEncodeStats *Stats) {
  if (!ModuleRef || !Stats || EnablePack > 1)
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
    bool HasPack = false;
    unsigned PackIdxA = 0;
    unsigned PackIdxB = 0;
    // Never splice/clone a `lyra.vm` callee for parameter packing because its
    // private handler table holds BlockAddress constants bound to `F`.
    if (EnablePack != 0 && !F.hasFnAttribute("lyra.vm")) {
      SmallVector<unsigned, 4> PackCandidates;
      for (Argument &Arg : F.args()) {
        unsigned Idx = Arg.getArgNo();
        if (!supportedPackScalarInt(Arg.getType()) || Arg.use_empty())
          continue;
        AttributeSet PAttrs = FnAttrs.getParamAttrs(Idx);
        // Packing mixes bits across both lanes via odd multiplication mod 2^64,
        // so require noundef on both parameters to keep poison/undef semantics exact.
        if (!PAttrs.hasAttribute(Attribute::NoUndef) ||
            hasBlockedPackParamAttr(PAttrs))
          continue;
        bool CallBlocked = false;
        for (CallInst *CI : Calls) {
          if (hasBlockedPackParamAttr(CI->getAttributes().getParamAttrs(Idx))) {
            CallBlocked = true;
            break;
          }
        }
        if (!CallBlocked) {
          PackCandidates.push_back(Idx);
          if (PackCandidates.size() == 2)
            break;
        }
      }
      if (PackCandidates.size() == 2) {
        HasPack = true;
        PackIdxA = PackCandidates[0];
        PackIdxB = PackCandidates[1];
      }
    }

    SmallVector<unsigned, kMaxParamsPerFunction> EligibleParams;
    for (Argument &Arg : F.args()) {
      if (EligibleParams.size() == kMaxParamsPerFunction)
        break;
      unsigned Idx = Arg.getArgNo();
      if (HasPack && (Idx == PackIdxA || Idx == PackIdxB))
        continue;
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

    if (EligibleParams.empty() && !EncodeRet && !HasPack) {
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
    P.HasPack = HasPack;
    P.PackIdxA = PackIdxA;
    P.PackIdxB = PackIdxB;
    PlannedCalls += P.Calls.size();
    Plans.push_back(std::move(P));
  }

  LLVMContext &ModCtx = M->getContext();
  bool CanBarrier = supportedBarrierTarget(*M);
  unsigned ArgEncMDKind = ModCtx.getMDKindID("lyra.arg_encode");
  MDNode *ArgEncMD = MDNode::get(ModCtx, {});
  auto MarkArgEnc = [&](Value *V) -> Value * {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata(ArgEncMDKind, ArgEncMD);
    return V;
  };

  for (Plan &P : Plans) {
    Function *FPtr = P.Fn;
    // 0. If packing two narrow scalar parameters into one bijectively encoded
    // i64 register, create a private replacement function with the reduced
    // signature, splice F's body into it, and rewrite every direct call site.
    if (P.HasPack) {
      Function &OldF = *FPtr;
      LLVMContext &C = M->getContext();
      auto *I64Ty = Type::getInt64Ty(C);
      unsigned IdxA = P.PackIdxA;
      unsigned IdxB = P.PackIdxB;
      SmallVector<Type *, 8> NewParamTys;
      SmallVector<int, 8> OldToNew(OldF.arg_size(), -1);
      for (unsigned I = 0; I != OldF.arg_size(); ++I) {
        if (I == IdxB)
          continue;
        OldToNew[I] = static_cast<int>(NewParamTys.size());
        NewParamTys.push_back(I == IdxA ? static_cast<Type *>(I64Ty)
                                        : OldF.getArg(I)->getType());
      }
      unsigned NewIdxA = static_cast<unsigned>(OldToNew[IdxA]);
      FunctionType *NewFT =
          FunctionType::get(OldF.getReturnType(), NewParamTys, false);
      Function *NewF = Function::Create(NewFT, OldF.getLinkage(),
                                        OldF.getAddressSpace(), "", M);
      NewF->takeName(&OldF);
      NewF->setCallingConv(OldF.getCallingConv());
      NewF->setVisibility(OldF.getVisibility());
      NewF->setDLLStorageClass(OldF.getDLLStorageClass());
      NewF->setDSOLocal(OldF.isDSOLocal());
      NewF->setUnnamedAddr(OldF.getUnnamedAddr());
      if (OldF.hasPersonalityFn())
        NewF->setPersonalityFn(OldF.getPersonalityFn());
      NewF->setSubprogram(OldF.getSubprogram());
      OldF.setSubprogram(nullptr);

      const AttributeList &OldAL = OldF.getAttributes();
      SmallVector<AttributeSet, 8> NewParamAttrs(NewParamTys.size());
      for (unsigned I = 0; I != OldF.arg_size(); ++I) {
        if (I == IdxA || I == IdxB)
          continue;
        NewParamAttrs[OldToNew[I]] = OldAL.getParamAttrs(I);
      }
      // Both IdxA and IdxB are verified noundef on OldF and packed via
      // poison-free zext/shl/or/mul/xor, so the packed i64 param is noundef.
      NewParamAttrs[NewIdxA] =
          AttributeSet::get(C, {Attribute::get(C, Attribute::NoUndef)});
      NewF->setAttributes(AttributeList::get(C, OldAL.getFnAttrs(),
                                             OldAL.getRetAttrs(),
                                             NewParamAttrs));

      NewF->splice(NewF->begin(), &OldF);

      for (unsigned I = 0; I != OldF.arg_size(); ++I) {
        if (I == IdxA || I == IdxB)
          continue;
        Argument *NewArg = NewF->getArg(OldToNew[I]);
        NewArg->setName(OldF.getArg(I)->getName());
        OldF.getArg(I)->replaceAllUsesWith(NewArg);
      }

      bool Swap = (nextRandom(Seed) & 1u) != 0;
      unsigned LoIdx = Swap ? IdxB : IdxA;
      unsigned HiIdx = Swap ? IdxA : IdxB;
      auto *LoTy = cast<IntegerType>(OldF.getArg(LoIdx)->getType());
      auto *HiTy = cast<IntegerType>(OldF.getArg(HiIdx)->getType());
      unsigned Shift = LoTy->getBitWidth();
      AffineKey PackKey = pickKey(64, Seed);

      IRBuilder<> EntryB(&NewF->getEntryBlock(),
                         NewF->getEntryBlock().getFirstInsertionPt());
      Argument *PackedArg = NewF->getArg(NewIdxA);
      PackedArg->setName("lyra.arg.packed");
      Value *Unx = MarkArgEnc(EntryB.CreateXor(
          PackedArg, ConstantInt::get(I64Ty, PackKey.Xor), "lyra.pack.dec.xor"));
      Value *Dec = MarkArgEnc(EntryB.CreateMul(
          Unx, ConstantInt::get(I64Ty, PackKey.MulInv), "lyra.pack.dec"));
      Value *LoVal = MarkArgEnc(EntryB.CreateTrunc(Dec, LoTy, "lyra.pack.lo"));
      Value *HiShift = MarkArgEnc(EntryB.CreateLShr(
          Dec, ConstantInt::get(I64Ty, Shift), "lyra.pack.hi.shr"));
      Value *HiVal =
          MarkArgEnc(EntryB.CreateTrunc(HiShift, HiTy, "lyra.pack.hi"));
      OldF.getArg(LoIdx)->replaceAllUsesWith(LoVal);
      OldF.getArg(HiIdx)->replaceAllUsesWith(HiVal);
      Stats->instructions_added += 5;
      Stats->params_encoded += 2;
      ++Stats->param_pairs_packed;

      for (CallInst *&CI : P.Calls) {
        IRBuilder<> CallB(CI);
        Value *Lo64 = MarkArgEnc(CallB.CreateZExt(CI->getArgOperand(LoIdx),
                                                  I64Ty, "lyra.pack.lo64"));
        Value *Hi64 = MarkArgEnc(CallB.CreateZExt(CI->getArgOperand(HiIdx),
                                                  I64Ty, "lyra.pack.hi64"));
        Value *HiShl = MarkArgEnc(CallB.CreateShl(
            Hi64, ConstantInt::get(I64Ty, Shift), "lyra.pack.hi.shl"));
        Value *Combined =
            MarkArgEnc(CallB.CreateOr(Lo64, HiShl, "lyra.pack.or"));
        Value *PackMulK = emitVmAwareKey(
            CallB, I64Ty, PackKey.Mul, Seed, CI->getFunction(), CanBarrier,
            Stats->instructions_added, "lyra.pack.km.op", "lyra.pack.km");
        Value *PackXorK = emitVmAwareKey(
            CallB, I64Ty, PackKey.Xor, Seed, CI->getFunction(), CanBarrier,
            Stats->instructions_added, "lyra.pack.kx.op", "lyra.pack.kx");
        Value *Mul =
            MarkArgEnc(CallB.CreateMul(Combined, PackMulK, "lyra.pack.enc.mul"));
        Value *Enc =
            MarkArgEnc(CallB.CreateXor(Mul, PackXorK, "lyra.pack.enc"));

        SmallVector<Value *, 8> NewArgs;
        const AttributeList &OldCallAL = CI->getAttributes();
        SmallVector<AttributeSet, 8> NewCallParamAttrs;
        for (unsigned I = 0; I != OldF.arg_size(); ++I) {
          if (I == IdxB)
            continue;
          if (I == IdxA) {
            NewArgs.push_back(Enc);
            bool BothCallNoUndef =
                OldCallAL.getParamAttrs(IdxA).hasAttribute(Attribute::NoUndef) &&
                OldCallAL.getParamAttrs(IdxB).hasAttribute(Attribute::NoUndef);
            NewCallParamAttrs.push_back(
                BothCallNoUndef
                    ? AttributeSet::get(C,
                                        {Attribute::get(C, Attribute::NoUndef)})
                    : AttributeSet());
          } else {
            NewArgs.push_back(CI->getArgOperand(I));
            NewCallParamAttrs.push_back(OldCallAL.getParamAttrs(I));
          }
        }
        CallInst *NewCI = CallB.CreateCall(NewFT, NewF, NewArgs);
        NewCI->setCallingConv(CI->getCallingConv());
        NewCI->setTailCallKind(P.EncodeReturn ? CallInst::TCK_None
                                              : CI->getTailCallKind());
        NewCI->setAttributes(AttributeList::get(C, OldCallAL.getFnAttrs(),
                                                OldCallAL.getRetAttrs(),
                                                NewCallParamAttrs));
        NewCI->copyMetadata(*CI);
        CI->replaceAllUsesWith(NewCI);
        CI->eraseFromParent();
        CI = NewCI;
        Stats->instructions_added += 6;
      }

      // Remap remaining non-packed parameter indices to NewF's parameter numbering.
      for (unsigned &ParamIdx : P.Params)
        ParamIdx = static_cast<unsigned>(OldToNew[ParamIdx]);

      OldF.eraseFromParent();
      P.Fn = NewF;
      FPtr = NewF;
    }

    Function &F = *FPtr;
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
      Value *DecXorK = emitVmAwareKey(
          EntryB, ITy, Key.Xor, Seed, &F, CanBarrier, Stats->instructions_added,
          "lyra.arg.dkx.op", "lyra.arg.dkx");
      Value *DecMulK = emitVmAwareKey(
          EntryB, ITy, Key.MulInv, Seed, &F, CanBarrier,
          Stats->instructions_added, "lyra.arg.dkm.op", "lyra.arg.dkm");
      Value *XorVal =
          MarkArgEnc(EntryB.CreateXor(Arg, DecXorK, "lyra.arg.dec.xor"));
      Value *DecVal =
          MarkArgEnc(EntryB.CreateMul(XorVal, DecMulK, "lyra.arg.dec"));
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
        Value *EncMulK = emitVmAwareKey(
            CallB, ITy, Key.Mul, Seed, CI->getFunction(), CanBarrier,
            Stats->instructions_added, "lyra.arg.ekm.op", "lyra.arg.ekm");
        Value *EncXorK = emitVmAwareKey(
            CallB, ITy, Key.Xor, Seed, CI->getFunction(), CanBarrier,
            Stats->instructions_added, "lyra.arg.ekx.op", "lyra.arg.ekx");
        Value *MulVal =
            MarkArgEnc(CallB.CreateMul(OrigArg, EncMulK, "lyra.arg.enc.mul"));
        Value *EncVal =
            MarkArgEnc(CallB.CreateXor(MulVal, EncXorK, "lyra.arg.enc"));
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
        Value *RetDecXorK = emitVmAwareKey(
            AfterB, RetTy, RetKey.Xor, Seed, CI->getFunction(), CanBarrier,
            Stats->instructions_added, "lyra.ret.dkx.op", "lyra.ret.dkx");
        Value *RetDecMulK = emitVmAwareKey(
            AfterB, RetTy, RetKey.MulInv, Seed, CI->getFunction(), CanBarrier,
            Stats->instructions_added, "lyra.ret.dkm.op", "lyra.ret.dkm");
        Value *XorVal =
            MarkArgEnc(AfterB.CreateXor(CI, RetDecXorK, "lyra.ret.dec.xor"));
        Value *DecVal =
            MarkArgEnc(AfterB.CreateMul(XorVal, RetDecMulK, "lyra.ret.dec"));
        for (Use *U : OrigUses)
          U->set(DecVal);
        Stats->instructions_added += 2;
      }

      // 4. Encode every return value inside F.
      for (ReturnInst *RI : P.Returns) {
        IRBuilder<> RetB(RI);
        Value *OrigRet = RI->getReturnValue();
        Value *RetEncMulK = emitVmAwareKey(
            RetB, RetTy, RetKey.Mul, Seed, &F, CanBarrier,
            Stats->instructions_added, "lyra.ret.ekm.op", "lyra.ret.ekm");
        Value *RetEncXorK = emitVmAwareKey(
            RetB, RetTy, RetKey.Xor, Seed, &F, CanBarrier,
            Stats->instructions_added, "lyra.ret.ekx.op", "lyra.ret.ekx");
        Value *MulVal =
            MarkArgEnc(RetB.CreateMul(OrigRet, RetEncMulK, "lyra.ret.enc.mul"));
        Value *EncVal =
            MarkArgEnc(RetB.CreateXor(MulVal, RetEncXorK, "lyra.ret.enc"));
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
