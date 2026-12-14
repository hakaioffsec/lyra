// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Non-VM RSA-512 trapdoor point-function equality pass (`--constant-blind-icmp`).
// Reuses `point_function.h` to replace loop-free, non-trivial 32/64-bit scalar
// constant equality comparisons (`icmp eq/ne x, C` with C > 255 and -C > 255)
// with MontExp(Pad(zext(x) ^ P0), 65537, N) == T via the shared internal
// `"lyra.runtime"` helper `__lyra_pf_check`.

#include "llvm-c/Core.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Support/raw_ostream.h"

#include "point_function.h"
#include "startup_analysis.h"

#include <array>
#include <cstdint>
#include <string>

using namespace llvm;

namespace {

// Keep layout in sync with constant_blinding.rs.
struct PointFunctionStats {
  uint64_t functions_transformed;
  uint64_t sites_transformed;
  uint64_t instructions_added;
};

constexpr unsigned kMaxSitesPerFunc = 8;
constexpr unsigned kMaxSitesPerModule = 16;

static bool supportedTarget(const Module &M) {
  const StringRef Arch = M.getTargetTriple().getArchName();
  if (Arch != "x86_64" && Arch != "aarch64" && Arch != "arm64")
    return false;
  return M.getDataLayout().getPointerSizeInBits(0) == 64;
}

static bool hasSkipMetadata(const Instruction &I) {
  static constexpr const char *kMarkers[] = {
      "lyra.constant_blind",      "lyra.constant_blind_fp",
      "lyra.constant_blind_icmp", "lyra.gep_offset",
      "lyra.indirect_global",     "lyra.array_encode",
      "lyra.opaque_coupled",      "lyra.synthetic_icmp",
  };
  for (const char *Name : kMarkers) {
    if (I.getMetadata(Name) != nullptr)
      return true;
  }
  return false;
}

static bool shouldSkipFunction(const Function &F,
                               const SmallPtrSetImpl<const Value *> &Startup) {
  if (F.isDeclaration() || F.hasComdat())
    return true;
  GlobalValue::LinkageTypes L = F.getLinkage();
  if (L != GlobalValue::ExternalLinkage && L != GlobalValue::InternalLinkage &&
      L != GlobalValue::PrivateLinkage)
    return true;
  if (F.hasFnAttribute("lyra.no_obfuscate") || F.hasFnAttribute("lyra.vm") ||
      F.hasFnAttribute("lyra.runtime"))
    return true;
  if (Startup.contains(&F))
    return true;
  StringRef Name = F.getName();
  if (Name.starts_with("llvm.") || Name == "rust_eh_personality")
    return true;
  for (const BasicBlock &BB : F) {
    for (const Instruction &I : BB) {
      if (isa<LandingPadInst>(I) || isa<CatchPadInst>(I) ||
          isa<CleanupPadInst>(I) || isa<CatchSwitchInst>(I))
        return true;
      if (const auto *CI = dyn_cast<CallInst>(&I)) {
        if (const Function *Callee = CI->getCalledFunction()) {
          if (Callee->getName().starts_with("llvm.coro."))
            return true;
        }
      }
    }
  }
  return false;
}

} // namespace

extern "C" int32_t lyra_constant_blind_icmp_module(LLVMModuleRef ModuleRef,
                                                   uint64_t Seed,
                                                   PointFunctionStats *Stats) {
  if (!ModuleRef || !Stats)
    return -1;
  *Stats = {};
  Module &M = *unwrap(ModuleRef);
  if (!supportedTarget(M))
    return 0;

  LLVMContext &C = M.getContext();
  IntegerType *I64 = Type::getInt64Ty(C);
  MDNode *MarkerNode = MDNode::get(C, {});

  SmallVector<const Value *, 16> Roots;
  SmallPtrSet<const Value *, 32> StartupSet;
  lyra::startupRoots(M, "lyra.no_obfuscate", Roots);
  lyra::reachable(Roots, StartupSet);

  SmallVector<Function *, 32> Functions;
  for (Function &F : M)
    Functions.push_back(&F);

  unsigned ModuleSites = 0;
  for (Function *FPtr : Functions) {
    if (ModuleSites >= kMaxSitesPerModule)
      break;
    Function &F = *FPtr;
    if (shouldSkipFunction(F, StartupSet))
      continue;

    DominatorTree DT(F);
    LoopInfo LI(DT);

    struct Site {
      ICmpInst *Cmp;
      Value *Var;
      ConstantInt *CI;
    };
    SmallVector<Site, kMaxSitesPerFunc> Sites;
    for (BasicBlock &BB : F) {
      // Keep RSA-512 checks out of loops to preserve bounded O(1) cost per call.
      if (LI.getLoopFor(&BB) != nullptr)
        continue;
      for (Instruction &I : BB) {
        if (Sites.size() >= kMaxSitesPerFunc ||
            ModuleSites + Sites.size() >= kMaxSitesPerModule)
          break;
        auto *Cmp = dyn_cast<ICmpInst>(&I);
        if (!Cmp)
          continue;
        ICmpInst::Predicate Pred = Cmp->getPredicate();
        if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
          continue;
        auto *ITy = dyn_cast<IntegerType>(Cmp->getOperand(0)->getType());
        if (!ITy)
          continue;
        unsigned W = ITy->getBitWidth();
        if (W != 32 && W != 64)
          continue;
        if (hasSkipMetadata(*Cmp))
          continue;
        auto *C0 = dyn_cast<ConstantInt>(Cmp->getOperand(0));
        auto *C1 = dyn_cast<ConstantInt>(Cmp->getOperand(1));
        if ((C0 != nullptr) == (C1 != nullptr))
          continue;
        ConstantInt *CI = C0 ? C0 : C1;
        Value *Var = C0 ? Cmp->getOperand(1) : Cmp->getOperand(0);
        if (isa<Constant>(Var))
          continue;
        if (const auto *LIInst = dyn_cast<LoadInst>(Var)) {
          if (LIInst->isVolatile())
            continue;
        }
        if (!lyra::pfEligibleConstant(W, CI->getZExtValue()))
          continue;
        Sites.push_back({Cmp, Var, CI});
      }
      if (Sites.size() >= kMaxSitesPerFunc ||
          ModuleSites + Sites.size() >= kMaxSitesPerModule)
        break;
    }

    if (Sites.empty())
      continue;

    bool CreatedNew = false;
    Function *PfFn = lyra::getOrCreatePointFunctionHelper(M, CreatedNew);
    if (!PfFn)
      return -1;

    uint64_t BeforeInsts = F.getInstructionCount();
    unsigned FuncSites = 0;
    for (const Site &S : Sites) {
      unsigned W = cast<IntegerType>(S.CI->getType())->getBitWidth();
      uint64_t Mask = W == 64 ? ~UINT64_C(0) : UINT64_C(0xffffffff);
      uint64_t P0 = 0;
      std::array<uint64_t, lyra::kPfTableWords> Table{};
      lyra::pfBuildParams(S.CI->getZExtValue() & Mask, Seed, P0, Table);

      GlobalVariable *ParamGV = lyra::pfCreateParamGlobal(
          M, F.getName() + ".lyra.pf.cb." + std::to_string(ModuleSites), Table);

      Instruction *Prev = S.Cmp->getPrevNode();
      IRBuilder<> B(S.Cmp);

      lyra::PfCsprng MaskRng =
          lyra::PfCsprng::derive("lyra.pf.mask.v1", Seed, ModuleSites, 0);
      uint64_t Key = MaskRng.nextU64();
      while (Key == 0 || Key == P0)
        Key += 1;
      FunctionType *BarTy = FunctionType::get(I64, {I64}, false);
      InlineAsm *Bar = InlineAsm::get(BarTy, "", "=r,0", false);
      CallInst *Opaque = B.CreateCall(
          BarTy, Bar, {ConstantInt::get(I64, P0 ^ Key)}, "pf.p0.op");
      Opaque->setDoesNotAccessMemory();
      Opaque->setDoesNotThrow();
      Opaque->addFnAttr(Attribute::WillReturn);
      Value *P0Val = B.CreateXor(Opaque, ConstantInt::get(I64, Key), "pf.p0");

      Value *VarFrz = B.CreateFreeze(S.Var, "pf.var.frz");
      Value *Var64 =
          W == 64 ? VarFrz : B.CreateZExt(VarFrz, I64, "pf.var.zext");
      Value *L0 = B.CreateXor(Var64, P0Val, "pf.l0");
      CallInst *Eq = B.CreateCall(PfFn, {L0, ParamGV}, "pf.eq");
      Eq->setCallingConv(PfFn->getCallingConv());
      Value *Res = S.Cmp->getPredicate() == ICmpInst::ICMP_NE
                       ? B.CreateXor(Eq, B.getInt1(true), "pf.ne")
                       : static_cast<Value *>(Eq);

      // Mark every inserted instruction so plain constant-blinding skips them.
      for (Instruction *Cur = S.Cmp->getPrevNode(); Cur && Cur != Prev;
           Cur = Cur->getPrevNode()) {
        Cur->setMetadata("lyra.constant_blind_icmp", MarkerNode);
      }

      S.Cmp->replaceAllUsesWith(Res);
      S.Cmp->eraseFromParent();
      ++ModuleSites;
      ++FuncSites;
    }

    if (verifyFunction(F, &errs()))
      return -1;
    uint64_t AfterInsts = F.getInstructionCount();
    Stats->functions_transformed += 1;
    Stats->sites_transformed += FuncSites;
    Stats->instructions_added +=
        AfterInsts > BeforeInsts ? AfterInsts - BeforeInsts : 0;
  }

  return 0;
}
