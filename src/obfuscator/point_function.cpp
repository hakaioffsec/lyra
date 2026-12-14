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
#include "llvm/IR/DataLayout.h"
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
constexpr unsigned kMaxSwitchCasesPerInst = 4;

static bool supportedTarget(const Module &M) {
  const StringRef Arch = M.getTargetTriple().getArchName();
  if (Arch != "x86_64" && Arch != "aarch64" && Arch != "arm64")
    return false;
  const DataLayout &DL = M.getDataLayout();
  return DL.isLittleEndian() && DL.getPointerSizeInBits(0) == 64;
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

static bool flattenConstantBytes(const Constant *C, const DataLayout &DL,
                                 uint64_t BaseOff,
                                 SmallVectorImpl<uint8_t> &Buf) {
  Type *Ty = C->getType();
  uint64_t Size = DL.getTypeAllocSize(Ty);
  if (BaseOff + Size > Buf.size())
    return false;
  if (isa<ConstantAggregateZero>(C))
    return true;
  if (const auto *CDS = dyn_cast<ConstantDataSequential>(C)) {
    StringRef Raw = CDS->getRawDataValues();
    if (Raw.size() > Size)
      return false;
    for (size_t I = 0; I != Raw.size(); ++I)
      Buf[BaseOff + I] = static_cast<uint8_t>(Raw[I]);
    return true;
  }
  if (const auto *CI = dyn_cast<ConstantInt>(C)) {
    unsigned Bits = CI->getBitWidth();
    if (Bits == 0 || (Bits % 8) != 0 || Bits > 64)
      return false;
    uint64_t Val = CI->getZExtValue();
    unsigned Bytes = Bits / 8;
    for (unsigned B = 0; B != Bytes; ++B)
      Buf[BaseOff + B] = static_cast<uint8_t>(Val >> (8 * B));
    return true;
  }
  if (const auto *CA = dyn_cast<ConstantArray>(C)) {
    uint64_t ElemSize = DL.getTypeAllocSize(CA->getType()->getElementType());
    for (unsigned I = 0, E = CA->getNumOperands(); I != E; ++I) {
      if (!flattenConstantBytes(CA->getOperand(I), DL, BaseOff + I * ElemSize,
                                Buf))
        return false;
    }
    return true;
  }
  if (const auto *CS = dyn_cast<ConstantStruct>(C)) {
    const StructLayout *SL = DL.getStructLayout(CS->getType());
    for (unsigned I = 0, E = CS->getNumOperands(); I != E; ++I) {
      if (!flattenConstantBytes(CS->getOperand(I), DL,
                                BaseOff + SL->getElementOffset(I), Buf))
        return false;
    }
    return true;
  }
  return false;
}

static bool extractConstantBytes(Value *V, const DataLayout &DL, uint64_t Len,
                                 SmallVectorImpl<uint8_t> &OutBytes,
                                 GlobalVariable *&OutGV) {
  APInt Off(DL.getIndexSizeInBits(0), 0);
  Value *Base =
      V->stripAndAccumulateConstantOffsets(DL, Off, /*AllowNonInbounds=*/false);
  auto *GV = dyn_cast<GlobalVariable>(Base);
  if (!GV || !GV->isConstant() || !GV->hasDefinitiveInitializer() ||
      GV->isThreadLocal() || GV->hasMetadata("lyra.no_obfuscate") ||
      GV->hasMetadata("lyra.runtime"))
    return false;
  if (Off.isNegative())
    return false;
  uint64_t Start = Off.getZExtValue();
  uint64_t AllocSize = DL.getTypeAllocSize(GV->getValueType());
  if (Start > AllocSize || Len > AllocSize - Start || AllocSize > 4096)
    return false;
  SmallVector<uint8_t, 128> Full(static_cast<size_t>(AllocSize), 0);
  if (!flattenConstantBytes(GV->getInitializer(), DL, 0, Full))
    return false;
  OutBytes.assign(Full.begin() + Start, Full.begin() + Start + Len);
  OutGV = GV;
  return true;
}

static bool nonTrivialBytes(ArrayRef<uint8_t> Bytes) {
  if (Bytes.size() < lyra::kPfMinMemEqBytes ||
      Bytes.size() > lyra::kPfMaxMemEqBytes)
    return false;
  uint8_t First = Bytes[0];
  for (uint8_t B : Bytes) {
    if (B != First)
      return true;
  }
  return false;
}

static Value *emitScalarPfCheck(IRBuilder<> &B, Module &M, Function &F,
                                Function *PfFn, Value *Var, unsigned Width,
                                uint64_t TargetConst, uint64_t &Seed,
                                unsigned SiteId, MDNode *MarkerNode) {
  LLVMContext &C = M.getContext();
  IntegerType *I64 = Type::getInt64Ty(C);
  uint64_t Mask = Width == 64 ? ~UINT64_C(0) : UINT64_C(0xffffffff);
  uint64_t P0 = 0;
  std::array<uint64_t, lyra::kPfTableWords> Table{};
  lyra::pfBuildParams(TargetConst & Mask, Seed, P0, Table);

  GlobalVariable *ParamGV = lyra::pfCreateParamGlobal(
      M, F.getName() + ".lyra.pf.cb." + std::to_string(SiteId), Table);

  Instruction *Anchor = B.GetInsertPoint() == B.GetInsertBlock()->end()
                            ? (B.GetInsertBlock()->empty()
                                   ? nullptr
                                   : &B.GetInsertBlock()->back())
                            : B.GetInsertPoint()->getPrevNode();

  lyra::PfCsprng MaskRng =
      lyra::PfCsprng::derive("lyra.pf.mask.v1", Seed, SiteId, 0);
  uint64_t Key = MaskRng.nextU64();
  while (Key == 0 || Key == P0)
    Key += 1;
  FunctionType *BarTy = FunctionType::get(I64, {I64}, false);
  InlineAsm *Bar = InlineAsm::get(BarTy, "", "=r,0", false);
  CallInst *Opaque =
      B.CreateCall(BarTy, Bar, {ConstantInt::get(I64, P0 ^ Key)}, "pf.p0.op");
  Opaque->setDoesNotAccessMemory();
  Opaque->setDoesNotThrow();
  Opaque->addFnAttr(Attribute::WillReturn);
  Value *P0Val = B.CreateXor(Opaque, ConstantInt::get(I64, Key), "pf.p0");

  Value *VarFrz = B.CreateFreeze(Var, "pf.var.frz");
  Value *Var64 =
      Width == 64 ? VarFrz : B.CreateZExt(VarFrz, I64, "pf.var.zext");
  Value *L0 = B.CreateXor(Var64, P0Val, "pf.l0");
  CallInst *Eq = B.CreateCall(PfFn, {L0, ParamGV}, "pf.eq");
  Eq->setCallingConv(PfFn->getCallingConv());

  // Mark every inserted instruction so plain constant-blinding skips them.
  Instruction *Start = Anchor ? Anchor->getNextNode()
                              : (B.GetInsertBlock()->empty()
                                     ? nullptr
                                     : &B.GetInsertBlock()->front());
  for (Instruction *Cur = Start; Cur; Cur = Cur->getNextNode()) {
    Cur->setMetadata("lyra.constant_blind_icmp", MarkerNode);
    if (Cur == Eq)
      break;
  }
  return Eq;
}

struct OrTreeLeaf {
  Value *Var;
  unsigned Width;
  uint64_t TargetLo;
  uint64_t TargetHi;
};

struct OrTreeSite {
  ICmpInst *Cmp;
  unsigned TotalWords = 0;
  SmallVector<OrTreeLeaf, 7> Leaves;
  SmallVector<Instruction *, 16> TreeInsts;
};

static bool matchOrTree(ICmpInst *Cmp, Value *Root, OrTreeSite &OutSite) {
  // Match `(d_0 | d_1 | ... | d_{k-1}) ==/!= 0` (total <= 7 i64 words =
  // 448 bits) where each leaf `d_i` is `var ^ C`, `var - C`, `C - var`,
  // `var + (-C)`, or plain `var` (target 0), optionally wrapped in `zext`,
  // supporting i8..i64 AND i128 (x86-64 ExpandMemCmp / Rust u128), with
  // at least one non-trivial 32/64/128-bit target constant.
  SmallVector<Value *, 16> Work;
  Work.push_back(Root);
  SmallPtrSet<const Value *, 32> Seen;
  bool HasNonTrivial = false;
  bool HasDiffOp = false;
  while (!Work.empty()) {
    Value *Cur = Work.pop_back_val();
    if (!Seen.insert(Cur).second)
      return false;
    if (auto *BO = dyn_cast<BinaryOperator>(Cur)) {
      if (BO->getOpcode() == Instruction::Or) {
        if (hasSkipMetadata(*BO))
          return false;
        OutSite.TreeInsts.push_back(BO);
        Work.push_back(BO->getOperand(1));
        Work.push_back(BO->getOperand(0));
        continue;
      }
    }
    Value *LeafVal = Cur;
    if (auto *ZE = dyn_cast<ZExtInst>(LeafVal)) {
      if (!hasSkipMetadata(*ZE) && isa<IntegerType>(ZE->getSrcTy())) {
        OutSite.TreeInsts.push_back(ZE);
        LeafVal = ZE->getOperand(0);
      }
    }
    auto *LeafITy = dyn_cast<IntegerType>(LeafVal->getType());
    if (!LeafITy)
      return false;
    unsigned VarW = LeafITy->getBitWidth();
    if (VarW > 128 || (VarW > 64 && VarW != 128))
      return false;
    unsigned LeafWords = VarW == 128 ? 2u : 1u;
    if (OutSite.TotalWords + LeafWords > 7)
      return false;
    Value *Var = LeafVal;
    uint64_t TargetLo = 0;
    uint64_t TargetHi = 0;
    if (auto *BO = dyn_cast<BinaryOperator>(LeafVal)) {
      unsigned Opc = BO->getOpcode();
      if ((Opc == Instruction::Xor || Opc == Instruction::Sub ||
           Opc == Instruction::Add) &&
          !hasSkipMetadata(*BO)) {
        auto *C0 = dyn_cast<ConstantInt>(BO->getOperand(0));
        auto *C1 = dyn_cast<ConstantInt>(BO->getOperand(1));
        if ((C0 != nullptr) != (C1 != nullptr)) {
          ConstantInt *CI = C0 ? C0 : C1;
          Value *Other = C0 ? BO->getOperand(1) : BO->getOperand(0);
          if (!isa<Constant>(Other)) {
            APInt Raw = CI->getValue();
            APInt Eff = (Opc == Instruction::Add) ? (-Raw) : Raw;
            if (VarW == 128) {
              TargetLo = Eff.extractBitsAsZExtValue(64, 0);
              TargetHi = Eff.extractBitsAsZExtValue(64, 64);
            } else {
              TargetLo = Eff.getZExtValue();
            }
            Var = Other;
            HasDiffOp = true;
            OutSite.TreeInsts.push_back(BO);
          }
        }
      }
    }
    if (isa<Constant>(Var))
      return false;
    if (const auto *LIInst = dyn_cast<LoadInst>(Var)) {
      if (LIInst->isVolatile())
        return false;
    }
    if (VarW == 128) {
      if (lyra::pfEligibleConstant(64, TargetLo) ||
          lyra::pfEligibleConstant(64, TargetHi))
        HasNonTrivial = true;
    } else if ((VarW == 32 || VarW == 64) &&
               lyra::pfEligibleConstant(VarW, TargetLo)) {
      HasNonTrivial = true;
    }
    OutSite.Leaves.push_back({Var, VarW, TargetLo, TargetHi});
    OutSite.TotalWords += LeafWords;
  }
  if (!HasDiffOp || !HasNonTrivial || OutSite.Leaves.empty())
    return false;
  OutSite.Cmp = Cmp;
  return true;
}

static void rewriteMultiWordOrTree(Module &M, Function *MemEqFn,
                                   AllocaInst *WordsAlloca,
                                   const OrTreeSite &OS, uint64_t &Seed,
                                   const std::string &ParamName,
                                   MDNode *MarkerNode) {
  LLVMContext &C = M.getContext();
  IntegerType *I64 = Type::getInt64Ty(C);
  IntegerType *I128 = Type::getInt128Ty(C);
  IRBuilder<> B(OS.Cmp);
  SmallVector<uint8_t, 56> TargetBytes(OS.TotalWords * 8, 0);
  size_t WordPos = 0;
  for (const OrTreeLeaf &L : OS.Leaves) {
    for (unsigned Byte = 0; Byte != 8; ++Byte)
      TargetBytes[WordPos * 8 + Byte] =
          static_cast<uint8_t>(L.TargetLo >> (8 * Byte));
    ++WordPos;
    if (L.Width == 128) {
      for (unsigned Byte = 0; Byte != 8; ++Byte)
        TargetBytes[WordPos * 8 + Byte] =
            static_cast<uint8_t>(L.TargetHi >> (8 * Byte));
      ++WordPos;
    }
  }
  std::array<uint64_t, lyra::kPfTableWords> Table{};
  lyra::pfBuildMemEqParams(TargetBytes.data(), TargetBytes.size(), Seed, Table);
  GlobalVariable *ParamGV = lyra::pfCreateParamGlobal(M, ParamName, Table);

  Instruction *Prev = OS.Cmp->getPrevNode();
  uint32_t SlotIdx = 0;
  for (const OrTreeLeaf &L : OS.Leaves) {
    Value *Frz = B.CreateFreeze(L.Var, "pf.mw.frz");
    if (L.Width == 128) {
      Value *Lo = B.CreateTrunc(Frz, I64, "pf.mw.lo");
      Value *Hi = B.CreateTrunc(
          B.CreateLShr(Frz, ConstantInt::get(I128, 64), "pf.mw.shr"), I64,
          "pf.mw.hi");
      B.CreateStore(Lo, B.CreateInBoundsGEP(I64, WordsAlloca,
                                            B.getInt32(SlotIdx++), "pf.mw.p"));
      B.CreateStore(Hi, B.CreateInBoundsGEP(I64, WordsAlloca,
                                            B.getInt32(SlotIdx++), "pf.mw.p"));
    } else {
      Value *W64 = L.Width == 64 ? Frz : B.CreateZExt(Frz, I64, "pf.mw.z");
      B.CreateStore(W64, B.CreateInBoundsGEP(I64, WordsAlloca,
                                             B.getInt32(SlotIdx++), "pf.mw.p"));
    }
  }
  CallInst *CallEq = B.CreateCall(
      MemEqFn, {WordsAlloca, ConstantInt::get(I64, OS.TotalWords * 8), ParamGV},
      "pf.mw.eq");
  CallEq->setCallingConv(MemEqFn->getCallingConv());
  for (Instruction *Cur = OS.Cmp->getPrevNode(); Cur && Cur != Prev;
       Cur = Cur->getPrevNode()) {
    Cur->setMetadata("lyra.constant_blind_icmp", MarkerNode);
  }
  Value *Res = CallEq;
  if (OS.Cmp->getPredicate() == ICmpInst::ICMP_NE) {
    auto *Ne = cast<Instruction>(B.CreateXor(CallEq, B.getInt1(true), "pf.mw.ne"));
    Ne->setMetadata("lyra.constant_blind_icmp", MarkerNode);
    Res = Ne;
  }
  OS.Cmp->replaceAllUsesWith(Res);
  OS.Cmp->eraseFromParent();

  // Erase now-dead XOR/SUB/ADD/OR/ZEXT tree instructions so plaintext
  // expanded-memcmp / multi-word constants vanish from IR and .text.
  bool Progress = true;
  SmallPtrSet<Instruction *, 16> Erased;
  while (Progress) {
    Progress = false;
    for (Instruction *TI : OS.TreeInsts) {
      if (Erased.contains(TI))
        continue;
      if (TI->use_empty()) {
        TI->eraseFromParent();
        Erased.insert(TI);
        Progress = true;
      }
    }
  }
}

} // namespace

extern "C" int32_t lyra_constant_blind_memeq_module(LLVMModuleRef ModuleRef,
                                                    uint64_t Seed,
                                                    PointFunctionStats *Stats) {
  if (!ModuleRef || !Stats)
    return -1;
  *Stats = {};
  Module &M = *unwrap(ModuleRef);
  if (!supportedTarget(M))
    return 0;

  LLVMContext &C = M.getContext();
  const DataLayout &DL = M.getDataLayout();
  IntegerType *I64 = Type::getInt64Ty(C);
  MDNode *MarkerNode = MDNode::get(C, {});

  SmallVector<const Value *, 16> Roots;
  SmallPtrSet<const Value *, 32> StartupSet;
  lyra::startupRoots(M, "lyra.no_obfuscate", Roots);
  lyra::reachable(Roots, StartupSet);

  SmallVector<Function *, 32> Functions;
  for (Function &F : M)
    Functions.push_back(&F);

  SmallPtrSet<GlobalVariable *, 16> CandidateDeadGlobals;
  unsigned ModuleSites = 0;

  for (Function *FPtr : Functions) {
    if (ModuleSites >= kMaxSitesPerModule)
      break;
    Function &F = *FPtr;
    if (shouldSkipFunction(F, StartupSet))
      continue;

    DominatorTree DT(F);
    LoopInfo LI(DT);

    struct MemEqSite {
      CallInst *Call;
      Value *VarBuf;
      Value *ConstArg;
      uint64_t Len;
      GlobalVariable *ConstGV;
      SmallVector<uint8_t, 56> Bytes;
      SmallVector<ICmpInst *, 4> Users;
    };
    SmallVector<MemEqSite, kMaxSitesPerFunc> Sites;
    SmallVector<OrTreeSite, kMaxSitesPerFunc> MultiWordOrSites;
    unsigned PlannedFuncSites = 0;

    for (BasicBlock &BB : F) {
      if (LI.getLoopFor(&BB) != nullptr)
        continue;
      for (Instruction &I : BB) {
        if (PlannedFuncSites >= kMaxSitesPerFunc ||
            ModuleSites + PlannedFuncSites >= kMaxSitesPerModule)
          break;
        if (auto *Cmp = dyn_cast<ICmpInst>(&I)) {
          ICmpInst::Predicate Pred = Cmp->getPredicate();
          if ((Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE) &&
              !hasSkipMetadata(*Cmp)) {
            if (auto *ITy =
                    dyn_cast<IntegerType>(Cmp->getOperand(0)->getType())) {
              unsigned W = ITy->getBitWidth();
              if (W == 32 || W == 64 || W == 128) {
                auto *C0 = dyn_cast<ConstantInt>(Cmp->getOperand(0));
                auto *C1 = dyn_cast<ConstantInt>(Cmp->getOperand(1));
                if ((C0 != nullptr) != (C1 != nullptr)) {
                  ConstantInt *CI = C0 ? C0 : C1;
                  Value *Var = C0 ? Cmp->getOperand(1) : Cmp->getOperand(0);
                  bool VolatileLoad = false;
                  if (const auto *LIInst = dyn_cast<LoadInst>(Var))
                    VolatileLoad = LIInst->isVolatile();
                  if (!isa<Constant>(Var) && !VolatileLoad && CI->isZero()) {
                    OrTreeSite OS;
                    if (matchOrTree(Cmp, Var, OS) && OS.TotalWords >= 2) {
                      MultiWordOrSites.push_back(std::move(OS));
                      ++PlannedFuncSites;
                    }
                  }
                }
              }
            }
          }
          continue;
        }
        auto *CI = dyn_cast<CallInst>(&I);
        if (!CI || CI->isMustTailCall() || hasSkipMetadata(*CI))
          continue;
        Function *Callee = CI->getCalledFunction();
        if (!Callee || !Callee->isDeclaration())
          continue;
        StringRef CName = Callee->getName();
        if (CName != "memcmp" && CName != "bcmp")
          continue;
        if (CI->arg_size() != 3 || !CI->getType()->isIntegerTy())
          continue;
        Value *A0 = CI->getArgOperand(0);
        Value *A1 = CI->getArgOperand(1);
        auto *LenCI = dyn_cast<ConstantInt>(CI->getArgOperand(2));
        if (!A0->getType()->isPointerTy() || !A1->getType()->isPointerTy() ||
            !LenCI)
          continue;
        uint64_t Len = LenCI->getZExtValue();
        if (Len < lyra::kPfMinMemEqBytes || Len > lyra::kPfMaxMemEqBytes)
          continue;
        if (CI->use_empty())
          continue;

        SmallVector<ICmpInst *, 4> CmpUsers;
        bool AllEqZero = true;
        for (User *U : CI->users()) {
          auto *Cmp = dyn_cast<ICmpInst>(U);
          if (!Cmp || hasSkipMetadata(*Cmp)) {
            AllEqZero = false;
            break;
          }
          ICmpInst::Predicate Pred = Cmp->getPredicate();
          if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE) {
            AllEqZero = false;
            break;
          }
          Value *Other = Cmp->getOperand(0) == CI ? Cmp->getOperand(1)
                                                  : Cmp->getOperand(0);
          auto *Zero = dyn_cast<ConstantInt>(Other);
          if (!Zero || !Zero->isZero()) {
            AllEqZero = false;
            break;
          }
          CmpUsers.push_back(Cmp);
        }
        if (!AllEqZero || CmpUsers.empty())
          continue;

        SmallVector<uint8_t, 56> B0, B1;
        GlobalVariable *GV0 = nullptr;
        GlobalVariable *GV1 = nullptr;
        bool IsC0 = extractConstantBytes(A0, DL, Len, B0, GV0);
        bool IsC1 = extractConstantBytes(A1, DL, Len, B1, GV1);
        if (IsC0 == IsC1)
          continue;

        MemEqSite Site;
        Site.Call = CI;
        Site.VarBuf = IsC0 ? A1 : A0;
        Site.ConstArg = IsC0 ? A0 : A1;
        Site.Len = Len;
        Site.ConstGV = IsC0 ? GV0 : GV1;
        Site.Bytes = IsC0 ? std::move(B0) : std::move(B1);
        if (!nonTrivialBytes(Site.Bytes))
          continue;
        Site.Users = std::move(CmpUsers);
        Sites.push_back(std::move(Site));
        ++PlannedFuncSites;
      }
      if (PlannedFuncSites >= kMaxSitesPerFunc ||
          ModuleSites + PlannedFuncSites >= kMaxSitesPerModule)
        break;
    }

    if (Sites.empty() && MultiWordOrSites.empty())
      continue;

    bool CreatedNew = false;
    Function *MemEqFn = lyra::getOrCreatePointFunctionMemEqHelper(M, CreatedNew);
    if (!MemEqFn)
      return -1;
    AllocaInst *WordsAlloca = nullptr;
    if (!MultiWordOrSites.empty()) {
      IRBuilder<> EB(&F.getEntryBlock(), F.getEntryBlock().getFirstInsertionPt());
      WordsAlloca = EB.CreateAlloca(ArrayType::get(I64, 7), nullptr, "pf.words");
      WordsAlloca->setAlignment(Align(8));
      WordsAlloca->setMetadata("lyra.constant_blind_icmp", MarkerNode);
    }

    uint64_t BeforeInsts = F.getInstructionCount();
    unsigned FuncSites = 0;
    for (const MemEqSite &S : Sites) {
      std::array<uint64_t, lyra::kPfTableWords> Table{};
      lyra::pfBuildMemEqParams(S.Bytes.data(), S.Bytes.size(), Seed, Table);
      GlobalVariable *ParamGV = lyra::pfCreateParamGlobal(
          M, F.getName() + ".lyra.pf.mem." + std::to_string(ModuleSites),
          Table);

      IRBuilder<> B(S.Call);
      CallInst *Eq = B.CreateCall(
          MemEqFn, {S.VarBuf, ConstantInt::get(I64, S.Len), ParamGV},
          "pf.mem.eq");
      Eq->setCallingConv(MemEqFn->getCallingConv());
      Eq->setMetadata("lyra.constant_blind_icmp", MarkerNode);

      for (ICmpInst *Cmp : S.Users) {
        if (Cmp->getPredicate() == ICmpInst::ICMP_EQ) {
          Cmp->replaceAllUsesWith(Eq);
        } else {
          IRBuilder<> CB(Cmp);
          auto *Ne = cast<Instruction>(
              CB.CreateXor(Eq, CB.getInt1(true), "pf.mem.ne"));
          Ne->setMetadata("lyra.constant_blind_icmp", MarkerNode);
          Cmp->replaceAllUsesWith(Ne);
        }
        Cmp->eraseFromParent();
      }
      S.Call->eraseFromParent();
      Value *DeadPtr = S.ConstArg;
      while (auto *DeadInst = dyn_cast_or_null<Instruction>(DeadPtr)) {
        if ((!isa<GetElementPtrInst>(DeadInst) && !isa<CastInst>(DeadInst)) ||
            !DeadInst->use_empty())
          break;
        Value *Next = DeadInst->getOperand(0);
        DeadInst->eraseFromParent();
        DeadPtr = Next;
      }
      if (S.ConstGV)
        CandidateDeadGlobals.insert(S.ConstGV);
      ++ModuleSites;
      ++FuncSites;
    }
    for (const OrTreeSite &OS : MultiWordOrSites) {
      rewriteMultiWordOrTree(
          M, MemEqFn, WordsAlloca, OS, Seed,
          (F.getName() + ".lyra.pf.memmw." + std::to_string(ModuleSites)).str(),
          MarkerNode);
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

  for (GlobalVariable *GV : CandidateDeadGlobals) {
    GV->removeDeadConstantUsers();
    if (GV->isDiscardableIfUnused() && GV->use_empty() &&
        !GV->hasMetadata("lyra.no_obfuscate")) {
      GV->eraseFromParent();
    }
  }

  return 0;
}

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
    struct SwitchCaseSite {
      ConstantInt *CaseVal;
      BasicBlock *Dest;
    };
    struct SwitchSite {
      SwitchInst *SI;
      SmallVector<SwitchCaseSite, kMaxSwitchCasesPerInst> Cases;
    };
    SmallVector<Site, kMaxSitesPerFunc> Sites;
    SmallVector<OrTreeSite, kMaxSitesPerFunc> OrTreeSites;
    SmallVector<SwitchSite, 4> SwitchSites;
    unsigned PlannedFuncSites = 0;

    auto isSyntheticMergeDispatch = [&](const BasicBlock &BB,
                                        const Value *V) -> bool {
      if (!F.hasFnAttribute("lyra.merge"))
        return false;
      if (&BB == &F.getEntryBlock())
        return true;
      if (F.arg_empty())
        return false;
      const Value *SelArg = F.getArg(0);
      auto tracesToSel = [&](const Value *Start) -> bool {
        const Value *Cur = Start;
        for (unsigned Depth = 0; Depth < 6 && Cur; ++Depth) {
          if (Cur == SelArg)
            return true;
          if (const auto *Frz = dyn_cast<FreezeInst>(Cur)) {
            Cur = Frz->getOperand(0);
            continue;
          }
          if (const auto *BO = dyn_cast<BinaryOperator>(Cur)) {
            if (BO->getName().starts_with("lyra.arg.dec")) {
              Cur = BO->getOperand(0);
              continue;
            }
          }
          if (const auto *Ld = dyn_cast<LoadInst>(Cur)) {
            if (const auto *AI = dyn_cast<AllocaInst>(Ld->getPointerOperand())) {
              const Value *Stored = nullptr;
              bool SingleStore = true;
              for (const User *U : AI->users()) {
                if (const auto *St = dyn_cast<StoreInst>(U)) {
                  if (St->getPointerOperand() == AI) {
                    if (Stored) {
                      SingleStore = false;
                      break;
                    }
                    Stored = St->getValueOperand();
                  }
                } else if (!isa<LoadInst>(U)) {
                  SingleStore = false;
                  break;
                }
              }
              if (SingleStore && Stored) {
                Cur = Stored;
                continue;
              }
            }
          }
          break;
        }
        return false;
      };
      return tracesToSel(V);
    };

    for (BasicBlock &BB : F) {
      // Keep RSA-512 checks out of loops to preserve bounded O(1) cost per call.
      if (LI.getLoopFor(&BB) != nullptr)
        continue;
      for (Instruction &I : BB) {
        if (PlannedFuncSites >= kMaxSitesPerFunc ||
            ModuleSites + PlannedFuncSites >= kMaxSitesPerModule)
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
        if (W != 32 && W != 64 && W != 128)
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
        if (isSyntheticMergeDispatch(BB, Var))
          continue;
        if (const auto *LIInst = dyn_cast<LoadInst>(Var)) {
          if (LIInst->isVolatile())
            continue;
        }
        if (CI->isZero()) {
          OrTreeSite OS;
          if (matchOrTree(Cmp, Var, OS)) {
            OrTreeSites.push_back(std::move(OS));
            ++PlannedFuncSites;
          }
          continue;
        }
        if (W == 128) {
          APInt Raw = CI->getValue();
          uint64_t Lo = Raw.extractBitsAsZExtValue(64, 0);
          uint64_t Hi = Raw.extractBitsAsZExtValue(64, 64);
          if (lyra::pfEligibleConstant(64, Lo) ||
              lyra::pfEligibleConstant(64, Hi)) {
            OrTreeSite OS;
            OS.Cmp = Cmp;
            OS.TotalWords = 2;
            OS.Leaves.push_back({Var, 128, Lo, Hi});
            OrTreeSites.push_back(std::move(OS));
            ++PlannedFuncSites;
          }
          continue;
        }
        if (!lyra::pfEligibleConstant(W, CI->getZExtValue()))
          continue;
        Sites.push_back({Cmp, Var, CI});
        ++PlannedFuncSites;
      }

      // Skip synthetic function_merge dispatcher switches (entry or
      // flattened/duplicated selector) so hot merged helper calls never incur
      // RSA-512 overhead while keeping user switches inside merged bodies
      // protected.
      if (PlannedFuncSites < kMaxSitesPerFunc &&
          ModuleSites + PlannedFuncSites < kMaxSitesPerModule) {
        if (auto *SI = dyn_cast<SwitchInst>(BB.getTerminator())) {
          Value *Cond = SI->getCondition();
          if (isSyntheticMergeDispatch(BB, Cond))
            continue;
          auto *ITy = dyn_cast<IntegerType>(Cond->getType());
          bool VolatileLoad = false;
          if (const auto *LIInst = dyn_cast<LoadInst>(Cond))
            VolatileLoad = LIInst->isVolatile();
          if (ITy && (ITy->getBitWidth() == 32 || ITy->getBitWidth() == 64) &&
              !isa<Constant>(Cond) && !VolatileLoad && !hasSkipMetadata(*SI)) {
            unsigned W = ITy->getBitWidth();
            SwitchSite SS{SI, {}};
            for (const auto &Case : SI->cases()) {
              if (SS.Cases.size() >= kMaxSwitchCasesPerInst ||
                  PlannedFuncSites >= kMaxSitesPerFunc ||
                  ModuleSites + PlannedFuncSites >= kMaxSitesPerModule)
                break;
              ConstantInt *CV = Case.getCaseValue();
              if (!lyra::pfEligibleConstant(W, CV->getZExtValue()))
                continue;
              SS.Cases.push_back({CV, Case.getCaseSuccessor()});
              ++PlannedFuncSites;
            }
            if (!SS.Cases.empty())
              SwitchSites.push_back(std::move(SS));
          }
        }
      }

      if (PlannedFuncSites >= kMaxSitesPerFunc ||
          ModuleSites + PlannedFuncSites >= kMaxSitesPerModule)
        break;
    }

    if (Sites.empty() && OrTreeSites.empty() && SwitchSites.empty())
      continue;

    bool NeedScalarHelper = !Sites.empty() || !SwitchSites.empty();
    bool NeedMemEqHelper = false;
    for (const OrTreeSite &OS : OrTreeSites) {
      if (OS.TotalWords == 1)
        NeedScalarHelper = true;
      else
        NeedMemEqHelper = true;
    }

    Function *PfFn = nullptr;
    if (NeedScalarHelper) {
      bool CreatedNew = false;
      PfFn = lyra::getOrCreatePointFunctionHelper(M, CreatedNew);
      if (!PfFn)
        return -1;
    }
    Function *MemEqFn = nullptr;
    AllocaInst *WordsAlloca = nullptr;
    if (NeedMemEqHelper) {
      bool CreatedNew = false;
      MemEqFn = lyra::getOrCreatePointFunctionMemEqHelper(M, CreatedNew);
      if (!MemEqFn)
        return -1;
      IRBuilder<> EB(&F.getEntryBlock(), F.getEntryBlock().getFirstInsertionPt());
      WordsAlloca = EB.CreateAlloca(ArrayType::get(Type::getInt64Ty(C), 7),
                                    nullptr, "pf.words");
      WordsAlloca->setAlignment(Align(8));
      WordsAlloca->setMetadata("lyra.constant_blind_icmp", MarkerNode);
    }

    uint64_t BeforeInsts = F.getInstructionCount();
    unsigned FuncSites = 0;

    for (const Site &S : Sites) {
      unsigned W = cast<IntegerType>(S.CI->getType())->getBitWidth();
      IRBuilder<> B(S.Cmp);
      Value *Eq = emitScalarPfCheck(B, M, F, PfFn, S.Var, W,
                                    S.CI->getZExtValue(), Seed, ModuleSites,
                                    MarkerNode);
      Value *Res = Eq;
      if (S.Cmp->getPredicate() == ICmpInst::ICMP_NE) {
        auto *Ne =
            cast<Instruction>(B.CreateXor(Eq, B.getInt1(true), "pf.ne"));
        Ne->setMetadata("lyra.constant_blind_icmp", MarkerNode);
        Res = Ne;
      }
      S.Cmp->replaceAllUsesWith(Res);
      S.Cmp->eraseFromParent();
      ++ModuleSites;
      ++FuncSites;
    }

    for (const OrTreeSite &OS : OrTreeSites) {
      if (OS.TotalWords == 1) {
        IRBuilder<> B(OS.Cmp);
        const OrTreeLeaf &L = OS.Leaves[0];
        Value *Eq = emitScalarPfCheck(B, M, F, PfFn, L.Var, L.Width, L.TargetLo,
                                      Seed, ModuleSites, MarkerNode);
        Value *Res = Eq;
        if (OS.Cmp->getPredicate() == ICmpInst::ICMP_NE) {
          auto *Ne =
              cast<Instruction>(B.CreateXor(Eq, B.getInt1(true), "pf.mw.ne"));
          Ne->setMetadata("lyra.constant_blind_icmp", MarkerNode);
          Res = Ne;
        }
        OS.Cmp->replaceAllUsesWith(Res);
        OS.Cmp->eraseFromParent();
        bool Progress = true;
        SmallPtrSet<Instruction *, 16> Erased;
        while (Progress) {
          Progress = false;
          for (Instruction *TI : OS.TreeInsts) {
            if (Erased.contains(TI))
              continue;
            if (TI->use_empty()) {
              TI->eraseFromParent();
              Erased.insert(TI);
              Progress = true;
            }
          }
        }
      } else {
        rewriteMultiWordOrTree(
            M, MemEqFn, WordsAlloca, OS, Seed,
            (F.getName() + ".lyra.pf.mw." + std::to_string(ModuleSites)).str(),
            MarkerNode);
      }
      ++ModuleSites;
      ++FuncSites;
    }

    for (const SwitchSite &SS : SwitchSites) {
      SwitchInst *SI = SS.SI;
      Value *Cond = SI->getCondition();
      unsigned W = cast<IntegerType>(Cond->getType())->getBitWidth();
      BasicBlock *OrigBB = SI->getParent();
      // Split at SI so every successor PHI updates OrigBB -> TailBB once.
      BasicBlock *TailBB = OrigBB->splitBasicBlock(SI, "lyra.pf.sw.tail");
      Instruction *PrevTerm = OrigBB->getTerminator();
      unsigned PrevEdgeIdx = 0;

      for (const SwitchCaseSite &CS : SS.Cases) {
        auto It = SI->findCaseValue(CS.CaseVal);
        if (It == SI->case_default())
          continue;
        BasicBlock *Dest = CS.Dest;
        SI->removeCase(It);

        BasicBlock *CheckBB =
            BasicBlock::Create(C, "lyra.pf.sw.chk", &F, TailBB);
        PrevTerm->setSuccessor(PrevEdgeIdx, CheckBB);

        IRBuilder<> CB(CheckBB);
        Value *Eq = emitScalarPfCheck(CB, M, F, PfFn, Cond, W,
                                      CS.CaseVal->getZExtValue(), Seed,
                                      ModuleSites, MarkerNode);
        CondBrInst *Br = CB.CreateCondBr(Eq, Dest, TailBB);
        Br->setMetadata("lyra.constant_blind_icmp", MarkerNode);

        // Removing one switch edge from TailBB -> Dest removes exactly one
        // corresponding incoming entry on every PHI in Dest and replaces it
        // with one incoming entry from CheckBB.
        for (PHINode &Phi : Dest->phis()) {
          int Idx = Phi.getBasicBlockIndex(TailBB);
          if (Idx >= 0) {
            Value *Incoming = Phi.getIncomingValue(static_cast<unsigned>(Idx));
            Phi.removeIncomingValue(static_cast<unsigned>(Idx),
                                    /*DeletePHIIfEmpty=*/false);
            Phi.addIncoming(Incoming, CheckBB);
          }
        }

        PrevTerm = Br;
        PrevEdgeIdx = 1; // False edge currently targets TailBB
        ++ModuleSites;
        ++FuncSites;
      }

      if (SI->getNumCases() == 0) {
        BasicBlock *DefaultDest = SI->getDefaultDest();
        IRBuilder<> TB(SI);
        TB.CreateBr(DefaultDest);
        SI->eraseFromParent();
      }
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
