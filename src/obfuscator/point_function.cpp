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
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Support/raw_ostream.h"

#include "point_function.h"
#include "startup_analysis.h"

#include <array>
#include <cstdint>
#include <functional>
#include <string>

using namespace llvm;

namespace {

// Keep layout in sync with constant_blinding.rs.
struct PointFunctionStats {
  uint64_t functions_transformed;
  uint64_t sites_transformed;
  uint64_t instructions_added;
  uint64_t dyn_eq_sites_transformed;
};

constexpr unsigned kMaxSitesPerFunc = 8;
constexpr unsigned kMaxSitesPerModule = 16;
constexpr unsigned kMaxSwitchCasesPerInst = 4;
constexpr unsigned kMaxDynEqSitesPerFunc = 4;
constexpr unsigned kMaxDynEqSitesPerModule = 8;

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

struct DynBoolPair {
  Value *A;
  Value *B;
};

struct DynPack64Match {
  Value *Lo32 = nullptr;
  Value *Hi32 = nullptr;
  SmallVector<Instruction *, 4> Dead;
};

static bool matchDynPack64(Value *V, BasicBlock *CmpBB, DynPack64Match &Out) {
  auto *Pack = dyn_cast<BinaryOperator>(V);
  if (!Pack || !Pack->hasOneUse() || Pack->getParent() != CmpBB)
    return false;
  if (Pack->getOpcode() != Instruction::Or &&
      Pack->getOpcode() != Instruction::Add)
    return false;
  if (!Pack->getType()->isIntegerTy(64))
    return false;
  for (unsigned Order = 0; Order != 2; ++Order) {
    Value *LoCand = Pack->getOperand(Order);
    Value *HiCand = Pack->getOperand(1 - Order);
    auto *LoZ = dyn_cast<ZExtInst>(LoCand);
    if (!LoZ || !LoZ->hasOneUse() || LoZ->getParent() != CmpBB ||
        !LoZ->getOperand(0)->getType()->isIntegerTy(32))
      continue;
    auto *HiShl = dyn_cast<BinaryOperator>(HiCand);
    if (!HiShl || !HiShl->hasOneUse() || HiShl->getParent() != CmpBB ||
        HiShl->getOpcode() != Instruction::Shl)
      continue;
    auto *Amt = dyn_cast<ConstantInt>(HiShl->getOperand(1));
    if (!Amt || !Amt->equalsInt(32))
      continue;
    auto *HiZ = dyn_cast<ZExtInst>(HiShl->getOperand(0));
    if (!HiZ || !HiZ->hasOneUse() || HiZ->getParent() != CmpBB ||
        !HiZ->getOperand(0)->getType()->isIntegerTy(32))
      continue;
    Out.Lo32 = LoZ->getOperand(0);
    Out.Hi32 = HiZ->getOperand(0);
    Out.Dead.assign({Pack, HiShl, HiZ, LoZ});
    return true;
  }
  return false;
}

// Tier 21 non-VM branchless multi-limb nonlinear dynamic equality hardening.
// Replaces loop-free dynamic `icmp eq/ne` on i32/i64 outside VM/runtime/startup
// functions with pure register-only (`memory(none)`) evaluation:
//   1) Decomposes single-use 64-bit `(zext(hi32) << 32) | zext(lo32)` packers
//      and absorbs single-use in-block `xor`/`add`/`sub` 32-bit limb producers
//      (using 32-bit masked Kogge-Stone SecAdd for `add`/`sub`) so neither the
//      packed 64-bit value nor its 32-bit limbs ever materialize in plaintext.
//   2) 4-way cross-masks shares and cross-rotates 32-bit limbs via `fshl.i32`
//      by a runtime-dynamic odd bit count derived from opaque barriers + A-shares.
//   3) Evaluates non-Goubin `(a|b)+R` / `(a&b)+R` affine scaling + 2-round
//      Klimov-Shamir + xorshift + odd-mul bijection with cross-limb `Sym0`
//      entanglement and opaque-barriered branchless `((zext(D32)-1)>>63)`.
static void emitNativeBranchlessDynEq(Module &M, ICmpInst *Cmp, uint64_t Seed,
                                      unsigned DynSiteId, MDNode *MarkerNode) {
  LLVMContext &C = M.getContext();
  IntegerType *I16 = Type::getInt16Ty(C);
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  BasicBlock *CmpBB = Cmp->getParent();
  unsigned W = cast<IntegerType>(Cmp->getOperand(0)->getType())->getBitWidth();

  Instruction *Anchor = Cmp->getPrevNode();
  IRBuilder<NoFolder> B(Cmp);
  B.SetCurrentDebugLocation(Cmp->getDebugLoc());

  lyra::PfCsprng Rng =
      lyra::PfCsprng::derive("lyra.pf.dyneq.v1", Seed, DynSiteId, W);

  auto WidthMask = [](unsigned Bits) -> uint64_t {
    return Bits >= 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Bits) - 1);
  };
  auto RandOdd = [&](unsigned Bits, uint64_t Fallback) -> uint64_t {
    uint64_t Mask = WidthMask(Bits);
    uint64_t V = (Rng.nextU64() | UINT64_C(1)) & Mask;
    return V == 1 ? (Fallback & Mask) : V;
  };
  auto MakeBar32 = [&](Value *V, const Twine &Name) -> CallInst * {
    FunctionType *BarTy = FunctionType::get(I32, {I32}, false);
    InlineAsm *Bar = InlineAsm::get(BarTy, "", "=r,0", false);
    CallInst *CI = B.CreateCall(BarTy, Bar, {V}, Name);
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(Attribute::WillReturn);
    return CI;
  };
  auto MakeBar64 = [&](Value *V, const Twine &Name) -> CallInst * {
    FunctionType *BarTy = FunctionType::get(I64, {I64}, false);
    InlineAsm *Bar = InlineAsm::get(BarTy, "", "=r,0", false);
    CallInst *CI = B.CreateCall(BarTy, Bar, {V}, Name);
    CI->setDoesNotAccessMemory();
    CI->setDoesNotThrow();
    CI->addFnAttr(Attribute::WillReturn);
    return CI;
  };

  uint64_t RootConst0 = Rng.nextU64();
  Value *MaskState = MakeBar64(ConstantInt::get(I64, RootConst0), "pf.deq.r0");
  auto NextMask32 = [&]() -> Value * {
    uint64_t StepMul = RandOdd(64, 3);
    uint64_t StepAdd = Rng.nextU64() | UINT64_C(1);
    MaskState = B.CreateAdd(
        B.CreateMul(MaskState, ConstantInt::get(I64, StepMul), "pf.deq.msm"),
        ConstantInt::get(I64, StepAdd), "pf.deq.ms");
    return B.CreateTrunc(
        B.CreateXor(
            MaskState,
            B.CreateLShr(MaskState, ConstantInt::get(I64, 29), "pf.deq.msh"),
            "pf.deq.mx"),
        I32, "pf.deq.m32");
  };

  auto SecAnd32 = [&](DynBoolPair X, DynBoolPair Y) -> DynBoolPair {
    Value *R = NextMask32();
    Value *T0 = B.CreateXor(R, B.CreateAnd(X.A, Y.A, "pf.sa.aa"), "pf.sa.0");
    Value *T1 = B.CreateXor(T0, B.CreateAnd(X.A, Y.B, "pf.sa.ab"), "pf.sa.1");
    Value *T2 = B.CreateXor(T1, B.CreateAnd(X.B, Y.A, "pf.sa.ba"), "pf.sa.2");
    Value *OutA = B.CreateXor(T2, B.CreateAnd(X.B, Y.B, "pf.sa.bb"), "pf.sa.a");
    return {OutA, R};
  };

  // Masked 32-bit Kogge-Stone addition (SecAdd): returns Boolean shares (SA, SB)
  // with SA ^ SB == (UX.A ^ UX.B) + (VX.A ^ VX.B) (mod 2^32) without ever
  // materializing either input or their sum.
  auto EmitMaskedAdd32Pairs = [&](DynBoolPair UX, DynBoolPair VX) -> DynBoolPair {
    UX.A = MakeBar32(UX.A, "pf.ka.uab");
    UX.B = MakeBar32(UX.B, "pf.ka.ubb");
    VX.A = MakeBar32(VX.A, "pf.ka.vab");
    VX.B = MakeBar32(VX.B, "pf.ka.vbb");
    DynBoolPair P0{MakeBar32(B.CreateXor(UX.A, VX.A, "pf.ka.p0a"), "pf.ka.p0ab"),
                   MakeBar32(B.CreateXor(UX.B, VX.B, "pf.ka.p0b"), "pf.ka.p0bb")};
    DynBoolPair P = P0;
    DynBoolPair G = SecAnd32(UX, VX);
    for (unsigned D : {1u, 2u, 4u, 8u, 16u}) {
      Value *DC = ConstantInt::get(I32, D);
      DynBoolPair GSh{B.CreateShl(G.A, DC, "pf.ka.gsa"),
                      B.CreateShl(G.B, DC, "pf.ka.gsb")};
      DynBoolPair PG = SecAnd32(P, GSh);
      G = {B.CreateXor(G.A, PG.A, "pf.ka.ga"),
           B.CreateXor(G.B, PG.B, "pf.ka.gb")};
      if (D < 16u) {
        DynBoolPair PSh{B.CreateShl(P.A, DC, "pf.ka.psa"),
                        B.CreateShl(P.B, DC, "pf.ka.psb")};
        P = SecAnd32(P, PSh);
      }
    }
    Value *One = ConstantInt::get(I32, 1);
    Value *CarryA = B.CreateShl(G.A, One, "pf.ka.ca");
    Value *CarryB = B.CreateShl(G.B, One, "pf.ka.cb");
    Value *ROut = NextMask32();
    Value *OutA = B.CreateXor(B.CreateXor(P0.A, CarryA, "pf.ka.sa0"), ROut,
                              "pf.ka.sa");
    Value *OutB = B.CreateXor(B.CreateXor(P0.B, CarryB, "pf.ka.sb0"), ROut,
                              "pf.ka.sb");
    return {MakeBar32(OutA, "pf.ka.sab"), MakeBar32(OutB, "pf.ka.sbb")};
  };

  auto IsPureScalarBarrier32 = [&](const Instruction *I) -> bool {
    const auto *CI = dyn_cast<CallInst>(I);
    if (!CI || !CI->isInlineAsm() || CI->arg_size() != 1 ||
        CI->hasOperandBundles() || CI->isMustTailCall() ||
        !CI->doesNotAccessMemory() || !CI->doesNotThrow() ||
        CI->getType() != I32 || CI->getArgOperand(0)->getType() != I32)
      return false;
    const auto *IA = dyn_cast<InlineAsm>(CI->getCalledOperand());
    return IA && IA->getAsmString().empty() &&
           IA->getConstraintString() == "=r,0" && !IA->hasSideEffects() &&
           !IA->isAlignStack() && !IA->canThrow();
  };

  SmallVector<Instruction *, 24> DeadInsts;
  std::function<DynBoolPair(Value *, unsigned)> SplitLimb32 =
      [&](Value *Limb, unsigned Depth) -> DynBoolPair {
    if (Depth > 0) {
      if (auto *Inst = dyn_cast<Instruction>(Limb)) {
        if (Inst->hasOneUse() && Inst->getParent() == CmpBB &&
            Inst->getType() == I32) {
          if (IsPureScalarBarrier32(Inst)) {
            DeadInsts.push_back(Inst);
            return SplitLimb32(cast<CallInst>(Inst)->getArgOperand(0), Depth);
          }
          if (auto *BO = dyn_cast<BinaryOperator>(Inst)) {
            unsigned Opc = BO->getOpcode();
            if (Opc == Instruction::Xor || Opc == Instruction::Add ||
                Opc == Instruction::Sub) {
              DeadInsts.push_back(BO);
              DynBoolPair LS = SplitLimb32(BO->getOperand(0), Depth - 1);
              DynBoolPair RS = SplitLimb32(BO->getOperand(1), Depth - 1);
              if (Opc == Instruction::Xor) {
                Value *Rm = NextMask32();
                Value *XA = B.CreateXor(
                    B.CreateXor(LS.A, RS.A, "pf.deq.xa0"), Rm, "pf.deq.xa");
                Value *XB = B.CreateXor(
                    B.CreateXor(LS.B, RS.B, "pf.deq.xb0"), Rm, "pf.deq.xb");
                return {MakeBar32(XA, "pf.deq.xab"),
                        MakeBar32(XB, "pf.deq.xbb")};
              }
              if (Opc == Instruction::Add)
                return EmitMaskedAdd32Pairs(LS, RS);
              // U - V == ~((~U) + V) mod 2^32.
              DynBoolPair NotL{
                  MakeBar32(B.CreateNot(LS.A, "pf.deq.nu"), "pf.deq.nub"),
                  LS.B};
              DynBoolPair SubS = EmitMaskedAdd32Pairs(NotL, RS);
              return {MakeBar32(B.CreateNot(SubS.A, "pf.deq.sna"),
                                "pf.deq.snab"),
                      SubS.B};
            }
            if ((Opc == Instruction::Shl || Opc == Instruction::LShr) &&
                isa<ConstantInt>(BO->getOperand(1))) {
              auto *Amt = cast<ConstantInt>(BO->getOperand(1));
              if (Amt->getValue().ult(32)) {
                DeadInsts.push_back(BO);
                DynBoolPair XS = SplitLimb32(BO->getOperand(0), Depth - 1);
                Value *Rm = NextMask32();
                Value *S0 = Opc == Instruction::Shl
                                ? B.CreateShl(XS.A, Amt, "pf.deq.sha0")
                                : B.CreateLShr(XS.A, Amt, "pf.deq.sha0");
                Value *S1 = Opc == Instruction::Shl
                                ? B.CreateShl(XS.B, Amt, "pf.deq.shb0")
                                : B.CreateLShr(XS.B, Amt, "pf.deq.shb0");
                return {MakeBar32(B.CreateXor(S0, Rm, "pf.deq.sha"),
                                  "pf.deq.shab"),
                        MakeBar32(B.CreateXor(S1, Rm, "pf.deq.shb"),
                                  "pf.deq.shbb")};
              }
            }
          } else if (auto *II = dyn_cast<IntrinsicInst>(Inst)) {
            Intrinsic::ID ID = II->getIntrinsicID();
            if ((ID == Intrinsic::fshl || ID == Intrinsic::fshr) &&
                II->arg_size() == 3 &&
                II->getArgOperand(0) == II->getArgOperand(1) &&
                isa<ConstantInt>(II->getArgOperand(2))) {
              DeadInsts.push_back(II);
              DynBoolPair XS = SplitLimb32(II->getArgOperand(0), Depth - 1);
              Function *IntrFn = II->getCalledFunction();
              Value *Amt = II->getArgOperand(2);
              Value *Rm = NextMask32();
              Value *R0 = B.CreateCall(IntrFn, {XS.A, XS.A, Amt}, "pf.deq.rta0");
              Value *R1 = B.CreateCall(IntrFn, {XS.B, XS.B, Amt}, "pf.deq.rtb0");
              return {MakeBar32(B.CreateXor(R0, Rm, "pf.deq.rta"),
                                "pf.deq.rtab"),
                      MakeBar32(B.CreateXor(R1, Rm, "pf.deq.rtb"),
                                "pf.deq.rtbb")};
            }
          } else if (auto *Sel = dyn_cast<SelectInst>(Inst)) {
            DeadInsts.push_back(Sel);
            DynBoolPair TS = SplitLimb32(Sel->getTrueValue(), Depth - 1);
            DynBoolPair FS = SplitLimb32(Sel->getFalseValue(), Depth - 1);
            Value *Cond = B.CreateFreeze(Sel->getCondition(), "pf.deq.sc");
            Value *Rm = NextMask32();
            Value *SA = B.CreateSelect(Cond, TS.A, FS.A, "pf.deq.sa0");
            Value *SB = B.CreateSelect(Cond, TS.B, FS.B, "pf.deq.sb0");
            return {MakeBar32(B.CreateXor(SA, Rm, "pf.deq.sa"), "pf.deq.sab"),
                    MakeBar32(B.CreateXor(SB, Rm, "pf.deq.sb"), "pf.deq.sbb")};
          }
        }
      }
    }
    Value *FX = B.CreateFreeze(Limb, "pf.deq.fx");
    Value *Rm = NextMask32();
    return {MakeBar32(B.CreateXor(FX, Rm, "pf.deq.pa"), "pf.deq.pab"),
            MakeBar32(Rm, "pf.deq.pbb")};
  };

  auto EmitLimbDiff = [&](IntegerType *LimbTy, Value *La, Value *Lb, Value *Ra,
                          Value *Rb, Value *Ent) -> std::pair<Value *, Value *> {
    unsigned LW = LimbTy->getBitWidth();
    uint64_t LMask = WidthMask(LW);
    Value *RL = B.CreateAdd(
        B.CreateMul(Ent, ConstantInt::get(LimbTy, RandOdd(LW, 3)),
                    "pf.deq.rl0"),
        ConstantInt::get(LimbTy, Rng.nextU64() & LMask), "pf.deq.rl");
    Value *RR = B.CreateMul(
        B.CreateXor(Ent, ConstantInt::get(LimbTy, Rng.nextU64() & LMask),
                    "pf.deq.rr0"),
        ConstantInt::get(LimbTy, RandOdd(LW, 5)), "pf.deq.rr");
    Value *S0 =
        B.CreateMul(Ent, ConstantInt::get(LimbTy, RandOdd(LW, 7)), "pf.deq.s0");
    Value *S1 = B.CreateXor(
        S0, B.CreateLShr(S0, ConstantInt::get(LimbTy, LW / 2 - 1), "pf.deq.s1"),
        "pf.deq.s2");
    Value *Scale = B.CreateOr(
        B.CreateMul(S1, ConstantInt::get(LimbTy, RandOdd(LW, 11)), "pf.deq.s3"),
        ConstantInt::get(LimbTy, 1), "pf.deq.s");
    Value *MaskM = B.CreateMul(
        B.CreateXor(Ent, ConstantInt::get(LimbTy, Rng.nextU64() & LMask),
                    "pf.deq.m0"),
        ConstantInt::get(LimbTy, RandOdd(LW, 13)), "pf.deq.m");
    Value *AL = B.CreateAdd(B.CreateOr(La, Lb, "pf.deq.lo"), RL, "pf.deq.a");
    Value *BL = B.CreateAdd(B.CreateAnd(La, Lb, "pf.deq.la"), RL, "pf.deq.b");
    Value *CR = B.CreateAdd(B.CreateOr(Ra, Rb, "pf.deq.ro"), RR, "pf.deq.c");
    Value *DR = B.CreateAdd(B.CreateAnd(Ra, Rb, "pf.deq.ra"), RR, "pf.deq.d");
    Value *U = B.CreateAdd(
        B.CreateMul(B.CreateAdd(AL, DR, "pf.deq.ad"), Scale, "pf.deq.us"),
        MaskM, "pf.deq.u");
    Value *V = B.CreateAdd(
        B.CreateMul(B.CreateAdd(CR, BL, "pf.deq.cb"), Scale, "pf.deq.vs"),
        MaskM, "pf.deq.v");
    uint64_t C1O = RandOdd(LW, 3);
    uint64_t C1A = Rng.nextU64() & LMask;
    uint64_t C1K = (Rng.nextU64() | UINT64_C(5)) & LMask;
    uint64_t C2O = RandOdd(LW, 5);
    uint64_t C2A = Rng.nextU64() & LMask;
    uint64_t C2K = (Rng.nextU64() | UINT64_C(5)) & LMask;
    uint64_t C3O = RandOdd(LW, 7);
    unsigned Sh1 = LW / 2 - 1;
    unsigned Sh2 = LW / 3;
    auto EvalPi = [&](Value *Z) -> Value * {
      Value *T = B.CreateAdd(
          B.CreateMul(Z, ConstantInt::get(LimbTy, C1O), "pf.deq.p1m"),
          ConstantInt::get(LimbTy, C1A), "pf.deq.p1a");
      T = B.CreateAdd(
          T,
          B.CreateOr(B.CreateMul(T, T, "pf.deq.p1q"),
                     ConstantInt::get(LimbTy, C1K), "pf.deq.p1k"),
          "pf.deq.p1t");
      T = B.CreateXor(
          T, B.CreateLShr(T, ConstantInt::get(LimbTy, Sh1), "pf.deq.p1s"),
          "pf.deq.p1x");
      T = B.CreateAdd(
          B.CreateMul(T, ConstantInt::get(LimbTy, C2O), "pf.deq.p2m"),
          ConstantInt::get(LimbTy, C2A), "pf.deq.p2a");
      T = B.CreateAdd(
          T,
          B.CreateOr(B.CreateMul(T, T, "pf.deq.p2q"),
                     ConstantInt::get(LimbTy, C2K), "pf.deq.p2k"),
          "pf.deq.p2t");
      T = B.CreateXor(
          T, B.CreateLShr(T, ConstantInt::get(LimbTy, Sh2), "pf.deq.p2s"),
          "pf.deq.p2x");
      return B.CreateMul(T, ConstantInt::get(LimbTy, C3O), "pf.deq.p3");
    };
    Value *P = EvalPi(U);
    Value *Q = EvalPi(V);
    Value *Sym = B.CreateAdd(P, Q, "pf.deq.sym");
    Value *KOut = B.CreateOr(
        B.CreateMul(B.CreateXor(Sym, Ent, "pf.deq.ko0"),
                    ConstantInt::get(LimbTy, RandOdd(LW, 17)), "pf.deq.ko1"),
        ConstantInt::get(LimbTy, 1), "pf.deq.k");
    Value *Diff =
        B.CreateMul(B.CreateSub(P, Q, "pf.deq.pq"), KOut, "pf.deq.df");
    return {Diff, Sym};
  };

  Function *Fshl32 =
      Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {I32});
  Value *D32 = nullptr;

  if (W == 64) {
    auto SplitOp64 =
        [&](Value *Op) -> std::pair<DynBoolPair, DynBoolPair> {
      DynPack64Match PM;
      if (matchDynPack64(Op, CmpBB, PM)) {
        for (Instruction *DI : PM.Dead)
          DeadInsts.push_back(DI);
        DynBoolPair Lo = SplitLimb32(PM.Lo32, /*Depth=*/2);
        DynBoolPair Hi = SplitLimb32(PM.Hi32, /*Depth=*/2);
        return {Lo, Hi};
      }
      Value *Frz = B.CreateFreeze(Op, "pf.deq.f64");
      Value *Lo32 = B.CreateTrunc(Frz, I32, "pf.deq.lo32");
      Value *Hi32 = B.CreateTrunc(
          B.CreateLShr(Frz, ConstantInt::get(I64, 32), "pf.deq.hi32s"), I32,
          "pf.deq.hi32");
      return {SplitLimb32(Lo32, /*Depth=*/0), SplitLimb32(Hi32, /*Depth=*/0)};
    };

    auto [LLo, LHi] = SplitOp64(Cmp->getOperand(0));
    auto [RLo, RHi] = SplitOp64(Cmp->getOperand(1));

    // Mix opaque root with ONLY A-shares (never combining A and B of a limb)
    // so rotation count and affine masks vary dynamically per invocation.
    Value *Root1 =
        MakeBar64(ConstantInt::get(I64, Rng.nextU64()), "pf.deq.r1");
    Value *MixLo = B.CreateXor(LLo.A, RHi.A, "pf.deq.mlo");
    Value *MixHi = B.CreateXor(LHi.A, RLo.A, "pf.deq.mhi");
    Value *Mix64 = B.CreateOr(
        B.CreateShl(B.CreateZExt(MixHi, I64, "pf.deq.mhz"),
                    ConstantInt::get(I64, 32), "pf.deq.mhs"),
        B.CreateZExt(MixLo, I64, "pf.deq.mlz"), "pf.deq.m64");
    Value *DynEnt64 = B.CreateMul(
        B.CreateXor(Root1, Mix64, "pf.deq.e0"),
        ConstantInt::get(I64, RandOdd(64, 5)), "pf.deq.ent");
    DynEnt64 = B.CreateXor(
        DynEnt64,
        B.CreateLShr(DynEnt64, ConstantInt::get(I64, 23), "pf.deq.es"),
        "pf.deq.ent2");

    auto Derive32Masks = [&](Value *Ent64, Value *&M1, Value *&M2, Value *&M3) {
      M1 = B.CreateTrunc(
          B.CreateMul(Ent64, ConstantInt::get(I64, RandOdd(64, 7)),
                      "pf.deq.m1p"),
          I32, "pf.deq.m1");
      M2 = B.CreateTrunc(
          B.CreateXor(Ent64, ConstantInt::get(I64, Rng.nextU64()),
                      "pf.deq.m2x"),
          I32, "pf.deq.m2");
      M3 = B.CreateMul(
          B.CreateXor(M1, ConstantInt::get(I32, Rng.nextU64() & 0xffffffffULL),
                      "pf.deq.m3x"),
          ConstantInt::get(I32, RandOdd(32, 9)), "pf.deq.m3");
    };
    Value *M1Lo = nullptr, *M2Lo = nullptr, *M3Lo = nullptr;
    Value *M1Hi = nullptr, *M2Hi = nullptr, *M3Hi = nullptr;
    Derive32Masks(DynEnt64, M1Lo, M2Lo, M3Lo);
    Value *EntHi64 = B.CreateXor(
        B.CreateMul(DynEnt64, ConstantInt::get(I64, RandOdd(64, 11)),
                    "pf.deq.eh0"),
        B.CreateLShr(DynEnt64, ConstantInt::get(I64, 19), "pf.deq.eh1"),
        "pf.deq.eh");
    Derive32Masks(EntHi64, M1Hi, M2Hi, M3Hi);

    // 4-way cross-mask both 32-bit halves independently with zero-op barriers.
    Value *PALo = MakeBar32(
        B.CreateXor(B.CreateXor(LLo.A, M1Lo, "pf.deq.pal0"), M2Lo,
                    "pf.deq.palo"),
        "pf.deq.palb");
    Value *PBLo = MakeBar32(
        B.CreateXor(B.CreateXor(RLo.B, M1Lo, "pf.deq.pbl0"), M3Lo,
                    "pf.deq.pblo"),
        "pf.deq.pblb");
    Value *QALo = MakeBar32(
        B.CreateXor(B.CreateXor(RLo.A, M1Lo, "pf.deq.qal0"), M2Lo,
                    "pf.deq.qalo"),
        "pf.deq.qalb");
    Value *QBLo = MakeBar32(
        B.CreateXor(B.CreateXor(LLo.B, M1Lo, "pf.deq.qbl0"), M3Lo,
                    "pf.deq.qblo"),
        "pf.deq.qblb");
    Value *PAHi = MakeBar32(
        B.CreateXor(B.CreateXor(LHi.A, M1Hi, "pf.deq.pah0"), M2Hi,
                    "pf.deq.pahi"),
        "pf.deq.pahb");
    Value *PBHi = MakeBar32(
        B.CreateXor(B.CreateXor(RHi.B, M1Hi, "pf.deq.pbh0"), M3Hi,
                    "pf.deq.pbhi"),
        "pf.deq.pbhb");
    Value *QAHi = MakeBar32(
        B.CreateXor(B.CreateXor(RHi.A, M1Hi, "pf.deq.qah0"), M2Hi,
                    "pf.deq.qahi"),
        "pf.deq.qahb");
    Value *QBHi = MakeBar32(
        B.CreateXor(B.CreateXor(LHi.B, M1Hi, "pf.deq.qbh0"), M3Hi,
                    "pf.deq.qbhi"),
        "pf.deq.qbhb");

    // Rotate each 32-bit half independently via single-operand fshl(x, x, r)
    // (avoiding x86-64 shldl and ARM64/x86-64 `and #0x1e` beacons since fshl
    // reduces r mod 32 implicitly, so `S | 1` is always an odd rotation)
    // followed by 3-round cross-half GF(2)-linear Feistel diffusion under
    // dynamic rotations and independent L/R re-masking keys.
    auto DynRot32 = [&](Value *Src64, unsigned Shift, const char *Tag) {
      Value *S = Shift == 0
                     ? B.CreateTrunc(Src64, I32, "pf.deq.rt")
                     : B.CreateTrunc(
                           B.CreateLShr(Src64, ConstantInt::get(I64, Shift),
                                        "pf.deq.frs"),
                           I32, "pf.deq.frt");
      return B.CreateOr(S, ConstantInt::get(I32, 1), Tag);
    };
    Value *RotLo = DynRot32(DynEnt64, 0, "pf.deq.rot");
    Value *RotHi = DynRot32(EntHi64, 3, "pf.deq.roth");
    Value *La0 = B.CreateCall(Fshl32, {PALo, PALo, RotLo}, "pf.deq.la0");
    Value *La1 = B.CreateCall(Fshl32, {PAHi, PAHi, RotHi}, "pf.deq.la1");
    Value *Lb0 = B.CreateCall(Fshl32, {PBLo, PBLo, RotLo}, "pf.deq.lb0");
    Value *Lb1 = B.CreateCall(Fshl32, {PBHi, PBHi, RotHi}, "pf.deq.lb1");
    Value *Ra0 = B.CreateCall(Fshl32, {QALo, QALo, RotLo}, "pf.deq.ra0");
    Value *Ra1 = B.CreateCall(Fshl32, {QAHi, QAHi, RotHi}, "pf.deq.ra1");
    Value *Rb0 = B.CreateCall(Fshl32, {QBLo, QBLo, RotLo}, "pf.deq.rb0");
    Value *Rb1 = B.CreateCall(Fshl32, {QBHi, QBHi, RotHi}, "pf.deq.rb1");

    Value *FSh1 = DynRot32(DynEnt64, 7, "pf.deq.fs1");
    Value *FSh2 = DynRot32(DynEnt64, 15, "pf.deq.fs2");
    Value *FSh3 = DynRot32(EntHi64, 11, "pf.deq.fs3");
    auto DynMask32 = [&](Value *Src64) {
      Value *T = B.CreateTrunc(
          B.CreateMul(Src64, ConstantInt::get(I64, RandOdd(64, 7)),
                      "pf.deq.fkm"),
          I32, "pf.deq.fkt");
      return B.CreateXor(
          T, ConstantInt::get(I32, Rng.nextU64() & 0xffffffffULL), "pf.deq.fk");
    };
    Value *KL0 = DynMask32(DynEnt64);
    Value *KL1 = DynMask32(EntHi64);
    Value *KL2 = DynMask32(DynEnt64);
    Value *KL3 = DynMask32(EntHi64);
    Value *KR0 = DynMask32(EntHi64);
    Value *KR1 = DynMask32(DynEnt64);
    Value *KR2 = DynMask32(EntHi64);
    Value *KR3 = DynMask32(DynEnt64);
    auto FeistelMix = [&](Value *&H0, Value *&H1, Value *K0, Value *K1,
                          Value *K2, Value *K3) {
      H1 = MakeBar32(
          B.CreateXor(
              H1,
              B.CreateXor(B.CreateCall(Fshl32, {H0, H0, FSh1}, "pf.deq.fm1"),
                          K0, "pf.deq.fx1"),
              "pf.deq.fh1"),
          "pf.deq.fb1");
      H0 = MakeBar32(
          B.CreateXor(
              H0,
              B.CreateXor(B.CreateCall(Fshl32, {H1, H1, FSh2}, "pf.deq.fm2"),
                          K1, "pf.deq.fx2"),
              "pf.deq.fh2"),
          "pf.deq.fb2");
      H1 = MakeBar32(
          B.CreateXor(
              H1,
              B.CreateXor(B.CreateCall(Fshl32, {H0, H0, FSh3}, "pf.deq.fm3"),
                          K2, "pf.deq.fx3"),
              "pf.deq.fh3"),
          "pf.deq.fb3");
      H0 = MakeBar32(B.CreateXor(H0, K3, "pf.deq.fh4"), "pf.deq.fb4");
    };
    FeistelMix(La0, La1, KL0, KL1, KL2, KL3);
    FeistelMix(Lb0, Lb1, KL0, KL1, KL2, KL3);
    FeistelMix(Ra0, Ra1, KR0, KR1, KR2, KR3);
    FeistelMix(Rb0, Rb1, KR0, KR1, KR2, KR3);

    Value *Ent0 = B.CreateTrunc(DynEnt64, I32, "pf.deq.ent0");
    auto [Diff0, Sym0] = EmitLimbDiff(I32, La0, Lb0, Ra0, Rb0, Ent0);
    Value *Ent1 = B.CreateAdd(
        B.CreateXor(
            B.CreateMul(Sym0, ConstantInt::get(I32, RandOdd(32, 19)),
                        "pf.deq.e1m"),
            B.CreateTrunc(
                B.CreateLShr(DynEnt64, ConstantInt::get(I64, 32), "pf.deq.ehs"),
                I32, "pf.deq.e1h"),
            "pf.deq.e1x"),
        ConstantInt::get(I32, Rng.nextU64() & 0xffffffffULL), "pf.deq.ent1");
    auto [Diff1, Sym1] = EmitLimbDiff(I32, La1, Lb1, Ra1, Rb1, Ent1);
    (void)Sym1;
    D32 = B.CreateOr(Diff0, Diff1, "pf.deq.dor");
  } else {
    // W == 32
    DynBoolPair L32 = SplitLimb32(Cmp->getOperand(0), /*Depth=*/2);
    DynBoolPair R32 = SplitLimb32(Cmp->getOperand(1), /*Depth=*/2);

    Value *Root1 =
        MakeBar64(ConstantInt::get(I64, Rng.nextU64()), "pf.deq.r1");
    Value *Mix64 = B.CreateOr(
        B.CreateShl(B.CreateZExt(L32.A, I64, "pf.deq.mlz"),
                    ConstantInt::get(I64, 32), "pf.deq.mls"),
        B.CreateZExt(R32.A, I64, "pf.deq.mrz"), "pf.deq.m64");
    Value *DynEnt64 = B.CreateMul(
        B.CreateXor(Root1, Mix64, "pf.deq.e0"),
        ConstantInt::get(I64, RandOdd(64, 5)), "pf.deq.ent");
    DynEnt64 = B.CreateXor(
        DynEnt64,
        B.CreateLShr(DynEnt64, ConstantInt::get(I64, 23), "pf.deq.es"),
        "pf.deq.ent2");

    Value *M1 = B.CreateTrunc(
        B.CreateMul(DynEnt64, ConstantInt::get(I64, RandOdd(64, 7)),
                    "pf.deq.m1p"),
        I32, "pf.deq.m1");
    Value *M2 = B.CreateTrunc(
        B.CreateXor(DynEnt64, ConstantInt::get(I64, Rng.nextU64()),
                    "pf.deq.m2x"),
        I32, "pf.deq.m2");
    Value *M3 = B.CreateMul(
        B.CreateXor(M1, ConstantInt::get(I32, Rng.nextU64() & 0xffffffffULL),
                    "pf.deq.m3x"),
        ConstantInt::get(I32, RandOdd(32, 9)), "pf.deq.m3");

    Value *PA = MakeBar32(
        B.CreateXor(B.CreateXor(L32.A, M1, "pf.deq.pa0"), M2, "pf.deq.pa"),
        "pf.deq.pab");
    Value *PB = MakeBar32(
        B.CreateXor(B.CreateXor(R32.B, M1, "pf.deq.pb0"), M3, "pf.deq.pb"),
        "pf.deq.pbb");
    Value *QA = MakeBar32(
        B.CreateXor(B.CreateXor(R32.A, M1, "pf.deq.qa0"), M2, "pf.deq.qa"),
        "pf.deq.qab");
    Value *QB = MakeBar32(
        B.CreateXor(B.CreateXor(L32.B, M1, "pf.deq.qb0"), M3, "pf.deq.qb"),
        "pf.deq.qbb");

    // fshl.i32 reduces shift mod 32 implicitly, so `rt | 1` is always odd
    // without emitting an `and #0x1e` beacon.
    Value *Rot32 = B.CreateOr(B.CreateTrunc(DynEnt64, I32, "pf.deq.rt"),
                              ConstantInt::get(I32, 1), "pf.deq.rot");
    PA = B.CreateCall(Fshl32, {PA, PA, Rot32}, "pf.deq.rla");
    PB = B.CreateCall(Fshl32, {PB, PB, Rot32}, "pf.deq.rlb");
    QA = B.CreateCall(Fshl32, {QA, QA, Rot32}, "pf.deq.rra");
    QB = B.CreateCall(Fshl32, {QB, QB, Rot32}, "pf.deq.rrb");

    Value *Sh16 = ConstantInt::get(I32, 16);
    Value *La0 = B.CreateTrunc(PA, I16, "pf.deq.la0");
    Value *Lb0 = B.CreateTrunc(PB, I16, "pf.deq.lb0");
    Value *Ra0 = B.CreateTrunc(QA, I16, "pf.deq.ra0");
    Value *Rb0 = B.CreateTrunc(QB, I16, "pf.deq.rb0");
    Value *La1 = B.CreateTrunc(B.CreateLShr(PA, Sh16, "pf.deq.las"), I16,
                               "pf.deq.la1");
    Value *Lb1 = B.CreateTrunc(B.CreateLShr(PB, Sh16, "pf.deq.lbs"), I16,
                               "pf.deq.lb1");
    Value *Ra1 = B.CreateTrunc(B.CreateLShr(QA, Sh16, "pf.deq.ras"), I16,
                               "pf.deq.ra1");
    Value *Rb1 = B.CreateTrunc(B.CreateLShr(QB, Sh16, "pf.deq.rbs"), I16,
                               "pf.deq.rb1");

    Value *Ent0 = B.CreateTrunc(DynEnt64, I16, "pf.deq.ent0");
    auto [Diff0, Sym0] = EmitLimbDiff(I16, La0, Lb0, Ra0, Rb0, Ent0);
    Value *Ent1 = B.CreateAdd(
        B.CreateXor(
            B.CreateMul(Sym0, ConstantInt::get(I16, RandOdd(16, 19)),
                        "pf.deq.e1m"),
            B.CreateTrunc(
                B.CreateLShr(DynEnt64, ConstantInt::get(I64, 16), "pf.deq.ehs"),
                I16, "pf.deq.e1h"),
            "pf.deq.e1x"),
        ConstantInt::get(I16, Rng.nextU64() & 0xffffULL), "pf.deq.ent1");
    auto [Diff1, Sym1] = EmitLimbDiff(I16, La1, Lb1, Ra1, Rb1, Ent1);
    (void)Sym1;
    D32 = B.CreateOr(
        B.CreateZExt(Diff0, I32, "pf.deq.d0z"),
        B.CreateShl(B.CreateZExt(Diff1, I32, "pf.deq.d1z"),
                    ConstantInt::get(I32, 16), "pf.deq.d1s"),
        "pf.deq.dor");
  }

  // Opaque-barriered branchless zero-reduction: ((zext(D32) - 1) >> 63).
  CallInst *D32Bar = MakeBar32(D32, "pf.deq.dbar");
  Value *D64 = B.CreateZExt(D32Bar, I64, "pf.deq.d64");
  Value *Sub =
      B.CreateAdd(D64, ConstantInt::get(I64, ~UINT64_C(0)), "pf.deq.sub");
  CallInst *SubBar = MakeBar64(Sub, "pf.deq.sbar");
  Value *EqBit = B.CreateTrunc(
      B.CreateLShr(SubBar, ConstantInt::get(I64, 63), "pf.deq.shr"),
      B.getInt1Ty(), "pf.deq.bit");
  Value *Res = Cmp->getPredicate() == ICmpInst::ICMP_NE
                   ? B.CreateXor(EqBit, B.getInt1(true), "pf.deq.ne")
                   : EqBit;

  // Mark every inserted instruction so scalar constant-blinding skips them.
  Instruction *Start = Anchor ? Anchor->getNextNode() : &CmpBB->front();
  for (Instruction *Cur = Start; Cur && Cur != Cmp; Cur = Cur->getNextNode())
    Cur->setMetadata("lyra.constant_blind_icmp", MarkerNode);

  Cmp->replaceAllUsesWith(Res);
  Cmp->eraseFromParent();

  bool Progress = true;
  SmallPtrSet<Instruction *, 16> Erased;
  while (Progress) {
    Progress = false;
    for (Instruction *DI : DeadInsts) {
      if (Erased.contains(DI))
        continue;
      if (DI->use_empty()) {
        DI->eraseFromParent();
        Erased.insert(DI);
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
  unsigned ModuleDynEqSites = 0;
  for (Function *FPtr : Functions) {
    if (ModuleSites >= kMaxSitesPerModule &&
        ModuleDynEqSites >= kMaxDynEqSitesPerModule)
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
    SmallVector<ICmpInst *, kMaxDynEqSitesPerFunc> DynEqSites;
    unsigned PlannedFuncSites = 0;
    unsigned PlannedFuncDynEqSites = 0;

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
      // Keep RSA-512 checks and dynamic equality hardening out of loops to
      // preserve bounded O(1) cost per call.
      if (LI.getLoopFor(&BB) != nullptr)
        continue;
      for (Instruction &I : BB) {
        bool ConstBudget = PlannedFuncSites < kMaxSitesPerFunc &&
                           ModuleSites + PlannedFuncSites < kMaxSitesPerModule;
        bool DynBudget =
            PlannedFuncDynEqSites < kMaxDynEqSitesPerFunc &&
            ModuleDynEqSites + PlannedFuncDynEqSites < kMaxDynEqSitesPerModule;
        if (!ConstBudget && !DynBudget)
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
        Value *Op0 = Cmp->getOperand(0);
        Value *Op1 = Cmp->getOperand(1);
        auto *C0 = dyn_cast<ConstantInt>(Op0);
        auto *C1 = dyn_cast<ConstantInt>(Op1);
        if (C0 == nullptr && C1 == nullptr) {
          if (!DynBudget || (W != 32 && W != 64))
            continue;
          if (Op0 == Op1 || isa<Constant>(Op0) || isa<Constant>(Op1))
            continue;
          auto isMaskedSelfCompare = [](Value *A, Value *B) -> bool {
            auto *BO = dyn_cast<BinaryOperator>(A);
            if (!BO)
              return false;
            unsigned Opc = BO->getOpcode();
            if (Opc != Instruction::And && Opc != Instruction::Or)
              return false;
            return (BO->getOperand(0) == B &&
                    isa<ConstantInt>(BO->getOperand(1))) ||
                   (BO->getOperand(1) == B &&
                    isa<ConstantInt>(BO->getOperand(0)));
          };
          // Skip compiler-generated vector-epilogue trip-count guards like
          // `(n & ~15) == n`, which test low bits against zero rather than
          // comparing two independent dynamic values.
          if (isMaskedSelfCompare(Op0, Op1) || isMaskedSelfCompare(Op1, Op0))
            continue;
          if (isSyntheticMergeDispatch(BB, Op0) ||
              isSyntheticMergeDispatch(BB, Op1))
            continue;
          if (const auto *L0 = dyn_cast<LoadInst>(Op0)) {
            if (L0->isVolatile())
              continue;
          }
          if (const auto *L1 = dyn_cast<LoadInst>(Op1)) {
            if (L1->isVolatile())
              continue;
          }
          DynEqSites.push_back(Cmp);
          ++PlannedFuncDynEqSites;
          continue;
        }
        if (!ConstBudget || (C0 != nullptr && C1 != nullptr))
          continue;
        ConstantInt *CI = C0 ? C0 : C1;
        Value *Var = C0 ? Op1 : Op0;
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

      if ((PlannedFuncSites >= kMaxSitesPerFunc ||
           ModuleSites + PlannedFuncSites >= kMaxSitesPerModule) &&
          (PlannedFuncDynEqSites >= kMaxDynEqSitesPerFunc ||
           ModuleDynEqSites + PlannedFuncDynEqSites >= kMaxDynEqSitesPerModule))
        break;
    }

    if (Sites.empty() && OrTreeSites.empty() && SwitchSites.empty() &&
        DynEqSites.empty())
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

    unsigned FuncDynEqSites = 0;
    for (ICmpInst *DynCmp : DynEqSites) {
      emitNativeBranchlessDynEq(M, DynCmp, Seed, ModuleDynEqSites, MarkerNode);
      ++ModuleDynEqSites;
      ++FuncDynEqSites;
    }

    if (verifyFunction(F, &errs()))
      return -1;
    uint64_t AfterInsts = F.getInstructionCount();
    if (FuncSites > 0)
      Stats->functions_transformed += 1;
    Stats->sites_transformed += FuncSites;
    Stats->dyn_eq_sites_transformed += FuncDynEqSites;
    Stats->instructions_added +=
        AfterInsts > BeforeInsts ? AfterInsts - BeforeInsts : 0;
  }

  return 0;
}
