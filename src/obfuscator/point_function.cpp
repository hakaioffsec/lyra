// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Non-VM RSA-512 trapdoor point-function equality pass (`--constant-blind-icmp`).
// Reuses `point_function.h` to replace loop-free, non-trivial 32/64-bit scalar
// constant equality comparisons (`icmp eq/ne x, C` with C > 255 and -C > 255)
// with MontExp(Pad(zext(x) ^ P0), 65537, N) == T via the shared internal
// `"lyra.runtime"` helper `__lyra_pf_check`.

#include "llvm-c/Core.h"
#include "llvm/Analysis/Loads.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/EHPersonalities.h"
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
#include "llvm/TargetParser/Triple.h"

#include "loop_analysis.h"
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
  uint64_t hot_i128_sites_transformed;
  uint64_t hot_i128_functions_transformed;
};

constexpr unsigned kMaxSitesPerFunc = 8;
constexpr unsigned kMaxSitesPerModule = 16;
constexpr unsigned kMaxMemEqSitesPerModule = 24;
constexpr unsigned kMaxSwitchCasesPerInst = 4;
constexpr unsigned kMaxDynEqSitesPerFunc = 6;
constexpr unsigned kMaxDynEqSitesPerModule = 16;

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
      "lyra.opaque_coupled",      "lyra.opaque_synthetic",
      "lyra.synthetic_icmp",      "lyra.flatten",
      "lyra.ib.index",            "lyra.ib.switch.index",
      "lyra.ic.index",            "lyra.arg_encode",
      "lyra.mba_coeff",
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

// Collects Windows MSVC EH entry-only-colored non-EHPad blocks via LLVM's
// colorEHFunclets. When F contains no Windows EH pads (including Itanium
// landingpad EH), sets HasWinEH = false and returns true (no block filtering).
// Returns false fail-closed if Windows EH pads exist without a personality.
static bool collectWindowsEntryBlocks(Function &F,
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

// Extracts NUL-terminated (or N-bounded) constant element bytes (`ElemBytes`
// in {1, 2, 4}) from a constant global string/wide-string operand.
static bool extractConstantStringBytes(
    Value *V, const DataLayout &DL, unsigned ElemBytes, uint64_t MaxElems,
    bool RequireNullTerm, bool RequireMatchingArrayElem,
    SmallVectorImpl<uint8_t> &OutBytes, uint64_t &OutElemLen, bool &OutHitNull,
    GlobalVariable *&OutGV) {
  OutHitNull = false;
  OutElemLen = 0;
  if (ElemBytes != 1 && ElemBytes != 2 && ElemBytes != 4)
    return false;
  if (ElemBytes > 1 && !DL.isLittleEndian())
    return false;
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
  if (RequireMatchingArrayElem) {
    auto *ArrTy = dyn_cast<ArrayType>(GV->getValueType());
    auto *ElemITy =
        ArrTy ? dyn_cast<IntegerType>(ArrTy->getElementType()) : nullptr;
    if (!ElemITy || ElemITy->getBitWidth() != ElemBytes * 8 ||
        DL.getTypeAllocSize(ElemITy) != ElemBytes ||
        DL.getTypeStoreSize(ElemITy) != ElemBytes)
      return false;
  }
  uint64_t Start = Off.getZExtValue();
  uint64_t AllocSize = DL.getTypeAllocSize(GV->getValueType());
  if (Start > AllocSize || AllocSize > 4096 || (Start % ElemBytes) != 0)
    return false;
  uint64_t AvailElems = (AllocSize - Start) / ElemBytes;
  if (AvailElems == 0)
    return false;
  SmallVector<uint8_t, 128> Full(static_cast<size_t>(AllocSize), 0);
  if (!flattenConstantBytes(GV->getInitializer(), DL, 0, Full))
    return false;

  uint64_t ScanLim = std::min(AvailElems, MaxElems);
  uint64_t ElemLen = 0;
  bool HitNull = false;
  while (ElemLen < ScanLim) {
    bool AllZero = true;
    size_t Pos = static_cast<size_t>(Start + ElemLen * ElemBytes);
    for (unsigned B = 0; B != ElemBytes; ++B) {
      if (Full[Pos + B] != 0) {
        AllZero = false;
        break;
      }
    }
    if (AllZero) {
      HitNull = true;
      break;
    }
    ++ElemLen;
  }
  if (RequireNullTerm && !HitNull)
    return false;
  uint64_t ByteLen = ElemLen * ElemBytes;
  if (ByteLen < lyra::kPfMinMemEqBytes ||
      ByteLen > lyra::kPfMaxChainedMemEqBytes)
    return false;
  OutBytes.assign(Full.begin() + Start, Full.begin() + Start + ByteLen);
  OutElemLen = ElemLen;
  OutHitNull = HitNull;
  OutGV = GV;
  return true;
}

static bool nonTrivialBytes(ArrayRef<uint8_t> Bytes) {
  if (Bytes.size() < lyra::kPfMinMemEqBytes ||
      Bytes.size() > lyra::kPfMaxChainedMemEqBytes)
    return false;
  uint8_t First = Bytes[0];
  for (uint8_t B : Bytes) {
    if (B != First)
      return true;
  }
  return false;
}

// Emits 1 to 3 branchlessly ANDed RSA-512 `@__lyra_pf_memeq` checks covering
// `Bytes` (`4..=128` bytes). Lengths > 56 are split into balanced chunks of
// `28..=56` bytes each, with independent RSA-512 moduli and padding tables.
static Value *emitChainedMemEq(Module &M, Function *MemEqFn, IRBuilder<> &B,
                               Value *VarBuf, ArrayRef<uint8_t> Bytes,
                               uint64_t &Seed, const std::string &BaseParamName,
                               MDNode *MarkerNode,
                               Value **OutMidDigest = nullptr,
                               uint64_t *OutExpectMid = nullptr) {
  LLVMContext &C = M.getContext();
  IntegerType *I8 = Type::getInt8Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  const size_t Total = Bytes.size();
  SmallVector<std::pair<size_t, size_t>, 3> Chunks;
  if (Total <= lyra::kPfMaxMemEqBytes) {
    Chunks.push_back({0, Total});
  } else if (Total <= 2 * lyra::kPfMaxMemEqBytes) {
    size_t C0 = Total / 2;
    Chunks.push_back({0, C0});
    Chunks.push_back({C0, Total - C0});
  } else {
    size_t C0 = Total / 3;
    size_t C1 = (Total - C0) / 2;
    Chunks.push_back({0, C0});
    Chunks.push_back({C0, C1});
    Chunks.push_back({C0 + C1, Total - C0 - C1});
  }

  Value *Acc = nullptr;
  Value *MidAcc = nullptr;
  uint64_t ExpMidAcc = 0;
  const bool WantMid = OutMidDigest != nullptr || OutExpectMid != nullptr;
  for (size_t Idx = 0; Idx != Chunks.size(); ++Idx) {
    const size_t Off = Chunks[Idx].first;
    const size_t Len = Chunks[Idx].second;
    SmallVector<uint64_t, 48> Table;
    uint64_t ChunkExpMid = 0;
    lyra::pfBuildMemEqParams(MemEqFn, Bytes.data() + Off, Len, Seed, Table,
                             WantMid ? &ChunkExpMid : nullptr);
    std::string Name =
        Chunks.size() == 1 ? BaseParamName
                           : (BaseParamName + ".c" + std::to_string(Idx));
    GlobalVariable *ParamGV = lyra::pfCreateParamGlobal(M, Name, Table);

    Value *Ptr = VarBuf;
    if (Off != 0) {
      Value *Gep = B.CreateInBoundsGEP(I8, VarBuf, ConstantInt::get(I64, Off),
                                       "pf.mem.off");
      if (auto *GI = dyn_cast<Instruction>(Gep))
        GI->setMetadata("lyra.constant_blind_icmp", MarkerNode);
      Ptr = Gep;
    }
    Instruction *PrevMem =
        B.GetInsertPoint() == B.GetInsertBlock()->end()
            ? (B.GetInsertBlock()->empty() ? nullptr
                                           : &B.GetInsertBlock()->back())
            : B.GetInsertPoint()->getPrevNode();
    Value *ChunkMid = nullptr;
    Value *Eq = lyra::pfCallAndDecodeToken(
        B, MemEqFn, {Ptr, ConstantInt::get(I64, Len), ParamGV}, Ptr,
        Seed ^ (static_cast<uint64_t>(Idx) * UINT64_C(0x9e3779b97f4a7c15)),
        /*CanBarrier=*/true, "pf.mem.eq",
        OutMidDigest ? &ChunkMid : nullptr);
    Instruction *MemStart = PrevMem ? PrevMem->getNextNode()
                                    : (B.GetInsertBlock()->empty()
                                           ? nullptr
                                           : &B.GetInsertBlock()->front());
    for (Instruction *Cur = MemStart; Cur; Cur = Cur->getNextNode()) {
      Cur->setMetadata("lyra.constant_blind_icmp", MarkerNode);
      if (Cur == dyn_cast<Instruction>(Eq))
        break;
    }
    if (!Acc) {
      Acc = Eq;
      MidAcc = ChunkMid;
      ExpMidAcc = ChunkExpMid;
    } else {
      Value *Combined = B.CreateAnd(Acc, Eq, "pf.mem.and");
      if (auto *AI = dyn_cast<Instruction>(Combined))
        AI->setMetadata("lyra.constant_blind_icmp", MarkerNode);
      Acc = Combined;
      if (OutMidDigest && MidAcc && ChunkMid) {
        auto *M = cast<Instruction>(B.CreateMul(
            MidAcc, ConstantInt::get(I64, UINT64_C(0xbf58476d1ce4e5b9)),
            "pf.mid.m"));
        M->setMetadata("lyra.constant_blind_icmp", MarkerNode);
        auto *X = cast<Instruction>(B.CreateXor(M, ChunkMid, "pf.mid.x"));
        X->setMetadata("lyra.constant_blind_icmp", MarkerNode);
        MidAcc = X;
      }
      ExpMidAcc = (ExpMidAcc * UINT64_C(0xbf58476d1ce4e5b9)) ^ ChunkExpMid;
    }
  }
  if (OutMidDigest)
    *OutMidDigest = MidAcc;
  if (OutExpectMid)
    *OutExpectMid = ExpMidAcc;
  return Acc;
}

// Tier 85: Non-bijective (one-way) 64-bit keyed compression function for
// non-VM anti-concolic dark-select/dark-branch output coupling. `(H1 * H1)`
// squaring prevents algebraic inversion from the stored digest back to L0 or C.
static uint64_t evalPfDarkKey64(uint64_t L0, uint64_t Salt) {
  uint64_t M1 = (Salt | UINT64_C(1)) ^ UINT64_C(0x9e3779b97f4a7c15);
  uint64_t M2 = ((Salt >> 17) | UINT64_C(1)) ^ UINT64_C(0xbf58476d1ce4e5b9);
  uint64_t M3 = ((Salt >> 33) | UINT64_C(1)) ^ UINT64_C(0x94d049bb133111eb);
  uint64_t H0 = L0 ^ Salt;
  uint64_t H1 = H0 * M1;
  H1 ^= (H1 >> 29);
  uint64_t H2 = (H1 * M2) ^ (H1 * H1);
  H2 ^= (H2 >> 31);
  uint64_t H3 = (H2 * M3) ^ (H2 >> 27);
  return H3 ^ (H3 >> 33);
}

static Value *emitPfDarkHash64(IRBuilder<> &B, Value *L0, uint64_t Salt,
                               MDNode *MarkerNode) {
  IntegerType *I64 = B.getInt64Ty();
  uint64_t M1 = (Salt | UINT64_C(1)) ^ UINT64_C(0x9e3779b97f4a7c15);
  uint64_t M2 = ((Salt >> 17) | UINT64_C(1)) ^ UINT64_C(0xbf58476d1ce4e5b9);
  uint64_t M3 = ((Salt >> 33) | UINT64_C(1)) ^ UINT64_C(0x94d049bb133111eb);
  Instruction *Anchor = B.GetInsertPoint() == B.GetInsertBlock()->end()
                            ? (B.GetInsertBlock()->empty()
                                   ? nullptr
                                   : &B.GetInsertBlock()->back())
                            : B.GetInsertPoint()->getPrevNode();
  Value *H0 = B.CreateXor(L0, ConstantInt::get(I64, Salt), "pf.dk.h0");
  Value *H1 = B.CreateMul(H0, ConstantInt::get(I64, M1), "pf.dk.h1");
  H1 = B.CreateXor(H1, B.CreateLShr(H1, ConstantInt::get(I64, 29), "pf.dk.s1"),
                   "pf.dk.x1");
  Value *H2 = B.CreateXor(B.CreateMul(H1, ConstantInt::get(I64, M2), "pf.dk.m2"),
                          B.CreateMul(H1, H1, "pf.dk.sq"), "pf.dk.h2");
  H2 = B.CreateXor(H2, B.CreateLShr(H2, ConstantInt::get(I64, 31), "pf.dk.s2"),
                   "pf.dk.x2");
  Value *H3 = B.CreateMul(H2, ConstantInt::get(I64, M3), "pf.dk.m3");
  H3 = B.CreateXor(H3, B.CreateLShr(H2, ConstantInt::get(I64, 27), "pf.dk.s3"),
                   "pf.dk.x3");
  Value *HOut =
      B.CreateXor(H3, B.CreateLShr(H3, ConstantInt::get(I64, 33), "pf.dk.s4"),
                  "pf.dk.out");
  FunctionType *BarTy = FunctionType::get(I64, {I64}, false);
  InlineAsm *Bar = InlineAsm::get(BarTy, "", "=r,0", false);
  CallInst *HBar = B.CreateCall(BarTy, Bar, {HOut}, "pf.dk.bar");
  HBar->setDoesNotAccessMemory();
  HBar->setDoesNotThrow();
  HBar->addFnAttr(Attribute::WillReturn);
  Instruction *Start = Anchor ? Anchor->getNextNode()
                              : (B.GetInsertBlock()->empty()
                                     ? nullptr
                                     : &B.GetInsertBlock()->front());
  for (Instruction *Cur = Start; Cur; Cur = Cur->getNextNode()) {
    Cur->setMetadata("lyra.constant_blind_icmp", MarkerNode);
    if (Cur == HBar)
      break;
  }
  return HBar;
}

static Value *bindDarkValue(IRBuilder<> &B, Value *Orig, Value *HBar,
                            uint64_t ExpectHash, lyra::PfCsprng &Rng,
                            MDNode *MarkerNode) {
  auto *ITy = cast<IntegerType>(Orig->getType());
  IntegerType *I64 = B.getInt64Ty();
  unsigned W = ITy->getBitWidth();
  // Derive an independent per-use odd multiplier so consecutive XOR/ADD dark
  // bindings (e.g. a constant operand inside MatchBB followed by a dynamic
  // return/PHI binding) can never cancel HBar or ExpectHash under llc -O2.
  uint64_t UseMul = Rng.nextU64() | (UINT64_C(1) << 62) | UINT64_C(1);
  uint64_t ExpectUse = ExpectHash * UseMul;
  auto *HUse = cast<Instruction>(
      B.CreateMul(HBar, ConstantInt::get(I64, UseMul), "pf.dk.um"));
  HUse->setMetadata("lyra.constant_blind_icmp", MarkerNode);
  if (const auto *CI = dyn_cast<ConstantInt>(Orig)) {
    // One-time-pad fold: `trunc(HBar * UseMul) ^ (trunc(ExpectHash * UseMul) ^ C)`
    // eliminates literal secret payloads from static IR, `.text`, and VM
    // bytecode while evaluating to `C` iff `HBar == ExpectHash`.
    uint64_t Mask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
    uint64_t Folded = (ExpectUse ^ CI->getZExtValue()) & Mask;
    Value *HVal = HUse;
    if (W < 64) {
      auto *Tr = cast<Instruction>(B.CreateTrunc(HUse, ITy, "pf.dk.tr"));
      Tr->setMetadata("lyra.constant_blind_icmp", MarkerNode);
      HVal = Tr;
    }
    auto *X = cast<Instruction>(
        B.CreateXor(HVal, ConstantInt::get(ITy, Folded), "pf.dk.bind"));
    X->setMetadata("lyra.constant_blind_icmp", MarkerNode);
    return X;
  }
  auto *D = cast<Instruction>(
      B.CreateSub(HUse, ConstantInt::get(I64, ExpectUse), "pf.dk.delta"));
  D->setMetadata("lyra.constant_blind_icmp", MarkerNode);
  Value *DW = D;
  if (W < 64) {
    auto *Tr = cast<Instruction>(B.CreateTrunc(D, ITy, "pf.dk.tr"));
    Tr->setMetadata("lyra.constant_blind_icmp", MarkerNode);
    DW = Tr;
  }
  auto *X = cast<Instruction>(B.CreateAdd(Orig, DW, "pf.dk.bind"));
  X->setMetadata("lyra.constant_blind_icmp", MarkerNode);
  return X;
}

// Walks `zext/sext i1 %CondVal to iN` -> `icmp eq/ne %ext, 0/1/-1` wrappers
// emitted by ARM64 Clang/rustc for `memcmp`/slice equality, pushing each
// effective boolean user into `Work` with exact match polarity.
static void enqueueBoolCastIcmpWrappers(
    User *U, bool CurMatchIsTrue,
    SmallVectorImpl<std::pair<Value *, bool>> &Work,
    SmallPtrSetImpl<const Value *> &SeenCond) {
  // Unwrap direct `freeze i1 %CondVal` wrappers without flipping polarity.
  if (auto *Frz = dyn_cast<FreezeInst>(U)) {
    if (Frz->getType()->isIntegerTy(1) && SeenCond.size() < 12 &&
        SeenCond.insert(Frz).second) {
      Work.push_back({Frz, CurMatchIsTrue});
    }
    return;
  }
  // Walk LLVM's logical-AND (`select i1 %a, i1 %Cond, i1 false`) and
  // logical-OR (`select i1 %a, i1 true, i1 %Cond`) canonicalizations emitted
  // around `std::string_view` / `std::wstring_view` length + byte checks.
  if (auto *Sel = dyn_cast<SelectInst>(U)) {
    if (Sel->getType()->isIntegerTy(1) && SeenCond.size() < 12) {
      auto isConstBool = [](const Value *V, bool Val) -> bool {
        const auto *CI = dyn_cast<ConstantInt>(V);
        return CI && CI->getBitWidth() == 1 && (CI->isOne() == Val);
      };
      if (CurMatchIsTrue && isConstBool(Sel->getFalseValue(), false) &&
          SeenCond.insert(Sel).second) {
        Work.push_back({Sel, true});
      } else if (!CurMatchIsTrue && isConstBool(Sel->getTrueValue(), true) &&
                 SeenCond.insert(Sel).second) {
        Work.push_back({Sel, false});
      }
    }
    return;
  }
  auto *Ext = dyn_cast<CastInst>(U);
  if (!Ext || (!isa<ZExtInst>(Ext) && !isa<SExtInst>(Ext)))
    return;
  if (!Ext->getSrcTy()->isIntegerTy(1) || !Ext->getType()->isIntegerTy())
    return;
  const bool IsSExt = isa<SExtInst>(Ext);
  // Step through `freeze iN (zext/sext i1 %CondVal to iN)` inserted by Clang
  // `-O2` around libstdc++ `std::string` SSO/heap comparisons.
  SmallVector<Value *, 4> ExtVals;
  ExtVals.push_back(Ext);
  for (User *EU : Ext->users()) {
    if (auto *Frz = dyn_cast<FreezeInst>(EU)) {
      if (ExtVals.size() < 4)
        ExtVals.push_back(Frz);
    }
  }
  for (Value *EV : ExtVals) {
    for (User *EU : EV->users()) {
      auto *Outer = dyn_cast<ICmpInst>(EU);
      if (!Outer)
        continue;
      ICmpInst::Predicate P = Outer->getPredicate();
      if (P != ICmpInst::ICMP_EQ && P != ICmpInst::ICMP_NE)
        continue;
      const ConstantInt *CI = nullptr;
      if (Outer->getOperand(0) == EV)
        CI = dyn_cast<ConstantInt>(Outer->getOperand(1));
      else if (Outer->getOperand(1) == EV)
        CI = dyn_cast<ConstantInt>(Outer->getOperand(0));
      if (!CI)
        continue;
      bool Flip = false;
      if (CI->isZero()) {
        Flip = (P == ICmpInst::ICMP_EQ);
      } else if ((!IsSExt && CI->isOne()) || (IsSExt && CI->isMinusOne())) {
        Flip = (P == ICmpInst::ICMP_NE);
      } else {
        continue;
      }
      if (SeenCond.size() < 12 && SeenCond.insert(Outer).second)
        Work.push_back({Outer, Flip ? !CurMatchIsTrue : CurMatchIsTrue});
    }
  }
}

static bool isNonVmDarkBindableConst(const Instruction &I, unsigned OpIdx,
                                     const ConstantInt *CI) {
  if (!CI)
    return false;
  unsigned W = CI->getBitWidth();
  if (W < 8 || W > 64)
    return false;
  uint64_t U = CI->getZExtValue();
  int64_t S = CI->getSExtValue();
  if (U <= 15u || (S >= -16 && S <= 15))
    return false;
  if (isa<PHINode>(&I) || isa<SwitchInst>(&I) || isa<AllocaInst>(&I) ||
      isa<GetElementPtrInst>(&I) || isa<IntrinsicInst>(&I) ||
      isa<ICmpInst>(&I))
    return false;
  if (const auto *CB = dyn_cast<CallBase>(&I)) {
    if (CB->isInlineAsm() || OpIdx >= CB->arg_size() ||
        CB->paramHasAttr(OpIdx, Attribute::ImmArg))
      return false;
  }
  if (const auto *BO = dyn_cast<BinaryOperator>(&I)) {
    unsigned Opc = BO->getOpcode();
    if (OpIdx == 1 && (Opc == Instruction::Shl || Opc == Instruction::LShr ||
                       Opc == Instruction::AShr))
      return false;
  }
  if (hasSkipMetadata(I) && !I.getName().starts_with("pf.dk.bind"))
    return false;
  return true;
}

static bool readCffStateMD(const Instruction &I, const char *Key,
                           uint32_t &OutId) {
  MDNode *MD = I.getMetadata(Key);
  if (!MD || MD->getNumOperands() != 1)
    return false;
  if (auto *CM = dyn_cast<ConstantAsMetadata>(MD->getOperand(0))) {
    if (auto *CI = dyn_cast<ConstantInt>(CM->getValue())) {
      OutId = static_cast<uint32_t>(CI->getZExtValue());
      return true;
    }
  }
  return false;
}

static BasicBlock *findUniqueCffStateBlock(Function &F, uint32_t TargetId) {
  BasicBlock *Found = nullptr;
  for (BasicBlock &BB : F) {
    for (const Instruction &I : BB) {
      uint32_t Id = 0;
      if (readCffStateMD(I, "lyra.cff.state", Id) && Id == TargetId) {
        if (Found && Found != &BB)
          return nullptr;
        Found = &BB;
      }
    }
  }
  return Found;
}

static bool hasBindableConstInBlock(const BasicBlock &BB) {
  for (const Instruction &I : BB) {
    for (unsigned K = 0, E = I.getNumOperands(); K != E; ++K) {
      if (isNonVmDarkBindableConst(I, K,
                                   dyn_cast<ConstantInt>(I.getOperand(K))))
        return true;
    }
  }
  return false;
}

static bool hasNonVmDarkConsumers(
    Value *CondRoot, bool MatchIsTrue, bool HasWinEH,
    const SmallPtrSetImpl<BasicBlock *> &WinEntryBlocks) {
  if (!CondRoot)
    return false;
  SmallVector<std::pair<Value *, bool>, 12> Work;
  SmallPtrSet<const Value *, 12> SeenCond;
  Work.push_back({CondRoot, MatchIsTrue});
  SeenCond.insert(CondRoot);
  while (!Work.empty()) {
    auto [CondVal, CurMatchIsTrue] = Work.pop_back_val();
    for (User *U : CondVal->users()) {
      enqueueBoolCastIcmpWrappers(U, CurMatchIsTrue, Work, SeenCond);
      if (auto *PN = dyn_cast<PHINode>(U)) {
        if (PN->getType()->isIntegerTy(1) && PN->getNumIncomingValues() >= 2 &&
            !PN->getParent()->isEHPad() &&
            (!HasWinEH || WinEntryBlocks.contains(PN->getParent())) &&
            SeenCond.size() < 12) {
          bool HasCondIn = false;
          bool AllOthersMiss = true;
          for (unsigned K = 0, E = PN->getNumIncomingValues(); K != E; ++K) {
            Value *IV = PN->getIncomingValue(K);
            if (IV == CondVal) {
              HasCondIn = true;
            } else {
              auto *CI = dyn_cast<ConstantInt>(IV);
              if (!CI || CI->isOne() == CurMatchIsTrue) {
                AllOthersMiss = false;
                break;
              }
            }
          }
          if (HasCondIn && AllOthersMiss && SeenCond.insert(PN).second) {
            Work.push_back({PN, CurMatchIsTrue});
            continue;
          }
        }
      }
      if (auto *BO = dyn_cast<BinaryOperator>(U)) {
        if (BO->getType()->isIntegerTy(1) && SeenCond.size() < 12) {
          unsigned Opc = BO->getOpcode();
          if ((Opc == Instruction::And || Opc == Instruction::Or) &&
              BO->hasMetadata("lyra.opaque_synthetic") &&
              SeenCond.insert(BO).second) {
            Work.push_back({BO, CurMatchIsTrue});
            continue;
          }
          auto isConstTrue = [](const Value *V) -> bool {
            const auto *CI = dyn_cast<ConstantInt>(V);
            return CI && CI->isOne();
          };
          if (Opc == Instruction::Xor &&
              ((BO->getOperand(0) == CondVal &&
                isConstTrue(BO->getOperand(1))) ||
               (BO->getOperand(1) == CondVal &&
                isConstTrue(BO->getOperand(0)))) &&
              SeenCond.insert(BO).second) {
            Work.push_back({BO, !CurMatchIsTrue});
            continue;
          }
        }
      }
      if (auto *Sel = dyn_cast<SelectInst>(U)) {
        if (Sel->getCondition() != CondVal)
          continue;
        auto *ITy = dyn_cast<IntegerType>(Sel->getType());
        if (!ITy || ITy->getBitWidth() < 8 || ITy->getBitWidth() > 64)
          continue;
        if (HasWinEH && !WinEntryBlocks.contains(Sel->getParent()))
          continue;
        return true;
      }
      if (auto *Br = dyn_cast<CondBrInst>(U)) {
        if (Br->getCondition() != CondVal)
          continue;
        BasicBlock *BrBB = Br->getParent();
        BasicBlock *MatchBB =
            CurMatchIsTrue ? Br->getSuccessor(0) : Br->getSuccessor(1);
        BasicBlock *OtherBB =
            CurMatchIsTrue ? Br->getSuccessor(1) : Br->getSuccessor(0);
        if (!MatchBB || MatchBB == BrBB || MatchBB == OtherBB ||
            MatchBB->isEHPad() || MatchBB->isLandingPad() ||
            isa<CatchSwitchInst>(MatchBB->getTerminator()))
          continue;
        if (HasWinEH && (!WinEntryBlocks.contains(BrBB) ||
                         !WinEntryBlocks.contains(MatchBB)))
          continue;
        if (MatchBB->getUniquePredecessor() != BrBB) {
          // Critical match edge directly into a multi-predecessor merge block
          // carrying an 8..64-bit integer PHI arriving from BrBB.
          for (PHINode &PN : MatchBB->phis()) {
            auto *ITy = dyn_cast<IntegerType>(PN.getType());
            if (!ITy || ITy->getBitWidth() < 8 || ITy->getBitWidth() > 64)
              continue;
            for (unsigned K = 0; K != PN.getNumIncomingValues(); ++K)
              if (PN.getIncomingBlock(K) == BrBB)
                return true;
          }
          continue;
        }
        if (hasBindableConstInBlock(*MatchBB))
          return true;
        BasicBlock *CurBB = MatchBB;
        SmallPtrSet<BasicBlock *, 8> Visited;
        Visited.insert(BrBB);
        Visited.insert(CurBB);
        for (unsigned Hop = 0; Hop != 4; ++Hop) {
          Instruction *Term = CurBB->getTerminator();
          if (auto *RI = dyn_cast<ReturnInst>(Term)) {
            Value *RV = RI->getReturnValue();
            auto *ITy = RV ? dyn_cast<IntegerType>(RV->getType()) : nullptr;
            if (ITy && ITy->getBitWidth() >= 8 && ITy->getBitWidth() <= 64)
              return true;
            break;
          }
          auto *UB = dyn_cast<UncondBrInst>(Term);
          if (!UB)
            break;
          BasicBlock *NextBB = UB->getSuccessor();
          if (!NextBB || NextBB->isEHPad() || Visited.contains(NextBB))
            break;
          if (NextBB->getUniquePredecessor() == CurBB) {
            if (HasWinEH && !WinEntryBlocks.contains(NextBB))
              break;
            if (hasBindableConstInBlock(*NextBB))
              return true;
            Visited.insert(NextBB);
            CurBB = NextBB;
            continue;
          }
          for (PHINode &PN : NextBB->phis()) {
            auto *ITy = dyn_cast<IntegerType>(PN.getType());
            if (!ITy || ITy->getBitWidth() < 8 || ITy->getBitWidth() > 64)
              continue;
            for (unsigned K = 0; K != PN.getNumIncomingValues(); ++K)
              if (PN.getIncomingBlock(K) == CurBB)
                return true;
          }
          break;
        }
      }
    }
  }
  return false;
}

static bool attachNonVmDarkConsumerCoupling(
    Value *CondRoot, Value *MidDigest, uint64_t ExpectMid, bool MatchIsTrue,
    uint64_t Seed, unsigned SiteId, bool HasWinEH,
    SmallPtrSetImpl<BasicBlock *> &WinEntryBlocks, MDNode *MarkerNode) {
  if (!CondRoot || !MidDigest)
    return false;
  lyra::PfCsprng DkRng =
      lyra::PfCsprng::derive("lyra.pf.dark.v1", Seed, SiteId, 0);
  uint64_t DarkSalt = DkRng.nextU64() | UINT64_C(1);
  uint64_t ExpectHash = evalPfDarkKey64(ExpectMid, DarkSalt);
  bool Coupled = false;
  SmallVector<std::pair<Value *, bool>, 12> Work;
  SmallPtrSet<const Value *, 12> SeenCond;
  DenseMap<const Value *, Value *> MidForCond;
  SmallVector<PHINode *, 4> SpeculativeMidPhis;
  Work.push_back({CondRoot, MatchIsTrue});
  SeenCond.insert(CondRoot);
  MidForCond[CondRoot] = MidDigest;
  while (!Work.empty()) {
    auto [CondVal, CurMatchIsTrue] = Work.pop_back_val();
    Value *CurMid = MidForCond.lookup(CondVal);
    if (!CurMid)
      CurMid = MidDigest;
    SmallVector<User *, 4> Users(CondVal->users());
    for (User *U : Users) {
      size_t WorkBefore = Work.size();
      enqueueBoolCastIcmpWrappers(U, CurMatchIsTrue, Work, SeenCond);
      for (size_t Wi = WorkBefore; Wi != Work.size(); ++Wi)
        MidForCond.try_emplace(Work[Wi].first, CurMid);
      if (auto *PN = dyn_cast<PHINode>(U)) {
        if (PN->getType()->isIntegerTy(1) && PN->getNumIncomingValues() >= 2 &&
            !PN->getParent()->isEHPad() &&
            (!HasWinEH || WinEntryBlocks.contains(PN->getParent())) &&
            SeenCond.size() < 12) {
          bool HasCondIn = false;
          bool AllOthersMiss = true;
          for (unsigned K = 0, E = PN->getNumIncomingValues(); K != E; ++K) {
            Value *IV = PN->getIncomingValue(K);
            if (IV == CondVal) {
              HasCondIn = true;
            } else {
              auto *CI = dyn_cast<ConstantInt>(IV);
              if (!CI || CI->isOne() == CurMatchIsTrue) {
                AllOthersMiss = false;
                break;
              }
            }
          }
          if (HasCondIn && AllOthersMiss) {
            bool MidDomOk = true;
            if (auto *MidInst = dyn_cast<Instruction>(CurMid)) {
              Function *F = PN->getParent()->getParent();
              DominatorTree PhiDT(*F);
              for (unsigned K = 0, E = PN->getNumIncomingValues(); K != E; ++K) {
                if (PN->getIncomingValue(K) == CondVal) {
                  BasicBlock *InBB = PN->getIncomingBlock(K);
                  if (!PhiDT.dominates(MidInst, InBB->getTerminator())) {
                    MidDomOk = false;
                    break;
                  }
                }
              }
            }
            if (MidDomOk && SeenCond.insert(PN).second) {
              IntegerType *I64 = Type::getInt64Ty(PN->getContext());
              PHINode *MidPhi = PHINode::Create(
                  I64, PN->getNumIncomingValues(), "pf.dk.mid.phi",
                  PN->getParent()->begin());
              for (unsigned K = 0, E = PN->getNumIncomingValues(); K != E; ++K) {
                Value *InMid = PN->getIncomingValue(K) == CondVal
                                   ? CurMid
                                   : ConstantInt::get(I64, 0);
                MidPhi->addIncoming(InMid, PN->getIncomingBlock(K));
              }
              MidPhi->setMetadata("lyra.constant_blind_icmp", MarkerNode);
              SpeculativeMidPhis.push_back(MidPhi);
              MidForCond[PN] = MidPhi;
              Work.push_back({PN, CurMatchIsTrue});
              continue;
            }
          }
        }
      }
      if (auto *BO = dyn_cast<BinaryOperator>(U)) {
        if (BO->getType()->isIntegerTy(1) && SeenCond.size() < 12) {
          unsigned Opc = BO->getOpcode();
          if ((Opc == Instruction::And || Opc == Instruction::Or) &&
              BO->hasMetadata("lyra.opaque_synthetic") &&
              SeenCond.insert(BO).second) {
            MidForCond[BO] = CurMid;
            Work.push_back({BO, CurMatchIsTrue});
            continue;
          }
          auto isConstTrue = [](const Value *V) -> bool {
            const auto *CI = dyn_cast<ConstantInt>(V);
            return CI && CI->isOne();
          };
          if (Opc == Instruction::Xor &&
              ((BO->getOperand(0) == CondVal &&
                isConstTrue(BO->getOperand(1))) ||
               (BO->getOperand(1) == CondVal &&
                isConstTrue(BO->getOperand(0)))) &&
              SeenCond.insert(BO).second) {
            MidForCond[BO] = CurMid;
            Work.push_back({BO, !CurMatchIsTrue});
            continue;
          }
        }
      }
      if (auto *Sel = dyn_cast<SelectInst>(U)) {
        if (Sel->getCondition() != CondVal)
          continue;
        auto *ITy = dyn_cast<IntegerType>(Sel->getType());
        if (!ITy || ITy->getBitWidth() < 8 || ITy->getBitWidth() > 64)
          continue;
        BasicBlock *SelBB = Sel->getParent();
        if (HasWinEH && !WinEntryBlocks.contains(SelBB))
          continue;
        unsigned MatchOp = CurMatchIsTrue ? 1 : 2;
        IRBuilder<> DB(Sel);
        Value *HBar = emitPfDarkHash64(DB, CurMid, DarkSalt, MarkerNode);
        Sel->setOperand(MatchOp,
                        bindDarkValue(DB, Sel->getOperand(MatchOp), HBar,
                                      ExpectHash, DkRng, MarkerNode));
        Coupled = true;

        // If `Sel` is a CFF state selector whose match arm enters a
        // unique-predecessor flattened block (`!lyra.cff.unique_{true,false}`),
        // spill `HBar` to a per-site entry stack slot and OTP-encrypt all
        // non-trivial payload constants inside that target CaseBB.
        uint32_t TargetStateId = 0;
        const char *UniqueKey =
            CurMatchIsTrue ? "lyra.cff.unique_true" : "lyra.cff.unique_false";
        if (readCffStateMD(*Sel, UniqueKey, TargetStateId)) {
          Function *F = SelBB->getParent();
          if (BasicBlock *CaseBB = findUniqueCffStateBlock(*F, TargetStateId)) {
            if (CaseBB != SelBB &&
                (!HasWinEH || WinEntryBlocks.contains(CaseBB))) {
              SmallVector<std::pair<Instruction *, unsigned>, 16> Targets;
              for (Instruction &CIInst : *CaseBB) {
                for (unsigned K = 0, E = CIInst.getNumOperands(); K != E; ++K) {
                  if (Targets.size() >= 16)
                    break;
                  if (isNonVmDarkBindableConst(
                          CIInst, K,
                          dyn_cast<ConstantInt>(CIInst.getOperand(K))))
                    Targets.push_back({&CIInst, K});
                }
              }
              if (!Targets.empty()) {
                IntegerType *I64 = Type::getInt64Ty(F->getContext());
                IRBuilder<> EB(&F->getEntryBlock(),
                               F->getEntryBlock().getFirstInsertionPt());
                AllocaInst *DkSlot =
                    EB.CreateAlloca(I64, nullptr, "pf.cff.dk");
                DkSlot->setAlignment(Align(8));
                DkSlot->setMetadata("lyra.constant_blind_icmp", MarkerNode);
                auto *InitSt = EB.CreateStore(ConstantInt::get(I64, 0), DkSlot);
                InitSt->setMetadata("lyra.constant_blind_icmp", MarkerNode);
                auto *SpillSt = DB.CreateStore(HBar, DkSlot);
                SpillSt->setMetadata("lyra.constant_blind_icmp", MarkerNode);
                IRBuilder<> CB(CaseBB, CaseBB->getFirstInsertionPt());
                auto *CaseH = CB.CreateLoad(I64, DkSlot, "pf.cff.dk.ld");
                CaseH->setMetadata("lyra.constant_blind_icmp", MarkerNode);
                for (auto &[TargetI, OpIdx] : Targets) {
                  IRBuilder<> TB(TargetI);
                  TargetI->setOperand(
                      OpIdx,
                      bindDarkValue(TB, TargetI->getOperand(OpIdx), CaseH,
                                    ExpectHash, DkRng, MarkerNode));
                }
              }
            }
          }
        }
        continue;
      }
      if (auto *Br = dyn_cast<CondBrInst>(U)) {
        if (Br->getCondition() != CondVal)
          continue;
        BasicBlock *BrBB = Br->getParent();
        BasicBlock *MatchBB =
            CurMatchIsTrue ? Br->getSuccessor(0) : Br->getSuccessor(1);
        BasicBlock *OtherBB =
            CurMatchIsTrue ? Br->getSuccessor(1) : Br->getSuccessor(0);
        if (!MatchBB || MatchBB == BrBB || MatchBB == OtherBB ||
            MatchBB->isEHPad() || MatchBB->isLandingPad() ||
            isa<CatchSwitchInst>(MatchBB->getTerminator()))
          continue;
        if (HasWinEH && (!WinEntryBlocks.contains(BrBB) ||
                         !WinEntryBlocks.contains(MatchBB)))
          continue;

        Function *F = BrBB->getParent();
        if (MatchBB->getUniquePredecessor() != BrBB) {
          // Critical match edge directly into a multi-predecessor join block
          // (e.g., `br i1 %eq, label %merge, label %miss` feeding
          // `%res = phi i32 [ TOK, %BrBB ]`). Split into a dedicated
          // single-predecessor `pf.dk.edge` landing block so `HBar` and
          // `bindDarkValue` execute strictly on the match arm (zero reject cost).
          if (auto *MidI = dyn_cast<Instruction>(CurMid)) {
            DominatorTree EdgeDT(*F);
            if (!EdgeDT.dominates(MidI, Br))
              continue;
          }
          SmallVector<std::pair<PHINode *, unsigned>, 4> PhiEdges;
          for (PHINode &PN : MatchBB->phis()) {
            auto *ITy = dyn_cast<IntegerType>(PN.getType());
            if (!ITy || ITy->getBitWidth() < 8 || ITy->getBitWidth() > 64)
              continue;
            for (unsigned K = 0; K != PN.getNumIncomingValues(); ++K) {
              if (PN.getIncomingBlock(K) == BrBB)
                PhiEdges.push_back({&PN, K});
            }
          }
          if (PhiEdges.empty())
            continue;
          BasicBlock *LandingBB = BasicBlock::Create(
              F->getContext(), "pf.dk.edge", F, MatchBB);
          if (HasWinEH && WinEntryBlocks.contains(BrBB))
            WinEntryBlocks.insert(LandingBB);
          Br->setSuccessor(CurMatchIsTrue ? 0 : 1, LandingBB);
          for (PHINode &PN : MatchBB->phis()) {
            for (unsigned K = 0; K != PN.getNumIncomingValues(); ++K) {
              if (PN.getIncomingBlock(K) == BrBB)
                PN.setIncomingBlock(K, LandingBB);
            }
          }
          IRBuilder<> LB(LandingBB);
          Value *HBar = emitPfDarkHash64(LB, CurMid, DarkSalt, MarkerNode);
          for (auto &[PN, K] : PhiEdges) {
            PN->setIncomingValue(
                K, bindDarkValue(LB, PN->getIncomingValue(K), HBar, ExpectHash,
                                 DkRng, MarkerNode));
          }
          LB.CreateBr(MatchBB);
          Coupled = true;
          continue;
        }

        // First bind non-trivial payload constants strictly dominated by
        // MatchBB (single-predecessor match region) using one shared `HBar`
        // placed at the start of MatchBB (zero cost on the reject path).
        DominatorTree DomTree(*F);
        SmallVector<std::pair<Instruction *, unsigned>, 16> DomConsts;
        for (BasicBlock &DomBB : *F) {
          if (!DomTree.dominates(MatchBB, &DomBB))
            continue;
          if (HasWinEH && !WinEntryBlocks.contains(&DomBB))
            continue;
          for (Instruction &DomI : DomBB) {
            if (isa<ReturnInst>(&DomI))
              continue; // Handled below alongside dynamic return values.
            for (unsigned K = 0, E = DomI.getNumOperands(); K != E; ++K) {
              if (DomConsts.size() >= 16)
                break;
              if (isNonVmDarkBindableConst(
                      DomI, K, dyn_cast<ConstantInt>(DomI.getOperand(K))))
                DomConsts.push_back({&DomI, K});
            }
          }
        }
        Value *MatchHBar = nullptr;
        auto getMatchHBar = [&]() -> Value * {
          if (!MatchHBar) {
            IRBuilder<> MB(MatchBB, MatchBB->getFirstInsertionPt());
            MatchHBar = emitPfDarkHash64(MB, CurMid, DarkSalt, MarkerNode);
          }
          return MatchHBar;
        };
        if (!DomConsts.empty()) {
          Value *HBar = getMatchHBar();
          for (auto &[DomI, OpIdx] : DomConsts) {
            IRBuilder<> TB(DomI);
            DomI->setOperand(
                OpIdx, bindDarkValue(TB, DomI->getOperand(OpIdx), HBar,
                                     ExpectHash, DkRng, MarkerNode));
          }
          Coupled = true;
        }

        // Walk up to 4 single-predecessor fallthrough blocks strictly dominated
        // by MatchBB so we find either a direct `ret` or a join block's integer
        // PHIs (zero overhead on the un-matched reject path!).
        BasicBlock *CurBB = MatchBB;
        SmallPtrSet<BasicBlock *, 8> Visited;
        Visited.insert(BrBB);
        Visited.insert(CurBB);
        for (unsigned Hop = 0; Hop != 4; ++Hop) {
          Instruction *Term = CurBB->getTerminator();
          if (auto *RI = dyn_cast<ReturnInst>(Term)) {
            Value *RV = RI->getReturnValue();
            auto *ITy = RV ? dyn_cast<IntegerType>(RV->getType()) : nullptr;
            if (ITy && ITy->getBitWidth() >= 8 && ITy->getBitWidth() <= 64) {
              Value *HBar = getMatchHBar();
              IRBuilder<> DB(RI);
              RI->setOperand(0, bindDarkValue(DB, RV, HBar, ExpectHash,
                                              DkRng, MarkerNode));
              Coupled = true;
            }
            break;
          }
          auto *UB = dyn_cast<UncondBrInst>(Term);
          if (!UB)
            break;
          BasicBlock *NextBB = UB->getSuccessor();
          if (!NextBB || NextBB->isEHPad() || Visited.contains(NextBB))
            break;
          if (NextBB->getUniquePredecessor() == CurBB) {
            if (HasWinEH && !WinEntryBlocks.contains(NextBB))
              break;
            Visited.insert(NextBB);
            CurBB = NextBB;
            continue;
          }
          // Multi-predecessor join block: bind all integer PHI incoming values
          // arriving from CurBB right before CurBB's branch terminator.
          SmallVector<std::pair<PHINode *, unsigned>, 4> PhiEdges;
          for (PHINode &PN : NextBB->phis()) {
            auto *ITy = dyn_cast<IntegerType>(PN.getType());
            if (!ITy || ITy->getBitWidth() < 8 || ITy->getBitWidth() > 64)
              continue;
            for (unsigned K = 0; K != PN.getNumIncomingValues(); ++K) {
              if (PN.getIncomingBlock(K) == CurBB)
                PhiEdges.push_back({&PN, K});
            }
          }
          if (!PhiEdges.empty()) {
            Value *HBar = getMatchHBar();
            IRBuilder<> DB(UB);
            for (auto &[PN, K] : PhiEdges) {
              PN->setIncomingValue(
                  K, bindDarkValue(DB, PN->getIncomingValue(K), HBar,
                                   ExpectHash, DkRng, MarkerNode));
            }
            Coupled = true;
          }
          break;
        }
      }
    }
  }
  for (auto It = SpeculativeMidPhis.rbegin(); It != SpeculativeMidPhis.rend();
       ++It) {
    if ((*It)->use_empty())
      (*It)->eraseFromParent();
  }
  if (Coupled) {
    // Strip IR-level `range(...)` return attributes from the dark-bound
    // function and its direct call sites so Clang `-O2` return-value ranges
    // (e.g. `range(i32 SECRET, 1)`) never leak gated payloads into bitcode/LTO.
    if (auto *CondI = dyn_cast<Instruction>(CondRoot)) {
      if (Function *F = CondI->getFunction()) {
        F->removeRetAttr(Attribute::Range);
        for (User *FU : F->users()) {
          if (auto *CB = dyn_cast<CallBase>(FU)) {
            if (CB->getCalledOperand()->stripPointerCasts() == F)
              CB->removeRetAttr(Attribute::Range);
          }
        }
      }
    }
  }
  return Coupled;
}

static Value *emitScalarPfCheck(IRBuilder<> &B, Module &M, Function &F,
                                Function *PfFn, Value *Var, unsigned Width,
                                uint64_t TargetConst, uint64_t &Seed,
                                unsigned SiteId, MDNode *MarkerNode,
                                Value **OutL0 = nullptr,
                                uint64_t *OutExpectL0 = nullptr) {
  LLVMContext &C = M.getContext();
  IntegerType *I64 = Type::getInt64Ty(C);
  uint64_t Mask = Width == 64 ? ~UINT64_C(0) : UINT64_C(0xffffffff);
  uint64_t P0 = 0;
  uint64_t ExpectMid = 0;
  SmallVector<uint64_t, 48> Table;
  lyra::pfBuildParams(PfFn, TargetConst & Mask, Seed, P0, Table,
                      OutExpectL0 ? &ExpectMid : nullptr);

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
  Value *MidDigest = nullptr;
  Value *Eq = lyra::pfCallAndDecodeToken(B, PfFn, {L0, ParamGV}, L0,
                                         Key ^ P0, /*CanBarrier=*/true,
                                         "pf.eq", OutL0 ? &MidDigest : nullptr);
  if (OutL0)
    *OutL0 = MidDigest;
  if (OutExpectL0)
    *OutExpectL0 = ExpectMid;

  // Mark every inserted instruction so plain constant-blinding skips them.
  Instruction *Start = Anchor ? Anchor->getNextNode()
                              : (B.GetInsertBlock()->empty()
                                     ? nullptr
                                     : &B.GetInsertBlock()->front());
  for (Instruction *Cur = Start; Cur; Cur = Cur->getNextNode()) {
    Cur->setMetadata("lyra.constant_blind_icmp", MarkerNode);
    if (Cur == dyn_cast<Instruction>(Eq))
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

static void rewriteMultiWordOrTree(
    Module &M, Function *MemEqFn, AllocaInst *WordsAlloca, const OrTreeSite &OS,
    uint64_t &Seed, const std::string &ParamName, MDNode *MarkerNode,
    unsigned SiteId, bool HasWinEH,
    SmallPtrSetImpl<BasicBlock *> &WinEntryBlocks, unsigned &FuncDarkSites) {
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
  SmallVector<uint64_t, 48> Table;
  uint64_t ExpectMid = 0;
  lyra::pfBuildMemEqParams(MemEqFn, TargetBytes.data(), TargetBytes.size(),
                           Seed, Table, &ExpectMid);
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
  bool MatchIsTrue = OS.Cmp->getPredicate() == ICmpInst::ICMP_EQ;
  bool WantDark =
      FuncDarkSites < 4 &&
      hasNonVmDarkConsumers(OS.Cmp, MatchIsTrue, HasWinEH, WinEntryBlocks);
  Value *MidDigest = nullptr;
  Value *CallEq = lyra::pfCallAndDecodeToken(
      B, MemEqFn,
      {WordsAlloca, ConstantInt::get(I64, OS.TotalWords * 8), ParamGV},
      WordsAlloca, Seed ^ UINT64_C(0x4d574f5254524545), /*CanBarrier=*/true,
      "pf.mw.eq", WantDark ? &MidDigest : nullptr);
  for (Instruction *Cur = OS.Cmp->getPrevNode(); Cur && Cur != Prev;
       Cur = Cur->getPrevNode()) {
    Cur->setMetadata("lyra.constant_blind_icmp", MarkerNode);
  }
  if (WantDark && MidDigest &&
      attachNonVmDarkConsumerCoupling(OS.Cmp, MidDigest, ExpectMid, MatchIsTrue,
                                      Seed, SiteId, HasWinEH, WinEntryBlocks,
                                      MarkerNode)) {
    ++FuncDarkSites;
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

static bool extractConstPtrOffset(Value *Ptr, const DataLayout &DL,
                                  Value *&OutBase, uint64_t &OutOff) {
  if (!Ptr || !Ptr->getType()->isPointerTy())
    return false;
  APInt Off(DL.getIndexSizeInBits(0), 0);
  // Allow non-inbounds GEPs (e.g. Clang ExpandMemCmp + whole-program-lto
  // InstCombine `getelementptr i8, ptr %p, i64 8`); callers only fuse loads
  // that already execute unconditionally in the same block or proven-valid
  // contiguous spans.
  Value *Base =
      Ptr->stripAndAccumulateConstantOffsets(DL, Off, /*AllowNonInbounds=*/true);
  if (!Base || Off.isNegative())
    return false;
  OutBase = Base;
  OutOff = Off.getZExtValue();
  return true;
}

static void eraseDeadTree(ArrayRef<Instruction *> Insts) {
  bool Progress = true;
  SmallPtrSet<Instruction *, 32> Erased;
  while (Progress) {
    Progress = false;
    for (Instruction *TI : Insts) {
      if (!TI || Erased.contains(TI))
        continue;
      if (TI->use_empty()) {
        TI->eraseFromParent();
        Erased.insert(TI);
        Progress = true;
      }
    }
  }
}

// Proves that a single-block, side-effect-free, module-local 2-pointer helper
// `define internal i1 @fn(ptr %a, ptr %b)` returns true (or false when
// `OutInverted` is set) iff `a[0..N) == b[0..N)` for an exact contiguous byte
// span `N` in `[kPfMinMemEqBytes, kPfMaxMemEqBytes]`.
// Matches `rustc`'s unrolled constant-time `slice_const_eq` and equivalent C/C++
// helpers without mutating the callee.
static bool matchLocalByteEqHelper(Function &Callee, const DataLayout &DL,
                                   uint64_t &OutFixedLen, bool &OutInverted) {
  if (Callee.isDeclaration() || !Callee.hasLocalLinkage() || Callee.isVarArg() ||
      Callee.hasFnAttribute("lyra.runtime") ||
      Callee.hasFnAttribute("lyra.vm") || Callee.arg_size() != 2 ||
      !Callee.getReturnType()->isIntegerTy(1) || Callee.size() != 1)
    return false;
  Argument *Arg0 = Callee.getArg(0);
  Argument *Arg1 = Callee.getArg(1);
  auto *P0Ty = dyn_cast<PointerType>(Arg0->getType());
  auto *P1Ty = dyn_cast<PointerType>(Arg1->getType());
  if (!P0Ty || !P1Ty || P0Ty->getAddressSpace() != 0 ||
      P1Ty->getAddressSpace() != 0)
    return false;

  BasicBlock &BB = Callee.getEntryBlock();
  auto *RI = dyn_cast<ReturnInst>(BB.getTerminator());
  if (!RI || !RI->getReturnValue())
    return false;

  for (const Instruction &I : BB) {
    if (I.mayWriteToMemory())
      return false;
    if (const auto *LI = dyn_cast<LoadInst>(&I)) {
      if (LI->isVolatile() || LI->isAtomic())
        return false;
    } else if (const auto *CI = dyn_cast<CallBase>(&I)) {
      const auto *II = dyn_cast<IntrinsicInst>(CI);
      if (!II)
        return false;
      Intrinsic::ID ID = II->getIntrinsicID();
      if (ID != Intrinsic::vector_reduce_or &&
          ID != Intrinsic::vector_reduce_and)
        return false;
    }
  }

  auto tryMatch = [&](bool WantTrue, uint64_t &OutLen) -> bool {
    std::array<bool, lyra::kPfMaxChainedMemEqBytes> Covered{};
    uint64_t MaxEnd = 0;

    auto markByteSpan = [&](uint64_t Off, uint64_t Size) -> bool {
      if (Size == 0 || Off > lyra::kPfMaxChainedMemEqBytes ||
          Size > lyra::kPfMaxChainedMemEqBytes - Off)
        return false;
      for (uint64_t I = 0; I != Size; ++I)
        Covered[Off + I] = true;
      MaxEnd = std::max(MaxEnd, Off + Size);
      return true;
    };

    auto matchPairLoads = [&](Value *A, Value *B) -> bool {
      auto unwrapExt = [](Value *V) -> Value * {
        while (auto *CI = dyn_cast<CastInst>(V)) {
          if (isa<ZExtInst>(CI) || isa<SExtInst>(CI))
            V = CI->getOperand(0);
          else
            break;
        }
        return V;
      };
      auto *LA = dyn_cast<LoadInst>(unwrapExt(A));
      auto *LB = dyn_cast<LoadInst>(unwrapExt(B));
      if (!LA || !LB || LA->getType() != LB->getType() ||
          LA->isVolatile() || LB->isVolatile() || LA->isAtomic() ||
          LB->isAtomic())
        return false;
      Type *Ty = LA->getType();
      uint64_t Size = 0;
      if (auto *ITy = dyn_cast<IntegerType>(Ty)) {
        unsigned Bits = ITy->getBitWidth();
        if (Bits < 8 || (Bits % 8) != 0 || Bits > 128)
          return false;
        Size = Bits / 8;
      } else if (auto *VT = dyn_cast<FixedVectorType>(Ty)) {
        if (!VT->getElementType()->isIntegerTy(8))
          return false;
        Size = VT->getNumElements();
        if (Size < 2 || Size > 32)
          return false;
      } else {
        return false;
      }
      if (DL.getTypeStoreSize(Ty) != Size || DL.getTypeAllocSize(Ty) != Size)
        return false;
      Value *BaseA = nullptr, *BaseB = nullptr;
      uint64_t OffA = 0, OffB = 0;
      if (!extractConstPtrOffset(LA->getPointerOperand(), DL, BaseA, OffA) ||
          !extractConstPtrOffset(LB->getPointerOperand(), DL, BaseB, OffB))
        return false;
      if (OffA != OffB)
        return false;
      if (!((BaseA == Arg0 && BaseB == Arg1) ||
            (BaseA == Arg1 && BaseB == Arg0)))
        return false;
      return markByteSpan(OffA, Size);
    };

    std::function<bool(Value *, unsigned)> collectDiffZero =
        [&](Value *V, unsigned Depth) -> bool {
      if (!V || Depth > 160)
        return false;
      if (auto *Frz = dyn_cast<FreezeInst>(V))
        return collectDiffZero(Frz->getOperand(0), Depth + 1);
      if (auto *Z = dyn_cast<ZExtInst>(V))
        return collectDiffZero(Z->getOperand(0), Depth + 1);
      if (auto *S = dyn_cast<SExtInst>(V))
        return collectDiffZero(S->getOperand(0), Depth + 1);
      if (auto *BC = dyn_cast<BitCastInst>(V)) {
        Type *SrcTy = BC->getSrcTy();
        Type *DstTy = BC->getDestTy();
        if (auto *VT = dyn_cast<FixedVectorType>(SrcTy)) {
          if (VT->getElementType()->isIntegerTy(8) && DstTy->isIntegerTy() &&
              DL.getTypeSizeInBits(SrcTy) == DL.getTypeSizeInBits(DstTy))
            return collectDiffZero(BC->getOperand(0), Depth + 1);
        }
        return false;
      }
      if (auto *II = dyn_cast<IntrinsicInst>(V)) {
        if (II->getIntrinsicID() == Intrinsic::vector_reduce_or)
          return collectDiffZero(II->getArgOperand(0), Depth + 1);
        return false;
      }
      auto *BO = dyn_cast<BinaryOperator>(V);
      if (!BO)
        return false;
      unsigned Opc = BO->getOpcode();
      if (Opc == Instruction::Or)
        return collectDiffZero(BO->getOperand(0), Depth + 1) &&
               collectDiffZero(BO->getOperand(1), Depth + 1);
      if (Opc == Instruction::Xor || Opc == Instruction::Sub)
        return matchPairLoads(BO->getOperand(0), BO->getOperand(1));
      return false;
    };

    std::function<bool(Value *, bool, unsigned)> collectVecPairMask =
        [&](Value *V, bool VecWantEq, unsigned Depth) -> bool {
      if (!V || Depth > 32)
        return false;
      if (auto *BO = dyn_cast<BinaryOperator>(V)) {
        if ((VecWantEq && BO->getOpcode() == Instruction::And) ||
            (!VecWantEq && BO->getOpcode() == Instruction::Or))
          return collectVecPairMask(BO->getOperand(0), VecWantEq, Depth + 1) &&
                 collectVecPairMask(BO->getOperand(1), VecWantEq, Depth + 1);
        return false;
      }
      auto *Cmp = dyn_cast<ICmpInst>(V);
      if (!Cmp)
        return false;
      ICmpInst::Predicate Pred = Cmp->getPredicate();
      if ((VecWantEq && Pred != ICmpInst::ICMP_EQ) ||
          (!VecWantEq && Pred != ICmpInst::ICMP_NE))
        return false;
      return matchPairLoads(Cmp->getOperand(0), Cmp->getOperand(1));
    };

    std::function<bool(Value *, bool, unsigned)> collectEq =
        [&](Value *V, bool CurWantTrue, unsigned Depth) -> bool {
      if (!V || Depth > 160)
        return false;
      if (auto *Frz = dyn_cast<FreezeInst>(V))
        return collectEq(Frz->getOperand(0), CurWantTrue, Depth + 1);
      if (auto *BO = dyn_cast<BinaryOperator>(V)) {
        unsigned Opc = BO->getOpcode();
        if (CurWantTrue && Opc == Instruction::And)
          return collectEq(BO->getOperand(0), true, Depth + 1) &&
                 collectEq(BO->getOperand(1), true, Depth + 1);
        if (!CurWantTrue && Opc == Instruction::Or)
          return collectEq(BO->getOperand(0), false, Depth + 1) &&
                 collectEq(BO->getOperand(1), false, Depth + 1);
        if (Opc == Instruction::Xor) {
          auto *C0 = dyn_cast<ConstantInt>(BO->getOperand(0));
          auto *C1 = dyn_cast<ConstantInt>(BO->getOperand(1));
          if (C0 && C0->isOne())
            return collectEq(BO->getOperand(1), !CurWantTrue, Depth + 1);
          if (C1 && C1->isOne())
            return collectEq(BO->getOperand(0), !CurWantTrue, Depth + 1);
        }
        return false;
      }
      if (auto *II = dyn_cast<IntrinsicInst>(V)) {
        if (CurWantTrue &&
            II->getIntrinsicID() == Intrinsic::vector_reduce_and)
          return collectVecPairMask(II->getArgOperand(0), true, Depth + 1);
        if (!CurWantTrue &&
            II->getIntrinsicID() == Intrinsic::vector_reduce_or)
          return collectVecPairMask(II->getArgOperand(0), false, Depth + 1);
        return false;
      }
      auto *Cmp = dyn_cast<ICmpInst>(V);
      if (!Cmp)
        return false;
      ICmpInst::Predicate Pred = Cmp->getPredicate();
      if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
        return false;
      bool CmpIsEq = (Pred == ICmpInst::ICMP_EQ);
      Value *Op0 = Cmp->getOperand(0);
      Value *Op1 = Cmp->getOperand(1);
      auto *C0 = dyn_cast<ConstantInt>(Op0);
      auto *C1 = dyn_cast<ConstantInt>(Op1);
      if ((C0 != nullptr) != (C1 != nullptr)) {
        ConstantInt *CI = C0 ? C0 : C1;
        Value *Var = C0 ? Op1 : Op0;
        if (CmpIsEq == CurWantTrue && CI->isZero())
          return collectDiffZero(Var, Depth + 1);
        if (auto *BC = dyn_cast<BitCastInst>(Var)) {
          auto *VT = dyn_cast<FixedVectorType>(BC->getSrcTy());
          if (VT && VT->getElementType()->isIntegerTy(1) &&
              CI->getBitWidth() == VT->getNumElements()) {
            if (CmpIsEq == CurWantTrue && CI->isAllOnesValue())
              return collectVecPairMask(BC->getOperand(0), true, Depth + 1);
            if (CmpIsEq == CurWantTrue && CI->isZero())
              return collectVecPairMask(BC->getOperand(0), false, Depth + 1);
          }
        }
        return false;
      }
      if (CmpIsEq == CurWantTrue)
        return matchPairLoads(Op0, Op1);
      return false;
    };

    if (!collectEq(RI->getReturnValue(), WantTrue, 0))
      return false;
    if (MaxEnd < lyra::kPfMinMemEqBytes ||
        MaxEnd > lyra::kPfMaxChainedMemEqBytes)
      return false;
    for (uint64_t I = 0; I != MaxEnd; ++I) {
      if (!Covered[I])
        return false;
    }
    OutLen = MaxEnd;
    return true;
  };

  uint64_t Len = 0;
  if (tryMatch(/*WantTrue=*/true, Len)) {
    OutFixedLen = Len;
    OutInverted = false;
    return true;
  }
  if (tryMatch(/*WantTrue=*/false, Len)) {
    OutFixedLen = Len;
    OutInverted = true;
    return true;
  }
  return false;
}

struct ConstByteTreeSite {
  Instruction *Root = nullptr;
  Value *BasePtr = nullptr;
  bool Inverted = false;
  SmallVector<uint8_t, 64> Bytes;
  SmallVector<Instruction *, 64> TreeInsts;
};

// Matches an inline constant-byte slice equality tree within a single basic
// block (scalar `and`/`or` trees, `icmp eq i8/i16/i32/i64`, `or`-of-`xor == 0`,
// and vectorized `<K x i8>` `icmp eq`/`xor` + `shufflevector` + `bitcast <K x i1>`
// or `llvm.vector.reduce.{and,or}` lowering from Rust/C loops).
// Requires exact contiguous coverage `[0, N)` (`4 <= N <= 56`) from one base
// pointer with zero intervening memory writes between the earliest load and
// `Root`.
static bool matchConstByteTree(Instruction *Root, const DataLayout &DL,
                               ConstByteTreeSite &Out) {
  if (!Root || !Root->getType()->isIntegerTy(1) || hasSkipMetadata(*Root))
    return false;
  BasicBlock *BB = Root->getParent();

  // Only fold at the maximal boolean root inside `BB` so partial subtrees are
  // never split out from a larger contiguous comparison.
  if (Root->hasOneUse()) {
    User *SoleU = *Root->user_begin();
    if (auto *U = dyn_cast<BinaryOperator>(SoleU)) {
      if (U->getParent() == BB && U->getType()->isIntegerTy(1) &&
          (U->getOpcode() == Instruction::And ||
           U->getOpcode() == Instruction::Or) &&
          !hasSkipMetadata(*U))
        return false;
    }
    // Also defer `icmp ne i128 %load, C -> zext i1 to i32 -> icmp eq/ne i32, 0`
    // (Clang -O2 lowering of `memcmp(s, k, 16) == 0`) so the outer `icmp` acts
    // as the single maximal root directly feeding `select`/`br` dark binding.
    if (auto *Ext = dyn_cast<CastInst>(SoleU)) {
      if ((isa<ZExtInst>(Ext) || isa<SExtInst>(Ext)) &&
          Ext->getParent() == BB && !hasSkipMetadata(*Ext) &&
          Ext->hasOneUse()) {
        if (auto *OuterCmp = dyn_cast<ICmpInst>(*Ext->user_begin())) {
          auto OP = OuterCmp->getPredicate();
          if (OuterCmp->getParent() == BB && !hasSkipMetadata(*OuterCmp) &&
              (OP == ICmpInst::ICMP_EQ || OP == ICmpInst::ICMP_NE)) {
            auto *C0 = dyn_cast<ConstantInt>(OuterCmp->getOperand(0));
            auto *C1 = dyn_cast<ConstantInt>(OuterCmp->getOperand(1));
            if (((C0 && C0->isZero()) || (C1 && C1->isZero())))
              return false;
          }
        }
      }
    }
  }

  struct ByteCheck {
    Value *Base = nullptr;
    uint64_t Off = 0;
    uint8_t Val = 0;
  };
  struct LaneSrc {
    Value *Base = nullptr;
    uint64_t Off = 0;
    unsigned ElemBytes = 1;
    bool Valid = false;
  };
  struct LaneChecks {
    SmallVector<ByteCheck, 4> Checks;
    bool Valid = false;
  };

  auto tryMatch = [&](bool WantTrue) -> bool {
    SmallVector<ByteCheck, 64> Checks;
    SmallVector<LoadInst *, 32> Loads;
    SmallVector<Instruction *, 64> TreeInsts;
    SmallPtrSet<Instruction *, 32> SeenInsts;

    auto recordInst = [&](Instruction *I) -> bool {
      if (!I || I->getParent() != BB || hasSkipMetadata(*I))
        return false;
      if (SeenInsts.insert(I).second)
        TreeInsts.push_back(I);
      return true;
    };

    auto recordPtrChain = [&](Value *Ptr) {
      Value *Cur = Ptr;
      for (unsigned Steps = 0; Steps != 8; ++Steps) {
        auto *I = dyn_cast<Instruction>(Cur);
        if (!I || I->getParent() != BB ||
            (!isa<GetElementPtrInst>(I) && !isa<CastInst>(I)))
          break;
        if (SeenInsts.insert(I).second)
          TreeInsts.push_back(I);
        Cur = I->getOperand(0);
      }
    };

    auto recordLoad = [&](LoadInst *LI, Value *&OutBase,
                          uint64_t &OutOff) -> bool {
      if (!LI || LI->getParent() != BB || LI->isVolatile() || LI->isAtomic() ||
          hasSkipMetadata(*LI))
        return false;
      if (!extractConstPtrOffset(LI->getPointerOperand(), DL, OutBase, OutOff))
        return false;
      recordInst(LI);
      recordPtrChain(LI->getPointerOperand());
      Loads.push_back(LI);
      return true;
    };

    auto addScalarIntChecks = [&](LoadInst *LI, const APInt &ConstVal) -> bool {
      auto *ITy = dyn_cast<IntegerType>(LI->getType());
      if (!ITy)
        return false;
      unsigned Bits = ITy->getBitWidth();
      if (Bits < 8 || (Bits % 8) != 0 || Bits > 128)
        return false;
      uint64_t Size = Bits / 8;
      if (DL.getTypeStoreSize(ITy) != Size || DL.getTypeAllocSize(ITy) != Size)
        return false;
      Value *Base = nullptr;
      uint64_t Off = 0;
      if (!recordLoad(LI, Base, Off))
        return false;
      if (Off > lyra::kPfMaxChainedMemEqBytes ||
          Size > lyra::kPfMaxChainedMemEqBytes - Off)
        return false;
      for (uint64_t B = 0; B != Size; ++B) {
        uint8_t ByteVal = static_cast<uint8_t>(
            ConstVal.extractBitsAsZExtValue(8, static_cast<unsigned>(8 * B)));
        Checks.push_back({Base, Off + B, ByteVal});
      }
      return true;
    };

    auto vecElemBytes = [&](FixedVectorType *VT) -> unsigned {
      if (!VT)
        return 0;
      auto *EITy = dyn_cast<IntegerType>(VT->getElementType());
      if (!EITy)
        return 0;
      unsigned Bits = EITy->getBitWidth();
      if (Bits == 8)
        return 1;
      if ((Bits == 16 || Bits == 32) && DL.isLittleEndian())
        return Bits / 8;
      return 0;
    };

    std::function<bool(Value *, SmallVectorImpl<LaneSrc> &, unsigned)>
        extractByteVecSrc = [&](Value *V, SmallVectorImpl<LaneSrc> &OutLanes,
                                unsigned Depth) -> bool {
      if (!V || Depth > 16)
        return false;
      if (auto *Frz = dyn_cast<FreezeInst>(V)) {
        if (!recordInst(Frz))
          return false;
        return extractByteVecSrc(Frz->getOperand(0), OutLanes, Depth + 1);
      }
      auto *VT = dyn_cast<FixedVectorType>(V->getType());
      unsigned ElemBytes = vecElemBytes(VT);
      if (!VT || ElemBytes == 0 || VT->getNumElements() > 32 ||
          VT->getNumElements() * ElemBytes > 32)
        return false;
      unsigned K = VT->getNumElements();
      if (isa<UndefValue>(V)) {
        OutLanes.assign(K, LaneSrc{});
        return true;
      }
      if (auto *LI = dyn_cast<LoadInst>(V)) {
        Value *Base = nullptr;
        uint64_t Off = 0;
        if (!recordLoad(LI, Base, Off))
          return false;
        uint64_t TotalBytes = static_cast<uint64_t>(K) * ElemBytes;
        if (DL.getTypeStoreSize(VT) != TotalBytes ||
            DL.getTypeAllocSize(VT) != TotalBytes)
          return false;
        OutLanes.clear();
        OutLanes.reserve(K);
        for (unsigned I = 0; I != K; ++I)
          OutLanes.push_back({Base, Off + static_cast<uint64_t>(I) * ElemBytes,
                              ElemBytes, true});
        return true;
      }
      if (auto *SV = dyn_cast<ShuffleVectorInst>(V)) {
        if (!recordInst(SV))
          return false;
        SmallVector<LaneSrc, 16> L0, L1;
        if (!extractByteVecSrc(SV->getOperand(0), L0, Depth + 1) ||
            !extractByteVecSrc(SV->getOperand(1), L1, Depth + 1))
          return false;
        unsigned SrcLen = static_cast<unsigned>(L0.size());
        OutLanes.clear();
        OutLanes.reserve(K);
        for (int MaskIdx : SV->getShuffleMask()) {
          if (MaskIdx < 0 || static_cast<unsigned>(MaskIdx) >= SrcLen * 2)
            OutLanes.push_back(LaneSrc{});
          else if (static_cast<unsigned>(MaskIdx) < SrcLen)
            OutLanes.push_back(L0[MaskIdx]);
          else
            OutLanes.push_back(L1[MaskIdx - SrcLen]);
        }
        return true;
      }
      return false;
    };

    auto appendConstLaneChecks = [](Constant *C, unsigned Idx,
                                    const LaneSrc &Src,
                                    SmallVectorImpl<ByteCheck> &OutChecks)
        -> bool {
      Constant *Elem = C->getAggregateElement(Idx);
      if (!Elem)
        return false;
      auto *CI = dyn_cast<ConstantInt>(Elem);
      if (!CI || CI->getBitWidth() != Src.ElemBytes * 8)
        return false;
      uint64_t V = CI->getZExtValue();
      for (unsigned B = 0; B != Src.ElemBytes; ++B) {
        OutChecks.push_back(
            {Src.Base, Src.Off + B, static_cast<uint8_t>((V >> (8 * B)) & 0xff)});
      }
      return true;
    };

    std::function<bool(Value *, bool, SmallVectorImpl<LaneChecks> &, unsigned)>
        collectVecBoolLanes = [&](Value *V, bool VecWantEq,
                                  SmallVectorImpl<LaneChecks> &OutLanes,
                                  unsigned Depth) -> bool {
      if (!V || Depth > 24)
        return false;
      if (auto *Frz = dyn_cast<FreezeInst>(V)) {
        if (!recordInst(Frz))
          return false;
        return collectVecBoolLanes(Frz->getOperand(0), VecWantEq, OutLanes,
                                   Depth + 1);
      }
      auto *VT = dyn_cast<FixedVectorType>(V->getType());
      if (!VT || !VT->getElementType()->isIntegerTy(1) ||
          VT->getNumElements() > 32)
        return false;
      unsigned K = VT->getNumElements();
      if (isa<UndefValue>(V)) {
        OutLanes.assign(K, LaneChecks{});
        return true;
      }
      if (auto *CV = dyn_cast<Constant>(V)) {
        OutLanes.resize(K);
        for (unsigned I = 0; I != K; ++I) {
          Constant *Elem = CV->getAggregateElement(I);
          auto *CI = dyn_cast_or_null<ConstantInt>(Elem);
          if (CI && ((VecWantEq && CI->isOne()) || (!VecWantEq && CI->isZero())))
            OutLanes[I].Valid = true;
          else
            OutLanes[I] = LaneChecks{};
        }
        return true;
      }
      if (auto *SV = dyn_cast<ShuffleVectorInst>(V)) {
        if (!recordInst(SV))
          return false;
        SmallVector<LaneChecks, 16> L0, L1;
        if (!collectVecBoolLanes(SV->getOperand(0), VecWantEq, L0, Depth + 1) ||
            !collectVecBoolLanes(SV->getOperand(1), VecWantEq, L1, Depth + 1))
          return false;
        unsigned SrcLen = static_cast<unsigned>(L0.size());
        OutLanes.clear();
        OutLanes.reserve(K);
        for (int MaskIdx : SV->getShuffleMask()) {
          if (MaskIdx < 0 || static_cast<unsigned>(MaskIdx) >= SrcLen * 2)
            OutLanes.push_back(LaneChecks{});
          else if (static_cast<unsigned>(MaskIdx) < SrcLen)
            OutLanes.push_back(L0[MaskIdx]);
          else
            OutLanes.push_back(L1[MaskIdx - SrcLen]);
        }
        return true;
      }
      if (auto *BO = dyn_cast<BinaryOperator>(V)) {
        if ((VecWantEq && BO->getOpcode() == Instruction::And) ||
            (!VecWantEq && BO->getOpcode() == Instruction::Or)) {
          if (!recordInst(BO))
            return false;
          SmallVector<LaneChecks, 16> L0, L1;
          if (!collectVecBoolLanes(BO->getOperand(0), VecWantEq, L0,
                                   Depth + 1) ||
              !collectVecBoolLanes(BO->getOperand(1), VecWantEq, L1,
                                   Depth + 1))
            return false;
          OutLanes.resize(K);
          for (unsigned I = 0; I != K; ++I) {
            if (!L0[I].Valid || !L1[I].Valid) {
              OutLanes[I] = LaneChecks{};
              continue;
            }
            OutLanes[I].Valid = true;
            OutLanes[I].Checks = L0[I].Checks;
            OutLanes[I].Checks.append(L1[I].Checks.begin(), L1[I].Checks.end());
          }
          return true;
        }
        return false;
      }
      if (auto *Cmp = dyn_cast<ICmpInst>(V)) {
        if (!recordInst(Cmp))
          return false;
        ICmpInst::Predicate Pred = Cmp->getPredicate();
        if ((VecWantEq && Pred != ICmpInst::ICMP_EQ) ||
            (!VecWantEq && Pred != ICmpInst::ICMP_NE))
          return false;
        Value *Op0 = Cmp->getOperand(0);
        Value *Op1 = Cmp->getOperand(1);
        auto *C0 = dyn_cast<Constant>(Op0);
        auto *C1 = dyn_cast<Constant>(Op1);
        if ((C0 != nullptr) == (C1 != nullptr))
          return false;
        Constant *ConstVec = C0 ? C0 : C1;
        Value *VarVec = C0 ? Op1 : Op0;
        SmallVector<LaneSrc, 16> Srcs;
        if (!extractByteVecSrc(VarVec, Srcs, Depth + 1) || Srcs.size() != K)
          return false;
        OutLanes.resize(K);
        for (unsigned I = 0; I != K; ++I) {
          if (Srcs[I].Valid &&
              appendConstLaneChecks(ConstVec, I, Srcs[I], OutLanes[I].Checks)) {
            OutLanes[I].Valid = true;
          } else {
            OutLanes[I] = LaneChecks{};
          }
        }
        return true;
      }
      return false;
    };

    std::function<bool(Value *, SmallVectorImpl<LaneChecks> &, unsigned)>
        collectVecDiffLanes = [&](Value *V,
                                  SmallVectorImpl<LaneChecks> &OutLanes,
                                  unsigned Depth) -> bool {
      if (!V || Depth > 24)
        return false;
      if (auto *Frz = dyn_cast<FreezeInst>(V)) {
        if (!recordInst(Frz))
          return false;
        return collectVecDiffLanes(Frz->getOperand(0), OutLanes, Depth + 1);
      }
      auto *VT = dyn_cast<FixedVectorType>(V->getType());
      unsigned ElemBytes = vecElemBytes(VT);
      if (!VT || ElemBytes == 0 || VT->getNumElements() > 32 ||
          VT->getNumElements() * ElemBytes > 32)
        return false;
      unsigned K = VT->getNumElements();
      if (isa<UndefValue>(V)) {
        OutLanes.assign(K, LaneChecks{});
        return true;
      }
      if (auto *CV = dyn_cast<Constant>(V)) {
        OutLanes.resize(K);
        for (unsigned I = 0; I != K; ++I) {
          Constant *Elem = CV->getAggregateElement(I);
          auto *CI = dyn_cast_or_null<ConstantInt>(Elem);
          if (CI && CI->isZero())
            OutLanes[I].Valid = true;
          else
            OutLanes[I] = LaneChecks{};
        }
        return true;
      }
      if (auto *SV = dyn_cast<ShuffleVectorInst>(V)) {
        if (!recordInst(SV))
          return false;
        SmallVector<LaneChecks, 16> L0, L1;
        if (!collectVecDiffLanes(SV->getOperand(0), L0, Depth + 1) ||
            !collectVecDiffLanes(SV->getOperand(1), L1, Depth + 1))
          return false;
        unsigned SrcLen = static_cast<unsigned>(L0.size());
        OutLanes.clear();
        OutLanes.reserve(K);
        for (int MaskIdx : SV->getShuffleMask()) {
          if (MaskIdx < 0 || static_cast<unsigned>(MaskIdx) >= SrcLen * 2)
            OutLanes.push_back(LaneChecks{});
          else if (static_cast<unsigned>(MaskIdx) < SrcLen)
            OutLanes.push_back(L0[MaskIdx]);
          else
            OutLanes.push_back(L1[MaskIdx - SrcLen]);
        }
        return true;
      }
      auto *BO = dyn_cast<BinaryOperator>(V);
      if (!BO || !recordInst(BO))
        return false;
      if (BO->getOpcode() == Instruction::Or) {
        SmallVector<LaneChecks, 16> L0, L1;
        if (!collectVecDiffLanes(BO->getOperand(0), L0, Depth + 1) ||
            !collectVecDiffLanes(BO->getOperand(1), L1, Depth + 1))
          return false;
        OutLanes.resize(K);
        for (unsigned I = 0; I != K; ++I) {
          if (!L0[I].Valid || !L1[I].Valid) {
            OutLanes[I] = LaneChecks{};
            continue;
          }
          OutLanes[I].Valid = true;
          OutLanes[I].Checks = L0[I].Checks;
          OutLanes[I].Checks.append(L1[I].Checks.begin(), L1[I].Checks.end());
        }
        return true;
      }
      if (BO->getOpcode() == Instruction::Xor) {
        Value *Op0 = BO->getOperand(0);
        Value *Op1 = BO->getOperand(1);
        auto *C0 = dyn_cast<Constant>(Op0);
        auto *C1 = dyn_cast<Constant>(Op1);
        if ((C0 != nullptr) == (C1 != nullptr))
          return false;
        Constant *ConstVec = C0 ? C0 : C1;
        Value *VarVec = C0 ? Op1 : Op0;
        SmallVector<LaneSrc, 16> Srcs;
        if (!extractByteVecSrc(VarVec, Srcs, Depth + 1) || Srcs.size() != K)
          return false;
        OutLanes.resize(K);
        for (unsigned I = 0; I != K; ++I) {
          if (Srcs[I].Valid &&
              appendConstLaneChecks(ConstVec, I, Srcs[I], OutLanes[I].Checks)) {
            OutLanes[I].Valid = true;
          } else {
            OutLanes[I] = LaneChecks{};
          }
        }
        return true;
      }
      return false;
    };

    auto commitAllLanes = [&](ArrayRef<LaneChecks> Lanes) -> bool {
      if (Lanes.empty())
        return false;
      bool AnyCheck = false;
      for (const LaneChecks &L : Lanes) {
        if (!L.Valid)
          return false;
        if (!L.Checks.empty()) {
          AnyCheck = true;
          Checks.append(L.Checks.begin(), L.Checks.end());
        }
      }
      return AnyCheck;
    };

    std::function<bool(Value *, bool, unsigned)> collectBool;
    std::function<bool(Value *, unsigned)> collectScalarDiffZero =
        [&](Value *V, unsigned Depth) -> bool {
      if (!V || Depth > 160)
        return false;
      if (V->getType()->isIntegerTy(1)) {
        if (auto *Cmp = dyn_cast<ICmpInst>(V))
          return collectBool(Cmp, /*CurWantTrue=*/false, Depth + 1);
      }
      if (auto *Frz = dyn_cast<FreezeInst>(V)) {
        if (!recordInst(Frz))
          return false;
        return collectScalarDiffZero(Frz->getOperand(0), Depth + 1);
      }
      if (auto *Z = dyn_cast<ZExtInst>(V)) {
        if (!recordInst(Z))
          return false;
        return collectScalarDiffZero(Z->getOperand(0), Depth + 1);
      }
      if (auto *S = dyn_cast<SExtInst>(V)) {
        if (!recordInst(S))
          return false;
        return collectScalarDiffZero(S->getOperand(0), Depth + 1);
      }
      if (auto *BC = dyn_cast<BitCastInst>(V)) {
        auto *VT = dyn_cast<FixedVectorType>(BC->getSrcTy());
        if (VT && vecElemBytes(VT) != 0 &&
            BC->getDestTy()->isIntegerTy() &&
            DL.getTypeSizeInBits(VT) == DL.getTypeSizeInBits(BC->getDestTy())) {
          if (!recordInst(BC))
            return false;
          SmallVector<LaneChecks, 16> Lanes;
          return collectVecDiffLanes(BC->getOperand(0), Lanes, Depth + 1) &&
                 commitAllLanes(Lanes);
        }
        return false;
      }
      if (auto *II = dyn_cast<IntrinsicInst>(V)) {
        if (II->getIntrinsicID() == Intrinsic::vector_reduce_or) {
          if (!recordInst(II))
            return false;
          SmallVector<LaneChecks, 16> Lanes;
          return collectVecDiffLanes(II->getArgOperand(0), Lanes, Depth + 1) &&
                 commitAllLanes(Lanes);
        }
        return false;
      }
      if (auto *LI = dyn_cast<LoadInst>(V)) {
        auto *ITy = dyn_cast<IntegerType>(LI->getType());
        if (!ITy)
          return false;
        return addScalarIntChecks(LI, APInt(ITy->getBitWidth(), 0));
      }
      auto *BO = dyn_cast<BinaryOperator>(V);
      if (!BO || !recordInst(BO))
        return false;
      unsigned Opc = BO->getOpcode();
      if (Opc == Instruction::Or)
        return collectScalarDiffZero(BO->getOperand(0), Depth + 1) &&
               collectScalarDiffZero(BO->getOperand(1), Depth + 1);
      if (Opc == Instruction::Xor || Opc == Instruction::Sub ||
          Opc == Instruction::Add) {
        auto *C0 = dyn_cast<ConstantInt>(BO->getOperand(0));
        auto *C1 = dyn_cast<ConstantInt>(BO->getOperand(1));
        if ((C0 != nullptr) == (C1 != nullptr))
          return false;
        ConstantInt *CI = C0 ? C0 : C1;
        Value *Other = C0 ? BO->getOperand(1) : BO->getOperand(0);
        auto *LI = dyn_cast<LoadInst>(Other);
        if (!LI)
          return false;
        APInt Target =
            Opc == Instruction::Add ? (-CI->getValue()) : CI->getValue();
        return addScalarIntChecks(LI, Target);
      }
      return false;
    };

    collectBool = [&](Value *V, bool CurWantTrue, unsigned Depth) -> bool {
      if (!V || Depth > 160)
        return false;
      auto *Inst = dyn_cast<Instruction>(V);
      if (!Inst || !recordInst(Inst))
        return false;
      if (auto *Frz = dyn_cast<FreezeInst>(Inst))
        return collectBool(Frz->getOperand(0), CurWantTrue, Depth + 1);
      if (auto *BO = dyn_cast<BinaryOperator>(Inst)) {
        unsigned Opc = BO->getOpcode();
        if (CurWantTrue && Opc == Instruction::And)
          return collectBool(BO->getOperand(0), true, Depth + 1) &&
                 collectBool(BO->getOperand(1), true, Depth + 1);
        if (!CurWantTrue && Opc == Instruction::Or)
          return collectBool(BO->getOperand(0), false, Depth + 1) &&
                 collectBool(BO->getOperand(1), false, Depth + 1);
        if (Opc == Instruction::Xor) {
          auto *C0 = dyn_cast<ConstantInt>(BO->getOperand(0));
          auto *C1 = dyn_cast<ConstantInt>(BO->getOperand(1));
          if (C0 && C0->isOne())
            return collectBool(BO->getOperand(1), !CurWantTrue, Depth + 1);
          if (C1 && C1->isOne())
            return collectBool(BO->getOperand(0), !CurWantTrue, Depth + 1);
        }
        return false;
      }
      if (auto *II = dyn_cast<IntrinsicInst>(Inst)) {
        if (CurWantTrue &&
            II->getIntrinsicID() == Intrinsic::vector_reduce_and) {
          SmallVector<LaneChecks, 16> Lanes;
          return collectVecBoolLanes(II->getArgOperand(0), true, Lanes,
                                     Depth + 1) &&
                 commitAllLanes(Lanes);
        }
        if (!CurWantTrue &&
            II->getIntrinsicID() == Intrinsic::vector_reduce_or) {
          SmallVector<LaneChecks, 16> Lanes;
          return collectVecBoolLanes(II->getArgOperand(0), false, Lanes,
                                     Depth + 1) &&
                 commitAllLanes(Lanes);
        }
        return false;
      }
      auto *Cmp = dyn_cast<ICmpInst>(Inst);
      if (!Cmp)
        return false;
      ICmpInst::Predicate Pred = Cmp->getPredicate();
      if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
        return false;
      bool CmpIsEq = (Pred == ICmpInst::ICMP_EQ);
      Value *Op0 = Cmp->getOperand(0);
      Value *Op1 = Cmp->getOperand(1);
      auto *C0 = dyn_cast<ConstantInt>(Op0);
      auto *C1 = dyn_cast<ConstantInt>(Op1);
      if ((C0 != nullptr) == (C1 != nullptr))
        return false;
      ConstantInt *CI = C0 ? C0 : C1;
      Value *Var = C0 ? Op1 : Op0;
      if (auto *BC = dyn_cast<BitCastInst>(Var)) {
        auto *VT = dyn_cast<FixedVectorType>(BC->getSrcTy());
        if (VT && VT->getElementType()->isIntegerTy(1) &&
            CI->getBitWidth() == VT->getNumElements()) {
          if (!recordInst(BC))
            return false;
          SmallVector<LaneChecks, 16> Lanes;
          if (CmpIsEq == CurWantTrue && CI->isAllOnesValue())
            return collectVecBoolLanes(BC->getOperand(0), true, Lanes,
                                       Depth + 1) &&
                   commitAllLanes(Lanes);
          if (CmpIsEq == CurWantTrue && CI->isZero())
            return collectVecBoolLanes(BC->getOperand(0), false, Lanes,
                                       Depth + 1) &&
                   commitAllLanes(Lanes);
          return false;
        }
      }
      if (CmpIsEq != CurWantTrue)
        return false;
      if (auto *LI = dyn_cast<LoadInst>(Var))
        return addScalarIntChecks(LI, CI->getValue());
      if (CI->isZero())
        return collectScalarDiffZero(Var, Depth + 1);
      return false;
    };

    if (!collectBool(Root, WantTrue, 0) || Checks.empty() || Loads.empty())
      return false;
    // Leave single scalar i32/i64 constant compares for the scalar
    // `__lyra_pf_check` pass; fold vector, multi-load, and `-O2`-folded
    // 16-byte `load i128` byte-slice checks here.
    if (Loads.size() == 1 && !isa<VectorType>(Loads[0]->getType()) &&
        !Loads[0]->getType()->isIntegerTy(128))
      return false;

    // Require a single common base pointer and contiguous offsets [0, N) with
    // consistent expected bytes.
    Value *CommonBase = Checks[0].Base;
    if (!CommonBase || isa<Constant>(CommonBase))
      return false;
    std::array<bool, lyra::kPfMaxChainedMemEqBytes> Seen{};
    std::array<uint8_t, lyra::kPfMaxChainedMemEqBytes> Expected{};
    uint64_t MaxOff = 0;
    for (const ByteCheck &BC : Checks) {
      if (BC.Base != CommonBase || BC.Off >= lyra::kPfMaxChainedMemEqBytes)
        return false;
      if (Seen[BC.Off] && Expected[BC.Off] != BC.Val)
        return false;
      Seen[BC.Off] = true;
      Expected[BC.Off] = BC.Val;
      MaxOff = std::max(MaxOff, BC.Off);
    }
    uint64_t Len = MaxOff + 1;
    if (Len < lyra::kPfMinMemEqBytes || Len > lyra::kPfMaxChainedMemEqBytes)
      return false;
    for (uint64_t I = 0; I != Len; ++I) {
      if (!Seen[I])
        return false;
    }

    SmallVector<uint8_t, 64> Bytes(Expected.begin(), Expected.begin() + Len);
    if (!nonTrivialBytes(Bytes))
      return false;

    // Soundness: ensure no instruction between the earliest load and Root in
    // `BB` may write to memory (otherwise re-reading `CommonBase` at `Root`
    // could observe mutated bytes).
    SmallPtrSet<const Instruction *, 32> LoadSet(Loads.begin(), Loads.end());
    bool SawLoad = false;
    bool SawRoot = false;
    for (const Instruction &I : *BB) {
      if (&I == Root) {
        SawRoot = true;
        break;
      }
      if (LoadSet.contains(&I))
        SawLoad = true;
      if (SawLoad && I.mayWriteToMemory())
        return false;
    }
    if (!SawLoad || !SawRoot)
      return false;

    Out.Root = Root;
    Out.BasePtr = CommonBase;
    Out.Inverted = !WantTrue;
    Out.Bytes = std::move(Bytes);
    Out.TreeInsts = std::move(TreeInsts);
    return true;
  };

  if (tryMatch(/*WantTrue=*/true))
    return true;
  if (tryMatch(/*WantTrue=*/false))
    return true;
  return false;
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
// Replaces a loop-free non-constant 32/64-bit `icmp eq/ne x, y` with
// homomorphic 2-share 512-bit one-way trapdoor dynamic equality:
//   1) Decomposes single-use 64-bit `(zext(hi32) << 32) | zext(lo32)` packers
//      and absorbs single-use in-block `xor`/`add`/`sub`/`shift`/`rot`/`select`
//      32-bit limb producers (using 32-bit masked Kogge-Stone SecAdd) so
//      neither the packed 64-bit value nor its 32-bit limbs ever materialize.
//   2) Mixes all four individual shares via distinct nonlinear hashes into a
//      per-invocation bijection `x -> rotl(x ^ XorK, Rot) * MulK + AddK`
//      computed directly in 2-share Goubin B2A form behind opaque barriers.
//   3) Compares `g^((A' + B') mod 2^64) mod N == g^((C' + D') mod 2^64) mod N`
//      inside `__lyra_pf_dyneq` where `ord_N(g) > 2^127` (compile-time trapdoor
//      primes P, Q, R immediately discarded), eliminating 32-bit limb splits,
//      linear `U - V` differences, and 2-adic valuation leaks.
static bool hasNonlinearMixingOriginImpl(const Value *V, unsigned Depth,
                                         SmallPtrSetImpl<const Value *> &Seen) {
  if (!V || Depth == 0 || !Seen.insert(V).second)
    return false;
  const auto *I = dyn_cast<Instruction>(V);
  if (!I)
    return false;
  // Synthetic pass arithmetic (MBA coefficients, GEP/IB/IC/flatten/blind
  // scaffolding) must not promote unrelated dynamic comparisons into 512-bit
  // homomorphic modular-exponentiation trapdoors. Keep `lyra.array_encode`
  // loads eligible below because encoded lookup tables are genuine origins.
  if (!isa<LoadInst>(I) && hasSkipMetadata(*I))
    return false;
  if (const auto *BO = dyn_cast<BinaryOperator>(I)) {
    switch (BO->getOpcode()) {
    case Instruction::Xor:
    case Instruction::Mul:
    case Instruction::UDiv:
    case Instruction::SDiv:
    case Instruction::URem:
    case Instruction::SRem:
      return true;
    case Instruction::Or:
      if (!isa<ConstantInt>(BO->getOperand(0)) &&
          !isa<ConstantInt>(BO->getOperand(1)))
        return true;
      break;
    default:
      break;
    }
    return hasNonlinearMixingOriginImpl(BO->getOperand(0), Depth - 1, Seen) ||
           hasNonlinearMixingOriginImpl(BO->getOperand(1), Depth - 1, Seen);
  }
  if (const auto *II = dyn_cast<IntrinsicInst>(I)) {
    switch (II->getIntrinsicID()) {
    case Intrinsic::fshl:
    case Intrinsic::fshr:
    case Intrinsic::bswap:
    case Intrinsic::bitreverse:
    case Intrinsic::ctpop:
      return true;
    default:
      return false;
    }
  }
  if (const auto *CI = dyn_cast<CallInst>(I)) {
    if (CI->isInlineAsm())
      return CI->arg_size() == 1 &&
             hasNonlinearMixingOriginImpl(CI->getArgOperand(0), Depth - 1, Seen);
    // External stdlib/allocator declarations (e.g. `BytesMut::reserve`,
    // `strlen`, `itoa`) are not module-local nonlinear mixing helpers.
    if (const Function *Callee = CI->getCalledFunction()) {
      if (Callee->isDeclaration())
        return false;
    }
    return true;
  }
  if (isa<CastInst>(I) || isa<FreezeInst>(I))
    return hasNonlinearMixingOriginImpl(I->getOperand(0), Depth - 1, Seen);
  if (const auto *Sel = dyn_cast<SelectInst>(I))
    return hasNonlinearMixingOriginImpl(Sel->getTrueValue(), Depth - 1, Seen) ||
           hasNonlinearMixingOriginImpl(Sel->getFalseValue(), Depth - 1, Seen);
  if (const auto *PN = dyn_cast<PHINode>(I)) {
    unsigned Limit = std::min<unsigned>(PN->getNumIncomingValues(), 4);
    for (unsigned Idx = 0; Idx != Limit; ++Idx) {
      if (hasNonlinearMixingOriginImpl(PN->getIncomingValue(Idx), Depth - 1,
                                       Seen))
        return true;
    }
    return false;
  }
  if (const auto *LI = dyn_cast<LoadInst>(I)) {
    if (!LI->isVolatile() && !LI->isAtomic()) {
      if (LI->hasMetadata("lyra.array_encode"))
        return true;
      if (const auto *GEP =
              dyn_cast<GetElementPtrInst>(LI->getPointerOperand())) {
        const Value *Root = GEP->getPointerOperand()->stripPointerCasts();
        if (const auto *GV = dyn_cast<GlobalVariable>(Root)) {
          if (GV->hasMetadata("lyra.array_encode"))
            return true;
        }
      }
    }
    return false;
  }
  return false;
}

static bool hasNonlinearMixingOrigin(const Value *V, unsigned Depth = 6) {
  SmallPtrSet<const Value *, 16> Seen;
  return hasNonlinearMixingOriginImpl(V, Depth, Seen);
}

static bool emitNativeBranchlessDynEq(Module &M, ICmpInst *Cmp, uint64_t &Seed,
                                      unsigned DynSiteId, MDNode *MarkerNode,
                                      bool UseHomTrapdoor) {
  LLVMContext &C = M.getContext();
  IntegerType *I32 = Type::getInt32Ty(C);
  IntegerType *I64 = Type::getInt64Ty(C);
  BasicBlock *CmpBB = Cmp->getParent();
  Function *ParentFn = CmpBB->getParent();
  unsigned W = cast<IntegerType>(Cmp->getOperand(0)->getType())->getBitWidth();

  Function *DynEqSpnFn = nullptr;
  GlobalVariable *DynParamGV = nullptr;
  if (UseHomTrapdoor) {
    bool CreatedSpn = false;
    Function *CreatedDynEq = nullptr;
    DynEqSpnFn = lyra::getOrCreatePointFunctionDynEqSpnHelper(
        M, Seed, /*CanBarrier=*/true, CreatedSpn, CreatedDynEq);
    if (!DynEqSpnFn)
      return false;
    SmallVector<uint64_t, 56> DynTable;
    if (!lyra::pfBuildDynEqParams(M.getFunction(lyra::kPfDynEqHelperName), Seed, DynTable))
      return false;
    DynParamGV = lyra::pfCreateDynEqParamGlobal(
        M, ParentFn->getName() + ".lyra.pf.deq." + std::to_string(DynSiteId),
        DynTable);
  }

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
  // Entangle MaskState with all integer arguments of ParentFn so no split share
  // in lhs remains constant when another argument (such as rhs) varies across
  // differential dynamic traces.
  for (Argument &Arg : ParentFn->args()) {
    if (Arg.getType()->isIntegerTy()) {
      Value *Frz = B.CreateFreeze(&Arg, "pf.deq.af");
      Value *Ext = B.CreateZExtOrTrunc(Frz, I64, "pf.deq.ae");
      Value *Mix = B.CreateXor(MaskState, Ext, "pf.deq.ax");
      Value *Prd = B.CreateMul(Mix, ConstantInt::get(I64, RandOdd(64, 5)),
                               "pf.deq.am");
      MaskState = B.CreateXor(
          Prd, B.CreateLShr(Prd, ConstantInt::get(I64, 27), "pf.deq.as"),
          "pf.deq.ao");
    }
  }
  MaskState = MakeBar64(MaskState, "pf.deq.r0b");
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

  DynBoolPair LLo{}, LHi{}, RLo{}, RHi{};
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
    std::tie(LLo, LHi) = SplitOp64(Cmp->getOperand(0));
    std::tie(RLo, RHi) = SplitOp64(Cmp->getOperand(1));
  } else {
    // W == 32: keep 32-bit Boolean shares unpacked until XorK is folded in.
    LLo = SplitLimb32(Cmp->getOperand(0), /*Depth=*/2);
    RLo = SplitLimb32(Cmp->getOperand(1), /*Depth=*/2);
  }

  // Mix MaskState and all individual 32-bit shares via distinct nonlinear
  // hashes (never combining A ^ B and before packing 64-bit values) so
  // modifying either operand randomizes (XorK, Rot, MulK, AddK) per invocation
  // while applying the exact same bijection to both sides.
  auto HashShareTo64 = [&](Value *Share) -> Value * {
    Value *S64 =
        Share->getType() == I64 ? Share : B.CreateZExt(Share, I64, "pf.deq.hsz");
    Value *X = B.CreateXor(S64, ConstantInt::get(I64, Rng.nextU64()),
                           "pf.deq.hsx");
    Value *P = B.CreateMul(X, ConstantInt::get(I64, RandOdd(64, 5)),
                           "pf.deq.hsm");
    return B.CreateXor(P, B.CreateLShr(P, ConstantInt::get(I64, 29),
                                       "pf.deq.hss"),
                       "pf.deq.hso");
  };
  Value *Root1 = MakeBar64(ConstantInt::get(I64, Rng.nextU64()), "pf.deq.r1");
  Value *EntMix = B.CreateXor(Root1, HashShareTo64(MaskState), "pf.deq.em0");
  auto MixPair32 = [&](DynBoolPair Pr) {
    EntMix = B.CreateXor(EntMix, HashShareTo64(Pr.A), "pf.deq.ema");
    EntMix = B.CreateXor(EntMix, HashShareTo64(Pr.B), "pf.deq.emb");
  };
  MixPair32(LLo);
  if (W == 64)
    MixPair32(LHi);
  MixPair32(RLo);
  if (W == 64)
    MixPair32(RHi);
  Value *EntP = B.CreateMul(EntMix, ConstantInt::get(I64, RandOdd(64, 7)),
                            "pf.deq.ep");
  Value *DynEnt64 = B.CreateXor(
      EntP, B.CreateLShr(EntP, ConstantInt::get(I64, 23), "pf.deq.es"),
      "pf.deq.ent");

  auto Derive64 = [&](uint64_t Fallback) -> Value * {
    Value *T = B.CreateMul(DynEnt64, ConstantInt::get(I64, RandOdd(64, Fallback)),
                           "pf.deq.dm");
    return B.CreateXor(T, ConstantInt::get(I64, Rng.nextU64()), "pf.deq.dv");
  };

  Value *EqBit = nullptr;
  if (UseHomTrapdoor) {
    // Route 4-way Boolean cross-pairing + 2-round conjugated Q32/Q64 SPN +
    // 512-bit Montgomery equality through the shared per-module helper
    // `@__lyra_pf_dyneq_spn`, deduplicating ~650 IR instructions per site.
    Value *LHiA = W == 64 ? LHi.A : MakeBar32(NextMask32(), "pf.deq.zla");
    Value *LHiB = W == 64 ? LHi.B : LHiA;
    Value *RHiA = W == 64 ? RHi.A : MakeBar32(NextMask32(), "pf.deq.zra");
    Value *RHiB = W == 64 ? RHi.B : RHiA;
    CallInst *EqCall = B.CreateCall(
        DynEqSpnFn,
        {LLo.A, LLo.B, LHiA, LHiB, RLo.A, RLo.B, RHiA, RHiB, DynEnt64,
         ConstantInt::get(I32, 0), DynParamGV},
        "pf.deq.eq");
    EqCall->setCallingConv(DynEqSpnFn->getCallingConv());
    EqBit = EqCall;
  } else {
    // Tier 57 fast non-VM dynamic equality: 2-share quadratic permutation
    // polynomial Q(z) = (2*C2)*z^2 + MulK*z + AddK (mod 2^64) evaluated on
    // rotated cross-masked Goubin shares without materializing either operand,
    // followed by a 2-round zero-preserving Klimov-Shamir T-function bijection
    // f(x) = x ^ (((x * x) * OddK) << 1) and branchless zero reduction.
    Value *XorK = MakeBar64(Derive64(11), "pf.deq.xk");
    Value *Rot64 = B.CreateOr(
        B.CreateLShr(DynEnt64, ConstantInt::get(I64, 57), "pf.deq.rts"),
        ConstantInt::get(I64, 1), "pf.deq.rot");
    Value *MulK = MakeBar64(
        B.CreateOr(Derive64(13), ConstantInt::get(I64, 1), "pf.deq.mko"),
        "pf.deq.mk");
    Value *TwoC2 = MakeBar64(
        B.CreateShl(
            B.CreateOr(Derive64(37), ConstantInt::get(I64, 1), "pf.deq.q2o"),
            ConstantInt::get(I64, 1), "pf.deq.q2s"),
        "pf.deq.q2");
    Value *AddK = Derive64(17);
    Value *ReMaskL = MakeBar64(Derive64(19), "pf.deq.rml");
    Value *ReMaskR = MakeBar64(Derive64(23), "pf.deq.rmr");
    Value *AddL1 = MakeBar64(Derive64(29), "pf.deq.al1");
    Value *AddL2 = MakeBar64(B.CreateSub(AddK, AddL1, "pf.deq.al2"), "pf.deq.al2b");
    Value *AddR1 = MakeBar64(Derive64(31), "pf.deq.ar1");
    Value *AddR2 = MakeBar64(B.CreateSub(AddK, AddR1, "pf.deq.ar2"), "pf.deq.ar2b");
    Value *ReAddL = MakeBar64(Derive64(53), "pf.deq.ral");
    Value *ReAddR = MakeBar64(Derive64(59), "pf.deq.rar");

    Value *Sh32 = ConstantInt::get(I64, 32);
    Value *XorKLo = MakeBar32(B.CreateTrunc(XorK, I32, "pf.deq.xkl"), "pf.deq.xklb");
    Value *XorKHi = MakeBar32(
        B.CreateTrunc(B.CreateLShr(XorK, Sh32, "pf.deq.xkhs"), I32, "pf.deq.xkh"),
        "pf.deq.xkhb");
    Function *Fshl64 =
        Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {I64});
    auto EmitSideQuad = [&](DynBoolPair Lo, DynBoolPair Hi, Value *ReMask,
                            Value *Add1, Value *Add2,
                            Value *ReAdd) -> std::pair<Value *, Value *> {
      Value *ReLo = B.CreateTrunc(ReMask, I32, "pf.deq.rmlo");
      Value *ReHi = B.CreateTrunc(B.CreateLShr(ReMask, Sh32, "pf.deq.rmhs"), I32,
                                  "pf.deq.rmhi");
      Value *KLo = MakeBar32(B.CreateXor(XorKLo, ReLo, "pf.deq.klo"), "pf.deq.klob");
      Value *KHi = MakeBar32(B.CreateXor(XorKHi, ReHi, "pf.deq.khi"), "pf.deq.khib");
      Value *TLo = MakeBar32(B.CreateXor(Lo.A, KLo, "pf.deq.tlo0"), "pf.deq.tlo");
      Value *SLo = MakeBar32(B.CreateXor(Lo.B, ReLo, "pf.deq.slo0"), "pf.deq.slo");
      Value *THi = W == 64
                       ? MakeBar32(B.CreateXor(Hi.A, KHi, "pf.deq.thi0"), "pf.deq.thi")
                       : KHi;
      Value *SHi = W == 64
                       ? MakeBar32(B.CreateXor(Hi.B, ReHi, "pf.deq.shi0"), "pf.deq.shi")
                       : MakeBar32(ReHi, "pf.deq.shi");
      Value *T0 = MakeBar64(
          B.CreateOr(B.CreateShl(B.CreateZExt(THi, I64, "pf.deq.thz"), Sh32,
                                 "pf.deq.ths"),
                     B.CreateZExt(TLo, I64, "pf.deq.tlz"), "pf.deq.t0"),
          "pf.deq.t0b");
      Value *S0 = MakeBar64(
          B.CreateOr(B.CreateShl(B.CreateZExt(SHi, I64, "pf.deq.shz"), Sh32,
                                 "pf.deq.shs"),
                     B.CreateZExt(SLo, I64, "pf.deq.slz"), "pf.deq.s0"),
          "pf.deq.s0b");
      Value *TR = MakeBar64(B.CreateCall(Fshl64, {T0, T0, Rot64}, "pf.deq.tr"),
                            "pf.deq.trb");
      Value *SR = MakeBar64(B.CreateCall(Fshl64, {S0, S0, Rot64}, "pf.deq.sr"),
                            "pf.deq.srb");
      Value *U64 = MakeBar64(B.CreateOr(TR, SR, "pf.deq.aa"), "pf.deq.aab");
      Value *W64 = MakeBar64(
          B.CreateSub(ConstantInt::get(I64, 0), B.CreateAnd(TR, SR, "pf.deq.ab"),
                      "pf.deq.abn"),
          "pf.deq.abb");
      Value *U2 = B.CreateMul(U64, U64, "pf.deq.u2");
      Value *TwoUW = B.CreateShl(B.CreateMul(U64, W64, "pf.deq.uw"),
                                 ConstantInt::get(I64, 1), "pf.deq.2uw");
      Value *W2 = B.CreateMul(W64, W64, "pf.deq.w2");
      Value *OutA = MakeBar64(
          B.CreateAdd(
              B.CreateAdd(
                  B.CreateMul(TwoC2, B.CreateAdd(U2, TwoUW, "pf.deq.qsum"),
                              "pf.deq.qma"),
                  B.CreateMul(U64, MulK, "pf.deq.ma"), "pf.deq.oa0"),
              B.CreateAdd(Add1, ReAdd, "pf.deq.oa1"), "pf.deq.oa"),
          "pf.deq.oab");
      Value *OutB = MakeBar64(
          B.CreateAdd(
              B.CreateAdd(B.CreateMul(TwoC2, W2, "pf.deq.qmb"),
                          B.CreateMul(W64, MulK, "pf.deq.mb"), "pf.deq.ob0"),
              B.CreateSub(Add2, ReAdd, "pf.deq.ob1"), "pf.deq.ob"),
          "pf.deq.obb");
      return {OutA, OutB};
    };
    auto [OutLA, OutLB] = EmitSideQuad(LLo, LHi, ReMaskL, AddL1, AddL2, ReAddL);
    auto [OutRA, OutRB] = EmitSideQuad(RLo, RHi, ReMaskR, AddR1, AddR2, ReAddR);
    Value *DL = MakeBar64(B.CreateSub(OutLA, OutRA, "pf.deq.fdl"), "pf.deq.fdlb");
    Value *DR = MakeBar64(B.CreateSub(OutLB, OutRB, "pf.deq.fdr"), "pf.deq.fdrb");
    Value *Scale1 = MakeBar64(
        B.CreateOr(Derive64(41), ConstantInt::get(I64, 1), "pf.deq.fs1o"),
        "pf.deq.fs1");
    Value *Scale2 = MakeBar64(
        B.CreateOr(Derive64(43), ConstantInt::get(I64, 1), "pf.deq.fs2o"),
        "pf.deq.fs2");
    Value *QOdd1 = MakeBar64(
        B.CreateOr(Derive64(47), ConstantInt::get(I64, 1), "pf.deq.fq1o"),
        "pf.deq.fq1");
    Value *QOdd2 = MakeBar64(
        B.CreateOr(Derive64(61), ConstantInt::get(I64, 1), "pf.deq.fq2o"),
        "pf.deq.fq2");
    Value *D1 = MakeBar64(
        B.CreateMul(B.CreateAdd(DL, DR, "pf.deq.fd"), Scale1, "pf.deq.fds"),
        "pf.deq.fd1");
    Value *D2 = MakeBar64(
        B.CreateXor(D1,
                    B.CreateShl(B.CreateMul(B.CreateMul(D1, D1, "pf.deq.sq1"),
                                            QOdd1, "pf.deq.qm1"),
                                ConstantInt::get(I64, 1), "pf.deq.qs1"),
                    "pf.deq.tf1"),
        "pf.deq.fd2");
    Value *D3 = MakeBar64(B.CreateMul(D2, Scale2, "pf.deq.fds2"), "pf.deq.fd3");
    Value *Diff = MakeBar64(
        B.CreateXor(D3,
                    B.CreateShl(B.CreateMul(B.CreateMul(D3, D3, "pf.deq.sq2"),
                                            QOdd2, "pf.deq.qm2"),
                                ConstantInt::get(I64, 1), "pf.deq.qs2"),
                    "pf.deq.tf2"),
        "pf.deq.fdb");
    Value *NegDiff = B.CreateSub(ConstantInt::get(I64, 0), Diff, "pf.deq.fneg");
    Value *Nz = B.CreateLShr(B.CreateOr(Diff, NegDiff, "pf.deq.for"),
                             ConstantInt::get(I64, 63), "pf.deq.fnz");
    EqBit = B.CreateXor(B.CreateTrunc(Nz, B.getInt1Ty(), "pf.deq.fnzb"),
                        B.getInt1(true), "pf.deq.feq");
  }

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
  return true;
}

} // namespace

extern "C" uint32_t lyra_collect_function_hot_loop_blocks(
    LLVMValueRef FnRef, LLVMBasicBlockRef *Out, uint32_t MaxOut) {
  if (!FnRef)
    return 0;
  auto *F = dyn_cast_or_null<Function>(unwrap(FnRef));
  if (!F || F->isDeclaration())
    return 0;
  SmallVector<BasicBlock *, 16> HotBlocks;
  lyra::collectFunctionHotLoopBlocks(*F, HotBlocks);
  uint32_t Total = static_cast<uint32_t>(HotBlocks.size());
  if (Out && MaxOut > 0) {
    uint32_t Count = std::min(Total, MaxOut);
    for (uint32_t I = 0; I != Count; ++I)
      Out[I] = wrap(HotBlocks[I]);
  }
  return Total;
}

extern "C" uint32_t lyra_mark_hot_loop_callees(LLVMModuleRef ModuleRef) {
  if (!ModuleRef)
    return 0;
  Module &M = *unwrap(ModuleRef);
  SmallPtrSet<const Function *, 32> HotCallees;
  lyra::collectHotLoopCallees(M, HotCallees);
  SmallPtrSet<const Function *, 32> PfHotCallees;
  lyra::collectPointFunctionHotCallees(M, PfHotCallees);
  uint32_t Marked = 0;
  for (Function &F : M) {
    if (HotCallees.contains(&F) && !F.hasFnAttribute("lyra.hot_loop_callee")) {
      F.addFnAttr("lyra.hot_loop_callee");
      ++Marked;
    }
    if (PfHotCallees.contains(&F) && !F.hasFnAttribute("lyra.pf.hot_callee"))
      F.addFnAttr("lyra.pf.hot_callee");
  }
  return Marked;
}

extern "C" void lyra_unmark_hot_loop_callees(LLVMModuleRef ModuleRef) {
  if (!ModuleRef)
    return;
  Module &M = *unwrap(ModuleRef);
  for (Function &F : M) {
    if (F.hasFnAttribute("lyra.hot_loop_callee"))
      F.removeFnAttr("lyra.hot_loop_callee");
    if (F.hasFnAttribute("lyra.pf.hot_callee"))
      F.removeFnAttr("lyra.pf.hot_callee");
  }
}

extern "C" uint32_t lyra_collect_module_hot_loop_callees(
    LLVMModuleRef ModuleRef, LLVMValueRef *Out, uint32_t MaxOut) {
  if (!ModuleRef)
    return 0;
  Module &M = *unwrap(ModuleRef);
  SmallPtrSet<const Function *, 32> HotCallees;
  lyra::collectHotLoopCallees(M, HotCallees);
  SmallVector<Function *, 32> Result;
  for (Function &F : M) {
    if (!F.isDeclaration() && !F.hasFnAttribute("lyra.vm.force") &&
        (F.hasFnAttribute("lyra.hot_loop_callee") || HotCallees.contains(&F))) {
      Result.push_back(&F);
    }
  }
  uint32_t Total = static_cast<uint32_t>(Result.size());
  if (Out && MaxOut > 0) {
    uint32_t Count = std::min(Total, MaxOut);
    for (uint32_t I = 0; I != Count; ++I)
      Out[I] = wrap(Result[I]);
  }
  return Total;
}

extern "C" uint32_t lyra_collect_unresolved_hot_loop_indirect_callers(
    LLVMModuleRef ModuleRef, LLVMValueRef *Out, uint32_t MaxOut) {
  if (!ModuleRef)
    return 0;
  const Module &M = *unwrap(ModuleRef);
  SmallPtrSet<const Function *, 32> Callers;
  lyra::collectUnresolvedHotLoopIndirectCallers(M, Callers);
  SmallVector<Function *, 32> Result;
  for (const Function &F : M) {
    if (Callers.contains(&F))
      Result.push_back(const_cast<Function *>(&F));
  }
  uint32_t Total = static_cast<uint32_t>(Result.size());
  if (Out && MaxOut > 0) {
    uint32_t Count = std::min(Total, MaxOut);
    for (uint32_t I = 0; I != Count; ++I)
      Out[I] = wrap(Result[I]);
  }
  return Total;
}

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
  lyra::startupRoots(M, "lyra.no_constant_blind_icmp", Roots);
  lyra::reachable(Roots, StartupSet);

  SmallPtrSet<const Function *, 32> PfHotCallees;
  lyra::collectPointFunctionHotCallees(M, PfHotCallees);

  SmallVector<Function *, 32> Functions;
  for (Function &F : M)
    Functions.push_back(&F);

  SmallPtrSet<GlobalVariable *, 16> CandidateDeadGlobals;
  unsigned ModuleSites = 0;
  unsigned HotI128ModuleSites = 0;
  uint64_t HotI128Seed = Seed ^ UINT64_C(0x69313238686f7421);
  constexpr unsigned kMaxHotI128PerFunc = 8;
  constexpr unsigned kMaxHotI128PerModule = 64;

  auto blindHotI128InFunction = [&](Function &F,
                                    SmallPtrSetImpl<BasicBlock *> &WinEntryBlocks,
                                    bool HasWinEH, const LoopInfo &LI,
                                    bool WholeFuncHot) -> unsigned {
    if (HotI128ModuleSites >= kMaxHotI128PerModule)
      return 0;
    SmallVector<ICmpInst *, 8> Work;
    for (BasicBlock &BB : F) {
      if (!WholeFuncHot && LI.getLoopFor(&BB) == nullptr)
        continue;
      if (HasWinEH && !WinEntryBlocks.contains(&BB))
        continue;
      for (Instruction &I : BB) {
        if (Work.size() >= kMaxHotI128PerFunc ||
            HotI128ModuleSites + Work.size() >= kMaxHotI128PerModule)
          break;
        auto *Cmp = dyn_cast<ICmpInst>(&I);
        if (!Cmp || hasSkipMetadata(*Cmp))
          continue;
        ICmpInst::Predicate Pred = Cmp->getPredicate();
        if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
          continue;
        auto *ITy = dyn_cast<IntegerType>(Cmp->getOperand(0)->getType());
        if (!ITy || ITy->getBitWidth() != 128)
          continue;
        auto *C0 = dyn_cast<ConstantInt>(Cmp->getOperand(0));
        auto *C1 = dyn_cast<ConstantInt>(Cmp->getOperand(1));
        if ((C0 != nullptr) == (C1 != nullptr))
          continue;
        ConstantInt *CI = C0 ? C0 : C1;
        Value *Var = C0 ? Cmp->getOperand(1) : Cmp->getOperand(0);
        if (isa<Constant>(Var))
          continue;
        const APInt &Val = CI->getValue();
        if (Val.isZero() || Val.isAllOnes() || Val.getActiveBits() <= 16)
          continue;
        Work.push_back(Cmp);
      }
    }
    if (Work.empty())
      return 0;
    uint64_t BeforeInsts = F.getInstructionCount();
    unsigned FuncDarkSites = 0;
    FunctionType *BarTy = FunctionType::get(I64, {I64}, false);
    InlineAsm *Bar = InlineAsm::get(BarTy, "", "=r,0", false);
    Function *Fshl64 = Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {I64});
    static constexpr uint32_t kShiftPool[8] = {23, 25, 27, 29, 31, 33, 35, 37};
    static constexpr uint32_t kRotPool[12] = {11, 13, 19, 21, 23, 29,
                                              31, 37, 41, 43, 47, 53};
    auto rotl64 = [](uint64_t V, uint32_t R) -> uint64_t {
      return (V << R) | (V >> (64u - R));
    };
    auto nextHotKey = [&]() -> uint64_t {
      HotI128Seed += UINT64_C(0x9e3779b97f4a7c15);
      uint64_t Z = HotI128Seed;
      Z = (Z ^ (Z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
      Z = (Z ^ (Z >> 27)) * UINT64_C(0x94d049bb133111eb);
      return Z ^ (Z >> 31);
    };

    for (ICmpInst *Cmp : Work) {
      auto *C0 = dyn_cast<ConstantInt>(Cmp->getOperand(0));
      ConstantInt *CI = C0 ? C0 : cast<ConstantInt>(Cmp->getOperand(1));
      Value *Var = C0 ? Cmp->getOperand(1) : Cmp->getOperand(0);
      uint64_t Lo = CI->getValue().extractBitsAsZExtValue(64, 0);
      uint64_t Hi = CI->getValue().extractBitsAsZExtValue(64, 64);

      constexpr unsigned kHotRounds = 4;
      uint64_t K0 = nextHotKey();
      uint64_t K1 = nextHotKey();
      uint64_t M0[kHotRounds], M1[kHotRounds], C0R[kHotRounds], C1R[kHotRounds];
      uint32_t S0[kHotRounds], S1[kHotRounds], R0[kHotRounds], R1[kHotRounds];
      for (unsigned R = 0; R != kHotRounds; ++R) {
        M0[R] = nextHotKey() | (UINT64_C(1) << 62) | UINT64_C(1);
        M1[R] = nextHotKey() | (UINT64_C(1) << 62) | UINT64_C(1);
        C0R[R] = nextHotKey();
        C1R[R] = nextHotKey();
        uint64_t ShSel = nextHotKey();
        S0[R] = kShiftPool[ShSel & 7u];
        S1[R] = kShiftPool[(ShSel >> 8) & 7u];
        R0[R] = kRotPool[(ShSel >> 16) % 12u];
        R1[R] = kRotPool[(ShSel >> 32) % 12u];
      }
      uint64_t Msk0 = nextHotKey();
      if (Msk0 == 0)
        Msk0 = UINT64_C(0x51a7c93d82b4d6e3);
      uint64_t Msk1 = nextHotKey();
      if (Msk1 == 0)
        Msk1 = UINT64_C(0x9e21b47f3c8d6a15);

      // Compute expected 128-bit Davies-Meyer digest (T0, T1) = E_K(Lo, Hi) ^ (Lo, Hi)
      // and midpoint state ExpectMid = EA_mid ^ EB_mid after round 2 (never stored
      // in the binary, driving dark-branch OTP binding on gated match paths with
      // zero overhead on the hot reject path).
      uint64_t EA = Lo ^ K0;
      uint64_t EB = Hi ^ K1;
      uint64_t ExpectMid = 0;
      for (unsigned R = 0; R != kHotRounds; ++R) {
        EA = EA + EB;
        EA = (EA ^ (EA >> S0[R])) * M0[R];
        EA = rotl64(EA, R0[R]) ^ C0R[R];
        EB = EB ^ EA;
        EB = (EB ^ (EB >> S1[R])) * M1[R];
        EB = rotl64(EB, R1[R]) ^ C1R[R];
        if (R == 1)
          ExpectMid = EA ^ EB;
      }
      uint64_t T0 = EA ^ Lo;
      uint64_t T1 = EB ^ Hi;

      const bool MatchIsTrue = Cmp->getPredicate() == ICmpInst::ICMP_EQ;
      const bool WantDark =
          FuncDarkSites < 4 &&
          hasNonVmDarkConsumers(Cmp, MatchIsTrue, HasWinEH, WinEntryBlocks);

      IRBuilder<> B(Cmp);
      B.SetCurrentDebugLocation(Cmp->getDebugLoc());
      auto mark = [&](Value *V) -> Value * {
        if (auto *Inst = dyn_cast<Instruction>(V))
          Inst->setMetadata("lyra.constant_blind_icmp", MarkerNode);
        return V;
      };
      Value *VLo = mark(B.CreateTrunc(Var, I64, "pf.i128.lo"));
      Value *VSh = mark(B.CreateLShr(Var, ConstantInt::get(Var->getType(), 64),
                                     "pf.i128.sh"));
      Value *VHi = mark(B.CreateTrunc(VSh, I64, "pf.i128.hi"));

      Value *A = mark(B.CreateXor(VLo, ConstantInt::get(I64, K0), "pf.i128.a0"));
      Value *BV = mark(B.CreateXor(VHi, ConstantInt::get(I64, K1), "pf.i128.b0"));
      Value *MidVal = nullptr;
      for (unsigned R = 0; R != kHotRounds; ++R) {
        A = mark(B.CreateAdd(A, BV, "pf.i128.aa"));
        Value *ASh = mark(B.CreateLShr(A, ConstantInt::get(I64, S0[R]), "pf.i128.as"));
        A = mark(B.CreateXor(A, ASh, "pf.i128.ax"));
        A = mark(B.CreateMul(A, ConstantInt::get(I64, M0[R]), "pf.i128.am"));
        Value *ARot = mark(B.CreateCall(
            Fshl64, {A, A, ConstantInt::get(I64, R0[R])}, "pf.i128.ar"));
        A = mark(B.CreateXor(ARot, ConstantInt::get(I64, C0R[R]), "pf.i128.ac"));

        BV = mark(B.CreateXor(BV, A, "pf.i128.bx"));
        Value *BSh = mark(B.CreateLShr(BV, ConstantInt::get(I64, S1[R]), "pf.i128.bs"));
        BV = mark(B.CreateXor(BV, BSh, "pf.i128.bxs"));
        BV = mark(B.CreateMul(BV, ConstantInt::get(I64, M1[R]), "pf.i128.bm"));
        Value *BRot = mark(B.CreateCall(
            Fshl64, {BV, BV, ConstantInt::get(I64, R1[R])}, "pf.i128.br"));
        BV = mark(B.CreateXor(BRot, ConstantInt::get(I64, C1R[R]), "pf.i128.bc"));
        if (R == 1 && WantDark)
          MidVal = mark(B.CreateXor(A, BV, "pf.i128.mid"));
      }
      Value *DM0 = mark(B.CreateXor(A, VLo, "pf.i128.dm0"));
      Value *DM1 = mark(B.CreateXor(BV, VHi, "pf.i128.dm1"));

      if (WantDark && MidVal &&
          attachNonVmDarkConsumerCoupling(
              Cmp, MidVal, ExpectMid, MatchIsTrue, Seed,
              static_cast<unsigned>(0x128000u + HotI128ModuleSites), HasWinEH,
              WinEntryBlocks, MarkerNode)) {
        ++FuncDarkSites;
      }

      CallInst *LoBar =
          B.CreateCall(BarTy, Bar, {ConstantInt::get(I64, T0 ^ Msk0)}, "pf.i128.lob");
      LoBar->setDoesNotAccessMemory();
      LoBar->setDoesNotThrow();
      LoBar->addFnAttr(Attribute::WillReturn);
      LoBar->setMetadata("lyra.constant_blind_icmp", MarkerNode);
      Value *LoDec = mark(B.CreateXor(LoBar, ConstantInt::get(I64, Msk0), "pf.i128.lod"));

      CallInst *HiBar =
          B.CreateCall(BarTy, Bar, {ConstantInt::get(I64, T1 ^ Msk1)}, "pf.i128.hib");
      HiBar->setDoesNotAccessMemory();
      HiBar->setDoesNotThrow();
      HiBar->addFnAttr(Attribute::WillReturn);
      HiBar->setMetadata("lyra.constant_blind_icmp", MarkerNode);
      Value *HiDec = mark(B.CreateXor(HiBar, ConstantInt::get(I64, Msk1), "pf.i128.hid"));

      Value *DLo = mark(B.CreateXor(DM0, LoDec, "pf.i128.dlo"));
      Value *DHi = mark(B.CreateXor(DM1, HiDec, "pf.i128.dhi"));
      Value *DOr = mark(B.CreateOr(DLo, DHi, "pf.i128.dor"));
      Value *Res = mark(B.CreateICmp(Cmp->getPredicate(), DOr,
                                     ConstantInt::get(I64, 0), "pf.i128.eq"));
      Cmp->replaceAllUsesWith(Res);
      Cmp->eraseFromParent();
      ++HotI128ModuleSites;
    }
    if (verifyFunction(F, &errs()))
      return 0;
    uint64_t AfterInsts = F.getInstructionCount();
    Stats->hot_i128_functions_transformed += 1;
    Stats->hot_i128_sites_transformed += Work.size();
    Stats->instructions_added +=
        AfterInsts > BeforeInsts ? AfterInsts - BeforeInsts : 0;
    return static_cast<unsigned>(Work.size());
  };

  for (Function *FPtr : Functions) {
    if (ModuleSites >= kMaxMemEqSitesPerModule &&
        HotI128ModuleSites >= kMaxHotI128PerModule)
      break;
    Function &F = *FPtr;
    if (shouldSkipFunction(F, StartupSet))
      continue;
    SmallPtrSet<BasicBlock *, 16> WinEntryBlocks;
    bool HasWinEH = false;
    if (!collectWindowsEntryBlocks(F, WinEntryBlocks, HasWinEH))
      continue;

    DominatorTree DT(F);
    LoopInfo LI(DT);

    bool IsHotFunc = !F.hasFnAttribute("lyra.vm.force") &&
                     (F.hasFnAttribute("lyra.pf.hot_callee") ||
                      F.hasFnAttribute("lyra.hot_loop_callee") ||
                      PfHotCallees.contains(&F));
    if (IsHotFunc) {
      blindHotI128InFunction(F, WinEntryBlocks, HasWinEH, LI,
                             /*WholeFuncHot=*/true);
      continue;
    }
    // Also blind i128 constant compares inside in-function loops (which RSA-512
    // memeq_pf intentionally skips for latency safety) before scanning cold BBs.
    blindHotI128InFunction(F, WinEntryBlocks, HasWinEH, LI,
                           /*WholeFuncHot=*/false);
    if (ModuleSites >= kMaxMemEqSitesPerModule)
      continue;

    const unsigned WcharBytes =
        Triple(M.getTargetTriple()).isOSWindows() ? 2u : 4u;

    struct MemEqSite {
      CallInst *Call;
      Value *VarBuf;
      Value *ConstArg;
      uint64_t Len;
      GlobalVariable *ConstGV;
      SmallVector<uint8_t, 64> Bytes;
      SmallVector<ICmpInst *, 4> Users;
      SmallVector<Instruction *, 4> DeadWrappers;
      bool DirectBoolCall = false;
      bool InvertResult = false;
      bool BoundedStrScan = false;
      unsigned ScanElemBytes = 1;
      uint64_t ScanElemLen = 0;
      bool ScanRequireEndNull = false;
    };
    struct ShortCircuitChainSite {
      BasicBlock *StartBB = nullptr;
      BasicBlock *LastBB = nullptr;
      BasicBlock *FailBB = nullptr;
      SmallVector<BasicBlock *, 24> IntermBBs;
      Value *BasePtr = nullptr;
      LoadInst *FirstLoad = nullptr;
      ICmpInst *LastCmp = nullptr;
      bool LastCmpIsEq = true;
      SmallVector<uint8_t, 64> Bytes;
      SmallVector<Instruction *, 32> StartDeadInsts;
      SmallVector<Instruction *, 16> LastDeadInsts;
    };
    struct MemEqLoopSite {
      bool IsEarlyExit = false;
      BasicBlock *HeaderBB = nullptr;
      BasicBlock *LatchBB = nullptr;
      BasicBlock *ExitBB = nullptr;
      BasicBlock *MissBB = nullptr;
      BasicBlock *HitBB = nullptr;
      Value *VarBase = nullptr;
      uint64_t VarByteOff = 0;
      GlobalVariable *ConstGV = nullptr;
      SmallVector<ICmpInst *, 4> ExitCmps;
      SmallVector<PHINode *, 4> LcssaPhis;
      SmallVector<uint8_t, 64> Bytes;
    };
    SmallVector<MemEqSite, kMaxSitesPerFunc> Sites;
    SmallVector<OrTreeSite, kMaxSitesPerFunc> MultiWordOrSites;
    SmallVector<ConstByteTreeSite, kMaxSitesPerFunc> ConstByteTreeSites;
    SmallVector<ShortCircuitChainSite, kMaxSitesPerFunc> ShortCircuitSites;
    SmallVector<MemEqLoopSite, kMaxSitesPerFunc> LoopSites;
    SmallPtrSet<Instruction *, 32> ClaimedTreeInsts;
    SmallPtrSet<BasicBlock *, 32> ClaimedChainBBs;
    unsigned PlannedFuncSites = 0;

    auto sameBasePtr = [](Value *A, Value *B) -> bool {
      if (A == B)
        return true;
      auto *SA = dyn_cast<SelectInst>(A);
      auto *SB = dyn_cast<SelectInst>(B);
      return SA && SB && SA->getCondition() == SB->getCondition() &&
             SA->getTrueValue() == SB->getTrueValue() &&
             SA->getFalseValue() == SB->getFalseValue();
    };

    // Strict memory-safety proof shared between short-circuit char chains and
    // early-exit bounded comparison loops: Base0[0..TotalBytes) must be
    // provably dereferenceable before EntryBB begins executing.
    auto proveBufferDereferenceable =
        [&](BasicBlock *EntryBB, BasicBlock *GuardPredBB, Value *Base0,
            LoadInst *Load0, uint64_t ExpectedIdx, unsigned ElemBytes,
            uint64_t TotalBytes) -> bool {
      if (isSafeToLoadUnconditionally(Base0, Align(1), APInt(64, TotalBytes),
                                      DL, Load0, nullptr, &DT))
        return true;
      // Walk through a trivial unconditional preheader forwarding block if any.
      BasicBlock *CheckEntry = EntryBB;
      BasicBlock *PredBB = GuardPredBB;
      if (PredBB && isa<UncondBrInst>(PredBB->getTerminator()) &&
          PredBB->getSinglePredecessor()) {
        CheckEntry = PredBB;
        PredBB = PredBB->getSinglePredecessor();
      }
      if (!PredBB)
        return false;
      auto *PBr = dyn_cast<CondBrInst>(PredBB->getTerminator());
      if (!PBr)
        return false;
      bool WantPredTrue = (PBr->getSuccessor(0) == CheckEntry);
      if (!WantPredTrue && PBr->getSuccessor(1) != CheckEntry)
        return false;
      auto *PCmp = dyn_cast<ICmpInst>(PBr->getCondition());
      if (!PCmp)
        return false;
      ICmpInst::Predicate PP = PCmp->getPredicate();
      bool MatchesEq = (WantPredTrue && PP == ICmpInst::ICMP_EQ) ||
                       (!WantPredTrue && PP == ICmpInst::ICMP_NE);
      if (!MatchesEq)
        return false;
      auto *PC0 = dyn_cast<ConstantInt>(PCmp->getOperand(0));
      auto *PC1 = dyn_cast<ConstantInt>(PCmp->getOperand(1));
      if ((PC0 != nullptr) == (PC1 != nullptr))
        return false;
      ConstantInt *LenK = PC0 ? PC0 : PC1;
      Value *LenV = PC0 ? PCmp->getOperand(1) : PCmp->getOperand(0);
      if (LenK->getZExtValue() != ExpectedIdx)
        return false;
      // Case A: strlen/wcslen(Base0) == ExpectedIdx.
      if (auto *LenCall = dyn_cast<CallInst>(LenV)) {
        if (Function *LF = LenCall->getCalledFunction()) {
          StringRef LN = LF->getName();
          if (((ElemBytes == 1 && LN == "strlen") ||
               (ElemBytes == WcharBytes && LN == "wcslen")) &&
              LenCall->arg_size() == 1 &&
              sameBasePtr(LenCall->getArgOperand(0), Base0))
            return true;
        }
      }
      // Case B: std::basic_string SSO `select(_, load(Obj), Obj)` where Obj is
      // an AllocaInst and LenV is loaded from Obj.
      if (auto *LenLoad = dyn_cast<LoadInst>(LenV)) {
        Value *LenObj = nullptr;
        uint64_t LenOff = 0;
        if (extractConstPtrOffset(LenLoad->getPointerOperand(), DL, LenObj,
                                  LenOff)) {
          if (auto *ObjAlloca = dyn_cast<AllocaInst>(LenObj)) {
            if (auto *Sel = dyn_cast<SelectInst>(Base0)) {
              Value *TV = Sel->getTrueValue();
              Value *FV = Sel->getFalseValue();
              auto isObjOrPtrFromObj = [&](Value *P) -> bool {
                Value *PB = nullptr;
                uint64_t PO = 0;
                if (extractConstPtrOffset(P, DL, PB, PO) && PB == ObjAlloca)
                  return true;
                if (auto *PL = dyn_cast<LoadInst>(P)) {
                  if (extractConstPtrOffset(PL->getPointerOperand(), DL, PB,
                                            PO) &&
                      PB == ObjAlloca)
                    return true;
                }
                return false;
              };
              if (isObjOrPtrFromObj(TV) && isObjOrPtrFromObj(FV))
                return true;
            } else if (Base0 == ObjAlloca) {
              return true;
            }
          }
        }
      }
      return false;
    };

    // Helper: detect bounded constant-trip-count scalar i8/i16/i32 comparison
    // loops against constant global arrays:
    //   Idiom A: constant-time `diff |= (zext? var[i]) ^ CONST_GV[i]` (1-BB loop)
    //   Idiom B: early-exit `if ((zext? var[i]) != CONST_GV[i]) break` (2-BB loop)
    auto tryMatchConstMemEqLoop = [&](Loop *L, MemEqLoopSite &Out) -> bool {
      if (!L || !L->isInnermost() || L->getParentLoop() != nullptr)
        return false;
      unsigned NumBBs = L->getBlocks().size();
      if (NumBBs != 1 && NumBBs != 2)
        return false;
      BasicBlock *HeaderBB = L->getHeader();
      BasicBlock *PreheaderBB = L->getLoopPredecessor();
      BasicBlock *LatchBB = L->getLoopLatch();
      if (!HeaderBB || !PreheaderBB || !LatchBB || !HeaderBB->hasNPredecessors(2))
        return false;
      if (ClaimedChainBBs.contains(HeaderBB) ||
          (LatchBB != HeaderBB && ClaimedChainBBs.contains(LatchBB)))
        return false;
      if (HasWinEH && (!WinEntryBlocks.contains(HeaderBB) ||
                       !WinEntryBlocks.contains(LatchBB)))
        return false;

      // Reject any loop containing side effects, calls, volatile ops, or EH.
      for (BasicBlock *LBB : L->blocks()) {
        if (LBB->isEHPad() || LBB->isLandingPad())
          return false;
        for (Instruction &Inst : *LBB) {
          if (Inst.mayWriteToMemory() || Inst.mayThrow() ||
              isa<CallBase>(&Inst))
            return false;
          if (auto *LIInst = dyn_cast<LoadInst>(&Inst)) {
            if (LIInst->isVolatile() || LIInst->isAtomic())
              return false;
          }
        }
      }

      auto matchIndexedLoad = [&](LoadInst *LD, PHINode *IdxPhi,
                                  unsigned &OutElemBytes, Value *&OutBase,
                                  uint64_t &OutConstOff) -> bool {
        if (!LD || LD->isVolatile() || LD->isAtomic())
          return false;
        auto *ITy = dyn_cast<IntegerType>(LD->getType());
        if (!ITy)
          return false;
        unsigned Bits = ITy->getBitWidth();
        if (Bits != 8 && Bits != 16 && Bits != 32)
          return false;
        OutElemBytes = Bits / 8;
        if (DL.getTypeStoreSize(ITy) != OutElemBytes ||
            DL.getTypeAllocSize(ITy) != OutElemBytes)
          return false;
        auto *GEP = dyn_cast<GetElementPtrInst>(LD->getPointerOperand());
        if (!GEP || !L->contains(GEP->getParent()))
          return false;

        auto isIdxOrExt = [&](Value *V) -> bool {
          if (V == IdxPhi)
            return true;
          if (auto *ZI = dyn_cast<ZExtInst>(V))
            return ZI->getOperand(0) == IdxPhi;
          return false;
        };

        Value *BasePtr = nullptr;
        if (GEP->getNumIndices() == 1) {
          Value *IdxV = GEP->getOperand(1);
          uint64_t Stride = DL.getTypeAllocSize(GEP->getSourceElementType());
          if (isIdxOrExt(IdxV) && Stride == OutElemBytes) {
            BasePtr = GEP->getPointerOperand();
          } else if (Stride == 1) {
            if (auto *BO = dyn_cast<BinaryOperator>(IdxV)) {
              if (BO->getOpcode() == Instruction::Shl) {
                if (auto *ShC = dyn_cast<ConstantInt>(BO->getOperand(1))) {
                  if (isIdxOrExt(BO->getOperand(0)) &&
                      ShC->getZExtValue() <= 2 &&
                      (UINT64_C(1) << ShC->getZExtValue()) == OutElemBytes) {
                    BasePtr = GEP->getPointerOperand();
                  }
                }
              }
            }
          }
        } else if (GEP->getNumIndices() == 2) {
          auto *C0 = dyn_cast<ConstantInt>(GEP->getOperand(1));
          if (C0 && C0->isZero() && isIdxOrExt(GEP->getOperand(2))) {
            if (auto *AT = dyn_cast<ArrayType>(GEP->getSourceElementType())) {
              if (DL.getTypeAllocSize(AT->getElementType()) == OutElemBytes)
                BasePtr = GEP->getPointerOperand();
            }
          }
        }
        if (!BasePtr)
          return false;
        if (auto *BI = dyn_cast<Instruction>(BasePtr)) {
          if (L->contains(BI->getParent()))
            return false;
        }
        Value *Root = nullptr;
        uint64_t ConstOff = 0;
        if (!extractConstPtrOffset(BasePtr, DL, Root, ConstOff))
          return false;
        if (auto *RI = dyn_cast<Instruction>(Root)) {
          if (L->contains(RI->getParent()))
            return false;
        }
        OutBase = Root;
        OutConstOff = ConstOff;
        return true;
      };

      auto extractConstArrayBytes =
          [&](GlobalVariable *GV, uint64_t ConstOff, uint64_t Count,
              unsigned GVElemBytes, unsigned VarElemBytes,
              SmallVectorImpl<uint8_t> &OutBytes) -> bool {
        if (!GV || !GV->hasDefinitiveInitializer() || !GV->isConstant() ||
            GV->isExternallyInitialized() || VarElemBytes > GVElemBytes)
          return false;
        if (ConstOff % GVElemBytes != 0)
          return false;
        uint64_t StartIdx = ConstOff / GVElemBytes;
        uint64_t MaxVarVal =
            VarElemBytes == 4 ? UINT64_C(0xffffffff)
                              : ((UINT64_C(1) << (VarElemBytes * 8)) - 1);
        Constant *Init = GV->getInitializer();
        if (auto *CDA = dyn_cast<ConstantDataArray>(Init)) {
          auto *ETy = dyn_cast<IntegerType>(CDA->getElementType());
          if (!ETy || ETy->getBitWidth() != GVElemBytes * 8)
            return false;
          if (StartIdx + Count > CDA->getNumElements())
            return false;
          OutBytes.clear();
          OutBytes.reserve(Count * VarElemBytes);
          for (uint64_t I = 0; I != Count; ++I) {
            uint64_t Val = CDA->getElementAsInteger(StartIdx + I);
            if (Val > MaxVarVal)
              return false;
            for (unsigned B = 0; B != VarElemBytes; ++B)
              OutBytes.push_back(static_cast<uint8_t>((Val >> (8 * B)) & 0xff));
          }
          return true;
        }
        if (auto *CA = dyn_cast<ConstantArray>(Init)) {
          auto *ETy = dyn_cast<IntegerType>(CA->getType()->getElementType());
          if (!ETy || ETy->getBitWidth() != GVElemBytes * 8)
            return false;
          if (StartIdx + Count > CA->getNumOperands())
            return false;
          OutBytes.clear();
          OutBytes.reserve(Count * VarElemBytes);
          for (uint64_t I = 0; I != Count; ++I) {
            auto *CI = dyn_cast<ConstantInt>(CA->getOperand(StartIdx + I));
            if (!CI)
              return false;
            uint64_t Val = CI->getZExtValue();
            if (Val > MaxVarVal)
              return false;
            for (unsigned B = 0; B != VarElemBytes; ++B)
              OutBytes.push_back(static_cast<uint8_t>((Val >> (8 * B)) & 0xff));
          }
          return true;
        }
        return false;
      };

      auto matchConstTrip = [&](PHINode *IdxPhi, uint64_t &OutTrip,
                                BasicBlock *&OutExitBB) -> bool {
        auto *ITy = dyn_cast<IntegerType>(IdxPhi->getType());
        if (!ITy || (ITy->getBitWidth() != 32 && ITy->getBitWidth() != 64))
          return false;
        auto *InitC =
            dyn_cast<ConstantInt>(IdxPhi->getIncomingValueForBlock(PreheaderBB));
        if (!InitC || !InitC->isZero())
          return false;
        auto *Inc = dyn_cast<BinaryOperator>(
            IdxPhi->getIncomingValueForBlock(LatchBB));
        if (!Inc || Inc->getParent() != LatchBB ||
            Inc->getOpcode() != Instruction::Add)
          return false;
        Value *StepV = nullptr;
        if (Inc->getOperand(0) == IdxPhi)
          StepV = Inc->getOperand(1);
        else if (Inc->getOperand(1) == IdxPhi)
          StepV = Inc->getOperand(0);
        auto *StepC = dyn_cast_or_null<ConstantInt>(StepV);
        if (!StepC || !StepC->isOne())
          return false;
        auto *LBr = dyn_cast<CondBrInst>(LatchBB->getTerminator());
        if (!LBr)
          return false;
        auto *TCmp = dyn_cast<ICmpInst>(LBr->getCondition());
        if (!TCmp || TCmp->getParent() != LatchBB)
          return false;
        bool ExitOnTrue = false;
        if (LBr->getSuccessor(1) == HeaderBB && LBr->getSuccessor(0) != HeaderBB) {
          ExitOnTrue = true;
          OutExitBB = LBr->getSuccessor(0);
        } else if (LBr->getSuccessor(0) == HeaderBB &&
                   LBr->getSuccessor(1) != HeaderBB) {
          ExitOnTrue = false;
          OutExitBB = LBr->getSuccessor(1);
        } else {
          return false;
        }
        auto *C0 = dyn_cast<ConstantInt>(TCmp->getOperand(0));
        auto *C1 = dyn_cast<ConstantInt>(TCmp->getOperand(1));
        if ((C0 != nullptr) == (C1 != nullptr))
          return false;
        ConstantInt *BoundC = C0 ? C0 : C1;
        Value *LhsV = C0 ? TCmp->getOperand(1) : TCmp->getOperand(0);
        ICmpInst::Predicate P =
            C0 ? TCmp->getSwappedPredicate() : TCmp->getPredicate();
        uint64_t K = BoundC->getZExtValue();
        if (LhsV == Inc) {
          if ((ExitOnTrue && P == ICmpInst::ICMP_EQ) ||
              (!ExitOnTrue &&
               (P == ICmpInst::ICMP_NE || P == ICmpInst::ICMP_ULT))) {
            OutTrip = K;
            return K >= 2 && K <= lyra::kPfMaxChainedMemEqBytes;
          }
        } else if (LhsV == IdxPhi) {
          if ((ExitOnTrue && P == ICmpInst::ICMP_EQ) ||
              (!ExitOnTrue &&
               (P == ICmpInst::ICMP_NE || P == ICmpInst::ICMP_ULT))) {
            OutTrip = K + 1;
            return OutTrip >= 2 && OutTrip <= lyra::kPfMaxChainedMemEqBytes;
          }
        }
        return false;
      };

      auto matchPairLoads = [&](Value *A, Value *B, PHINode *IdxPhi,
                                Value *&OutVarBase, uint64_t &OutVarOff,
                                unsigned &OutVarElemBytes, LoadInst *&OutVarLoad,
                                GlobalVariable *&OutGV, uint64_t &OutGVOff,
                                unsigned &OutGVElemBytes) -> bool {
        auto unwrapZExt = [](Value *V) -> LoadInst * {
          if (auto *LD = dyn_cast<LoadInst>(V))
            return LD;
          if (auto *ZI = dyn_cast<ZExtInst>(V))
            return dyn_cast<LoadInst>(ZI->getOperand(0));
          return nullptr;
        };
        LoadInst *LA = unwrapZExt(A);
        LoadInst *LB = unwrapZExt(B);
        if (!LA || !LB || LA == LB)
          return false;
        unsigned ElemA = 0, ElemB = 0;
        Value *BaseA = nullptr, *BaseB = nullptr;
        uint64_t OffA = 0, OffB = 0;
        if (!matchIndexedLoad(LA, IdxPhi, ElemA, BaseA, OffA) ||
            !matchIndexedLoad(LB, IdxPhi, ElemB, BaseB, OffB))
          return false;
        auto *GVA = dyn_cast<GlobalVariable>(BaseA);
        auto *GVB = dyn_cast<GlobalVariable>(BaseB);
        if ((GVA != nullptr) == (GVB != nullptr))
          return false;
        if (GVA) {
          if (ElemB > ElemA)
            return false;
          OutVarBase = BaseB;
          OutVarOff = OffB;
          OutVarElemBytes = ElemB;
          OutVarLoad = LB;
          OutGV = GVA;
          OutGVOff = OffA;
          OutGVElemBytes = ElemA;
        } else {
          if (ElemA > ElemB)
            return false;
          OutVarBase = BaseA;
          OutVarOff = OffA;
          OutVarElemBytes = ElemA;
          OutVarLoad = LA;
          OutGV = GVB;
          OutGVOff = OffB;
          OutGVElemBytes = ElemB;
        }
        return true;
      };

      // --- Idiom A: Single-BB constant-time accumulator loop ---
      if (NumBBs == 1 && LatchBB == HeaderBB) {
        SmallVector<PHINode *, 4> Phis;
        for (PHINode &PN : HeaderBB->phis())
          Phis.push_back(&PN);
        if (Phis.size() != 2)
          return false;

        PHINode *IdxPhi = nullptr;
        PHINode *DiffPhi = nullptr;
        uint64_t TripCount = 0;
        BasicBlock *ExitBB = nullptr;
        if (matchConstTrip(Phis[0], TripCount, ExitBB)) {
          IdxPhi = Phis[0];
          DiffPhi = Phis[1];
        } else if (matchConstTrip(Phis[1], TripCount, ExitBB)) {
          IdxPhi = Phis[1];
          DiffPhi = Phis[0];
        } else {
          return false;
        }
        if (!ExitBB || ExitBB->isEHPad() || ExitBB->isLandingPad() ||
            (HasWinEH && !WinEntryBlocks.contains(ExitBB)))
          return false;

        auto *DiffInit = dyn_cast<ConstantInt>(
            DiffPhi->getIncomingValueForBlock(PreheaderBB));
        if (!DiffInit || !DiffInit->isZero())
          return false;
        auto *DiffNext = dyn_cast<BinaryOperator>(
            DiffPhi->getIncomingValueForBlock(HeaderBB));
        if (!DiffNext || DiffNext->getParent() != HeaderBB ||
            DiffNext->getOpcode() != Instruction::Or)
          return false;
        Value *ElemDiff = nullptr;
        if (DiffNext->getOperand(0) == DiffPhi)
          ElemDiff = DiffNext->getOperand(1);
        else if (DiffNext->getOperand(1) == DiffPhi)
          ElemDiff = DiffNext->getOperand(0);
        else
          return false;
        if (auto *ZI = dyn_cast<ZExtInst>(ElemDiff))
          ElemDiff = ZI->getOperand(0);

        Value *OpA = nullptr;
        Value *OpB = nullptr;
        if (auto *BO = dyn_cast<BinaryOperator>(ElemDiff)) {
          if (BO->getParent() != HeaderBB ||
              (BO->getOpcode() != Instruction::Xor &&
               BO->getOpcode() != Instruction::Sub))
            return false;
          OpA = BO->getOperand(0);
          OpB = BO->getOperand(1);
        } else if (auto *EC = dyn_cast<ICmpInst>(ElemDiff)) {
          if (EC->getParent() != HeaderBB ||
              EC->getPredicate() != ICmpInst::ICMP_NE)
            return false;
          OpA = EC->getOperand(0);
          OpB = EC->getOperand(1);
        } else {
          return false;
        }

        Value *VarBase = nullptr;
        uint64_t VarOff = 0;
        unsigned VarElemBytes = 0, GVElemBytes = 0;
        LoadInst *VarLoad = nullptr;
        GlobalVariable *ConstGV = nullptr;
        uint64_t GVOff = 0;
        if (!matchPairLoads(OpA, OpB, IdxPhi, VarBase, VarOff, VarElemBytes,
                            VarLoad, ConstGV, GVOff, GVElemBytes))
          return false;

        uint64_t TotalBytes = TripCount * VarElemBytes;
        if (TotalBytes < lyra::kPfMinMemEqBytes ||
            TotalBytes > lyra::kPfMaxChainedMemEqBytes)
          return false;

        SmallVector<uint8_t, 64> Bytes;
        if (!extractConstArrayBytes(ConstGV, GVOff, TripCount, GVElemBytes,
                                    VarElemBytes, Bytes) ||
            !nonTrivialBytes(Bytes))
          return false;

        // Every instruction in HeaderBB except DiffNext must be internal to
        // HeaderBB, and every external user of DiffNext must be `icmp eq/ne 0`
        // (optionally via a single-entry LCSSA PHI in ExitBB).
        SmallVector<ICmpInst *, 4> ExitCmps;
        SmallVector<PHINode *, 4> LcssaPhis;
        for (Instruction &Inst : *HeaderBB) {
          for (User *U : Inst.users()) {
            auto *UI = dyn_cast<Instruction>(U);
            if (!UI)
              return false;
            if (UI->getParent() == HeaderBB)
              continue;
            if (&Inst != DiffNext)
              return false;
            auto checkCmpUser = [&](Instruction *CU) -> bool {
              auto *ECmp = dyn_cast<ICmpInst>(CU);
              if (!ECmp || hasSkipMetadata(*ECmp) ||
                  ClaimedTreeInsts.contains(ECmp) ||
                  LI.getLoopFor(ECmp->getParent()) != nullptr)
                return false;
              if (HasWinEH && !WinEntryBlocks.contains(ECmp->getParent()))
                return false;
              if (!DT.dominates(HeaderBB, ECmp->getParent()))
                return false;
              ICmpInst::Predicate P = ECmp->getPredicate();
              if (P != ICmpInst::ICMP_EQ && P != ICmpInst::ICMP_NE)
                return false;
              auto *C0 = dyn_cast<ConstantInt>(ECmp->getOperand(0));
              auto *C1 = dyn_cast<ConstantInt>(ECmp->getOperand(1));
              if ((C0 != nullptr) == (C1 != nullptr))
                return false;
              ConstantInt *ZeroC = C0 ? C0 : C1;
              if (!ZeroC->isZero())
                return false;
              ExitCmps.push_back(ECmp);
              return true;
            };
            if (auto *LP = dyn_cast<PHINode>(UI)) {
              if (LP->getParent() != ExitBB ||
                  LP->getNumIncomingValues() != 1 ||
                  LP->getIncomingBlock(0) != HeaderBB)
                return false;
              for (User *LU : LP->users()) {
                auto *LUI = dyn_cast<Instruction>(LU);
                if (!LUI || !checkCmpUser(LUI))
                  return false;
              }
              LcssaPhis.push_back(LP);
            } else if (!checkCmpUser(UI)) {
              return false;
            }
          }
        }
        if (ExitCmps.empty())
          return false;

        Out.IsEarlyExit = false;
        Out.HeaderBB = HeaderBB;
        Out.ExitBB = ExitBB;
        Out.VarBase = VarBase;
        Out.VarByteOff = VarOff;
        Out.ConstGV = ConstGV;
        Out.ExitCmps = std::move(ExitCmps);
        Out.LcssaPhis = std::move(LcssaPhis);
        Out.Bytes = std::move(Bytes);
        ClaimedChainBBs.insert(HeaderBB);
        for (ICmpInst *EC : Out.ExitCmps)
          ClaimedTreeInsts.insert(EC);
        return true;
      }

      // --- Idiom B: 2-BB early-exit constant-trip-count loop ---
      if (NumBBs == 2 && LatchBB != HeaderBB &&
          LatchBB->getUniquePredecessor() == HeaderBB &&
          LatchBB->phis().empty()) {
        SmallVector<PHINode *, 2> Phis;
        for (PHINode &PN : HeaderBB->phis())
          Phis.push_back(&PN);
        if (Phis.size() != 1)
          return false;
        PHINode *IdxPhi = Phis[0];
        uint64_t TripCount = 0;
        BasicBlock *HitBB = nullptr;
        if (!matchConstTrip(IdxPhi, TripCount, HitBB))
          return false;
        auto *HBr = dyn_cast<CondBrInst>(HeaderBB->getTerminator());
        if (!HBr)
          return false;
        auto *ElemCmp = dyn_cast<ICmpInst>(HBr->getCondition());
        if (!ElemCmp || ElemCmp->getParent() != HeaderBB)
          return false;
        BasicBlock *MissBB = nullptr;
        if (HBr->getSuccessor(0) == LatchBB &&
            ElemCmp->getPredicate() == ICmpInst::ICMP_EQ) {
          MissBB = HBr->getSuccessor(1);
        } else if (HBr->getSuccessor(1) == LatchBB &&
                   ElemCmp->getPredicate() == ICmpInst::ICMP_NE) {
          MissBB = HBr->getSuccessor(0);
        } else {
          return false;
        }
        if (!HitBB || !MissBB || HitBB == HeaderBB || HitBB == LatchBB ||
            MissBB == HeaderBB || MissBB == LatchBB || HitBB->isEHPad() ||
            MissBB->isEHPad() || HitBB->isLandingPad() ||
            MissBB->isLandingPad() ||
            isa<CatchSwitchInst>(HitBB->getTerminator()) ||
            isa<CatchSwitchInst>(MissBB->getTerminator()))
          return false;
        if (HasWinEH && (!WinEntryBlocks.contains(HitBB) ||
                         !WinEntryBlocks.contains(MissBB)))
          return false;

        Value *VarBase = nullptr;
        uint64_t VarOff = 0;
        unsigned VarElemBytes = 0, GVElemBytes = 0;
        LoadInst *VarLoad = nullptr;
        GlobalVariable *ConstGV = nullptr;
        uint64_t GVOff = 0;
        if (!matchPairLoads(ElemCmp->getOperand(0), ElemCmp->getOperand(1),
                            IdxPhi, VarBase, VarOff, VarElemBytes, VarLoad,
                            ConstGV, GVOff, GVElemBytes))
          return false;

        uint64_t TotalBytes = TripCount * VarElemBytes;
        if (TotalBytes < lyra::kPfMinMemEqBytes ||
            TotalBytes > lyra::kPfMaxChainedMemEqBytes)
          return false;

        // No value computed inside HeaderBB or LatchBB may escape the loop.
        for (BasicBlock *LBB : {HeaderBB, LatchBB}) {
          for (Instruction &Inst : *LBB) {
            for (User *U : Inst.users()) {
              auto *UI = dyn_cast<Instruction>(U);
              if (!UI ||
                  (UI->getParent() != HeaderBB && UI->getParent() != LatchBB))
                return false;
            }
          }
        }

        // Strict memory-safety proof: early-exit loops must prove Base[0..N)
        // is dereferenceable before folding into unconditional full-span read.
        if (VarOff != 0)
          return false;
        if (!proveBufferDereferenceable(HeaderBB, PreheaderBB, VarBase, VarLoad,
                                        TripCount, VarElemBytes, TotalBytes))
          return false;

        SmallVector<uint8_t, 64> Bytes;
        if (!extractConstArrayBytes(ConstGV, GVOff, TripCount, GVElemBytes,
                                    VarElemBytes, Bytes) ||
            !nonTrivialBytes(Bytes))
          return false;

        Out.IsEarlyExit = true;
        Out.HeaderBB = HeaderBB;
        Out.LatchBB = LatchBB;
        Out.MissBB = MissBB;
        Out.HitBB = HitBB;
        Out.VarBase = VarBase;
        Out.VarByteOff = 0;
        Out.ConstGV = ConstGV;
        Out.Bytes = std::move(Bytes);
        ClaimedChainBBs.insert(HeaderBB);
        ClaimedChainBBs.insert(LatchBB);
        return true;
      }

      return false;
    };

    // Helper: detect contiguous short-circuiting per-char comparison chains
    // (such as MSVC C++20 `std::char_traits<wchar_t>::compare` lowering of
    // `std::wstring == L"..."`) with a strict memory-safety proof.
    auto tryMatchShortCircuitChain =
        [&](BasicBlock *StartBB, ShortCircuitChainSite &Out) -> bool {
      if (!StartBB || ClaimedChainBBs.contains(StartBB) ||
          LI.getLoopFor(StartBB) != nullptr || !StartBB->phis().empty())
        return false;
      if (HasWinEH && !WinEntryBlocks.contains(StartBB))
        return false;

      auto extractBlockCharCmp = [&](BasicBlock *BB, bool AllowExtraPreInsts,
                                     Value *&OutBase, uint64_t &OutOff,
                                     unsigned &OutElemBytes, uint64_t &OutVal,
                                     LoadInst *&OutLoad, ICmpInst *&OutCmp,
                                     bool &OutIsEq,
                                     SmallVectorImpl<Instruction *> &OutDead)
          -> bool {
        OutLoad = nullptr;
        OutCmp = nullptr;
        for (Instruction &Inst : *BB) {
          if (isa<PHINode>(&Inst))
            return false;
          if (Inst.mayWriteToMemory() || Inst.mayThrow() ||
              isa<CallBase>(&Inst))
            return false;
        }
        // Locate the single non-volatile scalar i8/i16/i32 load + icmp eq/ne.
        ICmpInst *FoundCmp = nullptr;
        LoadInst *FoundLoad = nullptr;
        bool FoundIsEq = true;
        unsigned FoundElemBytes = 0;
        if (auto *Br = dyn_cast<CondBrInst>(BB->getTerminator())) {
          FoundCmp = dyn_cast<ICmpInst>(Br->getCondition());
        } else if (isa<UncondBrInst>(BB->getTerminator())) {
          for (Instruction &Inst : *BB) {
            if (auto *Sel = dyn_cast<SelectInst>(&Inst)) {
              if (auto *C = dyn_cast<ICmpInst>(Sel->getCondition())) {
                if (C->getParent() == BB) {
                  FoundCmp = C;
                  break;
                }
              }
            }
          }
        }
        if (!FoundCmp || FoundCmp->getParent() != BB ||
            hasSkipMetadata(*FoundCmp))
          return false;
        ICmpInst::Predicate Pred = FoundCmp->getPredicate();
        if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
          return false;
        FoundIsEq = (Pred == ICmpInst::ICMP_EQ);
        auto *C0 = dyn_cast<ConstantInt>(FoundCmp->getOperand(0));
        auto *C1 = dyn_cast<ConstantInt>(FoundCmp->getOperand(1));
        if ((C0 != nullptr) == (C1 != nullptr))
          return false;
        ConstantInt *CI = C0 ? C0 : C1;
        FoundLoad = dyn_cast<LoadInst>(C0 ? FoundCmp->getOperand(1)
                                          : FoundCmp->getOperand(0));
        if (!FoundLoad || FoundLoad->getParent() != BB ||
            FoundLoad->isVolatile() || FoundLoad->isAtomic() ||
            hasSkipMetadata(*FoundLoad))
          return false;
        auto *ITy = dyn_cast<IntegerType>(FoundLoad->getType());
        if (!ITy)
          return false;
        unsigned Bits = ITy->getBitWidth();
        if (Bits != 8 && !((Bits == 16 || Bits == 32) && DL.isLittleEndian()))
          return false;
        FoundElemBytes = Bits / 8;
        if (DL.getTypeStoreSize(ITy) != FoundElemBytes ||
            DL.getTypeAllocSize(ITy) != FoundElemBytes)
          return false;
        Value *Base = nullptr;
        uint64_t Off = 0;
        if (!extractConstPtrOffset(FoundLoad->getPointerOperand(), DL, Base,
                                   Off))
          return false;
        if (!AllowExtraPreInsts) {
          // Intermediate/last blocks must not compute unrelated live values.
          SmallPtrSet<Instruction *, 8> AllowedInsts;
          AllowedInsts.insert(FoundCmp);
          AllowedInsts.insert(FoundLoad);
          Value *PtrCur = FoundLoad->getPointerOperand();
          for (unsigned S = 0; S != 4; ++S) {
            auto *PI = dyn_cast<Instruction>(PtrCur);
            if (!PI || PI->getParent() != BB)
              break;
            if (!isa<GetElementPtrInst>(PI) && !isa<CastInst>(PI) &&
                !isa<SelectInst>(PI))
              break;
            AllowedInsts.insert(PI);
            if (isa<SelectInst>(PI))
              break;
            PtrCur = PI->getOperand(0);
          }
          Instruction *Term = BB->getTerminator();
          AllowedInsts.insert(Term);
          if (isa<UncondBrInst>(Term)) {
            for (User *CU : FoundCmp->users()) {
              if (auto *Sel = dyn_cast<SelectInst>(CU)) {
                if (Sel->getParent() == BB && Sel->getCondition() == FoundCmp)
                  AllowedInsts.insert(Sel);
              }
            }
          }
          for (Instruction &Inst : *BB) {
            if (!AllowedInsts.contains(&Inst))
              return false;
          }
        }
        OutBase = Base;
        OutOff = Off;
        OutElemBytes = FoundElemBytes;
        OutVal = CI->getZExtValue();
        OutLoad = FoundLoad;
        OutCmp = FoundCmp;
        OutIsEq = FoundIsEq;
        OutDead.push_back(FoundCmp);
        OutDead.push_back(FoundLoad);
        Value *PtrCur = FoundLoad->getPointerOperand();
        for (unsigned S = 0; S != 4; ++S) {
          auto *PI = dyn_cast<Instruction>(PtrCur);
          if (!PI || PI->getParent() != BB)
            break;
          if (!isa<GetElementPtrInst>(PI) && !isa<CastInst>(PI) &&
              !isa<SelectInst>(PI))
            break;
          OutDead.push_back(PI);
          if (isa<SelectInst>(PI))
            break;
          PtrCur = PI->getOperand(0);
        }
        return true;
      };

      Value *Base0 = nullptr;
      uint64_t Off0 = 0;
      unsigned ElemBytes = 0;
      uint64_t Val0 = 0;
      LoadInst *Load0 = nullptr;
      ICmpInst *Cmp0 = nullptr;
      bool IsEq0 = true;
      SmallVector<Instruction *, 8> Dead0;
      if (!extractBlockCharCmp(StartBB, /*AllowExtraPreInsts=*/true, Base0,
                               Off0, ElemBytes, Val0, Load0, Cmp0, IsEq0,
                               Dead0) ||
          Off0 != 0)
        return false;
      auto *Br0 = dyn_cast<CondBrInst>(StartBB->getTerminator());
      if (!Br0 || Br0->getCondition() != Cmp0)
        return false;
      BasicBlock *NextBB = IsEq0 ? Br0->getSuccessor(0) : Br0->getSuccessor(1);
      BasicBlock *FailBB = IsEq0 ? Br0->getSuccessor(1) : Br0->getSuccessor(0);
      if (!NextBB || !FailBB || NextBB == FailBB || NextBB == StartBB ||
          FailBB == StartBB)
        return false;

      SmallVector<uint8_t, 64> Bytes;
      auto appendElem = [&](uint64_t V) {
        for (unsigned B = 0; B != ElemBytes; ++B)
          Bytes.push_back(static_cast<uint8_t>((V >> (8 * B)) & 0xff));
      };
      appendElem(Val0);

      SmallVector<BasicBlock *, 24> ChainBBs;
      ChainBBs.push_back(StartBB);
      SmallPtrSet<BasicBlock *, 24> InChain;
      InChain.insert(StartBB);

      BasicBlock *CurBB = NextBB;
      BasicBlock *LastBB = nullptr;
      ICmpInst *LastCmp = nullptr;
      bool LastIsEq = true;
      SmallVector<Instruction *, 16> LastDead;
      uint64_t ExpectedIdx = 1;

      while (CurBB && !InChain.contains(CurBB) &&
             !ClaimedChainBBs.contains(CurBB) &&
             LI.getLoopFor(CurBB) == nullptr && CurBB->phis().empty() &&
             CurBB->getSinglePredecessor() == ChainBBs.back() &&
             (!HasWinEH || WinEntryBlocks.contains(CurBB)) &&
             Bytes.size() + ElemBytes <= lyra::kPfMaxChainedMemEqBytes) {
        Value *CurBase = nullptr;
        uint64_t CurOff = 0;
        unsigned CurEB = 0;
        uint64_t CurVal = 0;
        LoadInst *CurLoad = nullptr;
        ICmpInst *CurCmp = nullptr;
        bool CurIsEq = true;
        SmallVector<Instruction *, 8> CurDead;
        if (!extractBlockCharCmp(CurBB, /*AllowExtraPreInsts=*/false, CurBase,
                                 CurOff, CurEB, CurVal, CurLoad, CurCmp,
                                 CurIsEq, CurDead))
          break;
        if (CurEB != ElemBytes || !sameBasePtr(CurBase, Base0) ||
            CurOff != ExpectedIdx * ElemBytes)
          break;

        if (auto *Br = dyn_cast<CondBrInst>(CurBB->getTerminator())) {
          if (Br->getCondition() != CurCmp)
            break;
          BasicBlock *CurNext =
              CurIsEq ? Br->getSuccessor(0) : Br->getSuccessor(1);
          BasicBlock *CurFail =
              CurIsEq ? Br->getSuccessor(1) : Br->getSuccessor(0);
          if (CurFail != FailBB || !CurNext || CurNext == FailBB)
            break;
          appendElem(CurVal);
          ChainBBs.push_back(CurBB);
          InChain.insert(CurBB);
          LastBB = CurBB;
          LastCmp = CurCmp;
          LastIsEq = CurIsEq;
          LastDead = std::move(CurDead);
          ++ExpectedIdx;
          CurBB = CurNext;
          continue;
        }
        if (auto *UB = dyn_cast<UncondBrInst>(CurBB->getTerminator())) {
          if (UB->getSuccessor() != FailBB)
            break;
          appendElem(CurVal);
          ChainBBs.push_back(CurBB);
          InChain.insert(CurBB);
          LastBB = CurBB;
          LastCmp = CurCmp;
          LastIsEq = CurIsEq;
          LastDead = std::move(CurDead);
          ++ExpectedIdx;
          break;
        }
        break;
      }

      if (ChainBBs.size() < 2 || !LastBB || !LastCmp ||
          !nonTrivialBytes(Bytes))
        return false;

      // Ensure no intermediate block defines a value used outside the chain,
      // and StartBB's dead load/cmp aren't used outside StartBB.
      for (size_t I = 1; I + 1 < ChainBBs.size(); ++I) {
        for (Instruction &Inst : *ChainBBs[I]) {
          for (User *U : Inst.users()) {
            auto *UI = dyn_cast<Instruction>(U);
            if (!UI || !InChain.contains(UI->getParent()))
              return false;
          }
        }
      }
      for (Instruction *DI : Dead0) {
        for (User *U : DI->users()) {
          auto *UI = dyn_cast<Instruction>(U);
          if (!UI || UI->getParent() != StartBB)
            return false;
        }
      }

      // Strict memory-safety proof: Base0[0..Bytes.size()) must be provably
      // dereferenceable before StartBB enters.
      if (!proveBufferDereferenceable(StartBB, StartBB->getSinglePredecessor(),
                                      Base0, Load0, ExpectedIdx, ElemBytes,
                                      Bytes.size()))
        return false;

      Out.StartBB = StartBB;
      Out.LastBB = LastBB;
      Out.FailBB = FailBB;
      for (size_t I = 1; I + 1 < ChainBBs.size(); ++I)
        Out.IntermBBs.push_back(ChainBBs[I]);
      Out.BasePtr = Base0;
      Out.FirstLoad = Load0;
      Out.LastCmp = LastCmp;
      Out.LastCmpIsEq = LastIsEq;
      Out.Bytes = std::move(Bytes);
      Out.StartDeadInsts = std::move(Dead0);
      Out.LastDeadInsts = std::move(LastDead);
      for (BasicBlock *CBB : ChainBBs)
        ClaimedChainBBs.insert(CBB);
      return true;
    };

    for (Loop *L : LI) {
      if (PlannedFuncSites >= kMaxSitesPerFunc ||
          ModuleSites + PlannedFuncSites >= kMaxMemEqSitesPerModule)
        break;
      MemEqLoopSite LS;
      if (tryMatchConstMemEqLoop(L, LS)) {
        LoopSites.push_back(std::move(LS));
        ++PlannedFuncSites;
      }
    }

    for (BasicBlock &BB : F) {
      if (PlannedFuncSites >= kMaxSitesPerFunc ||
          ModuleSites + PlannedFuncSites >= kMaxMemEqSitesPerModule)
        break;
      if (LI.getLoopFor(&BB) != nullptr || ClaimedChainBBs.contains(&BB))
        continue;
      if (HasWinEH && !WinEntryBlocks.contains(&BB))
        continue;
      ShortCircuitChainSite SCC;
      if (tryMatchShortCircuitChain(&BB, SCC)) {
        ShortCircuitSites.push_back(std::move(SCC));
        ++PlannedFuncSites;
      }
    }

    for (BasicBlock &BB : F) {
      if (LI.getLoopFor(&BB) != nullptr || ClaimedChainBBs.contains(&BB))
        continue;
      if (HasWinEH && !WinEntryBlocks.contains(&BB))
        continue;
      for (Instruction &I : BB) {
        if (PlannedFuncSites >= kMaxSitesPerFunc ||
            ModuleSites + PlannedFuncSites >= kMaxMemEqSitesPerModule)
          break;
        if (ClaimedTreeInsts.contains(&I))
          continue;
        if (auto *Cmp = dyn_cast<ICmpInst>(&I)) {
          bool MatchedOrTree = false;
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
                      for (Instruction *TI : OS.TreeInsts)
                        ClaimedTreeInsts.insert(TI);
                      ClaimedTreeInsts.insert(Cmp);
                      MultiWordOrSites.push_back(std::move(OS));
                      ++PlannedFuncSites;
                      MatchedOrTree = true;
                    }
                  }
                }
              }
            }
          }
          if (!MatchedOrTree) {
            ConstByteTreeSite BTS;
            if (matchConstByteTree(Cmp, DL, BTS)) {
              bool Overlap = false;
              for (Instruction *TI : BTS.TreeInsts) {
                if (ClaimedTreeInsts.contains(TI)) {
                  Overlap = true;
                  break;
                }
              }
              if (!Overlap) {
                for (Instruction *TI : BTS.TreeInsts)
                  ClaimedTreeInsts.insert(TI);
                ConstByteTreeSites.push_back(std::move(BTS));
                ++PlannedFuncSites;
              }
            }
          }
          continue;
        }
        if (auto *BO = dyn_cast<BinaryOperator>(&I)) {
          if (BO->getType()->isIntegerTy(1) &&
              (BO->getOpcode() == Instruction::And ||
               BO->getOpcode() == Instruction::Or)) {
            ConstByteTreeSite BTS;
            if (matchConstByteTree(BO, DL, BTS)) {
              bool Overlap = false;
              for (Instruction *TI : BTS.TreeInsts) {
                if (ClaimedTreeInsts.contains(TI)) {
                  Overlap = true;
                  break;
                }
              }
              if (!Overlap) {
                for (Instruction *TI : BTS.TreeInsts)
                  ClaimedTreeInsts.insert(TI);
                ConstByteTreeSites.push_back(std::move(BTS));
                ++PlannedFuncSites;
              }
            }
          }
          continue;
        }
        auto *CI = dyn_cast<CallInst>(&I);
        if (!CI || CI->isMustTailCall() || CI->hasOperandBundles() ||
            hasSkipMetadata(*CI))
          continue;
        if (CI->use_empty())
          continue;
        Function *Callee = CI->getCalledFunction();
        if (!Callee)
          continue;

        if (!Callee->isDeclaration()) {
          uint64_t FixedLen = 0;
          bool Inverted = false;
          if (CI->arg_size() == 2 &&
              matchLocalByteEqHelper(*Callee, DL, FixedLen, Inverted)) {
            Value *A0 = CI->getArgOperand(0);
            Value *A1 = CI->getArgOperand(1);
            SmallVector<uint8_t, 56> B0, B1;
            GlobalVariable *GV0 = nullptr;
            GlobalVariable *GV1 = nullptr;
            bool IsC0 = extractConstantBytes(A0, DL, FixedLen, B0, GV0);
            bool IsC1 = extractConstantBytes(A1, DL, FixedLen, B1, GV1);
            if (IsC0 != IsC1) {
              MemEqSite Site;
              Site.Call = CI;
              Site.VarBuf = IsC0 ? A1 : A0;
              Site.ConstArg = IsC0 ? A0 : A1;
              Site.Len = FixedLen;
              Site.ConstGV = IsC0 ? GV0 : GV1;
              Site.Bytes = IsC0 ? std::move(B0) : std::move(B1);
              Site.DirectBoolCall = true;
              Site.InvertResult = Inverted;
              if (nonTrivialBytes(Site.Bytes)) {
                Sites.push_back(std::move(Site));
                ++PlannedFuncSites;
              }
            }
          }
          continue;
        }

        StringRef CName = Callee->getName();
        const bool IsRawMemCmp = (CName == "memcmp" || CName == "bcmp");
        const bool IsStrCmp = (CName == "strcmp");
        const bool IsStrNCmp = (CName == "strncmp");
        const bool IsWcsCmp = (CName == "wcscmp");
        const bool IsWMemCmp = (CName == "wmemcmp");
        if (!IsRawMemCmp && !IsStrCmp && !IsStrNCmp && !IsWcsCmp && !IsWMemCmp)
          continue;
        if (!CI->getType()->isIntegerTy())
          continue;
        const unsigned ExpectedArgs = (IsStrCmp || IsWcsCmp) ? 2u : 3u;
        if (CI->arg_size() != ExpectedArgs)
          continue;
        Value *A0 = CI->getArgOperand(0);
        Value *A1 = CI->getArgOperand(1);
        if (!A0->getType()->isPointerTy() || !A1->getType()->isPointerTy())
          continue;

        SmallVector<ICmpInst *, 4> CmpUsers;
        SmallVector<Instruction *, 4> WrapperUsers;
        bool AllEqZero = true;
        std::function<bool(Instruction *, unsigned)> collectMemCmpUsers =
            [&](Instruction *Val, unsigned Depth) -> bool {
          if (Depth > 3 || Val->use_empty())
            return false;
          for (User *U : Val->users()) {
            if (auto *Cmp = dyn_cast<ICmpInst>(U)) {
              if (hasSkipMetadata(*Cmp))
                return false;
              ICmpInst::Predicate Pred = Cmp->getPredicate();
              if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
                return false;
              Value *Other = Cmp->getOperand(0) == Val ? Cmp->getOperand(1)
                                                       : Cmp->getOperand(0);
              auto *Zero = dyn_cast<ConstantInt>(Other);
              if (!Zero || !Zero->isZero())
                return false;
              CmpUsers.push_back(Cmp);
              continue;
            }
            if (auto *Wrap = dyn_cast<Instruction>(U)) {
              if (!hasSkipMetadata(*Wrap) &&
                  (isa<FreezeInst>(Wrap) || isa<ZExtInst>(Wrap) ||
                   isa<SExtInst>(Wrap))) {
                WrapperUsers.push_back(Wrap);
                if (!collectMemCmpUsers(Wrap, Depth + 1))
                  return false;
                continue;
              }
            }
            return false;
          }
          return true;
        };
        AllEqZero = collectMemCmpUsers(CI, 0);
        if (!AllEqZero || CmpUsers.empty())
          continue;

        MemEqSite Site;
        Site.Call = CI;
        if (IsRawMemCmp) {
          auto *LenCI = dyn_cast<ConstantInt>(CI->getArgOperand(2));
          if (!LenCI)
            continue;
          uint64_t Len = LenCI->getZExtValue();
          if (Len < lyra::kPfMinMemEqBytes ||
              Len > lyra::kPfMaxChainedMemEqBytes)
            continue;
          SmallVector<uint8_t, 64> B0, B1;
          GlobalVariable *GV0 = nullptr;
          GlobalVariable *GV1 = nullptr;
          bool IsC0 = extractConstantBytes(A0, DL, Len, B0, GV0);
          bool IsC1 = extractConstantBytes(A1, DL, Len, B1, GV1);
          if (IsC0 == IsC1)
            continue;
          Site.VarBuf = IsC0 ? A1 : A0;
          Site.ConstArg = IsC0 ? A0 : A1;
          Site.Len = Len;
          Site.ConstGV = IsC0 ? GV0 : GV1;
          Site.Bytes = IsC0 ? std::move(B0) : std::move(B1);
        } else if (IsWMemCmp) {
          if (!DL.isLittleEndian())
            continue;
          auto *LenCI = dyn_cast<ConstantInt>(CI->getArgOperand(2));
          if (!LenCI)
            continue;
          uint64_t ElemN = LenCI->getZExtValue();
          if (ElemN == 0 ||
              ElemN > lyra::kPfMaxChainedMemEqBytes / WcharBytes)
            continue;
          uint64_t ByteLen = ElemN * WcharBytes;
          if (ByteLen < lyra::kPfMinMemEqBytes ||
              ByteLen > lyra::kPfMaxChainedMemEqBytes)
            continue;
          auto checkWArrayGV = [&](GlobalVariable *GV) -> bool {
            if (!GV)
              return false;
            auto *ArrTy = dyn_cast<ArrayType>(GV->getValueType());
            auto *EITy =
                ArrTy ? dyn_cast<IntegerType>(ArrTy->getElementType()) : nullptr;
            return EITy && EITy->getBitWidth() == WcharBytes * 8 &&
                   DL.getTypeAllocSize(EITy) == WcharBytes &&
                   DL.getTypeStoreSize(EITy) == WcharBytes;
          };
          SmallVector<uint8_t, 64> B0, B1;
          GlobalVariable *GV0 = nullptr;
          GlobalVariable *GV1 = nullptr;
          bool IsC0 = extractConstantBytes(A0, DL, ByteLen, B0, GV0) &&
                      checkWArrayGV(GV0);
          bool IsC1 = extractConstantBytes(A1, DL, ByteLen, B1, GV1) &&
                      checkWArrayGV(GV1);
          if (IsC0 == IsC1)
            continue;
          Site.VarBuf = IsC0 ? A1 : A0;
          Site.ConstArg = IsC0 ? A0 : A1;
          Site.Len = ByteLen;
          Site.ConstGV = IsC0 ? GV0 : GV1;
          Site.Bytes = IsC0 ? std::move(B0) : std::move(B1);
        } else {
          // Bounded-scan NUL-safe string / wide-string equality (`strcmp`,
          // `strncmp`, `wcscmp`).
          unsigned ElemB = IsWcsCmp ? WcharBytes : 1u;
          uint64_t MaxElems = lyra::kPfMaxChainedMemEqBytes / ElemB;
          bool RequireNullTerm = (IsStrCmp || IsWcsCmp);
          if (IsStrNCmp) {
            auto *LenCI = dyn_cast<ConstantInt>(CI->getArgOperand(2));
            if (!LenCI)
              continue;
            uint64_t N = LenCI->getZExtValue();
            if (N < lyra::kPfMinMemEqBytes ||
                N > lyra::kPfMaxChainedMemEqBytes)
              continue;
            MaxElems = N;
          }
          SmallVector<uint8_t, 64> B0, B1;
          uint64_t EL0 = 0, EL1 = 0;
          bool HN0 = false, HN1 = false;
          GlobalVariable *GV0 = nullptr;
          GlobalVariable *GV1 = nullptr;
          bool IsC0 = extractConstantStringBytes(
              A0, DL, ElemB, MaxElems, RequireNullTerm,
              /*RequireMatchingArrayElem=*/IsWcsCmp, B0, EL0, HN0, GV0);
          bool IsC1 = extractConstantStringBytes(
              A1, DL, ElemB, MaxElems, RequireNullTerm,
              /*RequireMatchingArrayElem=*/IsWcsCmp, B1, EL1, HN1, GV1);
          if (IsC0 == IsC1)
            continue;
          uint64_t ElemLen = IsC0 ? EL0 : EL1;
          bool HitNull = IsC0 ? HN0 : HN1;
          // For `strncmp(var, const, N)`: if const had no NUL in [0, N), require
          // `ElemLen == N` (prefix check); if const had a NUL at L < N, require
          // exact NUL terminator at `var[L]`.
          if (IsStrNCmp && !HitNull && ElemLen != MaxElems)
            continue;
          Site.VarBuf = IsC0 ? A1 : A0;
          Site.ConstArg = IsC0 ? A0 : A1;
          Site.Len = ElemLen * ElemB;
          Site.ConstGV = IsC0 ? GV0 : GV1;
          Site.Bytes = IsC0 ? std::move(B0) : std::move(B1);
          Site.BoundedStrScan = true;
          Site.ScanElemBytes = ElemB;
          Site.ScanElemLen = ElemLen;
          Site.ScanRequireEndNull = RequireNullTerm || HitNull;
        }
        if (!nonTrivialBytes(Site.Bytes))
          continue;
        Site.Users = std::move(CmpUsers);
        Site.DeadWrappers = std::move(WrapperUsers);
        Sites.push_back(std::move(Site));
        ++PlannedFuncSites;
      }
      if (PlannedFuncSites >= kMaxSitesPerFunc ||
          ModuleSites + PlannedFuncSites >= kMaxMemEqSitesPerModule)
        break;
    }

    if (Sites.empty() && MultiWordOrSites.empty() &&
        ConstByteTreeSites.empty() && ShortCircuitSites.empty() &&
        LoopSites.empty())
      continue;

    bool CreatedNew = false;
    Function *MemEqFn = lyra::getOrCreatePointFunctionMemEqHelper(M, Seed, CreatedNew);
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
    unsigned FuncDarkSites = 0;

    // 0) Rewrite bounded constant-trip-count comparison loops (constant-time
    // XOR/OR accumulators and proven early-exit loops) into RSA-512 memeq_pf.
    for (const MemEqLoopSite &LS : LoopSites) {
      auto eraseBlockInsts = [](BasicBlock *BB,
                                const SmallPtrSetImpl<Instruction *> &Keep) {
        SmallVector<Instruction *, 16> Dead;
        for (Instruction &Inst : *BB) {
          if (!Keep.contains(&Inst))
            Dead.push_back(&Inst);
        }
        for (Instruction *DI : Dead) {
          if (!DI->getType()->isVoidTy() && !DI->use_empty())
            DI->replaceAllUsesWith(PoisonValue::get(DI->getType()));
        }
        for (auto It = Dead.rbegin(); It != Dead.rend(); ++It)
          (*It)->eraseFromParent();
      };

      if (!LS.IsEarlyExit) {
        bool WantDark = false;
        if (FuncDarkSites < 4) {
          for (ICmpInst *EC : LS.ExitCmps) {
            if (hasNonVmDarkConsumers(EC,
                                      EC->getPredicate() == ICmpInst::ICMP_EQ,
                                      HasWinEH, WinEntryBlocks)) {
              WantDark = true;
              break;
            }
          }
        }
        Instruction *OldTerm = LS.HeaderBB->getTerminator();
        SmallPtrSet<Instruction *, 16> Keep;
        Instruction *InsertAnchor = OldTerm;
        Instruction *BeforePrev = InsertAnchor->getPrevNode();
        IRBuilder<> B(InsertAnchor);
        Value *BasePtr = LS.VarBase;
        if (LS.VarByteOff != 0) {
          auto *G = cast<Instruction>(B.CreateGEP(
              Type::getInt8Ty(C), LS.VarBase,
              ConstantInt::get(I64, LS.VarByteOff), "pf.lp.base"));
          G->setMetadata("lyra.constant_blind_icmp", MarkerNode);
          BasePtr = G;
        }
        Value *MidDigest = nullptr;
        uint64_t ExpectMid = 0;
        Value *Eq = emitChainedMemEq(
            M, MemEqFn, B, BasePtr, LS.Bytes, Seed,
            (F.getName() + ".lyra.pf.memlp." + std::to_string(ModuleSites))
                .str(),
            MarkerNode, WantDark ? &MidDigest : nullptr,
            WantDark ? &ExpectMid : nullptr);
        for (Instruction *Cur = InsertAnchor->getPrevNode();
             Cur && Cur != BeforePrev; Cur = Cur->getPrevNode())
          Keep.insert(Cur);

        UncondBrInst *NewBr = UncondBrInst::Create(LS.ExitBB, LS.HeaderBB);
        Keep.insert(NewBr);
        OldTerm->eraseFromParent();

        bool SiteCoupled = false;
        for (ICmpInst *EC : LS.ExitCmps) {
          bool MatchIsTrue = EC->getPredicate() == ICmpInst::ICMP_EQ;
          if (WantDark && MidDigest &&
              attachNonVmDarkConsumerCoupling(EC, MidDigest, ExpectMid,
                                              MatchIsTrue, Seed, ModuleSites,
                                              HasWinEH, WinEntryBlocks,
                                              MarkerNode)) {
            SiteCoupled = true;
          }
          Value *Rep = Eq;
          if (!MatchIsTrue) {
            IRBuilder<> NB(EC);
            auto *Ne = cast<Instruction>(
                NB.CreateXor(Eq, NB.getInt1(true), "pf.lp.ne"));
            Ne->setMetadata("lyra.constant_blind_icmp", MarkerNode);
            Rep = Ne;
          }
          EC->replaceAllUsesWith(Rep);
          EC->eraseFromParent();
        }
        if (SiteCoupled)
          ++FuncDarkSites;
        for (PHINode *LP : LS.LcssaPhis) {
          if (LP->use_empty())
            LP->eraseFromParent();
        }
        eraseBlockInsts(LS.HeaderBB, Keep);
      } else {
        // Idiom B: 2-BB early-exit loop (`HeaderBB -> LatchBB -> HitBB`).
        bool WantDark = false;
        if (FuncDarkSites < 4) {
          if (LS.HitBB->getUniquePredecessor() == LS.LatchBB) {
            if (hasBindableConstInBlock(*LS.HitBB) ||
                isa<ReturnInst>(LS.HitBB->getTerminator()))
              WantDark = true;
          } else {
            for (PHINode &PN : LS.HitBB->phis()) {
              auto *ITy = dyn_cast<IntegerType>(PN.getType());
              if (!ITy || ITy->getBitWidth() < 8 || ITy->getBitWidth() > 64)
                continue;
              for (unsigned K = 0; K != PN.getNumIncomingValues(); ++K) {
                if (PN.getIncomingBlock(K) == LS.LatchBB)
                  WantDark = true;
              }
            }
          }
        }
        Instruction *OldHTerm = LS.HeaderBB->getTerminator();
        SmallPtrSet<Instruction *, 16> KeepHeader;
        Instruction *BeforePrev = OldHTerm->getPrevNode();
        IRBuilder<> B(OldHTerm);
        Value *MidDigest = nullptr;
        uint64_t ExpectMid = 0;
        Value *Eq = emitChainedMemEq(
            M, MemEqFn, B, LS.VarBase, LS.Bytes, Seed,
            (F.getName() + ".lyra.pf.memlp." + std::to_string(ModuleSites))
                .str(),
            MarkerNode, WantDark ? &MidDigest : nullptr,
            WantDark ? &ExpectMid : nullptr);
        for (Instruction *Cur = OldHTerm->getPrevNode();
             Cur && Cur != BeforePrev; Cur = Cur->getPrevNode())
          KeepHeader.insert(Cur);

        // Collapse LatchBB backedge -> unconditional branch to HitBB.
        Instruction *OldLTerm = LS.LatchBB->getTerminator();
        UncondBrInst *NewLBr = UncondBrInst::Create(LS.HitBB, LS.LatchBB);
        SmallPtrSet<Instruction *, 4> KeepLatch;
        KeepLatch.insert(NewLBr);
        OldLTerm->eraseFromParent();
        eraseBlockInsts(LS.LatchBB, KeepLatch);

        // Replace HeaderBB terminator with `br i1 %Eq, label %LatchBB, label %MissBB`.
        CondBrInst *NewHBr =
            CondBrInst::Create(Eq, LS.LatchBB, LS.MissBB, LS.HeaderBB);
        KeepHeader.insert(NewHBr);
        OldHTerm->eraseFromParent();
        eraseBlockInsts(LS.HeaderBB, KeepHeader);

        if (WantDark && MidDigest &&
            attachNonVmDarkConsumerCoupling(Eq, MidDigest, ExpectMid, true,
                                            Seed, ModuleSites, HasWinEH,
                                            WinEntryBlocks, MarkerNode)) {
          ++FuncDarkSites;
        }
      }

      if (LS.ConstGV && LS.ConstGV->hasLocalLinkage())
        CandidateDeadGlobals.insert(LS.ConstGV);
      ++ModuleSites;
      ++FuncSites;
    }

    // 1) Rewrite multi-BB short-circuit char-compare chains before any block
    // splitting from bounded string scans.
    for (const ShortCircuitChainSite &SCC : ShortCircuitSites) {
      IRBuilder<> B(SCC.FirstLoad);
      bool WantDark = FuncDarkSites < 4 &&
                      hasNonVmDarkConsumers(SCC.LastCmp, SCC.LastCmpIsEq,
                                            HasWinEH, WinEntryBlocks);
      Value *MidDigest = nullptr;
      uint64_t ExpectMid = 0;
      Value *Eq = emitChainedMemEq(
          M, MemEqFn, B, SCC.BasePtr, SCC.Bytes, Seed,
          (F.getName() + ".lyra.pf.memsc." + std::to_string(ModuleSites)).str(),
          MarkerNode, WantDark ? &MidDigest : nullptr,
          WantDark ? &ExpectMid : nullptr);
      if (WantDark && MidDigest &&
          attachNonVmDarkConsumerCoupling(SCC.LastCmp, MidDigest, ExpectMid,
                                          SCC.LastCmpIsEq, Seed, ModuleSites,
                                          HasWinEH, WinEntryBlocks,
                                          MarkerNode)) {
        ++FuncDarkSites;
      }
      Value *Rep = Eq;
      if (!SCC.LastCmpIsEq) {
        auto *Ne = cast<Instruction>(
            B.CreateXor(Eq, B.getInt1(true), "pf.sc.ne"));
        Ne->setMetadata("lyra.constant_blind_icmp", MarkerNode);
        Rep = Ne;
      }
      SCC.LastCmp->replaceAllUsesWith(Rep);

      // Redirect StartBB directly to LastBB and prune FailBB incoming PHI edges
      // for StartBB and intermediate blocks.
      SCC.FailBB->removePredecessor(SCC.StartBB, /*KeepOneInputPHIs=*/true);
      for (BasicBlock *IBB : SCC.IntermBBs)
        SCC.FailBB->removePredecessor(IBB, /*KeepOneInputPHIs=*/true);

      Instruction *OldStartTerm = SCC.StartBB->getTerminator();
      IRBuilder<> TB(OldStartTerm);
      TB.CreateBr(SCC.LastBB);
      OldStartTerm->eraseFromParent();

      for (BasicBlock *IBB : SCC.IntermBBs)
        IBB->dropAllReferences();
      for (BasicBlock *IBB : SCC.IntermBBs)
        IBB->eraseFromParent();
      eraseDeadTree(SCC.LastDeadInsts);
      eraseDeadTree(SCC.StartDeadInsts);
      ++ModuleSites;
      ++FuncSites;
    }

    // 2) Rewrite OrTrees and single-BB ConstByteTrees before bounded string
    // scans split basic blocks.
    for (const OrTreeSite &OS : MultiWordOrSites) {
      rewriteMultiWordOrTree(
          M, MemEqFn, WordsAlloca, OS, Seed,
          (F.getName() + ".lyra.pf.memmw." + std::to_string(ModuleSites)).str(),
          MarkerNode, ModuleSites, HasWinEH, WinEntryBlocks, FuncDarkSites);
      ++ModuleSites;
      ++FuncSites;
    }
    for (const ConstByteTreeSite &BTS : ConstByteTreeSites) {
      IRBuilder<> B(BTS.Root);
      bool MatchIsTrue = !BTS.Inverted;
      bool WantDark = FuncDarkSites < 4 &&
                      hasNonVmDarkConsumers(BTS.Root, MatchIsTrue, HasWinEH,
                                            WinEntryBlocks);
      Value *MidDigest = nullptr;
      uint64_t ExpectMid = 0;
      Value *Eq = emitChainedMemEq(
          M, MemEqFn, B, BTS.BasePtr, BTS.Bytes, Seed,
          (F.getName() + ".lyra.pf.membt." + std::to_string(ModuleSites)).str(),
          MarkerNode, WantDark ? &MidDigest : nullptr,
          WantDark ? &ExpectMid : nullptr);
      if (WantDark && MidDigest &&
          attachNonVmDarkConsumerCoupling(BTS.Root, MidDigest, ExpectMid,
                                          MatchIsTrue, Seed, ModuleSites,
                                          HasWinEH, WinEntryBlocks,
                                          MarkerNode)) {
        ++FuncDarkSites;
      }

      Value *Rep = Eq;
      if (BTS.Inverted) {
        auto *Ne = cast<Instruction>(
            B.CreateXor(Eq, B.getInt1(true), "pf.bt.ne"));
        Ne->setMetadata("lyra.constant_blind_icmp", MarkerNode);
        Rep = Ne;
      }
      BTS.Root->replaceAllUsesWith(Rep);
      eraseDeadTree(BTS.TreeInsts);
      ++ModuleSites;
      ++FuncSites;
    }

    // 3) Rewrite direct call sites (`memcmp`, `bcmp`, `wmemcmp`, local helpers,
    // and OOB-safe bounded-scan `strcmp`, `strncmp`, `wcscmp`).
    for (const MemEqSite &S : Sites) {
      bool WantDark = false;
      if (FuncDarkSites < 4) {
        if (S.DirectBoolCall) {
          WantDark = hasNonVmDarkConsumers(S.Call, !S.InvertResult, HasWinEH,
                                           WinEntryBlocks);
        } else {
          for (ICmpInst *Cmp : S.Users) {
            if (hasNonVmDarkConsumers(Cmp,
                                      Cmp->getPredicate() == ICmpInst::ICMP_EQ,
                                      HasWinEH, WinEntryBlocks)) {
              WantDark = true;
              break;
            }
          }
        }
      }
      Value *MidDigest = nullptr;
      uint64_t ExpectMid = 0;
      Value *Eq = nullptr;

      if (!S.BoundedStrScan) {
        IRBuilder<> B(S.Call);
        Eq = emitChainedMemEq(
            M, MemEqFn, B, S.VarBuf, S.Bytes, Seed,
            (F.getName() + ".lyra.pf.mem." + std::to_string(ModuleSites)).str(),
            MarkerNode, WantDark ? &MidDigest : nullptr,
            WantDark ? &ExpectMid : nullptr);
      } else {
        // OOB-safe bounded NUL scan before RSA-512 `@__lyra_pf_memeq`:
        // reads at most `min(strlen(var) + 1, ScanElemLen + (RequireEndNull?1:0))`
        // elements so short buffers at page boundaries never fault.
        BasicBlock *OrigBB = S.Call->getParent();
        BasicBlock *MergeBB =
            OrigBB->splitBasicBlock(S.Call, "pf.str.merge");
        BasicBlock *ScanBB =
            BasicBlock::Create(C, "pf.str.scan", &F, MergeBB);
        BasicBlock *TermCheckBB =
            S.ScanRequireEndNull
                ? BasicBlock::Create(C, "pf.str.end", &F, MergeBB)
                : nullptr;
        BasicBlock *PfBB =
            BasicBlock::Create(C, "pf.str.pf", &F, MergeBB);
        if (HasWinEH && WinEntryBlocks.contains(OrigBB)) {
          WinEntryBlocks.insert(MergeBB);
          WinEntryBlocks.insert(ScanBB);
          if (TermCheckBB)
            WinEntryBlocks.insert(TermCheckBB);
          WinEntryBlocks.insert(PfBB);
        }

        // Redirect OrigBB -> ScanBB.
        OrigBB->getTerminator()->setSuccessor(0, ScanBB);

        IntegerType *ElemTy = IntegerType::get(C, S.ScanElemBytes * 8);
        Value *ZeroElem = ConstantInt::get(ElemTy, 0);
        auto markInst = [&](Value *V) {
          if (auto *Inst = dyn_cast<Instruction>(V))
            Inst->setMetadata("lyra.constant_blind_icmp", MarkerNode);
        };

        // ScanBB: loop idx = 0..ScanElemLen-1 checking VarBuf[idx] != 0.
        IRBuilder<> SB(ScanBB);
        PHINode *IdxPhi = SB.CreatePHI(I64, 2, "pf.str.i");
        IdxPhi->addIncoming(ConstantInt::get(I64, 0), OrigBB);
        markInst(IdxPhi);
        Value *ElemPtr = SB.CreateGEP(ElemTy, S.VarBuf, IdxPhi, "pf.str.p");
        markInst(ElemPtr);
        LoadInst *Ch = SB.CreateLoad(ElemTy, ElemPtr, "pf.str.ch");
        Ch->setAlignment(Align(1));
        markInst(Ch);
        Value *IsZero = SB.CreateICmpEQ(Ch, ZeroElem, "pf.str.z");
        markInst(IsZero);
        BasicBlock *StepBB =
            BasicBlock::Create(C, "pf.str.step", &F,
                               TermCheckBB ? TermCheckBB : PfBB);
        if (HasWinEH && WinEntryBlocks.contains(OrigBB))
          WinEntryBlocks.insert(StepBB);
        SB.CreateCondBr(IsZero, MergeBB, StepBB);

        IRBuilder<> StB(StepBB);
        Value *NextIdx =
            StB.CreateAdd(IdxPhi, ConstantInt::get(I64, 1), "pf.str.in");
        markInst(NextIdx);
        IdxPhi->addIncoming(NextIdx, StepBB);
        Value *ScanDone = StB.CreateICmpEQ(
            NextIdx, ConstantInt::get(I64, S.ScanElemLen), "pf.str.done");
        markInst(ScanDone);
        StB.CreateCondBr(ScanDone, TermCheckBB ? TermCheckBB : PfBB, ScanBB);

        if (TermCheckBB) {
          IRBuilder<> EB(TermCheckBB);
          Value *EndPtr = EB.CreateGEP(
              ElemTy, S.VarBuf, ConstantInt::get(I64, S.ScanElemLen),
              "pf.str.ep");
          markInst(EndPtr);
          LoadInst *EndCh = EB.CreateLoad(ElemTy, EndPtr, "pf.str.ech");
          EndCh->setAlignment(Align(1));
          markInst(EndCh);
          Value *EndIsNull = EB.CreateICmpEQ(EndCh, ZeroElem, "pf.str.ez");
          markInst(EndIsNull);
          EB.CreateCondBr(EndIsNull, PfBB, MergeBB);
        }

        // PfBB: VarBuf[0..ScanElemLen) is proven valid and exact length.
        IRBuilder<> PB(PfBB);
        Value *PfMid = nullptr;
        Value *PfEq = emitChainedMemEq(
            M, MemEqFn, PB, S.VarBuf, S.Bytes, Seed,
            (F.getName() + ".lyra.pf.str." + std::to_string(ModuleSites)).str(),
            MarkerNode, WantDark ? &PfMid : nullptr,
            WantDark ? &ExpectMid : nullptr);
        PB.CreateBr(MergeBB);

        // MergeBB: combine scan mismatch (false) with PfBB result.
        IRBuilder<> MB(MergeBB, MergeBB->begin());
        unsigned NumPreds = TermCheckBB ? 3u : 2u;
        PHINode *EqPhi = MB.CreatePHI(Type::getInt1Ty(C), NumPreds, "pf.str.eq");
        EqPhi->addIncoming(MB.getInt1(false), ScanBB);
        if (TermCheckBB)
          EqPhi->addIncoming(MB.getInt1(false), TermCheckBB);
        EqPhi->addIncoming(PfEq, PfBB);
        markInst(EqPhi);
        Eq = EqPhi;

        if (WantDark && PfMid) {
          PHINode *MidPhi = MB.CreatePHI(I64, NumPreds, "pf.str.mid");
          MidPhi->addIncoming(ConstantInt::get(I64, 0), ScanBB);
          if (TermCheckBB)
            MidPhi->addIncoming(ConstantInt::get(I64, 0), TermCheckBB);
          MidPhi->addIncoming(PfMid, PfBB);
          markInst(MidPhi);
          MidDigest = MidPhi;
        }
      }

      if (S.DirectBoolCall) {
        bool MatchIsTrue = !S.InvertResult;
        if (WantDark && MidDigest &&
            attachNonVmDarkConsumerCoupling(S.Call, MidDigest, ExpectMid,
                                            MatchIsTrue, Seed, ModuleSites,
                                            HasWinEH, WinEntryBlocks,
                                            MarkerNode)) {
          ++FuncDarkSites;
        }
        Value *Rep = Eq;
        if (S.InvertResult) {
          IRBuilder<> NB(S.Call);
          auto *Ne = cast<Instruction>(
              NB.CreateXor(Eq, NB.getInt1(true), "pf.mem.ne"));
          Ne->setMetadata("lyra.constant_blind_icmp", MarkerNode);
          Rep = Ne;
        }
        S.Call->replaceAllUsesWith(Rep);
      } else {
        bool SiteCoupled = false;
        for (ICmpInst *Cmp : S.Users) {
          if (WantDark && MidDigest &&
              attachNonVmDarkConsumerCoupling(
                  Cmp, MidDigest, ExpectMid,
                  Cmp->getPredicate() == ICmpInst::ICMP_EQ, Seed, ModuleSites,
                  HasWinEH, WinEntryBlocks, MarkerNode)) {
            SiteCoupled = true;
          }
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
        if (SiteCoupled)
          ++FuncDarkSites;
        eraseDeadTree(S.DeadWrappers);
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

    if (FuncSites > 0)
      F.removeFnAttr(Attribute::Memory);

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
  lyra::startupRoots(M, "lyra.no_constant_blind_icmp", Roots);
  lyra::reachable(Roots, StartupSet);

  SmallPtrSet<const Function *, 32> PfHotCallees;
  lyra::collectPointFunctionHotCallees(M, PfHotCallees);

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
    const bool CalledFromHotLoop =
        !F.hasFnAttribute("lyra.vm.force") &&
        (F.hasFnAttribute("lyra.pf.hot_callee") ||
         F.hasFnAttribute("lyra.hot_loop_callee") ||
         PfHotCallees.contains(&F));
    SmallPtrSet<BasicBlock *, 16> WinEntryBlocks;
    bool HasWinEH = false;
    if (!collectWindowsEntryBlocks(F, WinEntryBlocks, HasWinEH))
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

    // If `--control-flow-flatten` flattened an originally loop-free function,
    // the only loop in `LI` is the synthetic flattening dispatcher loop, so
    // each original user block still executes at most once per call.
    const bool FlattenedAcyclic = F.hasFnAttribute("lyra.flatten.acyclic");
    for (BasicBlock &BB : F) {
      // Keep RSA-512 checks and dynamic equality hardening out of loops to
      // preserve bounded O(1) cost per call.
      if (!FlattenedAcyclic && LI.getLoopFor(&BB) != nullptr)
        continue;
      if (HasWinEH && !WinEntryBlocks.contains(&BB))
        continue;
      for (Instruction &I : BB) {
        bool ConstBudget = !CalledFromHotLoop &&
                           PlannedFuncSites < kMaxSitesPerFunc &&
                           ModuleSites + PlannedFuncSites < kMaxSitesPerModule;
        bool DynBudget =
            !CalledFromHotLoop &&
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
      if (!CalledFromHotLoop && PlannedFuncSites < kMaxSitesPerFunc &&
          ModuleSites + PlannedFuncSites < kMaxSitesPerModule) {
        if (!BB.isEHPad())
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
      PfFn = lyra::getOrCreatePointFunctionHelper(M, Seed, CreatedNew);
      if (!PfFn)
        return -1;
    }
    Function *MemEqFn = nullptr;
    AllocaInst *WordsAlloca = nullptr;
    if (NeedMemEqHelper) {
      bool CreatedNew = false;
      MemEqFn = lyra::getOrCreatePointFunctionMemEqHelper(M, Seed, CreatedNew);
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
    unsigned FuncDarkSites = 0;

    for (const Site &S : Sites) {
      unsigned W = cast<IntegerType>(S.CI->getType())->getBitWidth();
      IRBuilder<> B(S.Cmp);
      Value *L0 = nullptr;
      uint64_t ExpectL0 = 0;
      Value *Eq = emitScalarPfCheck(B, M, F, PfFn, S.Var, W,
                                    S.CI->getZExtValue(), Seed, ModuleSites,
                                    MarkerNode, &L0, &ExpectL0);
      if (FuncDarkSites < 4 &&
          attachNonVmDarkConsumerCoupling(
              S.Cmp, L0, ExpectL0, S.Cmp->getPredicate() == ICmpInst::ICMP_EQ,
              Seed, ModuleSites, HasWinEH, WinEntryBlocks, MarkerNode)) {
        ++FuncDarkSites;
      }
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
        Value *L0 = nullptr;
        uint64_t ExpectL0 = 0;
        Value *Eq = emitScalarPfCheck(B, M, F, PfFn, L.Var, L.Width, L.TargetLo,
                                      Seed, ModuleSites, MarkerNode, &L0,
                                      &ExpectL0);
        if (FuncDarkSites < 4 &&
            attachNonVmDarkConsumerCoupling(
                OS.Cmp, L0, ExpectL0,
                OS.Cmp->getPredicate() == ICmpInst::ICMP_EQ, Seed, ModuleSites,
                HasWinEH, WinEntryBlocks, MarkerNode)) {
          ++FuncDarkSites;
        }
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
            MarkerNode, ModuleSites, HasWinEH, WinEntryBlocks, FuncDarkSites);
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
      bool UseHomTrapdoor =
          !CalledFromHotLoop &&
          (hasNonlinearMixingOrigin(DynCmp->getOperand(0)) ||
           hasNonlinearMixingOrigin(DynCmp->getOperand(1)));
      if (emitNativeBranchlessDynEq(M, DynCmp, Seed, ModuleDynEqSites,
                                    MarkerNode, UseHomTrapdoor)) {
        ++ModuleDynEqSites;
        ++FuncDynEqSites;
      }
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

  // Strip temporary CFF unique-successor annotations after stage-16 coupling.
  for (Function &F : M) {
    if (F.isDeclaration())
      continue;
    for (BasicBlock &BB : F) {
      for (Instruction &I : BB) {
        if (I.hasMetadata("lyra.cff.state"))
          I.setMetadata("lyra.cff.state", nullptr);
        if (I.hasMetadata("lyra.cff.unique_true"))
          I.setMetadata("lyra.cff.unique_true", nullptr);
        if (I.hasMetadata("lyra.cff.unique_false"))
          I.setMetadata("lyra.cff.unique_false", nullptr);
      }
    }
  }

  return 0;
}
