// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "startup_analysis.h"
#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/MapVector.h"
#include "llvm/ADT/SetVector.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/IR/Operator.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/TargetParser/Triple.h"
#include <cstdint>
#include <functional>
#include <memory>
#include <numeric>

using namespace llvm;

namespace {
constexpr StringLiteral Marker = "lyra.array_encode";
constexpr StringLiteral Budget = "lyra.array_encode.budget";
constexpr uint64_t ArrayLimit = 8, ArrayBytes = 4096, ModuleBytes = 16384;
constexpr uint64_t ArrayLoads = 32, ArrayCopies = 4, ModuleLoads = 128,
                   ModuleCopies = 16, FunctionGrowth = 256, ModuleGrowth = 2048,
                   IndexedFunctionGrowth = 512, IndexedModuleGrowth = 4096;
// A scalar load adds two instructions. A copy uses at most two address
// calculations, a load, barrier, XOR and store per 8/4/2/1-byte chunk, minus
// the original call. Zero-length copies add nothing (and remove one call).
// Charges, unlike actual growth, do not depend on constant folding.
using Decode = LLVMValueRef (*)(void *, LLVMValueRef, LLVMValueRef, uint64_t);
using BarrierFn = LLVMValueRef (*)(void *, LLVMValueRef, LLVMValueRef);

struct IndexedKey {
  uint64_t Mul;
  uint64_t MulInv;
  uint64_t K0;
  uint64_t K1;
  uint64_t B0;
  uint64_t B1;
};

struct IndexedLoad {
  LoadInst *Load;
  Value *Base;
  int64_t ConstElems;
  SmallVector<std::pair<Value *, int64_t>, 4> VarTerms;
};

struct SelectAccess {
  SelectInst *Sel;
  Value *TrueBase;
  int64_t TrueConstElems;
  SmallVector<std::pair<Value *, int64_t>, 4> TrueVarTerms;
  Value *FalseBase;
  int64_t FalseConstElems;
  SmallVector<std::pair<Value *, int64_t>, 4> FalseVarTerms;
};

struct SelectRuntimeKeys {
  Value *BasePtr = nullptr;
  Value *BaseIdx = nullptr; // nullptr if guaranteed constant 0
  Value *Root = nullptr;
  Value *KeyMul = nullptr;
  Value *K0Mask = nullptr;
  Value *K1Mask = nullptr;
  Value *M2Mask = nullptr;
  Value *B0Mask = nullptr;
  Value *MulInvMask = nullptr;
  Value *PermXorMask = nullptr;
  Value *PermMulMask = nullptr;
  Value *PermStrideMask = nullptr;
  Value *PermAddMask = nullptr;
  Value *ElemCountMask = nullptr;
};

struct UnblindedSelectKeys {
  Value *BasePtr = nullptr;
  Value *BaseIdx = nullptr;
  Value *K0 = nullptr;
  Value *K1 = nullptr;
  Value *M2 = nullptr;
  Value *B0 = nullptr;
  Value *MulInv = nullptr;
  Value *PermXor = nullptr;
  Value *PermMul = nullptr;
  Value *PermStride = nullptr;
  Value *PermAdd = nullptr;
  Value *ElemCount = nullptr;
};

struct ShareTriple {
  Value *S0 = nullptr;
  Value *S1 = nullptr;
  Value *S2 = nullptr;
  Value *Bias = nullptr;
  unsigned RotA = 1;
  unsigned RotB = 2;
};

static uint64_t splitMix64(uint64_t X) {
  X += UINT64_C(0x9e3779b97f4a7c15);
  X = (X ^ (X >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  X = (X ^ (X >> 27)) * UINT64_C(0x94d049bb133111eb);
  return X ^ (X >> 31);
}

static uint64_t advanceKeyState(uint64_t St, uint64_t Mul, unsigned Shift) {
  return (St ^ (St >> Shift)) * Mul;
}

// Tier 36 pure register-only decompiler-opaque zero derived from a scalar
// integer parameter: ((T * T) * M_odd + R0) & 7 == 0 for every 64-bit input
// because odd^2 == 1 (mod 8) and R0 == -M_odd (mod 8). Zero globals, zero
// memory accesses, and barriered against both LLVM opt -O3 and Ghidra 12.2
// native constant propagation.
static Value *emitDecompilerOpaqueZero(IRBuilder<NoFolder> &EB, Function &F,
                                       uint64_t Seed, BarrierFn Barrier,
                                       void *Opaque, Instruction *Anchor,
                                       MDNode *ScalarMD,
                                       int64_t &Instructions) {
  Argument *IntArg = nullptr;
  for (Argument &Arg : F.args()) {
    if (auto *IT = dyn_cast<IntegerType>(Arg.getType())) {
      if (IT->getBitWidth() >= 1 && IT->getBitWidth() <= 64) {
        IntArg = &Arg;
        break;
      }
    }
  }
  if (!IntArg)
    return nullptr;
  Type *I64 = EB.getInt64Ty();
  auto Mark = [&](Value *V) {
    if (auto *Inst = dyn_cast<Instruction>(V))
      Inst->setMetadata(Marker, ScalarMD);
  };
  Value *Frz = EB.CreateFreeze(IntArg, "array.key.zaf");
  Mark(Frz);
  ++Instructions;
  Value *A64 = Frz;
  if (A64->getType() != I64) {
    A64 = EB.CreateZExtOrTrunc(Frz, I64, "array.key.zae");
    Mark(A64);
    ++Instructions;
  }
  uint64_t OddC = splitMix64(Seed ^ UINT64_C(0x91e10da5c79e7b1d)) | UINT64_C(1);
  if (OddC == 1)
    OddC = 3;
  uint64_t AddC = splitMix64(Seed ^ UINT64_C(0x517cc1b727220a95));
  uint64_t MOdd = splitMix64(Seed ^ UINT64_C(0x6c62272e07bb0142)) | UINT64_C(1);
  if (MOdd == 1)
    MOdd = 5;
  uint64_t R0 = (splitMix64(Seed ^ UINT64_C(0x94d049bb133111eb)) & ~UINT64_C(7)) |
                ((UINT64_C(0) - MOdd) & UINT64_C(7));
  Value *M1 = EB.CreateMul(A64, ConstantInt::get(I64, OddC), "array.key.zm1");
  Value *S1 = EB.CreateAdd(M1, ConstantInt::get(I64, AddC), "array.key.zs1");
  Value *T0 = EB.CreateOr(S1, ConstantInt::get(I64, 1), "array.key.zt0");
  Mark(M1);
  Mark(S1);
  Mark(T0);
  Instructions += 3;
  LLVMValueRef RawT = Barrier(Opaque, wrap(Anchor), wrap(T0));
  if (!RawT)
    return nullptr;
  auto *T = cast<Instruction>(unwrap(RawT));
  T->setDebugLoc(Anchor->getDebugLoc());
  Mark(T);
  ++Instructions;
  Value *Sq0 = EB.CreateMul(T, T, "array.key.zsq");
  Mark(Sq0);
  ++Instructions;
  LLVMValueRef RawSq = Barrier(Opaque, wrap(Anchor), wrap(Sq0));
  if (!RawSq)
    return nullptr;
  auto *Sq = cast<Instruction>(unwrap(RawSq));
  Sq->setDebugLoc(Anchor->getDebugLoc());
  Mark(Sq);
  ++Instructions;
  Value *Q1 = EB.CreateMul(Sq, ConstantInt::get(I64, MOdd), "array.key.zq1");
  Value *Q2 = EB.CreateAdd(Q1, ConstantInt::get(I64, R0), "array.key.zq2");
  Value *Z0 = EB.CreateAnd(Q2, ConstantInt::get(I64, 7), "array.key.zz0");
  Mark(Q1);
  Mark(Q2);
  Mark(Z0);
  Instructions += 3;
  LLVMValueRef RawZ = Barrier(Opaque, wrap(Anchor), wrap(Z0));
  if (!RawZ)
    return nullptr;
  auto *Z = cast<Instruction>(unwrap(RawZ));
  Z->setDebugLoc(Anchor->getDebugLoc());
  Mark(Z);
  ++Instructions;
  return Z;
}

struct IndexedPlan {
  IndexedKey Key;
  uint64_t ElemCount = 0;
  uint64_t Root = 0;
  uint64_t KeyMul = 1;
  uint64_t M2 = 0;
  unsigned RotA = 1;
  unsigned RotB = 2;
  bool HasPerm = false;
  bool IsPow2 = false;
  uint64_t PermXor = 0;
  uint64_t PermMul = 1;
  uint64_t PermStride = 1;
  uint64_t PermAdd = 0;

  uint64_t physIndex(uint64_t LogicalIdx) const {
    if (!HasPerm)
      return LogicalIdx;
    if (IsPow2)
      return (((LogicalIdx ^ PermXor) * PermMul) + PermAdd) & (ElemCount - 1);
    return (LogicalIdx * PermStride + PermAdd) % ElemCount;
  }

  uint64_t encodeElement(uint64_t Plain, uint64_t LogicalIdx,
                         uint64_t MaskW) const {
    uint64_t State0 = Key.K0 + LogicalIdx * Key.K1;
    uint64_t State1 = (State0 ^ (State0 >> 17)) * M2;
    uint64_t XMask1 = (State1 ^ (State1 >> 17)) & MaskW;
    uint64_t Bias64 = State1 + Key.B0;
    uint64_t XMask2 = (Bias64 ^ (Bias64 >> 17)) & MaskW;
    uint64_t Bias = Bias64 & MaskW;
    return (((Plain ^ XMask1 ^ XMask2) * Key.Mul) + Bias) & MaskW;
  }
};

IndexedPlan deriveIndexedPlan(const IndexedKey &Key, uint64_t ElemCount,
                              unsigned ElemBits, bool AllowPerm,
                              bool ForceModN = false) {
  IndexedPlan P;
  P.Key = Key;
  P.ElemCount = ElemCount;
  uint64_t S = splitMix64(Key.K0 ^ (Key.K1 * UINT64_C(0x9e3779b97f4a7c15)) ^
                          Key.B0 ^ (Key.B1 * UINT64_C(0xbf58476d1ce4e5b9)));
  P.Root = splitMix64(S);
  if (P.Root == 0)
    P.Root = UINT64_C(0xd1b54a32d192ed03);
  P.KeyMul = splitMix64(S ^ UINT64_C(0x66)) | UINT64_C(1);
  if (P.KeyMul == 1)
    P.KeyMul = UINT64_C(0xbf58476d1ce4e5b9);
  P.M2 = Key.B1 | UINT64_C(1);
  if (P.M2 == 1)
    P.M2 = UINT64_C(0x94d049bb133111eb);

  unsigned W = ElemBits >= 8 ? ElemBits : 8;
  unsigned Half = W / 2;
  P.RotA = 1 + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x44)) % (Half - 1));
  P.RotB = Half + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x55)) % Half);

  if (AllowPerm && ElemCount >= 2) {
    P.HasPerm = true;
    P.IsPow2 = !ForceModN && ((ElemCount & (ElemCount - 1)) == 0);
    if (P.IsPow2) {
      uint64_t IdxMask = ElemCount - 1;
      P.PermXor = splitMix64(S ^ UINT64_C(0x11)) & IdxMask;
      if (P.PermXor == 0)
        P.PermXor = 1;
      P.PermMul = (splitMix64(S ^ UINT64_C(0x22)) | UINT64_C(1)) & IdxMask;
      if (ElemCount >= 4 && P.PermMul == 1)
        P.PermMul = 3;
      P.PermAdd = splitMix64(S ^ UINT64_C(0x33)) & IdxMask;
      if (P.PermAdd == 0)
        P.PermAdd = 1;
      // Guarantee logical index 0 never stays at physical index 0.
      if (((P.PermXor * P.PermMul + P.PermAdd) & IdxMask) == 0)
        P.PermAdd = (P.PermAdd + 1) & IdxMask;
      // Populate upper bits above IdxMask with independent 64-bit noise so
      // blinded permutation constants never leak upper bits of the key state.
      // Because & IdxMask is applied after ((idx ^ PermXor)*PermMul + PermAdd),
      // bits above IdxMask never affect physical indices mod 2^k.
      uint64_t HiMask = ~IdxMask;
      P.PermXor |= splitMix64(S ^ UINT64_C(0x1111)) & HiMask;
      P.PermMul |= splitMix64(S ^ UINT64_C(0x2222)) & HiMask;
      P.PermAdd |= splitMix64(S ^ UINT64_C(0x3333)) & HiMask;
    } else {
      uint64_t Start = (splitMix64(S ^ UINT64_C(0x22)) % (ElemCount - 1)) + 1;
      uint64_t Stride = 1;
      for (uint64_t Off = 0; Off != ElemCount - 1; ++Off) {
        uint64_t Cand = ((Start - 1 + Off) % (ElemCount - 1)) + 1;
        if (ElemCount >= 3 && Cand == 1)
          continue;
        if (std::gcd(Cand, ElemCount) == 1) {
          Stride = Cand;
          break;
        }
      }
      P.PermStride = Stride;
      P.PermAdd = (splitMix64(S ^ UINT64_C(0x33)) % (ElemCount - 1)) + 1;
    }
  }
  return P;
}

constexpr unsigned MaxGroupSelects = 16;

bool flatElementArray(Type *T, const DataLayout &D, unsigned &ElemBits,
                      uint64_t &Count) {
  if (auto *S = dyn_cast<StructType>(T)) {
    if (S->isOpaque() || S->getNumElements() != 1)
      return false;
    T = S->getElementType(0);
  }
  auto *A = dyn_cast<ArrayType>(T);
  if (!A || A->getNumElements() == 0)
    return false;
  Type *E = A->getElementType();
  if (!(E->isIntegerTy(8) || E->isIntegerTy(16) || E->isIntegerTy(32) ||
        E->isIntegerTy(64)))
    return false;
  ElemBits = E->getIntegerBitWidth();
  if (D.getTypeAllocSize(E) != ElemBits / 8)
    return false;
  Count = A->getNumElements();
  return true;
}

bool extractElementIndex(Value *Ptr, GlobalVariable &G, const DataLayout &D,
                         unsigned ElemBytes, int64_t &ConstElems,
                         SmallVectorImpl<std::pair<Value *, int64_t>> &Terms) {
  ConstElems = 0;
  Terms.clear();
  unsigned BitWidth = D.getIndexSizeInBits(0);
  Value *Cur = Ptr;
  for (unsigned Depth = 0; Depth < 8 && Cur != &G; ++Depth) {
    if (auto *BC = dyn_cast<BitCastOperator>(Cur)) {
      Cur = BC->getOperand(0);
      continue;
    }
    auto *GEP = dyn_cast<GEPOperator>(Cur);
    if (!GEP)
      return false;
    SmallMapVector<Value *, APInt, 4> VarOffsets;
    APInt ConstOff(BitWidth, 0);
    if (!GEP->collectOffset(D, BitWidth, VarOffsets, ConstOff))
      return false;
    if (ConstOff.getSignificantBits() > 64)
      return false;
    int64_t ByteOff = ConstOff.getSExtValue();
    if (ByteOff % int64_t(ElemBytes) != 0)
      return false;
    int64_t StepElems = ByteOff / int64_t(ElemBytes);
    if ((StepElems > 0 && ConstElems > INT64_MAX - StepElems) ||
        (StepElems < 0 && ConstElems < INT64_MIN - StepElems))
      return false;
    ConstElems += StepElems;
    for (const auto &Entry : VarOffsets) {
      if (Entry.second.getSignificantBits() > 64)
        return false;
      int64_t Scale = Entry.second.getSExtValue();
      if (Scale % int64_t(ElemBytes) != 0)
        return false;
      if (Terms.size() == 4)
        return false;
      Terms.push_back({Entry.first, Scale / int64_t(ElemBytes)});
    }
    Cur = GEP->getPointerOperand();
  }
  return Cur == &G;
}

Constant *encodeIndexedArray(Constant *C, unsigned ElemBits,
                             const IndexedKey &Key, bool AllowPerm,
                             bool ForceModN = false) {
  if (auto *S = dyn_cast<StructType>(C->getType())) {
    Constant *Inner = encodeIndexedArray(C->getAggregateElement(0u), ElemBits,
                                         Key, AllowPerm, ForceModN);
    return ConstantStruct::get(S, {Inner});
  }
  auto *A = cast<ArrayType>(C->getType());
  uint64_t MaskW =
      (ElemBits == 64) ? ~UINT64_C(0) : ((UINT64_C(1) << ElemBits) - 1);
  // Byte-backed uniform scalar array (e.g. rustc lowering of `static [u32; N]`
  // to `[4*N x i8]` on little-endian targets).
  if (A->getElementType()->isIntegerTy(8) && ElemBits > 8) {
    unsigned ElemBytes = ElemBits / 8;
    uint64_t TotalBytes = A->getNumElements();
    uint64_t Count = TotalBytes / ElemBytes;
    IndexedPlan Plan =
        deriveIndexedPlan(Key, Count, ElemBits, AllowPerm, ForceModN);
    SmallVector<uint8_t, 64> OutBytes(static_cast<size_t>(TotalBytes), 0);
    for (uint64_t I = 0; I != Count; ++I) {
      uint64_t Plain = 0;
      for (unsigned BIdx = 0; BIdx != ElemBytes; ++BIdx) {
        auto *ByteC = cast<ConstantInt>(
            C->getAggregateElement(static_cast<unsigned>(I * ElemBytes + BIdx)));
        Plain |= (ByteC->getZExtValue() & UINT64_C(0xFF)) << (8u * BIdx);
      }
      uint64_t Enc = Plan.encodeElement(Plain & MaskW, I, MaskW);
      uint64_t Phys = Plan.physIndex(I);
      for (unsigned BIdx = 0; BIdx != ElemBytes; ++BIdx) {
        OutBytes[static_cast<size_t>(Phys * ElemBytes + BIdx)] =
            static_cast<uint8_t>((Enc >> (8u * BIdx)) & UINT64_C(0xFF));
      }
    }
    return ConstantDataArray::get(C->getContext(), OutBytes);
  }
  uint64_t Count = A->getNumElements();
  IndexedPlan Plan =
      deriveIndexedPlan(Key, Count, ElemBits, AllowPerm, ForceModN);
  SmallVector<Constant *, 16> Elements(Count, nullptr);
  for (uint64_t I = 0; I != Count; ++I) {
    auto *CI =
        cast<ConstantInt>(C->getAggregateElement(static_cast<unsigned>(I)));
    uint64_t Plain = CI->getZExtValue() & MaskW;
    uint64_t Enc = Plan.encodeElement(Plain, I, MaskW);
    uint64_t Phys = Plan.physIndex(I);
    Elements[Phys] = ConstantInt::get(CI->getType(), Enc);
  }
  return ConstantArray::get(A, Elements);
}

constexpr unsigned MaxFusedArrayUsers = 8;
constexpr unsigned MaxFusedArrayPhis = 8;

bool dominatedNonDeeperLoop(const Instruction *Def, const Instruction *UseInst,
                            const DominatorTree *DT, const LoopInfo *LI) {
  if (UseInst->getParent() == Def->getParent())
    return true;
  if (!DT || !LI || UseInst->getFunction() != Def->getFunction())
    return false;
  if (!DT->isReachableFromEntry(Def->getParent()) ||
      !DT->isReachableFromEntry(UseInst->getParent()) ||
      !DT->dominates(Def, UseInst))
    return false;
  Loop *DefLoop = LI->getLoopFor(Def->getParent());
  Loop *UseLoop = LI->getLoopFor(UseInst->getParent());
  // Never sink decoding into a deeper or unrelated loop.
  if (UseLoop && UseLoop != DefLoop &&
      (!DefLoop || !UseLoop->contains(DefLoop)))
    return false;
  return true;
}

static uint64_t luLinearConst(uint64_t V, unsigned W, unsigned /*ShiftA*/,
                              unsigned ShiftB) {
  uint64_t Mask = (W == 64) ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
  V &= Mask;
  return (V ^ (V >> ShiftB)) & Mask;
}

static std::pair<unsigned, unsigned> luShiftsForWidth(unsigned W, unsigned RotA,
                                                      unsigned RotB) {
  unsigned Bound = (W >= 8) ? (W / 2 - 1) : 1;
  if (Bound == 0)
    Bound = 1;
  unsigned A = 1 + (RotA % Bound);
  unsigned B = 1 + (RotB % Bound);
  if (A == B && Bound > 1)
    B = (B % Bound) + 1;
  return {A, B};
}

static Value *emitLuLinear(IRBuilder<NoFolder> &B, Value *V, unsigned /*ShiftA*/,
                           unsigned ShiftB, int64_t &Instructions) {
  Type *Ty = V->getType();
  Value *Lshr = B.CreateLShr(V, ConstantInt::get(Ty, ShiftB), "array.lu.lshr");
  Value *Out = B.CreateXor(V, Lshr, "array.lu.x2");
  Instructions += 2;
  return Out;
}

static Value *maskBarrier(IRBuilder<NoFolder> &B, Value *V, const Twine &Name,
                          int64_t &Instructions, MDNode *ScalarMD) {
  Type *Ty = V->getType();
  if (!Ty->isIntegerTy())
    return V;
  unsigned W = Ty->getIntegerBitWidth();
  if (W < 8 || W > 64)
    return V;
  FunctionType *BarTy = FunctionType::get(Ty, {Ty}, false);
  InlineAsm *Bar = InlineAsm::get(BarTy, "", "=r,0", /*hasSideEffects=*/false);
  CallInst *CI = B.CreateCall(BarTy, Bar, {V}, Name);
  CI->setDoesNotAccessMemory();
  CI->setDoesNotThrow();
  CI->addFnAttr(Attribute::WillReturn);
  if (ScalarMD)
    CI->setMetadata(Marker, ScalarMD);
  ++Instructions;
  return CI;
}

static User *singleUniqueUser(const Value *V) {
  User *Found = nullptr;
  for (const User *U : V->users()) {
    if (!Found)
      Found = const_cast<User *>(U);
    else if (Found != U)
      return nullptr;
  }
  return Found;
}

bool isSameWidthLinearXorBridge(const Instruction *Src, const User *U,
                                const DominatorTree *DT, const LoopInfo *LI) {
  const auto *I = dyn_cast<Instruction>(U);
  if (!I || !I->hasOneUse() || I->getType() != Src->getType() ||
      !dominatedNonDeeperLoop(Src, I, DT, LI))
    return false;
  if (const auto *II = dyn_cast<IntrinsicInst>(I)) {
    Intrinsic::ID ID = II->getIntrinsicID();
    return (ID == Intrinsic::fshl || ID == Intrinsic::fshr) &&
           II->arg_size() == 3 && II->getArgOperand(0) == Src &&
           II->getArgOperand(1) == Src &&
           isa<ConstantInt>(II->getArgOperand(2));
  }
  if (const auto *BO = dyn_cast<BinaryOperator>(I)) {
    if ((BO->getOpcode() == Instruction::Shl ||
         BO->getOpcode() == Instruction::LShr) &&
        BO->getOperand(0) == Src) {
      if (const auto *Amt = dyn_cast<ConstantInt>(BO->getOperand(1)))
        return Amt->getValue().ult(Src->getType()->getIntegerBitWidth());
    }
  }
  return false;
}

bool isFusibleBinOp(const Instruction *Src, const User *U, uint64_t &NetDelta,
                    const DominatorTree *DT, const LoopInfo *LI) {
  const auto *BO = dyn_cast<BinaryOperator>(U);
  if (!BO || BO->getType() != Src->getType())
    return false;
  if (!dominatedNonDeeperLoop(Src, BO, DT, LI))
    return false;
  if (BO->getOperand(0) == Src && BO->getOperand(1) == Src)
    return false;
  switch (BO->getOpcode()) {
  case Instruction::Xor:
    NetDelta = 4; // 3-share xor + 2 barriers - 1 erased
    if (const User *OnlyU = singleUniqueUser(BO)) {
      const Instruction *Feed = BO;
      const BinaryOperator *Next =
          BO->hasOneUse() ? dyn_cast<BinaryOperator>(OnlyU) : nullptr;
      if (Next && Next->getOpcode() != Instruction::Add &&
          Next->getOpcode() != Instruction::Sub &&
          Next->getOpcode() != Instruction::Mul)
        Next = nullptr;
      uint64_t BridgeExtra = 0;
      if (!Next && isSameWidthLinearXorBridge(BO, OnlyU, DT, LI)) {
        const auto *MidW = cast<Instruction>(OnlyU);
        if (const auto *Cand = dyn_cast<BinaryOperator>(*MidW->user_begin())) {
          Feed = MidW;
          Next = Cand;
          BridgeExtra = 1; // 2 wrapped shares - 1 erased bridge
        }
      }
      if (Next) {
        unsigned NOp = Next->getOpcode();
        if ((NOp == Instruction::Add || NOp == Instruction::Sub ||
             NOp == Instruction::Mul) &&
            Next->getType() == BO->getType() &&
            Next->getOperand(0) != Next->getOperand(1) &&
            Next->getOperand(0) != Src && Next->getOperand(1) != Src &&
            Next->getOperand(0) != BO && Next->getOperand(1) != BO &&
            dominatedNonDeeperLoop(Feed, Next, DT, LI)) {
          NetDelta = ((NOp == Instruction::Mul) ? 15 : 14) + BridgeExtra;
        }
      }
    }
    return true;
  case Instruction::And:
    NetDelta = 6; // freeze + 3 and + 2 xor + 1 barrier - 1 erased
    return true;
  case Instruction::Or:
    NetDelta = 9; // freeze + not + 3 and + 3 xor + 2 barriers - 1 erased
    return true;
  case Instruction::Add:
  case Instruction::Sub:
    NetDelta = 13; // freeze + 10 barriered 3->2 B2A + 2 add/sub + 1 barrier - 1
    return true;
  case Instruction::Mul:
    NetDelta = 14; // freeze + 10 barriered 3->2 B2A + 2 mul + add + 1 barrier - 1
    return true;
  default:
    return false;
  }
}

bool isFusibleICmp(const Instruction *Src, const User *U, uint64_t &NetDelta,
                   const DominatorTree *DT, const LoopInfo *LI) {
  const auto *IC = dyn_cast<ICmpInst>(U);
  if (!IC)
    return false;
  ICmpInst::Predicate Pred = IC->getPredicate();
  if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
    return false;
  Type *Ty = Src->getType();
  if (!Ty->isIntegerTy() || Ty->getIntegerBitWidth() < 8 ||
      Ty->getIntegerBitWidth() > 64 || IC->getOperand(0)->getType() != Ty)
    return false;
  if (IC->getOperand(0) == Src && IC->getOperand(1) == Src)
    return false;
  if (!dominatedNonDeeperLoop(Src, IC, DT, LI))
    return false;
  Value *Other =
      (IC->getOperand(0) == Src) ? IC->getOperand(1) : IC->getOperand(0);
  // 3 * 4 (LU) + 1 (L0^L1) + optional 4 (LU(Other)) + optional 1 (L2^LO)
  // + 2 barriers (LHS, RHS) + 3 (OddM, mul LHS, mul RHS)
  NetDelta = isa<ConstantInt>(Other) ? 19 : 23;
  return true;
}

// Linear-over-XOR unary/constant-shift/rotate wrappers whose 3 Boolean shares
// distribute exact-bit-for-bit: f(S0 ^ S1 ^ S2) == f(S0) ^ f(S1) ^ f(S2).
bool isLinearXorWrapper(const Instruction *Src, const User *U,
                        uint64_t &WrapDelta, const DominatorTree *DT,
                        const LoopInfo *LI) {
  const auto *I = dyn_cast<Instruction>(U);
  if (!I || I->use_empty() || !dominatedNonDeeperLoop(Src, I, DT, LI))
    return false;
  if (const auto *II = dyn_cast<IntrinsicInst>(I)) {
    Intrinsic::ID ID = II->getIntrinsicID();
    if ((ID == Intrinsic::fshl || ID == Intrinsic::fshr) &&
        II->arg_size() == 3 && II->getArgOperand(0) == Src &&
        II->getArgOperand(1) == Src && isa<ConstantInt>(II->getArgOperand(2)) &&
        II->getType() == Src->getType()) {
      WrapDelta = 2; // 3 calls - 1 erased
      return true;
    }
    return false;
  }
  if (isa<ZExtInst>(I) || isa<TruncInst>(I)) {
    if (I->getOperand(0) == Src && I->getType()->isIntegerTy() &&
        I->getType()->getIntegerBitWidth() >= 8 &&
        I->getType()->getIntegerBitWidth() <= 64) {
      WrapDelta = 3; // 3 casts + optional bias cast - 1 erased
      return true;
    }
    return false;
  }
  if (const auto *BO = dyn_cast<BinaryOperator>(I)) {
    if ((BO->getOpcode() == Instruction::Shl ||
         BO->getOpcode() == Instruction::LShr) &&
        BO->getOperand(0) == Src) {
      if (const auto *Amt = dyn_cast<ConstantInt>(BO->getOperand(1))) {
        if (Amt->getValue().ult(Src->getType()->getIntegerBitWidth())) {
          WrapDelta = 2; // 3 shifts - 1 erased
          return true;
        }
      }
    }
  }
  return false;
}

bool canFuseNodeUsers(const Instruction *Src, uint64_t &ExtraOverPlain,
                      const DominatorTree *DT, const LoopInfo *LI,
                      const SmallPtrSetImpl<const PHINode *> *AllowedPhis) {
  ExtraOverPlain = 0;
  if (Src->use_empty())
    return false;
  unsigned LeafCount = 0;
  uint64_t Sum = 0;
  SmallPtrSet<const User *, 16> SeenUsers;
  for (const User *U : Src->users()) {
    if (!SeenUsers.insert(U).second)
      continue;
    if (AllowedPhis) {
      if (const auto *PN = dyn_cast<PHINode>(U)) {
        if (AllowedPhis->contains(PN))
          continue;
      }
    }
    uint64_t Delta = 0;
    if (isFusibleBinOp(Src, U, Delta, DT, LI) ||
        isFusibleICmp(Src, U, Delta, DT, LI)) {
      if (++LeafCount > MaxFusedArrayUsers)
        return false;
      Sum += Delta;
      continue;
    }
    uint64_t WrapDelta = 0;
    if (isLinearXorWrapper(Src, U, WrapDelta, DT, LI)) {
      const auto *WI = cast<Instruction>(U);
      Sum += WrapDelta;
      for (const User *WU : WI->users()) {
        uint64_t SubDelta = 0;
        if (!isFusibleBinOp(WI, WU, SubDelta, DT, LI) &&
            !isFusibleICmp(WI, WU, SubDelta, DT, LI))
          return false;
        if (++LeafCount > MaxFusedArrayUsers)
          return false;
        Sum += SubDelta;
      }
      continue;
    }
    return false;
  }
  ExtraOverPlain = Sum > 2 ? (Sum - 2) : 0;
  return true;
}

void collectFusiblePhis(ArrayRef<IndexedLoad> Planned, unsigned ElemBits,
                        const std::function<DominatorTree &(Function *)> &GetDT,
                        const std::function<LoopInfo &(Function *)> &GetLI,
                        SmallSetVector<PHINode *, 8> &OutPhis) {
  OutPhis.clear();
  SmallPtrSet<const Value *, 32> LoadSet;
  for (const IndexedLoad &E : Planned)
    LoadSet.insert(E.Load);

  SmallPtrSet<const PHINode *, 8> Candidates;
  SmallVector<PHINode *, 8> Work;
  for (const IndexedLoad &E : Planned) {
    for (User *U : E.Load->users()) {
      if (auto *PN = dyn_cast<PHINode>(U)) {
        if (PN->getType()->isIntegerTy(ElemBits) &&
            PN->getNumIncomingValues() >= 1 &&
            Candidates.size() < MaxFusedArrayPhis &&
            Candidates.insert(PN).second) {
          Work.push_back(PN);
        }
      }
    }
  }
  while (!Work.empty()) {
    PHINode *PN = Work.pop_back_val();
    for (User *U : PN->users()) {
      if (auto *NextPN = dyn_cast<PHINode>(U)) {
        if (NextPN->getType()->isIntegerTy(ElemBits) &&
            NextPN->getNumIncomingValues() >= 1 &&
            Candidates.size() < MaxFusedArrayPhis &&
            Candidates.insert(NextPN).second) {
          Work.push_back(NextPN);
        }
      }
    }
  }
  if (Candidates.empty())
    return;

  // Fixed-point prune: every PHI in the closed set must have all incoming
  // values from LoadSet or Candidates, all users fusible, and all incoming
  // loads also fully fusible with respect to Candidates.
  bool Changed = true;
  while (Changed && !Candidates.empty()) {
    Changed = false;
    SmallVector<const PHINode *, 8> ToRemove;
    for (const PHINode *PN : Candidates) {
      Function *F = const_cast<Function *>(PN->getFunction());
      DominatorTree &DT = GetDT(F);
      LoopInfo &LI = GetLI(F);
      bool Ok = DT.isReachableFromEntry(PN->getParent());
      for (unsigned I = 0; Ok && I != PN->getNumIncomingValues(); ++I) {
        Value *Inc = PN->getIncomingValue(I);
        if (LoadSet.contains(Inc)) {
          uint64_t Unused = 0;
          if (!canFuseNodeUsers(cast<LoadInst>(Inc), Unused, &DT, &LI,
                                &Candidates))
            Ok = false;
        } else if (auto *IncPN = dyn_cast<PHINode>(Inc)) {
          if (!Candidates.contains(IncPN))
            Ok = false;
        } else {
          Ok = false;
        }
      }
      if (Ok) {
        uint64_t Unused = 0;
        if (!canFuseNodeUsers(PN, Unused, &DT, &LI, &Candidates))
          Ok = false;
      }
      if (!Ok)
        ToRemove.push_back(PN);
    }
    for (const PHINode *Bad : ToRemove) {
      Candidates.erase(Bad);
      Changed = true;
    }
  }

  for (const IndexedLoad &E : Planned) {
    for (User *U : E.Load->users()) {
      if (auto *PN = dyn_cast<PHINode>(U)) {
        if (Candidates.contains(PN))
          OutPhis.insert(PN);
      }
    }
  }
  for (size_t I = 0; I < OutPhis.size(); ++I) {
    for (User *U : OutPhis[I]->users()) {
      if (auto *PN = dyn_cast<PHINode>(U)) {
        if (Candidates.contains(PN))
          OutPhis.insert(PN);
      }
    }
  }
}

void fuseICmpUser(Instruction *Src, ICmpInst *IC, const ShareTriple &Sh,
                  int64_t &Instructions, MDNode *ScalarMD) {
  IRBuilder<NoFolder> UB(IC);
  UB.SetCurrentDebugLocation(IC->getDebugLoc());
  Type *OpTy = Src->getType();
  unsigned W = OpTy->getIntegerBitWidth();
  auto [ShiftA, ShiftB] = luShiftsForWidth(W, Sh.RotA, Sh.RotB);
  Value *Other =
      (IC->getOperand(0) == Src) ? IC->getOperand(1) : IC->getOperand(0);

  Value *L0 = emitLuLinear(UB, Sh.S0, ShiftA, ShiftB, Instructions);
  Value *L1 = emitLuLinear(UB, Sh.S1, ShiftA, ShiftB, Instructions);
  Value *L2 = emitLuLinear(UB, Sh.S2, ShiftA, ShiftB, Instructions);
  Value *LHS = maskBarrier(UB, UB.CreateXor(L0, L1, "array.cmp.lhs"),
                           "array.cmp.lhsb", Instructions, ScalarMD);
  ++Instructions;
  Value *RHS = L2;
  if (auto *CI = dyn_cast<ConstantInt>(Other)) {
    uint64_t LC = luLinearConst(CI->getZExtValue(), W, ShiftA, ShiftB);
    if (LC != 0) {
      RHS = UB.CreateXor(L2, ConstantInt::get(OpTy, LC), "array.cmp.rhs");
      ++Instructions;
    }
  } else {
    Value *LO = emitLuLinear(UB, Other, ShiftA, ShiftB, Instructions);
    RHS = UB.CreateXor(L2, LO, "array.cmp.rhs");
    ++Instructions;
  }
  RHS = maskBarrier(UB, RHS, "array.cmp.rhsb", Instructions, ScalarMD);

  Value *BiasOp = Sh.Bias;
  if (BiasOp->getType() != OpTy) {
    BiasOp = UB.CreateZExtOrTrunc(BiasOp, OpTy, "array.cmp.bt");
    ++Instructions;
  }
  Value *OddM = UB.CreateOr(BiasOp, ConstantInt::get(OpTy, 1), "array.cmp.odd");
  Value *LHSM = UB.CreateMul(LHS, OddM, "array.cmp.ml");
  Value *RHSM = UB.CreateMul(RHS, OddM, "array.cmp.mr");
  Instructions += 3;

  IC->setOperand(0, LHSM);
  IC->setOperand(1, RHSM);
}

void fuseBinaryUser(Instruction *Src, BinaryOperator *BO, const ShareTriple &Sh,
                    int64_t &Instructions, const DominatorTree *DT,
                    const LoopInfo *LI,
                    SmallPtrSetImpl<Instruction *> &ProtectedBatch,
                    MDNode *ScalarMD) {
  IRBuilder<NoFolder> UB(BO);
  UB.SetCurrentDebugLocation(BO->getDebugLoc());
  Type *OpTy = BO->getType();
  bool LoadIsLHS = (BO->getOperand(0) == Src);
  Value *Other = LoadIsLHS ? BO->getOperand(1) : BO->getOperand(0);
  Value *Fused = nullptr;

  auto emitMaskedB2A2 = [&](IRBuilder<NoFolder> &B, Value *BoolU, Value *BoolR,
                            Value *OtherF) -> std::pair<Value *, Value *> {
    Value *BiasOp = Sh.Bias;
    if (BiasOp->getType() != OpTy) {
      BiasOp = B.CreateZExtOrTrunc(BiasOp, OpTy, "array.b2a.bt");
      ++Instructions;
    }
    Value *Gamma = B.CreateXor(OtherF, BiasOp, "array.b2a.gam");
    Value *U2 = maskBarrier(B, B.CreateXor(BoolU, Gamma, "array.b2a.u"),
                            "array.b2a.ub", Instructions, ScalarMD);
    Value *R2 = maskBarrier(B, B.CreateXor(BoolR, Gamma, "array.b2a.r"),
                            "array.b2a.rb", Instructions, ScalarMD);
    Value *And = B.CreateAnd(U2, R2, "array.b2a.and");
    Value *Carry = B.CreateShl(And, ConstantInt::get(OpTy, 1), "array.b2a.shl");
    Value *ArithA = B.CreateSub(U2, Carry, "array.b2a.a");
    Instructions += 6;
    return {ArithA, R2};
  };

  auto emitMaskedB2A3 = [&](Value *OtherF) -> std::pair<Value *, Value *> {
    Value *BiasOp = Sh.Bias;
    if (BiasOp->getType() != OpTy) {
      BiasOp = UB.CreateZExtOrTrunc(BiasOp, OpTy, "array.b2a.bt");
      ++Instructions;
    }
    // Re-masks 3 Boolean shares (S0 ^ S1 ^ S2 == Plain) with state-dependent
    // Gamma = OtherF ^ Bias into 2 masked shares (U', R') with zero-op barriers
    // so SelectionDAG cannot reassociate S0 ^ S1 or fold ArithA + R2 back to
    // Plain, then computes ArithA = U' - 2*(U' & R').
    Value *Gamma = UB.CreateXor(OtherF, BiasOp, "array.b2a.gam");
    Value *U1 = maskBarrier(UB, UB.CreateXor(Sh.S0, Gamma, "array.b2a.u1"),
                            "array.b2a.u1b", Instructions, ScalarMD);
    Value *U2 = maskBarrier(UB, UB.CreateXor(U1, Sh.S1, "array.b2a.u"),
                            "array.b2a.ub", Instructions, ScalarMD);
    Value *R2 = maskBarrier(UB, UB.CreateXor(Sh.S2, Gamma, "array.b2a.r"),
                            "array.b2a.rb", Instructions, ScalarMD);
    Value *And = UB.CreateAnd(U2, R2, "array.b2a.and");
    Value *Carry =
        UB.CreateShl(And, ConstantInt::get(OpTy, 1), "array.b2a.shl");
    Value *ArithA = UB.CreateSub(U2, Carry, "array.b2a.a");
    Instructions += 7;
    return {ArithA, R2};
  };

  switch (BO->getOpcode()) {
  case Instruction::Xor: {
    Value *T1 = maskBarrier(UB, UB.CreateXor(Other, Sh.S0, "array.fuse.x1"),
                            "array.fuse.x1b", Instructions, ScalarMD);
    Value *T2 = maskBarrier(UB, UB.CreateXor(T1, Sh.S1, "array.fuse.x2"),
                            "array.fuse.x2b", Instructions, ScalarMD);
    Instructions += 2;
    // Two-stage xor -> [optional linear-over-XOR wrap] -> mul/add/sub fusion:
    // keeps (Other ^ Plain) split in shares (T2, S2) through an optional
    // rotate/shift bridge directly into a dominated mul/add/sub consumer so
    // even (Other, Other ^ Plain) never appear as a 2-stream XOR pair!
    if (User *OnlyU = singleUniqueUser(BO)) {
      Instruction *MidW = nullptr;
      BinaryOperator *NextBO =
          BO->hasOneUse() ? dyn_cast<BinaryOperator>(OnlyU) : nullptr;
      if (NextBO && NextBO->getOpcode() != Instruction::Add &&
          NextBO->getOpcode() != Instruction::Sub &&
          NextBO->getOpcode() != Instruction::Mul)
        NextBO = nullptr;
      if (!NextBO && isSameWidthLinearXorBridge(BO, OnlyU, DT, LI)) {
        auto *CandW = cast<Instruction>(OnlyU);
        if (!ProtectedBatch.contains(CandW)) {
          if (auto *CandBO = dyn_cast<BinaryOperator>(*CandW->user_begin())) {
            MidW = CandW;
            NextBO = CandBO;
          }
        }
      }
      if (NextBO) {
        Instruction *Feed = MidW ? MidW : static_cast<Instruction *>(BO);
        unsigned NOp = NextBO->getOpcode();
        bool NextLHS = (NextBO->getOperand(0) == Feed);
        Value *NextOther =
            NextLHS ? NextBO->getOperand(1) : NextBO->getOperand(0);
        auto *NextOtherInst = dyn_cast<Instruction>(NextOther);
        if ((NOp == Instruction::Add || NOp == Instruction::Sub ||
             NOp == Instruction::Mul) &&
            NextBO->getType() == OpTy &&
            NextBO->getOperand(0) != NextBO->getOperand(1) &&
            NextOther != Src && NextOther != BO && NextOther != MidW &&
            !ProtectedBatch.contains(NextBO) &&
            (!NextOtherInst || !ProtectedBatch.contains(NextOtherInst)) &&
            dominatedNonDeeperLoop(Feed, NextBO, DT, LI)) {
          if (MidW)
            ProtectedBatch.insert(MidW);
          ProtectedBatch.insert(NextBO);
          Value *ShareA = T2;
          Value *ShareB = Sh.S2;
          if (MidW) {
            IRBuilder<NoFolder> WB(MidW);
            WB.SetCurrentDebugLocation(MidW->getDebugLoc());
            if (auto *II = dyn_cast<IntrinsicInst>(MidW)) {
              Function *Callee = II->getCalledFunction();
              Value *Amt = II->getArgOperand(2);
              auto *C0 =
                  WB.CreateCall(Callee, {ShareA, ShareA, Amt}, "array.fuse2.r0");
              auto *C1 =
                  WB.CreateCall(Callee, {ShareB, ShareB, Amt}, "array.fuse2.r1");
              C0->setDebugLoc(MidW->getDebugLoc());
              C1->setDebugLoc(MidW->getDebugLoc());
              ShareA = C0;
              ShareB = C1;
            } else {
              auto *Shift = cast<BinaryOperator>(MidW);
              Value *Amt = Shift->getOperand(1);
              if (Shift->getOpcode() == Instruction::Shl) {
                ShareA = WB.CreateShl(ShareA, Amt, "array.fuse2.s0");
                ShareB = WB.CreateShl(ShareB, Amt, "array.fuse2.s1");
              } else {
                ShareA = WB.CreateLShr(ShareA, Amt, "array.fuse2.s0");
                ShareB = WB.CreateLShr(ShareB, Amt, "array.fuse2.s1");
              }
            }
            Instructions += 2;
          }
          IRBuilder<NoFolder> NB(NextBO);
          NB.SetCurrentDebugLocation(NextBO->getDebugLoc());
          Value *Other2F = NB.CreateFreeze(NextOther, "array.fuse2.xf");
          ++Instructions;
          auto [ArithA, R2] = emitMaskedB2A2(NB, ShareA, ShareB, Other2F);
          Value *Fused2 = nullptr;
          if (NOp == Instruction::Add) {
            Value *A1 =
                maskBarrier(NB, NB.CreateAdd(Other2F, ArithA, "array.fuse2.add1"),
                            "array.fuse2.add1b", Instructions, ScalarMD);
            Fused2 = NB.CreateAdd(A1, R2, "array.fuse2.add2");
            Instructions += 2;
          } else if (NOp == Instruction::Sub) {
            if (NextLHS) {
              Value *S1 = maskBarrier(
                  NB, NB.CreateSub(ArithA, Other2F, "array.fuse2.sub1"),
                  "array.fuse2.sub1b", Instructions, ScalarMD);
              Fused2 = NB.CreateAdd(S1, R2, "array.fuse2.sub2");
            } else {
              Value *S1 = maskBarrier(
                  NB, NB.CreateSub(Other2F, ArithA, "array.fuse2.sub1"),
                  "array.fuse2.sub1b", Instructions, ScalarMD);
              Fused2 = NB.CreateSub(S1, R2, "array.fuse2.sub2");
            }
            Instructions += 2;
          } else {
            Value *M1 =
                maskBarrier(NB, NB.CreateMul(Other2F, ArithA, "array.fuse2.mul1"),
                            "array.fuse2.mul1b", Instructions, ScalarMD);
            Value *M2 = NB.CreateMul(Other2F, R2, "array.fuse2.mul2");
            Fused2 = NB.CreateAdd(M1, M2, "array.fuse2.mul3");
            Instructions += 3;
          }
          auto *Fused2Inst = cast<Instruction>(Fused2);
          Fused2Inst->setDebugLoc(NextBO->getDebugLoc());
          NextBO->replaceAllUsesWith(Fused2Inst);
          Fused2Inst->takeName(NextBO);
          NextBO->eraseFromParent();
          if (MidW) {
            MidW->eraseFromParent();
            --Instructions;
          }
          BO->eraseFromParent();
          Instructions -= 2;
          return;
        }
      }
    }
    Fused = UB.CreateXor(T2, Sh.S2, "array.fuse.x3");
    ++Instructions;
    break;
  }
  case Instruction::And: {
    Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
    Value *T0 = UB.CreateAnd(OtherF, Sh.S0, "array.fuse.a0");
    Value *T1 = UB.CreateAnd(OtherF, Sh.S1, "array.fuse.a1");
    Value *T2 = UB.CreateAnd(OtherF, Sh.S2, "array.fuse.a2");
    Value *T3 = maskBarrier(UB, UB.CreateXor(T0, T1, "array.fuse.a3"),
                            "array.fuse.a3b", Instructions, ScalarMD);
    Fused = UB.CreateXor(T3, T2, "array.fuse.a4");
    Instructions += 6;
    break;
  }
  case Instruction::Or: {
    Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
    Value *NotX = UB.CreateNot(OtherF, "array.fuse.on");
    Value *T0 = UB.CreateAnd(NotX, Sh.S0, "array.fuse.o0");
    Value *T1 = UB.CreateAnd(NotX, Sh.S1, "array.fuse.o1");
    Value *T2 = UB.CreateAnd(NotX, Sh.S2, "array.fuse.o2");
    Value *T3 = maskBarrier(UB, UB.CreateXor(T0, T1, "array.fuse.o3"),
                            "array.fuse.o3b", Instructions, ScalarMD);
    Value *T4 = maskBarrier(UB, UB.CreateXor(T3, T2, "array.fuse.o4"),
                            "array.fuse.o4b", Instructions, ScalarMD);
    Fused = UB.CreateXor(OtherF, T4, "array.fuse.o5");
    Instructions += 8;
    break;
  }
  case Instruction::Add: {
    Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
    ++Instructions;
    auto [ArithA, R2] = emitMaskedB2A3(OtherF);
    Value *T1 = maskBarrier(UB, UB.CreateAdd(OtherF, ArithA, "array.fuse.add1"),
                            "array.fuse.add1b", Instructions, ScalarMD);
    Fused = UB.CreateAdd(T1, R2, "array.fuse.add2");
    Instructions += 2;
    break;
  }
  case Instruction::Sub: {
    Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
    ++Instructions;
    auto [ArithA, R2] = emitMaskedB2A3(OtherF);
    if (LoadIsLHS) {
      Value *T1 =
          maskBarrier(UB, UB.CreateSub(ArithA, OtherF, "array.fuse.sub1"),
                      "array.fuse.sub1b", Instructions, ScalarMD);
      Fused = UB.CreateAdd(T1, R2, "array.fuse.sub2");
    } else {
      Value *T1 =
          maskBarrier(UB, UB.CreateSub(OtherF, ArithA, "array.fuse.sub1"),
                      "array.fuse.sub1b", Instructions, ScalarMD);
      Fused = UB.CreateSub(T1, R2, "array.fuse.sub2");
    }
    Instructions += 2;
    break;
  }
  case Instruction::Mul: {
    Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
    ++Instructions;
    auto [ArithA, R2] = emitMaskedB2A3(OtherF);
    Value *T1 = maskBarrier(UB, UB.CreateMul(OtherF, ArithA, "array.fuse.mul1"),
                            "array.fuse.mul1b", Instructions, ScalarMD);
    Value *T2 = UB.CreateMul(OtherF, R2, "array.fuse.mul2");
    Fused = UB.CreateAdd(T1, T2, "array.fuse.mul3");
    Instructions += 3;
    break;
  }
  default:
    llvm_unreachable("unexpected binary operator in fuseBinaryUser");
  }

  auto *FusedInst = cast<Instruction>(Fused);
  FusedInst->setDebugLoc(BO->getDebugLoc());
  BO->replaceAllUsesWith(FusedInst);
  FusedInst->takeName(BO);
  BO->eraseFromParent();
  --Instructions;
}

// Consumer-coupled 3-share decoding: keeps the loaded table element (or closed
// PHI over table elements) in 3 Boolean shares (S0 ^ S1 ^ S2 == Plain) and
// fuses decoding directly into dominated BinaryOperators, ICmpInst eq/ne (via
// LU GF(2) linear map + per-index odd multiplier), and linear-over-XOR wrappers
// (fshl/fshr/zext/trunc/shl/lshr), with optional 2-stage xor->mul/add/sub
// fusion, so plaintext Plain[i] never materializes.
void emitFusedOrPlain(Instruction *Src, const ShareTriple &Sh,
                      int64_t &Instructions, const DominatorTree *DT,
                      const LoopInfo *LI,
                      const SmallPtrSetImpl<const PHINode *> *AllowedPhis,
                      SmallPtrSetImpl<Instruction *> &ProtectedBatch,
                      bool EraseSrc = true) {
  uint64_t UnusedExtra = 0;
  if (!canFuseNodeUsers(Src, UnusedExtra, DT, LI, AllowedPhis)) {
    IRBuilder<NoFolder> B(Src);
    B.SetCurrentDebugLocation(Src->getDebugLoc());
    Value *T = B.CreateXor(Sh.S0, Sh.S1, "array.decode.t");
    auto *Plain = cast<Instruction>(B.CreateXor(T, Sh.S2, "array.decode"));
    Plain->setDebugLoc(Src->getDebugLoc());
    Instructions += 2;
    Src->replaceAllUsesWith(Plain);
    Plain->takeName(Src);
    if (EraseSrc)
      Src->eraseFromParent();
    return;
  }

  SmallVector<BinaryOperator *, MaxFusedArrayUsers> DirectBinOps;
  SmallVector<ICmpInst *, MaxFusedArrayUsers> DirectICmps;
  SmallVector<Instruction *, MaxFusedArrayUsers> WrapperUsers;
  SmallPtrSet<const User *, 16> SeenUsers;
  for (User *U : Src->users()) {
    if (!SeenUsers.insert(U).second)
      continue;
    if (AllowedPhis) {
      if (const auto *PN = dyn_cast<PHINode>(U)) {
        if (AllowedPhis->contains(PN))
          continue;
      }
    }
    uint64_t Delta = 0;
    if (isFusibleBinOp(Src, U, Delta, DT, LI)) {
      DirectBinOps.push_back(cast<BinaryOperator>(U));
    } else if (isFusibleICmp(Src, U, Delta, DT, LI)) {
      DirectICmps.push_back(cast<ICmpInst>(U));
    } else {
      WrapperUsers.push_back(cast<Instruction>(U));
    }
  }

  for (BinaryOperator *BO : DirectBinOps)
    ProtectedBatch.insert(BO);
  for (ICmpInst *IC : DirectICmps)
    ProtectedBatch.insert(IC);
  for (Instruction *W : WrapperUsers) {
    ProtectedBatch.insert(W);
    for (User *SU : W->users())
      if (auto *SI = dyn_cast<Instruction>(SU))
        ProtectedBatch.insert(SI);
  }

  MDNode *ScalarMD =
      MDNode::get(Src->getContext(), MDString::get(Src->getContext(), "scalar"));
  for (BinaryOperator *BO : DirectBinOps)
    fuseBinaryUser(Src, BO, Sh, Instructions, DT, LI, ProtectedBatch, ScalarMD);
  for (ICmpInst *IC : DirectICmps)
    fuseICmpUser(Src, IC, Sh, Instructions, ScalarMD);

  for (Instruction *W : WrapperUsers) {
    IRBuilder<NoFolder> WB(W);
    WB.SetCurrentDebugLocation(W->getDebugLoc());
    ShareTriple WSh{nullptr, nullptr, nullptr, Sh.Bias, Sh.RotA, Sh.RotB};
    if (auto *II = dyn_cast<IntrinsicInst>(W)) {
      Function *Callee = II->getCalledFunction();
      Value *Amt = II->getArgOperand(2);
      auto *C0 = WB.CreateCall(Callee, {Sh.S0, Sh.S0, Amt}, "array.rot.u");
      auto *C1 = WB.CreateCall(Callee, {Sh.S1, Sh.S1, Amt}, "array.rot.r1");
      auto *C2 = WB.CreateCall(Callee, {Sh.S2, Sh.S2, Amt}, "array.rot.r2");
      C0->setDebugLoc(W->getDebugLoc());
      C1->setDebugLoc(W->getDebugLoc());
      C2->setDebugLoc(W->getDebugLoc());
      WSh.S0 = C0;
      WSh.S1 = C1;
      WSh.S2 = C2;
      Instructions += 3;
    } else if (isa<ZExtInst>(W)) {
      WSh.S0 = WB.CreateZExt(Sh.S0, W->getType(), "array.ext.s0");
      WSh.S1 = WB.CreateZExt(Sh.S1, W->getType(), "array.ext.s1");
      WSh.S2 = WB.CreateZExt(Sh.S2, W->getType(), "array.ext.s2");
      Instructions += 3;
    } else if (isa<TruncInst>(W)) {
      WSh.S0 = WB.CreateTrunc(Sh.S0, W->getType(), "array.tr.s0");
      WSh.S1 = WB.CreateTrunc(Sh.S1, W->getType(), "array.tr.s1");
      WSh.S2 = WB.CreateTrunc(Sh.S2, W->getType(), "array.tr.s2");
      Instructions += 3;
    } else {
      auto *Shift = cast<BinaryOperator>(W);
      Value *Amt = Shift->getOperand(1);
      if (Shift->getOpcode() == Instruction::Shl) {
        WSh.S0 = WB.CreateShl(Sh.S0, Amt, "array.shl.s0");
        WSh.S1 = WB.CreateShl(Sh.S1, Amt, "array.shl.s1");
        WSh.S2 = WB.CreateShl(Sh.S2, Amt, "array.shl.s2");
      } else {
        WSh.S0 = WB.CreateLShr(Sh.S0, Amt, "array.lshr.s0");
        WSh.S1 = WB.CreateLShr(Sh.S1, Amt, "array.lshr.s1");
        WSh.S2 = WB.CreateLShr(Sh.S2, Amt, "array.lshr.s2");
      }
      Instructions += 3;
    }

    SmallVector<BinaryOperator *, MaxFusedArrayUsers> SubBinOps;
    SmallVector<ICmpInst *, MaxFusedArrayUsers> SubICmps;
    for (User *SU : W->users()) {
      if (auto *SBO = dyn_cast<BinaryOperator>(SU))
        SubBinOps.push_back(SBO);
      else
        SubICmps.push_back(cast<ICmpInst>(SU));
    }
    for (BinaryOperator *SBO : SubBinOps)
      fuseBinaryUser(W, SBO, WSh, Instructions, DT, LI, ProtectedBatch, ScalarMD);
    for (ICmpInst *SIC : SubICmps)
      fuseICmpUser(W, SIC, WSh, Instructions, ScalarMD);
    W->eraseFromParent();
    --Instructions;
  }

  if (EraseSrc)
    Src->eraseFromParent();
}

bool ordinaryPointer(Type *T) {
  return T->isPointerTy() && T->getPointerAddressSpace() == 0;
}

bool supported(const Module &M) {
  const auto &D = M.getDataLayout();
  StringRef Arch = M.getTargetTriple().getArchName();
  unsigned P = D.getPointerSizeInBits(0), I = D.getIndexSizeInBits(0);
  return !M.getDataLayoutStr().empty() &&
         (Arch == "x86_64" || Arch == "aarch64" || Arch == "arm64") &&
         (P == 32 || P == 64) && (I == 32 || I == 64) &&
         D.getDefaultGlobalsAddressSpace() == 0;
}

bool integers(MDNode *N, MutableArrayRef<uint64_t> Out) {
  if (!N || N->getNumOperands() != Out.size())
    return false;
  for (unsigned I = 0; I != Out.size(); ++I) {
    auto *C = mdconst::dyn_extract<ConstantInt>(N->getOperand(I));
    if (!C || C->getBitWidth() > 64)
      return false;
    Out[I] = C->getZExtValue();
  }
  return Out[0] == 1;
}

MDNode *numbers(LLVMContext &C, ArrayRef<uint64_t> Values) {
  SmallVector<Metadata *, 6> Ops;
  for (uint64_t V : Values)
    Ops.push_back(ConstantAsMetadata::get(ConstantInt::get(Type::getInt64Ty(C), V)));
  return MDNode::get(C, Ops);
}

MDNode *kind(LLVMContext &C, StringRef Kind) {
  return MDNode::get(C, MDString::get(C, Kind));
}

bool memoryMetadata(const Instruction &I, bool Copy) {
  SmallVector<std::pair<unsigned, MDNode *>, 8> Metadata;
  I.getAllMetadata(Metadata);
  for (const auto &Entry : Metadata) {
    switch (Entry.first) {
    case LLVMContext::MD_dbg:
    case LLVMContext::MD_alias_scope:
    case LLVMContext::MD_noalias:
    case LLVMContext::MD_access_group:
      break;
    case LLVMContext::MD_noundef:
    case LLVMContext::MD_tbaa:
    case LLVMContext::MD_invariant_load:
    case LLVMContext::MD_nontemporal:
      if (!Copy)
        break;
      [[fallthrough]];
    default:
      // Range and unknown value facts describe plaintext, not ciphertext.
      // Definedness itself is preserved: every supported byte is a literal.
      return false;
    }
  }
  return true;
}

bool literalAggregate(Constant *C, unsigned Depth = 0) {
  if (!C || Depth == 4)
    return false;
  if (auto *I = dyn_cast<ConstantInt>(C)) {
    unsigned W = I->getBitWidth();
    return W == 8 || W == 16 || W == 32 || W == 64;
  }
  if (auto *A = dyn_cast<ArrayType>(C->getType())) {
    for (uint64_t I = 0; I != A->getNumElements(); ++I) {
      Constant *V = C->getAggregateElement(static_cast<unsigned>(I));
      if (!literalAggregate(V, Depth + 1))
        return false;
    }
    return true;
  }
  if (auto *S = dyn_cast<StructType>(C->getType())) {
    for (unsigned I = 0; I != S->getNumElements(); ++I) {
      Constant *V = C->getAggregateElement(I);
      if (!literalAggregate(V, Depth + 1))
        return false;
    }
    return true;
  }
  return false;
}

// Bound dimensions before asking DataLayout about an aggregate: multiplying
// attacker-controlled array lengths there can wrap, and zero-size children
// otherwise permit an enormous initializer walk with a tiny allocation size.
// Padding-free structs of scalar integers/arrays (e.g. C++/Rust constant lookup
// tables like `[N x { i8, i8 }]` or `[N x { i32, i32 }]`) are accepted because
// every storage byte is a literal integer byte with zero ABI padding.
bool boundedLiteralElement(Type *T, const DataLayout &D, uint64_t &Bytes,
                           unsigned Depth = 0) {
  if (Depth == 4)
    return false;
  if (auto *A = dyn_cast<ArrayType>(T)) {
    if (!A->getNumElements() || A->getNumElements() > ArrayBytes)
      return false;
    uint64_t ElementBytes = 0;
    if (!boundedLiteralElement(A->getElementType(), D, ElementBytes, Depth + 1))
      return false;
    if (!ElementBytes || A->getNumElements() > ArrayBytes / ElementBytes)
      return false;
    Bytes = A->getNumElements() * ElementBytes;
    return true;
  }
  if (auto *S = dyn_cast<StructType>(T)) {
    if (S->isOpaque() || S->getNumElements() == 0 || S->getNumElements() > 16)
      return false;
    const StructLayout *SL = D.getStructLayout(S);
    uint64_t Offset = 0;
    for (unsigned I = 0; I != S->getNumElements(); ++I) {
      if (SL->getElementOffset(I) != Offset)
        return false;
      uint64_t FieldBytes = 0;
      if (!boundedLiteralElement(S->getElementType(I), D, FieldBytes,
                                 Depth + 1))
        return false;
      if (!FieldBytes || FieldBytes > ArrayBytes - Offset)
        return false;
      Offset += FieldBytes;
    }
    if (D.getTypeAllocSize(S) != Offset)
      return false;
    Bytes = Offset;
    return true;
  }
  if (!(T->isIntegerTy(8) || T->isIntegerTy(16) || T->isIntegerTy(32) ||
        T->isIntegerTy(64)))
    return false;
  uint64_t ElementBytes = T->getIntegerBitWidth() / 8;
  // Every storage byte must come from a literal, not integer ABI padding.
  if (D.getTypeAllocSize(T) != ElementBytes)
    return false;
  Bytes = ElementBytes;
  return true;
}

bool storageBytes(Type *T, const DataLayout &D, uint64_t &Bytes) {
  if (auto *S = dyn_cast<StructType>(T)) {
    if (S->isOpaque() || S->getNumElements() != 1 ||
        !isa<ArrayType>(S->getElementType(0)) ||
        !boundedLiteralElement(S->getElementType(0), D, Bytes, 0))
      return false;
    return D.getStructLayout(S)->getElementOffset(0) == 0 &&
           D.getTypeAllocSize(S) == Bytes;
  }
  if (!isa<ArrayType>(T))
    return false;
  return boundedLiteralElement(T, D, Bytes, 0);
}

bool storage(GlobalVariable &G, const DataLayout &D, uint64_t &Bytes) {
  if (!G.hasInitializer() || !G.isConstant() || !G.hasLocalLinkage() ||
      G.isThreadLocal() || G.hasComdat() || G.hasSection() ||
      G.isExternallyInitialized() || G.getAddressSpace() != 0 ||
      G.hasDLLImportStorageClass() || G.getName().starts_with("llvm.") ||
      G.getName().starts_with("lyra.") || G.getName().starts_with("lyra_") ||
      G.getName().starts_with("__lyra"))
    return false;
  SmallVector<std::pair<unsigned, MDNode *>, 4> Metadata;
  SmallVector<StringRef, 32> Names;
  G.getAllMetadata(Metadata);
  G.getContext().getMDKindNames(Names);
  for (const auto &Entry : Metadata)
    if (Names[Entry.first].starts_with("lyra."))
      return false;
  Type *T = G.getValueType();
  if (!storageBytes(T, D, Bytes))
    return false;
  Constant *C = G.getInitializer();
  if (isa<StructType>(T))
    C = C->getAggregateElement(0u);
  return C && literalAggregate(C);
}

Constant *encode(Constant *C, uint8_t Key) {
  if (auto *I = dyn_cast<ConstantInt>(C)) {
    unsigned W = I->getBitWidth();
    uint64_t Mask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
    return ConstantInt::get(
        I->getType(),
        (I->getZExtValue() ^ (uint64_t(Key) * UINT64_C(0x0101010101010101))) &
            Mask);
  }
  SmallVector<Constant *, 16> Elements;
  if (auto *A = dyn_cast<ArrayType>(C->getType())) {
    for (uint64_t I = 0; I != A->getNumElements(); ++I)
      Elements.push_back(encode(C->getAggregateElement(static_cast<unsigned>(I)), Key));
    return ConstantArray::get(A, Elements);
  }
  auto *S = cast<StructType>(C->getType());
  for (unsigned I = 0; I != S->getNumElements(); ++I)
    Elements.push_back(encode(C->getAggregateElement(I), Key));
  return ConstantStruct::get(S, Elements);
}

unsigned chunks(uint64_t N) {
  return N / 8 + ((N & 4) != 0) + ((N & 2) != 0) + (N & 1);
}

struct CopySite {
  MemCpyInst *Call;
  uint64_t Length;
};

struct Policy {
  Module &M;
  SmallPtrSet<const Value *, 32> Startup;
  SmallPtrSet<const Function *, 16> Excluded;
  DenseMap<Function *, uint64_t> FunctionUsed, PendingGrowth;
  // Version, arrays, bytes, scalar loads, copies, conservative growth.
  uint64_t Used[6] = {1, 0, 0, 0, 0, 0};
  GlobalVariable *Global = nullptr;
  uint64_t Bytes = 0, Growth = 0;
  SmallVector<LoadInst *, 32> Loads;
  SmallVector<IndexedLoad, 32> IndexedLoads;
  SmallVector<CopySite, 4> Copies;
  SmallSetVector<GlobalVariable *, 8> GroupGlobals;
  SmallVector<uint64_t, 8> GroupBytes;
  SmallSetVector<SelectInst *, 16> GroupSelects;
  SmallVector<SelectAccess, 16> TopoSelects;
  DenseMap<Function *, std::unique_ptr<DominatorTree>> DTs;
  DenseMap<Function *, std::unique_ptr<LoopInfo>> LIs;
  bool UseIndexed = false;
  bool IndexedByteBacked = false;
  bool UseSelectGroup = false;
  unsigned IndexedElemBits = 0;
  uint64_t IndexedElemCount = 0;
  unsigned Reason = 0;

  DominatorTree &getDT(Function *F) {
    auto &Slot = DTs[F];
    if (!Slot)
      Slot = std::make_unique<DominatorTree>(*F);
    return *Slot;
  }

  LoopInfo &getLI(Function *F) {
    auto &Slot = LIs[F];
    if (!Slot)
      Slot = std::make_unique<LoopInfo>(getDT(F));
    return *Slot;
  }

  explicit Policy(Module &M) : M(M) {
    if (!supported(M)) {
      Reason = 2;
      return;
    }
    if (!M.getModuleInlineAsm().empty()) {
      Reason = 3;
      return;
    }
    SmallVector<const Value *, 32> Roots;
    lyra::startupRoots(M, "lyra.no_arrays", Roots);
    for (const GlobalVariable &G : M.globals())
      if (G.getMetadata("lyra.no_arrays"))
        Roots.push_back(&G);
    for (const Function &F : M) {
      if (F.getMetadata("lyra.no_arrays"))
        Roots.push_back(&F);
      for (const BasicBlock &BB : F)
        for (const Instruction &I : BB)
          if (const auto *Call = dyn_cast<CallBase>(&I))
            if (const auto *Asm = dyn_cast<InlineAsm>(Call->getCalledOperand()))
              if (!Asm->getAsmString().empty()) {
                Reason = 3;
                return;
              }
    }
    lyra::reachable(Roots, Startup);
    readBudgets();
  }

  void readBudgets() {
    auto *N = M.getNamedMetadata(Budget);
    if (N && (N->getNumOperands() != 1 || !integers(N->getOperand(0), Used))) {
      Reason = 4;
      return;
    }
    if (Used[1] > ArrayLimit || Used[2] > ModuleBytes || Used[3] > ModuleLoads ||
        Used[4] > ModuleCopies || Used[5] > IndexedModuleGrowth) {
      Reason = 4;
      return;
    }
    uint64_t Found[6] = {1, 0, 0, 0, 0, 0};
    for (GlobalVariable &G : M.globals()) {
      if (MDNode *MD = G.getMetadata(Marker)) {
        uint64_t V[5], ActualBytes = 0;
        if (!N || !integers(MD, V) || !G.hasInitializer() || !G.isConstant() ||
            !storageBytes(G.getValueType(), M.getDataLayout(), ActualBytes) ||
            V[1] != ActualBytes ||
            V[2] > ArrayLoads || V[3] > ArrayCopies ||
            V[4] > IndexedModuleGrowth) {
          Reason = 4;
          return;
        }
        ++Found[1];
        for (unsigned I = 1; I != 5; ++I)
          Found[I + 1] += V[I];
      }
    }
    for (unsigned I = 1; I != 6; ++I)
      if (Found[I] > Used[I]) {
        Reason = 4;
        return;
      }
    uint64_t FunctionTotal = 0;
    for (Function &F : M) {
      if (MDNode *MD = F.getMetadata(Budget)) {
        uint64_t V[2];
        if (!N || !integers(MD, V) || V[1] > IndexedFunctionGrowth) {
          Reason = 4;
          return;
        }
        FunctionUsed[&F] = V[1];
        FunctionTotal += V[1];
      }
      for (BasicBlock &BB : F)
        for (Instruction &I : BB)
          if (I.getMetadata(Marker) && (!N || !F.getMetadata(Budget))) {
            Reason = 4;
            return;
          }
    }
    if (FunctionTotal > Used[5])
      Reason = 4;
  }

  bool allowed(Instruction &I) {
    return !Excluded.contains(I.getFunction()) &&
           !Startup.contains(I.getFunction());
  }

  unsigned copy(MemCpyInst &C, GlobalVariable &G) {
    auto *Length = dyn_cast<ConstantInt>(C.getLength());
    if (C.isVolatile() || C.hasOperandBundles() || C.isMustTailCall() ||
        !Length || Length->getValue().getActiveBits() > 7 ||
        Length->getZExtValue() > 64 || !ordinaryPointer(C.getRawDest()->getType()) ||
        !ordinaryPointer(C.getRawSource()->getType()) || !memoryMetadata(C, true))
      return 8;
    uint64_t N = Length->getZExtValue();
    int64_t Offset = 0;
    Value *Base = GetPointerBaseWithConstantOffset(C.getRawSource(), Offset, M.getDataLayout());
    if (Base != &G || Offset < 0 || uint64_t(Offset) > Bytes || N > Bytes - Offset)
      return 8;
    // Repeated stores must not independently choose an undef destination.
    // A call-site noundef promise is sufficient even when the SSA argument
    // does not itself carry noundef; otherwise use LLVM's value proof.
    if (!C.paramHasAttr(0, Attribute::NoUndef) &&
        !isGuaranteedNotToBeUndefOrPoison(C.getRawDest(), nullptr, &C))
      return 8;
    if (Copies.size() == ArrayCopies)
      return 9;
    Copies.push_back({&C, N});
    uint64_t Charge = N ? 6 * chunks(N) - 1 : 0;
    PendingGrowth[C.getFunction()] += Charge;
    Growth += Charge;
    return 0;
  }

  bool extractGroupAccess(
      Value *Ptr, unsigned ElemBytes, Value *&BaseOut, int64_t &ConstElems,
      SmallVectorImpl<std::pair<Value *, int64_t>> &Terms) const {
    const DataLayout &D = M.getDataLayout();
    ConstElems = 0;
    Terms.clear();
    unsigned BitWidth = D.getIndexSizeInBits(0);
    Value *Cur = Ptr;
    for (unsigned Depth = 0; Depth < 8; ++Depth) {
      if (auto *GV = dyn_cast<GlobalVariable>(Cur)) {
        if (GroupGlobals.contains(GV)) {
          BaseOut = GV;
          return true;
        }
        return false;
      }
      if (auto *Sel = dyn_cast<SelectInst>(Cur)) {
        if (GroupSelects.contains(Sel)) {
          BaseOut = Sel;
          return true;
        }
        return false;
      }
      if (auto *BC = dyn_cast<BitCastOperator>(Cur)) {
        Cur = BC->getOperand(0);
        continue;
      }
      auto *GEP = dyn_cast<GEPOperator>(Cur);
      if (!GEP)
        return false;
      SmallMapVector<Value *, APInt, 4> VarOffsets;
      APInt ConstOff(BitWidth, 0);
      if (!GEP->collectOffset(D, BitWidth, VarOffsets, ConstOff))
        return false;
      if (ConstOff.getSignificantBits() > 64)
        return false;
      int64_t ByteOff = ConstOff.getSExtValue();
      if (ByteOff % int64_t(ElemBytes) != 0)
        return false;
      int64_t StepElems = ByteOff / int64_t(ElemBytes);
      if ((StepElems > 0 && ConstElems > INT64_MAX - StepElems) ||
          (StepElems < 0 && ConstElems < INT64_MIN - StepElems))
        return false;
      ConstElems += StepElems;
      for (const auto &Entry : VarOffsets) {
        if (Entry.second.getSignificantBits() > 64)
          return false;
        int64_t Scale = Entry.second.getSExtValue();
        if (Scale % int64_t(ElemBytes) != 0)
          return false;
        if (Terms.size() == 4)
          return false;
        Terms.push_back({Entry.first, Scale / int64_t(ElemBytes)});
      }
      Cur = GEP->getPointerOperand();
    }
    return false;
  }

  unsigned planSelectGroup(GlobalVariable &Seed) {
    Global = nullptr;
    Loads.clear();
    IndexedLoads.clear();
    Copies.clear();
    PendingGrowth.clear();
    GroupGlobals.clear();
    GroupBytes.clear();
    GroupSelects.clear();
    TopoSelects.clear();
    Bytes = Growth = 0;
    UseIndexed = false;
    IndexedByteBacked = false;
    UseSelectGroup = false;
    IndexedElemBits = 0;
    IndexedElemCount = 0;

    const DataLayout &D = M.getDataLayout();
    unsigned ElemBits = 0;
    uint64_t SeedCount = 0;
    if (!flatElementArray(Seed.getValueType(), D, ElemBits, SeedCount))
      return 7;
    unsigned ElemBytes = ElemBits / 8;

    SmallVector<Value *, 64> Work;
    SmallPtrSet<Value *, 32> Seen;
    SmallPtrSet<LoadInst *, 32> LoadSet;

    auto addGlobal = [&](GlobalVariable *GV) -> unsigned {
      if (GroupGlobals.contains(GV))
        return 0;
      if (GV->getMetadata(Marker))
        return GV == &Seed ? 1 : 7;
      if (Startup.contains(GV))
        return 6;
      uint64_t GBytes = 0;
      if (!storage(*GV, D, GBytes))
        return 5;
      unsigned GElemBits = 0;
      uint64_t GCount = 0;
      if (!flatElementArray(GV->getValueType(), D, GElemBits, GCount) ||
          GElemBits != ElemBits)
        return 7;
      if (GroupGlobals.size() == ArrayLimit)
        return 11;
      GroupGlobals.insert(GV);
      GroupBytes.push_back(GBytes);
      Bytes += GBytes;
      Work.push_back(GV);
      return 0;
    };

    std::function<unsigned(Value *, SmallPtrSetImpl<Value *> &, unsigned)>
        traceBackward = [&](Value *V, SmallPtrSetImpl<Value *> &Visiting,
                            unsigned Depth) -> unsigned {
      if (Depth > 16 || !Visiting.insert(V).second)
        return 7;
      unsigned Ret = 7;
      if (auto *GV = dyn_cast<GlobalVariable>(V)) {
        Ret = addGlobal(GV);
      } else if (auto *BC = dyn_cast<BitCastOperator>(V)) {
        if (ordinaryPointer(BC->getType())) {
          auto *I = dyn_cast<Instruction>(BC);
          if (!I || allowed(*I))
            Ret = traceBackward(BC->getOperand(0), Visiting, Depth + 1);
        }
      } else if (auto *GEP = dyn_cast<GEPOperator>(V)) {
        if (ordinaryPointer(GEP->getType()) &&
            ordinaryPointer(GEP->getPointerOperandType()) && !GEP->getInRange()) {
          auto *I = dyn_cast<Instruction>(GEP);
          if (!I || allowed(*I))
            Ret = traceBackward(GEP->getPointerOperand(), Visiting, Depth + 1);
        }
      } else if (auto *Sel = dyn_cast<SelectInst>(V)) {
        if (allowed(*Sel) && ordinaryPointer(Sel->getType()) &&
            Sel->getCondition()->getType()->isIntegerTy(1)) {
          if (!GroupSelects.contains(Sel) &&
              GroupSelects.size() == MaxGroupSelects) {
            Ret = 9;
          } else {
            GroupSelects.insert(Sel);
            Work.push_back(Sel);
            Ret = traceBackward(Sel->getTrueValue(), Visiting, Depth + 1);
            if (Ret == 0)
              Ret = traceBackward(Sel->getFalseValue(), Visiting, Depth + 1);
          }
        }
      }
      Visiting.erase(V);
      return Ret;
    };

    if (unsigned R = addGlobal(&Seed))
      return R;

    while (!Work.empty()) {
      Value *V = Work.pop_back_val();
      if (!Seen.insert(V).second)
        continue;
      for (Use &U : V->uses()) {
        User *Usr = U.getUser();
        if (auto *I = dyn_cast<Instruction>(Usr))
          if (!allowed(*I))
            return 7;
        if (auto *GEP = dyn_cast<GEPOperator>(Usr)) {
          if (U.getOperandNo() != 0 || !ordinaryPointer(GEP->getType()) ||
              !ordinaryPointer(GEP->getPointerOperandType()) ||
              GEP->getInRange())
            return 7;
          Work.push_back(Usr);
        } else if (auto *Cast = dyn_cast<BitCastOperator>(Usr)) {
          if (U.getOperandNo() != 0 || !ordinaryPointer(Cast->getType()))
            return 7;
          Work.push_back(Usr);
        } else if (auto *Sel = dyn_cast<SelectInst>(Usr)) {
          if ((U.getOperandNo() != 1 && U.getOperandNo() != 2) ||
              !ordinaryPointer(Sel->getType()) ||
              !Sel->getCondition()->getType()->isIntegerTy(1))
            return 7;
          if (!GroupSelects.contains(Sel) &&
              GroupSelects.size() == MaxGroupSelects)
            return 9;
          GroupSelects.insert(Sel);
          Work.push_back(Usr);
          SmallPtrSet<Value *, 16> Visiting;
          if (unsigned R = traceBackward(Sel->getTrueValue(), Visiting, 0))
            return R;
          if (unsigned R = traceBackward(Sel->getFalseValue(), Visiting, 0))
            return R;
        } else if (auto *L = dyn_cast<LoadInst>(Usr)) {
          if (U.getOperandNo() != 0 || L->isVolatile() || L->isAtomic() ||
              !L->getType()->isIntegerTy(ElemBits) || !memoryMetadata(*L, false))
            return 7;
          if (LoadSet.insert(L).second) {
            if (Loads.size() == ArrayLoads)
              return 9;
            Loads.push_back(L);
          }
        } else {
          return 7;
        }
      }
    }

    if (Loads.empty() || GroupSelects.empty())
      return 10;

    // Verify entry reachability and SSA dominance in every touched function so
    // unreachable-block cycles or non-dominating operands are cleanly rejected.
    auto dominatesUser = [&](Value *Val, Instruction *Usr) -> bool {
      auto *Inst = dyn_cast<Instruction>(Val);
      if (!Inst)
        return true;
      if (Inst->getFunction() != Usr->getFunction())
        return false;
      return getDT(Usr->getFunction()).dominates(Inst, Usr);
    };

    DenseMap<SelectInst *, SelectAccess> SelectMap;
    for (SelectInst *Sel : GroupSelects) {
      DominatorTree &DT = getDT(Sel->getFunction());
      if (!DT.isReachableFromEntry(Sel->getParent()) ||
          !dominatesUser(Sel->getCondition(), Sel))
        return 7;
      SelectAccess SA{Sel, nullptr, 0, {}, nullptr, 0, {}};
      if (!extractGroupAccess(Sel->getTrueValue(), ElemBytes, SA.TrueBase,
                              SA.TrueConstElems, SA.TrueVarTerms) ||
          !extractGroupAccess(Sel->getFalseValue(), ElemBytes, SA.FalseBase,
                              SA.FalseConstElems, SA.FalseVarTerms))
        return 7;
      if (!dominatesUser(SA.TrueBase, Sel) || !dominatesUser(SA.FalseBase, Sel))
        return 7;
      for (const auto &T : SA.TrueVarTerms)
        if (!dominatesUser(T.first, Sel))
          return 7;
      for (const auto &T : SA.FalseVarTerms)
        if (!dominatesUser(T.first, Sel))
          return 7;
      SelectMap[Sel] = std::move(SA);
    }

    // Topological sort of SelectInst DAG (rejects cycles).
    DenseMap<SelectInst *, uint8_t> Color; // 0=unvisited, 1=visiting, 2=done
    std::function<bool(SelectInst *)> dfsTopo = [&](SelectInst *S) -> bool {
      uint8_t C = Color.lookup(S);
      if (C == 2)
        return true;
      if (C == 1)
        return false;
      Color[S] = 1;
      const SelectAccess &SA = SelectMap[S];
      if (auto *TS = dyn_cast<SelectInst>(SA.TrueBase))
        if (!dfsTopo(TS))
          return false;
      if (auto *FS = dyn_cast<SelectInst>(SA.FalseBase))
        if (!dfsTopo(FS))
          return false;
      Color[S] = 2;
      TopoSelects.push_back(SA);
      return true;
    };
    for (SelectInst *Sel : GroupSelects)
      if (!dfsTopo(Sel))
        return 7;

    SmallVector<IndexedLoad, 32> Planned;
    Planned.reserve(Loads.size());
    for (LoadInst *L : Loads) {
      DominatorTree &DT = getDT(L->getFunction());
      if (!DT.isReachableFromEntry(L->getParent()))
        return 7;
      IndexedLoad Entry{L, nullptr, 0, {}};
      if (!extractGroupAccess(L->getPointerOperand(), ElemBytes, Entry.Base,
                              Entry.ConstElems, Entry.VarTerms))
        return 7;
      if (!dominatesUser(Entry.Base, L))
        return 7;
      for (const auto &T : Entry.VarTerms)
        if (!dominatesUser(T.first, L))
          return 7;
      Planned.push_back(std::move(Entry));
    }

    // Conservative budget accounting for select key muxes, closed PHIs, and
    // 3-share indexed loads.
    SmallSetVector<PHINode *, 8> FusiblePhis;
    collectFusiblePhis(
        Planned, ElemBits,
        [&](Function *F) -> DominatorTree & { return getDT(F); },
        [&](Function *F) -> LoopInfo & { return getLI(F); }, FusiblePhis);
    SmallPtrSet<const PHINode *, 8> PhiSet;
    for (PHINode *PN : FusiblePhis)
      PhiSet.insert(PN);

    for (const SelectAccess &SA : TopoSelects) {
      uint64_t Charge =
          24 + 3 * (SA.TrueVarTerms.size() + SA.FalseVarTerms.size());
      PendingGrowth[SA.Sel->getFunction()] += Charge;
      Growth += Charge;
    }
    for (PHINode *PN : FusiblePhis) {
      uint64_t PhiExtra = 0;
      Function *F = PN->getFunction();
      canFuseNodeUsers(PN, PhiExtra, &getDT(F), &getLI(F), &PhiSet);
      uint64_t Charge = 4 + PhiExtra;
      PendingGrowth[F] += Charge;
      Growth += Charge;
    }
    for (const IndexedLoad &Entry : Planned) {
      uint64_t FuseExtra = 0;
      Function *F = Entry.Load->getFunction();
      canFuseNodeUsers(Entry.Load, FuseExtra, &getDT(F), &getLI(F), &PhiSet);
      uint64_t Charge = 24 + 3 * Entry.VarTerms.size() +
                        (isa<SelectInst>(Entry.Base) ? 1 : 0) + FuseExtra;
      PendingGrowth[F] += Charge;
      Growth += Charge;
    }

    if (Used[1] + GroupGlobals.size() > ArrayLimit ||
        Used[2] + Bytes > ModuleBytes ||
        Used[3] + Loads.size() > ModuleLoads ||
        Used[5] + Growth > IndexedModuleGrowth)
      return 11;
    for (const auto &Entry : PendingGrowth)
      if (FunctionUsed.lookup(Entry.first) + Entry.second >
          IndexedFunctionGrowth)
        return 12;

    IndexedLoads = std::move(Planned);
    Global = &Seed;
    UseIndexed = true;
    UseSelectGroup = true;
    IndexedElemBits = ElemBits;
    return 0;
  }

  unsigned plan(GlobalVariable &G, bool WantIndexed = false) {
    Global = nullptr;
    Loads.clear();
    IndexedLoads.clear();
    Copies.clear();
    PendingGrowth.clear();
    GroupGlobals.clear();
    GroupBytes.clear();
    GroupSelects.clear();
    TopoSelects.clear();
    Bytes = Growth = 0;
    UseIndexed = false;
    IndexedByteBacked = false;
    UseSelectGroup = false;
    IndexedElemBits = 0;
    IndexedElemCount = 0;
    if (Reason)
      return Reason;
    if (G.getMetadata(Marker))
      return 1;
    if (Startup.contains(&G))
      return 6;
    if (!storage(G, M.getDataLayout(), Bytes))
      return 5;
    bool SawSelect = false;
    SmallVector<Value *, 32> Work{&G};
    SmallPtrSet<Value *, 32> Seen;
    while (!Work.empty()) {
      Value *V = Work.pop_back_val();
      if (!Seen.insert(V).second)
        continue;
      for (Use &U : V->uses()) {
        User *User = U.getUser();
        if (auto *I = dyn_cast<Instruction>(User))
          if (!allowed(*I))
            return 7;
        if (auto *GEP = dyn_cast<GEPOperator>(User)) {
          if (U.getOperandNo() != 0 || !ordinaryPointer(GEP->getType()) ||
              !ordinaryPointer(GEP->getPointerOperandType()) || GEP->getInRange())
            return 7;
          Work.push_back(User);
        } else if (auto *Cast = dyn_cast<BitCastOperator>(User)) {
          if (U.getOperandNo() != 0 || !ordinaryPointer(Cast->getType()))
            return 7;
          Work.push_back(User);
        } else if (auto *L = dyn_cast<LoadInst>(User)) {
          Type *T = L->getType();
          if (U.getOperandNo() != 0 || L->isVolatile() || L->isAtomic() ||
              !(T->isIntegerTy(8) || T->isIntegerTy(16) || T->isIntegerTy(32) ||
                T->isIntegerTy(64)) || !memoryMetadata(*L, false))
            return 7;
          if (Loads.size() == ArrayLoads)
            return 9;
          Loads.push_back(L);
          PendingGrowth[L->getFunction()] += 2;
          Growth += 2;
        } else if (auto *C = dyn_cast<MemCpyInst>(User)) {
          if (U.getOperandNo() != 1)
            return 7;
          if (unsigned R = copy(*C, G))
            return R;
        } else {
          if (isa<SelectInst>(User))
            SawSelect = true;
          return WantIndexed && SawSelect ? planSelectGroup(G) : 7;
        }
      }
    }
    bool HasRead = !Loads.empty();
    for (const CopySite &Site : Copies)
      HasRead |= Site.Length != 0;
    if (!HasRead)
      return 10;
    unsigned ElemBits = 0;
    uint64_t ElemCount = 0;
    if (WantIndexed && Copies.empty() && !Loads.empty() &&
        flatElementArray(G.getValueType(), M.getDataLayout(), ElemBits, ElemCount)) {
      bool ByteBackedScalar = false;
      if (ElemBits == 8 && M.getDataLayout().isLittleEndian()) {
        Type *FirstLoadTy = Loads[0]->getType();
        if (FirstLoadTy->isIntegerTy(16) || FirstLoadTy->isIntegerTy(32) ||
            FirstLoadTy->isIntegerTy(64)) {
          unsigned LoadBits = FirstLoadTy->getIntegerBitWidth();
          unsigned LoadBytes = LoadBits / 8;
          if (ElemCount % LoadBytes == 0 && ElemCount / LoadBytes >= 2) {
            ElemBits = LoadBits;
            ElemCount /= LoadBytes;
            ByteBackedScalar = true;
          }
        }
      }
      unsigned ElemBytes = ElemBits / 8;
      bool AllOk = true;
      SmallVector<IndexedLoad, 32> Planned;
      Planned.reserve(Loads.size());
      for (LoadInst *L : Loads) {
        if (!L->getType()->isIntegerTy(ElemBits)) {
          AllOk = false;
          break;
        }
        IndexedLoad Entry{L, &G, 0, {}};
        if (!extractElementIndex(L->getPointerOperand(), G, M.getDataLayout(),
                                 ElemBytes, Entry.ConstElems, Entry.VarTerms)) {
          AllOk = false;
          break;
        }
        Planned.push_back(std::move(Entry));
      }
      if (AllOk) {
        // Check if 3-share indexed growth fits within indexed function/module budgets.
        SmallSetVector<PHINode *, 8> FusiblePhis;
        collectFusiblePhis(
            Planned, ElemBits,
            [&](Function *F) -> DominatorTree & { return getDT(F); },
            [&](Function *F) -> LoopInfo & { return getLI(F); }, FusiblePhis);
        SmallPtrSet<const PHINode *, 8> PhiSet;
        for (PHINode *PN : FusiblePhis)
          PhiSet.insert(PN);

        uint64_t ExtraTotal = 0;
        DenseMap<Function *, uint64_t> IndexedPending = PendingGrowth;
        SmallPtrSet<Function *, 8> HoistedFns;
        bool HasPerm = ElemCount >= 2;
        for (PHINode *PN : FusiblePhis) {
          uint64_t PhiExtra = 0;
          Function *F = PN->getFunction();
          canFuseNodeUsers(PN, PhiExtra, &getDT(F), &getLI(F), &PhiSet);
          uint64_t Charge = 4 + PhiExtra;
          IndexedPending[F] += Charge;
          ExtraTotal += Charge;
        }
        for (const IndexedLoad &Entry : Planned) {
          // Entry-hoisted blinded keys charged once per function; per-load
          // 3-share schedule + optional permutation + consumer-fusion delta.
          uint64_t FuseExtra = 0;
          Function *F = Entry.Load->getFunction();
          canFuseNodeUsers(Entry.Load, FuseExtra, &getDT(F), &getLI(F), &PhiSet);
          uint64_t Hoist = HoistedFns.insert(F).second ? (HasPerm ? 32 : 20) : 0;
          uint64_t PermCost = HasPerm ? 5 : 0;
          uint64_t Extra =
              Hoist + 17 + PermCost + 3 * Entry.VarTerms.size() + FuseExtra;
          IndexedPending[F] += Extra;
          ExtraTotal += Extra;
        }
        bool Fits = Used[5] + Growth + ExtraTotal <= IndexedModuleGrowth;
        for (const auto &E : IndexedPending) {
          if (FunctionUsed.lookup(E.first) + E.second > IndexedFunctionGrowth)
            Fits = false;
        }
        if (Fits) {
          UseIndexed = true;
          IndexedByteBacked = ByteBackedScalar;
          IndexedElemBits = ElemBits;
          IndexedElemCount = ElemCount;
          IndexedLoads = std::move(Planned);
          PendingGrowth = std::move(IndexedPending);
          Growth += ExtraTotal;
        }
      }
    }
    uint64_t MaxModG = UseIndexed ? IndexedModuleGrowth : ModuleGrowth;
    uint64_t MaxFnG = UseIndexed ? IndexedFunctionGrowth : FunctionGrowth;
    if (Used[1] == ArrayLimit || Used[2] + Bytes > ModuleBytes ||
        Used[3] + Loads.size() > ModuleLoads || Used[4] + Copies.size() > ModuleCopies ||
        Used[5] + Growth > MaxModG)
      return 11;
    for (const auto &Entry : PendingGrowth)
      if (FunctionUsed.lookup(Entry.first) + Entry.second > MaxFnG)
        return 12;
    Global = &G;
    GroupGlobals.insert(&G);
    GroupBytes.push_back(Bytes);
    return 0;
  }

  bool materialize(uint8_t Key, Decode Decoder, void *Opaque, int64_t *Added) {
    if (!Global || !Key || !Decoder)
      return false;
    LLVMContext &C = M.getContext();
    MDNode *Scalar = kind(C, "scalar"), *Copy = kind(C, "copy"),
           *Generated = kind(C, "generated");
    uint64_t Mask = uint64_t(Key) * UINT64_C(0x0101010101010101);
    int64_t Instructions = 0;
    for (LoadInst *L : Loads) {
      IRBuilder<> B(L);
      auto *Cipher = cast<LoadInst>(L->clone());
      B.Insert(Cipher, "array.cipher");
      Cipher->setMetadata(Marker, Scalar);
      LLVMValueRef Raw = Decoder(Opaque, wrap(L), wrap(Cipher), Mask);
      if (!Raw)
        return false;
      auto *Plain = cast<Instruction>(unwrap(Raw));
      Plain->setDebugLoc(L->getDebugLoc());
      if (auto *Barrier = dyn_cast<Instruction>(Plain->getOperand(0)))
        Barrier->setDebugLoc(L->getDebugLoc());
      L->replaceAllUsesWith(Plain);
      Plain->takeName(L);
      L->eraseFromParent();
      Instructions += 2;
    }
    for (const CopySite &Site : Copies) {
      MemCpyInst *Call = Site.Call;
      IRBuilder<NoFolder> B(Call);
      B.SetCurrentDebugLocation(Call->getDebugLoc());
      uint64_t Offset = 0;
      for (unsigned Width : {8, 4, 2, 1}) {
        while (Site.Length - Offset >= Width) {
          // The convenience accessors strip casts, including address spaces.
          // Reuse the exact evaluated operands and their alignment promises.
          Value *Source = Call->getRawSource(), *Dest = Call->getRawDest();
          if (Offset) {
            auto *Index = ConstantInt::get(M.getDataLayout().getIndexType(Source->getType()), Offset);
            Source = B.CreateGEP(B.getInt8Ty(), Source, Index, "array.source");
            Dest = B.CreateGEP(B.getInt8Ty(), Dest, Index, "array.dest");
            cast<Instruction>(Source)->setMetadata(Marker, Generated);
            cast<Instruction>(Dest)->setMetadata(Marker, Generated);
            Instructions += 2;
          }
          auto *Load = B.CreateAlignedLoad(B.getIntNTy(Width * 8), Source,
              commonAlignment(Call->getSourceAlign().valueOrOne(), Offset), "array.cipher");
          Load->copyMetadata(*Call);
          Load->setMetadata(Marker, Copy);
          LLVMValueRef Raw = Decoder(Opaque, wrap(Call), wrap(Load), Mask);
          if (!Raw)
            return false;
          auto *Plain = cast<Instruction>(unwrap(Raw));
          Plain->setDebugLoc(Call->getDebugLoc());
          if (auto *Barrier = dyn_cast<Instruction>(Plain->getOperand(0)))
            Barrier->setDebugLoc(Call->getDebugLoc());
          auto *Store = B.CreateAlignedStore(Plain, Dest,
              commonAlignment(Call->getDestAlign().valueOrOne(), Offset));
          Store->copyMetadata(*Call);
          Store->setMetadata(Marker, Generated);
          Instructions += 4;
          Offset += Width;
        }
      }
      Call->eraseFromParent();
      --Instructions;
    }
    // Commit the immutable initializer only after all decoder callbacks succeed.
    // On callback failure the Rust caller returns an error, never output IR.
    Global->setInitializer(encode(Global->getInitializer(), Key));
    Global->setMetadata(Marker, numbers(C, {1, Bytes, Loads.size(), Copies.size(), Growth}));
    ++Used[1];
    Used[2] += Bytes;
    Used[3] += Loads.size();
    Used[4] += Copies.size();
    Used[5] += Growth;
    auto *N = M.getOrInsertNamedMetadata(Budget);
    N->clearOperands();
    N->addOperand(numbers(C, Used));
    for (const auto &Entry : PendingGrowth) {
      uint64_t Total = FunctionUsed[Entry.first] += Entry.second;
      Entry.first->setMetadata(Budget, numbers(C, {1, Total}));
    }
    Added[0] = Bytes;
    Added[1] = Loads.size();
    Added[2] = Copies.size();
    Added[3] = Instructions;
    Global = nullptr;
    return true;
  }

  bool materializeIndexed(const IndexedKey &Key, BarrierFn Barrier, void *Opaque,
                          int64_t *Added) {
    if (!Global || !UseIndexed || !Barrier)
      return false;
    LLVMContext &C = M.getContext();
    MDNode *Scalar = kind(C, "scalar");
    Type *I64 = Type::getInt64Ty(C);
    Type *ElemTy = Type::getIntNTy(C, IndexedElemBits);
    unsigned ElemBytes = IndexedElemBits / 8;
    uint64_t MaskW = (IndexedElemBits == 64)
                         ? ~UINT64_C(0)
                         : ((UINT64_C(1) << IndexedElemBits) - 1);
    IndexedPlan Plan =
        deriveIndexedPlan(Key, IndexedElemCount, IndexedElemBits,
                          /*AllowPerm=*/true);
    int64_t Instructions = 0;

    SmallSetVector<PHINode *, 8> FusiblePhis;
    collectFusiblePhis(
        IndexedLoads, IndexedElemBits,
        [&](Function *F) -> DominatorTree & { return getDT(F); },
        [&](Function *F) -> LoopInfo & { return getLI(F); }, FusiblePhis);
    SmallPtrSet<const PHINode *, 8> PhiSet;
    for (PHINode *PN : FusiblePhis)
      PhiSet.insert(PN);

    DenseMap<PHINode *, ShareTriple> PhiShares;
    for (PHINode *PN : FusiblePhis) {
      IRBuilder<NoFolder> PB(PN);
      PB.SetCurrentDebugLocation(PN->getDebugLoc());
      unsigned N = PN->getNumIncomingValues();
      auto *P0 = PB.CreatePHI(ElemTy, N, "array.phi.s0");
      auto *P1 = PB.CreatePHI(ElemTy, N, "array.phi.s1");
      auto *P2 = PB.CreatePHI(ElemTy, N, "array.phi.s2");
      auto *PBias = PB.CreatePHI(ElemTy, N, "array.phi.bias");
      Instructions += 4;
      PhiShares[PN] = ShareTriple{P0, P1, P2, PBias, Plan.RotA, Plan.RotB};
    }

    struct FnBlindKeys {
      Value *K0 = nullptr;
      Value *K1 = nullptr;
      Value *M2 = nullptr;
      Value *B0 = nullptr;
      Value *MulInv = nullptr;
      Value *PermXor = nullptr;
      Value *PermMul = nullptr;
      Value *PermStride = nullptr;
      Value *PermAdd = nullptr;
    };
    DenseMap<Function *, FnBlindKeys> HoistedKeys;

    auto getOrCreateFnKeys = [&](Function *F, FnBlindKeys &Out) -> bool {
      auto It = HoistedKeys.find(F);
      if (It != HoistedKeys.end()) {
        Out = It->second;
        return true;
      }
      BasicBlock &EntryBB = F->getEntryBlock();
      Instruction *Anchor = &*EntryBB.getFirstInsertionPt();
      while (isa<AllocaInst>(Anchor) && Anchor->getNextNode())
        Anchor = Anchor->getNextNode();
      IRBuilder<NoFolder> EB(Anchor);
      LLVMValueRef RawRoot =
          Barrier(Opaque, wrap(Anchor), wrap(ConstantInt::get(I64, Plan.Root)));
      if (!RawRoot)
        return false;
      Value *OpaqueRoot = unwrap(RawRoot);
      ++Instructions;
      LLVMValueRef RawMul = Barrier(Opaque, wrap(Anchor),
                                    wrap(ConstantInt::get(I64, Plan.KeyMul)));
      if (!RawMul)
        return false;
      Value *OpaqueMul = unwrap(RawMul);
      ++Instructions;

      auto MarkArrayInst = [&](Value *V) {
        if (auto *Inst = dyn_cast<Instruction>(V))
          Inst->setMetadata(Marker, Scalar);
      };
      Value *EffRoot = OpaqueRoot;
      Value *EffMul = OpaqueMul;
      if (Value *Z = emitDecompilerOpaqueZero(
              EB, *F, Plan.Root ^ Plan.KeyMul, Barrier, Opaque, Anchor, Scalar,
              Instructions)) {
        uint64_t MixR =
            splitMix64(Plan.Root ^ UINT64_C(0x3c6ef372fe94f82b)) | UINT64_C(1);
        uint64_t MixM =
            splitMix64(Plan.KeyMul ^ UINT64_C(0xa54ff53a5f1d36f1)) | UINT64_C(1);
        Value *PR = EB.CreateMul(Z, ConstantInt::get(I64, MixR), "array.key.zpr");
        Value *PM = EB.CreateMul(Z, ConstantInt::get(I64, MixM), "array.key.zpm");
        EffRoot = EB.CreateXor(OpaqueRoot, PR, "array.key.zr");
        EffMul = EB.CreateXor(OpaqueMul, PM, "array.key.zm");
        MarkArrayInst(PR);
        MarkArrayInst(PM);
        MarkArrayInst(EffRoot);
        MarkArrayInst(EffMul);
        Instructions += 4;
      }
      auto StepState = [&](Value *St, unsigned Shift) -> Value * {
        Value *Sh =
            EB.CreateLShr(St, ConstantInt::get(I64, Shift), "array.key.rs");
        Value *Xr = EB.CreateXor(St, Sh, "array.key.rx");
        Value *Nx = EB.CreateMul(Xr, EffMul, "array.key.rm");
        MarkArrayInst(Sh);
        MarkArrayInst(Xr);
        MarkArrayInst(Nx);
        Instructions += 3;
        return Nx;
      };
      // Tier 21/36 nonlinear rolling key state: each hoisted key uses an
      // independent xorshift+mul state derived from two opaque barriers
      // perturbed by a pure decompiler-opaque zero so neither LLVM opt -O3
      // nor native decompilers can fold the key schedule into plaintext.
      uint64_t S0 = Plan.Root;
      uint64_t S1 = advanceKeyState(S0, Plan.KeyMul, 19);
      uint64_t S2 = advanceKeyState(S1, Plan.KeyMul, 23);
      uint64_t S3 = advanceKeyState(S2, Plan.KeyMul, 17);
      uint64_t S4 = advanceKeyState(S3, Plan.KeyMul, 21);
      Value *St0 = EffRoot;
      Value *St1 = StepState(St0, 19);
      Value *St2 = StepState(St1, 23);
      Value *St3 = StepState(St2, 17);
      Value *St4 = StepState(St3, 21);

      FnBlindKeys FK;
      FK.K0 = EB.CreateXor(St0, ConstantInt::get(I64, Key.K0 ^ S0),
                           "array.key.k0");
      FK.K1 = EB.CreateXor(St1, ConstantInt::get(I64, Key.K1 ^ S1),
                           "array.key.k1");
      FK.M2 = EB.CreateXor(St2, ConstantInt::get(I64, Plan.M2 ^ S2),
                           "array.key.m2");
      FK.B0 = EB.CreateXor(St3, ConstantInt::get(I64, Key.B0 ^ S3),
                           "array.key.b0");
      MarkArrayInst(FK.K0);
      MarkArrayInst(FK.K1);
      MarkArrayInst(FK.M2);
      MarkArrayInst(FK.B0);
      Instructions += 4;
      Value *RootW = St4;
      if (IndexedElemBits < 64) {
        RootW = EB.CreateTrunc(St4, ElemTy, "array.key.rt");
        MarkArrayInst(RootW);
        ++Instructions;
      }
      FK.MulInv = EB.CreateXor(
          RootW, ConstantInt::get(ElemTy, (Key.MulInv ^ S4) & MaskW),
          "array.key.mi");
      MarkArrayInst(FK.MulInv);
      ++Instructions;

      if (Plan.HasPerm) {
        uint64_t S5 = advanceKeyState(S4, Plan.KeyMul, 19);
        uint64_t S6 = advanceKeyState(S5, Plan.KeyMul, 23);
        Value *St5 = StepState(St4, 19);
        Value *St6 = StepState(St5, 23);
        if (Plan.IsPow2) {
          uint64_t S7 = advanceKeyState(S6, Plan.KeyMul, 17);
          Value *St7 = StepState(St6, 17);
          FK.PermXor = EB.CreateXor(
              St5, ConstantInt::get(I64, Plan.PermXor ^ S5), "array.perm.x");
          FK.PermMul = EB.CreateXor(
              St6, ConstantInt::get(I64, Plan.PermMul ^ S6), "array.perm.m");
          FK.PermAdd = EB.CreateXor(
              St7, ConstantInt::get(I64, Plan.PermAdd ^ S7), "array.perm.a");
          MarkArrayInst(FK.PermXor);
          MarkArrayInst(FK.PermMul);
          MarkArrayInst(FK.PermAdd);
          Instructions += 3;
        } else {
          FK.PermStride = EB.CreateXor(
              St5, ConstantInt::get(I64, Plan.PermStride ^ S5),
              "array.perm.s");
          FK.PermAdd = EB.CreateXor(
              St6, ConstantInt::get(I64, Plan.PermAdd ^ S6), "array.perm.a");
          MarkArrayInst(FK.PermStride);
          MarkArrayInst(FK.PermAdd);
          Instructions += 2;
        }
      }
      HoistedKeys[F] = FK;
      Out = FK;
      return true;
    };

    Align PermAlign = commonAlignment(Global->getAlign().valueOrOne(), ElemBytes);
    bool WrappedStruct = isa<StructType>(Global->getValueType());
    Type *I32 = Type::getInt32Ty(C);
    DenseMap<LoadInst *, ShareTriple> LoadShares;

    for (const IndexedLoad &Entry : IndexedLoads) {
      LoadInst *L = Entry.Load;
      Function *LF = L->getFunction();
      FnBlindKeys FK;
      if (!getOrCreateFnKeys(LF, FK))
        return false;

      IRBuilder<NoFolder> B(L);
      B.SetCurrentDebugLocation(L->getDebugLoc());

      // Reconstruct the 64-bit logical element index from the GEP chain without ptrtoint.
      Value *IdxVal = ConstantInt::get(I64, static_cast<uint64_t>(Entry.ConstElems));
      bool HasDynamicIdx = false;
      for (const auto &Term : Entry.VarTerms) {
        Value *V = Term.first;
        if (V->getType() != I64) {
          V = B.CreateSExtOrTrunc(V, I64, "array.idx.ext");
          ++Instructions;
        }
        if (Term.second != 1) {
          V = B.CreateMul(V, ConstantInt::get(I64, static_cast<uint64_t>(Term.second)),
                          "array.idx.scale");
          ++Instructions;
        }
        if (!HasDynamicIdx && Entry.ConstElems == 0) {
          IdxVal = V;
        } else {
          IdxVal = B.CreateAdd(IdxVal, V, "array.idx.sum");
          ++Instructions;
        }
        HasDynamicIdx = true;
      }

      LoadInst *Cipher = nullptr;
      if (Plan.HasPerm) {
        Value *PhysIdx = nullptr;
        if (Plan.IsPow2) {
          Value *PX = B.CreateXor(IdxVal, FK.PermXor, "array.p.xor");
          Value *PM = B.CreateMul(PX, FK.PermMul, "array.p.mul");
          Value *PA = B.CreateAdd(PM, FK.PermAdd, "array.p.add");
          PhysIdx = B.CreateAnd(PA, ConstantInt::get(I64, Plan.ElemCount - 1),
                                "array.p.idx");
          Instructions += 4;
        } else {
          Value *PM = B.CreateMul(IdxVal, FK.PermStride, "array.p.mul");
          Value *PA = B.CreateAdd(PM, FK.PermAdd, "array.p.add");
          PhysIdx = B.CreateURem(PA, ConstantInt::get(I64, Plan.ElemCount),
                                 "array.p.idx");
          Instructions += 3;
        }
        Value *PermPtr = nullptr;
        if (IndexedByteBacked) {
          PermPtr = B.CreateInBoundsGEP(ElemTy, Global, {PhysIdx}, "array.p.ptr");
        } else if (WrappedStruct) {
          PermPtr = B.CreateInBoundsGEP(
              Global->getValueType(), Global,
              {ConstantInt::get(I32, 0), ConstantInt::get(I32, 0), PhysIdx},
              "array.p.ptr");
        } else {
          PermPtr = B.CreateInBoundsGEP(
              Global->getValueType(), Global,
              {ConstantInt::get(I64, 0), PhysIdx}, "array.p.ptr");
        }
        ++Instructions;
        Cipher = B.CreateAlignedLoad(ElemTy, PermPtr, PermAlign, "array.cipher");
        Cipher->copyMetadata(*L);
        Cipher->setMetadata(LLVMContext::MD_range, nullptr);
        Cipher->setMetadata(Marker, Scalar);
      } else {
        Cipher = cast<LoadInst>(L->clone());
        B.Insert(Cipher, "array.cipher");
        Cipher->setMetadata(LLVMContext::MD_range, nullptr);
        Cipher->setMetadata(Marker, Scalar);
      }

      LLVMValueRef RawOpaque = Barrier(Opaque, wrap(L), wrap(Cipher));
      if (!RawOpaque)
        return false;
      auto *OpaqueCipher = cast<Instruction>(unwrap(RawOpaque));
      OpaqueCipher->setDebugLoc(L->getDebugLoc());
      ++Instructions;

      // 3-share nonlinear blinded multiply-xorshift keystream over logical IdxVal.
      Value *IdxK1 = B.CreateMul(IdxVal, FK.K1, "array.ks.mul");
      Value *State0 = B.CreateAdd(FK.K0, IdxK1, "array.ks.st");
      Value *Shr0 = B.CreateLShr(State0, ConstantInt::get(I64, 17), "array.ks.s0");
      Value *X0 = B.CreateXor(State0, Shr0, "array.ks.x0");
      Value *State1 = B.CreateMul(X0, FK.M2, "array.ks.st1");
      Value *Shr17 = B.CreateLShr(State1, ConstantInt::get(I64, 17), "array.ks.s17");
      Value *X1_64 = B.CreateXor(State1, Shr17, "array.ks.x1");
      Value *Bias64 = B.CreateAdd(State1, FK.B0, "array.ks.b");
      Value *BShr17 = B.CreateLShr(Bias64, ConstantInt::get(I64, 17), "array.ks.bs17");
      Value *X2_64 = B.CreateXor(Bias64, BShr17, "array.ks.x2");
      Instructions += 10;

      Value *XMask1 = X1_64;
      Value *XMask2 = X2_64;
      Value *Bias = Bias64;
      if (IndexedElemBits < 64) {
        XMask1 = B.CreateTrunc(X1_64, ElemTy, "array.ks.xm1");
        XMask2 = B.CreateTrunc(X2_64, ElemTy, "array.ks.xm2");
        Bias = B.CreateTrunc(Bias64, ElemTy, "array.ks.bt");
        Instructions += 3;
      }

      Value *Unb = B.CreateSub(OpaqueCipher, Bias, "array.unb");
      Value *S0 = B.CreateMul(Unb, FK.MulInv, "array.s0");
      Instructions += 2;
      LoadShares[L] = ShareTriple{S0, XMask1, XMask2, Bias, Plan.RotA, Plan.RotB};
    }

    for (PHINode *PN : FusiblePhis) {
      const ShareTriple &PSh = PhiShares[PN];
      auto *P0 = cast<PHINode>(PSh.S0);
      auto *P1 = cast<PHINode>(PSh.S1);
      auto *P2 = cast<PHINode>(PSh.S2);
      auto *PBias = cast<PHINode>(PSh.Bias);
      for (unsigned I = 0; I != PN->getNumIncomingValues(); ++I) {
        BasicBlock *BB = PN->getIncomingBlock(I);
        Value *Inc = PN->getIncomingValue(I);
        const ShareTriple &IncSh =
            isa<PHINode>(Inc) ? PhiShares[cast<PHINode>(Inc)]
                              : LoadShares[cast<LoadInst>(Inc)];
        P0->addIncoming(IncSh.S0, BB);
        P1->addIncoming(IncSh.S1, BB);
        P2->addIncoming(IncSh.S2, BB);
        PBias->addIncoming(IncSh.Bias, BB);
      }
    }

    SmallPtrSet<Instruction *, 32> ProtectedBatch;
    for (const IndexedLoad &Entry : IndexedLoads)
      ProtectedBatch.insert(Entry.Load);
    for (PHINode *PN : FusiblePhis)
      ProtectedBatch.insert(PN);
    for (const IndexedLoad &Entry : IndexedLoads) {
      LoadInst *L = Entry.Load;
      Function *LF = L->getFunction();
      emitFusedOrPlain(L, LoadShares[L], Instructions, &getDT(LF), &getLI(LF),
                       &PhiSet, ProtectedBatch, /*EraseSrc=*/false);
    }
    for (PHINode *PN : FusiblePhis) {
      Function *PF = PN->getFunction();
      emitFusedOrPlain(PN, PhiShares[PN], Instructions, &getDT(PF), &getLI(PF),
                       &PhiSet, ProtectedBatch, /*EraseSrc=*/false);
    }
    for (PHINode *PN : FusiblePhis) {
      PN->eraseFromParent();
      --Instructions;
    }
    for (const IndexedLoad &Entry : IndexedLoads) {
      Entry.Load->eraseFromParent();
    }

    Global->setInitializer(encodeIndexedArray(Global->getInitializer(),
                                              IndexedElemBits, Key,
                                              /*AllowPerm=*/true));
    Global->setMetadata(Marker, numbers(C, {1, Bytes, Loads.size(), Copies.size(), Growth}));
    ++Used[1];
    Used[2] += Bytes;
    Used[3] += Loads.size();
    Used[4] += Copies.size();
    Used[5] += Growth;
    auto *N = M.getOrInsertNamedMetadata(Budget);
    N->clearOperands();
    N->addOperand(numbers(C, Used));
    for (const auto &Entry : PendingGrowth) {
      uint64_t Total = FunctionUsed[Entry.first] += Entry.second;
      Entry.first->setMetadata(Budget, numbers(C, {1, Total}));
    }
    Added[0] = Bytes;
    Added[1] = Loads.size();
    Added[2] = Copies.size();
    Added[3] = Instructions;
    Global = nullptr;
    UseIndexed = false;
    IndexedByteBacked = false;
    UseSelectGroup = false;
    return true;
  }

  bool materializeIndexedGroup(ArrayRef<IndexedKey> Keys, BarrierFn Barrier,
                               void *Opaque, int64_t *Added) {
    if (!Global || !UseIndexed || !UseSelectGroup || !Barrier ||
        Keys.size() != GroupGlobals.size())
      return false;
    LLVMContext &C = M.getContext();
    MDNode *Scalar = kind(C, "scalar");
    Type *I64 = Type::getInt64Ty(C);
    Type *ElemTy = Type::getIntNTy(C, IndexedElemBits);
    unsigned ElemBytes = IndexedElemBits / 8;
    uint64_t MaskW = (IndexedElemBits == 64)
                         ? ~UINT64_C(0)
                         : ((UINT64_C(1) << IndexedElemBits) - 1);
    int64_t Instructions = 0;

    SmallVector<uint64_t, 8> GroupCounts;
    bool AllPermOk = true;
    uint64_t FirstCount = 0;
    bool AllSamePow2 = true;
    Align GroupPermAlign(ElemBytes);
    for (size_t I = 0; I != GroupGlobals.size(); ++I) {
      unsigned Bits = 0;
      uint64_t Count = 0;
      flatElementArray(GroupGlobals[I]->getValueType(), M.getDataLayout(), Bits,
                       Count);
      GroupCounts.push_back(Count);
      if (Count < 2)
        AllPermOk = false;
      if (I == 0) {
        FirstCount = Count;
        if (Count < 2 || (Count & (Count - 1)) != 0)
          AllSamePow2 = false;
      } else if (Count != FirstCount) {
        AllSamePow2 = false;
      }
      Align GA = commonAlignment(GroupGlobals[I]->getAlign().valueOrOne(),
                                 ElemBytes);
      if (GA < GroupPermAlign)
        GroupPermAlign = GA;
    }
    bool ForceModN = AllPermOk && !AllSamePow2;

    IndexedPlan GroupRefPlan = deriveIndexedPlan(
        Keys[0], GroupCounts[0], IndexedElemBits, AllPermOk, ForceModN);

    SmallSetVector<PHINode *, 8> FusiblePhis;
    collectFusiblePhis(
        IndexedLoads, IndexedElemBits,
        [&](Function *F) -> DominatorTree & { return getDT(F); },
        [&](Function *F) -> LoopInfo & { return getLI(F); }, FusiblePhis);
    SmallPtrSet<const PHINode *, 8> PhiSet;
    for (PHINode *PN : FusiblePhis)
      PhiSet.insert(PN);

    DenseMap<PHINode *, ShareTriple> PhiShares;
    for (PHINode *PN : FusiblePhis) {
      IRBuilder<NoFolder> PB(PN);
      PB.SetCurrentDebugLocation(PN->getDebugLoc());
      unsigned N = PN->getNumIncomingValues();
      auto *P0 = PB.CreatePHI(ElemTy, N, "array.phi.s0");
      auto *P1 = PB.CreatePHI(ElemTy, N, "array.phi.s1");
      auto *P2 = PB.CreatePHI(ElemTy, N, "array.phi.s2");
      auto *PBias = PB.CreatePHI(ElemTy, N, "array.phi.bias");
      Instructions += 4;
      PhiShares[PN] =
          ShareTriple{P0, P1, P2, PBias, GroupRefPlan.RotA, GroupRefPlan.RotB};
    }

    DenseMap<GlobalVariable *, SelectRuntimeKeys> GlobalKeys;
    for (size_t I = 0; I != GroupGlobals.size(); ++I) {
      const IndexedKey &K = Keys[I];
      IndexedPlan P = deriveIndexedPlan(K, GroupCounts[I], IndexedElemBits,
                                        AllPermOk, ForceModN);
      uint64_t S0 = P.Root;
      uint64_t S1 = advanceKeyState(S0, P.KeyMul, 19);
      uint64_t S2 = advanceKeyState(S1, P.KeyMul, 23);
      uint64_t S3 = advanceKeyState(S2, P.KeyMul, 17);
      uint64_t S4 = advanceKeyState(S3, P.KeyMul, 21);
      uint64_t S5 = advanceKeyState(S4, P.KeyMul, 19);
      uint64_t S6 = advanceKeyState(S5, P.KeyMul, 23);
      uint64_t S7 = advanceKeyState(S6, P.KeyMul, 17);
      GlobalKeys[GroupGlobals[I]] = SelectRuntimeKeys{
          GroupGlobals[I],
          nullptr,
          ConstantInt::get(I64, P.Root),
          ConstantInt::get(I64, P.KeyMul),
          ConstantInt::get(I64, K.K0 ^ S0),
          ConstantInt::get(I64, K.K1 ^ S1),
          ConstantInt::get(I64, P.M2 ^ S2),
          ConstantInt::get(I64, K.B0 ^ S3),
          ConstantInt::get(ElemTy, (K.MulInv ^ S4) & MaskW),
          AllSamePow2 ? ConstantInt::get(I64, P.PermXor ^ S5) : nullptr,
          AllSamePow2 ? ConstantInt::get(I64, P.PermMul ^ S6) : nullptr,
          ForceModN ? ConstantInt::get(I64, P.PermStride ^ S5) : nullptr,
          AllSamePow2
              ? ConstantInt::get(I64, P.PermAdd ^ S7)
              : (ForceModN ? ConstantInt::get(I64, P.PermAdd ^ S6) : nullptr),
          ForceModN ? ConstantInt::get(I64, P.ElemCount ^ S7) : nullptr,
      };
    }

    DenseMap<SelectInst *, SelectRuntimeKeys> SelectKeys;
    auto keysFor = [&](Value *Base) -> const SelectRuntimeKeys & {
      if (auto *Sel = dyn_cast<SelectInst>(Base))
        return SelectKeys[Sel];
      return GlobalKeys[cast<GlobalVariable>(Base)];
    };

    auto buildIdx = [&](IRBuilder<NoFolder> &B, Value *BaseIdx,
                        int64_t ConstElems,
                        ArrayRef<std::pair<Value *, int64_t>> Terms) -> Value * {
      Value *IdxVal = BaseIdx;
      if (ConstElems != 0) {
        Value *CVal =
            ConstantInt::get(I64, static_cast<uint64_t>(ConstElems));
        if (!IdxVal) {
          IdxVal = CVal;
        } else {
          IdxVal = B.CreateAdd(IdxVal, CVal, "array.idx.cadd");
          ++Instructions;
        }
      }
      for (const auto &Term : Terms) {
        Value *V = Term.first;
        if (V->getType() != I64) {
          V = B.CreateSExtOrTrunc(V, I64, "array.idx.ext");
          ++Instructions;
        }
        if (Term.second != 1) {
          V = B.CreateMul(
              V, ConstantInt::get(I64, static_cast<uint64_t>(Term.second)),
              "array.idx.scale");
          ++Instructions;
        }
        if (!IdxVal) {
          IdxVal = V;
        } else {
          IdxVal = B.CreateAdd(IdxVal, V, "array.idx.sum");
          ++Instructions;
        }
      }
      return IdxVal; // nullptr means constant 0
    };

    DenseMap<SelectInst *, Instruction *> SelectAfterAnchor;
    for (const SelectAccess &SA : TopoSelects) {
      SelectInst *Sel = SA.Sel;
      IRBuilder<NoFolder> B(Sel);
      B.SetCurrentDebugLocation(Sel->getDebugLoc());
      // Freeze the condition once so the pointer select and all key/offset
      // selects observe the exact same bit even when the condition is undef.
      Value *FrozenCond =
          B.CreateFreeze(Sel->getCondition(), "array.sel.cond");
      Sel->setCondition(FrozenCond);
      ++Instructions;

      const SelectRuntimeKeys &TK = keysFor(SA.TrueBase);
      const SelectRuntimeKeys &FK = keysFor(SA.FalseBase);

      Instruction *AfterSel = Sel->getNextNode();
      B.SetInsertPoint(AfterSel);
      Value *BasePtr = Sel;
      if (SA.TrueConstElems != 0 || !SA.TrueVarTerms.empty() ||
          SA.FalseConstElems != 0 || !SA.FalseVarTerms.empty() ||
          TK.BasePtr != Sel->getTrueValue() ||
          FK.BasePtr != Sel->getFalseValue()) {
        BasePtr =
            B.CreateSelect(FrozenCond, TK.BasePtr, FK.BasePtr, "array.sel.ptr");
        ++Instructions;
      }
      Value *TrueIdx =
          buildIdx(B, TK.BaseIdx, SA.TrueConstElems, SA.TrueVarTerms);
      Value *FalseIdx =
          buildIdx(B, FK.BaseIdx, SA.FalseConstElems, SA.FalseVarTerms);
      Value *BaseIdx = nullptr;
      if (TrueIdx || FalseIdx) {
        Value *TVal = TrueIdx ? TrueIdx : ConstantInt::get(I64, 0);
        Value *FVal = FalseIdx ? FalseIdx : ConstantInt::get(I64, 0);
        BaseIdx = B.CreateSelect(FrozenCond, TVal, FVal, "array.sel.idx");
        ++Instructions;
      }
      Value *Root = B.CreateSelect(FrozenCond, TK.Root, FK.Root, "array.sel.rt");
      Value *KeyMul =
          B.CreateSelect(FrozenCond, TK.KeyMul, FK.KeyMul, "array.sel.km");
      Value *K0M = B.CreateSelect(FrozenCond, TK.K0Mask, FK.K0Mask, "array.sel.k0");
      Value *K1M = B.CreateSelect(FrozenCond, TK.K1Mask, FK.K1Mask, "array.sel.k1");
      Value *M2M = B.CreateSelect(FrozenCond, TK.M2Mask, FK.M2Mask, "array.sel.m2");
      Value *B0M = B.CreateSelect(FrozenCond, TK.B0Mask, FK.B0Mask, "array.sel.b0");
      Value *MinvM =
          B.CreateSelect(FrozenCond, TK.MulInvMask, FK.MulInvMask, "array.sel.minv");
      Instructions += 7;
      Value *PX = nullptr, *PM = nullptr, *PS = nullptr, *PA = nullptr,
            *EC = nullptr;
      if (AllSamePow2) {
        PX = B.CreateSelect(FrozenCond, TK.PermXorMask, FK.PermXorMask,
                            "array.sel.px");
        PM = B.CreateSelect(FrozenCond, TK.PermMulMask, FK.PermMulMask,
                            "array.sel.pm");
        PA = B.CreateSelect(FrozenCond, TK.PermAddMask, FK.PermAddMask,
                            "array.sel.pa");
        Instructions += 3;
      } else if (ForceModN) {
        PS = B.CreateSelect(FrozenCond, TK.PermStrideMask, FK.PermStrideMask,
                            "array.sel.ps");
        PA = B.CreateSelect(FrozenCond, TK.PermAddMask, FK.PermAddMask,
                            "array.sel.pa");
        EC = B.CreateSelect(FrozenCond, TK.ElemCountMask, FK.ElemCountMask,
                            "array.sel.ec");
        Instructions += 3;
      }
      SelectKeys[Sel] = SelectRuntimeKeys{BasePtr, BaseIdx, Root, KeyMul, K0M,
                                          K1M,     M2M,     B0M,  MinvM,  PX,
                                          PM,      PS,      PA,   EC};
      SelectAfterAnchor[Sel] = AfterSel;
    }

    // Hoist Root barrier and key unblinding once per (SelectInst) or
    // (Function, GlobalVariable) rather than repeating them inside loops.
    DenseMap<SelectInst *, UnblindedSelectKeys> UnblindedSelects;
    DenseMap<std::pair<Function *, GlobalVariable *>, UnblindedSelectKeys>
        UnblindedGlobals;

    auto unblindAt = [&](Instruction *Anchor, const SelectRuntimeKeys &RK,
                         UnblindedSelectKeys &Out) -> bool {
      IRBuilder<NoFolder> UB(Anchor);
      UB.SetCurrentDebugLocation(Anchor->getDebugLoc());
      LLVMValueRef RawRoot = Barrier(Opaque, wrap(Anchor), wrap(RK.Root));
      if (!RawRoot)
        return false;
      auto *OpaqueRoot = cast<Instruction>(unwrap(RawRoot));
      OpaqueRoot->setDebugLoc(Anchor->getDebugLoc());
      ++Instructions;
      LLVMValueRef RawMul = Barrier(Opaque, wrap(Anchor), wrap(RK.KeyMul));
      if (!RawMul)
        return false;
      auto *OpaqueMul = cast<Instruction>(unwrap(RawMul));
      OpaqueMul->setDebugLoc(Anchor->getDebugLoc());
      ++Instructions;

      auto MarkArrayInst = [&](Value *V) {
        if (auto *Inst = dyn_cast<Instruction>(V))
          Inst->setMetadata(Marker, Scalar);
      };
      Value *EffRoot = OpaqueRoot;
      Value *EffMul = OpaqueMul;
      uint64_t RootU = UINT64_C(0x9e3779b97f4a7c15);
      uint64_t MulU = UINT64_C(0xbf58476d1ce4e5b9);
      if (auto *CR = dyn_cast<ConstantInt>(RK.Root))
        RootU = CR->getZExtValue();
      else {
        for (unsigned char Ch : Anchor->getFunction()->getName())
          RootU = (RootU ^ Ch) * UINT64_C(0x100000001b3);
      }
      if (auto *CM = dyn_cast<ConstantInt>(RK.KeyMul))
        MulU = CM->getZExtValue();
      else
        MulU = splitMix64(RootU ^ UINT64_C(0x517cc1b727220a95));
      if (Value *Z = emitDecompilerOpaqueZero(
              UB, *Anchor->getFunction(), RootU ^ MulU, Barrier, Opaque, Anchor,
              Scalar, Instructions)) {
        uint64_t MixR =
            splitMix64(RootU ^ UINT64_C(0x3c6ef372fe94f82b)) | UINT64_C(1);
        uint64_t MixM =
            splitMix64(MulU ^ UINT64_C(0xa54ff53a5f1d36f1)) | UINT64_C(1);
        Value *PR = UB.CreateMul(Z, ConstantInt::get(I64, MixR), "array.key.zpr");
        Value *PM = UB.CreateMul(Z, ConstantInt::get(I64, MixM), "array.key.zpm");
        EffRoot = UB.CreateXor(OpaqueRoot, PR, "array.key.zr");
        EffMul = UB.CreateXor(OpaqueMul, PM, "array.key.zm");
        MarkArrayInst(PR);
        MarkArrayInst(PM);
        MarkArrayInst(EffRoot);
        MarkArrayInst(EffMul);
        Instructions += 4;
      }
      auto StepState = [&](Value *St, unsigned Shift) -> Value * {
        Value *Sh =
            UB.CreateLShr(St, ConstantInt::get(I64, Shift), "array.key.rs");
        Value *Xr = UB.CreateXor(St, Sh, "array.key.rx");
        Value *Nx = UB.CreateMul(Xr, EffMul, "array.key.rm");
        MarkArrayInst(Sh);
        MarkArrayInst(Xr);
        MarkArrayInst(Nx);
        Instructions += 3;
        return Nx;
      };
      Value *St0 = EffRoot;
      Value *St1 = StepState(St0, 19);
      Value *St2 = StepState(St1, 23);
      Value *St3 = StepState(St2, 17);
      Value *St4 = StepState(St3, 21);

      Out.BasePtr = RK.BasePtr;
      Out.BaseIdx = RK.BaseIdx;
      Out.K0 = UB.CreateXor(St0, RK.K0Mask, "array.key.k0");
      Out.K1 = UB.CreateXor(St1, RK.K1Mask, "array.key.k1");
      Out.M2 = UB.CreateXor(St2, RK.M2Mask, "array.key.m2");
      Out.B0 = UB.CreateXor(St3, RK.B0Mask, "array.key.b0");
      MarkArrayInst(Out.K0);
      MarkArrayInst(Out.K1);
      MarkArrayInst(Out.M2);
      MarkArrayInst(Out.B0);
      Instructions += 4;
      Value *RootW = St4;
      if (IndexedElemBits < 64) {
        RootW = UB.CreateTrunc(St4, ElemTy, "array.key.rt");
        MarkArrayInst(RootW);
        ++Instructions;
      }
      Out.MulInv = UB.CreateXor(RootW, RK.MulInvMask, "array.key.mi");
      MarkArrayInst(Out.MulInv);
      ++Instructions;
      if (AllSamePow2) {
        Value *St5 = StepState(St4, 19);
        Value *St6 = StepState(St5, 23);
        Value *St7 = StepState(St6, 17);
        Out.PermXor = UB.CreateXor(St5, RK.PermXorMask, "array.perm.x");
        Out.PermMul = UB.CreateXor(St6, RK.PermMulMask, "array.perm.m");
        Out.PermAdd = UB.CreateXor(St7, RK.PermAddMask, "array.perm.a");
        MarkArrayInst(Out.PermXor);
        MarkArrayInst(Out.PermMul);
        MarkArrayInst(Out.PermAdd);
        Instructions += 3;
      } else if (ForceModN) {
        Value *St5 = StepState(St4, 19);
        Value *St6 = StepState(St5, 23);
        Value *St7 = StepState(St6, 17);
        Out.PermStride = UB.CreateXor(St5, RK.PermStrideMask, "array.perm.s");
        Out.PermAdd = UB.CreateXor(St6, RK.PermAddMask, "array.perm.a");
        Out.ElemCount = UB.CreateXor(St7, RK.ElemCountMask, "array.perm.ec");
        MarkArrayInst(Out.PermStride);
        MarkArrayInst(Out.PermAdd);
        MarkArrayInst(Out.ElemCount);
        Instructions += 3;
      }
      return true;
    };

    auto getUnblinded = [&](Function *LF, Value *Base,
                            UnblindedSelectKeys &Out) -> bool {
      if (auto *Sel = dyn_cast<SelectInst>(Base)) {
        auto It = UnblindedSelects.find(Sel);
        if (It != UnblindedSelects.end()) {
          Out = It->second;
          return true;
        }
        if (!unblindAt(SelectAfterAnchor[Sel], SelectKeys[Sel], Out))
          return false;
        UnblindedSelects[Sel] = Out;
        return true;
      }
      auto *GV = cast<GlobalVariable>(Base);
      auto KeyPair = std::make_pair(LF, GV);
      auto It = UnblindedGlobals.find(KeyPair);
      if (It != UnblindedGlobals.end()) {
        Out = It->second;
        return true;
      }
      BasicBlock &EntryBB = LF->getEntryBlock();
      Instruction *Anchor = &*EntryBB.getFirstInsertionPt();
      while (isa<AllocaInst>(Anchor) && Anchor->getNextNode())
        Anchor = Anchor->getNextNode();
      if (!unblindAt(Anchor, GlobalKeys[GV], Out))
        return false;
      UnblindedGlobals[KeyPair] = Out;
      return true;
    };

    DenseMap<LoadInst *, ShareTriple> LoadShares;
    for (const IndexedLoad &Entry : IndexedLoads) {
      LoadInst *L = Entry.Load;
      Function *LF = L->getFunction();
      UnblindedSelectKeys UK;
      if (!getUnblinded(LF, Entry.Base, UK))
        return false;

      IRBuilder<NoFolder> B(L);
      B.SetCurrentDebugLocation(L->getDebugLoc());

      Value *IdxVal =
          buildIdx(B, UK.BaseIdx, Entry.ConstElems, Entry.VarTerms);
      if (!IdxVal)
        IdxVal = ConstantInt::get(I64, 0);

      LoadInst *Cipher = nullptr;
      if (AllPermOk) {
        Value *PhysIdx = nullptr;
        if (AllSamePow2) {
          Value *PX = B.CreateXor(IdxVal, UK.PermXor, "array.p.xor");
          Value *PM = B.CreateMul(PX, UK.PermMul, "array.p.mul");
          Value *PA = B.CreateAdd(PM, UK.PermAdd, "array.p.add");
          PhysIdx = B.CreateAnd(PA, ConstantInt::get(I64, FirstCount - 1),
                                "array.p.idx");
          Instructions += 4;
        } else {
          Value *PM = B.CreateMul(IdxVal, UK.PermStride, "array.p.mul");
          Value *PA = B.CreateAdd(PM, UK.PermAdd, "array.p.add");
          PhysIdx = B.CreateURem(PA, UK.ElemCount, "array.p.idx");
          Instructions += 3;
        }
        Value *PermPtr =
            B.CreateInBoundsGEP(ElemTy, UK.BasePtr, PhysIdx, "array.p.ptr");
        ++Instructions;
        Cipher =
            B.CreateAlignedLoad(ElemTy, PermPtr, GroupPermAlign, "array.cipher");
        Cipher->copyMetadata(*L);
        Cipher->setMetadata(LLVMContext::MD_range, nullptr);
        Cipher->setMetadata(Marker, Scalar);
      } else {
        Cipher = cast<LoadInst>(L->clone());
        B.Insert(Cipher, "array.cipher");
        Cipher->setMetadata(LLVMContext::MD_range, nullptr);
        Cipher->setMetadata(Marker, Scalar);
      }

      LLVMValueRef RawOpaque = Barrier(Opaque, wrap(L), wrap(Cipher));
      if (!RawOpaque)
        return false;
      auto *OpaqueCipher = cast<Instruction>(unwrap(RawOpaque));
      OpaqueCipher->setDebugLoc(L->getDebugLoc());
      ++Instructions;

      Value *IdxK1 = B.CreateMul(IdxVal, UK.K1, "array.ks.mul");
      Value *State0 = B.CreateAdd(UK.K0, IdxK1, "array.ks.st");
      Value *Shr0 = B.CreateLShr(State0, ConstantInt::get(I64, 17), "array.ks.s0");
      Value *X0 = B.CreateXor(State0, Shr0, "array.ks.x0");
      Value *State1 = B.CreateMul(X0, UK.M2, "array.ks.st1");
      Value *Shr17 = B.CreateLShr(State1, ConstantInt::get(I64, 17), "array.ks.s17");
      Value *X1_64 = B.CreateXor(State1, Shr17, "array.ks.x1");
      Value *Bias64 = B.CreateAdd(State1, UK.B0, "array.ks.b");
      Value *BShr17 = B.CreateLShr(Bias64, ConstantInt::get(I64, 17), "array.ks.bs17");
      Value *X2_64 = B.CreateXor(Bias64, BShr17, "array.ks.x2");
      Instructions += 10;

      Value *XMask1 = X1_64;
      Value *XMask2 = X2_64;
      Value *Bias = Bias64;
      if (IndexedElemBits < 64) {
        XMask1 = B.CreateTrunc(X1_64, ElemTy, "array.ks.xm1");
        XMask2 = B.CreateTrunc(X2_64, ElemTy, "array.ks.xm2");
        Bias = B.CreateTrunc(Bias64, ElemTy, "array.ks.bt");
        Instructions += 3;
      }

      Value *Unb = B.CreateSub(OpaqueCipher, Bias, "array.unb");
      Value *S0 = B.CreateMul(Unb, UK.MulInv, "array.s0");
      Instructions += 2;
      LoadShares[L] = ShareTriple{S0, XMask1, XMask2, Bias, GroupRefPlan.RotA,
                                  GroupRefPlan.RotB};
    }

    for (PHINode *PN : FusiblePhis) {
      const ShareTriple &PSh = PhiShares[PN];
      auto *P0 = cast<PHINode>(PSh.S0);
      auto *P1 = cast<PHINode>(PSh.S1);
      auto *P2 = cast<PHINode>(PSh.S2);
      auto *PBias = cast<PHINode>(PSh.Bias);
      for (unsigned I = 0; I != PN->getNumIncomingValues(); ++I) {
        BasicBlock *BB = PN->getIncomingBlock(I);
        Value *Inc = PN->getIncomingValue(I);
        const ShareTriple &IncSh =
            isa<PHINode>(Inc) ? PhiShares[cast<PHINode>(Inc)]
                              : LoadShares[cast<LoadInst>(Inc)];
        P0->addIncoming(IncSh.S0, BB);
        P1->addIncoming(IncSh.S1, BB);
        P2->addIncoming(IncSh.S2, BB);
        PBias->addIncoming(IncSh.Bias, BB);
      }
    }

    SmallPtrSet<Instruction *, 32> ProtectedBatch;
    for (const IndexedLoad &Entry : IndexedLoads)
      ProtectedBatch.insert(Entry.Load);
    for (PHINode *PN : FusiblePhis)
      ProtectedBatch.insert(PN);
    for (const IndexedLoad &Entry : IndexedLoads) {
      LoadInst *L = Entry.Load;
      Function *LF = L->getFunction();
      emitFusedOrPlain(L, LoadShares[L], Instructions, &getDT(LF), &getLI(LF),
                       &PhiSet, ProtectedBatch, /*EraseSrc=*/false);
    }
    for (PHINode *PN : FusiblePhis) {
      Function *PF = PN->getFunction();
      emitFusedOrPlain(PN, PhiShares[PN], Instructions, &getDT(PF), &getLI(PF),
                       &PhiSet, ProtectedBatch, /*EraseSrc=*/false);
    }
    for (PHINode *PN : FusiblePhis) {
      PN->eraseFromParent();
      --Instructions;
    }
    for (const IndexedLoad &Entry : IndexedLoads) {
      Entry.Load->eraseFromParent();
    }

    for (size_t I = 0; I != GroupGlobals.size(); ++I) {
      GlobalVariable *GV = GroupGlobals[I];
      GV->setInitializer(encodeIndexedArray(
          GV->getInitializer(), IndexedElemBits, Keys[I], AllPermOk,
          ForceModN));
      if (I == 0) {
        GV->setMetadata(
            Marker, numbers(C, {1, GroupBytes[0], Loads.size(), 0, Growth}));
      } else {
        GV->setMetadata(Marker, numbers(C, {1, GroupBytes[I], 0, 0, 0}));
      }
    }
    Used[1] += GroupGlobals.size();
    Used[2] += Bytes;
    Used[3] += Loads.size();
    Used[5] += Growth;
    auto *N = M.getOrInsertNamedMetadata(Budget);
    N->clearOperands();
    N->addOperand(numbers(C, Used));
    for (const auto &Entry : PendingGrowth) {
      uint64_t Total = FunctionUsed[Entry.first] += Entry.second;
      Entry.first->setMetadata(Budget, numbers(C, {1, Total}));
    }
    Added[0] = Bytes;
    Added[1] = Loads.size();
    Added[2] = 0;
    Added[3] = Instructions;
    Global = nullptr;
    UseIndexed = false;
    IndexedByteBacked = false;
    UseSelectGroup = false;
    return true;
  }
};
} // namespace

// FFI owns one Policy per Rust apply call. Planning is read-only and consumes
// no RNG or capacity. A successful plan remains valid until materialize or the
// next plan; Rust never mutates the module between these calls. The decoder
// callback catches panics and returns null on any failure, never unwinding
// through C++. LLVM's normal fatal/OOM behavior is unchanged.
extern "C" void *lyra_array_encoding_create(LLVMModuleRef M) {
  return new Policy(*unwrap(M));
}
extern "C" void lyra_array_encoding_destroy(void *Handle) {
  delete static_cast<Policy *>(Handle);
}
extern "C" void lyra_array_encoding_exclude(void *Handle, LLVMValueRef F) {
  static_cast<Policy *>(Handle)->Excluded.insert(cast<Function>(unwrap(F)));
}
extern "C" unsigned lyra_array_encoding_plan(void *Handle, LLVMValueRef G,
                                             bool WantIndexed,
                                             bool *OutUseIndexed,
                                             unsigned *OutElemBits,
                                             unsigned *OutGroupSize,
                                             bool *OutSelectGroup) {
  auto *P = static_cast<Policy *>(Handle);
  unsigned R = P->plan(*cast<GlobalVariable>(unwrap(G)), WantIndexed);
  if (OutUseIndexed)
    *OutUseIndexed = P->UseIndexed;
  if (OutElemBits)
    *OutElemBits = P->IndexedElemBits;
  if (OutGroupSize)
    *OutGroupSize = static_cast<unsigned>(P->GroupGlobals.size());
  if (OutSelectGroup)
    *OutSelectGroup = P->UseSelectGroup;
  return R;
}
extern "C" LLVMValueRef lyra_array_encoding_planned_global(void *Handle,
                                                           unsigned Index) {
  auto *P = static_cast<Policy *>(Handle);
  if (Index >= P->GroupGlobals.size())
    return nullptr;
  return wrap(P->GroupGlobals[Index]);
}
extern "C" bool lyra_array_encoding_materialize(void *Handle, uint8_t Key,
                                                Decode Decoder, void *Opaque,
                                                int64_t *Added) {
  return static_cast<Policy *>(Handle)->materialize(Key, Decoder, Opaque, Added);
}
extern "C" bool lyra_array_encoding_materialize_indexed(
    void *Handle, uint64_t Mul, uint64_t MulInv, uint64_t K0, uint64_t K1,
    uint64_t B0, uint64_t B1, BarrierFn Barrier, void *Opaque, int64_t *Added) {
  IndexedKey K{Mul, MulInv, K0, K1, B0, B1};
  return static_cast<Policy *>(Handle)->materializeIndexed(K, Barrier, Opaque, Added);
}
extern "C" bool lyra_array_encoding_materialize_indexed_group(
    void *Handle, const uint64_t *KeysFlat, unsigned GroupSize,
    BarrierFn Barrier, void *Opaque, int64_t *Added) {
  if (!KeysFlat || GroupSize == 0 || GroupSize > ArrayLimit)
    return false;
  SmallVector<IndexedKey, 8> Keys;
  Keys.reserve(GroupSize);
  for (unsigned I = 0; I != GroupSize; ++I) {
    const uint64_t *Base = KeysFlat + I * 6;
    Keys.push_back(IndexedKey{Base[0], Base[1], Base[2], Base[3], Base[4], Base[5]});
  }
  return static_cast<Policy *>(Handle)->materializeIndexedGroup(
      Keys, Barrier, Opaque, Added);
}
extern "C" bool lyra_array_encoding_is_encoded(LLVMValueRef G) {
  return cast<GlobalVariable>(unwrap(G))->getMetadata(Marker) != nullptr;
}

// Shared by storage passes; the C API only offers a copying metadata query.
extern "C" bool lyra_global_is_protected(LLVMValueRef G) {
  return cast<GlobalVariable>(unwrap(G))->getMetadata("lyra.no_obfuscate") != nullptr;
}
