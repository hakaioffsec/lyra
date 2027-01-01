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
#include "llvm/Support/MathExtras.h"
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
                   IndexedFunctionGrowth = 1152, IndexedModuleGrowth = 9216;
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
  Value *KeyQuad = nullptr;
  Value *K0Mask = nullptr;
  Value *K1Mask = nullptr;
  Value *M2Mask = nullptr;
  Value *B0Mask = nullptr;
  Value *MulInvMask = nullptr;
  Value *QMulMask = nullptr;
  Value *PermXorMask = nullptr;
  Value *PermMulMask = nullptr;
  Value *PermAddMask = nullptr;
  Value *PermTConstMask = nullptr;
  Value *PermXor2Mask = nullptr;
  Value *PermStrideMask = nullptr;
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
  Value *QMul = nullptr;
  Value *PermXor = nullptr;
  Value *PermMul = nullptr;
  Value *PermAdd = nullptr;
  Value *PermTConst = nullptr;
  Value *PermXor2 = nullptr;
  Value *PermStride = nullptr;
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

static uint64_t modInv64(uint64_t Odd) {
  uint64_t Inv = 1;
  for (int I = 0; I < 6; ++I)
    Inv *= UINT64_C(2) - Odd * Inv;
  return Inv;
}

static uint64_t rotlW(uint64_t V, unsigned W, unsigned R, uint64_t MaskW) {
  V &= MaskW;
  R %= W;
  if (R == 0)
    return V;
  return ((V << R) | (V >> (W - R))) & MaskW;
}

static uint64_t advanceKeyState(uint64_t St, uint64_t Mul, uint64_t Quad,
                                unsigned Shift, unsigned QShift) {
  uint64_t Xr = St ^ (St >> Shift);
  uint64_t Lin = Xr * Mul;
  uint64_t Sq = (St * St) * Quad;
  return Lin ^ (Sq >> QShift);
}

struct OpaqueZeroPair {
  Value *Za = nullptr;
  Value *Zb = nullptr;
};

// Tier 36/56 pure register-only dual-identity decompiler-opaque zero pair
// derived from scalar integer parameters using only 2 tied-register barriers:
// 1. Quadratic-residue mod 8 using an always-odd affine form (A64 * EvenC +
//    OddAdd) without a telltale `| 1` immediate: ((T * T) * M_odd + R0) & 7 == 0.
// 2. Seeded 2-variable MBA identity zero over parameter-derived inputs (X, Y),
//    identically 0 (mod 2^64) for all 64-bit values.
// Combined into two distinct zero lanes (Za, Zb) with zero globals and zero
// memory accesses. Both lanes remain opaque to LLVM opt -O3 because T and the
// MBA LHS are individually barriered.
static OpaqueZeroPair emitDecompilerOpaqueZeroPair(
    IRBuilder<NoFolder> &EB, Function &F, uint64_t Seed, BarrierFn Barrier,
    void *Opaque, Instruction *Anchor, MDNode *ScalarMD,
    int64_t &Instructions) {
  Argument *Arg0 = nullptr;
  Argument *Arg1 = nullptr;
  for (Argument &Arg : F.args()) {
    if (auto *IT = dyn_cast<IntegerType>(Arg.getType())) {
      if (IT->getBitWidth() >= 1 && IT->getBitWidth() <= 64) {
        if (!Arg0)
          Arg0 = &Arg;
        else if (!Arg1) {
          Arg1 = &Arg;
          break;
        }
      }
    }
  }
  if (!Arg0)
    return {};
  Type *I64 = EB.getInt64Ty();
  auto Mark = [&](Value *V) {
    if (auto *Inst = dyn_cast<Instruction>(V))
      Inst->setMetadata(Marker, ScalarMD);
  };
  auto MakeBarrier = [&](Value *V) -> Instruction * {
    LLVMValueRef Raw = Barrier(Opaque, wrap(Anchor), wrap(V));
    if (!Raw)
      return nullptr;
    auto *Inst = cast<Instruction>(unwrap(Raw));
    Inst->setDebugLoc(Anchor->getDebugLoc());
    Mark(Inst);
    ++Instructions;
    return Inst;
  };
  auto ToI64 = [&](Argument *Arg) -> Value * {
    Value *Frz = EB.CreateFreeze(Arg, "array.key.zaf");
    Mark(Frz);
    ++Instructions;
    if (Frz->getType() == I64)
      return Frz;
    Value *Ext = EB.CreateZExtOrTrunc(Frz, I64, "array.key.zae");
    Mark(Ext);
    ++Instructions;
    return Ext;
  };

  Value *A64 = ToI64(Arg0);
  Value *B64 = nullptr;
  if (Arg1) {
    B64 = ToI64(Arg1);
  } else {
    uint64_t Cb1 = splitMix64(Seed ^ UINT64_C(0xa4093822299f31d0)) | UINT64_C(1);
    uint64_t Cb2 = splitMix64(Seed ^ UINT64_C(0x082efa98ec4e6c89));
    Value *Bm = EB.CreateMul(A64, ConstantInt::get(I64, Cb1), "array.key.zbm");
    B64 = EB.CreateAdd(Bm, ConstantInt::get(I64, Cb2), "array.key.zba");
    Mark(Bm);
    Mark(B64);
    Instructions += 2;
  }

  // Lane 1: always-odd affine QR mod 8 (`A64 * EvenC + OddAdd` is always odd).
  uint64_t EvenC =
      (splitMix64(Seed ^ UINT64_C(0x91e10da5c79e7b1d)) << 1) | UINT64_C(2);
  uint64_t OddAdd =
      splitMix64(Seed ^ UINT64_C(0x517cc1b727220a95)) | UINT64_C(1);
  uint64_t MOdd =
      splitMix64(Seed ^ UINT64_C(0x6c62272e07bb0142)) | UINT64_C(1);
  if (MOdd == 1)
    MOdd = 5;
  uint64_t R0 =
      (splitMix64(Seed ^ UINT64_C(0x94d049bb133111eb)) & ~UINT64_C(7)) |
      ((UINT64_C(0) - MOdd) & UINT64_C(7));
  Value *M1 = EB.CreateMul(A64, ConstantInt::get(I64, EvenC), "array.key.zm1");
  Value *T0 = EB.CreateAdd(M1, ConstantInt::get(I64, OddAdd), "array.key.zt0");
  Mark(M1);
  Mark(T0);
  Instructions += 2;
  Instruction *T = MakeBarrier(T0);
  if (!T)
    return {};
  Value *Sq = EB.CreateMul(T, T, "array.key.zsq");
  Value *Q1 = EB.CreateMul(Sq, ConstantInt::get(I64, MOdd), "array.key.zq1");
  Value *Q2 = EB.CreateAdd(Q1, ConstantInt::get(I64, R0), "array.key.zq2");
  Value *Zqr = EB.CreateAnd(Q2, ConstantInt::get(I64, 7), "array.key.zz0");
  Mark(Sq);
  Mark(Q1);
  Mark(Q2);
  Mark(Zqr);
  Instructions += 4;

  // Lane 2: seeded 2-variable MBA identity zero over (T, Y) where T is already
  // barriered and the MBA LHS is barriered against LLVM algebraic cancellation.
  uint64_t Cy1 = splitMix64(Seed ^ UINT64_C(0xc0ac29b7c97c50dd)) | UINT64_C(1);
  uint64_t Cy2 = splitMix64(Seed ^ UINT64_C(0x3f84d5b5b5470917));
  Value *Ym = EB.CreateMul(B64, ConstantInt::get(I64, Cy1), "array.key.zym");
  Value *Y = EB.CreateAdd(Ym, ConstantInt::get(I64, Cy2), "array.key.zya");
  Mark(Ym);
  Mark(Y);
  Instructions += 2;
  Value *X = T;

  unsigned MbaKind =
      static_cast<unsigned>(splitMix64(Seed ^ UINT64_C(0x243f6a8885a308d3)) & 3);
  Value *Zmba = nullptr;
  if (MbaKind == 0) {
    // ((X ^ Y) + 2*(X & Y)) - (X + Y) == 0
    Value *Xr = EB.CreateXor(X, Y, "array.key.zmx");
    Value *An = EB.CreateAnd(X, Y, "array.key.zma");
    Value *Sh = EB.CreateShl(An, ConstantInt::get(I64, 1), "array.key.zms");
    Value *L0 = EB.CreateAdd(Xr, Sh, "array.key.zml");
    Mark(Xr);
    Mark(An);
    Mark(Sh);
    Mark(L0);
    Instructions += 4;
    Instruction *Lhs = MakeBarrier(L0);
    if (!Lhs)
      return {};
    Value *Rhs = EB.CreateAdd(X, Y, "array.key.zmr");
    Zmba = EB.CreateSub(Lhs, Rhs, "array.key.zmz");
    Mark(Rhs);
    Mark(Zmba);
    Instructions += 2;
  } else if (MbaKind == 1) {
    // ((X | Y) + (X & Y)) - (X + Y) == 0
    Value *OrV = EB.CreateOr(X, Y, "array.key.zmo");
    Value *An = EB.CreateAnd(X, Y, "array.key.zma");
    Value *L0 = EB.CreateAdd(OrV, An, "array.key.zml");
    Mark(OrV);
    Mark(An);
    Mark(L0);
    Instructions += 3;
    Instruction *Lhs = MakeBarrier(L0);
    if (!Lhs)
      return {};
    Value *Rhs = EB.CreateAdd(X, Y, "array.key.zmr");
    Zmba = EB.CreateSub(Lhs, Rhs, "array.key.zmz");
    Mark(Rhs);
    Mark(Zmba);
    Instructions += 2;
  } else if (MbaKind == 2) {
    // ((X ^ Y) + 2*(X | Y) + 4*(X & Y)) - 3*(X + Y) == 0
    Value *Xr = EB.CreateXor(X, Y, "array.key.zmx");
    Value *OrV = EB.CreateOr(X, Y, "array.key.zmo");
    Value *An = EB.CreateAnd(X, Y, "array.key.zma");
    Value *S2 = EB.CreateShl(OrV, ConstantInt::get(I64, 1), "array.key.zms1");
    Value *S4 = EB.CreateShl(An, ConstantInt::get(I64, 2), "array.key.zms2");
    Value *L1 = EB.CreateAdd(Xr, S2, "array.key.zml1");
    Value *L0 = EB.CreateAdd(L1, S4, "array.key.zml");
    Mark(Xr);
    Mark(OrV);
    Mark(An);
    Mark(S2);
    Mark(S4);
    Mark(L1);
    Mark(L0);
    Instructions += 7;
    Instruction *Lhs = MakeBarrier(L0);
    if (!Lhs)
      return {};
    Value *Sum = EB.CreateAdd(X, Y, "array.key.zmr0");
    Value *Rhs = EB.CreateMul(Sum, ConstantInt::get(I64, 3), "array.key.zmr");
    Zmba = EB.CreateSub(Lhs, Rhs, "array.key.zmz");
    Mark(Sum);
    Mark(Rhs);
    Mark(Zmba);
    Instructions += 3;
  } else {
    // ((X | Y) - (~X & Y) - (X & ~Y)) - (X & Y) == 0 (pairwise bit-disjoint)
    Value *OrV = EB.CreateOr(X, Y, "array.key.zmo");
    Value *Nx = EB.CreateXor(X, ConstantInt::get(I64, ~UINT64_C(0)), "array.key.znx");
    Value *Ny = EB.CreateXor(Y, ConstantInt::get(I64, ~UINT64_C(0)), "array.key.zny");
    Value *T1 = EB.CreateAnd(Nx, Y, "array.key.zmt1");
    Value *T2 = EB.CreateAnd(X, Ny, "array.key.zmt2");
    Value *L1 = EB.CreateSub(OrV, T1, "array.key.zml1");
    Value *L0 = EB.CreateSub(L1, T2, "array.key.zml");
    Mark(OrV);
    Mark(Nx);
    Mark(Ny);
    Mark(T1);
    Mark(T2);
    Mark(L1);
    Mark(L0);
    Instructions += 7;
    Instruction *Lhs = MakeBarrier(L0);
    if (!Lhs)
      return {};
    Value *Rhs = EB.CreateAnd(X, Y, "array.key.zmr");
    Zmba = EB.CreateSub(Lhs, Rhs, "array.key.zmz");
    Mark(Rhs);
    Mark(Zmba);
    Instructions += 2;
  }

  uint64_t Ma1 = splitMix64(Seed ^ UINT64_C(0x9216d5d98979fb1b)) | UINT64_C(1);
  uint64_t Ma2 = splitMix64(Seed ^ UINT64_C(0xd1310ba698dfb5ac)) | UINT64_C(1);
  uint64_t Mb1 = splitMix64(Seed ^ UINT64_C(0x2ffd72dbd01adfb7)) | UINT64_C(1);
  uint64_t Mb2 = splitMix64(Seed ^ UINT64_C(0xb8e1afed6a267e96)) | UINT64_C(1);
  Value *Pa1 = EB.CreateMul(Zqr, ConstantInt::get(I64, Ma1), "array.key.zpa1");
  Value *Pa2 = EB.CreateMul(Zmba, ConstantInt::get(I64, Ma2), "array.key.zpa2");
  Value *Za = EB.CreateXor(Pa1, Pa2, "array.key.zza0");
  Value *Pb1 = EB.CreateMul(Zqr, ConstantInt::get(I64, Mb1), "array.key.zpb1");
  Value *Pb2 = EB.CreateMul(Zmba, ConstantInt::get(I64, Mb2), "array.key.zpb2");
  Value *Zb = EB.CreateAdd(Pb1, Pb2, "array.key.zzb0");
  Mark(Pa1);
  Mark(Pa2);
  Mark(Za);
  Mark(Pb1);
  Mark(Pb2);
  Mark(Zb);
  Instructions += 6;
  return {Za, Zb};
}

// Inline entry-block MBA key reconstruction: recovers `PlainKey` from runtime
// rolling key state `St == StateVal` without emitting a bare `St ^ Mask` XOR.
// The final instruction carries `OutName` and always takes a full-entropy
// 64-bit immediate as operand 1.
static Value *emitMbaUnblind64(IRBuilder<NoFolder> &EB, Value *St,
                               uint64_t PlainKey, uint64_t StateVal,
                               uint64_t MixSeed, MDNode *ScalarMD,
                               int64_t &Instructions, const char *OutName) {
  Type *I64 = EB.getInt64Ty();
  auto Mark = [&](Value *V) {
    if (auto *Inst = dyn_cast<Instruction>(V))
      Inst->setMetadata(Marker, ScalarMD);
  };
  unsigned Mode =
      static_cast<unsigned>(splitMix64(MixSeed ^ UINT64_C(0x55aa33cc)) % 3);
  if (Mode == 0) {
    // ((St | M) - (St & M)) + AddK == (St ^ M) + AddK == PlainKey
    uint64_t AddK = splitMix64(MixSeed ^ UINT64_C(0x101010101010101));
    uint64_t M = (PlainKey - AddK) ^ StateVal;
    Value *CM = ConstantInt::get(I64, M);
    Value *OrV = EB.CreateOr(St, CM, "array.key.m0");
    Value *AndV = EB.CreateAnd(St, CM, "array.key.m1");
    Value *SubV = EB.CreateSub(OrV, AndV, "array.key.m2");
    Value *Out = EB.CreateAdd(SubV, ConstantInt::get(I64, AddK), OutName);
    Mark(OrV);
    Mark(AndV);
    Mark(SubV);
    Mark(Out);
    Instructions += 4;
    return Out;
  }
  if (Mode == 1) {
    // ((St + M) - 2*(St & M)) ^ PostXor == (St ^ M) ^ PostXor == PlainKey
    uint64_t PostXor = splitMix64(MixSeed ^ UINT64_C(0x202020202020202));
    uint64_t M = (PlainKey ^ PostXor) ^ StateVal;
    Value *CM = ConstantInt::get(I64, M);
    Value *SumV = EB.CreateAdd(St, CM, "array.key.m0");
    Value *AndV = EB.CreateAnd(St, CM, "array.key.m1");
    Value *ShlV = EB.CreateShl(AndV, ConstantInt::get(I64, 1), "array.key.m2");
    Value *XorV = EB.CreateSub(SumV, ShlV, "array.key.m3");
    Value *Out = EB.CreateXor(XorV, ConstantInt::get(I64, PostXor), OutName);
    Mark(SumV);
    Mark(AndV);
    Mark(ShlV);
    Mark(XorV);
    Mark(Out);
    Instructions += 5;
    return Out;
  }
  // Mode 2: ((St ^ M) + 2*(St & M)) * Odd == (St + M) * Odd == PlainKey
  uint64_t Odd =
      splitMix64(MixSeed ^ UINT64_C(0x303030303030303)) | UINT64_C(1);
  if (Odd == 1)
    Odd = UINT64_C(0xbf58476d1ce4e5b9);
  uint64_t OddInv = modInv64(Odd);
  uint64_t M = (PlainKey * OddInv) - StateVal;
  Value *CM = ConstantInt::get(I64, M);
  Value *XorV = EB.CreateXor(St, CM, "array.key.m0");
  Value *AndV = EB.CreateAnd(St, CM, "array.key.m1");
  Value *ShlV = EB.CreateShl(AndV, ConstantInt::get(I64, 1), "array.key.m2");
  Value *SumV = EB.CreateAdd(XorV, ShlV, "array.key.m3");
  Value *Out = EB.CreateMul(SumV, ConstantInt::get(I64, Odd), OutName);
  Mark(XorV);
  Mark(AndV);
  Mark(ShlV);
  Mark(SumV);
  Mark(Out);
  Instructions += 5;
  return Out;
}

static Value *emitMbaXorRuntime(IRBuilder<NoFolder> &EB, Value *A, Value *B,
                                bool UseAddForm, MDNode *ScalarMD,
                                int64_t &Instructions, const char *OutName) {
  auto Mark = [&](Value *V) {
    if (auto *Inst = dyn_cast<Instruction>(V))
      Inst->setMetadata(Marker, ScalarMD);
  };
  if (!UseAddForm) {
    // (A | B) - (A & B) == A ^ B
    Value *OrV = EB.CreateOr(A, B, "array.key.m0");
    Value *AndV = EB.CreateAnd(A, B, "array.key.m1");
    Value *Out = EB.CreateSub(OrV, AndV, OutName);
    Mark(OrV);
    Mark(AndV);
    Mark(Out);
    Instructions += 3;
    return Out;
  }
  // (A + B) - 2*(A & B) == A ^ B
  Value *SumV = EB.CreateAdd(A, B, "array.key.m0");
  Value *AndV = EB.CreateAnd(A, B, "array.key.m1");
  Value *ShlV =
      EB.CreateShl(AndV, ConstantInt::get(A->getType(), 1), "array.key.m2");
  Value *Out = EB.CreateSub(SumV, ShlV, OutName);
  Mark(SumV);
  Mark(AndV);
  Mark(ShlV);
  Mark(Out);
  Instructions += 4;
  return Out;
}

struct IndexedPlan {
  IndexedKey Key;
  uint64_t ElemCount = 0;
  uint64_t Root = 0;
  uint64_t KeyMul = 1;
  uint64_t KeyQuad = 1;
  uint64_t M2 = 0;
  uint64_t QMul = 3;
  unsigned KeyShifts[10] = {19, 23, 17, 21, 13, 29, 15, 25, 19, 27};
  unsigned QuadShift = 23;
  unsigned KsSh0 = 17;
  unsigned KsSh1 = 19;
  unsigned KsSh2 = 21;
  unsigned KsSh3 = 23;
  unsigned KsShQ = 27;
  unsigned RotV = 3;
  unsigned RotA = 1;
  unsigned RotB = 2;
  unsigned ElemCipherFamily = 0;
  bool HasPerm = false;
  bool IsPow2 = false;
  bool UseNonPow2Feistel = false;
  bool UseWhiteBoxPair = false;
  unsigned FeistelBits = 0;
  unsigned FeistelSh1 = 17;
  unsigned FeistelSh2 = 21;
  unsigned FeistelSh3 = 25;
  unsigned PairSh1 = 17;
  unsigned PairSh2 = 29;
  unsigned PairRot1 = 3;
  unsigned PairRot2 = 5;
  uint64_t PermXor = 0;
  uint64_t PermMul = 1;
  uint64_t PermAdd = 0;
  uint64_t PermTConst = 5;
  uint64_t PermXor2 = 0;
  uint64_t PermStride = 1;
  uint64_t PermStride2 = 1;
  uint64_t PermAdd2 = 0;

  static uint64_t feistelCorePow2(uint64_t Val, uint64_t K1, uint64_t K2,
                                  uint64_t K3, uint64_t M1, uint64_t M2,
                                  uint64_t M3, unsigned Bits, unsigned Sh1,
                                  unsigned Sh2, unsigned Sh3) {
    unsigned LowBits = (Bits + 1u) / 2u;
    unsigned HighBits = Bits - LowBits;
    uint64_t MaskL = (UINT64_C(1) << LowBits) - 1u;
    uint64_t MaskH = (UINT64_C(1) << HighBits) - 1u;
    uint64_t L0 = Val >> LowBits;
    uint64_t R0 = Val & MaskL;
    uint64_t T1 = (R0 ^ K1) * M1;
    uint64_t F1 = ((T1 * T1) ^ (T1 >> Sh1)) & MaskH;
    uint64_t L1 = L0 ^ F1;
    uint64_t T2 = (L1 + K2) * M2;
    uint64_t F2 = ((T2 * T2) ^ (T2 >> Sh2)) & MaskL;
    uint64_t R2 = R0 ^ F2;
    uint64_t T3 = (R2 ^ K3) * M3;
    uint64_t F3 = ((T3 * T3) ^ (T3 >> Sh3)) & MaskH;
    uint64_t L3 = L1 ^ F3;
    return (L3 << LowBits) | R2;
  }

  uint64_t feistelIndex(uint64_t LogicalIdx) const {
    if (!HasPerm)
      return LogicalIdx;
    if (IsPow2) {
      uint64_t P1 = ((LogicalIdx ^ PermXor) * PermMul) + PermAdd;
      uint64_t P2 = (P1 + ((P1 * P1) | PermTConst)) ^ PermXor2;
      uint64_t U = P2 & (ElemCount - 1);
      if (FeistelBits >= 2u) {
        uint64_t K1 = PermXor ^ PermTConst;
        uint64_t K2 = PermAdd + PermXor2;
        uint64_t K3 = PermXor2 ^ PermMul;
        uint64_t M1 = PermMul;
        uint64_t M2F = PermTConst;
        uint64_t M3 = PermMul ^ (PermTConst << 1u);
        return feistelCorePow2(U, K1, K2, K3, M1, M2F, M3, FeistelBits,
                               FeistelSh1, FeistelSh2, FeistelSh3);
      }
      return U;
    }
    uint64_t A = (LogicalIdx * PermStride + PermAdd) % ElemCount;
    if (!UseNonPow2Feistel)
      return A;
    uint64_t Prefix = UINT64_C(1) << FeistelBits;
    uint64_t B = A;
    if (A < Prefix) {
      if (FeistelBits >= 2u) {
        uint64_t K1 = PermStride ^ PermAdd;
        uint64_t K2 = PermAdd * PermStride;
        uint64_t K3 = PermStride + PermAdd;
        uint64_t M1 = PermStride | UINT64_C(1);
        uint64_t M2F = PermAdd | UINT64_C(1);
        uint64_t M3 = (PermStride ^ (PermAdd << 1u)) | UINT64_C(1);
        B = feistelCorePow2(A, K1, K2, K3, M1, M2F, M3, FeistelBits, FeistelSh1,
                            FeistelSh2, FeistelSh3);
      } else {
        B = A ^ UINT64_C(1);
      }
    }
    return (B * PermStride2 + PermAdd2) % ElemCount;
  }

  uint64_t scatterIndex(uint64_t SlotIdx) const {
    if (!UseWhiteBoxPair)
      return SlotIdx;
    if (IsPow2)
      return ((SlotIdx * PermTConst) ^ PermXor) & (ElemCount - 1);
    return (SlotIdx * PermStride2 + PermAdd) % ElemCount;
  }

  uint64_t physIndex(uint64_t LogicalIdx) const {
    return scatterIndex(feistelIndex(LogicalIdx));
  }

  std::pair<uint64_t, uint64_t> entanglePair(uint64_t X0, uint64_t Y0,
                                             uint64_t PairK, unsigned ElemBits,
                                             uint64_t MaskW) const {
    uint64_t PairSeed = (PairK * M2) ^ Key.K0;
    uint64_t PK1 = (PairSeed ^ (PairSeed >> PairSh1)) & MaskW;
    uint64_t PK2 = ((PairSeed * M2) ^ (PairSeed >> PairSh2)) & MaskW;
    uint64_t PM1 = QMul & MaskW;
    uint64_t PM2 = (QMul ^ UINT64_C(2)) & MaskW;
    uint64_t T1 = ((((Y0 ^ PK1) * PM1) & MaskW) ^ ((Y0 * Y0) & MaskW)) & MaskW;
    uint64_t F1 = rotlW(T1, ElemBits, PairRot1, MaskW);
    uint64_t X1 = (X0 ^ F1) & MaskW;
    uint64_t T2 =
        ((((((X1 + PK2) & MaskW) * PM2) & MaskW) ^ ((X1 * X1) & MaskW)) &
         MaskW);
    uint64_t G2 = rotlW(T2, ElemBits, PairRot2, MaskW);
    uint64_t Y1 = (Y0 + G2) & MaskW;
    return {X1, Y1};
  }

  uint64_t encodeElement(uint64_t Plain, uint64_t LogicalIdx, unsigned ElemBits,
                         uint64_t MaskW) const {
    uint64_t State0 = Key.K0 + LogicalIdx * Key.K1;
    uint64_t X0 = State0 ^ (State0 >> KsSh0);
    uint64_t Sq0 = (State0 * State0) >> KsShQ;
    uint64_t State1 = (X0 ^ Sq0) * M2;
    uint64_t XMask1 = (State1 ^ (State1 >> KsSh1)) & MaskW;
    uint64_t Bias64 = State1 + Key.B0;
    uint64_t XMask2 = (Bias64 ^ (Bias64 >> KsSh2)) & MaskW;
    uint64_t XMask3 = ((Bias64 * M2) ^ (Bias64 >> KsSh3)) & MaskW;
    uint64_t Bias = Bias64 & MaskW;
    uint64_t U0 = (Plain ^ XMask1 ^ XMask2) & MaskW;
    unsigned Half = ElemBits / 2;
    auto QuadInv = [&](uint64_t T) -> uint64_t {
      uint64_t Sq = (T * T) & MaskW;
      uint64_t Q = (Sq * (QMul & MaskW)) & MaskW;
      return (T ^ ((Q << Half) & MaskW)) & MaskW;
    };
    switch (ElemCipherFamily & 3u) {
    case 0: {
      uint64_t U1 = ((U0 * Key.Mul) + Bias) & MaskW;
      uint64_t U2 = QuadInv(U1);
      return (rotlW(U2, ElemBits, RotV, MaskW) ^ XMask3) & MaskW;
    }
    case 1: {
      uint64_t U1 = ((U0 ^ Bias) * Key.Mul) & MaskW;
      uint64_t U2 = rotlW(U1, ElemBits, RotV, MaskW);
      uint64_t U3 = QuadInv(U2);
      return (U3 + XMask3) & MaskW;
    }
    case 2: {
      uint64_t U1 = rotlW((U0 + Bias) & MaskW, ElemBits, ElemBits - (RotV % ElemBits), MaskW);
      uint64_t U2 = QuadInv(U1);
      return (((U2 * Key.Mul) & MaskW) ^ XMask3) & MaskW;
    }
    default: {
      uint64_t U1 = (U0 * Key.Mul) & MaskW;
      uint64_t U2 = QuadInv(U1);
      uint64_t U3 = rotlW((U2 + Bias) & MaskW, ElemBits, RotV, MaskW);
      return (U3 - XMask3) & MaskW;
    }
    }
  }
};

static Value *emitArrayElementDecode(IRBuilder<NoFolder> &B, Value *OpaqueCipher,
                                     Value *XMask3, Value *Bias, Value *QMul,
                                     Value *MulInv, Type *ElemTy,
                                     unsigned ElemBits, unsigned RotV,
                                     unsigned Family, int64_t &Instructions) {
  unsigned HalfW = ElemBits / 2;
  auto EmitRotR = [&](Value *V) -> Value * {
    Value *RoR =
        B.CreateLShr(V, ConstantInt::get(ElemTy, RotV), "array.dec.rr");
    Value *RoL = B.CreateShl(
        V, ConstantInt::get(ElemTy, ElemBits - RotV), "array.dec.rl");
    return B.CreateOr(RoR, RoL, "array.dec.u2");
  };
  auto EmitRotL = [&](Value *V) -> Value * {
    Value *RoL =
        B.CreateShl(V, ConstantInt::get(ElemTy, RotV), "array.dec.rl");
    Value *RoR = B.CreateLShr(
        V, ConstantInt::get(ElemTy, ElemBits - RotV), "array.dec.rr");
    return B.CreateOr(RoL, RoR, "array.dec.u2");
  };
  auto EmitQuadInv = [&](Value *T) -> Value * {
    Value *Sq = B.CreateMul(T, T, "array.dec.sq");
    Value *Q = B.CreateMul(Sq, QMul, "array.dec.qm");
    Value *Sh = B.CreateShl(Q, ConstantInt::get(ElemTy, HalfW), "array.dec.sh");
    return B.CreateXor(T, Sh, "array.dec.u1");
  };
  Instructions += 10;
  switch (Family & 3u) {
  case 0: {
    Value *R0 = B.CreateXor(OpaqueCipher, XMask3, "array.dec.r0");
    Value *U2 = EmitRotR(R0);
    Value *U1 = EmitQuadInv(U2);
    Value *Unb = B.CreateSub(U1, Bias, "array.unb");
    return B.CreateMul(Unb, MulInv, "array.s0");
  }
  case 1: {
    Value *U3 = B.CreateSub(OpaqueCipher, XMask3, "array.dec.r0");
    Value *U2 = EmitQuadInv(U3);
    Value *U1 = EmitRotR(U2);
    Value *Um = B.CreateMul(U1, MulInv, "array.unb");
    return B.CreateXor(Um, Bias, "array.s0");
  }
  case 2: {
    Value *R0 = B.CreateXor(OpaqueCipher, XMask3, "array.dec.r0");
    Value *U2 = B.CreateMul(R0, MulInv, "array.unb");
    Value *U1 = EmitQuadInv(U2);
    Value *Rot = EmitRotL(U1);
    return B.CreateSub(Rot, Bias, "array.s0");
  }
  default: {
    Value *R0 = B.CreateAdd(OpaqueCipher, XMask3, "array.dec.r0");
    Value *Ur = EmitRotR(R0);
    Value *U2 = B.CreateSub(Ur, Bias, "array.unb");
    Value *U1 = EmitQuadInv(U2);
    return B.CreateMul(U1, MulInv, "array.s0");
  }
  }
}

static Value *emitFeistelCorePow2(IRBuilder<NoFolder> &B, Value *Val, Value *K1,
                                  Value *K2, Value *K3, Value *M1, Value *M2,
                                  Value *M3, unsigned Bits, unsigned Sh1,
                                  unsigned Sh2, unsigned Sh3,
                                  int64_t &Instructions) {
  Type *I64 = Val->getType();
  unsigned LowBits = (Bits + 1u) / 2u;
  unsigned HighBits = Bits - LowBits;
  uint64_t MaskL = (UINT64_C(1) << LowBits) - 1u;
  uint64_t MaskH = (UINT64_C(1) << HighBits) - 1u;
  Value *L0 = B.CreateLShr(Val, ConstantInt::get(I64, LowBits), "array.pf.l0");
  Value *R0 = B.CreateAnd(Val, ConstantInt::get(I64, MaskL), "array.pf.r0");
  // Round 1: L1 = L0 ^ F1(R0)
  Value *T1a = B.CreateXor(R0, K1, "array.pf.t1a");
  Value *T1 = B.CreateMul(T1a, M1, "array.pf.t1");
  Value *T1Sq = B.CreateMul(T1, T1, "array.pf.q1");
  Value *T1Sh = B.CreateLShr(T1, ConstantInt::get(I64, Sh1), "array.pf.s1");
  Value *F1a = B.CreateXor(T1Sq, T1Sh, "array.pf.f1a");
  Value *F1 = B.CreateAnd(F1a, ConstantInt::get(I64, MaskH), "array.pf.f1");
  Value *L1 = B.CreateXor(L0, F1, "array.pf.l1");
  // Round 2: R2 = R0 ^ F2(L1)
  Value *T2a = B.CreateAdd(L1, K2, "array.pf.t2a");
  Value *T2 = B.CreateMul(T2a, M2, "array.pf.t2");
  Value *T2Sq = B.CreateMul(T2, T2, "array.pf.q2");
  Value *T2Sh = B.CreateLShr(T2, ConstantInt::get(I64, Sh2), "array.pf.s2");
  Value *F2a = B.CreateXor(T2Sq, T2Sh, "array.pf.f2a");
  Value *F2 = B.CreateAnd(F2a, ConstantInt::get(I64, MaskL), "array.pf.f2");
  Value *R2 = B.CreateXor(R0, F2, "array.pf.r2");
  // Round 3: L3 = L1 ^ F3(R2)
  Value *T3a = B.CreateXor(R2, K3, "array.pf.t3a");
  Value *T3 = B.CreateMul(T3a, M3, "array.pf.t3");
  Value *T3Sq = B.CreateMul(T3, T3, "array.pf.q3");
  Value *T3Sh = B.CreateLShr(T3, ConstantInt::get(I64, Sh3), "array.pf.s3");
  Value *F3a = B.CreateXor(T3Sq, T3Sh, "array.pf.f3a");
  Value *F3 = B.CreateAnd(F3a, ConstantInt::get(I64, MaskH), "array.pf.f3");
  Value *L3 = B.CreateXor(L1, F3, "array.pf.l3");
  Value *L3Sh = B.CreateShl(L3, ConstantInt::get(I64, LowBits), "array.pf.l3s");
  Value *Out = B.CreateOr(L3Sh, R2, "array.pf.out");
  Instructions += 25;
  return Out;
}

static Value *emitScatterIndex(IRBuilder<NoFolder> &B, Value *SlotIdx,
                               const IndexedPlan &Plan, Value *PermXor,
                               Value *PermTConst, Value *PermStride2,
                               Value *PermAdd, int64_t &Instructions) {
  Type *I64 = SlotIdx->getType();
  if (!Plan.UseWhiteBoxPair)
    return SlotIdx;
  if (Plan.IsPow2) {
    Value *M = B.CreateMul(SlotIdx, PermTConst, "array.wb.sm");
    Value *X = B.CreateXor(M, PermXor, "array.wb.sx");
    Value *Out =
        B.CreateAnd(X, ConstantInt::get(I64, Plan.ElemCount - 1), "array.p.idx");
    Instructions += 3;
    return Out;
  }
  Value *M = B.CreateMul(SlotIdx, PermStride2, "array.wb.sm");
  Value *A = B.CreateAdd(M, PermAdd, "array.wb.sa");
  Value *Out =
      B.CreateURem(A, ConstantInt::get(I64, Plan.ElemCount), "array.p.idx");
  Instructions += 3;
  return Out;
}

static Value *emitWhiteBoxPairUnmix(IRBuilder<NoFolder> &B, Value *OpaqueU,
                                    Value *OpaqueM, Value *PairK,
                                    Value *IsRight, Value *K0U, Value *M2U,
                                    Value *QMulU, Type *ElemTy,
                                    unsigned ElemBits, const IndexedPlan &Plan,
                                    int64_t &Instructions) {
  Type *I64 = PairK->getType();
  Value *X1 = B.CreateSelect(IsRight, OpaqueM, OpaqueU, "array.wb.x1");
  Value *Y1 = B.CreateSelect(IsRight, OpaqueU, OpaqueM, "array.wb.y1");
  Value *PS0 = B.CreateMul(PairK, M2U, "array.wb.ps0");
  Value *PS = B.CreateXor(PS0, K0U, "array.wb.ps");
  Value *PSSh1 =
      B.CreateLShr(PS, ConstantInt::get(I64, Plan.PairSh1), "array.wb.sh1");
  Value *PK1_64 = B.CreateXor(PS, PSSh1, "array.wb.pk164");
  Value *PSM = B.CreateMul(PS, M2U, "array.wb.psm");
  Value *PSSh2 =
      B.CreateLShr(PS, ConstantInt::get(I64, Plan.PairSh2), "array.wb.sh2");
  Value *PK2_64 = B.CreateXor(PSM, PSSh2, "array.wb.pk264");
  Value *PK1 = PK1_64;
  Value *PK2 = PK2_64;
  if (ElemBits < 64) {
    PK1 = B.CreateTrunc(PK1_64, ElemTy, "array.wb.pk1");
    PK2 = B.CreateTrunc(PK2_64, ElemTy, "array.wb.pk2");
    Instructions += 2;
  }
  Value *PM2 = B.CreateXor(QMulU, ConstantInt::get(ElemTy, 2), "array.wb.pm2");
  // Inverse Round 2 (additive Feistel): Y0 = Y1 - G2(X1)
  Value *A2 = B.CreateAdd(X1, PK2, "array.wb.a2");
  Value *M2v = B.CreateMul(A2, PM2, "array.wb.m2");
  Value *Sq2 = B.CreateMul(X1, X1, "array.wb.sq2");
  Value *T2 = B.CreateXor(M2v, Sq2, "array.wb.t2");
  Value *G2L = B.CreateShl(T2, ConstantInt::get(ElemTy, Plan.PairRot2),
                           "array.wb.g2l");
  Value *G2R = B.CreateLShr(
      T2, ConstantInt::get(ElemTy, ElemBits - Plan.PairRot2), "array.wb.g2r");
  Value *G2 = B.CreateOr(G2L, G2R, "array.wb.g2");
  Value *Y0 = B.CreateSub(Y1, G2, "array.wb.y0");
  // Inverse Round 1 (XOR Feistel): X0 = X1 ^ F1(Y0)
  Value *A1 = B.CreateXor(Y0, PK1, "array.wb.a1");
  Value *M1v = B.CreateMul(A1, QMulU, "array.wb.m1");
  Value *Sq1 = B.CreateMul(Y0, Y0, "array.wb.sq1");
  Value *T1 = B.CreateXor(M1v, Sq1, "array.wb.t1");
  Value *F1L = B.CreateShl(T1, ConstantInt::get(ElemTy, Plan.PairRot1),
                           "array.wb.f1l");
  Value *F1R = B.CreateLShr(
      T1, ConstantInt::get(ElemTy, ElemBits - Plan.PairRot1), "array.wb.f1r");
  Value *F1 = B.CreateOr(F1L, F1R, "array.wb.f1");
  Value *X0 = B.CreateXor(X1, F1, "array.wb.x0");
  Value *Out = B.CreateSelect(IsRight, Y0, X0, "array.wb.unmix");
  Instructions += 27;
  return Out;
}

IndexedPlan deriveIndexedPlan(const IndexedKey &Key, uint64_t ElemCount,
                              unsigned ElemBits, bool AllowPerm,
                              bool ForceModN = false,
                              const IndexedPlan *SharedShape = nullptr,
                              bool AllowTargetK = true) {
  IndexedPlan P;
  P.Key = Key;
  P.ElemCount = ElemCount;
  unsigned W = ElemBits >= 8 ? ElemBits : 8;
  uint64_t MaskW = (W == 64) ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
  uint64_t S = splitMix64(Key.K0 ^ (Key.K1 * UINT64_C(0x9e3779b97f4a7c15)) ^
                          Key.B0 ^ (Key.B1 * UINT64_C(0xbf58476d1ce4e5b9)));
  P.Root = splitMix64(S);
  if (P.Root == 0)
    P.Root = UINT64_C(0xd1b54a32d192ed03);
  P.KeyMul = splitMix64(S ^ UINT64_C(0x66)) | UINT64_C(1);
  if (P.KeyMul == 1)
    P.KeyMul = UINT64_C(0xbf58476d1ce4e5b9);
  P.KeyQuad = splitMix64(S ^ UINT64_C(0x6767)) | UINT64_C(1);
  if (P.KeyQuad == 1)
    P.KeyQuad = UINT64_C(0x94d049bb133111eb);
  P.M2 = Key.B1 | UINT64_C(1);
  if (P.M2 == 1)
    P.M2 = UINT64_C(0x94d049bb133111eb);
  P.QMul = splitMix64(S ^ UINT64_C(0x7777)) | UINT64_C(1);
  if ((P.QMul & MaskW) <= 1)
    P.QMul ^= UINT64_C(2);

  if (SharedShape) {
    for (unsigned I = 0; I != 10; ++I)
      P.KeyShifts[I] = SharedShape->KeyShifts[I];
    P.QuadShift = SharedShape->QuadShift;
    P.KsSh0 = SharedShape->KsSh0;
    P.KsSh1 = SharedShape->KsSh1;
    P.KsSh2 = SharedShape->KsSh2;
    P.KsSh3 = SharedShape->KsSh3;
    P.KsShQ = SharedShape->KsShQ;
    P.RotV = SharedShape->RotV;
    P.RotA = SharedShape->RotA;
    P.RotB = SharedShape->RotB;
    P.ElemCipherFamily = SharedShape->ElemCipherFamily;
    P.FeistelSh1 = SharedShape->FeistelSh1;
    P.FeistelSh2 = SharedShape->FeistelSh2;
    P.FeistelSh3 = SharedShape->FeistelSh3;
    P.PairSh1 = SharedShape->PairSh1;
    P.PairSh2 = SharedShape->PairSh2;
    P.PairRot1 = SharedShape->PairRot1;
    P.PairRot2 = SharedShape->PairRot2;
  } else {
    for (unsigned I = 0; I != 10; ++I) {
      P.KeyShifts[I] = 11u + static_cast<unsigned>(
                                 splitMix64(S ^ (UINT64_C(0x7100) + I)) % 21u);
    }
    P.QuadShift =
        17u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7200)) % 21u);
    P.KsSh0 =
        11u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7300)) % 19u);
    P.KsSh1 =
        13u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7301)) % 19u);
    P.KsSh2 =
        9u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7302)) % 19u);
    P.KsSh3 =
        11u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7303)) % 19u);
    P.KsShQ =
        19u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7304)) % 19u);
    P.RotV =
        1u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7305)) % (W - 1u));
    unsigned Half = W / 2;
    P.RotA =
        1 + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x44)) % (Half - 1));
    P.RotB =
        Half + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x55)) % Half);
    P.ElemCipherFamily =
        static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7306)) & UINT64_C(3));
    P.FeistelSh1 =
        13u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7401)) % 17u);
    P.FeistelSh2 =
        13u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7402)) % 17u);
    P.FeistelSh3 =
        13u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7403)) % 17u);
    P.PairSh1 =
        11u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7404)) % 19u);
    P.PairSh2 =
        15u + static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7405)) % 19u);
    // Pick odd rotations so white-box pair unmixing crosses byte boundaries
    // and never collides with fixed power-of-2 shift fingerprints (`<< 6`, `<< 16`).
    unsigned HalfRots = std::max(1u, W / 2u);
    P.PairRot1 =
        1u + 2u * static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7406)) % HalfRots);
    P.PairRot2 =
        1u + 2u * static_cast<unsigned>(splitMix64(S ^ UINT64_C(0x7407)) % HalfRots);
    if (HalfRots > 1u && P.PairRot2 == P.PairRot1)
      P.PairRot2 = ((P.PairRot2 + 2u) % W);
  }

  if (AllowPerm && ElemCount >= 2) {
    P.HasPerm = true;
    P.IsPow2 = !ForceModN && ((ElemCount & (ElemCount - 1)) == 0);
    if (P.IsPow2) {
      P.FeistelBits = static_cast<unsigned>(llvm::Log2_64(ElemCount));
      P.UseWhiteBoxPair = AllowTargetK && ElemCount >= 4;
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
      // Klimov-Shamir T-function constant: C == 7 (mod 8) guarantees both
      // maximal single-cycle mixing mod 2^k AND (C & 3) == 3 != 1 so outer
      // white-box scatter `u * C` never places paired cells adjacent mod 2^k.
      uint64_t TLow =
          (splitMix64(S ^ UINT64_C(0x4445)) & UINT64_C(1)) ? UINT64_C(7)
                                                           : UINT64_C(15);
      P.PermTConst =
          (splitMix64(S ^ UINT64_C(0x4444)) & ~UINT64_C(15)) | TLow;
      P.PermXor2 = splitMix64(S ^ UINT64_C(0x5555));
      // Populate upper bits above IdxMask with independent 64-bit noise so
      // blinded permutation constants never leak upper bits of the key state.
      uint64_t HiMask = ~IdxMask;
      P.PermXor |= splitMix64(S ^ UINT64_C(0x1111)) & HiMask;
      P.PermMul |= splitMix64(S ^ UINT64_C(0x2222)) & HiMask;
      P.PermAdd |= splitMix64(S ^ UINT64_C(0x3333)) & HiMask;
      // Guarantee logical index 0 never stays at physical index 0.
      for (unsigned Try = 0; Try < 16 && P.physIndex(0) == 0; ++Try)
        P.PermXor2 ^= (UINT64_C(1) << (Try & 7u));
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
      if (AllowTargetK && ElemCount >= 3) {
        P.UseNonPow2Feistel = true;
        P.FeistelBits = static_cast<unsigned>(llvm::Log2_64(ElemCount));
        P.UseWhiteBoxPair = ElemCount >= 4;
        uint64_t Start2 =
            (splitMix64(S ^ UINT64_C(0x2222)) % (ElemCount - 1)) + 1;
        uint64_t Stride2 = Stride;
        for (uint64_t Off = 0; Off != ElemCount - 1; ++Off) {
          uint64_t Cand = ((Start2 - 1 + Off) % (ElemCount - 1)) + 1;
          if (ElemCount >= 3 && Cand == 1)
            continue;
          if (std::gcd(Cand, ElemCount) == 1) {
            Stride2 = Cand;
            if (Cand != Stride)
              break;
          }
        }
        P.PermStride2 = Stride2;
        P.PermAdd2 =
            (splitMix64(S ^ UINT64_C(0x3333)) % (ElemCount - 1)) + 1;
        if (ElemCount >= 3 && P.PermAdd2 == P.PermAdd)
          P.PermAdd2 = (P.PermAdd2 % (ElemCount - 1)) + 1;
      }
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
                             bool ForceModN = false,
                             const IndexedPlan *SharedShape = nullptr,
                             bool AllowTargetK = true) {
  if (auto *S = dyn_cast<StructType>(C->getType())) {
    Constant *Inner = encodeIndexedArray(C->getAggregateElement(0u), ElemBits,
                                         Key, AllowPerm, ForceModN,
                                         SharedShape, AllowTargetK);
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
    IndexedPlan Plan = deriveIndexedPlan(Key, Count, ElemBits, AllowPerm,
                                         ForceModN, SharedShape, AllowTargetK);
    SmallVector<uint64_t, 64> SlotCiphers(static_cast<size_t>(Count), 0);
    for (uint64_t I = 0; I != Count; ++I) {
      uint64_t Plain = 0;
      for (unsigned BIdx = 0; BIdx != ElemBytes; ++BIdx) {
        auto *ByteC = cast<ConstantInt>(
            C->getAggregateElement(static_cast<unsigned>(I * ElemBytes + BIdx)));
        Plain |= (ByteC->getZExtValue() & UINT64_C(0xFF)) << (8u * BIdx);
      }
      uint64_t Enc = Plan.encodeElement(Plain & MaskW, I, ElemBits, MaskW);
      SlotCiphers[static_cast<size_t>(Plan.feistelIndex(I))] = Enc;
    }
    SmallVector<uint64_t, 64> PhysCiphers(static_cast<size_t>(Count), 0);
    if (Plan.UseWhiteBoxPair) {
      uint64_t EvenLimit = Count & ~UINT64_C(1);
      for (uint64_t K = 0; K * 2 < EvenLimit; ++K) {
        auto [X1, Y1] = Plan.entanglePair(
            SlotCiphers[static_cast<size_t>(2 * K)],
            SlotCiphers[static_cast<size_t>(2 * K + 1)], K, ElemBits, MaskW);
        PhysCiphers[static_cast<size_t>(Plan.scatterIndex(2 * K))] = X1;
        PhysCiphers[static_cast<size_t>(Plan.scatterIndex(2 * K + 1))] = Y1;
      }
      if (EvenLimit < Count) {
        PhysCiphers[static_cast<size_t>(Plan.scatterIndex(EvenLimit))] =
            SlotCiphers[static_cast<size_t>(EvenLimit)];
      }
    } else {
      PhysCiphers = SlotCiphers;
    }
    SmallVector<uint8_t, 64> OutBytes(static_cast<size_t>(TotalBytes), 0);
    for (uint64_t Phys = 0; Phys != Count; ++Phys) {
      uint64_t Enc = PhysCiphers[static_cast<size_t>(Phys)];
      for (unsigned BIdx = 0; BIdx != ElemBytes; ++BIdx) {
        OutBytes[static_cast<size_t>(Phys * ElemBytes + BIdx)] =
            static_cast<uint8_t>((Enc >> (8u * BIdx)) & UINT64_C(0xFF));
      }
    }
    return ConstantDataArray::get(C->getContext(), OutBytes);
  }
  uint64_t Count = A->getNumElements();
  IndexedPlan Plan = deriveIndexedPlan(Key, Count, ElemBits, AllowPerm,
                                       ForceModN, SharedShape, AllowTargetK);
  SmallVector<uint64_t, 64> SlotCiphers(static_cast<size_t>(Count), 0);
  for (uint64_t I = 0; I != Count; ++I) {
    auto *CI =
        cast<ConstantInt>(C->getAggregateElement(static_cast<unsigned>(I)));
    uint64_t Plain = CI->getZExtValue() & MaskW;
    uint64_t Enc = Plan.encodeElement(Plain, I, ElemBits, MaskW);
    SlotCiphers[static_cast<size_t>(Plan.feistelIndex(I))] = Enc;
  }
  SmallVector<uint64_t, 64> PhysCiphers(static_cast<size_t>(Count), 0);
  if (Plan.UseWhiteBoxPair) {
    uint64_t EvenLimit = Count & ~UINT64_C(1);
    for (uint64_t K = 0; K * 2 < EvenLimit; ++K) {
      auto [X1, Y1] = Plan.entanglePair(
          SlotCiphers[static_cast<size_t>(2 * K)],
          SlotCiphers[static_cast<size_t>(2 * K + 1)], K, ElemBits, MaskW);
      PhysCiphers[static_cast<size_t>(Plan.scatterIndex(2 * K))] = X1;
      PhysCiphers[static_cast<size_t>(Plan.scatterIndex(2 * K + 1))] = Y1;
    }
    if (EvenLimit < Count) {
      PhysCiphers[static_cast<size_t>(Plan.scatterIndex(EvenLimit))] =
          SlotCiphers[static_cast<size_t>(EvenLimit)];
    }
  } else {
    PhysCiphers = SlotCiphers;
  }
  SmallVector<Constant *, 16> Elements(Count, nullptr);
  Type *ElemTy = A->getElementType();
  for (uint64_t Phys = 0; Phys != Count; ++Phys)
    Elements[Phys] = ConstantInt::get(ElemTy, PhysCiphers[static_cast<size_t>(Phys)]);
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
          Next->getOpcode() != Instruction::Mul &&
          Next->getOpcode() != Instruction::Xor)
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
             NOp == Instruction::Mul || NOp == Instruction::Xor) &&
            Next->getType() == BO->getType() &&
            Next->getOperand(0) != Next->getOperand(1) &&
            Next->getOperand(0) != Src && Next->getOperand(1) != Src &&
            Next->getOperand(0) != BO && Next->getOperand(1) != BO &&
            dominatedNonDeeperLoop(Feed, Next, DT, LI)) {
          if (NOp == Instruction::Xor) {
            NetDelta = 6 + BridgeExtra;
          } else {
            NetDelta = ((NOp == Instruction::Mul) ? 15 : 14) + BridgeExtra;
          }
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
    if (const User *OnlyU = singleUniqueUser(BO)) {
      if (BO->hasOneUse()) {
        if (const auto *Next = dyn_cast<BinaryOperator>(OnlyU)) {
          unsigned NOp = Next->getOpcode();
          if ((NOp == Instruction::Add || NOp == Instruction::Sub) &&
              Next->getType() == BO->getType() &&
              Next->getOperand(0) != Next->getOperand(1) &&
              Next->getOperand(0) != Src && Next->getOperand(1) != Src &&
              Next->getOperand(0) != BO && Next->getOperand(1) != BO &&
              dominatedNonDeeperLoop(BO, Next, DT, LI)) {
            NetDelta = 15; // associative 2-stage add/sub keeps R2 split
            return true;
          }
        }
      }
      const Function *F = BO->getFunction();
      unsigned W = BO->getType()->getIntegerBitWidth();
      if (F && !F->hasFnAttribute("lyra.vm.force") &&
          (W == 8 || W == 16 || W == 32 || W == 64)) {
        const Instruction *Feed = BO;
        const BinaryOperator *Next =
            BO->hasOneUse() ? dyn_cast<BinaryOperator>(OnlyU) : nullptr;
        if (Next && Next->getOpcode() != Instruction::Xor)
          Next = nullptr;
        uint64_t BridgeExtra = 0;
        if (!Next && isSameWidthLinearXorBridge(BO, OnlyU, DT, LI)) {
          const auto *MidW = cast<Instruction>(OnlyU);
          if (const auto *Cand =
                  dyn_cast<BinaryOperator>(*MidW->user_begin())) {
            Feed = MidW;
            Next = Cand;
            BridgeExtra = 1;
          }
        }
        if (Next && Next->getOpcode() == Instruction::Xor &&
            Next->getType() == BO->getType() &&
            Next->getOperand(0) != Next->getOperand(1) &&
            Next->getOperand(0) != Src && Next->getOperand(1) != Src &&
            Next->getOperand(0) != BO && Next->getOperand(1) != BO &&
            dominatedNonDeeperLoop(Feed, Next, DT, LI)) {
          // Kogge-Stone 2-share A2B keeps (Other +/- Plain) split through
          // optional rotl/shift into the downstream XOR without recombining.
          uint64_t A2BCost = (W == 8) ? 20 : (W == 16) ? 25 : (W == 32) ? 30 : 35;
          NetDelta = 14 + A2BCost + BridgeExtra;
        }
      }
    }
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
  if (LeafCount >= 2 && Src->getFunction() &&
      !Src->getFunction()->hasFnAttribute("lyra.vm.force")) {
    ExtraOverPlain += static_cast<uint64_t>(LeafCount - 1) * 10;
  }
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

  auto emitMaskedA2B2 = [&](IRBuilder<NoFolder> &B, Value *ArithX, Value *ArithY,
                            Value *MaskSrc) -> std::pair<Value *, Value *> {
    unsigned W = OpTy->getIntegerBitWidth();
    Value *BiasOp = Sh.Bias;
    if (BiasOp->getType() != OpTy) {
      BiasOp = B.CreateZExtOrTrunc(BiasOp, OpTy, "array.a2b.bt");
      ++Instructions;
    }
    Value *M = maskBarrier(B, B.CreateXor(MaskSrc, BiasOp, "array.a2b.m"),
                           "array.a2b.mb", Instructions, ScalarMD);
    Value *G = B.CreateAnd(ArithX, ArithY, "array.a2b.g0");
    Value *P = B.CreateXor(ArithX, ArithY, "array.a2b.p0");
    Instructions += 3;
    for (unsigned Shift = 1; Shift < W; Shift <<= 1) {
      Value *Gs = B.CreateShl(G, ConstantInt::get(OpTy, Shift), "array.a2b.gs");
      Value *PG = B.CreateAnd(P, Gs, "array.a2b.pg");
      G = B.CreateXor(G, PG, "array.a2b.g");
      Instructions += 3;
      if ((Shift << 1) < W) {
        Value *Ps =
            B.CreateShl(P, ConstantInt::get(OpTy, Shift), "array.a2b.ps");
        P = B.CreateAnd(P, Ps, "array.a2b.p");
        Instructions += 2;
      }
    }
    Value *Carry = B.CreateShl(G, ConstantInt::get(OpTy, 1), "array.a2b.c");
    Value *XM = B.CreateXor(ArithX, M, "array.a2b.xm");
    Value *B0 = maskBarrier(B, B.CreateXor(XM, Carry, "array.a2b.b0"),
                            "array.a2b.b0b", Instructions, ScalarMD);
    Value *B1 = maskBarrier(B, B.CreateXor(ArithY, M, "array.a2b.b1"),
                            "array.a2b.b1b", Instructions, ScalarMD);
    Instructions += 4;
    return {B0, B1};
  };

  auto applyXorBridge = [&](Instruction *MidW, Value *&ShareA, Value *&ShareB) {
    IRBuilder<NoFolder> WB(MidW);
    WB.SetCurrentDebugLocation(MidW->getDebugLoc());
    if (auto *II = dyn_cast<IntrinsicInst>(MidW)) {
      Function *Callee = II->getCalledFunction();
      Value *Amt = II->getArgOperand(2);
      auto *C0 = WB.CreateCall(Callee, {ShareA, ShareA, Amt}, "array.fuse2.r0");
      auto *C1 = WB.CreateCall(Callee, {ShareB, ShareB, Amt}, "array.fuse2.r1");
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
  };

  auto finishTwoStage = [&](BinaryOperator *NextBO, Instruction *MidW,
                            Value *Fused2) {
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
  };

  switch (BO->getOpcode()) {
  case Instruction::Xor: {
    Value *T1 = maskBarrier(UB, UB.CreateXor(Other, Sh.S0, "array.fuse.x1"),
                            "array.fuse.x1b", Instructions, ScalarMD);
    Value *T2 = maskBarrier(UB, UB.CreateXor(T1, Sh.S1, "array.fuse.x2"),
                            "array.fuse.x2b", Instructions, ScalarMD);
    Instructions += 2;
    // Two-stage xor -> [optional linear-over-XOR wrap] -> add/sub/mul/xor:
    // keeps (Other ^ Plain) split in shares (T2, S2) through an optional
    // rotate/shift bridge directly into a dominated downstream consumer so
    // even (Other, Other ^ Plain) never appear as a 2-stream XOR pair!
    if (User *OnlyU = singleUniqueUser(BO)) {
      Instruction *MidW = nullptr;
      BinaryOperator *NextBO =
          BO->hasOneUse() ? dyn_cast<BinaryOperator>(OnlyU) : nullptr;
      if (NextBO && NextBO->getOpcode() != Instruction::Add &&
          NextBO->getOpcode() != Instruction::Sub &&
          NextBO->getOpcode() != Instruction::Mul &&
          NextBO->getOpcode() != Instruction::Xor)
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
             NOp == Instruction::Mul || NOp == Instruction::Xor) &&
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
          if (MidW)
            applyXorBridge(MidW, ShareA, ShareB);
          IRBuilder<NoFolder> NB(NextBO);
          NB.SetCurrentDebugLocation(NextBO->getDebugLoc());
          Value *Fused2 = nullptr;
          if (NOp == Instruction::Xor) {
            Value *X1 = maskBarrier(
                NB, NB.CreateXor(NextOther, ShareA, "array.fuse2.x1"),
                "array.fuse2.x1b", Instructions, ScalarMD);
            Fused2 = NB.CreateXor(X1, ShareB, "array.fuse2.x2");
            Instructions += 2;
          } else {
            Value *Other2F = NB.CreateFreeze(NextOther, "array.fuse2.xf");
            ++Instructions;
            auto [ArithA, R2] = emitMaskedB2A2(NB, ShareA, ShareB, Other2F);
            if (NOp == Instruction::Add) {
              Value *A1 = maskBarrier(
                  NB, NB.CreateAdd(Other2F, ArithA, "array.fuse2.add1"),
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
              Value *M1 = maskBarrier(
                  NB, NB.CreateMul(Other2F, ArithA, "array.fuse2.mul1"),
                  "array.fuse2.mul1b", Instructions, ScalarMD);
              Value *M2 = NB.CreateMul(Other2F, R2, "array.fuse2.mul2");
              Fused2 = NB.CreateAdd(M1, M2, "array.fuse2.mul3");
              Instructions += 3;
            }
          }
          finishTwoStage(NextBO, MidW, Fused2);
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
  case Instruction::Add:
  case Instruction::Sub: {
    bool IsSub = (BO->getOpcode() == Instruction::Sub);
    bool NegR2 = IsSub && !LoadIsLHS;
    Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
    ++Instructions;
    auto [ArithA, R2] = emitMaskedB2A3(OtherF);
    Value *T1 = nullptr;
    if (!IsSub) {
      T1 = maskBarrier(UB, UB.CreateAdd(OtherF, ArithA, "array.fuse.add1"),
                       "array.fuse.add1b", Instructions, ScalarMD);
    } else if (LoadIsLHS) {
      T1 = maskBarrier(UB, UB.CreateSub(ArithA, OtherF, "array.fuse.sub1"),
                       "array.fuse.sub1b", Instructions, ScalarMD);
    } else {
      T1 = maskBarrier(UB, UB.CreateSub(OtherF, ArithA, "array.fuse.sub1"),
                       "array.fuse.sub1b", Instructions, ScalarMD);
    }
    ++Instructions;

    // Two-stage Add/Sub -> Add/Sub (associative) OR Add/Sub -> [rotl/shift] ->
    // Xor (Kogge-Stone 2-share A2B) keeps (Other +/- Plain) split without ever
    // recombining plaintext or intermediate table sums.
    if (User *OnlyU = singleUniqueUser(BO)) {
      if (BO->hasOneUse()) {
        if (auto *NextBO = dyn_cast<BinaryOperator>(OnlyU)) {
          unsigned NOp = NextBO->getOpcode();
          bool NextLHS = (NextBO->getOperand(0) == BO);
          Value *NextOther =
              NextLHS ? NextBO->getOperand(1) : NextBO->getOperand(0);
          auto *NextOtherInst = dyn_cast<Instruction>(NextOther);
          if ((NOp == Instruction::Add || NOp == Instruction::Sub) &&
              NextBO->getType() == OpTy &&
              NextBO->getOperand(0) != NextBO->getOperand(1) &&
              NextOther != Src && NextOther != BO &&
              !ProtectedBatch.contains(NextBO) &&
              (!NextOtherInst || !ProtectedBatch.contains(NextOtherInst)) &&
              dominatedNonDeeperLoop(BO, NextBO, DT, LI)) {
            ProtectedBatch.insert(NextBO);
            IRBuilder<NoFolder> NB(NextBO);
            NB.SetCurrentDebugLocation(NextBO->getDebugLoc());
            Value *Fused2 = nullptr;
            if (NOp == Instruction::Add) {
              Value *A2 = maskBarrier(
                  NB, NB.CreateAdd(T1, NextOther, "array.fuse2.aa1"),
                  "array.fuse2.aa1b", Instructions, ScalarMD);
              Fused2 = NegR2 ? NB.CreateSub(A2, R2, "array.fuse2.aa2")
                             : NB.CreateAdd(A2, R2, "array.fuse2.aa2");
            } else if (NextLHS) {
              Value *A2 = maskBarrier(
                  NB, NB.CreateSub(T1, NextOther, "array.fuse2.as1"),
                  "array.fuse2.as1b", Instructions, ScalarMD);
              Fused2 = NegR2 ? NB.CreateSub(A2, R2, "array.fuse2.as2")
                             : NB.CreateAdd(A2, R2, "array.fuse2.as2");
            } else {
              Value *A2 = maskBarrier(
                  NB, NB.CreateSub(NextOther, T1, "array.fuse2.sa1"),
                  "array.fuse2.sa1b", Instructions, ScalarMD);
              Fused2 = NegR2 ? NB.CreateAdd(A2, R2, "array.fuse2.sa2")
                             : NB.CreateSub(A2, R2, "array.fuse2.sa2");
            }
            Instructions += 2;
            finishTwoStage(NextBO, nullptr, Fused2);
            return;
          }
        }
      }
      unsigned W = OpTy->getIntegerBitWidth();
      if (BO->getFunction() &&
          !BO->getFunction()->hasFnAttribute("lyra.vm.force") &&
          (W == 8 || W == 16 || W == 32 || W == 64)) {
        Instruction *MidW = nullptr;
        BinaryOperator *NextBO =
            BO->hasOneUse() ? dyn_cast<BinaryOperator>(OnlyU) : nullptr;
        if (NextBO && NextBO->getOpcode() != Instruction::Xor)
          NextBO = nullptr;
        if (!NextBO && isSameWidthLinearXorBridge(BO, OnlyU, DT, LI)) {
          auto *CandW = cast<Instruction>(OnlyU);
          if (!ProtectedBatch.contains(CandW)) {
            if (auto *CandBO =
                    dyn_cast<BinaryOperator>(*CandW->user_begin())) {
              MidW = CandW;
              NextBO = CandBO;
            }
          }
        }
        if (NextBO && NextBO->getOpcode() == Instruction::Xor) {
          Instruction *Feed = MidW ? MidW : static_cast<Instruction *>(BO);
          bool NextLHS = (NextBO->getOperand(0) == Feed);
          Value *NextOther =
              NextLHS ? NextBO->getOperand(1) : NextBO->getOperand(0);
          auto *NextOtherInst = dyn_cast<Instruction>(NextOther);
          if (NextBO->getType() == OpTy &&
              NextBO->getOperand(0) != NextBO->getOperand(1) &&
              NextOther != Src && NextOther != BO && NextOther != MidW &&
              !ProtectedBatch.contains(NextBO) &&
              (!NextOtherInst || !ProtectedBatch.contains(NextOtherInst)) &&
              dominatedNonDeeperLoop(Feed, NextBO, DT, LI)) {
            if (MidW)
              ProtectedBatch.insert(MidW);
            ProtectedBatch.insert(NextBO);
            Value *ArithY = R2;
            if (NegR2) {
              ArithY = maskBarrier(
                  UB, UB.CreateSub(ConstantInt::get(OpTy, 0), R2, "array.a2b.ny"),
                  "array.a2b.nyb", Instructions, ScalarMD);
              ++Instructions;
            }
            auto [ShareA, ShareB] = emitMaskedA2B2(UB, T1, ArithY, OtherF);
            if (MidW)
              applyXorBridge(MidW, ShareA, ShareB);
            IRBuilder<NoFolder> NB(NextBO);
            NB.SetCurrentDebugLocation(NextBO->getDebugLoc());
            Value *X1 = maskBarrier(
                NB, NB.CreateXor(NextOther, ShareA, "array.fuse2.ax1"),
                "array.fuse2.ax1b", Instructions, ScalarMD);
            Value *Fused2 = NB.CreateXor(X1, ShareB, "array.fuse2.ax2");
            Instructions += 2;
            finishTwoStage(NextBO, MidW, Fused2);
            return;
          }
        }
      }
    }

    Fused = NegR2 ? UB.CreateSub(T1, R2, "array.fuse.sub2")
                  : UB.CreateAdd(T1, R2, IsSub ? "array.fuse.sub2"
                                               : "array.fuse.add2");
    ++Instructions;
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

// Re-mask a 3-share tuple (S0 ^ S1 ^ S2 == Plain) at a secondary consumer site
// so multiple uses of the same loaded table element never expose correlated
// share triples across dynamic traces.
ShareTriple refreshSharesForUser(Instruction *InsertBefore,
                                 const ShareTriple &Sh, unsigned UserIdx,
                                 int64_t &Instructions, MDNode *ScalarMD) {
  Type *OpTy = Sh.S0->getType();
  unsigned W = OpTy->getIntegerBitWidth();
  if (UserIdx == 0 || W < 8 || W > 64)
    return Sh;
  IRBuilder<NoFolder> RB(InsertBefore);
  RB.SetCurrentDebugLocation(InsertBefore->getDebugLoc());
  Value *BiasOp = Sh.Bias;
  if (BiasOp->getType() != OpTy) {
    BiasOp = RB.CreateZExtOrTrunc(BiasOp, OpTy, "array.rf.bt");
    ++Instructions;
  }
  uint64_t OddC =
      (splitMix64((static_cast<uint64_t>(UserIdx) * UINT64_C(0x9e3779b97f4a7c15)) ^
                  (static_cast<uint64_t>(Sh.RotA) << 8) ^
                  static_cast<uint64_t>(Sh.RotB)) |
       UINT64_C(1));
  if (W < 64)
    OddC &= (UINT64_C(1) << W) - 1;
  unsigned RShift = ((UserIdx * 5u + Sh.RotA) % (W - 1)) + 1;
  Value *R1Raw =
      RB.CreateMul(BiasOp, ConstantInt::get(OpTy, OddC), "array.rf.m");
  Value *R1 = maskBarrier(RB, R1Raw, "array.rf.r1", Instructions, ScalarMD);
  Value *R2Hi = RB.CreateLShr(R1, ConstantInt::get(OpTy, RShift), "array.rf.hi");
  Value *R2Lo =
      RB.CreateShl(R1, ConstantInt::get(OpTy, W - RShift), "array.rf.lo");
  Value *R2 = RB.CreateOr(R2Hi, R2Lo, "array.rf.r2");
  Value *R12 = RB.CreateXor(R1, R2, "array.rf.r12");
  Value *S0p = maskBarrier(RB, RB.CreateXor(Sh.S0, R1, "array.rf.s0"),
                           "array.rf.s0b", Instructions, ScalarMD);
  Value *S1p = maskBarrier(RB, RB.CreateXor(Sh.S1, R2, "array.rf.s1"),
                           "array.rf.s1b", Instructions, ScalarMD);
  Value *S2p = RB.CreateXor(Sh.S2, R12, "array.rf.s2");
  Instructions += 8;
  return ShareTriple{S0p, S1p, S2p, Sh.Bias, Sh.RotA, Sh.RotB};
}

// Consumer-coupled 3-share decoding: keeps the loaded table element (or closed
// PHI over table elements) in 3 Boolean shares (S0 ^ S1 ^ S2 == Plain) and
// fuses decoding directly into dominated BinaryOperators, ICmpInst eq/ne (via
// LU GF(2) linear map + per-index odd multiplier), and linear-over-XOR wrappers
// (fshl/fshr/zext/trunc/shl/lshr), with optional 2-stage xor/add/sub fusion
// and per-user share refreshing, so plaintext Plain[i] never materializes.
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
  bool RefreshMultiUsers =
      Src->getFunction() &&
      !Src->getFunction()->hasFnAttribute("lyra.vm.force") &&
      (DirectBinOps.size() + DirectICmps.size() + WrapperUsers.size()) >= 2;
  unsigned UserIdx = 0;
  for (BinaryOperator *BO : DirectBinOps) {
    ShareTriple USh =
        RefreshMultiUsers
            ? refreshSharesForUser(BO, Sh, UserIdx, Instructions, ScalarMD)
            : Sh;
    ++UserIdx;
    fuseBinaryUser(Src, BO, USh, Instructions, DT, LI, ProtectedBatch,
                   ScalarMD);
  }
  for (ICmpInst *IC : DirectICmps) {
    ShareTriple USh =
        RefreshMultiUsers
            ? refreshSharesForUser(IC, Sh, UserIdx, Instructions, ScalarMD)
            : Sh;
    ++UserIdx;
    fuseICmpUser(Src, IC, USh, Instructions, ScalarMD);
  }

  for (Instruction *W : WrapperUsers) {
    ShareTriple BaseSh =
        RefreshMultiUsers
            ? refreshSharesForUser(W, Sh, UserIdx, Instructions, ScalarMD)
            : Sh;
    ++UserIdx;
    IRBuilder<NoFolder> WB(W);
    WB.SetCurrentDebugLocation(W->getDebugLoc());
    ShareTriple WSh{nullptr, nullptr, nullptr, BaseSh.Bias, BaseSh.RotA,
                    BaseSh.RotB};
    if (auto *II = dyn_cast<IntrinsicInst>(W)) {
      Function *Callee = II->getCalledFunction();
      Value *Amt = II->getArgOperand(2);
      auto *C0 =
          WB.CreateCall(Callee, {BaseSh.S0, BaseSh.S0, Amt}, "array.rot.u");
      auto *C1 =
          WB.CreateCall(Callee, {BaseSh.S1, BaseSh.S1, Amt}, "array.rot.r1");
      auto *C2 =
          WB.CreateCall(Callee, {BaseSh.S2, BaseSh.S2, Amt}, "array.rot.r2");
      C0->setDebugLoc(W->getDebugLoc());
      C1->setDebugLoc(W->getDebugLoc());
      C2->setDebugLoc(W->getDebugLoc());
      WSh.S0 = C0;
      WSh.S1 = C1;
      WSh.S2 = C2;
      Instructions += 3;
    } else if (isa<ZExtInst>(W)) {
      WSh.S0 = WB.CreateZExt(BaseSh.S0, W->getType(), "array.ext.s0");
      WSh.S1 = WB.CreateZExt(BaseSh.S1, W->getType(), "array.ext.s1");
      WSh.S2 = WB.CreateZExt(BaseSh.S2, W->getType(), "array.ext.s2");
      Instructions += 3;
    } else if (isa<TruncInst>(W)) {
      WSh.S0 = WB.CreateTrunc(BaseSh.S0, W->getType(), "array.tr.s0");
      WSh.S1 = WB.CreateTrunc(BaseSh.S1, W->getType(), "array.tr.s1");
      WSh.S2 = WB.CreateTrunc(BaseSh.S2, W->getType(), "array.tr.s2");
      Instructions += 3;
    } else {
      auto *Shift = cast<BinaryOperator>(W);
      Value *Amt = Shift->getOperand(1);
      if (Shift->getOpcode() == Instruction::Shl) {
        WSh.S0 = WB.CreateShl(BaseSh.S0, Amt, "array.shl.s0");
        WSh.S1 = WB.CreateShl(BaseSh.S1, Amt, "array.shl.s1");
        WSh.S2 = WB.CreateShl(BaseSh.S2, Amt, "array.shl.s2");
      } else {
        WSh.S0 = WB.CreateLShr(BaseSh.S0, Amt, "array.lshr.s0");
        WSh.S1 = WB.CreateLShr(BaseSh.S1, Amt, "array.lshr.s1");
        WSh.S2 = WB.CreateLShr(BaseSh.S2, Amt, "array.lshr.s2");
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
      G.getName().starts_with("__lyra") || G.getName().contains(".lyra.pf.") ||
      G.getName().contains(".lyra.vm."))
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

static uint8_t copyByteKey(uint8_t Key, uint64_t ByteOffset) {
  uint64_t Mixed = splitMix64((uint64_t(Key) * UINT64_C(0x9e3779b97f4a7c15)) ^
                              (ByteOffset * UINT64_C(0xbf58476d1ce4e5b9) + 1));
  uint8_t Byte = static_cast<uint8_t>(Mixed & 0xFF);
  return Byte ? Byte : static_cast<uint8_t>(Key | 1);
}

static uint64_t copyChunkMask(uint8_t Key, uint64_t StartOffset, unsigned Width) {
  uint64_t Mask = 0;
  for (unsigned B = 0; B != Width; ++B)
    Mask |= uint64_t(copyByteKey(Key, StartOffset + B)) << (8 * B);
  return Mask;
}

Constant *encodeByteStream(Constant *C, uint8_t Key, uint64_t &ByteOffset) {
  if (auto *I = dyn_cast<ConstantInt>(C)) {
    unsigned W = I->getBitWidth();
    unsigned N = W / 8;
    uint64_t Mask = copyChunkMask(Key, ByteOffset, N);
    ByteOffset += N;
    uint64_t WidthMask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
    return ConstantInt::get(I->getType(), (I->getZExtValue() ^ Mask) & WidthMask);
  }
  SmallVector<Constant *, 16> Elements;
  if (auto *A = dyn_cast<ArrayType>(C->getType())) {
    for (uint64_t I = 0; I != A->getNumElements(); ++I)
      Elements.push_back(encodeByteStream(
          C->getAggregateElement(static_cast<unsigned>(I)), Key, ByteOffset));
    return ConstantArray::get(A, Elements);
  }
  auto *S = cast<StructType>(C->getType());
  for (unsigned I = 0; I != S->getNumElements(); ++I)
    Elements.push_back(
        encodeByteStream(C->getAggregateElement(I), Key, ByteOffset));
  return ConstantStruct::get(S, Elements);
}

unsigned chunks(uint64_t N) {
  return N / 8 + ((N & 4) != 0) + ((N & 2) != 0) + (N & 1);
}

struct CopySite {
  MemCpyInst *Call;
  uint64_t StartOffset;
  uint64_t Length;
  AllocaInst *EphemeralAlloca = nullptr;
  int64_t EphemeralOffset = 0;
  // (insert_before, use_volatile_stores_for_win_funclet)
  SmallVector<std::pair<Instruction *, bool>, 4> WipeBefore;
};

enum class CallWipeKind {
  NormalCall,
  InvokeLandingPad,
  InvokeCleanupPad,
  InvokeCatchSwitch,
};

struct CallSite {
  CallBase *Call = nullptr;
  CallWipeKind Kind = CallWipeKind::NormalCall;
  SmallVector<std::pair<unsigned, uint64_t>, 2> Args;
};

static bool isKnownReadOnlyNoCaptureArraySink(const CallBase &CB,
                                              unsigned ArgNo) {
  if (ArgNo > 1)
    return false;
  const Function *Callee = CB.getCalledFunction();
  if (!Callee)
    return false;
  StringRef Name = Callee->getName();
  if (Name.starts_with("\01"))
    Name = Name.drop_front();
  if (Name.starts_with("_"))
    Name = Name.drop_front();
  return Name == "memcmp" || Name == "bcmp" || Name == "timingsafe_memcmp" ||
         Name == "timingsafe_bcmp" || Name == "CRYPTO_memcmp" ||
         Name == "sodium_memcmp";
}

static bool functionHasWindowsEhPads(const Function &F) {
  for (const BasicBlock &BB : F)
    if (BB.isEHPad() && !isa<LandingPadInst>(BB.getFirstNonPHIIt()))
      return true;
  return false;
}

static bool functionSafeForEphemeralStack(const Function &F, bool &HasInvoke) {
  if (F.getMemoryEffects() != MemoryEffects::unknown() ||
      F.hasFnAttribute(Attribute::Speculatable) ||
      F.hasFnAttribute(Attribute::Naked) ||
      F.hasFnAttribute(Attribute::ReturnsTwice) ||
      F.hasFnAttribute(Attribute::Convergent))
    return false;
  HasInvoke = false;
  for (const BasicBlock &BB : F) {
    for (const Instruction &Inst : BB) {
      if (const auto *CB = dyn_cast<CallBase>(&Inst)) {
        if (CB->isMustTailCall())
          return false;
        if (isa<InvokeInst>(CB))
          HasInvoke = true;
      }
    }
  }
  return true;
}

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
  SmallVector<CallSite, 4> CallSites;
  SmallSetVector<GlobalVariable *, 8> GroupGlobals;
  SmallVector<uint64_t, 8> GroupBytes;
  SmallSetVector<SelectInst *, 16> GroupSelects;
  SmallVector<SelectAccess, 16> TopoSelects;
  DenseMap<Function *, std::unique_ptr<DominatorTree>> DTs;
  DenseMap<Function *, std::unique_ptr<LoopInfo>> LIs;
  bool WantIndexedMode = false;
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
      if (F.hasFnAttribute("lyra.runtime"))
        continue;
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
    CopySite Site{&C, uint64_t(Offset), N, nullptr, 0, {}};
    uint64_t Charge = N ? 6 * chunks(N) - 1 : 0;
    // Tier 94 + Target F: Ephemeral per-call volatile zeroizing for
    // `--array-encode-indexed` copies into static entry-block stack buffers
    // (normal, Itanium EH landingpad/resume, and Windows MSVC cleanuppad paths).
    if (WantIndexedMode && N > 0) {
      Function *F = C.getFunction();
      int64_t DestOff = 0;
      Value *DestBase = GetPointerBaseWithConstantOffset(
          C.getRawDest(), DestOff, M.getDataLayout());
      bool HasInvoke = false;
      if (auto *AI = dyn_cast_or_null<AllocaInst>(DestBase);
          AI && AI->isStaticAlloca() && AI->getParent() == &F->getEntryBlock() &&
          AI->getAddressSpace() == 0 && DestOff >= 0 &&
          functionSafeForEphemeralStack(*F, HasInvoke)) {
        auto AllocSz = AI->getAllocationSize(M.getDataLayout());
        if (AllocSz && !AllocSz->isScalable() &&
            AllocSz->getFixedValue() >= static_cast<uint64_t>(DestOff) + N) {
          // Prefer `llvm.lifetime.end` hooks on `AI` (automatically cover both
          // normal and EH cleanup paths); otherwise fall back to `ret`/`resume`/
          // top-level Windows `cleanupret` exits.
          SmallVector<std::pair<Instruction *, bool>, 4> LifetimeEnds;
          bool LifetimeTooMany = false;
          SmallVector<const Value *, 8> Work{AI};
          SmallPtrSet<const Value *, 16> Seen{AI};
          while (!Work.empty() && !LifetimeTooMany) {
            const Value *V = Work.pop_back_val();
            for (const User *U : V->users()) {
              if (const auto *II = dyn_cast<IntrinsicInst>(U)) {
                if (II->getIntrinsicID() == Intrinsic::lifetime_end) {
                  if (LifetimeEnds.size() >= 4) {
                    LifetimeTooMany = true;
                    break;
                  }
                  bool InWinPad =
                      II->getParent()->isEHPad() &&
                      !isa<LandingPadInst>(II->getParent()->getFirstNonPHIIt());
                  LifetimeEnds.push_back(
                      {const_cast<IntrinsicInst *>(II), InWinPad});
                }
              } else if (isa<BitCastInst>(U) || isa<GetElementPtrInst>(U)) {
                if (Seen.insert(U).second)
                  Work.push_back(U);
              }
            }
          }
          SmallVector<std::pair<Instruction *, bool>, 4> WipePts;
          if (!LifetimeTooMany && !LifetimeEnds.empty()) {
            WipePts = std::move(LifetimeEnds);
          } else if (LifetimeEnds.empty()) {
            bool WinEh = functionHasWindowsEhPads(*F);
            bool SawWinCleanup = false;
            bool ExitsOk = true;
            for (BasicBlock &BB : *F) {
              Instruction *T = BB.getTerminator();
              if (isa<ReturnInst, ResumeInst>(T)) {
                if (WipePts.size() >= 4) {
                  ExitsOk = false;
                  break;
                }
                WipePts.push_back({T, false});
              } else if (auto *CR = dyn_cast<CleanupReturnInst>(T)) {
                // Only wipe inside top-level cleanuppads (`within none`).
                if (isa<ConstantTokenNone>(CR->getCleanupPad()->getParentPad())) {
                  if (WipePts.size() >= 4) {
                    ExitsOk = false;
                    break;
                  }
                  WipePts.push_back({T, true});
                  SawWinCleanup = true;
                }
              }
            }
            if (!ExitsOk || (WinEh && HasInvoke && !SawWinCleanup))
              WipePts.clear();
          }
          if (!WipePts.empty()) {
            uint64_t WipeCharge = 0;
            for (const auto &WP : WipePts) {
              WipeCharge += (DestOff != 0 ? 1u : 0u) +
                            (WP.second ? 2u * chunks(N) : 1u);
            }
            if (FunctionUsed.lookup(F) + PendingGrowth[F] + Charge + WipeCharge <=
                    FunctionGrowth &&
                Used[5] + Growth + Charge + WipeCharge <= ModuleGrowth) {
              Site.EphemeralAlloca = AI;
              Site.EphemeralOffset = DestOff;
              Site.WipeBefore = std::move(WipePts);
              Charge += WipeCharge;
            }
          }
        }
      }
    }
    Copies.push_back(std::move(Site));
    PendingGrowth[C.getFunction()] += Charge;
    Growth += Charge;
    return 0;
  }

  unsigned callSite(CallBase &CB, unsigned ArgNo, GlobalVariable &G) {
    if (!WantIndexedMode || Bytes == 0 || Bytes > 64 || CB.isMustTailCall() ||
        CB.isInlineAsm() || isa<IntrinsicInst>(&CB) ||
        CB.getOperandBundle(LLVMContext::OB_funclet) ||
        ArgNo >= CB.arg_size() ||
        !ordinaryPointer(CB.getArgOperand(ArgNo)->getType()))
      return 7;
    // Leave NUL-terminated C string literals to `--string-enc` / `--string-stack`
    // / `--string-lazy` so array call-sink decoding never steals string literals.
    if (auto *CDA = dyn_cast<ConstantDataArray>(G.getInitializer());
        CDA && CDA->isCString())
      return 7;
    int64_t Offset = 0;
    Value *Base = GetPointerBaseWithConstantOffset(
        CB.getArgOperand(ArgNo), Offset, M.getDataLayout());
    if (Base != &G || Offset < 0 || uint64_t(Offset) >= Bytes)
      return 7;
    bool KnownSink = isKnownReadOnlyNoCaptureArraySink(CB, ArgNo);
    bool ReadOnly = KnownSink || CB.onlyReadsMemory() || CB.onlyReadsMemory(ArgNo);
    bool NoCapture = KnownSink || CB.doesNotCapture(ArgNo);
    if (!ReadOnly || !NoCapture)
      return 7;
    Function *F = CB.getFunction();
    bool HasInvoke = false;
    if (!functionSafeForEphemeralStack(*F, HasInvoke))
      return 7;
    CallWipeKind Kind = CallWipeKind::NormalCall;
    if (auto *CI = dyn_cast<CallInst>(&CB)) {
      if (!(CI->doesNotThrow() || KnownSink) || !CI->getNextNode())
        return 7;
      Kind = CallWipeKind::NormalCall;
    } else if (auto *II = dyn_cast<InvokeInst>(&CB)) {
      BasicBlock *Unw = II->getUnwindDest();
      Instruction *Pad = &*Unw->getFirstNonPHIIt();
      if (isa<LandingPadInst>(Pad)) {
        if (!Pad->getNextNode())
          return 7;
        Kind = CallWipeKind::InvokeLandingPad;
      } else if (isa<CleanupPadInst>(Pad)) {
        if (!Pad->getNextNode())
          return 7;
        Kind = CallWipeKind::InvokeCleanupPad;
      } else if (auto *CS = dyn_cast<CatchSwitchInst>(Pad)) {
        if (!isa<ConstantTokenNone>(CS->getParentPad()))
          return 7;
        Kind = CallWipeKind::InvokeCatchSwitch;
      } else {
        return 7;
      }
    } else {
      return 7;
    }
    for (CallSite &Existing : CallSites) {
      if (Existing.Call == &CB) {
        if (Existing.Args.size() >= 4)
          return 9;
        Existing.Args.push_back({ArgNo, uint64_t(Offset)});
        if (Offset != 0) {
          PendingGrowth[F] += 1;
          Growth += 1;
        }
        return 0;
      }
    }
    if (Copies.size() + CallSites.size() >= ArrayCopies)
      return 9;
    uint64_t DecodeCharge = 1 + 6 * chunks(Bytes) + (Offset != 0 ? 1u : 0u);
    uint64_t WipeCharge = 1;
    if (Kind == CallWipeKind::InvokeLandingPad)
      WipeCharge = 3;
    else if (Kind == CallWipeKind::InvokeCleanupPad)
      WipeCharge = 2 + 2 * chunks(Bytes);
    else if (Kind == CallWipeKind::InvokeCatchSwitch)
      WipeCharge = 4 + 2 * chunks(Bytes);
    uint64_t Charge = DecodeCharge + WipeCharge;
    CallSite Site;
    Site.Call = &CB;
    Site.Kind = Kind;
    Site.Args.push_back({ArgNo, uint64_t(Offset)});
    CallSites.push_back(std::move(Site));
    PendingGrowth[F] += Charge;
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
    CallSites.clear();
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
          36 + 3 * (SA.TrueVarTerms.size() + SA.FalseVarTerms.size());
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
      uint64_t Charge = 72 + 3 * Entry.VarTerms.size() +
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
    CallSites.clear();
    PendingGrowth.clear();
    GroupGlobals.clear();
    GroupBytes.clear();
    GroupSelects.clear();
    TopoSelects.clear();
    Bytes = Growth = 0;
    WantIndexedMode = WantIndexed;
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
        } else if (auto *CB = dyn_cast<CallBase>(User)) {
          if (unsigned R = callSite(*CB, U.getOperandNo(), G))
            return R;
        } else {
          if (isa<SelectInst>(User))
            SawSelect = true;
          return WantIndexed && SawSelect ? planSelectGroup(G) : 7;
        }
      }
    }
    bool HasRead = !Loads.empty() || !CallSites.empty();
    for (const CopySite &Site : Copies)
      HasRead |= Site.Length != 0;
    if (!HasRead)
      return 10;
    unsigned ElemBits = 0;
    uint64_t ElemCount = 0;
    if (WantIndexed && Copies.empty() && CallSites.empty() && !Loads.empty() &&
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
          uint64_t Hoist = HoistedFns.insert(F).second ? (HasPerm ? 96 : 72) : 0;
          uint64_t PermCost = HasPerm ? (ElemCount >= 4 ? 76 : 24) : 0;
          uint64_t Extra =
              Hoist + 45 + PermCost + 3 * Entry.VarTerms.size() + FuseExtra;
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
    uint64_t MaxModG = WantIndexed ? IndexedModuleGrowth : ModuleGrowth;
    uint64_t MaxFnG = WantIndexed ? IndexedFunctionGrowth : FunctionGrowth;
    if (Used[1] == ArrayLimit || Used[2] + Bytes > ModuleBytes ||
        Used[3] + Loads.size() > ModuleLoads ||
        Used[4] + Copies.size() + CallSites.size() > ModuleCopies ||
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
    bool PerByteCopyStream =
        Loads.empty() && (!Copies.empty() || !CallSites.empty()) &&
        M.getDataLayout().isLittleEndian();
    uint64_t Mask = uint64_t(Key) * UINT64_C(0x0101010101010101);
    int64_t Instructions = 0;
    int64_t EphemeralZeroized = 0;
    auto emitVolatileZero = [&](IRBuilder<NoFolder> &WB, Value *BasePtr,
                                int64_t BaseOff, uint64_t Length,
                                bool UseVolatileStores) {
      Value *WipePtr = BasePtr;
      if (BaseOff != 0) {
        auto *WIdx = ConstantInt::get(
            M.getDataLayout().getIndexType(WipePtr->getType()), BaseOff);
        WipePtr = WB.CreateGEP(WB.getInt8Ty(), WipePtr, WIdx,
                               "array.ephemeral.ptr");
        cast<Instruction>(WipePtr)->setMetadata(Marker, Generated);
        ++Instructions;
      }
      if (!UseVolatileStores) {
        auto *WipeCall = WB.CreateMemSetInline(
            WipePtr, Align(1), WB.getInt8(0),
            ConstantInt::get(WB.getInt64Ty(), Length),
            /*IsVolatile=*/true);
        WipeCall->setMetadata(Marker, Generated);
        ++Instructions;
        return;
      }
      uint64_t Off = 0;
      for (unsigned Width : {8, 4, 2, 1}) {
        while (Length - Off >= Width) {
          Value *Dst = WipePtr;
          if (Off != 0) {
            auto *Idx = ConstantInt::get(
                M.getDataLayout().getIndexType(Dst->getType()), Off);
            Dst = WB.CreateGEP(WB.getInt8Ty(), Dst, Idx, "array.wipe.ptr");
            cast<Instruction>(Dst)->setMetadata(Marker, Generated);
            ++Instructions;
          }
          auto *Zero = ConstantInt::get(WB.getIntNTy(Width * 8), 0);
          auto *Store = WB.CreateAlignedStore(Zero, Dst, Align(1),
                                              /*isVolatile=*/true);
          Store->setMetadata(Marker, Generated);
          ++Instructions;
          Off += Width;
        }
      }
    };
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
          uint64_t ChunkMask =
              PerByteCopyStream
                  ? copyChunkMask(Key, Site.StartOffset + Offset, Width)
                  : Mask;
          LLVMValueRef Raw = Decoder(Opaque, wrap(Call), wrap(Load), ChunkMask);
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
      if (Site.EphemeralAlloca && !Site.WipeBefore.empty()) {
        for (const auto &WP : Site.WipeBefore) {
          IRBuilder<NoFolder> WB(WP.first);
          WB.SetCurrentDebugLocation(WP.first->getDebugLoc());
          emitVolatileZero(WB, Site.EphemeralAlloca, Site.EphemeralOffset,
                           Site.Length, WP.second);
        }
        ++EphemeralZeroized;
      }
      Call->eraseFromParent();
      --Instructions;
    }
    for (const CallSite &Site : CallSites) {
      CallBase *CB = Site.Call;
      Function *F = CB->getFunction();
      BasicBlock &Entry = F->getEntryBlock();
      BasicBlock::iterator AllocaPt = Entry.begin();
      while (AllocaPt != Entry.end() && isa<AllocaInst>(AllocaPt))
        ++AllocaPt;
      IRBuilder<NoFolder> EB(&Entry, AllocaPt);
      EB.SetCurrentDebugLocation(CB->getDebugLoc());
      Align BufAlign = std::max(Align(1), Global->getAlign().valueOrOne());
      auto *Buf = EB.CreateAlloca(ArrayType::get(EB.getInt8Ty(), Bytes),
                                  nullptr, "array.stack.buf");
      Buf->setAlignment(BufAlign);
      Buf->setMetadata(Marker, Generated);
      ++Instructions;

      IRBuilder<NoFolder> B(CB);
      B.SetCurrentDebugLocation(CB->getDebugLoc());
      uint64_t Offset = 0;
      for (unsigned Width : {8, 4, 2, 1}) {
        while (Bytes - Offset >= Width) {
          Value *Source = Global;
          Value *Dest = Buf;
          if (Offset) {
            auto *SIdx = ConstantInt::get(
                M.getDataLayout().getIndexType(Source->getType()), Offset);
            auto *DIdx = ConstantInt::get(
                M.getDataLayout().getIndexType(Dest->getType()), Offset);
            Source = B.CreateGEP(B.getInt8Ty(), Source, SIdx, "array.source");
            Dest = B.CreateGEP(B.getInt8Ty(), Dest, DIdx, "array.dest");
            cast<Instruction>(Source)->setMetadata(Marker, Generated);
            cast<Instruction>(Dest)->setMetadata(Marker, Generated);
            Instructions += 2;
          }
          auto *Load = B.CreateAlignedLoad(
              B.getIntNTy(Width * 8), Source,
              commonAlignment(BufAlign, Offset), "array.cipher");
          Load->setMetadata(Marker, Copy);
          uint64_t ChunkMask =
              PerByteCopyStream ? copyChunkMask(Key, Offset, Width) : Mask;
          LLVMValueRef Raw = Decoder(Opaque, wrap(CB), wrap(Load), ChunkMask);
          if (!Raw)
            return false;
          auto *Plain = cast<Instruction>(unwrap(Raw));
          Plain->setDebugLoc(CB->getDebugLoc());
          if (auto *Barrier = dyn_cast<Instruction>(Plain->getOperand(0)))
            Barrier->setDebugLoc(CB->getDebugLoc());
          auto *Store = B.CreateAlignedStore(
              Plain, Dest, commonAlignment(BufAlign, Offset));
          Store->setMetadata(Marker, Generated);
          Instructions += 4;
          Offset += Width;
        }
      }

      for (const auto &ArgEntry : Site.Args) {
        Value *ArgPtr = Buf;
        if (ArgEntry.second != 0) {
          auto *AIdx = ConstantInt::get(
              M.getDataLayout().getIndexType(ArgPtr->getType()),
              ArgEntry.second);
          ArgPtr = B.CreateGEP(B.getInt8Ty(), ArgPtr, AIdx, "array.stack.arg");
          cast<Instruction>(ArgPtr)->setMetadata(Marker, Generated);
          ++Instructions;
        }
        CB->setArgOperand(ArgEntry.first, ArgPtr);
      }

      if (Site.Kind == CallWipeKind::NormalCall) {
        auto *CI = cast<CallInst>(CB);
        CI->setTailCallKind(CallInst::TCK_None);
        IRBuilder<NoFolder> WB(CI->getNextNode());
        WB.SetCurrentDebugLocation(CI->getDebugLoc());
        emitVolatileZero(WB, Buf, 0, Bytes, /*UseVolatileStores=*/false);
      } else {
        auto *II = cast<InvokeInst>(CB);
        BasicBlock *InvokeBB = II->getParent();
        BasicBlock *OrigNorm = II->getNormalDest();
        BasicBlock *OrigUnw = II->getUnwindDest();
        BasicBlock *NormTramp =
            BasicBlock::Create(C, "array.stack.norm", F);
        IRBuilder<NoFolder> NB(NormTramp);
        NB.SetCurrentDebugLocation(II->getDebugLoc());
        emitVolatileZero(NB, Buf, 0, Bytes, /*UseVolatileStores=*/false);
        auto *Br = NB.CreateBr(OrigNorm);
        Br->setMetadata(Marker, Generated);
        ++Instructions;
        II->setNormalDest(NormTramp);
        OrigNorm->replacePhiUsesWith(InvokeBB, NormTramp);

        if (Site.Kind == CallWipeKind::InvokeLandingPad) {
          Instruction *AfterPad = OrigUnw->getFirstNonPHIIt()->getNextNode();
          IRBuilder<NoFolder> UB(AfterPad);
          UB.SetCurrentDebugLocation(AfterPad->getDebugLoc());
          emitVolatileZero(UB, Buf, 0, Bytes, /*UseVolatileStores=*/false);
        } else if (Site.Kind == CallWipeKind::InvokeCleanupPad) {
          Instruction *AfterPad = OrigUnw->getFirstNonPHIIt()->getNextNode();
          IRBuilder<NoFolder> UB(AfterPad);
          UB.SetCurrentDebugLocation(AfterPad->getDebugLoc());
          emitVolatileZero(UB, Buf, 0, Bytes, /*UseVolatileStores=*/true);
        } else {
          auto *CS = cast<CatchSwitchInst>(&*OrigUnw->getFirstNonPHIIt());
          BasicBlock *UnwTramp =
              BasicBlock::Create(C, "array.stack.unwind", F);
          IRBuilder<NoFolder> UB(UnwTramp);
          UB.SetCurrentDebugLocation(II->getDebugLoc());
          auto *CP = UB.CreateCleanupPad(CS->getParentPad(), {},
                                         "array.stack.cp");
          CP->setMetadata(Marker, Generated);
          ++Instructions;
          emitVolatileZero(UB, Buf, 0, Bytes, /*UseVolatileStores=*/true);
          auto *CR = UB.CreateCleanupRet(CP, OrigUnw);
          CR->setMetadata(Marker, Generated);
          ++Instructions;
          II->setUnwindDest(UnwTramp);
          OrigUnw->replacePhiUsesWith(InvokeBB, UnwTramp);
        }
      }
      ++EphemeralZeroized;
    }
    // Commit the immutable initializer only after all decoder callbacks succeed.
    // On callback failure the Rust caller returns an error, never output IR.
    if (PerByteCopyStream) {
      uint64_t ByteOffset = 0;
      Global->setInitializer(
          encodeByteStream(Global->getInitializer(), Key, ByteOffset));
    } else {
      Global->setInitializer(encode(Global->getInitializer(), Key));
    }
    uint64_t TotalCopies = Copies.size() + CallSites.size();
    Global->setMetadata(Marker, numbers(C, {1, Bytes, Loads.size(), TotalCopies, Growth}));
    ++Used[1];
    Used[2] += Bytes;
    Used[3] += Loads.size();
    Used[4] += TotalCopies;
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
    Added[2] = TotalCopies;
    Added[3] = Instructions;
    Added[4] = EphemeralZeroized;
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
      Value *QMul = nullptr;
      Value *PermXor = nullptr;
      Value *PermMul = nullptr;
      Value *PermAdd = nullptr;
      Value *PermTConst = nullptr;
      Value *PermXor2 = nullptr;
      Value *PermStride = nullptr;
      Value *PermStride2 = nullptr;
      Value *PermAdd2 = nullptr;
      Value *CallMask = nullptr;
      uint64_t SlotMul[14] = {};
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
      // Functions scheduled for immediate VM bytecode virtualization already
      // hide all entry constants inside keyed opaque-dispatch VM bytecode and
      // nonlinear VM handlers; emitting native-only dual-identity opaque zeros
      // and inline entry-block MBA key reconstructions into a VM-bound input
      // bloats the VM interpreter without improving VM resistance. Keep the
      // exact same table encoding/decoding math while using a compact rolling
      // key derivation for VM-bound functions.
      bool VmBound = F->hasFnAttribute("lyra.vm.force");
      Value *EffRoot = OpaqueRoot;
      Value *EffMul = OpaqueMul;
      Value *EffQuad = nullptr;
      if (!VmBound) {
        EffQuad = EB.CreateXor(
            OpaqueMul, ConstantInt::get(I64, Plan.KeyQuad ^ Plan.KeyMul),
            "array.key.q0");
        MarkArrayInst(EffQuad);
        ++Instructions;
        OpaqueZeroPair ZPair = emitDecompilerOpaqueZeroPair(
            EB, *F, Plan.Root ^ Plan.KeyMul ^ Plan.KeyQuad, Barrier, Opaque,
            Anchor, Scalar, Instructions);
        if (ZPair.Za && ZPair.Zb) {
          uint64_t MixR =
              splitMix64(Plan.Root ^ UINT64_C(0x3c6ef372fe94f82b)) | UINT64_C(1);
          uint64_t MixM =
              splitMix64(Plan.KeyMul ^ UINT64_C(0xa54ff53a5f1d36f1)) | UINT64_C(1);
          uint64_t MixQ =
              splitMix64(Plan.KeyQuad ^ UINT64_C(0x510e527fade682d1)) | UINT64_C(1);
          Value *PR = EB.CreateMul(ZPair.Za, ConstantInt::get(I64, MixR),
                                   "array.key.zpr");
          Value *PM = EB.CreateMul(ZPair.Zb, ConstantInt::get(I64, MixM),
                                   "array.key.zpm");
          Value *ZSum = EB.CreateAdd(ZPair.Za, ZPair.Zb, "array.key.zqs");
          Value *PQ = EB.CreateMul(ZSum, ConstantInt::get(I64, MixQ),
                                   "array.key.zpq");
          EffRoot = EB.CreateXor(OpaqueRoot, PR, "array.key.zr");
          EffMul = EB.CreateXor(OpaqueMul, PM, "array.key.zm");
          EffQuad = EB.CreateXor(EffQuad, PQ, "array.key.zq");
          MarkArrayInst(PR);
          MarkArrayInst(PM);
          MarkArrayInst(ZSum);
          MarkArrayInst(PQ);
          MarkArrayInst(EffRoot);
          MarkArrayInst(EffMul);
          MarkArrayInst(EffQuad);
          Instructions += 7;
        }
      }
      auto AdvanceRef = [&](uint64_t St, unsigned Shift) -> uint64_t {
        if (VmBound)
          return (St ^ (St >> Shift)) * Plan.KeyMul;
        return advanceKeyState(St, Plan.KeyMul, Plan.KeyQuad, Shift,
                               Plan.QuadShift);
      };
      auto StepState = [&](Value *St, unsigned Shift) -> Value * {
        Value *Sh =
            EB.CreateLShr(St, ConstantInt::get(I64, Shift), "array.key.rs");
        Value *Xr = EB.CreateXor(St, Sh, "array.key.rx");
        Value *Lin = EB.CreateMul(Xr, EffMul, "array.key.rm");
        MarkArrayInst(Sh);
        MarkArrayInst(Xr);
        MarkArrayInst(Lin);
        Instructions += 3;
        if (VmBound)
          return Lin;
        Value *Sq = EB.CreateMul(St, St, "array.key.rq0");
        Value *SqM = EB.CreateMul(Sq, EffQuad, "array.key.rq1");
        Value *SqS = EB.CreateLShr(SqM, ConstantInt::get(I64, Plan.QuadShift),
                                   "array.key.rq2");
        Value *Nx = EB.CreateXor(Lin, SqS, "array.key.rn");
        MarkArrayInst(Sq);
        MarkArrayInst(SqM);
        MarkArrayInst(SqS);
        MarkArrayInst(Nx);
        Instructions += 4;
        return Nx;
      };
      auto UnblindKey = [&](Value *St, uint64_t PlainKey, uint64_t StateVal,
                            uint64_t MixSeed, const char *OutName) -> Value * {
        if (VmBound) {
          Value *Out = EB.CreateXor(
              St, ConstantInt::get(I64, PlainKey ^ StateVal), OutName);
          MarkArrayInst(Out);
          ++Instructions;
          return Out;
        }
        return emitMbaUnblind64(EB, St, PlainKey, StateVal, MixSeed, Scalar,
                                Instructions, OutName);
      };
      // Tier 21/36/56 quadratic rolling key schedule with per-array seeded
      // shifts, dual-identity opaque-zero perturbation, and inline MBA key
      // reconstruction so neither LLVM opt -O3 nor native decompilers see a
      // linear key-derivation prologue.
      uint64_t S0 = Plan.Root;
      uint64_t S1 = AdvanceRef(S0, Plan.KeyShifts[0]);
      uint64_t S2 = AdvanceRef(S1, Plan.KeyShifts[1]);
      uint64_t S3 = AdvanceRef(S2, Plan.KeyShifts[2]);
      uint64_t S4 = AdvanceRef(S3, Plan.KeyShifts[3]);
      uint64_t S5 = AdvanceRef(S4, Plan.KeyShifts[4]);
      Value *St0 = EffRoot;
      Value *St1 = StepState(St0, Plan.KeyShifts[0]);
      Value *St2 = StepState(St1, Plan.KeyShifts[1]);
      Value *St3 = StepState(St2, Plan.KeyShifts[2]);
      Value *St4 = StepState(St3, Plan.KeyShifts[3]);
      Value *St5 = StepState(St4, Plan.KeyShifts[4]);

      uint64_t MixBase = Plan.Root ^ (Plan.KeyMul * UINT64_C(0x9e3779b97f4a7c15));
      FnBlindKeys FK;
      FK.K0 = UnblindKey(St0, Key.K0, S0, MixBase ^ UINT64_C(0x10),
                         "array.key.k0");
      FK.K1 = UnblindKey(St1, Key.K1, S1, MixBase ^ UINT64_C(0x21),
                         "array.key.k1");
      FK.M2 = UnblindKey(St2, Plan.M2, S2, MixBase ^ UINT64_C(0x32),
                         "array.key.m2");
      FK.B0 = UnblindKey(St3, Key.B0, S3, MixBase ^ UINT64_C(0x43),
                         "array.key.b0");
      Value *MulInv64 = UnblindKey(St4, Key.MulInv, S4, MixBase ^ UINT64_C(0x54),
                                   "array.key.mi64");
      Value *QMul64 = UnblindKey(St5, Plan.QMul, S5, MixBase ^ UINT64_C(0x65),
                                 "array.key.qm64");
      if (IndexedElemBits < 64) {
        FK.MulInv = EB.CreateTrunc(MulInv64, ElemTy, "array.key.mi");
        FK.QMul = EB.CreateTrunc(QMul64, ElemTy, "array.key.qm");
        MarkArrayInst(FK.MulInv);
        MarkArrayInst(FK.QMul);
        Instructions += 2;
      } else {
        FK.MulInv = MulInv64;
        FK.QMul = QMul64;
      }

      if (Plan.HasPerm) {
        uint64_t S6 = AdvanceRef(S5, Plan.KeyShifts[5]);
        uint64_t S7 = AdvanceRef(S6, Plan.KeyShifts[6]);
        Value *St6 = StepState(St5, Plan.KeyShifts[5]);
        Value *St7 = StepState(St6, Plan.KeyShifts[6]);
        if (Plan.IsPow2) {
          uint64_t S8 = AdvanceRef(S7, Plan.KeyShifts[7]);
          uint64_t S9 = AdvanceRef(S8, Plan.KeyShifts[8]);
          uint64_t S10 = AdvanceRef(S9, Plan.KeyShifts[9]);
          Value *St8 = StepState(St7, Plan.KeyShifts[7]);
          Value *St9 = StepState(St8, Plan.KeyShifts[8]);
          Value *St10 = StepState(St9, Plan.KeyShifts[9]);
          FK.PermXor = UnblindKey(St6, Plan.PermXor, S6,
                                  MixBase ^ UINT64_C(0x76), "array.perm.x");
          FK.PermMul = UnblindKey(St7, Plan.PermMul, S7,
                                  MixBase ^ UINT64_C(0x87), "array.perm.m");
          FK.PermAdd = UnblindKey(St8, Plan.PermAdd, S8,
                                  MixBase ^ UINT64_C(0x98), "array.perm.a");
          FK.PermTConst = UnblindKey(St9, Plan.PermTConst, S9,
                                     MixBase ^ UINT64_C(0xa9), "array.perm.tc");
          FK.PermXor2 = UnblindKey(St10, Plan.PermXor2, S10,
                                   MixBase ^ UINT64_C(0xba), "array.perm.x2");
        } else {
          FK.PermStride = UnblindKey(St6, Plan.PermStride, S6,
                                     MixBase ^ UINT64_C(0x76), "array.perm.s");
          FK.PermAdd = UnblindKey(St7, Plan.PermAdd, S7,
                                  MixBase ^ UINT64_C(0x87), "array.perm.a");
          if (Plan.UseNonPow2Feistel) {
            uint64_t S8 = AdvanceRef(S7, Plan.KeyShifts[7]);
            uint64_t S9 = AdvanceRef(S8, Plan.KeyShifts[8]);
            Value *St8 = StepState(St7, Plan.KeyShifts[7]);
            Value *St9 = StepState(St8, Plan.KeyShifts[8]);
            FK.PermStride2 =
                UnblindKey(St8, Plan.PermStride2, S8, MixBase ^ UINT64_C(0x98),
                           "array.perm.s2");
            FK.PermAdd2 =
                UnblindKey(St9, Plan.PermAdd2, S9, MixBase ^ UINT64_C(0xa9),
                           "array.perm.a2");
          }
        }
      }
      // Per-call argument-derived dynamic stack-spill mask: masks every
      // hoisted key with `CallMask * SlotMul[k]` so spilled key slots in the
      // frame red zone change unpredictably on every call (`len(set) == N`)
      // and pairwise slot XORs never cancel `CallMask`.
      if (!VmBound) {
        Argument *Arg0 = nullptr;
        Argument *Arg1 = nullptr;
        for (Argument &Arg : F->args()) {
          if (auto *IT = dyn_cast<IntegerType>(Arg.getType())) {
            if (IT->getBitWidth() >= 1 && IT->getBitWidth() <= 64) {
              if (!Arg0)
                Arg0 = &Arg;
              else if (!Arg1) {
                Arg1 = &Arg;
                break;
              }
            }
          }
        }
        if (Arg0) {
          uint64_t CmSeed =
              Plan.Root ^ Plan.KeyMul ^ UINT64_C(0x43414c4c4d534b31);
          auto ToI64Cm = [&](Argument *Arg) -> Value * {
            Value *Frz = EB.CreateFreeze(Arg, "array.cm.f");
            MarkArrayInst(Frz);
            ++Instructions;
            if (Frz->getType() == I64)
              return Frz;
            Value *Ext = EB.CreateZExtOrTrunc(Frz, I64, "array.cm.e");
            MarkArrayInst(Ext);
            ++Instructions;
            return Ext;
          };
          Value *A64 = ToI64Cm(Arg0);
          uint64_t CmMulA = splitMix64(CmSeed ^ UINT64_C(1)) | UINT64_C(1);
          uint64_t CmMulB = splitMix64(CmSeed ^ UINT64_C(2)) | UINT64_C(1);
          uint64_t CmSalt = splitMix64(CmSeed ^ UINT64_C(3)) | UINT64_C(1);
          unsigned CmSh =
              17u + static_cast<unsigned>(splitMix64(CmSeed ^ UINT64_C(4)) % 19u);
          Value *Cm0 =
              EB.CreateMul(A64, ConstantInt::get(I64, CmMulA), "array.cm.a");
          MarkArrayInst(Cm0);
          ++Instructions;
          Value *Cm1 = nullptr;
          if (Arg1) {
            Value *B64 = ToI64Cm(Arg1);
            Cm1 = EB.CreateXor(Cm0, B64, "array.cm.b");
          } else {
            Cm1 =
                EB.CreateXor(Cm0, ConstantInt::get(I64, CmSalt), "array.cm.b");
          }
          MarkArrayInst(Cm1);
          ++Instructions;
          Value *Cm2 =
              EB.CreateMul(Cm1, ConstantInt::get(I64, CmMulB), "array.cm.m");
          Value *CmS =
              EB.CreateLShr(Cm2, ConstantInt::get(I64, CmSh), "array.cm.s");
          Value *CmX = EB.CreateXor(Cm2, CmS, "array.cm.x");
          MarkArrayInst(Cm2);
          MarkArrayInst(CmS);
          MarkArrayInst(CmX);
          Instructions += 3;
          LLVMValueRef RawCm = Barrier(Opaque, wrap(Anchor), wrap(CmX));
          if (!RawCm)
            return false;
          auto *CmBar = cast<Instruction>(unwrap(RawCm));
          CmBar->setDebugLoc(Anchor->getDebugLoc());
          MarkArrayInst(CmBar);
          ++Instructions;
          FK.CallMask = CmBar;
          auto MaskSlot = [&](Value *&Slot, unsigned Idx) {
            if (!Slot)
              return;
            uint64_t SM =
                splitMix64(CmSeed ^ (UINT64_C(0x100) + Idx)) | UINT64_C(1);
            FK.SlotMul[Idx] = SM;
            Value *Prod = EB.CreateMul(FK.CallMask, ConstantInt::get(I64, SM),
                                       "array.cm.sm");
            MarkArrayInst(Prod);
            ++Instructions;
            Value *MVal = Prod;
            if (Slot->getType() != I64) {
              MVal = EB.CreateTrunc(Prod, Slot->getType(), "array.cm.st");
              MarkArrayInst(MVal);
              ++Instructions;
            }
            Slot = EB.CreateXor(Slot, MVal, "array.cm.mk");
            MarkArrayInst(Slot);
            ++Instructions;
          };
          MaskSlot(FK.K0, 0);
          MaskSlot(FK.K1, 1);
          MaskSlot(FK.M2, 2);
          MaskSlot(FK.B0, 3);
          MaskSlot(FK.MulInv, 4);
          MaskSlot(FK.QMul, 5);
          MaskSlot(FK.PermXor, 6);
          MaskSlot(FK.PermMul, 7);
          MaskSlot(FK.PermAdd, 8);
          MaskSlot(FK.PermTConst, 9);
          MaskSlot(FK.PermXor2, 10);
          MaskSlot(FK.PermStride, 11);
          MaskSlot(FK.PermStride2, 12);
          MaskSlot(FK.PermAdd2, 13);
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

      auto UnmaskFK = [&](Value *Masked, unsigned Idx) -> Value * {
        if (!FK.CallMask)
          return Masked;
        Value *Prod = B.CreateMul(
            FK.CallMask, ConstantInt::get(I64, FK.SlotMul[Idx]), "array.unm.m");
        ++Instructions;
        Value *MVal = Prod;
        if (Masked->getType() != I64) {
          MVal = B.CreateTrunc(Prod, Masked->getType(), "array.unm.t");
          ++Instructions;
        }
        ++Instructions;
        return B.CreateXor(Masked, MVal, "array.unm");
      };

      LoadInst *Cipher = nullptr;
      Value *OpaqueCipher = nullptr;
      Value *K0U = UnmaskFK(FK.K0, 0);
      Value *M2U = UnmaskFK(FK.M2, 2);
      Value *QMulU = UnmaskFK(FK.QMul, 5);
      if (Plan.HasPerm) {
        Value *PermXorU = Plan.IsPow2 ? UnmaskFK(FK.PermXor, 6) : nullptr;
        Value *PermMulU = Plan.IsPow2 ? UnmaskFK(FK.PermMul, 7) : nullptr;
        Value *PermAddU = UnmaskFK(FK.PermAdd, 8);
        Value *PermTCU = Plan.IsPow2 ? UnmaskFK(FK.PermTConst, 9) : nullptr;
        Value *PermX2U = Plan.IsPow2 ? UnmaskFK(FK.PermXor2, 10) : nullptr;
        Value *PermStrideU = !Plan.IsPow2 ? UnmaskFK(FK.PermStride, 11) : nullptr;
        Value *PermStride2U =
            (!Plan.IsPow2 && Plan.UseNonPow2Feistel)
                ? UnmaskFK(FK.PermStride2, 12)
                : nullptr;
        Value *PermAdd2U =
            (!Plan.IsPow2 && Plan.UseNonPow2Feistel)
                ? UnmaskFK(FK.PermAdd2, 13)
                : nullptr;

        Value *SlotIdx = nullptr;
        if (Plan.IsPow2) {
          Value *PX = B.CreateXor(IdxVal, PermXorU, "array.p.xor");
          Value *PM = B.CreateMul(PX, PermMulU, "array.p.mul");
          Value *P1 = B.CreateAdd(PM, PermAddU, "array.p.add");
          Value *P1Sq = B.CreateMul(P1, P1, "array.p.sq");
          Value *PT = B.CreateOr(P1Sq, PermTCU, "array.p.tc");
          Value *P2A = B.CreateAdd(P1, PT, "array.p.t2");
          Value *P2 = B.CreateXor(P2A, PermX2U, "array.p.x2");
          SlotIdx = B.CreateAnd(P2, ConstantInt::get(I64, Plan.ElemCount - 1),
                                Plan.FeistelBits >= 2u ? "array.p.u0"
                                                       : "array.p.idx");
          Instructions += 8;
          if (Plan.FeistelBits >= 2u) {
            Value *K1F = B.CreateXor(PermXorU, PermTCU, "array.pf.k1");
            Value *K2F = B.CreateAdd(PermAddU, PermX2U, "array.pf.k2");
            Value *K3F = B.CreateXor(PermX2U, PermMulU, "array.pf.k3");
            Value *TCSh = B.CreateShl(PermTCU, ConstantInt::get(I64, 1),
                                      "array.pf.m3s");
            Value *M3F = B.CreateXor(PermMulU, TCSh, "array.pf.m3");
            Instructions += 5;
            SlotIdx = emitFeistelCorePow2(
                B, SlotIdx, K1F, K2F, K3F, PermMulU, PermTCU, M3F,
                Plan.FeistelBits, Plan.FeistelSh1, Plan.FeistelSh2,
                Plan.FeistelSh3, Instructions);
          }
        } else {
          Value *PM = B.CreateMul(IdxVal, PermStrideU, "array.p.mul");
          Value *PA = B.CreateAdd(PM, PermAddU, "array.p.add");
          Value *A = B.CreateURem(PA, ConstantInt::get(I64, Plan.ElemCount),
                                  Plan.UseNonPow2Feistel ? "array.p.a0"
                                                         : "array.p.idx");
          Instructions += 3;
          SlotIdx = A;
          if (Plan.UseNonPow2Feistel) {
            uint64_t Prefix = UINT64_C(1) << Plan.FeistelBits;
            Value *InPref = B.CreateICmpULT(
                A, ConstantInt::get(I64, Prefix), "array.pf.in");
            Value *Mixed = nullptr;
            if (Plan.FeistelBits >= 2u) {
              Value *K1F = B.CreateXor(PermStrideU, PermAddU, "array.pf.k1");
              Value *K2F = B.CreateMul(PermAddU, PermStrideU, "array.pf.k2");
              Value *K3F = B.CreateAdd(PermStrideU, PermAddU, "array.pf.k3");
              Value *M1F = B.CreateOr(PermStrideU, ConstantInt::get(I64, 1),
                                      "array.pf.m1");
              Value *M2F = B.CreateOr(PermAddU, ConstantInt::get(I64, 1),
                                      "array.pf.m2");
              Value *AddSh = B.CreateShl(PermAddU, ConstantInt::get(I64, 1),
                                         "array.pf.m3s");
              Value *M3x = B.CreateXor(PermStrideU, AddSh, "array.pf.m3x");
              Value *M3F =
                  B.CreateOr(M3x, ConstantInt::get(I64, 1), "array.pf.m3");
              Instructions += 8;
              Mixed = emitFeistelCorePow2(
                  B, A, K1F, K2F, K3F, M1F, M2F, M3F, Plan.FeistelBits,
                  Plan.FeistelSh1, Plan.FeistelSh2, Plan.FeistelSh3,
                  Instructions);
            } else {
              Mixed = B.CreateXor(A, ConstantInt::get(I64, 1), "array.pf.sw");
              ++Instructions;
            }
            Value *BVal = B.CreateSelect(InPref, Mixed, A, "array.pf.b");
            Value *BM = B.CreateMul(BVal, PermStride2U, "array.p.mul2");
            Value *BA = B.CreateAdd(BM, PermAdd2U, "array.p.add2");
            SlotIdx = B.CreateURem(BA, ConstantInt::get(I64, Plan.ElemCount),
                                   Plan.UseWhiteBoxPair ? "array.p.u0"
                                                        : "array.p.idx");
            Instructions += 5;
          }
        }

        auto MakeElemPtr = [&](Value *PIdx, const char *Name) -> Value * {
          ++Instructions;
          if (IndexedByteBacked)
            return B.CreateInBoundsGEP(ElemTy, Global, {PIdx}, Name);
          if (WrappedStruct)
            return B.CreateInBoundsGEP(
                Global->getValueType(), Global,
                {ConstantInt::get(I32, 0), ConstantInt::get(I32, 0), PIdx},
                Name);
          return B.CreateInBoundsGEP(Global->getValueType(), Global,
                                     {ConstantInt::get(I64, 0), PIdx}, Name);
        };

        if (Plan.UseWhiteBoxPair) {
          uint64_t EvenLimit = Plan.ElemCount & ~UINT64_C(1);
          bool HasOddTail = EvenLimit < Plan.ElemCount;
          Value *PairK =
              B.CreateLShr(SlotIdx, ConstantInt::get(I64, 1), "array.wb.pk");
          Value *SideBit =
              B.CreateAnd(SlotIdx, ConstantInt::get(I64, 1), "array.wb.sb");
          Value *IsRight = B.CreateICmpNE(
              SideBit, ConstantInt::get(I64, 0), "array.wb.side");
          Value *UMateRaw =
              B.CreateXor(SlotIdx, ConstantInt::get(I64, 1), "array.wb.mr");
          Instructions += 4;
          Value *IsTail = nullptr;
          Value *UMate = UMateRaw;
          if (HasOddTail) {
            IsTail = B.CreateICmpEQ(SlotIdx, ConstantInt::get(I64, EvenLimit),
                                    "array.wb.tail");
            UMate = B.CreateSelect(IsTail, SlotIdx, UMateRaw, "array.wb.mate");
            Instructions += 2;
          }
          Value *PhysU = emitScatterIndex(B, SlotIdx, Plan, PermXorU, PermTCU,
                                          PermStride2U, PermAddU, Instructions);
          Value *PhysM = emitScatterIndex(B, UMate, Plan, PermXorU, PermTCU,
                                          PermStride2U, PermAddU, Instructions);
          Value *PtrU = MakeElemPtr(PhysU, "array.p.ptr");
          Value *PtrM = MakeElemPtr(PhysM, "array.wb.mptr");
          Cipher = B.CreateAlignedLoad(ElemTy, PtrU, PermAlign, "array.cipher");
          Cipher->copyMetadata(*L);
          Cipher->setMetadata(LLVMContext::MD_range, nullptr);
          Cipher->setMetadata(Marker, Scalar);
          LoadInst *MateLoad =
              B.CreateAlignedLoad(ElemTy, PtrM, PermAlign, "array.wb.mcipher");
          MateLoad->copyMetadata(*L);
          MateLoad->setMetadata(LLVMContext::MD_range, nullptr);
          MateLoad->setMetadata(Marker, Scalar);
          ++Instructions;
          LLVMValueRef RawOpU = Barrier(Opaque, wrap(L), wrap(Cipher));
          if (!RawOpU)
            return false;
          auto *OpU = cast<Instruction>(unwrap(RawOpU));
          OpU->setDebugLoc(L->getDebugLoc());
          LLVMValueRef RawOpM = Barrier(Opaque, wrap(L), wrap(MateLoad));
          if (!RawOpM)
            return false;
          auto *OpM = cast<Instruction>(unwrap(RawOpM));
          OpM->setDebugLoc(L->getDebugLoc());
          Instructions += 2;
          Value *Unmixed = emitWhiteBoxPairUnmix(
              B, OpU, OpM, PairK, IsRight, K0U, M2U, QMulU, ElemTy,
              IndexedElemBits, Plan, Instructions);
          if (HasOddTail) {
            Unmixed = B.CreateSelect(IsTail, OpU, Unmixed, "array.wb.fin");
            ++Instructions;
          }
          LLVMValueRef RawOpFin = Barrier(Opaque, wrap(L), wrap(Unmixed));
          if (!RawOpFin)
            return false;
          auto *OpFin = cast<Instruction>(unwrap(RawOpFin));
          OpFin->setDebugLoc(L->getDebugLoc());
          ++Instructions;
          OpaqueCipher = OpFin;
        } else {
          Value *PermPtr = MakeElemPtr(SlotIdx, "array.p.ptr");
          Cipher =
              B.CreateAlignedLoad(ElemTy, PermPtr, PermAlign, "array.cipher");
          Cipher->copyMetadata(*L);
          Cipher->setMetadata(LLVMContext::MD_range, nullptr);
          Cipher->setMetadata(Marker, Scalar);
        }
      } else {
        Cipher = cast<LoadInst>(L->clone());
        B.Insert(Cipher, "array.cipher");
        Cipher->setMetadata(LLVMContext::MD_range, nullptr);
        Cipher->setMetadata(Marker, Scalar);
      }

      if (!OpaqueCipher) {
        LLVMValueRef RawOpaque = Barrier(Opaque, wrap(L), wrap(Cipher));
        if (!RawOpaque)
          return false;
        auto *OpInst = cast<Instruction>(unwrap(RawOpaque));
        OpInst->setDebugLoc(L->getDebugLoc());
        ++Instructions;
        OpaqueCipher = OpInst;
      }

      // 3-share quadratic-mixed keystream with per-array seeded shifts +
      // 2-round rotated shift-quadratic bijection over logical IdxVal.
      Value *IdxK1 = B.CreateMul(IdxVal, UnmaskFK(FK.K1, 1), "array.ks.mul");
      Value *State0 = B.CreateAdd(K0U, IdxK1, "array.ks.st");
      Value *Shr0 =
          B.CreateLShr(State0, ConstantInt::get(I64, Plan.KsSh0), "array.ks.s0");
      Value *X0 = B.CreateXor(State0, Shr0, "array.ks.x0");
      Value *St0Sq = B.CreateMul(State0, State0, "array.ks.sq");
      Value *Sq0 =
          B.CreateLShr(St0Sq, ConstantInt::get(I64, Plan.KsShQ), "array.ks.sq0");
      Value *Mix0 = B.CreateXor(X0, Sq0, "array.ks.mx0");
      Value *State1 = B.CreateMul(Mix0, M2U, "array.ks.st1");
      Value *Shr1 = B.CreateLShr(State1, ConstantInt::get(I64, Plan.KsSh1),
                                 "array.ks.s1");
      Value *X1_64 = B.CreateXor(State1, Shr1, "array.ks.x1");
      Value *Bias64 = B.CreateAdd(State1, UnmaskFK(FK.B0, 3), "array.ks.b");
      Value *Shr2 = B.CreateLShr(Bias64, ConstantInt::get(I64, Plan.KsSh2),
                                 "array.ks.s2");
      Value *X2_64 = B.CreateXor(Bias64, Shr2, "array.ks.x2");
      Value *BM = B.CreateMul(Bias64, M2U, "array.ks.bm");
      Value *Shr3 = B.CreateLShr(Bias64, ConstantInt::get(I64, Plan.KsSh3),
                                 "array.ks.s3");
      Value *X3_64 = B.CreateXor(BM, Shr3, "array.ks.x3");
      Instructions += 16;

      Value *XMask1 = X1_64;
      Value *XMask2 = X2_64;
      Value *XMask3 = X3_64;
      Value *Bias = Bias64;
      if (IndexedElemBits < 64) {
        XMask1 = B.CreateTrunc(X1_64, ElemTy, "array.ks.xm1");
        XMask2 = B.CreateTrunc(X2_64, ElemTy, "array.ks.xm2");
        XMask3 = B.CreateTrunc(X3_64, ElemTy, "array.ks.xm3");
        Bias = B.CreateTrunc(Bias64, ElemTy, "array.ks.bt");
        Instructions += 4;
      }

      Value *S0 = emitArrayElementDecode(
          B, OpaqueCipher, XMask3, Bias, QMulU,
          UnmaskFK(FK.MulInv, 4), ElemTy, IndexedElemBits, Plan.RotV,
          Plan.ElemCipherFamily, Instructions);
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
    Added[4] = 0;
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

    const bool AllowGroupTargetK = AllPermOk && AllSamePow2 && FirstCount >= 4;
    IndexedPlan GroupRefPlan = deriveIndexedPlan(
        Keys[0], GroupCounts[0], IndexedElemBits, AllPermOk, ForceModN,
        /*SharedShape=*/nullptr, AllowGroupTargetK);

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
                                        AllPermOk, ForceModN, &GroupRefPlan,
                                        AllowGroupTargetK);
      uint64_t S0 = P.Root;
      uint64_t S1 = advanceKeyState(S0, P.KeyMul, P.KeyQuad,
                                    GroupRefPlan.KeyShifts[0],
                                    GroupRefPlan.QuadShift);
      uint64_t S2 = advanceKeyState(S1, P.KeyMul, P.KeyQuad,
                                    GroupRefPlan.KeyShifts[1],
                                    GroupRefPlan.QuadShift);
      uint64_t S3 = advanceKeyState(S2, P.KeyMul, P.KeyQuad,
                                    GroupRefPlan.KeyShifts[2],
                                    GroupRefPlan.QuadShift);
      uint64_t S4 = advanceKeyState(S3, P.KeyMul, P.KeyQuad,
                                    GroupRefPlan.KeyShifts[3],
                                    GroupRefPlan.QuadShift);
      uint64_t S5 = advanceKeyState(S4, P.KeyMul, P.KeyQuad,
                                    GroupRefPlan.KeyShifts[4],
                                    GroupRefPlan.QuadShift);
      uint64_t S6 = advanceKeyState(S5, P.KeyMul, P.KeyQuad,
                                    GroupRefPlan.KeyShifts[5],
                                    GroupRefPlan.QuadShift);
      uint64_t S7 = advanceKeyState(S6, P.KeyMul, P.KeyQuad,
                                    GroupRefPlan.KeyShifts[6],
                                    GroupRefPlan.QuadShift);
      uint64_t S8 = advanceKeyState(S7, P.KeyMul, P.KeyQuad,
                                    GroupRefPlan.KeyShifts[7],
                                    GroupRefPlan.QuadShift);
      uint64_t S9 = advanceKeyState(S8, P.KeyMul, P.KeyQuad,
                                    GroupRefPlan.KeyShifts[8],
                                    GroupRefPlan.QuadShift);
      uint64_t S10 = advanceKeyState(S9, P.KeyMul, P.KeyQuad,
                                     GroupRefPlan.KeyShifts[9],
                                     GroupRefPlan.QuadShift);
      GlobalKeys[GroupGlobals[I]] = SelectRuntimeKeys{
          GroupGlobals[I],
          nullptr,
          ConstantInt::get(I64, P.Root),
          ConstantInt::get(I64, P.KeyMul),
          ConstantInt::get(I64, P.KeyQuad),
          ConstantInt::get(I64, K.K0 ^ S0),
          ConstantInt::get(I64, K.K1 ^ S1),
          ConstantInt::get(I64, P.M2 ^ S2),
          ConstantInt::get(I64, K.B0 ^ S3),
          ConstantInt::get(ElemTy, (K.MulInv ^ S4) & MaskW),
          ConstantInt::get(ElemTy, (P.QMul ^ S5) & MaskW),
          AllSamePow2 ? ConstantInt::get(I64, P.PermXor ^ S6) : nullptr,
          AllSamePow2 ? ConstantInt::get(I64, P.PermMul ^ S7) : nullptr,
          AllSamePow2
              ? ConstantInt::get(I64, P.PermAdd ^ S8)
              : (ForceModN ? ConstantInt::get(I64, P.PermAdd ^ S7) : nullptr),
          AllSamePow2 ? ConstantInt::get(I64, P.PermTConst ^ S9) : nullptr,
          AllSamePow2 ? ConstantInt::get(I64, P.PermXor2 ^ S10) : nullptr,
          ForceModN ? ConstantInt::get(I64, P.PermStride ^ S6) : nullptr,
          ForceModN ? ConstantInt::get(I64, P.ElemCount ^ S8) : nullptr,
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
      Value *KeyQuad =
          B.CreateSelect(FrozenCond, TK.KeyQuad, FK.KeyQuad, "array.sel.kq");
      Value *K0M = B.CreateSelect(FrozenCond, TK.K0Mask, FK.K0Mask, "array.sel.k0");
      Value *K1M = B.CreateSelect(FrozenCond, TK.K1Mask, FK.K1Mask, "array.sel.k1");
      Value *M2M = B.CreateSelect(FrozenCond, TK.M2Mask, FK.M2Mask, "array.sel.m2");
      Value *B0M = B.CreateSelect(FrozenCond, TK.B0Mask, FK.B0Mask, "array.sel.b0");
      Value *MinvM =
          B.CreateSelect(FrozenCond, TK.MulInvMask, FK.MulInvMask, "array.sel.minv");
      Value *QMulM =
          B.CreateSelect(FrozenCond, TK.QMulMask, FK.QMulMask, "array.sel.qm");
      Instructions += 9;
      Value *PX = nullptr, *PM = nullptr, *PA = nullptr, *PTC = nullptr,
            *PX2 = nullptr, *PS = nullptr, *EC = nullptr;
      if (AllSamePow2) {
        PX = B.CreateSelect(FrozenCond, TK.PermXorMask, FK.PermXorMask,
                            "array.sel.px");
        PM = B.CreateSelect(FrozenCond, TK.PermMulMask, FK.PermMulMask,
                            "array.sel.pm");
        PA = B.CreateSelect(FrozenCond, TK.PermAddMask, FK.PermAddMask,
                            "array.sel.pa");
        PTC = B.CreateSelect(FrozenCond, TK.PermTConstMask, FK.PermTConstMask,
                             "array.sel.ptc");
        PX2 = B.CreateSelect(FrozenCond, TK.PermXor2Mask, FK.PermXor2Mask,
                             "array.sel.px2");
        Instructions += 5;
      } else if (ForceModN) {
        PS = B.CreateSelect(FrozenCond, TK.PermStrideMask, FK.PermStrideMask,
                            "array.sel.ps");
        PA = B.CreateSelect(FrozenCond, TK.PermAddMask, FK.PermAddMask,
                            "array.sel.pa");
        EC = B.CreateSelect(FrozenCond, TK.ElemCountMask, FK.ElemCountMask,
                            "array.sel.ec");
        Instructions += 3;
      }
      SelectKeys[Sel] = SelectRuntimeKeys{BasePtr, BaseIdx, Root, KeyMul,
                                          KeyQuad, K0M,     K1M,  M2M,
                                          B0M,     MinvM,   QMulM, PX,
                                          PM,      PA,      PTC,  PX2,
                                          PS,      EC};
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
      LLVMValueRef RawQuad = Barrier(Opaque, wrap(Anchor), wrap(RK.KeyQuad));
      if (!RawQuad)
        return false;
      auto *OpaqueQuad = cast<Instruction>(unwrap(RawQuad));
      OpaqueQuad->setDebugLoc(Anchor->getDebugLoc());
      ++Instructions;

      auto MarkArrayInst = [&](Value *V) {
        if (auto *Inst = dyn_cast<Instruction>(V))
          Inst->setMetadata(Marker, Scalar);
      };
      Value *EffRoot = OpaqueRoot;
      Value *EffMul = OpaqueMul;
      Value *EffQuad = OpaqueQuad;
      uint64_t RootU = UINT64_C(0x9e3779b97f4a7c15);
      uint64_t MulU = UINT64_C(0xbf58476d1ce4e5b9);
      uint64_t QuadU = UINT64_C(0x94d049bb133111eb);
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
      if (auto *CQ = dyn_cast<ConstantInt>(RK.KeyQuad))
        QuadU = CQ->getZExtValue();
      else
        QuadU = splitMix64(MulU ^ UINT64_C(0x6c62272e07bb0142));
      OpaqueZeroPair ZPair = emitDecompilerOpaqueZeroPair(
          UB, *Anchor->getFunction(), RootU ^ MulU ^ QuadU, Barrier, Opaque,
          Anchor, Scalar, Instructions);
      if (ZPair.Za && ZPair.Zb) {
        uint64_t MixR =
            splitMix64(RootU ^ UINT64_C(0x3c6ef372fe94f82b)) | UINT64_C(1);
        uint64_t MixM =
            splitMix64(MulU ^ UINT64_C(0xa54ff53a5f1d36f1)) | UINT64_C(1);
        uint64_t MixQ =
            splitMix64(QuadU ^ UINT64_C(0x510e527fade682d1)) | UINT64_C(1);
        Value *PR =
            UB.CreateMul(ZPair.Za, ConstantInt::get(I64, MixR), "array.key.zpr");
        Value *PM =
            UB.CreateMul(ZPair.Zb, ConstantInt::get(I64, MixM), "array.key.zpm");
        Value *ZSum = UB.CreateAdd(ZPair.Za, ZPair.Zb, "array.key.zqs");
        Value *PQ =
            UB.CreateMul(ZSum, ConstantInt::get(I64, MixQ), "array.key.zpq");
        EffRoot = UB.CreateXor(OpaqueRoot, PR, "array.key.zr");
        EffMul = UB.CreateXor(OpaqueMul, PM, "array.key.zm");
        EffQuad = UB.CreateXor(OpaqueQuad, PQ, "array.key.zq");
        MarkArrayInst(PR);
        MarkArrayInst(PM);
        MarkArrayInst(ZSum);
        MarkArrayInst(PQ);
        MarkArrayInst(EffRoot);
        MarkArrayInst(EffMul);
        MarkArrayInst(EffQuad);
        Instructions += 7;
      }
      auto StepState = [&](Value *St, unsigned Shift) -> Value * {
        Value *Sh =
            UB.CreateLShr(St, ConstantInt::get(I64, Shift), "array.key.rs");
        Value *Xr = UB.CreateXor(St, Sh, "array.key.rx");
        Value *Lin = UB.CreateMul(Xr, EffMul, "array.key.rm");
        Value *Sq = UB.CreateMul(St, St, "array.key.rq0");
        Value *SqM = UB.CreateMul(Sq, EffQuad, "array.key.rq1");
        Value *SqS = UB.CreateLShr(
            SqM, ConstantInt::get(I64, GroupRefPlan.QuadShift), "array.key.rq2");
        Value *Nx = UB.CreateXor(Lin, SqS, "array.key.rn");
        MarkArrayInst(Sh);
        MarkArrayInst(Xr);
        MarkArrayInst(Lin);
        MarkArrayInst(Sq);
        MarkArrayInst(SqM);
        MarkArrayInst(SqS);
        MarkArrayInst(Nx);
        Instructions += 7;
        return Nx;
      };
      Value *St0 = EffRoot;
      Value *St1 = StepState(St0, GroupRefPlan.KeyShifts[0]);
      Value *St2 = StepState(St1, GroupRefPlan.KeyShifts[1]);
      Value *St3 = StepState(St2, GroupRefPlan.KeyShifts[2]);
      Value *St4 = StepState(St3, GroupRefPlan.KeyShifts[3]);
      Value *St5 = StepState(St4, GroupRefPlan.KeyShifts[4]);

      Out.BasePtr = RK.BasePtr;
      Out.BaseIdx = RK.BaseIdx;
      Out.K0 = emitMbaXorRuntime(UB, St0, RK.K0Mask,
                                 (GroupRefPlan.KeyShifts[0] & 1) != 0, Scalar,
                                 Instructions, "array.key.k0");
      Out.K1 = emitMbaXorRuntime(UB, St1, RK.K1Mask,
                                 (GroupRefPlan.KeyShifts[1] & 1) != 0, Scalar,
                                 Instructions, "array.key.k1");
      Out.M2 = emitMbaXorRuntime(UB, St2, RK.M2Mask,
                                 (GroupRefPlan.KeyShifts[2] & 1) != 0, Scalar,
                                 Instructions, "array.key.m2");
      Out.B0 = emitMbaXorRuntime(UB, St3, RK.B0Mask,
                                 (GroupRefPlan.KeyShifts[3] & 1) != 0, Scalar,
                                 Instructions, "array.key.b0");
      Value *RootW4 = St4;
      Value *RootW5 = St5;
      if (IndexedElemBits < 64) {
        RootW4 = UB.CreateTrunc(St4, ElemTy, "array.key.rt");
        RootW5 = UB.CreateTrunc(St5, ElemTy, "array.key.rtq");
        MarkArrayInst(RootW4);
        MarkArrayInst(RootW5);
        Instructions += 2;
      }
      Out.MulInv = emitMbaXorRuntime(UB, RootW4, RK.MulInvMask,
                                     (GroupRefPlan.KeyShifts[4] & 1) != 0,
                                     Scalar, Instructions, "array.key.mi");
      Out.QMul = emitMbaXorRuntime(UB, RootW5, RK.QMulMask,
                                   (GroupRefPlan.KeyShifts[5] & 1) != 0, Scalar,
                                   Instructions, "array.key.qm");
      if (AllSamePow2) {
        Value *St6 = StepState(St5, GroupRefPlan.KeyShifts[5]);
        Value *St7 = StepState(St6, GroupRefPlan.KeyShifts[6]);
        Value *St8 = StepState(St7, GroupRefPlan.KeyShifts[7]);
        Value *St9 = StepState(St8, GroupRefPlan.KeyShifts[8]);
        Value *St10 = StepState(St9, GroupRefPlan.KeyShifts[9]);
        Out.PermXor = emitMbaXorRuntime(UB, St6, RK.PermXorMask,
                                        (GroupRefPlan.KeyShifts[6] & 1) != 0,
                                        Scalar, Instructions, "array.perm.x");
        Out.PermMul = emitMbaXorRuntime(UB, St7, RK.PermMulMask,
                                        (GroupRefPlan.KeyShifts[7] & 1) != 0,
                                        Scalar, Instructions, "array.perm.m");
        Out.PermAdd = emitMbaXorRuntime(UB, St8, RK.PermAddMask,
                                        (GroupRefPlan.KeyShifts[8] & 1) != 0,
                                        Scalar, Instructions, "array.perm.a");
        Out.PermTConst = emitMbaXorRuntime(
            UB, St9, RK.PermTConstMask, (GroupRefPlan.KeyShifts[9] & 1) != 0,
            Scalar, Instructions, "array.perm.tc");
        Out.PermXor2 = emitMbaXorRuntime(UB, St10, RK.PermXor2Mask,
                                         (GroupRefPlan.QuadShift & 1) != 0,
                                         Scalar, Instructions, "array.perm.x2");
      } else if (ForceModN) {
        Value *St6 = StepState(St5, GroupRefPlan.KeyShifts[5]);
        Value *St7 = StepState(St6, GroupRefPlan.KeyShifts[6]);
        Value *St8 = StepState(St7, GroupRefPlan.KeyShifts[7]);
        Out.PermStride = emitMbaXorRuntime(
            UB, St6, RK.PermStrideMask, (GroupRefPlan.KeyShifts[6] & 1) != 0,
            Scalar, Instructions, "array.perm.s");
        Out.PermAdd = emitMbaXorRuntime(UB, St7, RK.PermAddMask,
                                        (GroupRefPlan.KeyShifts[7] & 1) != 0,
                                        Scalar, Instructions, "array.perm.a");
        Out.ElemCount = emitMbaXorRuntime(UB, St8, RK.ElemCountMask,
                                          (GroupRefPlan.KeyShifts[8] & 1) != 0,
                                          Scalar, Instructions, "array.perm.ec");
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
      Value *OpaqueCipher = nullptr;
      if (AllPermOk) {
        Value *SlotIdx = nullptr;
        if (AllSamePow2) {
          Value *PX = B.CreateXor(IdxVal, UK.PermXor, "array.p.xor");
          Value *PM = B.CreateMul(PX, UK.PermMul, "array.p.mul");
          Value *P1 = B.CreateAdd(PM, UK.PermAdd, "array.p.add");
          Value *P1Sq = B.CreateMul(P1, P1, "array.p.sq");
          Value *PT = B.CreateOr(P1Sq, UK.PermTConst, "array.p.tc");
          Value *P2A = B.CreateAdd(P1, PT, "array.p.t2");
          Value *P2 = B.CreateXor(P2A, UK.PermXor2, "array.p.x2");
          SlotIdx = B.CreateAnd(
              P2, ConstantInt::get(I64, FirstCount - 1),
              GroupRefPlan.FeistelBits >= 2u ? "array.p.u0" : "array.p.idx");
          Instructions += 8;
          if (GroupRefPlan.FeistelBits >= 2u) {
            Value *K1F =
                B.CreateXor(UK.PermXor, UK.PermTConst, "array.pf.k1");
            Value *K2F = B.CreateAdd(UK.PermAdd, UK.PermXor2, "array.pf.k2");
            Value *K3F = B.CreateXor(UK.PermXor2, UK.PermMul, "array.pf.k3");
            Value *TCSh = B.CreateShl(UK.PermTConst, ConstantInt::get(I64, 1),
                                      "array.pf.m3s");
            Value *M3F = B.CreateXor(UK.PermMul, TCSh, "array.pf.m3");
            Instructions += 5;
            SlotIdx = emitFeistelCorePow2(
                B, SlotIdx, K1F, K2F, K3F, UK.PermMul, UK.PermTConst, M3F,
                GroupRefPlan.FeistelBits, GroupRefPlan.FeistelSh1,
                GroupRefPlan.FeistelSh2, GroupRefPlan.FeistelSh3, Instructions);
          }
        } else {
          Value *PM = B.CreateMul(IdxVal, UK.PermStride, "array.p.mul");
          Value *PA = B.CreateAdd(PM, UK.PermAdd, "array.p.add");
          SlotIdx = B.CreateURem(PA, UK.ElemCount, "array.p.idx");
          Instructions += 3;
        }
        if (GroupRefPlan.UseWhiteBoxPair) {
          Value *PairK =
              B.CreateLShr(SlotIdx, ConstantInt::get(I64, 1), "array.wb.pk");
          Value *SideBit =
              B.CreateAnd(SlotIdx, ConstantInt::get(I64, 1), "array.wb.sb");
          Value *IsRight = B.CreateICmpNE(
              SideBit, ConstantInt::get(I64, 0), "array.wb.side");
          Value *UMate =
              B.CreateXor(SlotIdx, ConstantInt::get(I64, 1), "array.wb.mate");
          Instructions += 4;
          Value *PhysU = emitScatterIndex(B, SlotIdx, GroupRefPlan, UK.PermXor,
                                          UK.PermTConst, nullptr, UK.PermAdd,
                                          Instructions);
          Value *PhysM = emitScatterIndex(B, UMate, GroupRefPlan, UK.PermXor,
                                          UK.PermTConst, nullptr, UK.PermAdd,
                                          Instructions);
          Value *PtrU =
              B.CreateInBoundsGEP(ElemTy, UK.BasePtr, PhysU, "array.p.ptr");
          Value *PtrM =
              B.CreateInBoundsGEP(ElemTy, UK.BasePtr, PhysM, "array.wb.mptr");
          Instructions += 2;
          Cipher = B.CreateAlignedLoad(ElemTy, PtrU, GroupPermAlign,
                                       "array.cipher");
          Cipher->copyMetadata(*L);
          Cipher->setMetadata(LLVMContext::MD_range, nullptr);
          Cipher->setMetadata(Marker, Scalar);
          LoadInst *MateLoad = B.CreateAlignedLoad(ElemTy, PtrM, GroupPermAlign,
                                                   "array.wb.mcipher");
          MateLoad->copyMetadata(*L);
          MateLoad->setMetadata(LLVMContext::MD_range, nullptr);
          MateLoad->setMetadata(Marker, Scalar);
          ++Instructions;
          LLVMValueRef RawOpU = Barrier(Opaque, wrap(L), wrap(Cipher));
          if (!RawOpU)
            return false;
          auto *OpU = cast<Instruction>(unwrap(RawOpU));
          OpU->setDebugLoc(L->getDebugLoc());
          LLVMValueRef RawOpM = Barrier(Opaque, wrap(L), wrap(MateLoad));
          if (!RawOpM)
            return false;
          auto *OpM = cast<Instruction>(unwrap(RawOpM));
          OpM->setDebugLoc(L->getDebugLoc());
          Instructions += 2;
          Value *Unmixed = emitWhiteBoxPairUnmix(
              B, OpU, OpM, PairK, IsRight, UK.K0, UK.M2, UK.QMul, ElemTy,
              IndexedElemBits, GroupRefPlan, Instructions);
          LLVMValueRef RawOpFin = Barrier(Opaque, wrap(L), wrap(Unmixed));
          if (!RawOpFin)
            return false;
          auto *OpFin = cast<Instruction>(unwrap(RawOpFin));
          OpFin->setDebugLoc(L->getDebugLoc());
          ++Instructions;
          OpaqueCipher = OpFin;
        } else {
          Value *PermPtr =
              B.CreateInBoundsGEP(ElemTy, UK.BasePtr, SlotIdx, "array.p.ptr");
          ++Instructions;
          Cipher = B.CreateAlignedLoad(ElemTy, PermPtr, GroupPermAlign,
                                       "array.cipher");
          Cipher->copyMetadata(*L);
          Cipher->setMetadata(LLVMContext::MD_range, nullptr);
          Cipher->setMetadata(Marker, Scalar);
        }
      } else {
        Cipher = cast<LoadInst>(L->clone());
        B.Insert(Cipher, "array.cipher");
        Cipher->setMetadata(LLVMContext::MD_range, nullptr);
        Cipher->setMetadata(Marker, Scalar);
      }

      if (!OpaqueCipher) {
        LLVMValueRef RawOpaque = Barrier(Opaque, wrap(L), wrap(Cipher));
        if (!RawOpaque)
          return false;
        auto *OpInst = cast<Instruction>(unwrap(RawOpaque));
        OpInst->setDebugLoc(L->getDebugLoc());
        ++Instructions;
        OpaqueCipher = OpInst;
      }

      Value *IdxK1 = B.CreateMul(IdxVal, UK.K1, "array.ks.mul");
      Value *State0 = B.CreateAdd(UK.K0, IdxK1, "array.ks.st");
      Value *Shr0 = B.CreateLShr(
          State0, ConstantInt::get(I64, GroupRefPlan.KsSh0), "array.ks.s0");
      Value *X0 = B.CreateXor(State0, Shr0, "array.ks.x0");
      Value *St0Sq = B.CreateMul(State0, State0, "array.ks.sq");
      Value *Sq0 = B.CreateLShr(
          St0Sq, ConstantInt::get(I64, GroupRefPlan.KsShQ), "array.ks.sq0");
      Value *Mix0 = B.CreateXor(X0, Sq0, "array.ks.mx0");
      Value *State1 = B.CreateMul(Mix0, UK.M2, "array.ks.st1");
      Value *Shr1 = B.CreateLShr(
          State1, ConstantInt::get(I64, GroupRefPlan.KsSh1), "array.ks.s1");
      Value *X1_64 = B.CreateXor(State1, Shr1, "array.ks.x1");
      Value *Bias64 = B.CreateAdd(State1, UK.B0, "array.ks.b");
      Value *Shr2 = B.CreateLShr(
          Bias64, ConstantInt::get(I64, GroupRefPlan.KsSh2), "array.ks.s2");
      Value *X2_64 = B.CreateXor(Bias64, Shr2, "array.ks.x2");
      Value *BM = B.CreateMul(Bias64, UK.M2, "array.ks.bm");
      Value *Shr3 = B.CreateLShr(
          Bias64, ConstantInt::get(I64, GroupRefPlan.KsSh3), "array.ks.s3");
      Value *X3_64 = B.CreateXor(BM, Shr3, "array.ks.x3");
      Instructions += 16;

      Value *XMask1 = X1_64;
      Value *XMask2 = X2_64;
      Value *XMask3 = X3_64;
      Value *Bias = Bias64;
      if (IndexedElemBits < 64) {
        XMask1 = B.CreateTrunc(X1_64, ElemTy, "array.ks.xm1");
        XMask2 = B.CreateTrunc(X2_64, ElemTy, "array.ks.xm2");
        XMask3 = B.CreateTrunc(X3_64, ElemTy, "array.ks.xm3");
        Bias = B.CreateTrunc(Bias64, ElemTy, "array.ks.bt");
        Instructions += 4;
      }

      Value *S0 = emitArrayElementDecode(
          B, OpaqueCipher, XMask3, Bias, UK.QMul, UK.MulInv, ElemTy,
          IndexedElemBits, GroupRefPlan.RotV, GroupRefPlan.ElemCipherFamily,
          Instructions);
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
          GV->getInitializer(), IndexedElemBits, Keys[I], AllPermOk, ForceModN,
          &GroupRefPlan, AllowGroupTargetK));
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
    Added[4] = 0;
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
