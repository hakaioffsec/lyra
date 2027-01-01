// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "startup_analysis.h"
#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/EHPersonalities.h"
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

struct PermKey {
  uint64_t Mul1;
  uint64_t Mul1Inv;
  uint64_t Xor1;
  uint64_t QuadC1;
  unsigned Rot;
  uint64_t Xor2;
};

uint64_t pickOddNonOne(unsigned Width, uint64_t &Seed) {
  uint64_t Mask = widthMask(Width);
  uint64_t V = (nextRandom(Seed) | 1u) & Mask;
  return V == 1 ? 3 : V;
}

uint64_t pickNonZero(unsigned Width, uint64_t &Seed) {
  uint64_t Mask = widthMask(Width);
  uint64_t V = nextRandom(Seed) & Mask;
  return V == 0 ? 1 : V;
}

PermKey pickKey(unsigned Width, uint64_t &Seed) {
  unsigned Half = Width / 2;
  uint64_t HalfMask = widthMask(Half);
  uint64_t Mul1 = pickOddNonOne(Width, Seed);
  uint64_t Xor1 = pickNonZero(Width, Seed);
  uint64_t QuadC1 = pickOddNonOne(Width, Seed);
  if ((QuadC1 & HalfMask) == 0)
    QuadC1 |= 3u;
  // Pick a cross-half rotation in [5, Width - 5] excluding Half so the
  // quadratic upper half diffuses cleanly across both halves.
  unsigned Span = Width - 9;
  unsigned Rot = 5u + static_cast<unsigned>(nextRandom(Seed) % Span);
  if (Rot == Half)
    Rot = Half + 3u;
  uint64_t Xor2 = pickNonZero(Width, Seed);
  return {Mul1, modInverseOdd(Mul1, Width), Xor1, QuadC1, Rot, Xor2};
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

bool hasWindowsEhPads(const Function &F) {
  for (const BasicBlock &BB : F) {
    if (BB.isEHPad() &&
        isa<FuncletPadInst, CatchSwitchInst>(BB.getFirstNonPHIIt()))
      return true;
    const Instruction *Term = BB.getTerminator();
    if (isa_and_nonnull<CatchSwitchInst, CatchReturnInst, CleanupReturnInst>(
            Term))
      return true;
  }
  return false;
}

bool canBarrierAt(const Function *ParentFn, const BasicBlock *InsertBB,
                  bool CanBarrier,
                  DenseMap<const Function *, SmallPtrSet<const BasicBlock *, 16>>
                      &WinEntryCache) {
  if (!CanBarrier || !ParentFn || !InsertBB ||
      ParentFn->hasFnAttribute(Attribute::OptimizeNone))
    return false;
  auto It = WinEntryCache.find(ParentFn);
  if (It == WinEntryCache.end()) {
    SmallPtrSet<const BasicBlock *, 16> Allowed;
    if (hasWindowsEhPads(*ParentFn)) {
      if (ParentFn->hasPersonalityFn()) {
        // colorEHFunclets is read-only on CFG structure.
        auto &MutF = const_cast<Function &>(*ParentFn);
        DenseMap<BasicBlock *, ColorVector> Colors = colorEHFunclets(MutF);
        BasicBlock *Entry = &MutF.getEntryBlock();
        for (BasicBlock &BB : MutF) {
          if (BB.isEHPad())
            continue;
          auto CIt = Colors.find(&BB);
          if (CIt != Colors.end() && CIt->second.size() == 1 &&
              CIt->second[0] == Entry)
            Allowed.insert(&BB);
        }
      }
      // Sentinel nullptr distinguishes "has Windows EH (check Allowed)" from
      // "no Windows EH pads (all blocks allowed)" without a separate map.
      Allowed.insert(nullptr);
    }
    It = WinEntryCache.insert({ParentFn, std::move(Allowed)}).first;
  }
  if (!It->second.contains(nullptr))
    return true;
  return It->second.contains(InsertBB);
}

// Runtime-entangled opaque zero: for every concrete integer `v`,
// `(v | 1)^2 == 1 (mod 8)`, so `(((v | 1)^2 ^ 1) & 7) * odd_mul == 0`.
// Placing an inline-asm barrier on `(v | 1)` prevents LLVM and decompilers
// from constant-folding downstream blinded keys into bare immediates.
Value *emitOpaqueZero(IRBuilder<> &B, IntegerType *ITy, Value *AnchorVal,
                      uint64_t &Seed, bool CanSiteBarrier,
                      unsigned ArgEncMDKind, MDNode *ArgEncMD,
                      uint64_t &InstsAdded) {
  if (!CanSiteBarrier || !AnchorVal)
    return nullptr;
  auto Mark = [&](Value *V) -> Value * {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata(ArgEncMDKind, ArgEncMD);
    return V;
  };
  unsigned Width = ITy->getBitWidth();
  Value *Frz = Mark(B.CreateFreeze(AnchorVal, "lyra.arg.zf"));
  Value *Odd = Mark(B.CreateOr(Frz, ConstantInt::get(ITy, 1), "lyra.arg.zo"));
  FunctionType *BarTy = FunctionType::get(ITy, {ITy}, false);
  InlineAsm *Bar = InlineAsm::get(BarTy, "", "=r,0", /*hasSideEffects=*/false);
  CallInst *OddBar = B.CreateCall(BarTy, Bar, {Odd}, "lyra.arg.zb");
  OddBar->setDoesNotAccessMemory();
  OddBar->setDoesNotThrow();
  OddBar->addFnAttr(Attribute::WillReturn);
  Mark(OddBar);
  Value *Sq = Mark(B.CreateMul(OddBar, OddBar, "lyra.arg.zsq"));
  Value *Diff = Mark(B.CreateXor(Sq, ConstantInt::get(ITy, 1), "lyra.arg.zx"));
  Value *ZLow = Mark(B.CreateAnd(Diff, ConstantInt::get(ITy, 7), "lyra.arg.z"));
  uint64_t ZMul = pickOddNonOne(Width, Seed);
  Value *ZSpread =
      Mark(B.CreateMul(ZLow, ConstantInt::get(ITy, ZMul), "lyra.arg.zs"));
  InstsAdded += 7;
  return ZSpread;
}

Value *emitBlindedKey(IRBuilder<> &B, IntegerType *ITy, uint64_t Bits,
                      uint64_t &Seed, bool CanSiteBarrier, Value *OpaqueZero,
                      unsigned ArgEncMDKind, MDNode *ArgEncMD,
                      uint64_t &InstsAdded, const char *OpaqueName,
                      const char *DecodeName) {
  if (!CanSiteBarrier)
    return ConstantInt::get(ITy, Bits);
  auto Mark = [&](Value *V) -> Value * {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata(ArgEncMDKind, ArgEncMD);
    return V;
  };
  unsigned Width = ITy->getBitWidth();
  uint64_t Mask = widthMask(Width);
  Bits &= Mask;
  uint64_t XMask = nextRandom(Seed) & Mask;
  if (XMask == 0 || XMask == Bits)
    XMask = (XMask + 1) & Mask;
  if (XMask == 0)
    XMask = 1;
  if (OpaqueZero) {
    // OpaqueZero already passes through a tied-register asm barrier, so
    // `(Enc + OpaqueZero) ^ XMask` defeats LLVM and decompiler constant
    // folding (+ does not distribute over ^) with 2 ALU ops and 0 extra
    // barriers per key instead of a per-key inline-asm barrier + 3rd constant.
    uint64_t Enc = (Bits ^ XMask) & Mask;
    Value *Added =
        Mark(B.CreateAdd(ConstantInt::get(ITy, Enc), OpaqueZero, OpaqueName));
    Value *Decoded =
        Mark(B.CreateXor(Added, ConstantInt::get(ITy, XMask), DecodeName));
    InstsAdded += 2;
    return Decoded;
  }
  uint64_t AMask = nextRandom(Seed) & Mask;
  if (AMask == 0)
    AMask = 1;
  uint64_t Enc = ((Bits ^ XMask) - AMask) & Mask;
  Value *EncVal = ConstantInt::get(ITy, Enc);
  FunctionType *BarrierTy = FunctionType::get(ITy, {ITy}, false);
  InlineAsm *Barrier =
      InlineAsm::get(BarrierTy, "", "=r,0", /*hasSideEffects=*/false);
  CallInst *Opaque = B.CreateCall(BarrierTy, Barrier, {EncVal}, OpaqueName);
  Opaque->setDoesNotAccessMemory();
  Opaque->setDoesNotThrow();
  Opaque->addFnAttr(Attribute::WillReturn);
  Mark(Opaque);
  Value *Added =
      Mark(B.CreateAdd(Opaque, ConstantInt::get(ITy, AMask), "lyra.arg.ka"));
  Value *Decoded =
      Mark(B.CreateXor(Added, ConstantInt::get(ITy, XMask), DecodeName));
  InstsAdded += 3;
  return Decoded;
}

// Adapt an existing runtime-entangled opaque zero (i32 or i64) to `ITy` via
// single-op ZExt/Trunc so one barrier is shared across all arguments at a call
// site or parameters at callee entry.
Value *adaptOpaqueZero(IRBuilder<> &B, Value *Zero, IntegerType *ITy,
                       unsigned ArgEncMDKind, MDNode *ArgEncMD,
                       uint64_t &InstsAdded) {
  if (!Zero)
    return nullptr;
  if (Zero->getType() == ITy)
    return Zero;
  Value *Cast = B.CreateZExtOrTrunc(Zero, ITy, "lyra.arg.zc");
  if (auto *I = dyn_cast<Instruction>(Cast))
    I->setMetadata(ArgEncMDKind, ArgEncMD);
  ++InstsAdded;
  return Cast;
}

struct CrossMixKey {
  uint64_t Mul;
  uint64_t QuadC;
  unsigned Shift;
};

CrossMixKey pickCrossMixKey(unsigned Width, uint64_t &Seed) {
  unsigned Half = Width / 2;
  uint64_t HalfMask = widthMask(Half);
  uint64_t Mul = pickOddNonOne(Width, Seed);
  uint64_t QuadC = pickOddNonOne(Width, Seed);
  if ((QuadC & HalfMask) == 0)
    QuadC |= 3u;
  unsigned Shift =
      (Half > 4) ? (3u + static_cast<unsigned>(nextRandom(Seed) % (Half - 3)))
                 : 3u;
  return {Mul, QuadC, Shift};
}

// Nonlinear cross-boundary keystream mask derived from a frozen encoded anchor
// parameter so sibling parameters and return values cannot be interpreted or
// micro-emulated independently of the caller's encoded context.
Value *emitCrossMixMask(IRBuilder<> &B, Value *AnchorEnc, IntegerType *OutTy,
                        const CrossMixKey &Key, uint64_t &Seed,
                        bool CanSiteBarrier, Value *SharedZero,
                        unsigned ArgEncMDKind, MDNode *ArgEncMD,
                        uint64_t &InstsAdded) {
  unsigned Width = OutTy->getBitWidth();
  unsigned Half = Width / 2;
  auto Mark = [&](Value *V) -> Value * {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata(ArgEncMDKind, ArgEncMD);
    return V;
  };
  Value *Src = AnchorEnc;
  if (Src->getType() != OutTy) {
    Src = Mark(B.CreateZExtOrTrunc(Src, OutTy, "lyra.arg.cm.cast"));
    ++InstsAdded;
  }
  Value *Zero =
      SharedZero ? adaptOpaqueZero(B, SharedZero, OutTy, ArgEncMDKind, ArgEncMD,
                                   InstsAdded)
                 : emitOpaqueZero(B, OutTy, Src, Seed, CanSiteBarrier,
                                  ArgEncMDKind, ArgEncMD, InstsAdded);
  Value *KMul = emitBlindedKey(B, OutTy, Key.Mul, Seed, CanSiteBarrier, Zero,
                               ArgEncMDKind, ArgEncMD, InstsAdded,
                               "lyra.arg.cmm.op", "lyra.arg.cmm");
  Value *KQuad = emitBlindedKey(B, OutTy, Key.QuadC, Seed, CanSiteBarrier, Zero,
                                ArgEncMDKind, ArgEncMD, InstsAdded,
                                "lyra.arg.cmq.op", "lyra.arg.cmq");
  Value *M0 = Mark(B.CreateMul(Src, KMul, "lyra.arg.cm.m0"));
  Value *Sh =
      Mark(B.CreateLShr(Src, ConstantInt::get(OutTy, Key.Shift), "lyra.arg.cm.s"));
  Value *T0 = Mark(B.CreateXor(M0, Sh, "lyra.arg.cm.t0"));
  Value *Sq = Mark(B.CreateMul(T0, T0, "lyra.arg.cm.sq"));
  Value *Q0 = Mark(B.CreateMul(Sq, KQuad, "lyra.arg.cm.q0"));
  Value *QSh =
      Mark(B.CreateShl(Q0, ConstantInt::get(OutTy, Half), "lyra.arg.cm.qsh"));
  Value *Out = Mark(B.CreateXor(T0, QSh, "lyra.arg.cm.out"));
  InstsAdded += 7;
  return Out;
}

// Lean nonlinear rotated shift-quadratic bijection on Z_{2^W} (W in {32, 64}):
//   t1  = (x * Mul1) ^ Xor1
//   t2  = t1 ^ ((t1 * t1 * C1) << (W/2))                [exact self-inverse]
//   out = rotl_W(t2, Rot) ^ Xor2                        [cross-half diffusion]
Value *emitPermEncode(IRBuilder<> &B, Value *Val, const PermKey &Key,
                      uint64_t &Seed, bool CanSiteBarrier, Value *SharedZero,
                      unsigned ArgEncMDKind, MDNode *ArgEncMD,
                      uint64_t &InstsAdded, const char *Mul1OpName,
                      const char *Mul1Name, const char *Xor1OpName,
                      const char *Xor1Name, const char *OutName) {
  auto *ITy = cast<IntegerType>(Val->getType());
  unsigned Width = ITy->getBitWidth();
  unsigned Half = Width / 2;
  auto Mark = [&](Value *V) -> Value * {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata(ArgEncMDKind, ArgEncMD);
    return V;
  };
  Value *Zero =
      SharedZero ? adaptOpaqueZero(B, SharedZero, ITy, ArgEncMDKind, ArgEncMD,
                                   InstsAdded)
                 : emitOpaqueZero(B, ITy, Val, Seed, CanSiteBarrier,
                                  ArgEncMDKind, ArgEncMD, InstsAdded);
  Value *KMul1 =
      emitBlindedKey(B, ITy, Key.Mul1, Seed, CanSiteBarrier, Zero, ArgEncMDKind,
                     ArgEncMD, InstsAdded, Mul1OpName, Mul1Name);
  Value *KXor1 =
      emitBlindedKey(B, ITy, Key.Xor1, Seed, CanSiteBarrier, Zero, ArgEncMDKind,
                     ArgEncMD, InstsAdded, Xor1OpName, Xor1Name);
  Value *M1 = Mark(B.CreateMul(Val, KMul1, "lyra.arg.e.m1"));
  Value *T1 = Mark(B.CreateXor(M1, KXor1, "lyra.arg.e.t1"));

  Value *KC1 =
      emitBlindedKey(B, ITy, Key.QuadC1, Seed, CanSiteBarrier, Zero,
                     ArgEncMDKind, ArgEncMD, InstsAdded, "lyra.arg.ec1.op",
                     "lyra.arg.ec1");
  Value *Sq = Mark(B.CreateMul(T1, T1, "lyra.arg.e.sq"));
  Value *Q0 = Mark(B.CreateMul(Sq, KC1, "lyra.arg.e.q0"));
  Value *QSh =
      Mark(B.CreateShl(Q0, ConstantInt::get(ITy, Half), "lyra.arg.e.qsh"));
  Value *T2 = Mark(B.CreateXor(T1, QSh, "lyra.arg.e.t2"));

  Value *RotL =
      Mark(B.CreateShl(T2, ConstantInt::get(ITy, Key.Rot), "lyra.arg.e.rl"));
  Value *RotR = Mark(
      B.CreateLShr(T2, ConstantInt::get(ITy, Width - Key.Rot), "lyra.arg.e.rr"));
  Value *Rot = Mark(B.CreateOr(RotL, RotR, "lyra.arg.e.rot"));
  Value *KXor2 =
      emitBlindedKey(B, ITy, Key.Xor2, Seed, CanSiteBarrier, Zero, ArgEncMDKind,
                     ArgEncMD, InstsAdded, "lyra.arg.ex2.op", "lyra.arg.ex2");
  Value *Out = Mark(B.CreateXor(Rot, KXor2, OutName));
  InstsAdded += 10;
  return Out;
}

Value *emitPermDecode(IRBuilder<> &B, Value *Enc, const PermKey &Key,
                      uint64_t &Seed, bool CanSiteBarrier, Value *SharedZero,
                      unsigned ArgEncMDKind, MDNode *ArgEncMD,
                      uint64_t &InstsAdded, const char *Xor2OpName,
                      const char *Xor2Name, const char *Mul1OpName,
                      const char *Mul1Name, const char *OutName) {
  auto *ITy = cast<IntegerType>(Enc->getType());
  unsigned Width = ITy->getBitWidth();
  unsigned Half = Width / 2;
  auto Mark = [&](Value *V) -> Value * {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata(ArgEncMDKind, ArgEncMD);
    return V;
  };
  Value *Zero =
      SharedZero ? adaptOpaqueZero(B, SharedZero, ITy, ArgEncMDKind, ArgEncMD,
                                   InstsAdded)
                 : emitOpaqueZero(B, ITy, Enc, Seed, CanSiteBarrier,
                                  ArgEncMDKind, ArgEncMD, InstsAdded);
  Value *KXor2 =
      emitBlindedKey(B, ITy, Key.Xor2, Seed, CanSiteBarrier, Zero, ArgEncMDKind,
                     ArgEncMD, InstsAdded, Xor2OpName, Xor2Name);
  Value *U0 = Mark(B.CreateXor(Enc, KXor2, "lyra.arg.d.x2"));
  Value *RotR =
      Mark(B.CreateLShr(U0, ConstantInt::get(ITy, Key.Rot), "lyra.arg.d.rr"));
  Value *RotL = Mark(
      B.CreateShl(U0, ConstantInt::get(ITy, Width - Key.Rot), "lyra.arg.d.rl"));
  Value *U1 = Mark(B.CreateOr(RotR, RotL, "lyra.arg.d.u1"));

  Value *KC1 =
      emitBlindedKey(B, ITy, Key.QuadC1, Seed, CanSiteBarrier, Zero,
                     ArgEncMDKind, ArgEncMD, InstsAdded, "lyra.arg.dc1.op",
                     "lyra.arg.dc1");
  Value *Sq = Mark(B.CreateMul(U1, U1, "lyra.arg.d.sq"));
  Value *Q0 = Mark(B.CreateMul(Sq, KC1, "lyra.arg.d.q0"));
  Value *QSh =
      Mark(B.CreateShl(Q0, ConstantInt::get(ITy, Half), "lyra.arg.d.qsh"));
  Value *U2 = Mark(B.CreateXor(U1, QSh, "lyra.arg.d.u2"));

  Value *KXor1 =
      emitBlindedKey(B, ITy, Key.Xor1, Seed, CanSiteBarrier, Zero, ArgEncMDKind,
                     ArgEncMD, InstsAdded, "lyra.arg.dx1.op", "lyra.arg.dx1");
  Value *KMul1Inv =
      emitBlindedKey(B, ITy, Key.Mul1Inv, Seed, CanSiteBarrier, Zero,
                     ArgEncMDKind, ArgEncMD, InstsAdded, Mul1OpName, Mul1Name);
  Value *U3 = Mark(B.CreateXor(U2, KXor1, "lyra.arg.d.x1"));
  Value *Out = Mark(B.CreateMul(U3, KMul1Inv, OutName));
  InstsAdded += 10;
  return Out;
}

bool unsafeFunction(const Function &F) {
  // Windows MSVC EH callees are supported: parameter decoding runs in the entry
  // block and return encoding runs before `ReturnInst` (both guaranteed entry-
  // color; `canBarrierAt` additionally guards inline-asm barrier placement),
  // while funclet-internal call sites remain excluded via `hasOperandBundles()`.
  if (!F.hasExactDefinition() || F.isInterposable() || F.hasComdat() ||
      F.hasSection() || F.hasGC() || F.isVarArg() ||
      F.getAddressSpace() != 0 || F.hasPrefixData() || F.hasPrologueData() ||
      F.hasFnAttribute("lyra.runtime") ||
      F.hasFnAttribute("lyra.vm.ctx_entangled") ||
      F.hasFnAttribute("lyra.vm.entry_stub") ||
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
  SmallVector<CallBase *, 8> Calls;
  SmallVector<unsigned, kMaxParamsPerFunction> Params;
  SmallVector<ReturnInst *, 8> Returns;
  bool EncodeReturn = false;
  bool HasPack = false;
  unsigned PackIdxA = 0;
  unsigned PackIdxB = 0;
};

bool hasBlockAddressTaken(const Function &F) {
  for (const BasicBlock &BB : F) {
    if (BB.hasAddressTaken())
      return true;
  }
  return false;
}

bool invokeNormalDestSafeForReturnDecode(const InvokeInst *II) {
  if (II->use_empty())
    return true;
  const BasicBlock *ND = II->getNormalDest();
  if (!ND || ND->isEHPad() || ND->getUniquePredecessor() != II->getParent())
    return false;
  for (const PHINode &PN : ND->phis()) {
    for (const Value *Op : PN.operands()) {
      if (Op == II)
        return false;
    }
  }
  return true;
}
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
  DenseMap<const Function *, unsigned> CallerAddedEst;
  auto IsCffSizedCaller = [](const Function &Caller) -> bool {
    unsigned BBs = 0;
    unsigned Insns = 0;
    bool HasBranchOrSwitch = false;
    for (const BasicBlock &BB : Caller) {
      ++BBs;
      for (const Instruction &I : BB) {
        if (!I.isDebugOrPseudoInst())
          ++Insns;
      }
      if (isa<CondBrInst>(BB.getTerminator()) ||
          isa<SwitchInst>(BB.getTerminator())) {
        HasBranchOrSwitch = true;
      }
    }
    return BBs >= 4 && BBs <= 32 && Insns <= 256 && HasBranchOrSwitch;
  };
  auto CountInsns = [](const Function &Fn) -> unsigned {
    unsigned N = 0;
    for (const BasicBlock &BB : Fn)
      for (const Instruction &I : BB)
        if (!I.isDebugOrPseudoInst())
          ++N;
    return N;
  };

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

    SmallVector<CallBase *, 8> Calls;
    bool BadUse = false;
    for (Use &U : F.uses()) {
      auto *CB = dyn_cast<CallBase>(U.getUser());
      if (!CB || (!isa<CallInst>(CB) && !isa<InvokeInst>(CB)) ||
          !CB->isCallee(&U) ||
          (isa<CallInst>(CB) && cast<CallInst>(CB)->isMustTailCall()) ||
          CB->hasOperandBundles() ||
          CB->getCallingConv() != F.getCallingConv() ||
          CB->getFunctionType() != F.getFunctionType() || !CB->getFunction() ||
          unsafeCaller(*CB->getFunction(), StartupSet)) {
        BadUse = true;
        break;
      }
      Calls.push_back(CB);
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
    // Never splice/clone a `lyra.vm` or blockaddress-taken callee for parameter
    // packing because private handler/branch tables bind BlockAddress to `F`.
    if (EnablePack != 0 && !F.hasFnAttribute("lyra.vm") &&
        !hasBlockAddressTaken(F)) {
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
        for (CallBase *CB : Calls) {
          if (hasBlockedPackParamAttr(CB->getAttributes().getParamAttrs(Idx))) {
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
      for (CallBase *CB : Calls) {
        if (hasBlockedParamAttr(CB->getAttributes().getParamAttrs(Idx))) {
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
      for (CallBase *CB : Calls) {
        if (hasBlockedRetAttr(CB->getAttributes().getRetAttrs())) {
          RetBlocked = true;
          break;
        }
        if (const auto *II = dyn_cast<InvokeInst>(CB)) {
          if (!invokeNormalDestSafeForReturnDecode(II)) {
            RetBlocked = true;
            break;
          }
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

    // Preserve downstream control-flow-flatten 256-instruction eligibility on
    // compact multi-block callers (especially under whole-program LTO where
    // cross-TU internalization exposes many additional direct callees).
    unsigned Slots = static_cast<unsigned>(EligibleParams.size()) +
                     (EncodeRet ? 1u : 0u) + (HasPack ? 1u : 0u);
    unsigned EstPerCall = 28u * Slots + 16u;
    DenseMap<const Function *, unsigned> ThisCallerCalls;
    for (CallBase *CB : Calls)
      ++ThisCallerCalls[CB->getFunction()];
    bool WouldBlowCffCaller = false;
    for (const auto &Entry : ThisCallerCalls) {
      const Function *Caller = Entry.first;
      if (IsCffSizedCaller(*Caller)) {
        unsigned Projected =
            CountInsns(*Caller) + CallerAddedEst.lookup(Caller) +
            EstPerCall * Entry.second;
        if (Projected > 216u) {
          WouldBlowCffCaller = true;
          break;
        }
      }
    }
    if (WouldBlowCffCaller) {
      ++Stats->skipped[ModuleBudget];
      continue;
    }
    for (const auto &Entry : ThisCallerCalls)
      CallerAddedEst[Entry.first] += EstPerCall * Entry.second;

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
  DenseMap<const Function *, SmallPtrSet<const BasicBlock *, 16>> WinEntryCache;
  unsigned ArgEncMDKind = ModCtx.getMDKindID("lyra.arg_encode");
  MDNode *ArgEncMD = MDNode::get(ModCtx, {});
  auto MarkArgEnc = [&](Value *V) -> Value * {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata(ArgEncMDKind, ArgEncMD);
    return V;
  };

  for (Plan &P : Plans) {
    Function *FPtr = P.Fn;
    bool HasPackedAnchor = false;
    unsigned PackedAnchorIdx = 0;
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
      HasPackedAnchor = true;
      PackedAnchorIdx = NewIdxA;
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
      PermKey PackKey = pickKey(64, Seed);

      IRBuilder<> EntryB(&NewF->getEntryBlock(),
                         NewF->getEntryBlock().getFirstInsertionPt());
      Argument *PackedArg = NewF->getArg(NewIdxA);
      PackedArg->setName("lyra.arg.packed");
      bool CanBarEntry = canBarrierAt(NewF, &NewF->getEntryBlock(), CanBarrier,
                                      WinEntryCache);
      Value *Dec = emitPermDecode(
          EntryB, PackedArg, PackKey, Seed, CanBarEntry, nullptr, ArgEncMDKind,
          ArgEncMD, Stats->instructions_added, "lyra.pack.dkx.op",
          "lyra.pack.dkx", "lyra.pack.dkm.op", "lyra.pack.dkm",
          "lyra.pack.dec");
      Value *LoVal = MarkArgEnc(EntryB.CreateTrunc(Dec, LoTy, "lyra.pack.lo"));
      Value *HiShift = MarkArgEnc(EntryB.CreateLShr(
          Dec, ConstantInt::get(I64Ty, Shift), "lyra.pack.hi.shr"));
      Value *HiVal =
          MarkArgEnc(EntryB.CreateTrunc(HiShift, HiTy, "lyra.pack.hi"));
      OldF.getArg(LoIdx)->replaceAllUsesWith(LoVal);
      OldF.getArg(HiIdx)->replaceAllUsesWith(HiVal);
      Stats->instructions_added += 3;
      Stats->params_encoded += 2;
      ++Stats->param_pairs_packed;

      for (CallBase *&CB : P.Calls) {
        IRBuilder<> CallB(CB);
        Value *Lo64 = MarkArgEnc(CallB.CreateZExt(CB->getArgOperand(LoIdx),
                                                  I64Ty, "lyra.pack.lo64"));
        Value *Hi64 = MarkArgEnc(CallB.CreateZExt(CB->getArgOperand(HiIdx),
                                                  I64Ty, "lyra.pack.hi64"));
        Value *HiShl = MarkArgEnc(CallB.CreateShl(
            Hi64, ConstantInt::get(I64Ty, Shift), "lyra.pack.hi.shl"));
        Value *Combined =
            MarkArgEnc(CallB.CreateOr(Lo64, HiShl, "lyra.pack.or"));
        bool CanBarCall = canBarrierAt(CB->getFunction(), CB->getParent(),
                                       CanBarrier, WinEntryCache);
        Value *Enc = emitPermEncode(
            CallB, Combined, PackKey, Seed, CanBarCall, nullptr, ArgEncMDKind,
            ArgEncMD, Stats->instructions_added, "lyra.pack.km.op",
            "lyra.pack.km", "lyra.pack.kx.op", "lyra.pack.kx",
            "lyra.pack.enc");
        Value *EncF = MarkArgEnc(CallB.CreateFreeze(Enc, "lyra.pack.ef"));
        ++Stats->instructions_added;

        SmallVector<Value *, 8> NewArgs;
        const AttributeList &OldCallAL = CB->getAttributes();
        SmallVector<AttributeSet, 8> NewCallParamAttrs;
        for (unsigned I = 0; I != OldF.arg_size(); ++I) {
          if (I == IdxB)
            continue;
          if (I == IdxA) {
            NewArgs.push_back(EncF);
            bool BothCallNoUndef =
                OldCallAL.getParamAttrs(IdxA).hasAttribute(Attribute::NoUndef) &&
                OldCallAL.getParamAttrs(IdxB).hasAttribute(Attribute::NoUndef);
            NewCallParamAttrs.push_back(
                BothCallNoUndef
                    ? AttributeSet::get(C,
                                        {Attribute::get(C, Attribute::NoUndef)})
                    : AttributeSet());
          } else {
            NewArgs.push_back(CB->getArgOperand(I));
            NewCallParamAttrs.push_back(OldCallAL.getParamAttrs(I));
          }
        }
        AttributeList NewCallAL = AttributeList::get(
            C, OldCallAL.getFnAttrs(), OldCallAL.getRetAttrs(),
            NewCallParamAttrs);
        CallBase *NewCB = nullptr;
        if (auto *II = dyn_cast<InvokeInst>(CB)) {
          InvokeInst *NewII = CallB.CreateInvoke(
              NewFT, NewF, II->getNormalDest(), II->getUnwindDest(), NewArgs);
          NewII->setCallingConv(II->getCallingConv());
          NewII->setAttributes(NewCallAL);
          NewII->copyMetadata(*II);
          NewCB = NewII;
        } else {
          auto *CI = cast<CallInst>(CB);
          CallInst *NewCI = CallB.CreateCall(NewFT, NewF, NewArgs);
          NewCI->setCallingConv(CI->getCallingConv());
          NewCI->setTailCallKind(P.EncodeReturn ? CallInst::TCK_None
                                                : CI->getTailCallKind());
          NewCI->setAttributes(NewCallAL);
          NewCI->copyMetadata(*CI);
          NewCB = NewCI;
        }
        CB->replaceAllUsesWith(NewCB);
        CB->eraseFromParent();
        CB = NewCB;
        Stats->instructions_added += 4;
      }

      // Remap remaining non-packed parameter indices to NewF's parameter numbering.
      for (unsigned &ParamIdx : P.Params)
        ParamIdx = static_cast<unsigned>(OldToNew[ParamIdx]);

      WinEntryCache.erase(&OldF);
      OldF.eraseFromParent();
      P.Fn = NewF;
      FPtr = NewF;
    }

    Function &F = *FPtr;
    // Choose a single frozen encoded anchor parameter (packed i64 if present,
    // otherwise the first encoded scalar parameter) to entangle sibling
    // parameters and the return value across the call boundary.
    bool HasAnchor = HasPackedAnchor ||
                     (!P.Params.empty() &&
                      (P.Params.size() >= 2 || P.EncodeReturn));
    unsigned AnchorIdx = HasPackedAnchor
                             ? PackedAnchorIdx
                             : (!P.Params.empty() ? P.Params[0] : 0);

    // 1. Decode parameters at function entry and replace all existing uses.
    struct EncodedParamSpec {
      unsigned Idx;
      PermKey Key;
      bool Coupled;
      CrossMixKey MixKey;
    };
    SmallVector<EncodedParamSpec, kMaxParamsPerFunction> ParamSpecs;
    IRBuilder<> EntryB(&F.getEntryBlock(),
                       F.getEntryBlock().getFirstInsertionPt());
    bool CanBarFnEntry =
        canBarrierAt(&F, &F.getEntryBlock(), CanBarrier, WinEntryCache);
    Value *EntrySharedZero = nullptr;
    for (unsigned Idx : P.Params) {
      Argument *Arg = F.getArg(Idx);
      auto *ITy = cast<IntegerType>(Arg->getType());
      SmallVector<Use *, 16> OrigUses;
      for (Use &U : Arg->uses())
        OrigUses.push_back(&U);
      if (CanBarFnEntry && !EntrySharedZero) {
        EntrySharedZero =
            emitOpaqueZero(EntryB, ITy, Arg, Seed, true, ArgEncMDKind, ArgEncMD,
                           Stats->instructions_added);
      }
      PermKey Key = pickKey(ITy->getBitWidth(), Seed);
      bool Coupled = HasAnchor && (Idx != AnchorIdx);
      CrossMixKey MixKey =
          Coupled ? pickCrossMixKey(ITy->getBitWidth(), Seed) : CrossMixKey{};
      ParamSpecs.push_back({Idx, Key, Coupled, MixKey});
      Value *DecVal = emitPermDecode(
          EntryB, Arg, Key, Seed, CanBarFnEntry, EntrySharedZero, ArgEncMDKind,
          ArgEncMD, Stats->instructions_added, "lyra.arg.dkx.op",
          "lyra.arg.dkx", "lyra.arg.dkm.op", "lyra.arg.dkm", "lyra.arg.dec");
      if (Coupled) {
        Value *Mask = emitCrossMixMask(
            EntryB, F.getArg(AnchorIdx), ITy, MixKey, Seed, CanBarFnEntry,
            EntrySharedZero, ArgEncMDKind, ArgEncMD, Stats->instructions_added);
        DecVal = MarkArgEnc(EntryB.CreateXor(DecVal, Mask, "lyra.arg.dec.cm"));
        ++Stats->instructions_added;
      }
      for (Use *U : OrigUses)
        U->set(DecVal);
      ++Stats->params_encoded;
    }

    // 2. Encode arguments at every direct call or invoke site.
    for (CallBase *CB : P.Calls) {
      IRBuilder<> CallB(CB);
      bool CanBarCall = canBarrierAt(CB->getFunction(), CB->getParent(),
                                     CanBarrier, WinEntryCache);
      Value *CallSharedZero = nullptr;
      Value *CallAnchorEnc =
          HasPackedAnchor ? CB->getArgOperand(PackedAnchorIdx) : nullptr;
      for (const EncodedParamSpec &Entry : ParamSpecs) {
        unsigned Idx = Entry.Idx;
        Value *OrigArg = CB->getArgOperand(Idx);
        auto *ITy = cast<IntegerType>(OrigArg->getType());
        if (CanBarCall && !CallSharedZero) {
          CallSharedZero = emitOpaqueZero(CallB, ITy, OrigArg, Seed, true,
                                          ArgEncMDKind, ArgEncMD,
                                          Stats->instructions_added);
        }
        Value *PlainIn = OrigArg;
        if (Entry.Coupled) {
          Value *Mask = emitCrossMixMask(
              CallB, CallAnchorEnc, ITy, Entry.MixKey, Seed, CanBarCall,
              CallSharedZero, ArgEncMDKind, ArgEncMD,
              Stats->instructions_added);
          PlainIn = MarkArgEnc(CallB.CreateXor(OrigArg, Mask, "lyra.arg.cm"));
          ++Stats->instructions_added;
        }
        Value *EncVal = emitPermEncode(
            CallB, PlainIn, Entry.Key, Seed, CanBarCall, CallSharedZero,
            ArgEncMDKind, ArgEncMD, Stats->instructions_added,
            "lyra.arg.ekm.op", "lyra.arg.ekm", "lyra.arg.ekx.op",
            "lyra.arg.ekx", "lyra.arg.enc");
        if (HasAnchor && !HasPackedAnchor && Idx == AnchorIdx) {
          EncVal = MarkArgEnc(CallB.CreateFreeze(EncVal, "lyra.arg.ef"));
          ++Stats->instructions_added;
          CallAnchorEnc = EncVal;
        }
        CB->setArgOperand(Idx, EncVal);
      }
    }

    // 3. Decode return value at call/invoke sites (before encoding return
    // instructions so a direct `ret call` encodes the decoded result cleanly).
    if (P.EncodeReturn) {
      auto *RetTy = cast<IntegerType>(F.getReturnType());
      PermKey RetKey = pickKey(RetTy->getBitWidth(), Seed);
      CrossMixKey RetMixKey =
          HasAnchor ? pickCrossMixKey(RetTy->getBitWidth(), Seed)
                    : CrossMixKey{};
      for (CallBase *CB : P.Calls) {
        if (CB->use_empty())
          continue;
        SmallVector<Use *, 16> OrigUses;
        for (Use &U : CB->uses())
          OrigUses.push_back(&U);
        BasicBlock *DecodeBB = nullptr;
        IRBuilder<> AfterB(ModCtx);
        if (auto *II = dyn_cast<InvokeInst>(CB)) {
          DecodeBB = II->getNormalDest();
          AfterB.SetInsertPoint(DecodeBB, DecodeBB->getFirstInsertionPt());
        } else {
          auto *CI = cast<CallInst>(CB);
          CI->setTailCallKind(CallInst::TCK_None);
          DecodeBB = CI->getParent();
          AfterB.SetInsertPoint(CI->getNextNode());
        }
        bool CanBarCall = canBarrierAt(CB->getFunction(), DecodeBB, CanBarrier,
                                       WinEntryCache);
        Value *AfterZero =
            CanBarCall ? emitOpaqueZero(AfterB, RetTy, CB, Seed, true,
                                        ArgEncMDKind, ArgEncMD,
                                        Stats->instructions_added)
                       : nullptr;
        Value *DecVal = emitPermDecode(
            AfterB, CB, RetKey, Seed, CanBarCall, AfterZero, ArgEncMDKind,
            ArgEncMD, Stats->instructions_added, "lyra.ret.dkx.op",
            "lyra.ret.dkx", "lyra.ret.dkm.op", "lyra.ret.dkm", "lyra.ret.dec");
        if (HasAnchor) {
          Value *RetMask = emitCrossMixMask(
              AfterB, CB->getArgOperand(AnchorIdx), RetTy, RetMixKey, Seed,
              CanBarCall, AfterZero, ArgEncMDKind, ArgEncMD,
              Stats->instructions_added);
          DecVal =
              MarkArgEnc(AfterB.CreateXor(DecVal, RetMask, "lyra.ret.dec.cm"));
          ++Stats->instructions_added;
        }
        for (Use *U : OrigUses)
          U->set(DecVal);
      }

      // 4. Encode every return value inside F.
      for (ReturnInst *RI : P.Returns) {
        IRBuilder<> RetB(RI);
        Value *OrigRet = RI->getReturnValue();
        bool CanBarRet =
            canBarrierAt(&F, RI->getParent(), CanBarrier, WinEntryCache);
        Value *RetZero =
            CanBarRet ? emitOpaqueZero(RetB, RetTy, OrigRet, Seed, true,
                                       ArgEncMDKind, ArgEncMD,
                                       Stats->instructions_added)
                      : nullptr;
        Value *PlainRet = OrigRet;
        if (HasAnchor) {
          Value *RetMask = emitCrossMixMask(
              RetB, F.getArg(AnchorIdx), RetTy, RetMixKey, Seed, CanBarRet,
              RetZero, ArgEncMDKind, ArgEncMD, Stats->instructions_added);
          PlainRet =
              MarkArgEnc(RetB.CreateXor(OrigRet, RetMask, "lyra.ret.cm"));
          ++Stats->instructions_added;
        }
        Value *EncVal = emitPermEncode(
            RetB, PlainRet, RetKey, Seed, CanBarRet, RetZero, ArgEncMDKind,
            ArgEncMD, Stats->instructions_added, "lyra.ret.ekm.op",
            "lyra.ret.ekm", "lyra.ret.ekx.op", "lyra.ret.ekx", "lyra.ret.enc");
        RI->setOperand(0, EncVal);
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
