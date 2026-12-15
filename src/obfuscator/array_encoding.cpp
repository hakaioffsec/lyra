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

using namespace llvm;

namespace {
constexpr StringLiteral Marker = "lyra.array_encode";
constexpr StringLiteral Budget = "lyra.array_encode.budget";
constexpr uint64_t ArrayLimit = 8, ArrayBytes = 4096, ModuleBytes = 16384;
constexpr uint64_t ArrayLoads = 32, ArrayCopies = 4, ModuleLoads = 128,
                   ModuleCopies = 16, FunctionGrowth = 256, ModuleGrowth = 2048;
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
  Value *BaseIdx; // nullptr if guaranteed constant 0
  Value *K0;
  Value *K1;
  Value *B0;
  Value *B1;
  Value *MulInv;
};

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
                             const IndexedKey &Key) {
  if (auto *S = dyn_cast<StructType>(C->getType())) {
    Constant *Inner = encodeIndexedArray(C->getAggregateElement(0u), ElemBits, Key);
    return ConstantStruct::get(S, {Inner});
  }
  auto *A = cast<ArrayType>(C->getType());
  uint64_t MaskW =
      (ElemBits == 64) ? ~UINT64_C(0) : ((UINT64_C(1) << ElemBits) - 1);
  SmallVector<Constant *, 16> Elements;
  Elements.reserve(A->getNumElements());
  for (uint64_t I = 0; I != A->getNumElements(); ++I) {
    auto *CI = cast<ConstantInt>(C->getAggregateElement(static_cast<unsigned>(I)));
    uint64_t Plain = CI->getZExtValue() & MaskW;
    uint64_t State = Key.K0 + I * Key.K1;
    uint64_t XMask = (State ^ (State >> 7) ^ (State >> 15)) & MaskW;
    uint64_t Bias = (Key.B0 + I * Key.B1) & MaskW;
    uint64_t Enc = (((Plain ^ XMask) * Key.Mul) + Bias) & MaskW;
    Elements.push_back(ConstantInt::get(CI->getType(), Enc));
  }
  return ConstantArray::get(A, Elements);
}

constexpr unsigned MaxFusedArrayUsers = 8;

bool isFusibleArrayConsumer(const LoadInst *L, const User *U,
                            uint64_t &NetDelta, const DominatorTree *DT,
                            const LoopInfo *LI) {
  const auto *BO = dyn_cast<BinaryOperator>(U);
  if (!BO || BO->getType() != L->getType())
    return false;
  if (BO->getParent() != L->getParent()) {
    if (!DT || !LI || BO->getFunction() != L->getFunction())
      return false;
    if (!DT->isReachableFromEntry(L->getParent()) ||
        !DT->isReachableFromEntry(BO->getParent()) ||
        !DT->dominates(L, BO))
      return false;
    Loop *LoadLoop = LI->getLoopFor(L->getParent());
    Loop *UserLoop = LI->getLoopFor(BO->getParent());
    // Never sink decoding into a deeper or unrelated loop.
    if (UserLoop && UserLoop != LoadLoop &&
        (!LoadLoop || !UserLoop->contains(LoadLoop)))
      return false;
  }
  if (BO->getOperand(0) == L && BO->getOperand(1) == L)
    return false;
  switch (BO->getOpcode()) {
  case Instruction::Xor:
    NetDelta = 1; // 2 xor - 1 erased
    return true;
  case Instruction::And:
    NetDelta = 3; // freeze + 2 and + xor - 1 erased
    return true;
  case Instruction::Or:
    NetDelta = 5; // freeze + not + 2 and + 2 xor - 1 erased
    return true;
  case Instruction::Add:
  case Instruction::Sub:
    NetDelta = 8; // freeze + 6 masked B2A + 2 add/sub - 1 erased
    return true;
  case Instruction::Mul:
    NetDelta = 9; // freeze + 6 masked B2A + 2 mul + add - 1 erased
    return true;
  default:
    return false;
  }
}

bool canFuseIndexedLoad(const LoadInst *L, uint64_t &ExtraOverPlain,
                        const DominatorTree *DT, const LoopInfo *LI) {
  ExtraOverPlain = 0;
  if (L->use_empty())
    return false;
  unsigned Count = 0;
  uint64_t Sum = 0;
  for (const User *U : L->users()) {
    if (++Count > MaxFusedArrayUsers)
      return false;
    uint64_t Delta = 0;
    if (!isFusibleArrayConsumer(L, U, Delta, DT, LI))
      return false;
    Sum += Delta;
  }
  ExtraOverPlain = Sum > 1 ? (Sum - 1) : 0;
  return true;
}

// Consumer-coupled split-share decoding: keeps the loaded table element in
// Boolean shares (BoolU = Plain ^ BoolR, BoolR) and fuses decoding directly
// into fusible dominated BinaryOperator users (direct XOR, distributive AND/OR,
// and state-re-masked zero-A2B B2A for ADD/SUB/MUL) so plaintext Plain[i] never
// materializes in any intermediate register or VM slot.
void emitFusedOrPlain(LoadInst *L, Value *BoolU, Value *BoolR, Value *Bias,
                      int64_t &Instructions, const DominatorTree *DT,
                      const LoopInfo *LI) {
  uint64_t UnusedExtra = 0;
  if (!canFuseIndexedLoad(L, UnusedExtra, DT, LI)) {
    IRBuilder<NoFolder> B(L);
    B.SetCurrentDebugLocation(L->getDebugLoc());
    auto *Plain = cast<Instruction>(B.CreateXor(BoolU, BoolR, "array.decode"));
    Plain->setDebugLoc(L->getDebugLoc());
    ++Instructions;
    L->replaceAllUsesWith(Plain);
    Plain->takeName(L);
    L->eraseFromParent();
    return;
  }

  Type *ElemTy = L->getType();
  SmallVector<BinaryOperator *, MaxFusedArrayUsers> Users;
  for (User *U : L->users())
    Users.push_back(cast<BinaryOperator>(U));

  for (BinaryOperator *BO : Users) {
    IRBuilder<NoFolder> UB(BO);
    UB.SetCurrentDebugLocation(BO->getDebugLoc());
    bool LoadIsLHS = (BO->getOperand(0) == L);
    Value *Other = LoadIsLHS ? BO->getOperand(1) : BO->getOperand(0);
    Value *Fused = nullptr;

    auto emitMaskedB2A = [&](Value *OtherF) -> std::pair<Value *, Value *> {
      // Re-masks Boolean shares (BoolU = Plain ^ BoolR, BoolR) with fresh
      // state-dependent mask Gamma = OtherF ^ Bias into (U', R') where
      // U' ^ R' == Plain, then applies the exact bit-addition identity
      // ArithA = U' - 2*(U' & R') so (ArithA + R') == Plain (mod 2^W) with
      // zero sub->xor transitions (avoiding in-VM A2B loops) and without
      // materializing Plain.
      Value *Gamma = UB.CreateXor(OtherF, Bias, "array.b2a.gam");
      Value *U2 = UB.CreateXor(BoolU, Gamma, "array.b2a.u");
      Value *R2 = UB.CreateXor(BoolR, Gamma, "array.b2a.r");
      Value *And = UB.CreateAnd(U2, R2, "array.b2a.and");
      Value *Carry =
          UB.CreateShl(And, ConstantInt::get(ElemTy, 1), "array.b2a.shl");
      Value *ArithA = UB.CreateSub(U2, Carry, "array.b2a.a");
      Instructions += 6;
      return {ArithA, R2};
    };

    switch (BO->getOpcode()) {
    case Instruction::Xor: {
      Value *T1 = UB.CreateXor(Other, BoolU, "array.fuse.x1");
      Fused = UB.CreateXor(T1, BoolR, "array.fuse.x2");
      Instructions += 2;
      break;
    }
    case Instruction::And: {
      Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
      Value *T1 = UB.CreateAnd(OtherF, BoolU, "array.fuse.a1");
      Value *T2 = UB.CreateAnd(OtherF, BoolR, "array.fuse.a2");
      Fused = UB.CreateXor(T1, T2, "array.fuse.a3");
      Instructions += 4;
      break;
    }
    case Instruction::Or: {
      Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
      Value *NotX = UB.CreateNot(OtherF, "array.fuse.on");
      Value *T1 = UB.CreateAnd(NotX, BoolU, "array.fuse.o1");
      Value *T2 = UB.CreateAnd(NotX, BoolR, "array.fuse.o2");
      Value *T3 = UB.CreateXor(T1, T2, "array.fuse.o3");
      Fused = UB.CreateXor(OtherF, T3, "array.fuse.o4");
      Instructions += 6;
      break;
    }
    case Instruction::Add: {
      Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
      ++Instructions;
      auto [ArithA, R2] = emitMaskedB2A(OtherF);
      Value *T1 = UB.CreateAdd(OtherF, ArithA, "array.fuse.add1");
      Fused = UB.CreateAdd(T1, R2, "array.fuse.add2");
      Instructions += 2;
      break;
    }
    case Instruction::Sub: {
      Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
      ++Instructions;
      auto [ArithA, R2] = emitMaskedB2A(OtherF);
      if (LoadIsLHS) {
        Value *T1 = UB.CreateSub(ArithA, OtherF, "array.fuse.sub1");
        Fused = UB.CreateAdd(T1, R2, "array.fuse.sub2");
      } else {
        Value *T1 = UB.CreateSub(OtherF, ArithA, "array.fuse.sub1");
        Fused = UB.CreateSub(T1, R2, "array.fuse.sub2");
      }
      Instructions += 2;
      break;
    }
    case Instruction::Mul: {
      Value *OtherF = UB.CreateFreeze(Other, "array.fuse.xf");
      ++Instructions;
      auto [ArithA, R2] = emitMaskedB2A(OtherF);
      Value *T1 = UB.CreateMul(OtherF, ArithA, "array.fuse.mul1");
      Value *T2 = UB.CreateMul(OtherF, R2, "array.fuse.mul2");
      Fused = UB.CreateAdd(T1, T2, "array.fuse.mul3");
      Instructions += 3;
      break;
    }
    default:
      llvm_unreachable("unexpected binary operator in emitFusedOrPlain");
    }

    auto *FusedInst = cast<Instruction>(Fused);
    FusedInst->setDebugLoc(BO->getDebugLoc());
    BO->replaceAllUsesWith(FusedInst);
    FusedInst->takeName(BO);
    BO->eraseFromParent();
    --Instructions;
  }
  L->eraseFromParent();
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

bool literalArray(Constant *C, unsigned Depth = 0) {
  auto *A = dyn_cast<ArrayType>(C->getType());
  if (!A || Depth == 4)
    return false;
  Type *E = A->getElementType();
  if (!E->isArrayTy() &&
      !(E->isIntegerTy(8) || E->isIntegerTy(16) || E->isIntegerTy(32) ||
        E->isIntegerTy(64)))
    return false;
  for (uint64_t I = 0; I != A->getNumElements(); ++I) {
    Constant *V = C->getAggregateElement(static_cast<unsigned>(I));
    if (!V || (E->isArrayTy() ? !literalArray(V, Depth + 1)
                             : !isa<ConstantInt>(V)))
      return false;
  }
  return true;
}

// Bound dimensions before asking DataLayout about an aggregate: multiplying
// attacker-controlled array lengths there can wrap, and zero-size children
// otherwise permit an enormous initializer walk with a tiny allocation size.
bool boundedArray(Type *T, const DataLayout &D, uint64_t &Bytes,
                  unsigned Depth = 0) {
  auto *A = dyn_cast<ArrayType>(T);
  if (!A || Depth == 4 || !A->getNumElements() ||
      A->getNumElements() > ArrayBytes)
    return false;
  uint64_t ElementBytes = 0;
  Type *E = A->getElementType();
  if (E->isArrayTy()) {
    if (!boundedArray(E, D, ElementBytes, Depth + 1))
      return false;
  } else {
    if (!(E->isIntegerTy(8) || E->isIntegerTy(16) || E->isIntegerTy(32) ||
          E->isIntegerTy(64)))
      return false;
    ElementBytes = E->getIntegerBitWidth() / 8;
    // Every storage byte must come from a literal, not integer ABI padding.
    if (D.getTypeAllocSize(E) != ElementBytes)
      return false;
  }
  if (A->getNumElements() > ArrayBytes / ElementBytes)
    return false;
  Bytes = A->getNumElements() * ElementBytes;
  return true;
}

bool storageBytes(Type *T, const DataLayout &D, uint64_t &Bytes) {
  if (auto *S = dyn_cast<StructType>(T)) {
    if (S->isOpaque() || S->getNumElements() != 1 ||
        !boundedArray(S->getElementType(0), D, Bytes))
      return false;
    return D.getStructLayout(S)->getElementOffset(0) == 0 &&
           D.getTypeAllocSize(S) == Bytes;
  }
  return boundedArray(T, D, Bytes);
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
  return C && literalArray(C);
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
  Elements.push_back(encode(C->getAggregateElement(0u), Key));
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
  bool UseSelectGroup = false;
  unsigned IndexedElemBits = 0;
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
        Used[4] > ModuleCopies || Used[5] > ModuleGrowth) {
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
            V[2] > ArrayLoads || V[3] > ArrayCopies || V[4] > ModuleGrowth) {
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
        if (!N || !integers(MD, V) || V[1] > FunctionGrowth) {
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
    UseSelectGroup = false;
    IndexedElemBits = 0;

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

    // Conservative budget accounting for select key muxes and indexed loads.
    for (const SelectAccess &SA : TopoSelects) {
      uint64_t Charge =
          7 + 3 * (SA.TrueVarTerms.size() + SA.FalseVarTerms.size());
      PendingGrowth[SA.Sel->getFunction()] += Charge;
      Growth += Charge;
    }
    for (const IndexedLoad &Entry : Planned) {
      uint64_t FuseExtra = 0;
      Function *F = Entry.Load->getFunction();
      canFuseIndexedLoad(Entry.Load, FuseExtra, &getDT(F), &getLI(F));
      uint64_t Charge = 16 + 3 * Entry.VarTerms.size() +
                        (isa<SelectInst>(Entry.Base) ? 1 : 0) + FuseExtra;
      PendingGrowth[F] += Charge;
      Growth += Charge;
    }

    if (Used[1] + GroupGlobals.size() > ArrayLimit ||
        Used[2] + Bytes > ModuleBytes ||
        Used[3] + Loads.size() > ModuleLoads ||
        Used[5] + Growth > ModuleGrowth)
      return 11;
    for (const auto &Entry : PendingGrowth)
      if (FunctionUsed.lookup(Entry.first) + Entry.second > FunctionGrowth)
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
    UseSelectGroup = false;
    IndexedElemBits = 0;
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
        // Check if indexed growth fits within existing function and module budgets.
        uint64_t ExtraTotal = 0;
        DenseMap<Function *, uint64_t> IndexedPending = PendingGrowth;
        for (const IndexedLoad &Entry : Planned) {
          // Conservative upper bound: up to 14 index/schedule/decode instructions beyond
          // the base 2 already charged per scalar load, plus consumer-fusion delta.
          uint64_t FuseExtra = 0;
          Function *F = Entry.Load->getFunction();
          canFuseIndexedLoad(Entry.Load, FuseExtra, &getDT(F), &getLI(F));
          uint64_t Extra = 14 + 3 * Entry.VarTerms.size() + FuseExtra;
          IndexedPending[F] += Extra;
          ExtraTotal += Extra;
        }
        bool Fits = Used[5] + Growth + ExtraTotal <= ModuleGrowth;
        for (const auto &E : IndexedPending) {
          if (FunctionUsed.lookup(E.first) + E.second > FunctionGrowth)
            Fits = false;
        }
        if (Fits) {
          UseIndexed = true;
          IndexedElemBits = ElemBits;
          IndexedLoads = std::move(Planned);
          PendingGrowth = std::move(IndexedPending);
          Growth += ExtraTotal;
        }
      }
    }
    if (Used[1] == ArrayLimit || Used[2] + Bytes > ModuleBytes ||
        Used[3] + Loads.size() > ModuleLoads || Used[4] + Copies.size() > ModuleCopies ||
        Used[5] + Growth > ModuleGrowth)
      return 11;
    for (const auto &Entry : PendingGrowth)
      if (FunctionUsed.lookup(Entry.first) + Entry.second > FunctionGrowth)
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
    int64_t Instructions = 0;

    for (const IndexedLoad &Entry : IndexedLoads) {
      LoadInst *L = Entry.Load;
      IRBuilder<NoFolder> B(L);
      B.SetCurrentDebugLocation(L->getDebugLoc());

      auto *Cipher = cast<LoadInst>(L->clone());
      B.Insert(Cipher, "array.cipher");
      Cipher->setMetadata(Marker, Scalar);
      LLVMValueRef RawOpaque = Barrier(Opaque, wrap(L), wrap(Cipher));
      if (!RawOpaque)
        return false;
      auto *OpaqueCipher = cast<Instruction>(unwrap(RawOpaque));
      OpaqueCipher->setDebugLoc(L->getDebugLoc());
      ++Instructions;

      // Reconstruct the 64-bit element index from the GEP chain without ptrtoint.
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

      // Pass K0 through a pure register barrier so even constant-index reads
      // cannot fold the key schedule statically.
      LLVMValueRef RawK0 = Barrier(Opaque, wrap(L), wrap(ConstantInt::get(I64, Key.K0)));
      if (!RawK0)
        return false;
      auto *OpaqueK0 = cast<Instruction>(unwrap(RawK0));
      OpaqueK0->setDebugLoc(L->getDebugLoc());
      ++Instructions;

      Value *IdxK1 = B.CreateMul(IdxVal, ConstantInt::get(I64, Key.K1), "array.ks.mul");
      Value *State = B.CreateAdd(OpaqueK0, IdxK1, "array.ks.st");
      Value *Shr7 = B.CreateLShr(State, ConstantInt::get(I64, 7), "array.ks.s7");
      Value *X1 = B.CreateXor(State, Shr7, "array.ks.x1");
      Value *Shr15 = B.CreateLShr(State, ConstantInt::get(I64, 15), "array.ks.s15");
      Value *X2 = B.CreateXor(X1, Shr15, "array.ks.x2");
      Instructions += 6;

      Value *XMask = X2;
      if (IndexedElemBits < 64) {
        XMask = B.CreateTrunc(X2, ElemTy, "array.ks.xm");
        ++Instructions;
      }

      Value *IdxB1 = B.CreateMul(IdxVal, ConstantInt::get(I64, Key.B1), "array.ks.bmul");
      Value *Bias64 = B.CreateAdd(ConstantInt::get(I64, Key.B0), IdxB1, "array.ks.b");
      Instructions += 2;

      Value *Bias = Bias64;
      if (IndexedElemBits < 64) {
        Bias = B.CreateTrunc(Bias64, ElemTy, "array.ks.bt");
        ++Instructions;
      }

      Value *Unb = B.CreateSub(OpaqueCipher, Bias, "array.unb");
      Value *BoolU =
          B.CreateMul(Unb, ConstantInt::get(ElemTy, Key.MulInv), "array.boolu");
      Instructions += 2;
      Function *LF = L->getFunction();
      emitFusedOrPlain(L, BoolU, XMask, Bias, Instructions, &getDT(LF),
                       &getLI(LF));
    }

    Global->setInitializer(encodeIndexedArray(Global->getInitializer(), IndexedElemBits, Key));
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
    int64_t Instructions = 0;

    DenseMap<GlobalVariable *, SelectRuntimeKeys> GlobalKeys;
    for (size_t I = 0; I != GroupGlobals.size(); ++I) {
      const IndexedKey &K = Keys[I];
      GlobalKeys[GroupGlobals[I]] = SelectRuntimeKeys{
          nullptr,
          ConstantInt::get(I64, K.K0),
          ConstantInt::get(I64, K.K1),
          ConstantInt::get(I64, K.B0),
          ConstantInt::get(I64, K.B1),
          ConstantInt::get(ElemTy, K.MulInv),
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

      B.SetInsertPoint(Sel->getNextNode());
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
      Value *K0 = B.CreateSelect(FrozenCond, TK.K0, FK.K0, "array.sel.k0");
      Value *K1 = B.CreateSelect(FrozenCond, TK.K1, FK.K1, "array.sel.k1");
      Value *B0 = B.CreateSelect(FrozenCond, TK.B0, FK.B0, "array.sel.b0");
      Value *B1 = B.CreateSelect(FrozenCond, TK.B1, FK.B1, "array.sel.b1");
      Value *MulInv =
          B.CreateSelect(FrozenCond, TK.MulInv, FK.MulInv, "array.sel.minv");
      Instructions += 5;
      SelectKeys[Sel] = SelectRuntimeKeys{BaseIdx, K0, K1, B0, B1, MulInv};
    }

    for (const IndexedLoad &Entry : IndexedLoads) {
      LoadInst *L = Entry.Load;
      IRBuilder<NoFolder> B(L);
      B.SetCurrentDebugLocation(L->getDebugLoc());

      auto *Cipher = cast<LoadInst>(L->clone());
      B.Insert(Cipher, "array.cipher");
      Cipher->setMetadata(Marker, Scalar);
      LLVMValueRef RawOpaque = Barrier(Opaque, wrap(L), wrap(Cipher));
      if (!RawOpaque)
        return false;
      auto *OpaqueCipher = cast<Instruction>(unwrap(RawOpaque));
      OpaqueCipher->setDebugLoc(L->getDebugLoc());
      ++Instructions;

      const SelectRuntimeKeys &RK = keysFor(Entry.Base);
      Value *IdxVal =
          buildIdx(B, RK.BaseIdx, Entry.ConstElems, Entry.VarTerms);
      if (!IdxVal)
        IdxVal = ConstantInt::get(I64, 0);

      LLVMValueRef RawK0 = Barrier(Opaque, wrap(L), wrap(RK.K0));
      if (!RawK0)
        return false;
      auto *OpaqueK0 = cast<Instruction>(unwrap(RawK0));
      OpaqueK0->setDebugLoc(L->getDebugLoc());
      ++Instructions;

      Value *IdxK1 = B.CreateMul(IdxVal, RK.K1, "array.ks.mul");
      Value *State = B.CreateAdd(OpaqueK0, IdxK1, "array.ks.st");
      Value *Shr7 = B.CreateLShr(State, ConstantInt::get(I64, 7), "array.ks.s7");
      Value *X1 = B.CreateXor(State, Shr7, "array.ks.x1");
      Value *Shr15 =
          B.CreateLShr(State, ConstantInt::get(I64, 15), "array.ks.s15");
      Value *X2 = B.CreateXor(X1, Shr15, "array.ks.x2");
      Instructions += 6;

      Value *XMask = X2;
      if (IndexedElemBits < 64) {
        XMask = B.CreateTrunc(X2, ElemTy, "array.ks.xm");
        ++Instructions;
      }

      Value *IdxB1 = B.CreateMul(IdxVal, RK.B1, "array.ks.bmul");
      Value *Bias64 = B.CreateAdd(RK.B0, IdxB1, "array.ks.b");
      Instructions += 2;

      Value *Bias = Bias64;
      if (IndexedElemBits < 64) {
        Bias = B.CreateTrunc(Bias64, ElemTy, "array.ks.bt");
        ++Instructions;
      }

      Value *Unb = B.CreateSub(OpaqueCipher, Bias, "array.unb");
      Value *BoolU = B.CreateMul(Unb, RK.MulInv, "array.boolu");
      Instructions += 2;
      Function *LF = L->getFunction();
      emitFusedOrPlain(L, BoolU, XMask, Bias, Instructions, &getDT(LF),
                       &getLI(LF));
    }

    for (size_t I = 0; I != GroupGlobals.size(); ++I) {
      GlobalVariable *GV = GroupGlobals[I];
      GV->setInitializer(
          encodeIndexedArray(GV->getInitializer(), IndexedElemBits, Keys[I]));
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
