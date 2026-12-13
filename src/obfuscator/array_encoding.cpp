// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "startup_analysis.h"
#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/MapVector.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/IR/Operator.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/TargetParser/Triple.h"
#include <cstdint>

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
  int64_t ConstElems;
  SmallVector<std::pair<Value *, int64_t>, 4> VarTerms;
};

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
    uint64_t Enc = (((Plain * Key.Mul) + Bias) ^ XMask) & MaskW;
    Elements.push_back(ConstantInt::get(CI->getType(), Enc));
  }
  return ConstantArray::get(A, Elements);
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
  if (auto *I = dyn_cast<ConstantInt>(C))
    return ConstantInt::get(I->getType(), I->getZExtValue() ^
                           (uint64_t(Key) * UINT64_C(0x0101010101010101)));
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
  bool UseIndexed = false;
  unsigned IndexedElemBits = 0;
  unsigned Reason = 0;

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

  unsigned plan(GlobalVariable &G, bool WantIndexed = false) {
    Global = nullptr;
    Loads.clear();
    IndexedLoads.clear();
    Copies.clear();
    PendingGrowth.clear();
    Bytes = Growth = 0;
    UseIndexed = false;
    IndexedElemBits = 0;
    if (Reason)
      return Reason;
    if (G.getMetadata(Marker))
      return 1;
    if (Startup.contains(&G))
      return 6;
    if (!storage(G, M.getDataLayout(), Bytes))
      return 5;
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
          return 7;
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
        IndexedLoad Entry{L, 0, {}};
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
          // the base 2 already charged per scalar load.
          uint64_t Extra = 14 + 3 * Entry.VarTerms.size();
          IndexedPending[Entry.Load->getFunction()] += Extra;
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

      Value *Unx = B.CreateXor(OpaqueCipher, XMask, "array.unx");
      Value *Unb = B.CreateSub(Unx, Bias, "array.unb");
      auto *Plain = cast<Instruction>(
          B.CreateMul(Unb, ConstantInt::get(ElemTy, Key.MulInv), "array.decode"));
      Plain->setDebugLoc(L->getDebugLoc());
      Instructions += 3;

      L->replaceAllUsesWith(Plain);
      Plain->takeName(L);
      L->eraseFromParent();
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
                                             unsigned *OutElemBits) {
  auto *P = static_cast<Policy *>(Handle);
  unsigned R = P->plan(*cast<GlobalVariable>(unwrap(G)), WantIndexed);
  if (OutUseIndexed)
    *OutUseIndexed = P->UseIndexed;
  if (OutElemBits)
    *OutElemBits = P->IndexedElemBits;
  return R;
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
extern "C" bool lyra_array_encoding_is_encoded(LLVMValueRef G) {
  return cast<GlobalVariable>(unwrap(G))->getMetadata(Marker) != nullptr;
}

// Shared by storage passes; the C API only offers a copying metadata query.
extern "C" bool lyra_global_is_protected(LLVMValueRef G) {
  return cast<GlobalVariable>(unwrap(G))->getMetadata("lyra.no_obfuscate") != nullptr;
}
