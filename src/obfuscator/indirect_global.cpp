// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "startup_analysis.h"
#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Operator.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/TargetParser/Triple.h"
#include <cstdint>

using namespace llvm;

namespace {
constexpr StringLiteral Marker = "lyra.indirect_global";
constexpr unsigned GlobalLimit = 16, TableLimit = 16, EntryLimit = 32;

bool ordinaryPointer(Type *T) {
  return T->isPointerTy() && T->getPointerAddressSpace() == 0;
}

bool supported(const Module &M) {
  const auto &D = M.getDataLayout();
  const auto &T = M.getTargetTriple();
  unsigned P = D.getPointerSizeInBits(0), I = D.getIndexSizeInBits(0);
  StringRef Arch = T.getArchName();
  return !M.getDataLayoutStr().empty() &&
         (Arch == "x86_64" || Arch == "aarch64" || Arch == "arm64") &&
         (P == 32 || P == 64) && (I == 32 || I == 64) &&
         D.getPointerABIAlignment(0) == Align(P / 8) &&
         D.getDefaultGlobalsAddressSpace() == 0;
}

bool sourceGlobal(const GlobalVariable &G) {
  if (!G.hasInitializer() || !G.hasLocalLinkage() || G.isThreadLocal() ||
      G.hasComdat() || G.isExternallyInitialized() || G.hasSection() ||
      G.getAddressSpace() != 0 || G.getName().starts_with("llvm.") ||
      G.getName().starts_with("lyra.") || G.getName().starts_with("lyra_") ||
      G.getName().starts_with("__lyra"))
    return false;
  SmallVector<std::pair<unsigned, MDNode *>, 4> Metadata;
  G.getAllMetadata(Metadata);
  if (!Metadata.empty()) {
    SmallVector<StringRef, 32> Names;
    G.getContext().getMDKindNames(Names);
    for (const auto &Entry : Metadata)
      if (Names[Entry.first].starts_with("lyra.") &&
          Names[Entry.first] != "lyra.array_encode")
        return false;
  }
  return true;
}

bool localAlias(const GlobalAlias &GA) {
  return GA.hasLocalLinkage() && !GA.isThreadLocal() && !GA.hasComdat() &&
         !GA.hasSection() && GA.getAddressSpace() == 0 &&
         !GA.getName().starts_with("llvm.") &&
         !GA.getName().starts_with("lyra.") &&
         !GA.getName().starts_with("lyra_") &&
         !GA.getName().starts_with("__lyra");
}

// Only walk the selected scalar operand. Constants may be shared by unrelated
// instructions/initializers: they are never edited or RAUW'd.
GlobalVariable *root(Value *V, bool Extended, unsigned &Depth, bool &Shape,
                     bool &ViaAlias,
                     SmallVectorImpl<ConstantExpr *> *Chain = nullptr,
                     SmallVectorImpl<const GlobalAlias *> *Aliases = nullptr) {
  Depth = 0;
  Shape = ordinaryPointer(V->getType());
  ViaAlias = false;
  unsigned AliasHops = 0;
  while (true) {
    if (auto *C = dyn_cast<ConstantExpr>(V)) {
      if (++Depth > 5)
        return nullptr;
      Shape &= Depth <= 4 && ordinaryPointer(C->getType());
      if (auto *G = dyn_cast<GEPOperator>(C)) {
        Shape &= ordinaryPointer(G->getPointerOperandType()) &&
                 G->hasAllConstantIndices() && !G->getInRange();
      } else {
        Shape &= C->getOpcode() == Instruction::BitCast &&
                 ordinaryPointer(C->getOperand(0)->getType());
      }
      if (Chain)
        Chain->push_back(C);
      V = C->getOperand(0);
      continue;
    }
    if (Extended) {
      if (auto *GA = dyn_cast<GlobalAlias>(V)) {
        if (++AliasHops > 4 || !localAlias(*GA)) {
          Shape = false;
          return nullptr;
        }
        ViaAlias = true;
        if (Aliases)
          Aliases->push_back(GA);
        Constant *Aliasee = GA->getAliasee();
        if (!Aliasee || !ordinaryPointer(Aliasee->getType())) {
          Shape = false;
          return nullptr;
        }
        V = Aliasee;
        continue;
      }
    }
    break;
  }
  return dyn_cast<GlobalVariable>(V);
}

bool specialABI(AttributeSet A) {
  return A.hasAttribute(Attribute::InAlloca) ||
         A.hasAttribute(Attribute::Preallocated) ||
         A.hasAttribute(Attribute::SwiftError) ||
         A.hasAttribute(Attribute::SwiftAsync) ||
         A.hasAttribute(Attribute::SwiftSelf) || A.hasAttribute(Attribute::Nest);
}

Instruction *allowedInsertPoint(Instruction &I, unsigned Operand,
                                bool Extended) {
  switch (I.getOpcode()) {
  case Instruction::Load:
  case Instruction::GetElementPtr:
  case Instruction::Ret:
    return Operand == 0 ? &I : nullptr;
  case Instruction::Store:
  case Instruction::ICmp:
  case Instruction::AtomicRMW:
  case Instruction::AtomicCmpXchg:
    return &I; // The planner separately requires a scalar pointer operand.
  case Instruction::Select:
    return (Operand == 1 || Operand == 2) ? &I : nullptr;
  case Instruction::Call: {
    auto &C = cast<CallInst>(I);
    auto *F = dyn_cast<Function>(C.getCalledOperand()->stripPointerCasts());
    if (C.isInlineAsm() || (F && F->isIntrinsic()) || C.isMustTailCall() ||
        C.hasFnAttr(Attribute::ReturnsTwice) ||
        C.hasFnAttr(Attribute::Convergent) ||
        C.hasFnAttr(Attribute::NoDuplicate) ||
        !C.isArgOperand(&C.getOperandUse(Operand)))
      return nullptr;
    unsigned Arg = C.getArgOperandNo(&C.getOperandUse(Operand));
    if (specialABI(C.getAttributes().getParamAttrs(Arg)) ||
        (F && specialABI(F->getAttributes().getParamAttrs(Arg))))
      return nullptr;
    return &I;
  }
  case Instruction::PHI: {
    if (!Extended)
      return nullptr;
    auto &PN = cast<PHINode>(I);
    if (Operand >= PN.getNumIncomingValues())
      return nullptr;
    BasicBlock *Pred = PN.getIncomingBlock(Operand);
    if (!Pred)
      return nullptr;
    Instruction *Term = Pred->getTerminator();
    if (!Term)
      return nullptr;
    bool ValidPred = false;
    if (isa<UncondBrInst, CondBrInst, SwitchInst>(Term)) {
      ValidPred = true;
    } else if (const auto *Inv = dyn_cast<InvokeInst>(Term)) {
      BasicBlock *PhiBB = PN.getParent();
      ValidPred = (PhiBB == Inv->getNormalDest() && !PhiBB->isEHPad()) ||
                  (PhiBB == Inv->getUnwindDest() && PhiBB->isEHPad() &&
                   isa<LandingPadInst>(PhiBB->getFirstNonPHIIt()));
    } else if (const auto *CR = dyn_cast<CatchReturnInst>(Term)) {
      BasicBlock *PhiBB = PN.getParent();
      ValidPred = (PhiBB == CR->getSuccessor() && !PhiBB->isEHPad());
    }
    if (!ValidPred)
      return nullptr;
    // Require a unique incoming block entry so replacing one operand never
    // mismatches duplicate switch edges from the same predecessor.
    unsigned Matches = 0;
    for (unsigned Idx = 0, E = PN.getNumIncomingValues(); Idx != E; ++Idx)
      if (PN.getIncomingBlock(Idx) == Pred)
        ++Matches;
    return Matches == 1 ? Term : nullptr;
  }
  default:
    return nullptr;
  }
}

struct Entry {
  GlobalVariable *Table;
  unsigned Slot;
};

struct Policy {
  Module &M;
  SmallPtrSet<const Value *, 32> Startup;
  DenseMap<GlobalVariable *, Entry> Entries;
  SmallVector<GlobalVariable *, GlobalLimit> Pending;
  unsigned Tables = 0, PointerEntries = 0;
  unsigned Reason = 0;

  explicit Policy(Module &M) : M(M) {
    if (!supported(M)) {
      Reason = 2;
      return;
    }
    SmallVector<const Value *, 32> Roots;
    lyra::startupRoots(M, "lyra.no_globals", Roots);
    for (const GlobalVariable &G : M.globals())
      if (G.getMetadata("lyra.no_globals"))
        Roots.push_back(&G);
    lyra::reachable(Roots, Startup);
    // Reparse/repeated runs recover typed entries from the IR, not process-local
    // bookkeeping. Malformed marked tables fail closed without changing them.
    for (GlobalVariable &G : M.globals()) {
      if (!G.getMetadata(Marker))
        continue;
      auto *A = dyn_cast<ArrayType>(G.getValueType());
      auto *C = G.hasInitializer() ? dyn_cast<ConstantArray>(G.getInitializer())
                                   : nullptr;
      if (!A || !C || !ordinaryPointer(A->getElementType()) ||
          !G.hasPrivateLinkage() || !G.isConstant() || G.isThreadLocal() ||
          G.getAddressSpace() != 0 || G.hasComdat() || G.hasSection() ||
          G.isExternallyInitialized() || A->getNumElements() < 2 ||
          (G.getAlign() && *G.getAlign() < M.getDataLayout().getPointerABIAlignment(0)) ||
          A->getNumElements() > GlobalLimit + 1 || ++Tables > TableLimit ||
          (PointerEntries += A->getNumElements()) > EntryLimit) {
        Reason = 7;
        return;
      }
      unsigned Nulls = 0;
      for (unsigned I = 0; I != A->getNumElements(); ++I) {
        Constant *V = C->getOperand(I);
        if (isa<ConstantPointerNull>(V)) {
          ++Nulls;
          continue;
        }
        auto *Source = dyn_cast<GlobalVariable>(V);
        if (!Source || !sourceGlobal(*Source)) {
          Reason = 7;
          return;
        }
        // Constant merging may redirect several retained entries to the same
        // source. Reuse the first module-order table/slot deterministically;
        // duplicate entries still consume the physical pointer-entry budget.
        Entries.try_emplace(Source, Entry{&G, I});
        if (Entries.size() > GlobalLimit) {
          Reason = 7;
          return;
        }
      }
      if (Nulls != 1) {
        Reason = 7;
        return;
      }
    }
  }
};
} // namespace

extern "C" void *lyra_indirect_global_create(LLVMModuleRef M) {
  return new Policy(*unwrap(M));
}
extern "C" void lyra_indirect_global_destroy(void *Handle) {
  delete static_cast<Policy *>(Handle);
}
extern "C" unsigned lyra_indirect_global_width(void *Handle) {
  return static_cast<Policy *>(Handle)->M.getDataLayout().getIndexSizeInBits(0);
}

// 0 eligible, 1 not a global-root candidate; remaining values are skip reasons
// shared with Rust. Planning never changes IR or consumes table capacity.
extern "C" unsigned lyra_indirect_global_plan(
    void *Handle, LLVMValueRef Inst, unsigned Operand, bool Extended,
    LLVMValueRef *Source, unsigned *Depth, LLVMValueRef *InsertBefore,
    unsigned *Flags) {
  auto &P = *static_cast<Policy *>(Handle);
  auto &I = *cast<Instruction>(unwrap(Inst));
  bool Shape = false;
  bool ViaAlias = false;
  SmallVector<const GlobalAlias *, 4> Aliases;
  auto *G = root(I.getOperand(Operand), Extended, *Depth, Shape, ViaAlias,
                 nullptr, &Aliases);
  if (!G)
    return 1;
  if (P.Reason)
    return P.Reason;
  if (!Shape)
    return 3;
  Instruction *Point = allowedInsertPoint(I, Operand, Extended);
  if (!Point)
    return 4;
  if (P.Startup.contains(I.getFunction()) || P.Startup.contains(G))
    return 5;
  for (const GlobalAlias *GA : Aliases)
    if (P.Startup.contains(GA))
      return 5;
  if (!sourceGlobal(*G))
    return 6;
  if (I.getFunction()->hasGC() || I.getFunction()->getAddressSpace() != 0)
    return 4;
  *Source = wrap(G);
  *InsertBefore = wrap(Point);
  *Flags = (isa<PHINode>(I) ? 1u : 0u) | (ViaAlias ? 2u : 0u);
  return 0;
}

extern "C" unsigned lyra_indirect_global_reserve(void *Handle,
                                                   LLVMValueRef Source) {
  auto &P = *static_cast<Policy *>(Handle);
  auto *G = cast<GlobalVariable>(unwrap(Source));
  if (P.Entries.contains(G))
    return 0;
  if (P.Entries.size() >= GlobalLimit)
    return 8;
  if (P.Tables >= TableLimit || P.PointerEntries + P.Pending.size() + 2 > EntryLimit)
    return 9;
  P.Entries.try_emplace(G, Entry{nullptr, 0});
  P.Pending.push_back(G);
  return 0;
}
extern "C" unsigned lyra_indirect_global_pending(void *Handle) {
  return static_cast<Policy *>(Handle)->Pending.size();
}

// Order is a seeded permutation of [0, Pending.size()], with the last index
// representing null. A nonuniform immutable table prevents uniform-table folds
// without volatile/atomic operations, constructors, or runtime mutable state.
extern "C" void lyra_indirect_global_table(void *Handle, const unsigned *Order) {
  auto &P = *static_cast<Policy *>(Handle);
  if (P.Pending.empty())
    return;
  auto *Ptr = PointerType::get(P.M.getContext(), 0);
  SmallVector<Constant *, GlobalLimit + 1> Values;
  for (unsigned I = 0; I <= P.Pending.size(); ++I)
    Values.push_back(Order[I] == P.Pending.size()
                         ? static_cast<Constant *>(ConstantPointerNull::get(Ptr))
                         : P.Pending[Order[I]]);
  auto *Ty = ArrayType::get(Ptr, Values.size());
  auto *Table = new GlobalVariable(P.M, Ty, true, GlobalValue::PrivateLinkage,
                                   ConstantArray::get(Ty, Values),
                                   "lyra.indirect_global.table");
  Table->setAlignment(P.M.getDataLayout().getPointerABIAlignment(0));
  Table->setMetadata(Marker, MDNode::get(P.M.getContext(), {}));
  for (unsigned I = 0; I < Values.size(); ++I)
    if (auto *G = dyn_cast<GlobalVariable>(Values[I]))
      P.Entries[G] = {Table, I};
}
extern "C" uint64_t lyra_indirect_global_slot(void *Handle, LLVMValueRef Source) {
  return static_cast<Policy *>(Handle)->Entries.lookup(
      cast<GlobalVariable>(unwrap(Source))).Slot;
}

extern "C" void lyra_indirect_global_replace(void *Handle, LLVMValueRef Inst,
                                               unsigned Operand,
                                               LLVMValueRef InsertBefore,
                                               LLVMValueRef Decoded,
                                               bool Extended) {
  auto &P = *static_cast<Policy *>(Handle);
  auto &I = *cast<Instruction>(unwrap(Inst));
  auto &Point = *cast<Instruction>(unwrap(InsertBefore));
  unsigned Depth = 0;
  bool Shape = false;
  bool ViaAlias = false;
  SmallVector<ConstantExpr *, 4> Chain;
  auto *G = root(I.getOperand(Operand), Extended, Depth, Shape, ViaAlias,
                 &Chain, nullptr);
  Entry E = P.Entries.lookup(G);
  auto *Index = cast<Instruction>(unwrap(Decoded));
  MDNode *Annotation = MDNode::get(P.M.getContext(), {});
  auto Mark = [&](Instruction *Added) {
    Added->setMetadata(Marker, Annotation);
    Added->setDebugLoc(Point.getDebugLoc());
  };
  Index->setDebugLoc(Point.getDebugLoc());
  cast<Instruction>(Index->getOperand(0))->setDebugLoc(Point.getDebugLoc());
  auto *Address = GetElementPtrInst::Create(
      E.Table->getValueType(), E.Table,
      {ConstantInt::get(Index->getType(), 0), Index}, "global.slot",
      Point.getIterator());
  Mark(Address);
  auto *Load = new LoadInst(G->getType(), Address, "global.pointer", false,
                            P.M.getDataLayout().getPointerABIAlignment(0),
                            Point.getIterator());
  Mark(Load);
  Value *Replacement = Load;
  for (auto *C : llvm::reverse(Chain)) {
    Instruction *Materialized = C->getAsInstruction();
    Materialized->setOperand(0, Replacement);
    Materialized->insertBefore(Point.getIterator());
    Materialized->setName("global.expr");
    Mark(Materialized);
    Replacement = Materialized;
  }
  I.setOperand(Operand, Replacement);
}
