// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GetElementPtrTypeIterator.h"
#include "llvm/IR/GlobalAlias.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Support/raw_ostream.h"
#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

using namespace llvm;

namespace {
// Keep the layout and reason numbers in sync with virtualization.rs.
struct VirtualizationStats {
  uint64_t reason;
  uint64_t bytecode_records;
  uint64_t register_slots;
  uint64_t handlers;
  uint64_t instructions_added;
  uint64_t switches;
  uint64_t switch_cases;
  uint64_t superinstructions;
  uint64_t superinstruction_handlers;
  uint64_t unfused_bytecode_records;
  uint64_t bswap_calls;
  uint64_t bitreverse_calls;
  uint64_t ctpop_calls;
  uint64_t diversified_handlers;
  uint64_t diversified_variants;
  uint64_t diversified_sites;
  uint64_t funnel_shift_calls;
  uint64_t minmax_calls;
  uint64_t abs_calls;
  uint64_t bit_scan_calls;
  uint64_t sat_arith_calls;
  uint64_t keyed_bytecode_words;
  uint64_t blinded_vm_constants;
  uint64_t nonlinear_diversified_handlers;
  uint64_t opaque_dispatch_functions;
};
enum Reason : uint64_t {
  Success = 0,
  UnsafeFunction = 1,
  BlockBudget = 2,
  InstructionBudget = 3,
  UnsupportedInstruction = 4,
  UnsupportedType = 5,
  RegisterBudget = 6,
  BytecodeBudget = 7,
  GrowthBudget = 8,
  UnreachableBlock = 9,
  SwitchCaseBudget = 10,
};
constexpr unsigned MaxRegisters = 256;
constexpr unsigned MaxRecords = 512;
constexpr unsigned RecordWords = 16;
constexpr unsigned MaxOperands = 12;
constexpr unsigned MaxSwitchCases = 16;
constexpr unsigned MaxSuperinstructions = 16;
constexpr unsigned MaxSuperinstructionHandlers = 8;
constexpr unsigned MaxSuperDagOps = 18;
constexpr unsigned MaxSuperDagInputs = RecordWords - 2;
constexpr unsigned MaxSuperDagHandlers = 16;
constexpr unsigned MaxSuperDags = 32;
constexpr unsigned MaxDiversifiedOps = 8;
constexpr unsigned MaxDiversifiedOpsOpaque = 24;
constexpr unsigned MaxDiversifiedVariants = 2;

bool safeType(Type *T) {
  if (auto *I = dyn_cast<IntegerType>(T))
    return I->getBitWidth() <= 64;
  if (auto *P = dyn_cast<PointerType>(T))
    return P->getAddressSpace() == 0;
  return false;
}

bool unsafeCC(CallingConv::ID CC) {
  return CC != CallingConv::C && CC != CallingConv::Fast &&
         CC != CallingConv::Cold;
}

bool unsafeAttributes(AttributeList A) {
  return A.hasFnAttr(Attribute::Naked) ||
         A.hasFnAttr(Attribute::ReturnsTwice) ||
         A.hasFnAttr(Attribute::Convergent) ||
         A.hasFnAttr(Attribute::NoDuplicate) ||
         A.hasFnAttr(Attribute::PresplitCoroutine) ||
         A.hasFnAttr(Attribute::OptimizeNone) || A.hasFnAttr("thunk");
}

bool unsafeParameter(AttributeSet A) {
  return A.hasAttribute(Attribute::InAlloca) ||
         A.hasAttribute(Attribute::Preallocated) ||
         A.hasAttribute(Attribute::SwiftError) ||
         A.hasAttribute(Attribute::SwiftAsync) || A.hasAttribute(Attribute::Nest);
}

bool unsafeFunction(const Function &F) {
  StringRef Name = F.getName();
  if (F.hasFnAttribute("lyra.vm") || F.hasFnAttribute("lyra.runtime") ||
      Name.starts_with("__lyra_") ||
      Name.starts_with("lyra_decrypt_strings_stub_") ||
      unsafeCC(F.getCallingConv()) ||
      F.isVarArg() || F.hasPersonalityFn() || F.hasGC() ||
      F.getAddressSpace() != 0 || F.hasSection() || F.hasPrefixData() ||
      F.hasPrologueData() || unsafeAttributes(F.getAttributes()) ||
      F.getDataLayout().getAllocaAddrSpace() != 0)
    return true;
  for (unsigned I = 0; I != F.arg_size(); ++I)
    if (unsafeParameter(F.getAttributes().getParamAttrs(I)))
      return true;
  return false;
}

const Function *directCallee(const CallInst &C) {
  return dyn_cast<Function>(
      C.getCalledOperand()->stripPointerCastsAndAliases());
}

// Intrinsic addresses are not ordinary callable values. Only these exact,
// directly named scalar signatures can remain fixed in an operation handler.
Intrinsic::ID scalarIntegerIntrinsic(const CallInst &C) {
  const auto *F = dyn_cast<Function>(C.getCalledOperand());
  const auto *T = dyn_cast<IntegerType>(C.getType());
  if (!F || F->getAddressSpace() != 0 || !T || T->getBitWidth() > 64 ||
      F->getFunctionType() != C.getFunctionType())
    return Intrinsic::not_intrinsic;
  Intrinsic::ID ID = F->getIntrinsicID();
  switch (ID) {
  case Intrinsic::bswap:
    if (C.arg_size() != 1 || C.getArgOperand(0)->getType() != T ||
        T->getBitWidth() % 16 != 0)
      return Intrinsic::not_intrinsic;
    return ID;
  case Intrinsic::bitreverse:
  case Intrinsic::ctpop:
    if (C.arg_size() != 1 || C.getArgOperand(0)->getType() != T)
      return Intrinsic::not_intrinsic;
    return ID;
  case Intrinsic::smin:
  case Intrinsic::smax:
  case Intrinsic::umin:
  case Intrinsic::umax:
  case Intrinsic::sadd_sat:
  case Intrinsic::ssub_sat:
  case Intrinsic::uadd_sat:
  case Intrinsic::usub_sat:
    if (C.arg_size() != 2 || C.getArgOperand(0)->getType() != T ||
        C.getArgOperand(1)->getType() != T)
      return Intrinsic::not_intrinsic;
    return ID;
  case Intrinsic::fshl:
  case Intrinsic::fshr:
    if (C.arg_size() != 3 || C.getArgOperand(0)->getType() != T ||
        C.getArgOperand(1)->getType() != T ||
        C.getArgOperand(2)->getType() != T)
      return Intrinsic::not_intrinsic;
    return ID;
  case Intrinsic::abs:
  case Intrinsic::ctlz:
  case Intrinsic::cttz:
    if (C.arg_size() != 2 || C.getArgOperand(0)->getType() != T ||
        !C.getArgOperand(1)->getType()->isIntegerTy(1) ||
        !isa<ConstantInt>(C.getArgOperand(1)))
      return Intrinsic::not_intrinsic;
    return ID;
  default:
    return Intrinsic::not_intrinsic;
  }
}

// Recognizes Lyra's pure scalar tied-register barrier (`asm "", "=r,0"`)
// emitted by earlier stages such as `--array-encode` so `--vm-opaque-dispatch`
// can virtualize array-reading user functions without stripping the barrier.
bool lyraPureScalarBarrier(const CallInst &C) {
  if (!C.isInlineAsm() || C.arg_size() != 1 || C.hasOperandBundles() ||
      C.isMustTailCall() || unsafeCC(C.getCallingConv()) ||
      unsafeAttributes(C.getAttributes()))
    return false;
  const auto *IA = dyn_cast<InlineAsm>(C.getCalledOperand());
  if (!IA || !IA->getAsmString().empty() ||
      IA->getConstraintString() != "=r,0" || IA->hasSideEffects() ||
      IA->isAlignStack() || IA->canThrow())
    return false;
  Type *T = C.getType();
  if (!T->isIntegerTy() || !safeType(T) || C.getArgOperand(0)->getType() != T)
    return false;
  unsigned W = T->getIntegerBitWidth();
  if (W < 8 || W > 64)
    return false;
  return C.doesNotAccessMemory() && C.doesNotThrow();
}

bool fixedIntrinsicOperand(const Instruction &I, unsigned Operand) {
  const auto *C = dyn_cast<CallInst>(&I);
  if (!C)
    return false;
  if (lyraPureScalarBarrier(*C))
    return Operand == C->getCalledOperandUse().getOperandNo();
  Intrinsic::ID ID = scalarIntegerIntrinsic(*C);
  if (ID == Intrinsic::not_intrinsic)
    return false;
  return Operand == C->getCalledOperandUse().getOperandNo() ||
         ((ID == Intrinsic::abs || ID == Intrinsic::ctlz ||
           ID == Intrinsic::cttz) &&
          Operand == 1);
}

bool unsafeCall(const CallInst &C, bool AllowPureBarrier) {
  if (AllowPureBarrier && lyraPureScalarBarrier(C))
    return false;
  if (unsafeCC(C.getCallingConv()) || C.getFunctionType()->isVarArg() ||
      C.isInlineAsm() || C.hasOperandBundles() || C.isMustTailCall() ||
      unsafeAttributes(C.getAttributes()))
    return true;
  const Function *F = directCallee(C);
  if (F && ((F->isIntrinsic() &&
             scalarIntegerIntrinsic(C) == Intrinsic::not_intrinsic) ||
            F->isVarArg() || F->getFunctionType() != C.getFunctionType() ||
            unsafeCC(F->getCallingConv()) || unsafeAttributes(F->getAttributes())))
    return true;
  for (unsigned I = 0; I != C.arg_size(); ++I)
    if (unsafeParameter(C.getAttributes().getParamAttrs(I)) ||
        (F && I < F->arg_size() &&
         unsafeParameter(F->getAttributes().getParamAttrs(I))))
      return true;
  return false;
}

// An indirect handler must not lose ABI attributes previously discoverable on
// the direct declaration. Call-site attributes take precedence, just as LLVM's
// CallBase attribute queries do. Do not import definition-only function attrs.
AttributeList callAttributes(const CallInst &C) {
  AttributeList A = C.getAttributes();
  const Function *F = directCallee(C);
  if (!F)
    return A;
  auto Inherit = [&](unsigned Index, AttributeSet Source) {
    AttributeSet Existing = A.getAttributes(Index);
    for (Attribute Attr : Source) {
      bool Has = Attr.isStringAttribute()
                     ? Existing.hasAttribute(Attr.getKindAsString())
                     : Existing.hasAttribute(Attr.getKindAsEnum());
      if (!Has)
        A = A.addAttributeAtIndex(C.getContext(), Index, Attr);
    }
  };
  Inherit(AttributeList::ReturnIndex, F->getAttributes().getRetAttrs());
  for (unsigned I = 0; I != C.arg_size() && I != F->arg_size(); ++I)
    Inherit(I + AttributeList::FirstArgIndex,
            F->getAttributes().getParamAttrs(I));
  return A;
}

bool integerOpcode(unsigned Op) {
  switch (Op) {
  case Instruction::Add:
  case Instruction::Sub:
  case Instruction::Mul:
  case Instruction::UDiv:
  case Instruction::SDiv:
  case Instruction::URem:
  case Instruction::SRem:
  case Instruction::Shl:
  case Instruction::LShr:
  case Instruction::AShr:
  case Instruction::And:
  case Instruction::Or:
  case Instruction::Xor:
    return true;
  default:
    return false;
  }
}

bool superBinary(const Instruction &I) {
  if (!I.getType()->isIntegerTy() || !safeType(I.getType()))
    return false;
  switch (I.getOpcode()) {
  case Instruction::Add:
  case Instruction::Sub:
  case Instruction::Mul:
  case Instruction::Shl:
  case Instruction::LShr:
  case Instruction::AShr:
  case Instruction::And:
  case Instruction::Or:
  case Instruction::Xor:
    return true;
  default:
    return false;
  }
}

bool isDefinedValue(const Value *V,
                    const SmallPtrSetImpl<const Value *> &Defined) {
  return isa<ConstantInt>(V) || Defined.contains(V);
}

bool resultIsDefined(const Instruction &I,
                     const SmallPtrSetImpl<const Value *> &Defined) {
  if (!I.getType()->isIntegerTy())
    return false;
  LLVMValueRef Raw = wrap(&I);
  switch (I.getOpcode()) {
  case Instruction::Load:
    return I.hasMetadata(LLVMContext::MD_noundef);
  case Instruction::Add:
  case Instruction::Sub:
  case Instruction::Mul:
  case Instruction::Trunc:
    if (LLVMGetNSW(Raw) != 0 || LLVMGetNUW(Raw) != 0)
      return false;
    break;
  case Instruction::Or:
    if (LLVMGetIsDisjoint(Raw) != 0)
      return false;
    break;
  case Instruction::ZExt:
    if (LLVMGetNNeg(Raw) != 0)
      return false;
    break;
  case Instruction::ICmp:
    if (LLVMGetICmpSameSign(Raw) != 0)
      return false;
    break;
  case Instruction::Shl: {
    if (LLVMGetNSW(Raw) != 0 || LLVMGetNUW(Raw) != 0)
      return false;
    if (I.getType()->getIntegerBitWidth() <= 1)
      return false;
    const auto *Amount = dyn_cast<ConstantInt>(I.getOperand(1));
    if (!Amount || !Amount->isOne())
      return false;
    break;
  }
  case Instruction::Call: {
    const auto &C = cast<CallInst>(I);
    return lyraPureScalarBarrier(C) &&
           isDefinedValue(C.getArgOperand(0), Defined);
  }
  case Instruction::And:
  case Instruction::Xor:
  case Instruction::SExt:
  case Instruction::Select:
  case Instruction::PHI:
  case Instruction::Freeze:
    break;
  default:
    return false;
  }
  for (const Use &U : I.operands()) {
    const Value *V = U.get();
    if (!V->getType()->isIntegerTy() || !isDefinedValue(V, Defined))
      return false;
  }
  return true;
}

bool isDiversifiableBinary(const Instruction &I,
                           const SmallPtrSetImpl<const Value *> &Defined,
                           bool AllowFreeze = false) {
  switch (I.getOpcode()) {
  case Instruction::Add:
  case Instruction::Sub:
  case Instruction::Xor:
  case Instruction::And:
  case Instruction::Or:
    break;
  default:
    return false;
  }
  const auto *Ty = dyn_cast<IntegerType>(I.getType());
  if (!Ty || Ty->getBitWidth() < 2 || Ty->getBitWidth() > 64)
    return false;
  if (I.hasMetadataOtherThanDebugLoc())
    return false;
  if (AllowFreeze)
    return true;
  return isDefinedValue(I.getOperand(0), Defined) &&
         isDefinedValue(I.getOperand(1), Defined);
}

bool isCubicEqICmp(const Instruction &I,
                   const SmallPtrSetImpl<const Value *> &Defined,
                   bool AllowFreeze = false) {
  const auto *Cmp = dyn_cast<ICmpInst>(&I);
  if (!Cmp)
    return false;
  ICmpInst::Predicate Pred = Cmp->getPredicate();
  if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
    return false;
  const auto *Ty = dyn_cast<IntegerType>(Cmp->getOperand(0)->getType());
  if (!Ty || Ty->getBitWidth() < 8 || Ty->getBitWidth() > 64)
    return false;
  if (Cmp->hasMetadataOtherThanDebugLoc())
    return false;
  if (AllowFreeze)
    return true;
  return isDefinedValue(Cmp->getOperand(0), Defined) &&
         isDefinedValue(Cmp->getOperand(1), Defined);
}

bool scalarCast(unsigned Op) {
  return Op == Instruction::Trunc || Op == Instruction::ZExt ||
         Op == Instruction::SExt || Op == Instruction::BitCast ||
         Op == Instruction::PtrToInt || Op == Instruction::IntToPtr;
}

bool integralCast(unsigned Op, Type *From, Type *To, const DataLayout &DL) {
  return (Op != Instruction::PtrToInt || !DL.isNonIntegralPointerType(From)) &&
         (Op != Instruction::IntToPtr || !DL.isNonIntegralPointerType(To));
}

// Never follow a global's initializer: its address is an ordinary pointer,
// regardless of the representation of the object stored there. Aliases and
// constant expressions, in contrast, participate in computing that address.
bool safeConstant(const Constant *C, const DataLayout &DL,
                  SmallPtrSetImpl<const Constant *> &Seen) {
  if (!safeType(C->getType()) || isa<UndefValue, PoisonValue, BlockAddress>(C))
    return false;
  if (!Seen.insert(C).second)
    return true;
  if (const auto *G = dyn_cast<GlobalVariable>(C))
    return !G->isThreadLocal();
  if (const auto *F = dyn_cast<Function>(C))
    return !F->isIntrinsic();
  if (const auto *A = dyn_cast<GlobalAlias>(C))
    return safeConstant(A->getAliasee(), DL, Seen);
  if (isa<ConstantInt, ConstantPointerNull>(C))
    return true;
  const auto *E = dyn_cast<ConstantExpr>(C);
  if (!E || !(scalarCast(E->getOpcode()) ||
              E->getOpcode() == Instruction::GetElementPtr ||
              integerOpcode(E->getOpcode())))
    return false;
  if (!integralCast(E->getOpcode(), E->getOperand(0)->getType(), E->getType(), DL))
    return false;
  for (const Use &U : E->operands())
    if (!safeConstant(cast<Constant>(U.get()), DL, Seen))
      return false;
  return true;
}

bool safeMetadata(const Metadata *M, const DataLayout &DL,
                  SmallPtrSetImpl<const Metadata *> &Seen) {
  if (!M || !Seen.insert(M).second)
    return true;
  if (isa<LocalAsMetadata>(M))
    return false;
  if (const auto *V = dyn_cast<ConstantAsMetadata>(M)) {
    SmallPtrSet<const Constant *, 16> Constants;
    return safeConstant(V->getValue(), DL, Constants);
  }
  if (const auto *N = dyn_cast<MDNode>(M))
    for (const MDOperand &O : N->operands())
      if (!safeMetadata(O.get(), DL, Seen))
        return false;
  return true;
}

using MetadataList = SmallVector<std::pair<unsigned, MDNode *>, 8>;

// Only metadata whose meaning survives replacing the source successors with
// interpreter exits belongs on the cloned branch. CFG-specific or unknown
// metadata keeps the original two ordinary records instead.
bool superBranchMetadata(const Instruction &I) {
  MetadataList MD;
  I.getAllMetadataOtherThanDebugLoc(MD);
  for (const auto &Entry : MD) {
    const MDNode *Node = Entry.second;
    if (Entry.first == LLVMContext::MD_unpredictable) {
      if (Node->getNumOperands() != 0)
        return false;
      continue;
    }
    if (Entry.first != LLVMContext::MD_prof ||
        (Node->getNumOperands() != 3 && Node->getNumOperands() != 4))
      return false;
    const auto *Tag = dyn_cast_or_null<MDString>(Node->getOperand(0).get());
    if (!Tag || Tag->getString() != "branch_weights")
      return false;
    unsigned Start = 1;
    if (Node->getNumOperands() == 4) {
      const auto *Expected = dyn_cast_or_null<MDString>(Node->getOperand(1).get());
      if (!Expected || Expected->getString() != "expected")
        return false;
      Start = 2;
    }
    for (unsigned N = Start; N != Node->getNumOperands(); ++N) {
      const auto *Value = dyn_cast_or_null<ConstantAsMetadata>(
          Node->getOperand(N).get());
      if (!Value || !isa<ConstantInt>(Value->getValue()) ||
          !Value->getValue()->getType()->isIntegerTy(32))
        return false;
    }
  }
  return true;
}

// Struct member indices and validated intrinsic callees are part of the
// handler's contract, not dynamic operands. GEP register allocation remains
// unchanged, including its fixed indices, to preserve legacy bytecode.
bool fixedOperand(const Instruction &I, unsigned Operand) {
  if (fixedIntrinsicOperand(I, Operand))
    return true;
  const auto *G = dyn_cast<GetElementPtrInst>(&I);
  if (!G || Operand == 0)
    return false;
  auto It = gep_type_begin(G);
  for (unsigned N = 1; N < Operand; ++N)
    ++It;
  return It.isStruct();
}

bool sameOperation(const Instruction &A, const Instruction &B) {
  if (!A.isSameOperationAs(&B) ||
      A.getRawSubclassOptionalData() != B.getRawSubclassOptionalData())
    return false;
  MetadataList AM, BM;
  A.getAllMetadataOtherThanDebugLoc(AM);
  B.getAllMetadataOtherThanDebugLoc(BM);
  if (AM != BM)
    return false;
  if (const auto *AC = dyn_cast<CallInst>(&A)) {
    const auto &BC = cast<CallInst>(B);
    // The declaration's ABI and safety contract can differ even when the
    // syntactic call-site attributes match.
    if (directCallee(*AC) != directCallee(BC) ||
        AC->getCalledOperand() != BC.getCalledOperand() ||
        AC->getFunctionType() != BC.getFunctionType() ||
        AC->getAttributes() != BC.getAttributes() ||
        AC->getCallingConv() != BC.getCallingConv() ||
        AC->getTailCallKind() != BC.getTailCallKind())
      return false;
  }
  for (unsigned N = 0; N != A.getNumOperands(); ++N)
    if (fixedOperand(A, N) && A.getOperand(N) != B.getOperand(N))
      return false;
  return true;
}

struct Register {
  unsigned Pool;
  uint32_t Index;
};
struct Pool {
  Type *Ty;
  unsigned Count = 0;
};
enum class Kind {
  Operation, Copy, Jump, Branch, SwitchCase, Return, Unreachable,
  SuperBinary, SuperBranch, SuperSelect, SuperDag
};
struct DagOp {
  Instruction *Inst = nullptr;
  SmallVector<int32_t, 4> OperandRef;
  bool Diversify = false;
  bool CubicICmp = false;
};
struct SuperDagDesc {
  SmallVector<DagOp, MaxSuperDagOps> Ops;
  SmallVector<Type *, MaxSuperDagInputs> InputTypes;
  Type *ResultType = nullptr;
};
bool sameSuperDag(const SuperDagDesc &A, const SuperDagDesc &B) {
  if (A.ResultType != B.ResultType || A.InputTypes != B.InputTypes ||
      A.Ops.size() != B.Ops.size())
    return false;
  for (size_t I = 0; I != A.Ops.size(); ++I) {
    if (A.Ops[I].Diversify != B.Ops[I].Diversify ||
        A.Ops[I].CubicICmp != B.Ops[I].CubicICmp ||
        A.Ops[I].OperandRef != B.Ops[I].OperandRef ||
        !sameOperation(*A.Ops[I].Inst, *B.Ops[I].Inst))
      return false;
  }
  return true;
}
struct Handler {
  Kind K = Kind::Operation;
  Instruction *Source = nullptr;
  Type *Ty = nullptr;
  uint32_t Opcode = 0;
  Instruction *Second = nullptr;
  unsigned Forward = 0;
  bool DiversifyFirst = false;
  bool DiversifySecond = false;
  bool CubicICmp = false;
  unsigned Variant = 0;
  unsigned PrimaryHandler = 0;
  SuperDagDesc Dag;
};
struct Record {
  unsigned HandlerIndex;
  std::array<uint32_t, RecordWords> Words{};
};
struct Edge {
  BasicBlock *From;
  BasicBlock *To;
  unsigned RecordIndex;
  unsigned Word;
};

struct Plan {
  Function &F;
  bool EnableHandlerDiversify = false;
  SmallPtrSet<const Value *, 32> Defined;
  DenseMap<unsigned, unsigned> VariantCursor;
  std::vector<Pool> Pools;
  DenseMap<Value *, Register> Registers;
  DenseMap<PHINode *, Register> Scratch;
  SmallVector<Constant *, 32> Constants;
  SmallVector<AllocaInst *, 8> Allocas;
  std::vector<Handler> Handlers;
  std::vector<Record> Records;
  DenseMap<BasicBlock *, uint32_t> BlockPC;
  std::vector<Edge> Edges;
  DenseMap<Instruction *, unsigned> FusionStarts;
  SmallPtrSet<Instruction *, 16> FusionSeconds;
  DenseMap<const Instruction *,
           std::pair<unsigned, SmallVector<Value *, MaxSuperDagInputs>>>
      DagRoots;
  SmallPtrSet<const Instruction *, 32> DagSkipped;
  unsigned Superinstructions = 0;
  unsigned SuperinstructionHandlers = 0;
  unsigned SuperDagCount = 0;
  unsigned SuperDagHandlerCount = 0;
  uint64_t FusedInstructionsSaved = 0;
  unsigned DiversifiedOps = 0;
  unsigned DiversifiedHandlers = 0;
  unsigned DiversifiedVariants = 0;
  unsigned DiversifiedSites = 0;
  unsigned Slots = 0;
  unsigned Switches = 0;
  unsigned SwitchCases = 0;
  unsigned BswapCalls = 0;
  unsigned BitreverseCalls = 0;
  unsigned CtpopCalls = 0;
  unsigned FunnelShiftCalls = 0;
  unsigned MinMaxCalls = 0;
  unsigned AbsCalls = 0;
  unsigned BitScanCalls = 0;
  unsigned SatArithCalls = 0;
  bool EnableKeyedBytecode = false;
  bool EnableHandlerNonlinear = false;
  bool EnableOpaqueDispatch = false;
  uint64_t KeyedBytecodeWords = 0;
  uint64_t BlindedVmConstants = 0;
  uint64_t NonlinearDiversifiedHandlers = 0;
  Reason Failure = Success;

  explicit Plan(Function &F, bool EnableHandlerDiversify = false,
                bool EnableKeyedBytecode = false,
                bool EnableHandlerNonlinear = false,
                bool EnableOpaqueDispatch = false)
      : F(F), EnableHandlerDiversify(EnableHandlerDiversify),
        EnableKeyedBytecode(EnableKeyedBytecode),
        EnableHandlerNonlinear(EnableHandlerNonlinear),
        EnableOpaqueDispatch(EnableOpaqueDispatch) {}

  void computeDefined() {
    for (const Argument &A : F.args()) {
      if (A.getType()->isIntegerTy() && A.hasAttribute(Attribute::NoUndef))
        Defined.insert(&A);
    }
    SmallVector<const Instruction *, 64> Worklist;
    for (const BasicBlock &BB : F) {
      for (const Instruction &I : BB) {
        if (resultIsDefined(I, Defined)) {
          Defined.insert(&I);
          Worklist.push_back(&I);
        }
      }
    }
    while (!Worklist.empty()) {
      const Instruction *Cur = Worklist.pop_back_val();
      for (const User *U : Cur->users()) {
        const auto *UI = dyn_cast<Instruction>(U);
        if (UI && UI->getType()->isIntegerTy() && !Defined.contains(UI) &&
            resultIsDefined(*UI, Defined)) {
          Defined.insert(UI);
          Worklist.push_back(UI);
        }
      }
    }
  }
  Register allocate(Type *T) {
    if (Slots == MaxRegisters) {
      Failure = RegisterBudget;
      return {0, 0};
    }
    unsigned P = 0;
    while (P != Pools.size() && Pools[P].Ty != T)
      ++P;
    if (P == Pools.size())
      Pools.push_back({T, 0});
    ++Slots;
    return {P, Pools[P].Count++};
  }

  Register reg(Value *V) {
    auto It = Registers.find(V);
    if (It != Registers.end())
      return It->second;
    Register R = allocate(V->getType());
    Registers.insert({V, R});
    if (auto *C = dyn_cast<Constant>(V))
      Constants.push_back(C);
    return R;
  }

  unsigned handler(Kind K, Instruction *I = nullptr, Type *T = nullptr,
                   bool CubicICmp = false) {
    for (unsigned H = 0; H != Handlers.size(); ++H) {
      const Handler &Old = Handlers[H];
      if (Old.K == K && Old.Ty == T && Old.CubicICmp == CubicICmp &&
          (K != Kind::Operation ||
           (!Old.DiversifyFirst && sameOperation(*Old.Source, *I))))
        return H;
    }
    Handler NewH{};
    NewH.K = K;
    NewH.Source = I;
    NewH.Ty = T;
    NewH.CubicICmp = CubicICmp;
    Handlers.push_back(std::move(NewH));
    return Handlers.size() - 1;
  }

  unsigned maxDiversifiedOps() const {
    return EnableOpaqueDispatch ? MaxDiversifiedOpsOpaque : MaxDiversifiedOps;
  }

  unsigned diversifiedOperationHandler(Instruction &I) {
    SmallVector<unsigned, MaxDiversifiedVariants> Existing;
    for (unsigned H = 0; H != Handlers.size(); ++H) {
      const Handler &Old = Handlers[H];
      if (Old.K == Kind::Operation && Old.DiversifyFirst &&
          sameOperation(*Old.Source, I))
        Existing.push_back(H);
    }
    if (Existing.empty()) {
      if (DiversifiedOps + 1 > maxDiversifiedOps())
        return handler(Kind::Operation, &I);
      Handler NewH{};
      NewH.K = Kind::Operation;
      NewH.Source = &I;
      NewH.DiversifyFirst = true;
      NewH.Variant = 0;
      Handlers.push_back(std::move(NewH));
      ++DiversifiedOps;
      ++DiversifiedHandlers;
      return Handlers.size() - 1;
    }
    if (Existing.size() < MaxDiversifiedVariants &&
        DiversifiedOps + 1 <= maxDiversifiedOps()) {
      Handler NewH{};
      NewH.K = Kind::Operation;
      NewH.Source = &I;
      NewH.DiversifyFirst = true;
      NewH.Variant = Existing.size();
      NewH.PrimaryHandler = Existing[0];
      Handlers.push_back(std::move(NewH));
      ++DiversifiedOps;
      ++DiversifiedHandlers;
      ++DiversifiedVariants;
      return Handlers.size() - 1;
    }
    unsigned &Cursor = VariantCursor[Existing[0]];
    unsigned Pick = Existing[Cursor % Existing.size()];
    ++Cursor;
    return Pick;
  }

  unsigned append(unsigned H) {
    Records.push_back({H, {}});
    return Records.size() - 1;
  }

  void copy(Type *T, Register From, Register To) {
    unsigned R = append(handler(Kind::Copy, nullptr, T));
    Records[R].Words[1] = To.Index;
    Records[R].Words[2] = From.Index;
  }

  static bool isSuperDagNode(const Instruction &I, const DataLayout &DL,
                             SmallPtrSetImpl<const Metadata *> &MetadataSeen) {
    if (!I.getType()->isIntegerTy() || !safeType(I.getType()))
      return false;
    if (const auto *C = dyn_cast<CallInst>(&I)) {
      if (lyraPureScalarBarrier(*C)) {
        MetadataList MD;
        C->getAllMetadataOtherThanDebugLoc(MD);
        for (const auto &Entry : MD)
          if (!safeMetadata(Entry.second, DL, MetadataSeen))
            return false;
      } else if (scalarIntegerIntrinsic(*C) != Intrinsic::not_intrinsic) {
        if (C->hasMetadataOtherThanDebugLoc())
          return false;
      } else {
        return false;
      }
    } else {
      if (I.hasMetadataOtherThanDebugLoc())
        return false;
      switch (I.getOpcode()) {
      case Instruction::Add:
      case Instruction::Sub:
      case Instruction::Mul:
      case Instruction::And:
      case Instruction::Or:
      case Instruction::Xor:
      case Instruction::Shl:
      case Instruction::LShr:
      case Instruction::AShr:
        break;
      case Instruction::Trunc:
      case Instruction::ZExt:
      case Instruction::SExt:
        if (!I.getOperand(0)->getType()->isIntegerTy() ||
            !safeType(I.getOperand(0)->getType()))
          return false;
        break;
      case Instruction::ICmp:
        if (!I.getOperand(0)->getType()->isIntegerTy() ||
            !safeType(I.getOperand(0)->getType()))
          return false;
        break;
      case Instruction::Select:
        if (!I.getOperand(0)->getType()->isIntegerTy(1) ||
            !I.getOperand(1)->getType()->isIntegerTy() ||
            !safeType(I.getOperand(1)->getType()))
          return false;
        break;
      default:
        return false;
      }
    }
    for (unsigned O = 0; O != I.getNumOperands(); ++O) {
      if (fixedOperand(I, O))
        continue;
      const Value *V = I.getOperand(O);
      if (isa<BasicBlock>(V) || !safeType(V->getType()))
        return false;
      if (const auto *Const = dyn_cast<Constant>(V)) {
        SmallPtrSet<const Constant *, 16> Seen;
        if (!safeConstant(Const, DL, Seen))
          return false;
      } else if (!isa<Argument, Instruction>(V)) {
        return false;
      }
    }
    return true;
  }

  // Greedy single-block, single-output pure-integer DAG fusion (including
  // internal diamond sharing) under `--vm-opaque-dispatch`. Eliminates
  // intermediate register-file spills and folds multi-op arithmetic/S-box
  // decoder subgraphs into shared nonlinear handlers.
  void selectSuperDags() {
    const DataLayout &DL = F.getDataLayout();
    SmallPtrSet<const Metadata *, 32> MetadataSeen;
    for (BasicBlock &BB : F) {
      if (SuperDagCount >= MaxSuperDags)
        return;
      DenseMap<const Instruction *, unsigned> InstOrder;
      unsigned Pos = 0;
      for (const Instruction &I : BB)
        InstOrder[&I] = Pos++;
      for (auto It = BB.rbegin(); It != BB.rend(); ++It) {
        if (SuperDagCount >= MaxSuperDags)
          return;
        Instruction *Root = &*It;
        if (DagSkipped.contains(Root) || DagRoots.count(Root) ||
            !isSuperDagNode(*Root, DL, MetadataSeen))
          continue;
        SmallVector<Instruction *, MaxSuperDagOps> Cluster{Root};
        SmallPtrSet<const Instruction *, 24> ClusterSet{Root};
        auto ExternalInputCountWith = [&](const Instruction *Cand) -> unsigned {
          SmallPtrSet<const Value *, 24> Ext;
          auto Visit = [&](const Instruction *Inst) {
            for (unsigned O = 0; O != Inst->getNumOperands(); ++O) {
              if (fixedOperand(*Inst, O))
                continue;
              const Value *V = Inst->getOperand(O);
              if (V == Cand)
                continue;
              if (const auto *VI = dyn_cast<Instruction>(V);
                  VI && ClusterSet.contains(VI))
                continue;
              Ext.insert(V);
            }
          };
          for (const Instruction *Inst : Cluster)
            Visit(Inst);
          if (Cand)
            Visit(Cand);
          return static_cast<unsigned>(Ext.size());
        };
        bool Changed = true;
        while (Changed && Cluster.size() < MaxSuperDagOps) {
          Changed = false;
          for (size_t CI = 0; CI != Cluster.size() &&
                              Cluster.size() < MaxSuperDagOps;
               ++CI) {
            Instruction *Cur = Cluster[CI];
            for (unsigned O = 0; O != Cur->getNumOperands() &&
                                 Cluster.size() < MaxSuperDagOps;
                 ++O) {
              if (fixedOperand(*Cur, O))
                continue;
              auto *U = dyn_cast<Instruction>(Cur->getOperand(O));
              if (!U || U->getParent() != &BB || ClusterSet.contains(U) ||
                  DagSkipped.contains(U) || DagRoots.count(U) ||
                  !isSuperDagNode(*U, DL, MetadataSeen))
                continue;
              bool AllUsesInside = true;
              for (const User *Usr : U->users()) {
                const auto *UI = dyn_cast<Instruction>(Usr);
                if (!UI || !ClusterSet.contains(UI)) {
                  AllUsesInside = false;
                  break;
                }
              }
              if (!AllUsesInside)
                continue;
              if (ExternalInputCountWith(U) > MaxSuperDagInputs)
                continue;
              Cluster.push_back(U);
              ClusterSet.insert(U);
              Changed = true;
            }
          }
        }
        if (Cluster.size() < 2)
          continue;
        // Leave bare 2-op `icmp + select` for homomorphic `SuperSelect`.
        if (Cluster.size() == 2 && isa<SelectInst>(Root) &&
            isa<ICmpInst>(Cluster[1]))
          continue;
        std::sort(Cluster.begin(), Cluster.end(),
                  [&](const Instruction *A, const Instruction *B) {
                    return InstOrder.lookup(A) < InstOrder.lookup(B);
                  });
        SuperDagDesc Desc;
        Desc.ResultType = Root->getType();
        SmallVector<Value *, MaxSuperDagInputs> ExtInputs;
        DenseMap<const Value *, int32_t> InternalIdx;
        DenseMap<const Value *, int32_t> ExtIdx;
        for (size_t I = 0; I != Cluster.size(); ++I) {
          Instruction *Inst = Cluster[I];
          DagOp Op;
          Op.Inst = Inst;
          for (unsigned O = 0; O != Inst->getNumOperands(); ++O) {
            if (fixedOperand(*Inst, O))
              continue;
            Value *V = Inst->getOperand(O);
            auto IntIt = InternalIdx.find(V);
            if (IntIt != InternalIdx.end()) {
              Op.OperandRef.push_back(-(1 + IntIt->second));
            } else {
              auto ExtIt = ExtIdx.find(V);
              int32_t Slot = 0;
              if (ExtIt != ExtIdx.end()) {
                Slot = ExtIt->second;
              } else {
                Slot = static_cast<int32_t>(ExtInputs.size());
                ExtIdx.insert({V, Slot});
                ExtInputs.push_back(V);
                Desc.InputTypes.push_back(V->getType());
              }
              Op.OperandRef.push_back(Slot);
            }
          }
          Desc.Ops.push_back(std::move(Op));
          InternalIdx.insert({Inst, static_cast<int32_t>(I)});
        }
        if (ExtInputs.size() > MaxSuperDagInputs)
          continue;
        SmallVector<size_t, 8> DivCandidates;
        for (size_t I = 0; I != Desc.Ops.size(); ++I) {
          Instruction *Inst = Desc.Ops[I].Inst;
          if (EnableHandlerDiversify &&
              isDiversifiableBinary(*Inst, Defined, /*AllowFreeze=*/true))
            DivCandidates.push_back(I);
          if (EnableHandlerNonlinear &&
              isCubicEqICmp(*Inst, Defined, /*AllowFreeze=*/true))
            Desc.Ops[I].CubicICmp = true;
        }
        SmallVector<size_t, 2> ChosenDiv;
        if (!DivCandidates.empty()) {
          ChosenDiv.push_back(DivCandidates.front());
          if (DivCandidates.size() > 1)
            ChosenDiv.push_back(DivCandidates.back());
        }
        for (size_t Idx : ChosenDiv)
          Desc.Ops[Idx].Diversify = true;

        auto FindMatchingHandler = [&]() -> unsigned {
          for (unsigned H = 0; H != Handlers.size(); ++H) {
            if (Handlers[H].K == Kind::SuperDag &&
                sameSuperDag(Handlers[H].Dag, Desc))
              return H;
          }
          return static_cast<unsigned>(Handlers.size());
        };
        unsigned H = FindMatchingHandler();
        if (H == Handlers.size()) {
          if (SuperDagHandlerCount >= MaxSuperDagHandlers)
            continue;
          unsigned OpsNeeded = static_cast<unsigned>(ChosenDiv.size());
          if (OpsNeeded > 0 && DiversifiedOps + OpsNeeded > maxDiversifiedOps()) {
            unsigned Allow = DiversifiedOps < maxDiversifiedOps()
                                 ? (maxDiversifiedOps() - DiversifiedOps)
                                 : 0;
            for (size_t K = Allow; K < ChosenDiv.size(); ++K)
              Desc.Ops[ChosenDiv[K]].Diversify = false;
            OpsNeeded = Allow < OpsNeeded ? Allow : OpsNeeded;
            H = FindMatchingHandler();
          }
          if (H == Handlers.size()) {
            Handler NewH{};
            NewH.K = Kind::SuperDag;
            NewH.Source = Root;
            NewH.Ty = Root->getType();
            NewH.DiversifyFirst = OpsNeeded > 0;
            NewH.Dag = std::move(Desc);
            Handlers.push_back(std::move(NewH));
            ++SuperDagHandlerCount;
            ++SuperinstructionHandlers;
            if (OpsNeeded > 0) {
              DiversifiedOps += OpsNeeded;
              ++DiversifiedHandlers;
            }
          }
        }
        for (size_t I = 0; I + 1 < Cluster.size(); ++I)
          DagSkipped.insert(Cluster[I]);
        DagRoots.insert({Root, {H, std::move(ExtInputs)}});
        ++SuperDagCount;
        ++Superinstructions;
        FusedInstructionsSaved += (Cluster.size() - 1);
      }
    }
  }

  void selectSuperinstructions() {
    for (BasicBlock &BB : F) {
      for (Instruction &I : BB) {
        if (Superinstructions - SuperDagCount == MaxSuperinstructions)
          return;
        if (FusionSeconds.contains(&I) || DagSkipped.contains(&I) ||
            DagRoots.count(&I) || !I.hasOneUse())
          continue;
        Instruction *Second = I.getNextNode();
        if (!Second || DagSkipped.contains(Second) || DagRoots.count(Second))
          continue;
        Kind K;
        unsigned Forward = 0;
        if (superBinary(I) && superBinary(*Second) &&
            I.getType() == Second->getType()) {
          if (Second->getOperand(0) == &I)
            Forward = 0;
          else if (Second->getOperand(1) == &I)
            Forward = 1;
          else
            continue;
          K = Kind::SuperBinary;
        } else if (auto *Cmp = dyn_cast<ICmpInst>(&I)) {
          if (!Cmp->getOperand(0)->getType()->isIntegerTy() ||
              !safeType(Cmp->getOperand(0)->getType()))
            continue;
          if (auto *Branch = dyn_cast<CondBrInst>(Second)) {
            if (Branch->getCondition() != Cmp || !superBranchMetadata(*Branch))
              continue;
            K = Kind::SuperBranch;
          } else if (auto *Sel = dyn_cast<SelectInst>(Second)) {
            if (Sel->getCondition() != Cmp || !safeType(Sel->getType()) ||
                Sel->getTrueValue()->getType() != Sel->getType() ||
                Sel->getFalseValue()->getType() != Sel->getType())
              continue;
            K = Kind::SuperSelect;
          } else {
            continue;
          }
        } else {
          continue;
        }
        bool DivFirst = false;
        bool DivSecond = false;
        bool CubicCmp = false;
        if (EnableHandlerDiversify && K == Kind::SuperBinary) {
          DivFirst = isDiversifiableBinary(I, Defined, EnableOpaqueDispatch);
          DivSecond =
              isDiversifiableBinary(*Second, Defined, EnableOpaqueDispatch);
        } else if (EnableHandlerNonlinear &&
                   (K == Kind::SuperBranch || K == Kind::SuperSelect)) {
          CubicCmp = isCubicEqICmp(I, Defined, EnableOpaqueDispatch);
        }
        unsigned H = 0;
        for (; H != Handlers.size(); ++H) {
          const Handler &Old = Handlers[H];
          if (Old.K == K && Old.Forward == Forward &&
              Old.DiversifyFirst == DivFirst &&
              Old.DiversifySecond == DivSecond &&
              Old.CubicICmp == CubicCmp &&
              sameOperation(*Old.Source, I) &&
              sameOperation(*Old.Second, *Second))
            break;
        }
        if (H == Handlers.size()) {
          if (SuperinstructionHandlers == MaxSuperinstructionHandlers)
            continue;
          unsigned OpsNeeded = unsigned(DivFirst) + unsigned(DivSecond);
          if (OpsNeeded > 0 && DiversifiedOps + OpsNeeded > maxDiversifiedOps()) {
            if (DivFirst && DivSecond &&
                DiversifiedOps + 1 <= maxDiversifiedOps()) {
              DivSecond = false;
              OpsNeeded = 1;
            } else {
              DivFirst = false;
              DivSecond = false;
              OpsNeeded = 0;
            }
            for (unsigned E = 0; E != Handlers.size(); ++E) {
              const Handler &Old = Handlers[E];
              if (Old.K == K && Old.Forward == Forward &&
                  Old.DiversifyFirst == DivFirst &&
                  Old.DiversifySecond == DivSecond &&
                  Old.CubicICmp == CubicCmp &&
                  sameOperation(*Old.Source, I) &&
                  sameOperation(*Old.Second, *Second)) {
                H = E;
                break;
              }
            }
          }
          if (H == Handlers.size()) {
            Handler NewH{};
            NewH.K = K;
            NewH.Source = &I;
            NewH.Second = Second;
            NewH.Forward = Forward;
            NewH.DiversifyFirst = DivFirst;
            NewH.DiversifySecond = DivSecond;
            NewH.CubicICmp = CubicCmp;
            Handlers.push_back(std::move(NewH));
            ++SuperinstructionHandlers;
            if (OpsNeeded > 0) {
              DiversifiedOps += OpsNeeded;
              ++DiversifiedHandlers;
            }
          }
        }
        FusionStarts.insert({&I, H});
        FusionSeconds.insert(Second);
        ++Superinstructions;
        ++FusedInstructionsSaved;
      }
    }
  }
  Reason prepare() {
    const DataLayout &DL = F.getDataLayout();
    SmallPtrSet<const Metadata *, 32> MetadataSeen;
    for (Argument &A : F.args()) {
      if (!safeType(A.getType()))
        return UnsupportedType;
      reg(&A);
      if (Failure != Success)
        return Failure;
    }
    if (!F.getReturnType()->isVoidTy() && !safeType(F.getReturnType()))
      return UnsupportedType;

    // Allocate all definitions first, so backedges and forward references have
    // slots without depending on hash-table iteration or traversal order.
    for (BasicBlock &BB : F) {
      if (BB.hasAddressTaken() || BB.isEHPad())
        return UnsafeFunction;
      if (!BB.getTerminator() ||
          !isa<UncondBrInst, CondBrInst, SwitchInst, ReturnInst, UnreachableInst>(
              BB.getTerminator()))
        return UnsupportedInstruction;
      for (Instruction &I : BB) {
        if (!I.getType()->isVoidTy()) {
          if (!safeType(I.getType()))
            return UnsupportedType;
          if (!FusionStarts.count(&I) && !DagSkipped.contains(&I))
            reg(&I);
          if (Failure != Success)
            return Failure;
        }
        MetadataList MD;
        I.getAllMetadataOtherThanDebugLoc(MD);
        for (const auto &M : MD)
          if (!safeMetadata(M.second, DL, MetadataSeen))
            return UnsupportedInstruction;
        if (auto *A = dyn_cast<AllocaInst>(&I)) {
          if (!A->isStaticAlloca() || A->getParent() != &F.getEntryBlock() ||
              A->getAddressSpace() != 0 || A->isUsedWithInAlloca() ||
              A->isSwiftError() || !A->getAllocatedType()->isSized() ||
              DL.getTypeAllocSize(A->getAllocatedType()).isScalable())
            return UnsupportedInstruction;
          Allocas.push_back(A);
        } else if (auto *P = dyn_cast<PHINode>(&I)) {
          Scratch.insert({P, allocate(P->getType())});
        } else if (auto *S = dyn_cast<SwitchInst>(&I)) {
          if (!safeType(S->getCondition()->getType()))
            return UnsupportedType;
          if (S->getNumCases() > MaxSwitchCases)
            return SwitchCaseBudget;
          for (auto Case : S->cases())
            if (Case.getCaseValue()->getType() != S->getCondition()->getType())
              return UnsupportedType;
          ++Switches;
          SwitchCases += S->getNumCases();
        } else if (auto *C = dyn_cast<CallInst>(&I)) {
          if (unsafeCall(*C, EnableOpaqueDispatch))
            return UnsupportedInstruction;
          switch (scalarIntegerIntrinsic(*C)) {
          case Intrinsic::bswap:
            ++BswapCalls;
            break;
          case Intrinsic::bitreverse:
            ++BitreverseCalls;
            break;
          case Intrinsic::ctpop:
            ++CtpopCalls;
            break;
          case Intrinsic::fshl:
          case Intrinsic::fshr:
            ++FunnelShiftCalls;
            break;
          case Intrinsic::smin:
          case Intrinsic::smax:
          case Intrinsic::umin:
          case Intrinsic::umax:
            ++MinMaxCalls;
            break;
          case Intrinsic::abs:
            ++AbsCalls;
            break;
          case Intrinsic::ctlz:
          case Intrinsic::cttz:
            ++BitScanCalls;
            break;
          case Intrinsic::sadd_sat:
          case Intrinsic::ssub_sat:
          case Intrinsic::uadd_sat:
          case Intrinsic::usub_sat:
            ++SatArithCalls;
            break;
          default:
            break;
          }
        } else if (!(integerOpcode(I.getOpcode()) || scalarCast(I.getOpcode()) ||
                     isa<ICmpInst, SelectInst, GetElementPtrInst, LoadInst,
                         StoreInst, AtomicRMWInst, FenceInst, UncondBrInst,
                         CondBrInst, ReturnInst, UnreachableInst>(I))) {
          return UnsupportedInstruction;
        }
        if (Failure != Success)
          return Failure;
        if (scalarCast(I.getOpcode()) &&
            !integralCast(I.getOpcode(), I.getOperand(0)->getType(), I.getType(), DL))
          return UnsupportedType;
        if (!isa<PHINode, SwitchInst>(I) && I.getNumOperands() > MaxOperands)
          return UnsupportedInstruction;
        for (const Use &U : I.operands()) {
          Value *V = U.get();
          if (isa<BasicBlock>(V) || fixedIntrinsicOperand(I, U.getOperandNo()))
            continue;
          if (!safeType(V->getType()))
            return UnsupportedType;
          if (auto *C = dyn_cast<Constant>(V)) {
            SmallPtrSet<const Constant *, 16> Seen;
            if (!safeConstant(C, DL, Seen))
              return UnsupportedInstruction;
          } else if (!isa<Argument, Instruction>(V)) {
            return UnsupportedInstruction;
          }
        }
      }
    }

    for (BasicBlock &BB : F) {
      BlockPC[&BB] = Records.size();
      for (Instruction &I : BB) {
        if (isa<PHINode, AllocaInst>(I) || FusionSeconds.contains(&I) ||
            DagSkipped.contains(&I))
          continue;
        auto *S = dyn_cast<SwitchInst>(&I);
        unsigned Needed = S && S->getNumCases() ? S->getNumCases() : 1;
        if (Needed > MaxRecords - Records.size())
          return BytecodeBudget;
        auto DagIt = DagRoots.find(&I);
        auto Fusion = FusionStarts.find(&I);
        if (DagIt != DagRoots.end()) {
          unsigned HIdx = DagIt->second.first;
          const auto &ExtInputs = DagIt->second.second;
          unsigned R = append(HIdx);
          if (Handlers[HIdx].DiversifyFirst)
            ++DiversifiedSites;
          Records[R].Words[1] = reg(&I).Index;
          for (size_t K = 0; K != ExtInputs.size(); ++K)
            Records[R].Words[2 + K] = reg(ExtInputs[K]).Index;
        } else if (Fusion != FusionStarts.end()) {
          unsigned R = append(Fusion->second);
          const Handler &H = Handlers[Fusion->second];
          if (H.DiversifyFirst || H.DiversifySecond)
            ++DiversifiedSites;
          Instruction *Second = I.getNextNode();
          Records[R].Words[2] = reg(I.getOperand(0)).Index;
          Records[R].Words[3] = reg(I.getOperand(1)).Index;
          if (H.K == Kind::SuperBinary) {
            Records[R].Words[1] = reg(Second).Index;
            Records[R].Words[4] = reg(Second->getOperand(1 - H.Forward)).Index;
          } else if (H.K == Kind::SuperSelect) {
            auto *Sel = cast<SelectInst>(Second);
            Records[R].Words[1] = reg(Sel).Index;
            Records[R].Words[4] = reg(Sel->getTrueValue()).Index;
            Records[R].Words[5] = reg(Sel->getFalseValue()).Index;
          } else {
            auto *Branch = cast<CondBrInst>(Second);
            Edges.push_back({&BB, Branch->getSuccessor(0), R, 4});
            Edges.push_back({&BB, Branch->getSuccessor(1), R, 5});
          }
        } else if (auto *B = dyn_cast<UncondBrInst>(&I)) {
          unsigned R = append(handler(Kind::Jump));
          Edges.push_back({&BB, B->getSuccessor(), R, 2});
        } else if (auto *B = dyn_cast<CondBrInst>(&I)) {
          unsigned R = append(handler(Kind::Branch));
          Records[R].Words[2] = reg(B->getCondition()).Index;
          Edges.push_back({&BB, B->getSuccessor(0), R, 3});
          Edges.push_back({&BB, B->getSuccessor(1), R, 4});
        } else if (S) {
          if (!S->getNumCases()) {
            unsigned R = append(handler(Kind::Jump));
            Edges.push_back({&BB, S->getDefaultDest(), R, 2});
          } else {
            Type *Ty = S->getCondition()->getType();
            Register Selector = reg(S->getCondition());
            unsigned H = handler(Kind::SwitchCase, nullptr, Ty);
            for (auto Case : S->cases()) {
              unsigned R = append(H);
              uint64_t Bits = Case.getCaseValue()->getValue().getZExtValue();
              Records[R].Words[2] = Selector.Index;
              Records[R].Words[3] = static_cast<uint32_t>(Bits);
              Records[R].Words[4] = static_cast<uint32_t>(Bits >> 32);
              Edges.push_back({&BB, Case.getCaseSuccessor(), R, 5});
              Records[R].Words[6] = R + 1;
            }
            Edges.push_back({&BB, S->getDefaultDest(),
                             static_cast<unsigned>(Records.size() - 1), 6});
          }
        } else if (auto *Ret = dyn_cast<ReturnInst>(&I)) {
          unsigned R = append(handler(Kind::Return, nullptr, F.getReturnType()));
          if (Value *V = Ret->getReturnValue())
            Records[R].Words[2] = reg(V).Index;
        } else if (isa<UnreachableInst>(I)) {
          append(handler(Kind::Unreachable));
        } else {
          unsigned HIdx =
              (EnableHandlerDiversify &&
               isDiversifiableBinary(I, Defined, EnableOpaqueDispatch))
                  ? diversifiedOperationHandler(I)
                  : handler(Kind::Operation, &I, nullptr,
                            EnableHandlerNonlinear &&
                                isCubicEqICmp(I, Defined,
                                              EnableOpaqueDispatch));
          unsigned R = append(HIdx);
          if (Handlers[HIdx].DiversifyFirst)
            ++DiversifiedSites;
          if (!I.getType()->isVoidTy())
            Records[R].Words[1] = reg(&I).Index;
          for (unsigned O = 0; O != I.getNumOperands(); ++O)
            if (!fixedIntrinsicOperand(I, O))
              Records[R].Words[2 + O] = reg(I.getOperand(O)).Index;
        }
        if (Failure != Success)
          return Failure;
      }
    }

    for (const Edge &E : Edges) {
      if (E.To->phis().empty()) {
        Records[E.RecordIndex].Words[E.Word] = BlockPC.lookup(E.To);
        continue;
      }
      unsigned Needed = 1;
      for (PHINode &P : E.To->phis()) {
        (void)P;
        Needed += 2;
      }
      if (Needed > MaxRecords - Records.size())
        return BytecodeBudget;
      Records[E.RecordIndex].Words[E.Word] = Records.size();
      // Each edge first snapshots every incoming value. Only then may a PHI
      // destination be overwritten: loops can swap or rotate their registers.
      for (PHINode &P : E.To->phis())
        copy(P.getType(), reg(P.getIncomingValueForBlock(E.From)), Scratch.lookup(&P));
      for (PHINode &P : E.To->phis())
        copy(P.getType(), Scratch.lookup(&P), reg(&P));
      unsigned R = append(handler(Kind::Jump));
      Records[R].Words[2] = BlockPC.lookup(E.To);
      if (Failure != Success)
        return Failure;
    }
    return Success;
  }

  // Validate every compiler-generated index before constructing any IR. A
  // register's pool is implied by its handler's exact operand/result type.
  bool validate() const {
    auto ValidReg = [&](Type *T, uint32_t R) {
      for (const Pool &P : Pools)
        if (P.Ty == T)
          return R < P.Count;
      return false;
    };
    for (unsigned N = 0; N != Records.size(); ++N) {
      const Record &R = Records[N];
      if (R.HandlerIndex >= Handlers.size())
        return false;
      const Handler &H = Handlers[R.HandlerIndex];
      switch (H.K) {
      case Kind::SuperDag:
        if (!ValidReg(H.Dag.ResultType, R.Words[1]) || N + 1 == Records.size())
          return false;
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          if (!ValidReg(H.Dag.InputTypes[K], R.Words[2 + K]))
            return false;
        break;
      case Kind::SuperBinary:
      case Kind::SuperBranch:
      case Kind::SuperSelect:
        if (!ValidReg(H.Source->getOperand(0)->getType(), R.Words[2]) ||
            !ValidReg(H.Source->getOperand(1)->getType(), R.Words[3]))
          return false;
        if (H.K == Kind::SuperBinary) {
          if (!ValidReg(H.Second->getType(), R.Words[1]) ||
              !ValidReg(H.Second->getOperand(1 - H.Forward)->getType(),
                        R.Words[4]) ||
              N + 1 == Records.size())
            return false;
        } else if (H.K == Kind::SuperSelect) {
          if (!ValidReg(H.Second->getType(), R.Words[1]) ||
              !ValidReg(H.Second->getType(), R.Words[4]) ||
              !ValidReg(H.Second->getType(), R.Words[5]) ||
              N + 1 == Records.size())
            return false;
        } else if (R.Words[4] >= Records.size() ||
                   R.Words[5] >= Records.size()) {
          return false;
        }
        break;
      case Kind::Operation:
        if (!H.Source->getType()->isVoidTy() &&
            !ValidReg(H.Source->getType(), R.Words[1]))
          return false;
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedIntrinsicOperand(*H.Source, O) &&
              !ValidReg(H.Source->getOperand(O)->getType(), R.Words[2 + O]))
            return false;
        if (N + 1 == Records.size())
          return false;
        break;
      case Kind::Copy:
        if (!ValidReg(H.Ty, R.Words[1]) || !ValidReg(H.Ty, R.Words[2]) ||
            N + 1 == Records.size())
          return false;
        break;
      case Kind::Jump:
        if (R.Words[2] >= Records.size())
          return false;
        break;
      case Kind::Branch:
        if (!ValidReg(Type::getInt1Ty(F.getContext()), R.Words[2]) ||
            R.Words[3] >= Records.size() || R.Words[4] >= Records.size())
          return false;
        break;
      case Kind::SwitchCase: {
        auto *Ty = dyn_cast<IntegerType>(H.Ty);
        uint64_t Bits = uint64_t{R.Words[3]} | (uint64_t{R.Words[4]} << 32);
        if (!Ty || Ty->getBitWidth() > 64 ||
            !ValidReg(Ty, R.Words[2]) || R.Words[5] >= Records.size() ||
            R.Words[6] >= Records.size() ||
            (Ty->getBitWidth() < 64 && (Bits >> Ty->getBitWidth()) != 0))
          return false;
        break;
      }
      case Kind::Return:
        if (!H.Ty->isVoidTy() && !ValidReg(H.Ty, R.Words[2]))
          return false;
        break;
      case Kind::Unreachable:
        break;
      }
    }
    return !Records.empty() && Records.size() <= MaxRecords &&
           Slots <= MaxRegisters && DiversifiedOps <= maxDiversifiedOps();
  }
};

// SplitMix64 specifies the mapping independently of stdlib RNG implementations.
uint64_t nextRandom(uint64_t &State) {
  uint64_t Z = (State += UINT64_C(0x9e3779b97f4a7c15));
  Z = (Z ^ (Z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  Z = (Z ^ (Z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return Z ^ (Z >> 31);
}

// Seeded 2-variable linear MBA synthesis matching advanced_mba.rs: choose
// three free Boolean basis masks with nonzero small coefficients and solve the
// four minterm residuals so every bit row matches the source operation mod 2^W.
uint64_t coeffModWidth(int64_t C, unsigned Width) {
  uint64_t Raw = static_cast<uint64_t>(C);
  return Width < 64 ? (Raw & ((UINT64_C(1) << Width) - 1)) : Raw;
}

void synthesizeLinearMba(unsigned Opcode, unsigned Width, uint64_t &DivSeed,
                         const std::array<int64_t, 16> *Avoid,
                         std::array<int64_t, 16> &OutCoeffs) {
  static constexpr std::array<uint8_t, 10> BaseFree = {3,  5,  6,  7,  9,
                                                       10, 11, 12, 13, 14};
  static constexpr std::array<int64_t, 14> Palette = {
      -7, -6, -5, -4, -3, -2, -1, 1, 2, 3, 4, 5, 6, 7};
  std::array<int64_t, 4> BaseResidual{};
  switch (Opcode) {
  case Instruction::Add:
    BaseResidual = {0, 1, 1, 2};
    break;
  case Instruction::Sub:
    BaseResidual = {0, -1, 1, 0};
    break;
  case Instruction::Xor:
    BaseResidual = {0, 1, 1, 0};
    break;
  case Instruction::And:
    BaseResidual = {0, 0, 0, 1};
    break;
  case Instruction::Or:
    BaseResidual = {0, 1, 1, 1};
    break;
  default:
    llvm_unreachable("diversified binary handler restricted to add/sub/xor/and/or");
  }

  std::array<int64_t, 16> Best{};
  for (unsigned Attempt = 0; Attempt != 16; ++Attempt) {
    std::array<uint8_t, 10> Masks = BaseFree;
    for (unsigned I = Masks.size() - 1; I > 0; --I) {
      unsigned J = static_cast<unsigned>(nextRandom(DivSeed) % (I + 1));
      std::swap(Masks[I], Masks[J]);
    }
    std::array<int64_t, 4> Residual = BaseResidual;
    std::array<int64_t, 16> Coeffs{};
    for (unsigned K = 0; K != 3; ++K) {
      uint8_t Mask = Masks[K];
      int64_t C = Palette[nextRandom(DivSeed) % Palette.size()];
      Coeffs[Mask] = C;
      for (unsigned Row = 0; Row != 4; ++Row)
        Residual[Row] -= C * static_cast<int64_t>((Mask >> Row) & 1);
    }
    for (unsigned Row = 0; Row != 4; ++Row)
      Coeffs[1u << Row] = Residual[Row];

    unsigned Active = 0;
    bool Differs = (Avoid == nullptr);
    for (unsigned M = 0; M != 16; ++M) {
      uint64_t Norm = coeffModWidth(Coeffs[M], Width);
      if (Norm != 0)
        ++Active;
      if (Avoid && Norm != coeffModWidth((*Avoid)[M], Width))
        Differs = true;
    }
    Best = Coeffs;
    if (Active >= 2 && Differs)
      break;
  }
  OutCoeffs = Best;
}

Value *emitBooleanMask(unsigned Mask, IRBuilder<> &B,
                       std::array<Value *, 16> &Cache) {
  if (Cache[Mask])
    return Cache[Mask];
  unsigned Left = 0;
  unsigned Right = 0;
  unsigned Op = 0;
  switch (Mask) {
  case 1:  Left = 14; Op = Instruction::Xor; break;
  case 2:  Left = 3;  Right = 10; Op = Instruction::And; break;
  case 3:  Left = 12; Op = Instruction::Xor; break;
  case 4:  Left = 12; Right = 5;  Op = Instruction::And; break;
  case 5:  Left = 10; Op = Instruction::Xor; break;
  case 6:  Left = 12; Right = 10; Op = Instruction::Xor; break;
  case 7:  Left = 8;  Op = Instruction::Xor; break;
  case 8:  Left = 12; Right = 10; Op = Instruction::And; break;
  case 9:  Left = 6;  Op = Instruction::Xor; break;
  case 11: Left = 3;  Right = 10; Op = Instruction::Or;  break;
  case 13: Left = 12; Right = 5;  Op = Instruction::Or;  break;
  case 14: Left = 12; Right = 10; Op = Instruction::Or;  break;
  default:
    llvm_unreachable("leaf Boolean values must be pre-cached");
  }
  Value *LHS = emitBooleanMask(Left, B, Cache);
  Value *Res = nullptr;
  if (Right != 0) {
    Value *RHS = emitBooleanMask(Right, B, Cache);
    if (Op == Instruction::And)
      Res = B.CreateAnd(LHS, RHS);
    else if (Op == Instruction::Or)
      Res = B.CreateOr(LHS, RHS);
    else
      Res = B.CreateXor(LHS, RHS);
  } else {
    Res = B.CreateNot(LHS);
  }
  Cache[Mask] = Res;
  return Res;
}

struct NonlinearPolyPair {
  uint64_t A0, A1, A2, TwoA2;
  uint64_t Q0, Q1, Q2, Q3;
};

static uint64_t widthMask64(unsigned Width) {
  return Width >= 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
}

static uint64_t invMod2W(uint64_t A, uint64_t Mask) {
  uint64_t X = 1;
  for (unsigned I = 0; I != 6; ++I)
    X = (X * ((2 - ((A * X) & Mask)) & Mask)) & Mask;
  return X;
}

static NonlinearPolyPair makeNonlinearPolyPair(unsigned Width,
                                               uint64_t &DivSeed) {
  const uint64_t Mask = widthMask64(Width);
  const unsigned Shift = (Width + 2) / 3;
  const uint64_t A0 = nextRandom(DivSeed) & Mask;
  const uint64_t A1 = (nextRandom(DivSeed) | 1) & Mask;
  const uint64_t C = (nextRandom(DivSeed) | 1) & Mask;
  const uint64_t A2 = (C << Shift) & Mask;
  const uint64_t TwoA2 = (A2 + A2) & Mask;

  const uint64_t B1 = invMod2W(A1, Mask);
  const uint64_t D = (B1 * A2) & Mask;
  const uint64_t D2 = (D * D) & Mask;
  const uint64_t B1_2 = (B1 * B1) & Mask;
  const uint64_t B1_3 = (B1_2 * B1) & Mask;
  const uint64_t A0_2 = (A0 * A0) & Mask;
  const uint64_t A0_3 = (A0_2 * A0) & Mask;

  const uint64_t DB1_2 = (D * B1_2) & Mask;
  const uint64_t D2B1_3 = (D2 * B1_3) & Mask;

  const uint64_t Q3 = (2 * D2B1_3) & Mask;
  const uint64_t Q2 = ((0 - DB1_2) - (6 * ((D2B1_3 * A0) & Mask))) & Mask;
  const uint64_t Q1 =
      ((B1 + (2 * ((DB1_2 * A0) & Mask))) + (6 * ((D2B1_3 * A0_2) & Mask))) &
      Mask;
  const uint64_t Q0 =
      (((0 - ((B1 * A0) & Mask)) - ((DB1_2 * A0_2) & Mask)) -
       (2 * ((D2B1_3 * A0_3) & Mask))) &
      Mask;
  return {A0, A1, A2, TwoA2, Q0, Q1, Q2, Q3};
}

Value *emitDiversifiedBinary(IRBuilder<> &B, unsigned Opcode, Value *LHS,
                             Value *RHS, uint64_t &DivSeed,
                             const std::array<int64_t, 16> *Avoid,
                             std::array<int64_t, 16> *OutCoeffs,
                             bool Nonlinear, uint64_t *NonlinearCount,
                             bool FreezeOperands = false) {
  if (FreezeOperands) {
    LHS = B.CreateFreeze(LHS, "vm.op.lhs.frz");
    RHS = B.CreateFreeze(RHS, "vm.op.rhs.frz");
  }
  auto *Ty = cast<IntegerType>(LHS->getType());
  unsigned Width = Ty->getBitWidth();
  std::array<int64_t, 16> Coeffs{};
  synthesizeLinearMba(Opcode, Width, DivSeed, Avoid, Coeffs);
  if (OutCoeffs)
    *OutCoeffs = Coeffs;
  std::array<uint8_t, 7> ActiveMasks{};
  unsigned Terms = 0;
  for (unsigned M = 0; M != 16; ++M) {
    if (coeffModWidth(Coeffs[M], Width) != 0)
      ActiveMasks[Terms++] = static_cast<uint8_t>(M);
  }
  for (unsigned I = Terms; I > 1; --I) {
    unsigned J = static_cast<unsigned>(nextRandom(DivSeed) % I);
    std::swap(ActiveMasks[I - 1], ActiveMasks[J]);
  }
  std::array<Value *, 16> Cache{};
  Cache[12] = LHS;
  Cache[10] = RHS;
  if (Nonlinear && Width >= 8 && Width <= 64 && Terms >= 2) {
    unsigned Split = Terms / 2;
    Value *U = nullptr;
    Value *V = nullptr;
    for (unsigned I = 0; I != Terms; ++I) {
      uint8_t Mask = ActiveMasks[I];
      Value *BoolVal = emitBooleanMask(Mask, B, Cache);
      uint64_t Norm = coeffModWidth(Coeffs[Mask], Width);
      Value *Term =
          (Norm == 1)
              ? BoolVal
              : B.CreateMul(BoolVal, ConstantInt::getSigned(Ty, Coeffs[Mask]));
      if (I < Split)
        U = U ? B.CreateAdd(U, Term) : Term;
      else
        V = V ? B.CreateAdd(V, Term) : Term;
    }
    NonlinearPolyPair Poly = makeNonlinearPolyPair(Width, DivSeed);
    Value *CA0 = ConstantInt::get(Ty, Poly.A0);
    Value *CA1 = ConstantInt::get(Ty, Poly.A1);
    Value *CA2 = ConstantInt::get(Ty, Poly.A2);
    Value *CTwoA2 = ConstantInt::get(Ty, Poly.TwoA2);
    Value *PU = B.CreateAdd(
        B.CreateMul(B.CreateAdd(B.CreateMul(CA2, U), CA1), U), CA0);
    Value *Cross =
        B.CreateMul(B.CreateAdd(B.CreateAdd(B.CreateMul(CA2, V),
                                            B.CreateMul(CTwoA2, U)),
                                CA1),
                    V);
    Value *Z = B.CreateAdd(PU, Cross);
    Value *Res = B.CreateAdd(
        B.CreateMul(
            B.CreateAdd(
                B.CreateMul(
                    B.CreateAdd(B.CreateMul(ConstantInt::get(Ty, Poly.Q3), Z),
                                ConstantInt::get(Ty, Poly.Q2)),
                    Z),
                ConstantInt::get(Ty, Poly.Q1)),
            Z),
        ConstantInt::get(Ty, Poly.Q0));
    if (NonlinearCount)
      ++(*NonlinearCount);
    return Res;
  }
  Value *Sum = nullptr;
  for (unsigned I = 0; I != Terms; ++I) {
    uint8_t Mask = ActiveMasks[I];
    Value *BoolVal = emitBooleanMask(Mask, B, Cache);
    uint64_t Norm = coeffModWidth(Coeffs[Mask], Width);
    Value *Term =
        (Norm == 1)
            ? BoolVal
            : B.CreateMul(BoolVal, ConstantInt::getSigned(Ty, Coeffs[Mask]));
    Sum = Sum ? B.CreateAdd(Sum, Term) : Term;
  }
  return Sum;
}

struct Candidate {
  Function *Body = nullptr;
  GlobalVariable *Code = nullptr;
  GlobalVariable *NextTable = nullptr;
  GlobalVariable *HandlerTable = nullptr;
  SmallVector<GlobalVariable *, 24> ExtraGlobals;
  SmallVector<BasicBlock *, 64> HandlerSlots;
  ~Candidate() {
    if (HandlerTable)
      HandlerTable->eraseFromParent();
    if (Body) {
      Body->removeDeadConstantUsers();
      Body->eraseFromParent();
    }
    if (Code)
      Code->eraseFromParent();
    if (NextTable)
      NextTable->eraseFromParent();
    for (GlobalVariable *GV : ExtraGlobals)
      if (GV)
        GV->eraseFromParent();
  }
};

static Value *emitCubicPerm(IRBuilder<> &B, Value *X, uint64_t A0, uint64_t A1,
                            uint64_t A2, uint64_t A3) {
  auto *ITy = cast<IntegerType>(X->getType());
  Value *T0 = B.CreateMul(X, ConstantInt::get(ITy, A3), "vm.c3");
  Value *T1 = B.CreateAdd(T0, ConstantInt::get(ITy, A2), "vm.c2");
  Value *T2 = B.CreateMul(T1, X, "vm.c2x");
  Value *T3 = B.CreateAdd(T2, ConstantInt::get(ITy, A1), "vm.c1");
  Value *T4 = B.CreateMul(T3, X, "vm.c1x");
  return B.CreateAdd(T4, ConstantInt::get(ITy, A0), "vm.c0");
}

// Rivest degree-3 permutation polynomial modulo 2^w (`a1` odd, `a2, a3` even
// nonzero): `P(x) == P(y)` iff `x == y` for all `w` in `8..=64`.
static Value *emitCubicEqICmp(IRBuilder<> &B, ICmpInst::Predicate Pred,
                              Value *LHS, Value *RHS, uint64_t &Seed,
                              bool FreezeOperands = false) {
  if (FreezeOperands) {
    LHS = B.CreateFreeze(LHS, "vm.icmp.lhs.frz");
    RHS = B.CreateFreeze(RHS, "vm.icmp.rhs.frz");
  }
  auto *ITy = cast<IntegerType>(LHS->getType());
  unsigned W = ITy->getBitWidth();
  uint64_t Mask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
  uint64_t A0 = nextRandom(Seed) & Mask;
  uint64_t A1 = (nextRandom(Seed) | 1u) & Mask;
  uint64_t A2 = (nextRandom(Seed) << 1) & Mask;
  if (A2 == 0)
    A2 = 2u & Mask;
  uint64_t A3 = (nextRandom(Seed) << 1) & Mask;
  if (A3 == 0)
    A3 = 2u & Mask;
  Value *PL = emitCubicPerm(B, LHS, A0, A1, A2, A3);
  Value *PR = emitCubicPerm(B, RHS, A0, A1, A2, A3);
  return B.CreateICmp(Pred, PL, PR, "vm.icmp.cubic");
}

static uint64_t modInverse64(uint64_t A) {
  uint64_t Inv = 1;
  for (int I = 0; I != 6; ++I)
    Inv *= UINT64_C(2) - A * Inv;
  return Inv;
}

static bool supportedBarrierTarget(const Module &M) {
  const StringRef Arch = M.getTargetTriple().getArchName();
  return Arch == "x86_64" || Arch == "aarch64" || Arch == "arm64";
}

static Value *emitBlindedInt(IRBuilder<> &B, IntegerType *ITy, uint64_t Bits,
                             uint64_t &KeySeed, const char *OpaqueName,
                             const char *DecodeName) {
  unsigned Width = ITy->getBitWidth();
  uint64_t Mask = Width == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
  Bits &= Mask;
  uint64_t Key = nextRandom(KeySeed) & Mask;
  while (Key == 0 || Key == Bits)
    Key = (Key + 1) & Mask;
  FunctionType *BarrierTy = FunctionType::get(ITy, {ITy}, false);
  InlineAsm *Barrier =
      InlineAsm::get(BarrierTy, "", "=r,0", /*hasSideEffects=*/false);
  CallInst *Opaque = B.CreateCall(
      BarrierTy, Barrier, {ConstantInt::get(ITy, (Bits ^ Key) & Mask)},
      OpaqueName);
  Opaque->setDoesNotAccessMemory();
  Opaque->setDoesNotThrow();
  Opaque->addFnAttr(Attribute::WillReturn);
  return B.CreateXor(Opaque, ConstantInt::get(ITy, Key), DecodeName);
}

void buildCandidate(Plan &P, uint64_t Seed, Candidate &Out) {
  Function &F = P.F;
  Module &M = *F.getParent();
  LLVMContext &C = M.getContext();
  Type *I32 = Type::getInt32Ty(C);
  ArrayType *RecordTy = ArrayType::get(I32, RecordWords);
  ArrayType *CodeTy = ArrayType::get(RecordTy, P.Records.size());
  for (unsigned N = 0; N != P.Handlers.size(); ++N) {
    uint32_t Op;
    bool Unique;
    do {
      Op = static_cast<uint32_t>(nextRandom(Seed));
      Unique = Op != 0;
      for (unsigned H = 0; H != N && Unique; ++H)
        Unique = P.Handlers[H].Opcode != Op;
    } while (!Unique);
    P.Handlers[N].Opcode = Op;
  }

  uint64_t KeySeed = Seed ^ UINT64_C(0x564d4b4559424331);
  uint32_t BaseKey = 0;
  uint32_t PcStride = 0;
  uint32_t FieldStride = 0;
  if (P.EnableKeyedBytecode) {
    BaseKey = static_cast<uint32_t>(nextRandom(KeySeed)) | 1u;
    PcStride = static_cast<uint32_t>(nextRandom(KeySeed)) | 1u;
    FieldStride = static_cast<uint32_t>(nextRandom(KeySeed)) | 1u;
  }

  const uint32_t NumRecords = static_cast<uint32_t>(P.Records.size());
  SmallVector<uint32_t, MaxRecords> LogToPhys(NumRecords);
  SmallVector<uint32_t, MaxRecords> PhysToLog(NumRecords);
  for (uint32_t I = 0; I != NumRecords; ++I) {
    LogToPhys[I] = I;
    PhysToLog[I] = I;
  }

  uint32_t PcMul = 1;
  uint32_t PcMulInv = 1;
  uint32_t PcAdd = 0;
  uint32_t InvocKey = 0;
  uint32_t NextSalt = 0;
  uint32_t OpMul = 1;
  uint32_t OpMulInv = 1;
  uint32_t OpAdd = 0;
  uint32_t OpXor = 0;
  uint64_t OpaqueSeed = Seed ^ UINT64_C(0x564d4f5041514431);
  const bool CanBarrier = supportedBarrierTarget(M);
  const bool UseIndirectDispatch =
      P.EnableOpaqueDispatch && CanBarrier && !P.Handlers.empty();
  const bool UseRegMask = P.EnableOpaqueDispatch && CanBarrier;
  const uint32_t NumHandlers = static_cast<uint32_t>(P.Handlers.size());
  const uint32_t HandlerTableLen = UseIndirectDispatch ? (NumHandlers + 1) : 0;
  SmallVector<uint32_t, 64> HandlerSlot(NumHandlers, 0);
  uint32_t InvalidSlot = 0;
  SmallVector<SmallVector<uint32_t, 64>, 16> RegLogToPhys(P.Pools.size());
  for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
    const uint32_t Count = P.Pools[PoolIdx].Count;
    RegLogToPhys[PoolIdx].resize(Count);
    for (uint32_t I = 0; I != Count; ++I)
      RegLogToPhys[PoolIdx][I] = I;
  }
  uint64_t RegKey64 = 0;
  uint64_t RegMul64 = 1;
  uint64_t RegAdd64 = 0;
  uint64_t RegMixMul64 = 1;
  uint64_t AffA64 = 1;
  uint64_t AffAInv64 = 1;
  uint64_t FeistelMul64 = 1;
  uint64_t RegStepMul64 = 1;
  uint64_t InitStepXor64 = 0;
  auto IsAffType = [&](Type *Ty) -> bool {
    return UseRegMask && Ty->isIntegerTy() &&
           cast<IntegerType>(Ty)->getBitWidth() >= 2;
  };
  auto IsAffBinOp = [&](const Instruction *I) -> bool {
    if (!I || !IsAffType(I->getType()))
      return false;
    unsigned Op = I->getOpcode();
    return Op == Instruction::Add || Op == Instruction::Sub ||
           Op == Instruction::Mul;
  };
  auto IsAffEqCmp = [&](const Instruction *I) -> bool {
    const auto *Cmp = dyn_cast_or_null<ICmpInst>(I);
    if (!Cmp)
      return false;
    ICmpInst::Predicate Pred = Cmp->getPredicate();
    return (Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE) &&
           IsAffType(Cmp->getOperand(0)->getType());
  };
  auto PermuteSlot = [&](Type *Ty, uint32_t LogSlot) -> uint32_t {
    if (!UseRegMask)
      return LogSlot;
    unsigned N = 0;
    while (P.Pools[N].Ty != Ty)
      ++N;
    return RegLogToPhys[N][LogSlot];
  };
  auto EncodePhysPc = [&](uint32_t Phys) -> uint32_t {
    return static_cast<uint32_t>(Phys * PcMul + PcAdd) ^ InvocKey;
  };
  auto EncodeOpcode = [&](uint32_t RawOp) -> uint32_t {
    return static_cast<uint32_t>(RawOp * OpMul + OpAdd) ^ OpXor;
  };

  if (P.EnableOpaqueDispatch) {
    for (uint32_t I = NumRecords; I > 1; --I) {
      uint32_t J = static_cast<uint32_t>(nextRandom(OpaqueSeed) % I);
      std::swap(LogToPhys[I - 1], LogToPhys[J]);
    }
    if (NumRecords > 1 && LogToPhys[0] == 0)
      std::swap(LogToPhys[0], LogToPhys[1]);
    for (uint32_t Log = 0; Log != NumRecords; ++Log)
      PhysToLog[LogToPhys[Log]] = Log;

    PcMul = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    if (PcMul == 1u)
      PcMul = 3u;
    PcMulInv = static_cast<uint32_t>(invMod2W(PcMul, UINT64_C(0xFFFFFFFF)));
    PcAdd = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    InvocKey = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    NextSalt = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    OpMul = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    if (OpMul == 1u)
      OpMul = 3u;
    OpMulInv = static_cast<uint32_t>(invMod2W(OpMul, UINT64_C(0xFFFFFFFF)));
    OpAdd = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    OpXor = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;

    if (UseIndirectDispatch) {
      SmallVector<uint32_t, 64> SlotPerm(HandlerTableLen);
      for (uint32_t I = 0; I != HandlerTableLen; ++I)
        SlotPerm[I] = I;
      for (uint32_t I = HandlerTableLen; I > 1; --I) {
        uint32_t J = static_cast<uint32_t>(nextRandom(OpaqueSeed) % I);
        std::swap(SlotPerm[I - 1], SlotPerm[J]);
      }
      for (uint32_t HIdx = 0; HIdx != NumHandlers; ++HIdx) {
        HandlerSlot[HIdx] = SlotPerm[HIdx];
        P.Handlers[HIdx].Opcode = EncodeOpcode(HandlerSlot[HIdx]);
      }
      InvalidSlot = SlotPerm[NumHandlers];
    }

    if (UseRegMask) {
      for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
        auto &Perm = RegLogToPhys[PoolIdx];
        const uint32_t Count = static_cast<uint32_t>(Perm.size());
        if (Count > 1) {
          for (uint32_t I = Count; I > 1; --I) {
            uint32_t J = static_cast<uint32_t>(nextRandom(OpaqueSeed) % I);
            std::swap(Perm[I - 1], Perm[J]);
          }
          if (Perm[0] == 0)
            std::swap(Perm[0], Perm[1]);
        }
      }
      RegKey64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      RegMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (RegMul64 == 1)
        RegMul64 = 3;
      RegAdd64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      RegMixMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (RegMixMul64 == 1)
        RegMixMul64 = 5;
      AffA64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (AffA64 == 1 || AffA64 == RegMul64)
        AffA64 = (RegMul64 + 2) | UINT64_C(1);
      if (AffA64 == 1)
        AffA64 = 7;
      AffAInv64 = modInverse64(AffA64);
      FeistelMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (FeistelMul64 == 1)
        FeistelMul64 = 0x9e3779b97f4a7c15ULL;
      RegStepMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (RegStepMul64 == 1)
        RegStepMul64 = 13;
      InitStepXor64 = nextRandom(OpaqueSeed) | UINT64_C(1);
    }

    Type *I1Ty = Type::getInt1Ty(C);
    for (uint32_t Log = 0; Log != NumRecords; ++Log) {
      Record &R = P.Records[Log];
      const Handler &H = P.Handlers[R.HandlerIndex];
      switch (H.K) {
      case Kind::SuperDag:
        R.Words[1] = PermuteSlot(H.Dag.ResultType, R.Words[1]);
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          R.Words[2 + K] = PermuteSlot(H.Dag.InputTypes[K], R.Words[2 + K]);
        break;
      case Kind::SuperBinary:
        R.Words[1] = PermuteSlot(H.Second->getType(), R.Words[1]);
        R.Words[2] = PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        R.Words[3] = PermuteSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] =
            PermuteSlot(H.Second->getOperand(1 - H.Forward)->getType(), R.Words[4]);
        break;
      case Kind::SuperSelect:
        R.Words[1] = PermuteSlot(H.Second->getType(), R.Words[1]);
        R.Words[2] = PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        R.Words[3] = PermuteSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] = PermuteSlot(H.Second->getType(), R.Words[4]);
        R.Words[5] = PermuteSlot(H.Second->getType(), R.Words[5]);
        break;
      case Kind::SuperBranch:
        R.Words[2] = PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        R.Words[3] = PermuteSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] = EncodePhysPc(LogToPhys[R.Words[4]]);
        R.Words[5] = EncodePhysPc(LogToPhys[R.Words[5]]);
        break;
      case Kind::Operation:
        if (!H.Source->getType()->isVoidTy())
          R.Words[1] = PermuteSlot(H.Source->getType(), R.Words[1]);
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedIntrinsicOperand(*H.Source, O))
            R.Words[2 + O] =
                PermuteSlot(H.Source->getOperand(O)->getType(), R.Words[2 + O]);
        break;
      case Kind::Copy:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        break;
      case Kind::Jump:
        R.Words[2] = EncodePhysPc(LogToPhys[R.Words[2]]);
        break;
      case Kind::Branch:
        R.Words[2] = PermuteSlot(I1Ty, R.Words[2]);
        R.Words[3] = EncodePhysPc(LogToPhys[R.Words[3]]);
        R.Words[4] = EncodePhysPc(LogToPhys[R.Words[4]]);
        break;
      case Kind::SwitchCase:
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        if (IsAffType(H.Ty)) {
          unsigned W = cast<IntegerType>(H.Ty)->getBitWidth();
          uint64_t Mask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
          uint64_t Imm = static_cast<uint64_t>(R.Words[3]) |
                         (static_cast<uint64_t>(R.Words[4]) << 32);
          uint64_t Scaled = (Imm * AffA64) & Mask;
          R.Words[3] = static_cast<uint32_t>(Scaled);
          R.Words[4] = static_cast<uint32_t>(Scaled >> 32);
        }
        R.Words[5] = EncodePhysPc(LogToPhys[R.Words[5]]);
        R.Words[6] = EncodePhysPc(LogToPhys[R.Words[6]]);
        break;
      case Kind::Return:
        if (!H.Ty->isVoidTy())
          R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        break;
      case Kind::Unreachable:
        break;
      }
    }
  }

  SmallVector<Constant *, MaxRecords> Code;
  SmallVector<Constant *, MaxRecords> NextWords;
  for (uint32_t PhysIdx = 0; PhysIdx != NumRecords; ++PhysIdx) {
    uint32_t LogIdx = PhysToLog[PhysIdx];
    Record &R = P.Records[LogIdx];
    R.Words[0] = P.Handlers[R.HandlerIndex].Opcode;
    SmallVector<Constant *, RecordWords> Words;
    for (uint32_t FieldIdx = 0; FieldIdx != RecordWords; ++FieldIdx) {
      uint32_t W = R.Words[FieldIdx];
      if (P.EnableKeyedBytecode) {
        uint32_t SlotMask =
            static_cast<uint32_t>(PhysIdx * PcStride + FieldIdx * FieldStride) ^
            BaseKey;
        W ^= SlotMask;
      }
      Words.push_back(ConstantInt::get(I32, W));
    }
    Code.push_back(ConstantArray::get(RecordTy, Words));
    if (P.EnableOpaqueDispatch) {
      const Handler &H = P.Handlers[R.HandlerIndex];
      bool HasFallthrough =
          (H.K == Kind::SuperDag || H.K == Kind::SuperBinary ||
           H.K == Kind::SuperSelect || H.K == Kind::Operation ||
           H.K == Kind::Copy);
      uint32_t NextEnc = HasFallthrough
                             ? EncodePhysPc(LogToPhys[LogIdx + 1])
                             : static_cast<uint32_t>(nextRandom(OpaqueSeed));
      uint32_t NextMask =
          static_cast<uint32_t>(PhysIdx * PcStride + NextSalt) ^ BaseKey;
      NextWords.push_back(ConstantInt::get(I32, NextEnc ^ NextMask));
    }
  }
  if (P.EnableKeyedBytecode)
    P.KeyedBytecodeWords =
        static_cast<uint64_t>(P.Records.size()) * RecordWords;
  Out.Code = new GlobalVariable(M, CodeTy, true, GlobalValue::PrivateLinkage,
                                ConstantArray::get(CodeTy, Code),
                                F.getName() + ".lyra.vm.bytecode");
  Out.Code->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
  Out.Code->setAlignment(Align(4));
  ArrayType *NextTy = nullptr;
  if (P.EnableOpaqueDispatch) {
    NextTy = ArrayType::get(I32, NumRecords);
    Out.NextTable = new GlobalVariable(
        M, NextTy, true, GlobalValue::PrivateLinkage,
        ConstantArray::get(NextTy, NextWords), F.getName() + ".lyra.vm.next");
    Out.NextTable->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    Out.NextTable->setAlignment(Align(4));
  }
  ArrayType *HandlerTblTy = nullptr;
  if (UseIndirectDispatch) {
    Type *PtrTy = PointerType::get(C, 0);
    HandlerTblTy = ArrayType::get(PtrTy, HandlerTableLen);
    Out.HandlerTable = new GlobalVariable(
        M, HandlerTblTy, true, GlobalValue::PrivateLinkage, nullptr,
        F.getName() + ".lyra.vm.handlers");
    Out.HandlerTable->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    Out.HandlerTable->setAlignment(M.getDataLayout().getPointerABIAlignment(0));
    Out.HandlerSlots.assign(HandlerTableLen, nullptr);
  }
  Out.Body = Function::Create(F.getFunctionType(), GlobalValue::InternalLinkage,
                              F.getAddressSpace(),
                              F.getName() + ".lyra.vm.candidate", &M);
  Function &T = *Out.Body;
  T.setCallingConv(F.getCallingConv());
  T.setAttributes(F.getAttributes());
  BasicBlock *Entry = BasicBlock::Create(C, "vm.entry", &T);
  BasicBlock *Dispatch = BasicBlock::Create(C, "vm.dispatch", &T);
  BasicBlock *Invalid = BasicBlock::Create(C, "vm.invalid", &T);
  IRBuilder<> B(Entry);
  IntegerType *I64 = B.getInt64Ty();
  SmallVector<AllocaInst *, 16> Storage;
  SmallVector<AllocaInst *, 16> NonceStorage;
  SmallVector<uint32_t, 16> NoncePoolMask;
  for (const Pool &Pool : P.Pools) {
    Storage.push_back(B.CreateAlloca(ArrayType::get(Pool.Ty, Pool.Count),
                                     nullptr, "vm.registers"));
    if (UseRegMask && Pool.Ty->isIntegerTy()) {
      IntegerType *NTy =
          cast<IntegerType>(Pool.Ty)->getBitWidth() > 32
              ? I64
              : cast<IntegerType>(I32);
      uint32_t NSize = 1;
      while (NSize < Pool.Count)
        NSize <<= 1;
      NonceStorage.push_back(B.CreateAlloca(ArrayType::get(NTy, NSize),
                                            nullptr, "vm.nonces"));
      NoncePoolMask.push_back(NSize - 1);
    } else {
      NonceStorage.push_back(nullptr);
      NoncePoolMask.push_back(0);
    }
  }
  AllocaInst *StepCell =
      UseRegMask ? B.CreateAlloca(I64, nullptr, "vm.rm.step") : nullptr;
  auto PoolIndex = [&](Type *Ty) -> unsigned {
    unsigned N = 0;
    while (P.Pools[N].Ty != Ty)
      ++N;
    return N;
  };
  auto Address = [&](Type *Ty, Value *Index) -> Value * {
    unsigned N = PoolIndex(Ty);
    return B.CreateInBoundsGEP(Storage[N]->getAllocatedType(), Storage[N],
                              {B.getInt32(0), Index}, "vm.slot");
  };
  Value *RegSaltVal = nullptr;
  Value *RegSaltShrVal = nullptr;
  Value *RegMulVal = nullptr;
  Value *RegAddVal = nullptr;
  Value *AffAVal = nullptr;
  Value *AffAInvVal = nullptr;
  Value *FeistelMulVal = nullptr;
  Value *RegStepMulVal = nullptr;
  Value *RegSalt32 = nullptr;
  Value *RegSaltShr32 = nullptr;
  Value *RegMul32 = nullptr;
  Value *RegAdd32 = nullptr;
  Value *AffA32 = nullptr;
  Value *AffAInv32 = nullptr;
  Value *FeistelMul32 = nullptr;
  if (UseRegMask) {
    Value *RegKeyVal = emitBlindedInt(B, I64, RegKey64, KeySeed,
                                      "vm.rm.key.opaque", "vm.rm.key");
    RegMulVal = emitBlindedInt(B, I64, RegMul64, KeySeed,
                               "vm.rm.mul.opaque", "vm.rm.mul");
    RegAddVal = emitBlindedInt(B, I64, RegAdd64, KeySeed,
                               "vm.rm.add.opaque", "vm.rm.add");
    AffAVal = emitBlindedInt(B, I64, AffA64, KeySeed,
                             "vm.aff.a.opaque", "vm.aff.a");
    AffAInvVal = emitBlindedInt(B, I64, AffAInv64, KeySeed,
                                "vm.aff.ainv.opaque", "vm.aff.ainv");
    FeistelMulVal = emitBlindedInt(B, I64, FeistelMul64, KeySeed,
                                   "vm.rm.fmul.opaque", "vm.rm.fmul");
    RegStepMulVal = emitBlindedInt(B, I64, RegStepMul64, KeySeed,
                                   "vm.rm.smul.opaque", "vm.rm.smul");
    Value *Salt = RegKeyVal;
    for (Argument &A : F.args()) {
      if (A.getType()->isIntegerTy()) {
        Value *Frz = B.CreateFreeze(T.getArg(A.getArgNo()), "vm.rm.arg.frz");
        Value *Ext = B.CreateZExtOrTrunc(Frz, I64, "vm.rm.arg.ext");
        Value *Mixed = B.CreateXor(Salt, Ext, "vm.rm.salt.xor");
        Value *Prod = B.CreateMul(Mixed, ConstantInt::get(I64, RegMixMul64),
                                  "vm.rm.salt.mul");
        Value *Shr = B.CreateLShr(Prod, ConstantInt::get(I64, 17),
                                  "vm.rm.salt.shr");
        Salt = B.CreateXor(Prod, Shr, "vm.rm.salt");
      }
    }
    RegSaltVal = Salt;
    RegSaltShrVal =
        B.CreateLShr(RegSaltVal, ConstantInt::get(I64, 13), "vm.rm.salt13");
    RegSalt32 = B.CreateTrunc(RegSaltVal, I32, "vm.rm.s32");
    RegSaltShr32 = B.CreateTrunc(RegSaltShrVal, I32, "vm.rm.s13.32");
    RegMul32 = B.CreateTrunc(RegMulVal, I32, "vm.rm.m32");
    RegAdd32 = B.CreateTrunc(RegAddVal, I32, "vm.rm.a32");
    AffA32 = B.CreateTrunc(AffAVal, I32, "vm.aff.a32");
    AffAInv32 = B.CreateTrunc(AffAInvVal, I32, "vm.aff.ainv32");
    FeistelMul32 = B.CreateTrunc(FeistelMulVal, I32, "vm.rm.fm32");
    B.CreateStore(
        B.CreateXor(RegSaltVal, ConstantInt::get(I64, InitStepXor64),
                    "vm.rm.step.init"),
        StepCell);
  }
  auto TruncOrSame = [&](Value *V, Type *DstTy, const char *Name) -> Value * {
    return V->getType() == DstTy ? V : B.CreateTrunc(V, DstTy, Name);
  };
  auto ParamTy = [&](Value *V64, Value *V32, Type *Ty,
                     const char *Name) -> Value * {
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    if (W == 64)
      return V64;
    if (W == 32)
      return V32;
    return B.CreateTrunc(W > 32 ? V64 : V32, Ty, Name);
  };
  auto AffA = [&](Type *Ty) -> Value * {
    return ParamTy(AffAVal, AffA32, Ty, "vm.aff.a.ty");
  };
  auto AffAInv = [&](Type *Ty) -> Value * {
    return ParamTy(AffAInvVal, AffAInv32, Ty, "vm.aff.ainv.ty");
  };
  auto ComputeSlotKey = [&](bool Wide, Value *PhysIndex) -> Value * {
    Value *Idx = Wide ? B.CreateZExt(PhysIndex, I64, "vm.rm.idx") : PhysIndex;
    Value *Term = B.CreateMul(Idx, Wide ? RegMulVal : RegMul32, "vm.rm.term");
    return B.CreateAdd(Term, Wide ? RegAddVal : RegAdd32, "vm.rm.bias");
  };
  // Invocation-dynamic bijective nonce slot index:
  //   n_idx = ((PhysIndex * RegMul + RegAdd) ^ RegSalt) & (NSize - 1)
  // Zero memory loads and collision-free across all slots because RegMul is odd
  // and NSize is a power of 2 >= Count.
  auto NonceAddress = [&](unsigned PoolIdx, Value *SlotKey) -> Value * {
    uint32_t Mask = NoncePoolMask[PoolIdx];
    Value *NIdx = B.getInt32(0);
    if (Mask != 0) {
      Value *Key32 = TruncOrSame(SlotKey, I32, "vm.nperm.k32");
      Value *Mixed = B.CreateXor(Key32, RegSalt32, "vm.nperm.xor");
      NIdx = B.CreateAnd(Mixed, B.getInt32(Mask), "vm.nperm");
    }
    return B.CreateInBoundsGEP(NonceStorage[PoolIdx]->getAllocatedType(),
                               NonceStorage[PoolIdx], {B.getInt32(0), NIdx},
                               "vm.nslot");
  };
  auto ComputeFeistelHash = [&](Value *X, bool Wide) -> Value * {
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *XExt = X->getType() == NTy ? X : B.CreateZExt(X, NTy, "vm.rm.fx");
    Value *Prod =
        B.CreateMul(XExt, Wide ? FeistelMulVal : FeistelMul32, "vm.rm.fm");
    Value *Shr =
        B.CreateLShr(Prod, ConstantInt::get(NTy, Wide ? 29 : 13), "vm.rm.fs");
    return B.CreateXor(Prod, Shr, "vm.rm.fh");
  };
  struct AffWrite {
    Value *BW;
    Value *BNT;
    Value *CurStep;
  };
  // Returns {X, B_W} where X = A*x + B_W (W >= 2) or x ^ B_1 (W == 1),
  // and NonceStorage[(SlotKey ^ RegSalt) & Mask] holds ((BNT + SlotKey) ^ RegSalt) ^ H(X).
  auto ReadAff = [&](Type *Ty,
                     Value *Index) -> std::pair<Value *, Value *> {
    unsigned N = PoolIndex(Ty);
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    bool Wide = W > 32;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *X = B.CreateLoad(Ty, Address(Ty, Index), "vm.value");
    Value *SlotKey = ComputeSlotKey(Wide, Index);
    Value *RawB = B.CreateLoad(NTy, NonceAddress(N, SlotKey), "vm.rm.rb");
    Value *H = ComputeFeistelHash(X, Wide);
    Value *Unh = B.CreateXor(RawB, H, "vm.rm.bunh");
    Value *Unx = B.CreateXor(Unh, Wide ? RegSaltVal : RegSalt32, "vm.rm.bunx");
    Value *BNT = B.CreateSub(Unx, SlotKey, "vm.rm.bnt");
    return {X, TruncOrSame(BNT, Ty, "vm.aff.b")};
  };
  // Allocates a fresh rolling offset BNT; NonceStorage is committed in
  // FinishWriteX after X is known so H(X) nonlinearly couples Storage and Nonce.
  auto BeginWriteB = [&](Type *Ty, Value * /*Index*/, bool IsInit) -> AffWrite {
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    bool Wide = W > 32;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *CurStep = nullptr;
    Value *BNT = nullptr;
    if (IsInit) {
      Value *InitMix = B.CreateXor(
          RegSaltVal, ConstantInt::get(I64, nextRandom(OpaqueSeed)),
          "vm.rm.init.b");
      BNT = TruncOrSame(InitMix, NTy, "vm.rm.bnt");
    } else {
      CurStep = B.CreateLoad(I64, StepCell, "vm.rm.step.cur");
      BNT = B.CreateXor(TruncOrSame(CurStep, NTy, "vm.rm.st"),
                        Wide ? RegSaltShrVal : RegSaltShr32, "vm.rm.bnt");
    }
    return {TruncOrSame(BNT, Ty, "vm.aff.b"), BNT, CurStep};
  };
  auto FinishWriteX = [&](Type *Ty, Value *Index, Value *X, Value *BNT,
                          Value *CurStep, bool AdvanceStep) {
    unsigned N = PoolIndex(Ty);
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    bool Wide = W > 32;
    Value *FrzX = B.CreateFreeze(X, "vm.rm.x.frz");
    B.CreateStore(FrzX, Address(Ty, Index));
    Value *H = ComputeFeistelHash(FrzX, Wide);
    Value *SlotKey = ComputeSlotKey(Wide, Index);
    Value *Biased = B.CreateAdd(BNT, SlotKey, "vm.rm.badd");
    Value *Salted =
        B.CreateXor(Biased, Wide ? RegSaltVal : RegSalt32, "vm.rm.sb1");
    Value *StoredB = B.CreateXor(Salted, H, "vm.rm.sb");
    B.CreateStore(StoredB, NonceAddress(N, SlotKey));
    if (AdvanceStep) {
      Value *X64 = B.CreateZExtOrTrunc(FrzX, I64, "vm.rm.x64");
      Value *Idx64 = B.CreateZExt(Index, I64, "vm.rm.idx64");
      Value *Mix = B.CreateXor(
          B.CreateMul(CurStep, RegStepMulVal, "vm.rm.sm"),
          B.CreateAdd(X64, Idx64, "vm.rm.sa"), "vm.rm.sx");
      Value *NextStep = B.CreateXor(
          Mix, B.CreateLShr(Mix, ConstantInt::get(I64, 19), "vm.rm.ss"),
          "vm.rm.step.next");
      B.CreateStore(NextStep, StepCell);
    }
  };
  auto ReadReg = [&](Type *Ty, Value *Index) -> Value * {
    if (!UseRegMask || !Ty->isIntegerTy())
      return B.CreateLoad(Ty, Address(Ty, Index), "vm.value");
    auto [X, BW] = ReadAff(Ty, Index);
    if (cast<IntegerType>(Ty)->getBitWidth() == 1)
      return B.CreateXor(X, BW, "vm.reg.dec");
    Value *Diff = B.CreateSub(X, BW, "vm.aff.dec.s");
    return B.CreateMul(Diff, AffAInv(Ty), "vm.reg.dec");
  };
  auto WriteRegCore = [&](Type *Ty, Value *Index, Value *Val, bool IsInit) {
    if (!UseRegMask || !Ty->isIntegerTy()) {
      B.CreateStore(Val, Address(Ty, Index));
      return;
    }
    AffWrite W = BeginWriteB(Ty, Index, IsInit);
    Value *X = nullptr;
    if (cast<IntegerType>(Ty)->getBitWidth() == 1) {
      X = B.CreateXor(Val, W.BW, "vm.reg.enc");
    } else {
      Value *Prod = B.CreateMul(Val, AffA(Ty), "vm.aff.enc.m");
      X = B.CreateAdd(Prod, W.BW, "vm.reg.enc");
    }
    FinishWriteX(Ty, Index, X, W.BNT, W.CurStep, !IsInit);
  };
  auto WriteReg = [&](Type *Ty, Value *Index, Value *Val) {
    WriteRegCore(Ty, Index, Val, /*IsInit=*/false);
  };
  auto EmitHomomorphicPair =
      [&](unsigned Opcode, Type *Ty, Value *X0, Value *B0, Value *X1, Value *B1,
          bool Diversify, uint64_t &DivSeedRef,
          const std::array<int64_t, 16> *Avoid,
          std::array<int64_t, 16> *OutCoeffs) -> std::pair<Value *, Value *> {
    if (Opcode == Instruction::Add) {
      Value *Sum = Diversify
                       ? emitDiversifiedBinary(B, Instruction::Add, X0, X1,
                                               DivSeedRef, Avoid, OutCoeffs,
                                               P.EnableHandlerNonlinear,
                                               &P.NonlinearDiversifiedHandlers,
                                               /*FreezeOperands=*/true)
                       : B.CreateAdd(X0, X1, "vm.aff.add");
      Value *SumB = B.CreateAdd(B0, B1, "vm.aff.add.b");
      return {Sum, SumB};
    }
    if (Opcode == Instruction::Sub) {
      Value *Diff = Diversify
                        ? emitDiversifiedBinary(B, Instruction::Sub, X0, X1,
                                                DivSeedRef, Avoid, OutCoeffs,
                                                P.EnableHandlerNonlinear,
                                                &P.NonlinearDiversifiedHandlers,
                                                /*FreezeOperands=*/true)
                        : B.CreateSub(X0, X1, "vm.aff.sub");
      Value *DiffB = B.CreateSub(B0, B1, "vm.aff.sub.b");
      return {Diff, DiffB};
    }
    Value *DX = B.CreateSub(X0, B0, "vm.aff.mul.dx");
    Value *DY = B.CreateSub(X1, B1, "vm.aff.mul.dy");
    Value *Prod = B.CreateMul(DX, DY, "vm.aff.mul.p");
    Value *Scaled = B.CreateMul(Prod, AffAInv(Ty), "vm.aff.mul.s");
    return {Scaled, ConstantInt::get(Ty, 0)};
  };
  auto EmitHomomorphicStore =
      [&](unsigned Opcode, Type *Ty, Value *X0, Value *B0, Value *X1, Value *B1,
          Value *DstIdx, bool Diversify, uint64_t &DivSeedRef,
          const std::array<int64_t, 16> *Avoid,
          std::array<int64_t, 16> *OutCoeffs) {
        AffWrite W = BeginWriteB(Ty, DstIdx, /*IsInit=*/false);
        auto [Res, ResB] = EmitHomomorphicPair(
            Opcode, Ty, X0, B0, X1, B1, Diversify, DivSeedRef, Avoid, OutCoeffs);
        Value *Xd =
            (Opcode == Instruction::Mul)
                ? B.CreateAdd(Res, W.BW, "vm.aff.mul.fix")
                : B.CreateAdd(Res, B.CreateSub(W.BW, ResB, "vm.aff.fix.b"),
                              Opcode == Instruction::Add ? "vm.aff.add.fix"
                                                         : "vm.aff.sub.fix");
        FinishWriteX(Ty, DstIdx, Xd, W.BNT, W.CurStep, /*AdvanceStep=*/true);
      };
  auto Initialize = [&](Value *Source, Value *ValueToStore) {
    Register R = P.Registers.lookup(Source);
    uint32_t PhysIdx = UseRegMask ? RegLogToPhys[R.Pool][R.Index] : R.Index;
    WriteRegCore(Source->getType(), B.getInt32(PhysIdx), ValueToStore,
                 /*IsInit=*/true);
  };
  auto EmitI32Param = [&](uint32_t V, const char *OpName,
                          const char *DecName) -> Value * {
    return CanBarrier ? emitBlindedInt(B, cast<IntegerType>(I32), V, KeySeed,
                                       OpName, DecName)
                      : B.getInt32(V);
  };
  Value *BaseKeyVal = nullptr;
  Value *InvocKeyVal = nullptr;
  Value *PcAddVal = nullptr;
  Value *PcMulInvVal = nullptr;
  Value *PcStrideVal = nullptr;
  Value *NextSaltVal = nullptr;
  Value *OpMulVal = nullptr;
  Value *OpMulInvVal = nullptr;
  Value *OpAddVal = nullptr;
  Value *OpXorVal = nullptr;
  Value *InitPcVal = B.getInt32(0);
  if (P.EnableKeyedBytecode) {
    BaseKeyVal = EmitI32Param(BaseKey, "vm.key.opaque", "vm.key.base");
  }
  if (P.EnableOpaqueDispatch) {
    InvocKeyVal = EmitI32Param(InvocKey, "vm.pc.invoc.opaque", "vm.pc.invoc");
    PcAddVal = EmitI32Param(PcAdd, "vm.pc.add.opaque", "vm.pc.add");
    PcMulInvVal = EmitI32Param(PcMulInv, "vm.pc.mulinv.opaque", "vm.pc.mulinv");
    PcStrideVal = EmitI32Param(PcStride, "vm.pc.stride.opaque", "vm.pc.stride");
    NextSaltVal = EmitI32Param(NextSalt, "vm.next.salt.opaque", "vm.next.salt");
    if (UseIndirectDispatch) {
      OpMulInvVal =
          EmitI32Param(OpMulInv, "vm.op.mulinv.opaque", "vm.op.mulinv");
    } else {
      OpMulVal = EmitI32Param(OpMul, "vm.op.mul.opaque", "vm.op.mul");
    }
    OpAddVal = EmitI32Param(OpAdd, "vm.op.add.opaque", "vm.op.add");
    OpXorVal = EmitI32Param(OpXor, "vm.op.xor.opaque", "vm.op.xor");
    InitPcVal =
        EmitI32Param(EncodePhysPc(LogToPhys[0]), "vm.pc.init.opaque", "vm.pc.init");
  }
  for (Argument &A : F.args())
    Initialize(&A, T.getArg(A.getArgNo()));
  SmallVector<Constant *, 32> OrderedConstants(P.Constants.begin(),
                                               P.Constants.end());
  if (UseRegMask && OrderedConstants.size() > 1) {
    for (size_t I = OrderedConstants.size(); I > 1; --I) {
      size_t J = static_cast<size_t>(nextRandom(OpaqueSeed) % I);
      std::swap(OrderedConstants[I - 1], OrderedConstants[J]);
    }
  }
  for (Constant *K : OrderedConstants) {
    if (auto *CI = dyn_cast<ConstantInt>(K); CI && IsAffType(CI->getType())) {
      auto *ITy = cast<IntegerType>(CI->getType());
      unsigned Width = ITy->getBitWidth();
      uint64_t Mask =
          Width == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
      uint64_t Scaled = (CI->getZExtValue() * AffA64) & Mask;
      Value *ScaledVal = ConstantInt::get(ITy, Scaled);
      if (P.EnableKeyedBytecode && CanBarrier &&
          (Width == 8 || Width == 16 || Width == 32 || Width == 64)) {
        ScaledVal = emitBlindedInt(B, ITy, Scaled, KeySeed, "vm.const.opaque",
                                   "vm.const.dec");
        ++P.BlindedVmConstants;
      }
      Register R = P.Registers.lookup(K);
      uint32_t PhysIdx = UseRegMask ? RegLogToPhys[R.Pool][R.Index] : R.Index;
      Value *IdxVal = B.getInt32(PhysIdx);
      AffWrite W = BeginWriteB(ITy, IdxVal, /*IsInit=*/true);
      Value *EncConst = B.CreateAdd(ScaledVal, W.BW, "vm.aff.const");
      FinishWriteX(ITy, IdxVal, EncConst, W.BNT, W.CurStep,
                   /*AdvanceStep=*/false);
      continue;
    }
    Value *InitVal = K;
    if (P.EnableKeyedBytecode && CanBarrier) {
      if (auto *CI = dyn_cast<ConstantInt>(K)) {
        unsigned Width = CI->getBitWidth();
        if (Width == 8 || Width == 16 || Width == 32 || Width == 64) {
          InitVal = emitBlindedInt(B, cast<IntegerType>(CI->getType()),
                                   CI->getZExtValue(), KeySeed,
                                   "vm.const.opaque", "vm.const.dec");
          ++P.BlindedVmConstants;
        }
      }
    }
    Initialize(K, InitVal);
  }
  for (AllocaInst *A : P.Allocas) {
    Instruction *Clone = A->clone();
    Clone->setDebugLoc(DebugLoc());
    Clone->dropDbgRecords();
    B.Insert(Clone);
    Initialize(A, Clone);
  }
  B.CreateBr(Dispatch);

  B.SetInsertPoint(Dispatch);
  PHINode *PC = B.CreatePHI(I32, P.Handlers.size() + 1, "vm.pc");
  PC->addIncoming(InitPcVal, Entry);
  Value *PhysSlot = PC;
  if (P.EnableOpaqueDispatch) {
    Value *PcUnx = B.CreateXor(PC, InvocKeyVal, "vm.pc.unx");
    Value *PcSub = B.CreateSub(PcUnx, PcAddVal, "vm.pc.sub");
    PhysSlot = B.CreateMul(PcSub, PcMulInvVal, "vm.pc.phys");
  }
  Value *PcKey = P.EnableKeyedBytecode
                     ? B.CreateMul(PhysSlot,
                                   P.EnableOpaqueDispatch ? PcStrideVal
                                                          : B.getInt32(PcStride),
                                   "vm.key.pc")
                     : nullptr;
  auto Field = [&](unsigned N) -> Value * {
    Value *Ptr = B.CreateInBoundsGEP(CodeTy, Out.Code,
                                    {B.getInt32(0), PhysSlot, B.getInt32(N)},
                                    "vm.field");
    Value *Word = B.CreateLoad(I32, Ptr, "vm.word");
    if (P.EnableKeyedBytecode) {
      Value *Slot =
          N == 0 ? PcKey
                 : B.CreateAdd(PcKey, B.getInt32(N * FieldStride), "vm.key.slot");
      Value *MaskVal = B.CreateXor(Slot, BaseKeyVal, "vm.key.mask");
      Word = B.CreateXor(Word, MaskVal, "vm.word.dec");
    }
    return Word;
  };
  auto FallthroughNext = [&]() -> Value * {
    if (!P.EnableOpaqueDispatch)
      return B.CreateAdd(PC, B.getInt32(1), "vm.next");
    Value *NextPtr = B.CreateInBoundsGEP(NextTy, Out.NextTable,
                                         {B.getInt32(0), PhysSlot},
                                         "vm.next.ptr");
    Value *NextRaw = B.CreateLoad(I32, NextPtr, "vm.next.raw");
    Value *NextSlot = B.CreateAdd(PcKey, NextSaltVal, "vm.next.slot");
    Value *NextMask = B.CreateXor(NextSlot, BaseKeyVal, "vm.next.mask");
    return B.CreateXor(NextRaw, NextMask, "vm.next");
  };
  auto SelectPC = [&](Value *Cond, Value *TruePC, Value *FalsePC) -> Value * {
    if (!P.EnableOpaqueDispatch)
      return B.CreateSelect(Cond, TruePC, FalsePC, "vm.next");
    // Use `0 - zext(i1)` rather than `sext i1`: LLVM 23.1.6 AArch64 FastISel
    // under `-O0 -code-model=large` miscompiles `sext i1 (load i1) to i32` to
    // `+1` instead of `-1`.
    Value *CondExt = B.CreateZExt(Cond, I32, "vm.br.zext");
    Value *Mask = B.CreateSub(B.getInt32(0), CondExt, "vm.br.mask");
    Value *Diff = B.CreateXor(TruePC, FalsePC, "vm.br.diff");
    Value *Masked = B.CreateAnd(Mask, Diff, "vm.br.masked");
    return B.CreateXor(FalsePC, Masked, "vm.next");
  };
  Value *DispatchKey = Field(0);
  SwitchInst *Switch = nullptr;
  IndirectBrInst *IBr = nullptr;
  if (UseIndirectDispatch) {
    Value *OpUnx = B.CreateXor(DispatchKey, OpXorVal, "vm.op.unx");
    Value *OpSub = B.CreateSub(OpUnx, OpAddVal, "vm.op.sub");
    Value *SlotIdx = B.CreateMul(OpSub, OpMulInvVal, "vm.op.disp");
    Type *PtrTy = PointerType::get(C, 0);
    Type *IdxTy = M.getDataLayout().getIndexType(PtrTy);
    Value *SlotExt = IdxTy == I32 ? SlotIdx : B.CreateZExt(SlotIdx, IdxTy, "vm.hdl.ext");
    Value *HdlPtr = B.CreateInBoundsGEP(HandlerTblTy, Out.HandlerTable,
                                        {ConstantInt::get(IdxTy, 0), SlotExt},
                                        "vm.hdl.ptr");
    Value *TargetAddr = B.CreateLoad(PtrTy, HdlPtr, "vm.hdl.addr");
    IBr = B.CreateIndirectBr(TargetAddr, HandlerTableLen);
    IBr->addDestination(Invalid);
    Out.HandlerSlots[InvalidSlot] = Invalid;
  } else {
    if (P.EnableOpaqueDispatch) {
      Value *OpScaled = B.CreateMul(DispatchKey, OpMulVal, "vm.op.scaled");
      Value *OpBiased = B.CreateAdd(OpScaled, OpAddVal, "vm.op.biased");
      DispatchKey = B.CreateXor(OpBiased, OpXorVal, "vm.op.disp");
    }
    Switch = B.CreateSwitch(DispatchKey, Invalid, P.Handlers.size());
  }
  B.SetInsertPoint(Invalid);
  // All PC transitions and operands are validated compiler-generated state.
  // No source value can create an arbitrary PC or modify immutable bytecode.
  if (UseIndirectDispatch)
    B.CreateCall(Intrinsic::getOrInsertDeclaration(&M, Intrinsic::trap));
  B.CreateUnreachable();

  uint64_t DivSeed = Seed ^ UINT64_C(0x564d484449563130);
  if (P.EnableHandlerDiversify)
    nextRandom(DivSeed);
  std::vector<std::array<int64_t, 16>> HandlerCoeffs(P.Handlers.size());
  std::vector<bool> HasCoeffs(P.Handlers.size(), false);

  for (unsigned HIdx = 0; HIdx != P.Handlers.size(); ++HIdx) {
    const Handler &H = P.Handlers[HIdx];
    const char *Name = H.K == Kind::SuperDag ? "vm.super.dag" :
                       H.K == Kind::SuperBinary ? "vm.super.binary" :
                       H.K == Kind::SuperBranch ? "vm.super.branch" :
                       H.K == Kind::SuperSelect ? "vm.super.select" :
                       (H.K == Kind::Operation && H.DiversifyFirst)
                           ? "vm.handler.div"
                           : "vm.handler";
    BasicBlock *Block = BasicBlock::Create(C, Name, &T);
    if (UseIndirectDispatch) {
      IBr->addDestination(Block);
      Out.HandlerSlots[HandlerSlot[HIdx]] = Block;
    } else {
      uint32_t SwitchCaseVal =
          P.EnableOpaqueDispatch ? EncodeOpcode(H.Opcode) : H.Opcode;
      Switch->addCase(B.getInt32(SwitchCaseVal), Block);
    }
    B.SetInsertPoint(Block);
    Value *Next = nullptr;
    switch (H.K) {
    case Kind::SuperDag: {
      bool PureAffDag = IsAffType(H.Dag.ResultType);
      bool HasMul = false;
      if (PureAffDag) {
        for (Type *InTy : H.Dag.InputTypes)
          if (InTy != H.Dag.ResultType)
            PureAffDag = false;
        for (const DagOp &Op : H.Dag.Ops) {
          if (!IsAffBinOp(Op.Inst) || Op.Inst->getType() != H.Dag.ResultType)
            PureAffDag = false;
          if (Op.Inst->getOpcode() == Instruction::Mul)
            HasMul = true;
        }
      }
      if (PureAffDag) {
        Type *Ty = H.Dag.ResultType;
        Value *DstIdx = Field(1);
        AffWrite W = BeginWriteB(Ty, DstIdx, /*IsInit=*/false);
        SmallVector<Value *, MaxSuperDagInputs> ExtVals;
        ExtVals.reserve(H.Dag.InputTypes.size());
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K) {
          auto [Xk, Bk] = ReadAff(Ty, Field(2 + K));
          ExtVals.push_back(B.CreateSub(Xk, Bk, "vm.aff.dag.in"));
        }
        Value *InvA = HasMul ? AffAInv(Ty) : nullptr;
        SmallVector<Value *, MaxSuperDagOps> IntVals;
        IntVals.reserve(H.Dag.Ops.size());
        auto Resolve = [&](int32_t Ref) -> Value * {
          return Ref >= 0 ? ExtVals[static_cast<size_t>(Ref)]
                          : IntVals[static_cast<size_t>(-1 - Ref)];
        };
        for (const DagOp &Op : H.Dag.Ops) {
          Value *LHS = Resolve(Op.OperandRef[0]);
          Value *RHS = Resolve(Op.OperandRef[1]);
          unsigned Opc = Op.Inst->getOpcode();
          Value *Res = nullptr;
          if (Opc == Instruction::Mul) {
            Res = B.CreateMul(B.CreateMul(LHS, RHS, "vm.aff.mul.p"), InvA,
                              "vm.aff.mul.s");
          } else if (Op.Diversify) {
            Res = emitDiversifiedBinary(B, Opc, LHS, RHS, DivSeed, nullptr,
                                        nullptr, P.EnableHandlerNonlinear,
                                        &P.NonlinearDiversifiedHandlers,
                                        /*FreezeOperands=*/true);
          } else if (Opc == Instruction::Add) {
            Res = B.CreateAdd(LHS, RHS, "vm.aff.add");
          } else {
            Res = B.CreateSub(LHS, RHS, "vm.aff.sub");
          }
          IntVals.push_back(Res);
        }
        unsigned LastOpc = H.Dag.Ops.back().Inst->getOpcode();
        const char *FixName = LastOpc == Instruction::Mul ? "vm.aff.mul.fix"
                              : LastOpc == Instruction::Add ? "vm.aff.add.fix"
                                                            : "vm.aff.sub.fix";
        Value *Xd = B.CreateAdd(IntVals.back(), W.BW, FixName);
        FinishWriteX(Ty, DstIdx, Xd, W.BNT, W.CurStep, /*AdvanceStep=*/true);
      } else {
        SmallVector<Value *, MaxSuperDagInputs> ExtVals;
        ExtVals.reserve(H.Dag.InputTypes.size());
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          ExtVals.push_back(ReadReg(H.Dag.InputTypes[K], Field(2 + K)));
        SmallVector<Value *, MaxSuperDagOps> IntVals;
        IntVals.reserve(H.Dag.Ops.size());
        auto Resolve = [&](int32_t Ref) -> Value * {
          return Ref >= 0 ? ExtVals[static_cast<size_t>(Ref)]
                          : IntVals[static_cast<size_t>(-1 - Ref)];
        };
        for (const DagOp &Op : H.Dag.Ops) {
          Value *Res = nullptr;
          if (Op.Diversify) {
            Res = emitDiversifiedBinary(B, Op.Inst->getOpcode(),
                                        Resolve(Op.OperandRef[0]),
                                        Resolve(Op.OperandRef[1]), DivSeed,
                                        nullptr, nullptr,
                                        P.EnableHandlerNonlinear,
                                        &P.NonlinearDiversifiedHandlers,
                                        /*FreezeOperands=*/true);
          } else if (Op.CubicICmp) {
            auto *Cmp = cast<ICmpInst>(Op.Inst);
            Res = emitCubicEqICmp(B, Cmp->getPredicate(),
                                  Resolve(Op.OperandRef[0]),
                                  Resolve(Op.OperandRef[1]), DivSeed,
                                  /*FreezeOperands=*/true);
          } else {
            Instruction *Clone = Op.Inst->clone();
            Clone->setDebugLoc(DebugLoc());
            Clone->dropDbgRecords();
            unsigned RefPos = 0;
            for (unsigned O = 0; O != Clone->getNumOperands(); ++O) {
              if (!fixedOperand(*Op.Inst, O))
                Clone->setOperand(O, Resolve(Op.OperandRef[RefPos++]));
            }
            if (auto *Call = dyn_cast<CallInst>(Clone)) {
              Call->setAttributes(callAttributes(cast<CallInst>(*Op.Inst)));
              if (Call->getTailCallKind() == CallInst::TCK_Tail)
                Call->setTailCallKind(CallInst::TCK_None);
            }
            B.Insert(Clone);
            Res = Clone;
          }
          IntVals.push_back(Res);
        }
        WriteReg(H.Dag.ResultType, Field(1), IntVals.back());
      }
      Next = FallthroughNext();
      break;
    }
    case Kind::SuperBinary:
    case Kind::SuperBranch:
    case Kind::SuperSelect: {
      Value *FirstVal = nullptr;
      Value *FirstB = nullptr;
      bool FirstIsEnc = false;
      if (H.K == Kind::SuperBinary && IsAffBinOp(H.Source)) {
        Type *Ty = H.Source->getType();
        auto [X0, B0] = ReadAff(Ty, Field(2));
        auto [X1, B1] = ReadAff(Ty, Field(3));
        std::tie(FirstVal, FirstB) = EmitHomomorphicPair(
            H.Source->getOpcode(), Ty, X0, B0, X1, B1, H.DiversifyFirst,
            DivSeed, nullptr, nullptr);
        FirstIsEnc = true;
      } else if (H.K == Kind::SuperBinary && H.DiversifyFirst) {
        Value *Op0 = ReadReg(H.Source->getOperand(0)->getType(), Field(2));
        Value *Op1 = ReadReg(H.Source->getOperand(1)->getType(), Field(3));
        FirstVal = emitDiversifiedBinary(B, H.Source->getOpcode(), Op0, Op1,
                                         DivSeed, nullptr, nullptr,
                                         P.EnableHandlerNonlinear,
                                         &P.NonlinearDiversifiedHandlers,
                                         P.EnableOpaqueDispatch);
      } else if (H.CubicICmp) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        if (IsAffEqCmp(Cmp)) {
          auto [X0, B0] = ReadAff(OpTy, Field(2));
          auto [X1, B1] = ReadAff(OpTy, Field(3));
          Value *L = B.CreateAdd(X0, B1, "vm.aff.cmpl");
          Value *R = B.CreateAdd(X1, B0, "vm.aff.cmpr");
          FirstVal = emitCubicEqICmp(B, Cmp->getPredicate(), L, R, DivSeed,
                                     /*FreezeOperands=*/true);
        } else {
          Value *Op0 = ReadReg(OpTy, Field(2));
          Value *Op1 = ReadReg(OpTy, Field(3));
          FirstVal = emitCubicEqICmp(B, Cmp->getPredicate(), Op0, Op1, DivSeed,
                                     P.EnableOpaqueDispatch);
        }
      } else if (IsAffEqCmp(H.Source)) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        auto [X0, B0] = ReadAff(OpTy, Field(2));
        auto [X1, B1] = ReadAff(OpTy, Field(3));
        Value *L = B.CreateAdd(X0, B1, "vm.aff.cmpl");
        Value *R = B.CreateAdd(X1, B0, "vm.aff.cmpr");
        FirstVal = B.CreateICmp(Cmp->getPredicate(), L, R, "vm.aff.icmp");
      } else {
        Instruction *First = H.Source->clone();
        First->setDebugLoc(DebugLoc());
        First->dropDbgRecords();
        for (unsigned O = 0; O != 2; ++O)
          First->setOperand(O, ReadReg(H.Source->getOperand(O)->getType(),
                                       Field(2 + O)));
        B.Insert(First);
        FirstVal = First;
      }
      if (H.K == Kind::SuperBinary) {
        if (IsAffBinOp(H.Second)) {
          Type *Ty = H.Second->getType();
          Value *FX = FirstIsEnc ? FirstVal
                                 : B.CreateMul(FirstVal, AffA(Ty), "vm.aff.enc.m");
          Value *FB = FirstIsEnc ? FirstB : ConstantInt::get(Ty, 0);
          auto [OX, OB] = ReadAff(Ty, Field(4));
          Value *LX = (H.Forward == 0) ? FX : OX;
          Value *LB = (H.Forward == 0) ? FB : OB;
          Value *RX = (H.Forward == 0) ? OX : FX;
          Value *RB = (H.Forward == 0) ? OB : FB;
          EmitHomomorphicStore(H.Second->getOpcode(), Ty, LX, LB, RX, RB,
                               Field(1), H.DiversifySecond, DivSeed, nullptr,
                               nullptr);
        } else {
          Value *FPlain =
              FirstIsEnc
                  ? B.CreateMul(
                        B.CreateSub(FirstVal, FirstB, "vm.aff.dec.s"),
                        AffAInv(H.Source->getType()), "vm.aff.dec")
                  : FirstVal;
          Value *Other = ReadReg(H.Second->getType(), Field(4));
          Value *ResVal = nullptr;
          if (H.DiversifySecond) {
            Value *LHS = (H.Forward == 0) ? FPlain : Other;
            Value *RHS = (H.Forward == 0) ? Other : FPlain;
            ResVal = emitDiversifiedBinary(B, H.Second->getOpcode(), LHS, RHS,
                                           DivSeed, nullptr, nullptr,
                                           P.EnableHandlerNonlinear,
                                           &P.NonlinearDiversifiedHandlers,
                                           P.EnableOpaqueDispatch);
          } else {
            Instruction *Second = H.Second->clone();
            Second->setDebugLoc(DebugLoc());
            Second->dropDbgRecords();
            Second->setOperand(H.Forward, FPlain);
            Second->setOperand(1 - H.Forward, Other);
            B.Insert(Second);
            ResVal = Second;
          }
          WriteReg(H.Second->getType(), Field(1), ResVal);
        }
        Next = FallthroughNext();
      } else if (H.K == Kind::SuperSelect) {
        Type *SelTy = H.Second->getType();
        if (IsAffType(SelTy)) {
          auto [TX, TB] = ReadAff(SelTy, Field(4));
          auto [FX, FB] = ReadAff(SelTy, Field(5));
          Value *DstIdx = Field(1);
          AffWrite W = BeginWriteB(SelTy, DstIdx, /*IsInit=*/false);
          Value *TA = B.CreateAdd(B.CreateSub(TX, TB, "vm.aff.st"), W.BW, "vm.aff.ta");
          Value *FA = B.CreateAdd(B.CreateSub(FX, FB, "vm.aff.sf"), W.BW, "vm.aff.fa");
          Value *Sel = B.CreateSelect(FirstVal, TA, FA, "vm.aff.sel");
          FinishWriteX(SelTy, DstIdx, Sel, W.BNT, W.CurStep,
                       /*AdvanceStep=*/true);
        } else {
          Instruction *Second = H.Second->clone();
          Second->setDebugLoc(DebugLoc());
          Second->dropDbgRecords();
          Second->setOperand(0, FirstVal);
          Second->setOperand(1, ReadReg(SelTy, Field(4)));
          Second->setOperand(2, ReadReg(SelTy, Field(5)));
          B.Insert(Second);
          WriteReg(SelTy, Field(1), Second);
        }
        Next = FallthroughNext();
      } else if (P.EnableOpaqueDispatch) {
        Value *TruePC = Field(4);
        Value *FalsePC = Field(5);
        Next = SelectPC(FirstVal, TruePC, FalsePC);
      } else {
        Instruction *Second = H.Second->clone();
        Second->setDebugLoc(DebugLoc());
        Second->dropDbgRecords();
        Value *TruePC = Field(4);
        Value *FalsePC = Field(5);
        auto *Branch = cast<CondBrInst>(Second);
        Branch->setCondition(FirstVal);
        BasicBlock *Taken = BasicBlock::Create(C, "vm.taken", &T);
        BasicBlock *NotTaken = BasicBlock::Create(C, "vm.not_taken", &T);
        Branch->setSuccessor(0, Taken);
        Branch->setSuccessor(1, NotTaken);
        B.Insert(Branch);
        B.SetInsertPoint(Taken);
        B.CreateBr(Dispatch);
        PC->addIncoming(TruePC, Taken);
        B.SetInsertPoint(NotTaken);
        B.CreateBr(Dispatch);
        PC->addIncoming(FalsePC, NotTaken);
        continue;
      }
      break;
    }
    case Kind::Operation: {
      if (IsAffBinOp(H.Source)) {
        Type *Ty = H.Source->getType();
        auto [X0, B0] = ReadAff(Ty, Field(2));
        auto [X1, B1] = ReadAff(Ty, Field(3));
        const std::array<int64_t, 16> *Avoid =
            (H.DiversifyFirst && H.Variant > 0 && HasCoeffs[H.PrimaryHandler])
                ? &HandlerCoeffs[H.PrimaryHandler]
                : nullptr;
        EmitHomomorphicStore(
            H.Source->getOpcode(), Ty, X0, B0, X1, B1, Field(1),
            H.DiversifyFirst, DivSeed, Avoid,
            H.DiversifyFirst ? &HandlerCoeffs[HIdx] : nullptr);
        if (H.DiversifyFirst)
          HasCoeffs[HIdx] = true;
        Next = FallthroughNext();
        break;
      }
      if (H.DiversifyFirst) {
        Value *LHS = ReadReg(H.Source->getOperand(0)->getType(), Field(2));
        Value *RHS = ReadReg(H.Source->getOperand(1)->getType(), Field(3));
        const std::array<int64_t, 16> *Avoid =
            (H.Variant > 0 && HasCoeffs[H.PrimaryHandler])
                ? &HandlerCoeffs[H.PrimaryHandler]
                : nullptr;
        Value *Res = emitDiversifiedBinary(B, H.Source->getOpcode(), LHS, RHS,
                                           DivSeed, Avoid,
                                           &HandlerCoeffs[HIdx],
                                           P.EnableHandlerNonlinear,
                                           &P.NonlinearDiversifiedHandlers,
                                           P.EnableOpaqueDispatch);
        HasCoeffs[HIdx] = true;
        WriteReg(H.Source->getType(), Field(1), Res);
        Next = FallthroughNext();
        break;
      }
      if (H.CubicICmp) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        Value *Res = nullptr;
        if (IsAffEqCmp(Cmp)) {
          auto [X0, B0] = ReadAff(OpTy, Field(2));
          auto [X1, B1] = ReadAff(OpTy, Field(3));
          Value *L = B.CreateAdd(X0, B1, "vm.aff.cmpl");
          Value *R = B.CreateAdd(X1, B0, "vm.aff.cmpr");
          Res = emitCubicEqICmp(B, Cmp->getPredicate(), L, R, DivSeed,
                                /*FreezeOperands=*/true);
        } else {
          Value *LHS = ReadReg(OpTy, Field(2));
          Value *RHS = ReadReg(OpTy, Field(3));
          Res = emitCubicEqICmp(B, Cmp->getPredicate(), LHS, RHS, DivSeed,
                                P.EnableOpaqueDispatch);
        }
        WriteReg(Cmp->getType(), Field(1), Res);
        Next = FallthroughNext();
        break;
      }
      if (IsAffEqCmp(H.Source)) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        auto [X0, B0] = ReadAff(OpTy, Field(2));
        auto [X1, B1] = ReadAff(OpTy, Field(3));
        Value *L = B.CreateAdd(X0, B1, "vm.aff.cmpl");
        Value *R = B.CreateAdd(X1, B0, "vm.aff.cmpr");
        Value *Res = B.CreateICmp(Cmp->getPredicate(), L, R, "vm.aff.icmp");
        WriteReg(Cmp->getType(), Field(1), Res);
        Next = FallthroughNext();
        break;
      }
      if (auto *Sel = dyn_cast<SelectInst>(H.Source);
          Sel && IsAffType(Sel->getType()) &&
          Sel->getCondition()->getType()->isIntegerTy(1)) {
        Type *SelTy = Sel->getType();
        Value *Cond = ReadReg(Sel->getCondition()->getType(), Field(2));
        auto [TX, TB] = ReadAff(SelTy, Field(3));
        auto [FX, FB] = ReadAff(SelTy, Field(4));
        Value *DstIdx = Field(1);
        AffWrite W = BeginWriteB(SelTy, DstIdx, /*IsInit=*/false);
        Value *TA = B.CreateAdd(B.CreateSub(TX, TB, "vm.aff.st"), W.BW, "vm.aff.ta");
        Value *FA = B.CreateAdd(B.CreateSub(FX, FB, "vm.aff.sf"), W.BW, "vm.aff.fa");
        Value *Res = B.CreateSelect(Cond, TA, FA, "vm.aff.sel");
        FinishWriteX(SelTy, DstIdx, Res, W.BNT, W.CurStep,
                     /*AdvanceStep=*/true);
        Next = FallthroughNext();
        break;
      }
      Instruction *Clone = H.Source->clone();
      Clone->setDebugLoc(DebugLoc());
      Clone->dropDbgRecords();
      for (unsigned O = 0; O != Clone->getNumOperands(); ++O)
        if (!fixedOperand(*H.Source, O))
          Clone->setOperand(O, ReadReg(H.Source->getOperand(O)->getType(), Field(2 + O)));
      if (auto *Call = dyn_cast<CallInst>(Clone)) {
        Call->setAttributes(callAttributes(cast<CallInst>(*H.Source)));
        if (Call->getTailCallKind() == CallInst::TCK_Tail)
          Call->setTailCallKind(CallInst::TCK_None);
      }
      B.Insert(Clone);
      if (!Clone->getType()->isVoidTy())
        WriteReg(Clone->getType(), Field(1), Clone);
      Next = FallthroughNext();
      break;
    }
    case Kind::Copy: {
      if (IsAffType(H.Ty)) {
        auto [SX, SB] = ReadAff(H.Ty, Field(2));
        Value *DstIdx = Field(1);
        AffWrite W = BeginWriteB(H.Ty, DstIdx, /*IsInit=*/false);
        Value *DX = B.CreateAdd(B.CreateSub(SX, SB, "vm.aff.cps"), W.BW, "vm.aff.cp");
        FinishWriteX(H.Ty, DstIdx, DX, W.BNT, W.CurStep, /*AdvanceStep=*/true);
      } else {
        Value *V = ReadReg(H.Ty, Field(2));
        WriteReg(H.Ty, Field(1), V);
      }
      Next = FallthroughNext();
      break;
    }
    case Kind::Jump:
      Next = Field(2);
      break;
    case Kind::Branch: {
      Value *Condition = ReadReg(B.getInt1Ty(), Field(2));
      Value *TruePC = Field(3);
      Value *FalsePC = Field(4);
      Next = SelectPC(Condition, TruePC, FalsePC);
      break;
    }
    case Kind::SwitchCase: {
      Value *Selector = nullptr;
      Value *SelB = nullptr;
      if (IsAffType(H.Ty)) {
        std::tie(Selector, SelB) = ReadAff(H.Ty, Field(2));
      } else {
        Selector = ReadReg(H.Ty, Field(2));
      }
      Value *Low = B.CreateZExt(Field(3), B.getInt64Ty());
      Value *High = B.CreateZExt(Field(4), B.getInt64Ty());
      Value *Bits = B.CreateOr(Low, B.CreateShl(High, B.getInt64(32)));
      Value *Immediate = B.CreateZExtOrTrunc(Bits, H.Ty);
      if (SelB)
        Immediate = B.CreateAdd(Immediate, SelB, "vm.aff.sw.imm");
      Value *Matches =
          (P.EnableHandlerNonlinear && P.EnableOpaqueDispatch &&
           H.Ty->isIntegerTy() &&
           cast<IntegerType>(H.Ty)->getBitWidth() >= 8 &&
           cast<IntegerType>(H.Ty)->getBitWidth() <= 64)
              ? emitCubicEqICmp(B, ICmpInst::ICMP_EQ, Selector, Immediate,
                                DivSeed, /*FreezeOperands=*/true)
              : B.CreateICmpEQ(Selector, Immediate);
      Value *MatchPC = Field(5);
      Value *MissPC = Field(6);
      Next = SelectPC(Matches, MatchPC, MissPC);
      break;
    }
    case Kind::Return: {
      Value *RetVal = H.Ty->isVoidTy() ? nullptr : ReadReg(H.Ty, Field(2));
      if (UseRegMask && F.getMemoryEffects() == MemoryEffects::unknown() &&
          !F.hasFnAttribute(Attribute::Speculatable)) {
        const DataLayout &DL = M.getDataLayout();
        for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
          if (!P.Pools[PoolIdx].Ty->isIntegerTy())
            continue;
          uint64_t Bytes =
              DL.getTypeAllocSize(Storage[PoolIdx]->getAllocatedType());
          if (Bytes != 0) {
            B.CreateMemSetInline(Storage[PoolIdx], Storage[PoolIdx]->getAlign(),
                                 B.getInt8(0), ConstantInt::get(I64, Bytes),
                                 /*IsVolatile=*/true);
          }
          if (NonceStorage[PoolIdx]) {
            uint64_t NBytes =
                DL.getTypeAllocSize(NonceStorage[PoolIdx]->getAllocatedType());
            if (NBytes != 0) {
              B.CreateMemSetInline(NonceStorage[PoolIdx],
                                   NonceStorage[PoolIdx]->getAlign(),
                                   B.getInt8(0), ConstantInt::get(I64, NBytes),
                                   /*IsVolatile=*/true);
            }
          }
        }
        if (StepCell) {
          uint64_t SBytes = DL.getTypeAllocSize(StepCell->getAllocatedType());
          if (SBytes != 0) {
            B.CreateMemSetInline(StepCell, StepCell->getAlign(), B.getInt8(0),
                                 ConstantInt::get(I64, SBytes),
                                 /*IsVolatile=*/true);
          }
        }
      }
      if (RetVal)
        B.CreateRet(RetVal);
      else
        B.CreateRetVoid();
      continue;
    }
    case Kind::Unreachable:
      B.CreateUnreachable();
      continue;
    }
    B.CreateBr(Dispatch);
    PC->addIncoming(Next, Block);
  }
  if (UseIndirectDispatch) {
    SmallVector<Constant *, 64> CandidateAddrs;
    CandidateAddrs.reserve(HandlerTableLen);
    for (BasicBlock *BB : Out.HandlerSlots)
      CandidateAddrs.push_back(BlockAddress::get(&T, BB));
    Out.HandlerTable->setInitializer(
        ConstantArray::get(HandlerTblTy, CandidateAddrs));
  }
}
} // namespace

extern "C" int32_t lyra_virtualize_function(LLVMValueRef FunctionRef,
                                           uint64_t Seed,
                                           uint32_t EnableSuperinstructions,
                                           uint32_t EnableHandlerDiversify,
                                           uint32_t EnableKeyedBytecode,
                                           uint32_t EnableHandlerNonlinear,
                                           uint32_t EnableOpaqueDispatch,
                                           VirtualizationStats *Stats) {
  if (!Stats)
    return -1;
  *Stats = {};
  if (!FunctionRef || EnableSuperinstructions > 1 ||
      EnableHandlerDiversify > 1 || EnableKeyedBytecode > 1 ||
      EnableHandlerNonlinear > 1 || EnableOpaqueDispatch > 1 ||
      (EnableHandlerNonlinear && !EnableHandlerDiversify) ||
      (EnableOpaqueDispatch && !EnableKeyedBytecode))
    return -1;
  auto *F = dyn_cast<Function>(unwrap(FunctionRef));
  if (!F || !F->getParent() || F->isDeclaration())
    return -1;
  auto Skip = [&](Reason R) {
    Stats->reason = R;
    return int32_t{0};
  };
  if (unsafeFunction(*F) || !pred_empty(&F->getEntryBlock()) ||
      !F->getEntryBlock().phis().empty())
    return Skip(UnsafeFunction);
  if (F->size() > 32)
    return Skip(BlockBudget);
  const uint64_t Before = F->getInstructionCount();
  if (Before < 4 || Before > 128)
    return Skip(InstructionBudget);
  unsigned Transformed = 0;
  for (const Function &Other : *F->getParent())
    Transformed += Other.hasFnAttribute("lyra.vm");
  // Four bounded functions also bound module bytecode to 128 KiB and net IR
  // growth to 16,384 instructions, even for direct callers of this C ABI.
  if (Transformed >= 4)
    return Skip(GrowthBudget);

  SmallPtrSet<BasicBlock *, 32> Reachable;
  SmallVector<BasicBlock *, 32> Work{&F->getEntryBlock()};
  while (!Work.empty()) {
    BasicBlock *BB = Work.pop_back_val();
    if (!Reachable.insert(BB).second)
      continue;
    if (!BB->getTerminator())
      return Skip(UnsupportedInstruction);
    if (auto *S = dyn_cast<SwitchInst>(BB->getTerminator())) {
      if (!safeType(S->getCondition()->getType()))
        return Skip(UnsupportedType);
      if (S->getNumCases() > MaxSwitchCases)
        return Skip(SwitchCaseBudget);
    }
    for (BasicBlock *Next : successors(BB))
      Work.push_back(Next);
  }
  if (Reachable.size() != F->size())
    return Skip(UnreachableBlock);

  Plan P(*F, EnableHandlerDiversify != 0, EnableKeyedBytecode != 0,
         EnableHandlerNonlinear != 0, EnableOpaqueDispatch != 0);
  if (EnableHandlerDiversify)
    P.computeDefined();
  if (EnableSuperinstructions) {
    if (EnableOpaqueDispatch)
      P.selectSuperDags();
    P.selectSuperinstructions();
  }
  Reason R = P.prepare();
  if (R != Success)
    return Skip(R);
  if (!P.validate())
    return -1;
  Candidate C;
  buildCandidate(P, Seed, C);
  uint64_t After = C.Body->getInstructionCount();
  uint64_t Added = After > Before ? After - Before : 0;
  if (Added > 4096)
    return Skip(GrowthBudget);
  if (verifyFunction(*C.Body, &errs()))
    return -1;

  // Commit only now. Erase blocks explicitly: Function::deleteBody also changes
  // linkage, and must not erase the original symbol's ABI or other properties.
  for (Argument &A : C.Body->args())
    A.replaceAllUsesWith(F->getArg(A.getArgNo()));
  for (BasicBlock &BB : *F)
    BB.dropAllReferences();
  while (!F->empty())
    F->begin()->eraseFromParent();
  F->splice(F->end(), C.Body);
  if (C.HandlerTable) {
    SmallVector<Constant *, 64> FinalAddrs;
    FinalAddrs.reserve(C.HandlerSlots.size());
    for (BasicBlock *BB : C.HandlerSlots)
      FinalAddrs.push_back(BlockAddress::get(F, BB));
    auto *TblTy = cast<ArrayType>(C.HandlerTable->getValueType());
    C.HandlerTable->setInitializer(ConstantArray::get(TblTy, FinalAddrs));
  }
  C.Body->removeDeadConstantUsers();
  C.Body->eraseFromParent();
  C.Body = nullptr;
  C.Code = nullptr;
  C.NextTable = nullptr;
  C.HandlerTable = nullptr;
  C.ExtraGlobals.clear();
  if (verifyFunction(*F, &errs()))
    return -1;
  F->removeFnAttr(Attribute::AlwaysInline);
  F->addFnAttr(Attribute::NoInline);
  F->addFnAttr("lyra.vm");
  if (P.Superinstructions)
    F->addFnAttr("lyra.vm.superinstructions", std::to_string(P.Superinstructions));
  if (P.DiversifiedHandlers)
    F->addFnAttr("lyra.vm.diversified_handlers",
                 std::to_string(P.DiversifiedHandlers));
  if (P.EnableKeyedBytecode)
    F->addFnAttr("lyra.vm.keyed_bytecode");
  if (P.EnableOpaqueDispatch)
    F->addFnAttr("lyra.vm.opaque_dispatch");
  if (P.NonlinearDiversifiedHandlers)
    F->addFnAttr("lyra.vm.nonlinear_handlers",
                 std::to_string(P.NonlinearDiversifiedHandlers));
  Stats->bytecode_records = P.Records.size();
  Stats->register_slots = P.Slots;
  Stats->handlers = P.Handlers.size();
  Stats->instructions_added = Added;
  Stats->switches = P.Switches;
  Stats->switch_cases = P.SwitchCases;
  Stats->superinstructions = P.Superinstructions;
  Stats->superinstruction_handlers = P.SuperinstructionHandlers;
  Stats->unfused_bytecode_records = P.Records.size() + P.FusedInstructionsSaved;
  Stats->bswap_calls = P.BswapCalls;
  Stats->bitreverse_calls = P.BitreverseCalls;
  Stats->ctpop_calls = P.CtpopCalls;
  Stats->diversified_handlers = P.DiversifiedHandlers;
  Stats->diversified_variants = P.DiversifiedVariants;
  Stats->diversified_sites = P.DiversifiedSites;
  Stats->funnel_shift_calls = P.FunnelShiftCalls;
  Stats->minmax_calls = P.MinMaxCalls;
  Stats->abs_calls = P.AbsCalls;
  Stats->bit_scan_calls = P.BitScanCalls;
  Stats->sat_arith_calls = P.SatArithCalls;
  Stats->keyed_bytecode_words = P.KeyedBytecodeWords;
  Stats->blinded_vm_constants = P.BlindedVmConstants;
  Stats->nonlinear_diversified_handlers = P.NonlinearDiversifiedHandlers;
  Stats->opaque_dispatch_functions = P.EnableOpaqueDispatch ? 1 : 0;
  return 1;
}
