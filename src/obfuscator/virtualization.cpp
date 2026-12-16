// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Dominators.h"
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
#include "llvm/Transforms/Utils/Cloning.h"
#include "point_function.h"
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
constexpr unsigned MaxPreColorRegisters = 512;
constexpr unsigned MaxInstructionsLegacy = 128;
constexpr unsigned MaxInstructionsOpaque = 512;
constexpr unsigned MaxRecords = 512;
constexpr unsigned RecordWords = 16;
constexpr unsigned MaxOperands = 12;
constexpr unsigned MaxSwitchCases = 16;
constexpr unsigned MaxSuperinstructions = 16;
constexpr unsigned MaxSuperinstructionHandlers = 8;
constexpr unsigned MaxSuperDagOps = 26;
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

bool hasExceptionHandling(const Function &F) {
  for (const BasicBlock &BB : F) {
    for (const Instruction &I : BB) {
      if (isa<InvokeInst>(&I) || I.isEHPad() || isa<ResumeInst>(&I) ||
          isa<CleanupReturnInst>(&I) || isa<CatchReturnInst>(&I) ||
          isa<CatchSwitchInst>(&I))
        return true;
    }
  }
  return false;
}

bool unsafeFunction(const Function &F) {
  StringRef Name = F.getName();
  if (F.hasFnAttribute("lyra.vm") || F.hasFnAttribute("lyra.runtime") ||
      Name.starts_with("__lyra_") ||
      Name.starts_with("lyra_decrypt_strings_stub_") ||
      unsafeCC(F.getCallingConv()) ||
      F.isVarArg() || hasExceptionHandling(F) || F.hasGC() ||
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

// Small constant shift counts (< BitWidth) on Shl/LShr/AShr and funnel shifts
// inside SuperDags are always immediately unmasked by LLVM's shift instruction;
// folding them avoids redundant ReadAff constant loads inside DAG handlers.
bool fixedDagShiftOperand(const Instruction &I, unsigned Operand) {
  if (Operand == 1) {
    unsigned Opc = I.getOpcode();
    if (Opc != Instruction::Shl && Opc != Instruction::LShr &&
        Opc != Instruction::AShr)
      return false;
    const auto *CI = dyn_cast<ConstantInt>(I.getOperand(1));
    if (!CI)
      return false;
    return CI->getValue().ult(I.getType()->getIntegerBitWidth());
  }
  if (Operand == 2) {
    if (const auto *C = dyn_cast<CallInst>(&I)) {
      Intrinsic::ID ID = scalarIntegerIntrinsic(*C);
      if (ID == Intrinsic::fshl || ID == Intrinsic::fshr)
        return isa<ConstantInt>(C->getArgOperand(2));
    }
  }
  return false;
}

static bool supportedBarrierTarget(const Module &M);

// Folding single-constant equality ICmps under `--vm-opaque-dispatch` hides
// target constants behind an invertible 3-round ARX/xorshift bijection instead
// of preloading them into VM register storage.
bool foldedConstICmpOperand(const Instruction &I, unsigned Operand,
                            bool FoldConstICmp) {
  if (!FoldConstICmp)
    return false;
  const auto *Cmp = dyn_cast<ICmpInst>(&I);
  if (!Cmp || Operand >= 2)
    return false;
  ICmpInst::Predicate Pred = Cmp->getPredicate();
  if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
    return false;
  auto *ITy = dyn_cast<IntegerType>(Cmp->getOperand(0)->getType());
  if (!ITy)
    return false;
  unsigned W = ITy->getBitWidth();
  if (W != 8 && W != 16 && W != 32 && W != 64)
    return false;
  const auto *ThisC = dyn_cast<ConstantInt>(Cmp->getOperand(Operand));
  const auto *OtherC = dyn_cast<ConstantInt>(Cmp->getOperand(1 - Operand));
  return ThisC != nullptr && OtherC == nullptr;
}

bool sameOperation(const Instruction &A, const Instruction &B,
                   bool FoldConstICmp = false) {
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
    if ((fixedOperand(A, N) || foldedConstICmpOperand(A, N, FoldConstICmp)) &&
        A.getOperand(N) != B.getOperand(N))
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
  Operation, Copy, CopyJump, Jump, Branch, SwitchCase, SwitchCasePf, Return,
  Unreachable,
  SuperBinary, SuperBranch, SuperSelect, SuperDag
};
struct DagOp {
  Instruction *Inst = nullptr;
  SmallVector<int32_t, 4> OperandRef;
  bool Diversify = false;
  bool CubicICmp = false;
  bool CheckIntegrity = false;
};
struct SuperDagDesc {
  SmallVector<DagOp, MaxSuperDagOps> Ops;
  SmallVector<Type *, MaxSuperDagInputs> InputTypes;
  Type *ResultType = nullptr;
};
bool sameSuperDag(const SuperDagDesc &A, const SuperDagDesc &B,
                  bool FoldConstICmp) {
  if (A.ResultType != B.ResultType || A.InputTypes != B.InputTypes ||
      A.Ops.size() != B.Ops.size())
    return false;
  for (size_t I = 0; I != A.Ops.size(); ++I) {
    if (A.Ops[I].Diversify != B.Ops[I].Diversify ||
        A.Ops[I].CubicICmp != B.Ops[I].CubicICmp ||
        A.Ops[I].CheckIntegrity != B.Ops[I].CheckIntegrity ||
        A.Ops[I].OperandRef != B.Ops[I].OperandRef ||
        !sameOperation(*A.Ops[I].Inst, *B.Ops[I].Inst, FoldConstICmp))
      return false;
    for (unsigned ShOp : {1u, 2u}) {
      bool FixedA = fixedDagShiftOperand(*A.Ops[I].Inst, ShOp);
      bool FixedB = fixedDagShiftOperand(*B.Ops[I].Inst, ShOp);
      if (FixedA != FixedB ||
          (FixedA &&
           A.Ops[I].Inst->getOperand(ShOp) != B.Ops[I].Inst->getOperand(ShOp)))
        return false;
    }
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
  bool CheckIntegrity = false;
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
  bool EmitPhis = true;
};

struct SwitchPfEntry {
  uint64_t TargetBits = 0;
  unsigned Width = 0;
};

struct Plan {
  Function &F;
  StringRef Name;
  bool EnableHandlerDiversify = false;
  SmallPtrSet<const Value *, 32> Defined;
  SmallPtrSet<const BasicBlock *, 32> LoopBlocks;
  unsigned IntegrityCheckHandlers = 0;
  static constexpr unsigned MaxIntegrityCheckHandlers = 4;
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
  SmallVector<SwitchPfEntry, 8> SwitchPfEntries;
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
  bool FoldConstICmp = false;
  uint64_t KeyedBytecodeWords = 0;
  uint64_t BlindedVmConstants = 0;
  uint64_t NonlinearDiversifiedHandlers = 0;
  Reason Failure = Success;

  explicit Plan(Function &F, bool EnableHandlerDiversify = false,
                bool EnableKeyedBytecode = false,
                bool EnableHandlerNonlinear = false,
                bool EnableOpaqueDispatch = false,
                StringRef Name = StringRef())
      : F(F), Name(Name.empty() ? F.getName() : Name),
        EnableHandlerDiversify(EnableHandlerDiversify),
        EnableKeyedBytecode(EnableKeyedBytecode),
        EnableHandlerNonlinear(EnableHandlerNonlinear),
        EnableOpaqueDispatch(EnableOpaqueDispatch),
        FoldConstICmp(EnableOpaqueDispatch &&
                      supportedBarrierTarget(*F.getParent())) {}

  void computeLoopBlocks() {
    DominatorTree DT(F);
    LoopInfo LI(DT);
    for (const BasicBlock &BB : F)
      if (LI.getLoopFor(&BB) != nullptr)
        LoopBlocks.insert(&BB);
  }

  bool shouldCheckEqIntegrity(const Instruction &I) const {
    if (!EnableOpaqueDispatch)
      return false;
    const auto *Cmp = dyn_cast<ICmpInst>(&I);
    if (!Cmp)
      return false;
    ICmpInst::Predicate Pred = Cmp->getPredicate();
    if (Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE)
      return false;
    auto *ITy = dyn_cast<IntegerType>(Cmp->getOperand(0)->getType());
    if (!ITy)
      return false;
    unsigned W = ITy->getBitWidth();
    if (W != 8 && W != 16 && W != 32 && W != 64)
      return false;
    if (isa<ConstantInt>(Cmp->getOperand(0)) ||
        isa<ConstantInt>(Cmp->getOperand(1)))
      return false;
    return !LoopBlocks.contains(Cmp->getParent());
  }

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
    const unsigned Limit =
        EnableOpaqueDispatch ? MaxPreColorRegisters : MaxRegisters;
    if (Slots == Limit) {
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
                   bool CubicICmp = false, bool CheckIntegrity = false) {
    for (unsigned H = 0; H != Handlers.size(); ++H) {
      const Handler &Old = Handlers[H];
      if (Old.K == K && Old.Ty == T && Old.CubicICmp == CubicICmp &&
          Old.CheckIntegrity == CheckIntegrity &&
          (K != Kind::Operation ||
           (!Old.DiversifyFirst &&
            sameOperation(*Old.Source, *I, FoldConstICmp))))
        return H;
    }
    if (CheckIntegrity && IntegrityCheckHandlers >= MaxIntegrityCheckHandlers) {
      return handler(K, I, T, CubicICmp, /*CheckIntegrity=*/false);
    }
    Handler NewH{};
    NewH.K = K;
    NewH.Source = I;
    NewH.Ty = T;
    NewH.CubicICmp = CubicICmp;
    NewH.CheckIntegrity = CheckIntegrity;
    if (CheckIntegrity)
      ++IntegrityCheckHandlers;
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
          sameOperation(*Old.Source, I, FoldConstICmp))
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

  unsigned copyJump(Type *T, Register From, Register To) {
    unsigned R = append(handler(Kind::CopyJump, nullptr, T));
    Records[R].Words[1] = To.Index;
    Records[R].Words[2] = From.Index;
    return R;
  }

  // Exact backward-liveness interference coloring per pool under
  // `--vm-opaque-dispatch`: reuses dead temporary slots across non-overlapping
  // lifetimes (halving power-of-2 Storage/NonceStorage pools for vm.zinit.loop
  // and vm.tag.loop while breaking 1-to-1 SSA-to-slot mapping). Constants stay
  // read-only; entry-initialized Arguments/Allocas/Constants remain pairwise
  // distinct.
  void compactRegisters() {
    if (!EnableOpaqueDispatch || Records.empty() || Pools.empty())
      return;
    struct BitSet512 {
      std::array<uint64_t, 8> W{{0, 0, 0, 0, 0, 0, 0, 0}};
      bool test(unsigned Bit) const {
        return ((W[Bit >> 6] >> (Bit & 63)) & 1u) != 0;
      }
      void set(unsigned Bit) { W[Bit >> 6] |= (UINT64_C(1) << (Bit & 63)); }
      void clear(unsigned Bit) { W[Bit >> 6] &= ~(UINT64_C(1) << (Bit & 63)); }
      bool orWith(const BitSet512 &Other) {
        bool Changed = false;
        for (unsigned I = 0; I != 8; ++I) {
          uint64_t Next = W[I] | Other.W[I];
          if (Next != W[I]) {
            W[I] = Next;
            Changed = true;
          }
        }
        return Changed;
      }
      bool operator!=(const BitSet512 &Other) const { return W != Other.W; }
    };
    auto PoolOf = [&](Type *Ty) -> unsigned {
      unsigned N = 0;
      while (Pools[N].Ty != Ty)
        ++N;
      return N;
    };
    Type *I1Ty = Type::getInt1Ty(F.getContext());
    const size_t NumRecs = Records.size();
    std::vector<bool> HasDef(NumRecs, false);
    std::vector<unsigned> DefPool(NumRecs, 0);
    std::vector<unsigned> DefSlot(NumRecs, 0);
    std::vector<SmallVector<std::pair<unsigned, unsigned>, 12>> Uses(NumRecs);
    std::vector<SmallVector<unsigned, 2>> Succs(NumRecs);
    for (size_t RIdx = 0; RIdx != NumRecs; ++RIdx) {
      const Record &R = Records[RIdx];
      const Handler &H = Handlers[R.HandlerIndex];
      auto AddUse = [&](Type *Ty, uint32_t Slot) {
        Uses[RIdx].push_back({PoolOf(Ty), Slot});
      };
      auto SetDef = [&](Type *Ty, uint32_t Slot) {
        HasDef[RIdx] = true;
        DefPool[RIdx] = PoolOf(Ty);
        DefSlot[RIdx] = Slot;
      };
      switch (H.K) {
      case Kind::SuperDag:
        SetDef(H.Dag.ResultType, R.Words[1]);
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          AddUse(H.Dag.InputTypes[K], R.Words[2 + K]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperBinary:
        SetDef(H.Second->getType(), R.Words[1]);
        AddUse(H.Source->getOperand(0)->getType(), R.Words[2]);
        AddUse(H.Source->getOperand(1)->getType(), R.Words[3]);
        AddUse(H.Second->getOperand(1 - H.Forward)->getType(), R.Words[4]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperSelect:
        SetDef(H.Second->getType(), R.Words[1]);
        if (!foldedConstICmpOperand(*H.Source, 0, FoldConstICmp))
          AddUse(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, FoldConstICmp))
          AddUse(H.Source->getOperand(1)->getType(), R.Words[3]);
        AddUse(H.Second->getType(), R.Words[4]);
        AddUse(H.Second->getType(), R.Words[5]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::SuperBranch:
        if (!foldedConstICmpOperand(*H.Source, 0, FoldConstICmp))
          AddUse(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, FoldConstICmp))
          AddUse(H.Source->getOperand(1)->getType(), R.Words[3]);
        Succs[RIdx].push_back(R.Words[4]);
        Succs[RIdx].push_back(R.Words[5]);
        break;
      case Kind::Operation:
        if (!H.Source->getType()->isVoidTy())
          SetDef(H.Source->getType(), R.Words[1]);
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedIntrinsicOperand(*H.Source, O) &&
              !foldedConstICmpOperand(*H.Source, O, FoldConstICmp))
            AddUse(H.Source->getOperand(O)->getType(), R.Words[2 + O]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::Copy:
        SetDef(H.Ty, R.Words[1]);
        AddUse(H.Ty, R.Words[2]);
        Succs[RIdx].push_back(static_cast<unsigned>(RIdx + 1));
        break;
      case Kind::CopyJump:
        SetDef(H.Ty, R.Words[1]);
        AddUse(H.Ty, R.Words[2]);
        Succs[RIdx].push_back(R.Words[3]);
        break;
      case Kind::Jump:
        Succs[RIdx].push_back(R.Words[2]);
        break;
      case Kind::Branch:
        AddUse(I1Ty, R.Words[2]);
        Succs[RIdx].push_back(R.Words[3]);
        Succs[RIdx].push_back(R.Words[4]);
        break;
      case Kind::SwitchCase:
      case Kind::SwitchCasePf:
        AddUse(H.Ty, R.Words[2]);
        Succs[RIdx].push_back(R.Words[5]);
        Succs[RIdx].push_back(R.Words[6]);
        break;
      case Kind::Return:
        if (!H.Ty->isVoidTy())
          AddUse(H.Ty, R.Words[2]);
        break;
      case Kind::Unreachable:
        break;
      }
    }

    std::vector<std::vector<uint32_t>> SlotMap(Pools.size());
    for (unsigned PoolIdx = 0; PoolIdx != Pools.size(); ++PoolIdx) {
      const unsigned N = Pools[PoolIdx].Count;
      SlotMap[PoolIdx].resize(N);
      for (unsigned S = 0; S != N; ++S)
        SlotMap[PoolIdx][S] = S;
      if (N <= 1)
        continue;

      BitSet512 IsConst{};
      BitSet512 IsPinned{};
      for (Constant *K : Constants) {
        Register Reg = Registers.lookup(K);
        if (Reg.Pool == PoolIdx) {
          IsConst.set(Reg.Index);
          IsPinned.set(Reg.Index);
        }
      }
      for (Argument &A : F.args()) {
        Register Reg = Registers.lookup(&A);
        if (Reg.Pool == PoolIdx)
          IsPinned.set(Reg.Index);
      }
      for (AllocaInst *Al : Allocas) {
        Register Reg = Registers.lookup(Al);
        if (Reg.Pool == PoolIdx)
          IsPinned.set(Reg.Index);
      }

      std::vector<BitSet512> LiveIn(NumRecs);
      std::vector<BitSet512> LiveOut(NumRecs);
      bool Changed = true;
      while (Changed) {
        Changed = false;
        for (size_t RI = NumRecs; RI != 0; --RI) {
          size_t RIdx = RI - 1;
          BitSet512 OutSet{};
          for (unsigned S : Succs[RIdx])
            OutSet.orWith(LiveIn[S]);
          BitSet512 InSet = OutSet;
          if (HasDef[RIdx] && DefPool[RIdx] == PoolIdx)
            InSet.clear(DefSlot[RIdx]);
          for (auto [UP, US] : Uses[RIdx])
            if (UP == PoolIdx)
              InSet.set(US);
          if (OutSet != LiveOut[RIdx] || InSet != LiveIn[RIdx]) {
            LiveOut[RIdx] = OutSet;
            LiveIn[RIdx] = InSet;
            Changed = true;
          }
        }
      }

      std::vector<BitSet512> Interfere(N);
      auto AddEdge = [&](unsigned A, unsigned B) {
        if (A != B) {
          Interfere[A].set(B);
          Interfere[B].set(A);
        }
      };
      for (unsigned A = 0; A != N; ++A) {
        if (IsConst.test(A)) {
          for (unsigned B = 0; B != N; ++B)
            AddEdge(A, B);
        } else if (IsPinned.test(A)) {
          for (unsigned B = 0; B != N; ++B)
            if (IsPinned.test(B) || LiveIn[0].test(B))
              AddEdge(A, B);
        }
      }
      for (size_t RIdx = 0; RIdx != NumRecs; ++RIdx) {
        if (!HasDef[RIdx] || DefPool[RIdx] != PoolIdx)
          continue;
        unsigned D = DefSlot[RIdx];
        for (unsigned U = 0; U != N; ++U)
          if (LiveOut[RIdx].test(U))
            AddEdge(D, U);
        for (auto [UP, US] : Uses[RIdx])
          if (UP == PoolIdx)
            AddEdge(D, US);
      }

      std::vector<int32_t> Color(N, -1);
      unsigned NextPinnedColor = 0;
      for (unsigned S = 0; S != N; ++S) {
        if (IsPinned.test(S))
          Color[S] = static_cast<int32_t>(NextPinnedColor++);
      }
      unsigned MaxColor = NextPinnedColor;
      for (unsigned S = 0; S != N; ++S) {
        if (Color[S] >= 0)
          continue;
        BitSet512 UsedColors{};
        for (unsigned V = 0; V != N; ++V) {
          if (Interfere[S].test(V) && Color[V] >= 0)
            UsedColors.set(static_cast<unsigned>(Color[V]));
        }
        unsigned CIdx = 0;
        while (CIdx < N && UsedColors.test(CIdx))
          ++CIdx;
        Color[S] = static_cast<int32_t>(CIdx);
        if (CIdx + 1 > MaxColor)
          MaxColor = CIdx + 1;
      }
      if (MaxColor < N) {
        for (unsigned S = 0; S != N; ++S)
          SlotMap[PoolIdx][S] = static_cast<uint32_t>(Color[S]);
        Pools[PoolIdx].Count = MaxColor;
      }
    }

    auto MapSlot = [&](Type *Ty, uint32_t Slot) -> uint32_t {
      return SlotMap[PoolOf(Ty)][Slot];
    };
    for (Record &R : Records) {
      const Handler &H = Handlers[R.HandlerIndex];
      switch (H.K) {
      case Kind::SuperDag:
        R.Words[1] = MapSlot(H.Dag.ResultType, R.Words[1]);
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K)
          R.Words[2 + K] = MapSlot(H.Dag.InputTypes[K], R.Words[2 + K]);
        break;
      case Kind::SuperBinary:
        R.Words[1] = MapSlot(H.Second->getType(), R.Words[1]);
        R.Words[2] = MapSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        R.Words[3] = MapSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] =
            MapSlot(H.Second->getOperand(1 - H.Forward)->getType(), R.Words[4]);
        break;
      case Kind::SuperSelect:
        R.Words[1] = MapSlot(H.Second->getType(), R.Words[1]);
        if (!foldedConstICmpOperand(*H.Source, 0, FoldConstICmp))
          R.Words[2] = MapSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, FoldConstICmp))
          R.Words[3] = MapSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] = MapSlot(H.Second->getType(), R.Words[4]);
        R.Words[5] = MapSlot(H.Second->getType(), R.Words[5]);
        break;
      case Kind::SuperBranch:
        if (!foldedConstICmpOperand(*H.Source, 0, FoldConstICmp))
          R.Words[2] = MapSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, FoldConstICmp))
          R.Words[3] = MapSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        break;
      case Kind::Operation:
        if (!H.Source->getType()->isVoidTy())
          R.Words[1] = MapSlot(H.Source->getType(), R.Words[1]);
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedIntrinsicOperand(*H.Source, O) &&
              !foldedConstICmpOperand(*H.Source, O, FoldConstICmp))
            R.Words[2 + O] =
                MapSlot(H.Source->getOperand(O)->getType(), R.Words[2 + O]);
        break;
      case Kind::Copy:
      case Kind::CopyJump:
        R.Words[1] = MapSlot(H.Ty, R.Words[1]);
        R.Words[2] = MapSlot(H.Ty, R.Words[2]);
        break;
      case Kind::Jump:
      case Kind::Unreachable:
        break;
      case Kind::Branch:
        R.Words[2] = MapSlot(I1Ty, R.Words[2]);
        break;
      case Kind::SwitchCase:
      case Kind::SwitchCasePf:
        R.Words[2] = MapSlot(H.Ty, R.Words[2]);
        break;
      case Kind::Return:
        if (!H.Ty->isVoidTy())
          R.Words[2] = MapSlot(H.Ty, R.Words[2]);
        break;
      }
    }
    for (auto &Entry : Registers)
      Entry.second.Index = SlotMap[Entry.second.Pool][Entry.second.Index];
    Slots = 0;
    for (const Pool &Pool : Pools)
      Slots += Pool.Count;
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
      case Instruction::Freeze:
        if (!I.getOperand(0)->getType()->isIntegerTy() ||
            !safeType(I.getOperand(0)->getType()))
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
  // decoder subgraphs into shared nonlinear handlers. Prioritizes clusters
  // containing dynamic equality comparisons or exit/branch comparisons first
  // so final comparison operands do not spill into the VM register file when
  // early blocks approach `MaxSuperDagHandlers`.
  void selectSuperDags() {
    const DataLayout &DL = F.getDataLayout();
    SmallPtrSet<const Metadata *, 32> MetadataSeen;
    auto IsPriorityCluster =
        [&](const SmallVectorImpl<Instruction *> &Cluster,
            const Instruction *Root) -> bool {
      bool HasCmp = false;
      for (const Instruction *Inst : Cluster) {
        if (const auto *Cmp = dyn_cast<ICmpInst>(Inst)) {
          HasCmp = true;
          ICmpInst::Predicate Pred = Cmp->getPredicate();
          if ((Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE) &&
              !isa<ConstantInt>(Cmp->getOperand(0)) &&
              !isa<ConstantInt>(Cmp->getOperand(1)))
            return true;
        }
      }
      if (HasCmp) {
        for (const User *Usr : Root->users())
          if (isa<ReturnInst, CondBrInst>(Usr))
            return true;
      }
      return false;
    };
    auto ScanBlocks = [&](bool PriorityOnly) {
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
              if (fixedOperand(*Inst, O) || fixedDagShiftOperand(*Inst, O) ||
                  foldedConstICmpOperand(*Inst, O, FoldConstICmp))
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
              if (fixedOperand(*Cur, O) || fixedDagShiftOperand(*Cur, O) ||
                  foldedConstICmpOperand(*Cur, O, FoldConstICmp))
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
        if (PriorityOnly && !IsPriorityCluster(Cluster, Root))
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
            if (fixedOperand(*Inst, O) || fixedDagShiftOperand(*Inst, O) ||
                foldedConstICmpOperand(*Inst, O, FoldConstICmp))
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
        bool DagHasIntegrity = false;
        for (size_t I = 0; I != Desc.Ops.size(); ++I) {
          Instruction *Inst = Desc.Ops[I].Inst;
          if (EnableHandlerDiversify &&
              isDiversifiableBinary(*Inst, Defined, /*AllowFreeze=*/true))
            DivCandidates.push_back(I);
          if (EnableHandlerNonlinear &&
              isCubicEqICmp(*Inst, Defined, /*AllowFreeze=*/true))
            Desc.Ops[I].CubicICmp = true;
          if (shouldCheckEqIntegrity(*Inst)) {
            Desc.Ops[I].CheckIntegrity = true;
            DagHasIntegrity = true;
          }
        }
        SmallVector<size_t, 2> ChosenDiv;
        if (!DivCandidates.empty()) {
          // Diversifying the output-facing binary op per SuperDag preserves
          // nonlinear masked coverage on every DAG handler while avoiding
          // redundant double quadratic/cubic MBA expansion inside multi-op DAGs.
          ChosenDiv.push_back(DivCandidates.back());
        }
        for (size_t Idx : ChosenDiv)
          Desc.Ops[Idx].Diversify = true;

        auto FindMatchingHandler = [&]() -> unsigned {
          for (unsigned H = 0; H != Handlers.size(); ++H) {
            if (Handlers[H].K == Kind::SuperDag &&
                sameSuperDag(Handlers[H].Dag, Desc, FoldConstICmp))
              return H;
          }
          return static_cast<unsigned>(Handlers.size());
        };
        unsigned H = FindMatchingHandler();
        if (H == Handlers.size()) {
          if (SuperDagHandlerCount >= MaxSuperDagHandlers)
            continue;
          if (DagHasIntegrity &&
              IntegrityCheckHandlers >= MaxIntegrityCheckHandlers) {
            for (DagOp &Op : Desc.Ops)
              Op.CheckIntegrity = false;
            DagHasIntegrity = false;
            H = FindMatchingHandler();
          }
          unsigned OpsNeeded = static_cast<unsigned>(ChosenDiv.size());
          if (H == Handlers.size() && OpsNeeded > 0 &&
              DiversifiedOps + OpsNeeded > maxDiversifiedOps()) {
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
            NewH.CheckIntegrity = DagHasIntegrity;
            NewH.Dag = std::move(Desc);
            Handlers.push_back(std::move(NewH));
            ++SuperDagHandlerCount;
            ++SuperinstructionHandlers;
            if (DagHasIntegrity)
              ++IntegrityCheckHandlers;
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
    };
    ScanBlocks(/*PriorityOnly=*/true);
    ScanBlocks(/*PriorityOnly=*/false);
  }

  void selectSuperinstructions() {
    for (BasicBlock &BB : F) {
      for (Instruction &I : BB) {
        if (Superinstructions - SuperDagCount >= MaxSuperinstructions)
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
        bool CheckInt = false;
        if (EnableHandlerDiversify && K == Kind::SuperBinary) {
          DivFirst = isDiversifiableBinary(I, Defined, EnableOpaqueDispatch);
          DivSecond =
              isDiversifiableBinary(*Second, Defined, EnableOpaqueDispatch);
        } else if (K == Kind::SuperBranch || K == Kind::SuperSelect) {
          if (EnableHandlerNonlinear)
            CubicCmp = isCubicEqICmp(I, Defined, EnableOpaqueDispatch);
          CheckInt = shouldCheckEqIntegrity(I);
        }
        auto FindSuperMatch = [&]() -> unsigned {
          for (unsigned E = 0; E != Handlers.size(); ++E) {
            const Handler &Old = Handlers[E];
            if (Old.K == K && Old.Forward == Forward &&
                Old.DiversifyFirst == DivFirst &&
                Old.DiversifySecond == DivSecond &&
                Old.CubicICmp == CubicCmp &&
                Old.CheckIntegrity == CheckInt &&
                sameOperation(*Old.Source, I, FoldConstICmp) &&
                sameOperation(*Old.Second, *Second, FoldConstICmp))
              return E;
          }
          return static_cast<unsigned>(Handlers.size());
        };
        unsigned H = FindSuperMatch();
        if (H == Handlers.size()) {
          if (SuperinstructionHandlers - SuperDagHandlerCount >=
              MaxSuperinstructionHandlers)
            continue;
          if (CheckInt && IntegrityCheckHandlers >= MaxIntegrityCheckHandlers) {
            CheckInt = false;
            H = FindSuperMatch();
          }
          unsigned OpsNeeded = unsigned(DivFirst) + unsigned(DivSecond);
          if (H == Handlers.size() && OpsNeeded > 0 &&
              DiversifiedOps + OpsNeeded > maxDiversifiedOps()) {
            if (DivFirst && DivSecond &&
                DiversifiedOps + 1 <= maxDiversifiedOps()) {
              DivSecond = false;
              OpsNeeded = 1;
            } else {
              DivFirst = false;
              DivSecond = false;
              OpsNeeded = 0;
            }
            H = FindSuperMatch();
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
            NewH.CheckIntegrity = CheckInt;
            Handlers.push_back(std::move(NewH));
            ++SuperinstructionHandlers;
            if (CheckInt)
              ++IntegrityCheckHandlers;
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
          if (!EnableOpaqueDispatch)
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
                     (EnableOpaqueDispatch && isa<FreezeInst>(I)) ||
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

    auto EmitOpaquePhiEdge = [&](BasicBlock *From, BasicBlock *To,
                                 bool InlineCurrent,
                                 unsigned &OutStartPC) -> Reason {
      struct PhiMove {
        PHINode *Phi;
        Type *Ty;
        Register Src;
        Register Dst;
      };
      SmallVector<PhiMove, 8> Moves;
      for (PHINode &Phi : To->phis()) {
        Register Src = reg(Phi.getIncomingValueForBlock(From));
        if (Failure != Success)
          return Failure;
        Register Dst = reg(&Phi);
        if (Failure != Success)
          return Failure;
        if (Src.Pool == Dst.Pool && Src.Index == Dst.Index)
          continue;
        Moves.push_back({&Phi, Phi.getType(), Src, Dst});
      }
      if (Moves.empty()) {
        if (InlineCurrent) {
          if (1 > MaxRecords - Records.size())
            return BytecodeBudget;
          unsigned R = append(handler(Kind::Jump));
          Edges.push_back({From, To, R, 2, false});
          OutStartPC = R;
        } else {
          OutStartPC = BlockPC.lookup(To);
        }
        return Success;
      }
      bool HasConflict = false;
      if (Moves.size() > 1) {
        for (size_t I = 0; I != Moves.size() && !HasConflict; ++I) {
          for (size_t J = 0; J != Moves.size(); ++J) {
            if (I != J && Moves[I].Src.Pool == Moves[J].Dst.Pool &&
                Moves[I].Src.Index == Moves[J].Dst.Index) {
              HasConflict = true;
              break;
            }
          }
        }
      }
      OutStartPC = static_cast<unsigned>(Records.size());
      if (!HasConflict) {
        if (Moves.size() > MaxRecords - Records.size())
          return BytecodeBudget;
        for (size_t I = 0; I + 1 < Moves.size(); ++I)
          copy(Moves[I].Ty, Moves[I].Src, Moves[I].Dst);
        const PhiMove &Last = Moves.back();
        unsigned LastR = copyJump(Last.Ty, Last.Src, Last.Dst);
        if (InlineCurrent)
          Edges.push_back({From, To, LastR, 3, false});
        else
          Records[LastR].Words[3] = BlockPC.lookup(To);
        return Success;
      }
      unsigned Needed = static_cast<unsigned>(Moves.size() * 2);
      if (Needed > MaxRecords - Records.size())
        return BytecodeBudget;
      for (const PhiMove &M : Moves) {
        auto It = Scratch.find(M.Phi);
        Register SReg;
        if (It == Scratch.end()) {
          SReg = allocate(M.Ty);
          if (Failure != Success)
            return Failure;
          Scratch.insert({M.Phi, SReg});
        } else {
          SReg = It->second;
        }
        copy(M.Ty, M.Src, SReg);
      }
      for (size_t I = 0; I + 1 < Moves.size(); ++I)
        copy(Moves[I].Ty, Scratch.lookup(Moves[I].Phi), Moves[I].Dst);
      const PhiMove &Last = Moves.back();
      unsigned LastR = copyJump(Last.Ty, Scratch.lookup(Last.Phi), Last.Dst);
      if (InlineCurrent)
        Edges.push_back({From, To, LastR, 3, false});
      else
        Records[LastR].Words[3] = BlockPC.lookup(To);
      return Success;
    };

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
          if (!foldedConstICmpOperand(I, 0, FoldConstICmp))
            Records[R].Words[2] = reg(I.getOperand(0)).Index;
          if (!foldedConstICmpOperand(I, 1, FoldConstICmp))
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
          if (EnableOpaqueDispatch && !B->getSuccessor()->phis().empty()) {
            unsigned IgnoredPC = 0;
            Reason ER =
                EmitOpaquePhiEdge(&BB, B->getSuccessor(), true, IgnoredPC);
            if (ER != Success)
              return ER;
          } else {
            unsigned R = append(handler(Kind::Jump));
            Edges.push_back({&BB, B->getSuccessor(), R, 2});
          }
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
            bool LoopFree = !LoopBlocks.contains(&BB);
            auto *SelITy = dyn_cast<IntegerType>(Ty);
            unsigned SelW = SelITy ? SelITy->getBitWidth() : 0;
            for (auto Case : S->cases()) {
              uint64_t Bits = Case.getCaseValue()->getValue().getZExtValue();
              if (FoldConstICmp && LoopFree && (SelW == 32 || SelW == 64) &&
                  lyra::pfEligibleConstant(SelW, Bits) &&
                  SwitchPfEntries.size() < 8) {
                unsigned PfIdx = static_cast<unsigned>(SwitchPfEntries.size());
                SwitchPfEntries.push_back({Bits, SelW});
                unsigned H = handler(Kind::SwitchCasePf, nullptr, Ty);
                unsigned R = append(H);
                Records[R].Words[2] = Selector.Index;
                Records[R].Words[3] = PfIdx;
                Records[R].Words[4] = 0;
                Edges.push_back({&BB, Case.getCaseSuccessor(), R, 5});
                Records[R].Words[6] = R + 1;
              } else {
                unsigned H = handler(Kind::SwitchCase, nullptr, Ty);
                unsigned R = append(H);
                Records[R].Words[2] = Selector.Index;
                Records[R].Words[3] = static_cast<uint32_t>(Bits);
                Records[R].Words[4] = static_cast<uint32_t>(Bits >> 32);
                Edges.push_back({&BB, Case.getCaseSuccessor(), R, 5});
                Records[R].Words[6] = R + 1;
              }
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
                                isCubicEqICmp(I, Defined, EnableOpaqueDispatch),
                            shouldCheckEqIntegrity(I));
          unsigned R = append(HIdx);
          if (Handlers[HIdx].DiversifyFirst)
            ++DiversifiedSites;
          if (!I.getType()->isVoidTy())
            Records[R].Words[1] = reg(&I).Index;
          for (unsigned O = 0; O != I.getNumOperands(); ++O)
            if (!fixedIntrinsicOperand(I, O) &&
                !foldedConstICmpOperand(I, O, FoldConstICmp))
              Records[R].Words[2 + O] = reg(I.getOperand(O)).Index;
        }
        if (Failure != Success)
          return Failure;
      }
    }

    for (const Edge &E : Edges) {
      if (!E.EmitPhis || E.To->phis().empty()) {
        Records[E.RecordIndex].Words[E.Word] = BlockPC.lookup(E.To);
        continue;
      }
      if (EnableOpaqueDispatch) {
        unsigned StartPC = 0;
        Reason ER = EmitOpaquePhiEdge(E.From, E.To, false, StartPC);
        if (ER != Success)
          return ER;
        Records[E.RecordIndex].Words[E.Word] = StartPC;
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
    compactRegisters();
    if (Slots > MaxRegisters)
      return RegisterBudget;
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
        if ((!foldedConstICmpOperand(*H.Source, 0, FoldConstICmp) &&
             !ValidReg(H.Source->getOperand(0)->getType(), R.Words[2])) ||
            (!foldedConstICmpOperand(*H.Source, 1, FoldConstICmp) &&
             !ValidReg(H.Source->getOperand(1)->getType(), R.Words[3])))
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
              !foldedConstICmpOperand(*H.Source, O, FoldConstICmp) &&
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
      case Kind::CopyJump:
        if (!ValidReg(H.Ty, R.Words[1]) || !ValidReg(H.Ty, R.Words[2]) ||
            R.Words[3] >= Records.size())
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
      case Kind::SwitchCasePf: {
        auto *Ty = dyn_cast<IntegerType>(H.Ty);
        if (!Ty || (Ty->getBitWidth() != 32 && Ty->getBitWidth() != 64) ||
            !ValidReg(Ty, R.Words[2]) ||
            R.Words[3] >= SwitchPfEntries.size() ||
            R.Words[5] >= Records.size() || R.Words[6] >= Records.size())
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
              : B.CreateMul(BoolVal,
                            Width <= 64
                                ? ConstantInt::get(Ty, Norm)
                                : ConstantInt::getSigned(Ty, Coeffs[Mask]));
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
            : B.CreateMul(BoolVal,
                          Width <= 64
                              ? ConstantInt::get(Ty, Norm)
                              : ConstantInt::getSigned(Ty, Coeffs[Mask]));
    Sum = Sum ? B.CreateAdd(Sum, Term) : Term;
  }
  return Sum;
}

struct Candidate {
  Function *Body = nullptr;
  Function *CreatedPfHelper = nullptr;
  unsigned TrapdoorSites = 0;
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
    if (CreatedPfHelper && CreatedPfHelper->use_empty())
      CreatedPfHelper->eraseFromParent();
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
  uint64_t StorMul64 = 1;
  uint64_t RegAdd64 = 0;
  uint64_t RegMixMul64 = 1;
  uint64_t AffA64 = 1;
  uint64_t AffAInv64 = 1;
  uint64_t FeistelMul64 = 1;
  uint64_t RegStepMul64 = 1;
  uint64_t InitStepXor64 = 0;
  uint64_t TagMul64 = 1;
  uint32_t TagCheckPhase = 6;
  constexpr uint32_t TagCheckMask = 255;
  SmallVector<uint64_t, 16> TagPoolSalts(P.Pools.size(), 0);
  auto IsAffType = [&](Type *Ty) -> bool {
    return UseRegMask && Ty->isIntegerTy() &&
           cast<IntegerType>(Ty)->getBitWidth() >= 2;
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
      StorMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (StorMul64 == 1 || StorMul64 == RegMul64)
        StorMul64 = (RegMul64 + 4) | UINT64_C(1);
      if (StorMul64 == 1)
        StorMul64 = 9;
      RegAdd64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      RegMixMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (RegMixMul64 == 1)
        RegMixMul64 = 5;
      AffA64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (AffA64 == 1 || AffA64 == RegMul64)
        AffA64 = (RegMul64 + 2) | UINT64_C(1);
      if (AffA64 == 1)
        AffA64 = 7;
      AffAInv64 = invMod2W(AffA64, ~UINT64_C(0));
      FeistelMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (FeistelMul64 == 1)
        FeistelMul64 = 0x9e3779b97f4a7c15ULL;
      RegStepMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (RegStepMul64 == 1)
        RegStepMul64 = 13;
      InitStepXor64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      TagMul64 = nextRandom(OpaqueSeed) | UINT64_C(1);
      if (TagMul64 == 1)
        TagMul64 = 0xbf58476d1ce4e5b9ULL;
      TagCheckPhase = 5u + (static_cast<uint32_t>(nextRandom(OpaqueSeed)) & 15u);
      for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx)
        TagPoolSalts[PoolIdx] = nextRandom(OpaqueSeed) | UINT64_C(1);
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
        if (!foldedConstICmpOperand(*H.Source, 0, P.FoldConstICmp))
          R.Words[2] = PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, P.FoldConstICmp))
          R.Words[3] = PermuteSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] = PermuteSlot(H.Second->getType(), R.Words[4]);
        R.Words[5] = PermuteSlot(H.Second->getType(), R.Words[5]);
        break;
      case Kind::SuperBranch:
        if (!foldedConstICmpOperand(*H.Source, 0, P.FoldConstICmp))
          R.Words[2] = PermuteSlot(H.Source->getOperand(0)->getType(), R.Words[2]);
        if (!foldedConstICmpOperand(*H.Source, 1, P.FoldConstICmp))
          R.Words[3] = PermuteSlot(H.Source->getOperand(1)->getType(), R.Words[3]);
        R.Words[4] = EncodePhysPc(LogToPhys[R.Words[4]]);
        R.Words[5] = EncodePhysPc(LogToPhys[R.Words[5]]);
        break;
      case Kind::Operation:
        if (!H.Source->getType()->isVoidTy())
          R.Words[1] = PermuteSlot(H.Source->getType(), R.Words[1]);
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!fixedIntrinsicOperand(*H.Source, O) &&
              !foldedConstICmpOperand(*H.Source, O, P.FoldConstICmp))
            R.Words[2 + O] =
                PermuteSlot(H.Source->getOperand(O)->getType(), R.Words[2 + O]);
        break;
      case Kind::Copy:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        break;
      case Kind::CopyJump:
        R.Words[1] = PermuteSlot(H.Ty, R.Words[1]);
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
        R.Words[3] = EncodePhysPc(LogToPhys[R.Words[3]]);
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
          uint64_t Scaled = (Imm ^ AffA64) & Mask;
          R.Words[3] = static_cast<uint32_t>(Scaled);
          R.Words[4] = static_cast<uint32_t>(Scaled >> 32);
        }
        R.Words[5] = EncodePhysPc(LogToPhys[R.Words[5]]);
        R.Words[6] = EncodePhysPc(LogToPhys[R.Words[6]]);
        break;
      case Kind::SwitchCasePf:
        R.Words[2] = PermuteSlot(H.Ty, R.Words[2]);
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
      uint32_t NextEnc =
          H.K == Kind::CopyJump
              ? R.Words[3]
              : (HasFallthrough
                     ? EncodePhysPc(LogToPhys[LogIdx + 1])
                     : static_cast<uint32_t>(nextRandom(OpaqueSeed)));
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
                                P.Name + ".lyra.vm.bytecode");
  Out.Code->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
  Out.Code->setAlignment(Align(4));
  ArrayType *NextTy = nullptr;
  if (P.EnableOpaqueDispatch) {
    NextTy = ArrayType::get(I32, NumRecords);
    Out.NextTable = new GlobalVariable(
        M, NextTy, true, GlobalValue::PrivateLinkage,
        ConstantArray::get(NextTy, NextWords), P.Name + ".lyra.vm.next");
    Out.NextTable->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    Out.NextTable->setAlignment(Align(4));
  }
  ArrayType *HandlerTblTy = nullptr;
  if (UseIndirectDispatch) {
    Type *PtrTy = PointerType::get(C, 0);
    HandlerTblTy = ArrayType::get(PtrTy, HandlerTableLen);
    Out.HandlerTable = new GlobalVariable(
        M, HandlerTblTy, true, GlobalValue::PrivateLinkage, nullptr,
        P.Name + ".lyra.vm.handlers");
    Out.HandlerTable->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    Out.HandlerTable->setAlignment(M.getDataLayout().getPointerABIAlignment(0));
    Out.HandlerSlots.assign(HandlerTableLen, nullptr);
  }
  Out.Body = Function::Create(F.getFunctionType(), GlobalValue::InternalLinkage,
                              F.getAddressSpace(),
                              P.Name + ".lyra.vm.candidate", &M);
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
    if (UseRegMask && Pool.Ty->isIntegerTy()) {
      IntegerType *NTy =
          cast<IntegerType>(Pool.Ty)->getBitWidth() > 32
              ? I64
              : cast<IntegerType>(I32);
      uint32_t NSize = 1;
      while (NSize < Pool.Count)
        NSize <<= 1;
      Storage.push_back(B.CreateAlloca(ArrayType::get(Pool.Ty, NSize),
                                       nullptr, "vm.registers"));
      NonceStorage.push_back(B.CreateAlloca(ArrayType::get(NTy, NSize),
                                            nullptr, "vm.nonces"));
      NoncePoolMask.push_back(NSize - 1);
    } else {
      Storage.push_back(B.CreateAlloca(ArrayType::get(Pool.Ty, Pool.Count),
                                       nullptr, "vm.registers"));
      NonceStorage.push_back(nullptr);
      NoncePoolMask.push_back(0);
    }
  }
  AllocaInst *StepCell =
      UseRegMask ? B.CreateAlloca(I64, nullptr, "vm.rm.step") : nullptr;
  AllocaInst *TagCell =
      UseRegMask ? B.CreateAlloca(I64, nullptr, "vm.tag.acc") : nullptr;
  SmallVector<Instruction *, 8> ClonedAllocas;
  ClonedAllocas.reserve(P.Allocas.size());
  for (AllocaInst *A : P.Allocas) {
    Instruction *Clone = A->clone();
    Clone->setDebugLoc(DebugLoc());
    Clone->dropDbgRecords();
    B.Insert(Clone);
    ClonedAllocas.push_back(Clone);
  }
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
  Function *SwPfFn = nullptr;
  GlobalVariable *SwParamTbl = nullptr;
  ArrayType *SwParamTblTy = nullptr;
  GlobalVariable *SwP0Tbl = nullptr;
  ArrayType *SwP0TblTy = nullptr;
  Value *SwP0KeyVal = nullptr;
  if (!P.SwitchPfEntries.empty()) {
    bool CreatedPf = false;
    SwPfFn = lyra::getOrCreatePointFunctionHelper(M, CreatedPf);
    if (SwPfFn) {
      if (CreatedPf)
        Out.CreatedPfHelper = SwPfFn;
      uint64_t SwitchPfSeed = Seed ^ UINT64_C(0x564d535750463133);
      uint64_t SwP0Key = nextRandom(KeySeed) | UINT64_C(1);
      SmallVector<Constant *, 8> SwParamPtrs;
      SmallVector<Constant *, 8> SwP0Vals;
      SwParamPtrs.reserve(P.SwitchPfEntries.size());
      SwP0Vals.reserve(P.SwitchPfEntries.size());
      for (unsigned I = 0; I != P.SwitchPfEntries.size(); ++I) {
        const SwitchPfEntry &E = P.SwitchPfEntries[I];
        uint64_t Mask = E.Width == 64 ? ~UINT64_C(0) : UINT64_C(0xffffffff);
        uint64_t P0 = 0;
        std::array<uint64_t, lyra::kPfTableWords> Table{};
        lyra::pfBuildParams(E.TargetBits & Mask, SwitchPfSeed, P0, Table);
        GlobalVariable *ParamGV = lyra::pfCreateParamGlobal(
            M, P.Name + ".lyra.pf.sw." + std::to_string(I), Table);
        Out.ExtraGlobals.push_back(ParamGV);
        SwParamPtrs.push_back(ParamGV);
        SwP0Vals.push_back(ConstantInt::get(I64, P0 ^ SwP0Key));
        ++Out.TrapdoorSites;
        if (P.EnableKeyedBytecode && CanBarrier)
          ++P.BlindedVmConstants;
      }
      SwParamTblTy =
          ArrayType::get(PointerType::get(C, 0), SwParamPtrs.size());
      SwParamTbl = new GlobalVariable(
          M, SwParamTblTy, true, GlobalValue::PrivateLinkage,
          ConstantArray::get(SwParamTblTy, SwParamPtrs),
          P.Name + ".lyra.pf.swtbl");
      SwParamTbl->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
      SwParamTbl->setAlignment(M.getDataLayout().getPointerABIAlignment(0));
      Out.ExtraGlobals.push_back(SwParamTbl);

      SwP0TblTy = ArrayType::get(I64, SwP0Vals.size());
      SwP0Tbl = new GlobalVariable(M, SwP0TblTy, true,
                                   GlobalValue::PrivateLinkage,
                                   ConstantArray::get(SwP0TblTy, SwP0Vals),
                                   P.Name + ".lyra.pf.swp0");
      SwP0Tbl->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
      SwP0Tbl->setAlignment(Align(8));
      Out.ExtraGlobals.push_back(SwP0Tbl);

      SwP0KeyVal = emitBlindedInt(B, I64, SwP0Key, KeySeed, "vm.pf.swk.op",
                                  "vm.pf.swk");
    }
  }
  Value *RegStepMulVal = nullptr;
  Value *TagMulVal = nullptr;
  SmallVector<Value *, 16> TagPoolSaltVals(P.Pools.size(), nullptr);
  SmallVector<Value *, 16> TagStorSaltVals(P.Pools.size(), nullptr);
  Value *RegSalt32 = nullptr;
  Value *RegSaltShr32 = nullptr;
  Value *RegMul32 = nullptr;
  Value *StorMul32 = nullptr;
  Value *RegAdd32 = nullptr;
  Value *AffA32 = nullptr;
  Value *AffAInv32 = nullptr;
  Value *FeistelMul32 = nullptr;
  if (UseRegMask) {
    Value *RegKeyVal = emitBlindedInt(B, I64, RegKey64, KeySeed,
                                      "vm.rm.key.opaque", "vm.rm.key");
    RegMulVal = emitBlindedInt(B, I64, RegMul64, KeySeed,
                               "vm.rm.mul.opaque", "vm.rm.mul");
    Value *StorMulVal = emitBlindedInt(B, I64, StorMul64, KeySeed,
                                       "vm.rm.stmul.opaque", "vm.rm.stmul");
    RegAddVal = emitBlindedInt(B, I64, RegAdd64, KeySeed,
                               "vm.rm.add.opaque", "vm.rm.add");
    AffAVal = emitBlindedInt(B, I64, AffA64, KeySeed,
                             "vm.aff.a.opaque", "vm.aff.a");
    AffAInvVal = emitBlindedInt(B, I64, AffAInv64, KeySeed,
                                "vm.aff.ai.opaque", "vm.aff.ai");
    FeistelMulVal = emitBlindedInt(B, I64, FeistelMul64, KeySeed,
                                   "vm.rm.fmul.opaque", "vm.rm.fmul");
    RegStepMulVal = emitBlindedInt(B, I64, RegStepMul64, KeySeed,
                                   "vm.rm.smul.opaque", "vm.rm.smul");
    TagMulVal = emitBlindedInt(B, I64, TagMul64, KeySeed,
                               "vm.tag.mul.opaque", "vm.tag.mul");
    for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
      if (NonceStorage[PoolIdx]) {
        TagPoolSaltVals[PoolIdx] = emitBlindedInt(
            B, I64, TagPoolSalts[PoolIdx], KeySeed, "vm.tag.ps.opaque",
            "vm.tag.ps");
      }
    }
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
    for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
      if (NonceStorage[PoolIdx]) {
        Value *BaseSalt = TagPoolSaltVals[PoolIdx];
        TagPoolSaltVals[PoolIdx] =
            B.CreateXor(BaseSalt, RegSaltShrVal, "vm.tag.nsalt");
        TagStorSaltVals[PoolIdx] =
            B.CreateXor(BaseSalt, RegSaltVal, "vm.tag.ssalt");
      }
    }
    RegSalt32 = B.CreateTrunc(RegSaltVal, I32, "vm.rm.s32");
    RegSaltShr32 = B.CreateTrunc(RegSaltShrVal, I32, "vm.rm.s13.32");
    RegMul32 = B.CreateTrunc(RegMulVal, I32, "vm.rm.m32");
    StorMul32 = B.CreateTrunc(StorMulVal, I32, "vm.rm.stm32");
    RegAdd32 = B.CreateTrunc(RegAddVal, I32, "vm.rm.a32");
    AffA32 = B.CreateTrunc(AffAVal, I32, "vm.aff.a32");
    AffAInv32 = B.CreateTrunc(AffAInvVal, I32, "vm.aff.ai32");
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
    return ParamTy(AffAInvVal, AffAInv32, Ty, "vm.aff.ai.ty");
  };
  auto ComputeSlotKey = [&](bool Wide, Value *PhysIndex,
                            Value **OutTerm = nullptr) -> Value * {
    Value *Idx = Wide ? B.CreateZExt(PhysIndex, I64, "vm.rm.idx") : PhysIndex;
    Value *Term = B.CreateMul(Idx, Wide ? RegMulVal : RegMul32, "vm.rm.term");
    if (OutTerm)
      *OutTerm = Term;
    Value *Biased = B.CreateAdd(Term, Wide ? RegAddVal : RegAdd32, "vm.rm.bias");
    return B.CreateXor(Biased, Wide ? RegSaltVal : RegSalt32, "vm.rm.sk");
  };
  // Invocation-dynamic bijective nonce slot index:
  //   n_idx = ((PhysIndex * RegMul + RegAdd) ^ RegSalt) & (NSize - 1)
  // Zero memory loads and collision-free across all slots because RegMul is odd
  // and NSize is a power of 2 >= Count.
  auto NonceIndexFromKey32 = [&](unsigned PoolIdx, Value *Key32) -> Value * {
    uint32_t Mask = NoncePoolMask[PoolIdx];
    if (Mask == 0)
      return B.getInt32(0);
    return B.CreateAnd(Key32, B.getInt32(Mask), "vm.nperm");
  };
  // Independent invocation-dynamic bijective storage slot index:
  //   s_idx = (trunc(SlotKey) * StorMul32 + RegSaltShr32) & (NSize - 1)
  // Collision-free on power-of-2 Storage[PoolIdx] because StorMul32 is odd,
  // breaking static PhysIndex-to-Storage[i] layout and decoupling Storage from
  // NonceStorage physical positions.
  auto StorageIndexFromKey32 = [&](unsigned PoolIdx, Value *Key32) -> Value * {
    uint32_t Mask = NoncePoolMask[PoolIdx];
    if (Mask == 0)
      return B.getInt32(0);
    Value *Mix = B.CreateAdd(B.CreateMul(Key32, StorMul32, "vm.sperm.m"),
                             RegSaltShr32, "vm.sperm.a");
    return B.CreateAnd(Mix, B.getInt32(Mask), "vm.sperm");
  };
  auto NonceAddressAt = [&](unsigned PoolIdx, Value *NIdx) -> Value * {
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
    Value *AddM;
    Value *BNT;
    Value *CurStep;
    Value *SlotKey;
    Value *IdxMul;
  };
  Value *DispatchPcMix64 = nullptr;
  Value *DispatchPcMix32 = nullptr;
  Value *DispatchCommitMask64 = nullptr;
  Value *DispatchCommitMask32 = nullptr;
  // Nonlinear mixed Boolean + Additive per-write slot mask derived from
  // `(BNT, SlotKey)` without extra memory:
  //   AddM = trunc(BNT * SlotKey)
  // Storage holds X = ((x ^ BNT) + AddM) * AffA (for W > 1; x ^ B_1 for W == 1).
  auto DeriveSlotMasks = [&](Type *Ty, Value *BNT,
                             Value *SlotKey) -> std::pair<Value *, Value *> {
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    if (W == 1)
      return {TruncOrSame(BNT, Ty, "vm.aff.b"), nullptr};
    Value *Mix = B.CreateMul(BNT, SlotKey, "vm.rm.mm");
    return {TruncOrSame(BNT, Ty, "vm.aff.b"),
            TruncOrSame(Mix, Ty, "vm.rm.addm")};
  };
  // Storage[StorageIndex] holds:
  //   X = (rotl(x ^ XorM, trunc(BNT ^ SlotKey)) + AddM) * AffA
  // (for W in {8,16,32,64}; without rotl for other W > 1; x ^ B_1 for W == 1).
  // NonceStorage[SlotKey & Mask] holds (BNT + SlotKey) ^ H(X), where
  // SlotKey = (PhysIndex * RegMul + RegAdd) ^ RegSalt.
  // Returns Boolean share {V, XorM} with V ^ XorM == x directly, with zero A2B loops.
  auto ReadAff = [&](Type *Ty,
                     Value *Index) -> std::pair<Value *, Value *> {
    unsigned N = PoolIndex(Ty);
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    bool Wide = W > 32;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *SlotKey = ComputeSlotKey(Wide, Index);
    Value *Key32 = TruncOrSame(SlotKey, I32, "vm.perm.k32");
    Value *SIdx = StorageIndexFromKey32(N, Key32);
    Value *X = B.CreateLoad(Ty, Address(Ty, SIdx), "vm.value");
    Value *RawB = B.CreateLoad(
        NTy, NonceAddressAt(N, NonceIndexFromKey32(N, Key32)), "vm.rm.rb");
    Value *H = ComputeFeistelHash(X, Wide);
    Value *Unh = B.CreateXor(RawB, H, "vm.rm.bunh");
    Value *BNT = B.CreateSub(Unh, SlotKey, "vm.rm.bnt");
    auto [XorM, AddM] = DeriveSlotMasks(Ty, BNT, SlotKey);
    Value *V =
        W > 1 ? B.CreateSub(B.CreateMul(X, AffAInv(Ty), "vm.rm.unmul"), AddM,
                            "vm.rm.unadd")
              : X;
    if (W == 8 || W == 16 || W == 32 || W == 64) {
      Value *Rot = TruncOrSame(B.CreateXor(BNT, SlotKey, "vm.rm.rk"), Ty,
                               "vm.rm.rot");
      Function *FshrFn =
          Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshr, {Ty});
      V = B.CreateCall(FshrFn, {V, V, Rot}, "vm.rm.rdec");
    }
    return {V, XorM};
  };
  // Allocates a fresh rolling offset BNT coupled to StepCell, per-slot SlotKey,
  // and current dispatch PcKey; NonceStorage is committed in FinishWriteX after
  // X is known so H(X) nonlinearly couples Storage and Nonce.
  auto BeginWriteB = [&](Type *Ty, Value *Index, bool IsInit) -> AffWrite {
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    bool Wide = W > 32;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *IdxMul = nullptr;
    Value *SlotKey = ComputeSlotKey(Wide, Index, &IdxMul);
    Value *CurStep = nullptr;
    Value *BNT = nullptr;
    if (IsInit) {
      Value *InitMix = B.CreateXor(
          RegSaltVal, ConstantInt::get(I64, nextRandom(OpaqueSeed)),
          "vm.rm.init.b");
      BNT = TruncOrSame(InitMix, NTy, "vm.rm.bnt");
    } else {
      CurStep = B.CreateLoad(I64, StepCell, "vm.rm.step.cur");
      Value *StepSlot = B.CreateXor(TruncOrSame(CurStep, NTy, "vm.rm.st"),
                                    SlotKey, "vm.rm.ss");
      Value *PcMix = Wide
                         ? (DispatchPcMix64 ? DispatchPcMix64 : RegSaltShrVal)
                         : (DispatchPcMix32 ? DispatchPcMix32 : RegSaltShr32);
      BNT = B.CreateAdd(StepSlot, PcMix, "vm.rm.bnt");
    }
    auto [XorM, AddM] = DeriveSlotMasks(Ty, BNT, SlotKey);
    return {XorM, AddM, BNT, CurStep, SlotKey, IdxMul};
  };
  // Nonlinear, position-dependent, invocation-keyed slot integrity hash over
  // BOTH NonceStorage and Storage:
  //   TagTerm(v, idx, salt) = v * ((v ^ (salt + zext(idx))) | 1) (mod 2^64).
  // Identically 0 when v == 0 so zero-initialized pools start at TagCell == 0.
  auto EmitTagTerm = [&](Value *Val64, Value *Idx32, Value *Salt) -> Value * {
    Value *PosMix = B.CreateAdd(Salt, B.CreateZExt(Idx32, I64, "vm.tag.i64"),
                                "vm.tag.pm");
    Value *Factor = B.CreateOr(B.CreateXor(Val64, PosMix, "vm.tag.vx"),
                               ConstantInt::get(I64, 1), "vm.tag.fac");
    return B.CreateMul(Val64, Factor, "vm.tag.term");
  };
  // Periodic integrity check over NonceStorage and Storage in a single loop
  // per pool, invoked every 16 dispatches inside vm.dispatch so any mid-
  // execution forgery of either Storage or NonceStorage (or slot swapping)
  // corrupts dispatch.
  auto EmitTagDelta = [&]() -> Value * {
    Value *Acc = ConstantInt::get(I64, 0);
    for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
      if (!NonceStorage[PoolIdx])
        continue;
      uint32_t NSize = NoncePoolMask[PoolIdx] + 1;
      auto *ArrTy = cast<ArrayType>(NonceStorage[PoolIdx]->getAllocatedType());
      Type *NTy = ArrTy->getElementType();
      auto *SArrTy = cast<ArrayType>(Storage[PoolIdx]->getAllocatedType());
      Type *STy = SArrTy->getElementType();
      BasicBlock *PreBB = B.GetInsertBlock();
      BasicBlock *LoopBB = BasicBlock::Create(C, "vm.tag.loop", &T);
      BasicBlock *ExitBB = BasicBlock::Create(C, "vm.tag.exit", &T);
      B.CreateBr(LoopBB);
      B.SetInsertPoint(LoopBB);
      PHINode *IdxPhi = B.CreatePHI(I32, 2, "vm.tag.i");
      PHINode *AccPhi = B.CreatePHI(I64, 2, "vm.tag.a");
      IdxPhi->addIncoming(B.getInt32(0), PreBB);
      AccPhi->addIncoming(Acc, PreBB);
      Value *SB = B.CreateLoad(
          NTy,
          B.CreateInBoundsGEP(ArrTy, NonceStorage[PoolIdx],
                              {B.getInt32(0), IdxPhi}, "vm.tag.np"),
          "vm.tag.bv");
      Value *B64 = NTy == I64 ? SB : B.CreateZExt(SB, I64, "vm.tag.b");
      Value *NTerm = EmitTagTerm(B64, IdxPhi, TagPoolSaltVals[PoolIdx]);
      Value *SX = B.CreateLoad(
          STy,
          B.CreateInBoundsGEP(SArrTy, Storage[PoolIdx],
                              {B.getInt32(0), IdxPhi}, "vm.tag.sp"),
          "vm.tag.xv");
      Value *X64 = STy == I64 ? SX : B.CreateZExt(SX, I64, "vm.tag.x");
      Value *STerm = EmitTagTerm(X64, IdxPhi, TagStorSaltVals[PoolIdx]);
      Value *NextAcc = B.CreateAdd(
          AccPhi, B.CreateAdd(NTerm, STerm, "vm.tag.sum"), "vm.tag.an");
      Value *NextI = B.CreateAdd(IdxPhi, B.getInt32(1), "vm.tag.in");
      IdxPhi->addIncoming(NextI, LoopBB);
      AccPhi->addIncoming(NextAcc, LoopBB);
      B.CreateCondBr(
          B.CreateICmpEQ(NextI, B.getInt32(NSize), "vm.tag.done"), ExitBB,
          LoopBB);
      B.SetInsertPoint(ExitBB);
      Acc = NextAcc;
    }
    Value *Tracked = B.CreateLoad(I64, TagCell, "vm.tag.exp");
    Value *Diff = B.CreateSub(Acc, Tracked, "vm.tag.diff");
    Value *Prod = B.CreateMul(Diff, TagMulVal, "vm.tag.av");
    return B.CreateXor(
        Prod, B.CreateLShr(Prod, ConstantInt::get(I64, 23), "vm.tag.sh"),
        "vm.tag.delta");
  };
  auto FoldDelta = [&](Value *Delta, Type *Ty) -> Value * {
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    if (W == 1)
      return B.CreateICmpNE(Delta, ConstantInt::get(I64, 0), "vm.tag.nz");
    if (W == 64)
      return Delta;
    if (W > 32)
      return B.CreateTrunc(Delta, Ty, "vm.tag.ft");
    Value *Fold32 = B.CreateXor(
        B.CreateTrunc(Delta, I32, "vm.tag.lo"),
        B.CreateTrunc(
            B.CreateLShr(Delta, ConstantInt::get(I64, 32), "vm.tag.hi"), I32,
            "vm.tag.hit"),
        "vm.tag.f32");
    return TruncOrSame(Fold32, Ty, "vm.tag.ft");
  };
  auto FinishWriteX = [&](Type *Ty, Value *Index, Value *V, Value *BNT,
                          Value *CurStep, bool AdvanceStep,
                          Value *PreSlotKey = nullptr, Value *AddM = nullptr) {
    unsigned N = PoolIndex(Ty);
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    bool Wide = W > 32;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *SlotKey = PreSlotKey ? PreSlotKey : ComputeSlotKey(Wide, Index);
    Value *Key32 = TruncOrSame(SlotKey, I32, "vm.perm.k32");
    Value *SIdx = StorageIndexFromKey32(N, Key32);
    Value *SlotAddr = Address(Ty, SIdx);
    Value *OldX = AdvanceStep ? B.CreateLoad(Ty, SlotAddr, "vm.tag.ox")
                              : nullptr;
    Value *VRot = V;
    if (W == 8 || W == 16 || W == 32 || W == 64) {
      Value *Rot = TruncOrSame(B.CreateXor(BNT, SlotKey, "vm.rm.rk"), Ty,
                               "vm.rm.rot");
      Function *FshlFn =
          Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {Ty});
      VRot = B.CreateCall(FshlFn, {V, V, Rot}, "vm.rm.renc");
    }
    Value *VAdd = (W > 1 && AddM) ? B.CreateAdd(VRot, AddM, "vm.rm.add") : VRot;
    Value *X = W > 1 ? B.CreateMul(VAdd, AffA(Ty), "vm.rm.mul") : VRot;
    Value *FrzX = B.CreateFreeze(X, "vm.rm.x.frz");
    B.CreateStore(FrzX, SlotAddr);
    Value *H = ComputeFeistelHash(FrzX, Wide);
    Value *NIdx = NonceIndexFromKey32(N, Key32);
    Value *NonceAddr = NonceAddressAt(N, NIdx);
    Value *OldB = AdvanceStep ? B.CreateLoad(NTy, NonceAddr, "vm.tag.ob")
                              : nullptr;
    Value *Biased = B.CreateAdd(BNT, SlotKey, "vm.rm.badd");
    Value *StoredB =
        B.CreateFreeze(B.CreateXor(Biased, H, "vm.rm.sb"), "vm.rm.sb.frz");
    B.CreateStore(StoredB, NonceAddr);
    Value *NB64 = StoredB->getType() == I64
                      ? StoredB
                      : B.CreateZExt(StoredB, I64, "vm.tag.nb");
    Value *NX64 =
        FrzX->getType() == I64 ? FrzX : B.CreateZExt(FrzX, I64, "vm.tag.nx");
    Value *NewNTerm = EmitTagTerm(NB64, NIdx, TagPoolSaltVals[N]);
    Value *NewSTerm = EmitTagTerm(NX64, SIdx, TagStorSaltVals[N]);
    Value *DT = nullptr;
    if (OldB) {
      Value *OB64 = OldB->getType() == I64
                        ? OldB
                        : B.CreateZExt(OldB, I64, "vm.tag.ob64");
      Value *OX64 = OldX->getType() == I64
                        ? OldX
                        : B.CreateZExt(OldX, I64, "vm.tag.ox64");
      Value *OldNTerm = EmitTagTerm(OB64, NIdx, TagPoolSaltVals[N]);
      Value *OldSTerm = EmitTagTerm(OX64, SIdx, TagStorSaltVals[N]);
      DT = B.CreateAdd(B.CreateSub(NewNTerm, OldNTerm, "vm.tag.dn"),
                       B.CreateSub(NewSTerm, OldSTerm, "vm.tag.ds"),
                       "vm.tag.dt");
    } else {
      DT = B.CreateAdd(NewNTerm, NewSTerm, "vm.tag.dt");
    }
    Value *CurTag = B.CreateLoad(I64, TagCell, "vm.tag.cur");
    Value *NextTag = B.CreateAdd(CurTag, DT, "vm.tag.next");
    B.CreateStore(NextTag, TagCell);
    if (AdvanceStep) {
      Value *Idx64 = B.CreateZExt(Index, I64, "vm.rm.idx64");
      Value *StateIn = B.CreateAdd(
          B.CreateAdd(NX64, NB64, "vm.rm.xnb"),
          B.CreateAdd(Idx64, NextTag, "vm.rm.it"), "vm.rm.sa");
      Value *Mix = B.CreateXor(
          B.CreateMul(CurStep, RegStepMulVal, "vm.rm.sm"), StateIn, "vm.rm.sx");
      Value *NextStep = B.CreateXor(
          Mix, B.CreateLShr(Mix, ConstantInt::get(I64, 19), "vm.rm.ss"),
          "vm.rm.step.next");
      B.CreateStore(NextStep, StepCell);
    }
  };
  // Shared per-pool runtime commit merge blocks (`vm.commit.<pool>` and
  // `vm.commit.add.<pool>`): factors BeginWriteB, Kogge-Stone A2B conversion,
  // FinishWriteX, and FallthroughNext out of every writing handler, cutting
  // IR and .text growth while enforcing nonlinear Storage+Nonce TagCell checks.
  struct CommitTarget {
    BasicBlock *BB = nullptr;
    PHINode *IdxPhi = nullptr;
    PHINode *APhi = nullptr;
    PHINode *BPhi = nullptr;
    BasicBlock *AddBB = nullptr;
    PHINode *AddIdxPhi = nullptr;
    PHINode *AddUPhi = nullptr;
    PHINode *AddWPhi = nullptr;
  };
  SmallVector<CommitTarget, 16> CommitTargets(P.Pools.size());
  auto CommitBlind = [&](Type *Ty, Value *Idx,
                         Value *PreIdxMul = nullptr) -> Value * {
    if (!DispatchCommitMask64)
      return nullptr;
    unsigned W = cast<IntegerType>(Ty)->getBitWidth();
    if (W > 32) {
      Value *IdxMix =
          PreIdxMul ? PreIdxMul
                    : B.CreateMul(B.CreateZExt(Idx, I64, "vm.cb.i"), RegMulVal,
                                  "vm.cb.im");
      Value *M = B.CreateXor(DispatchCommitMask64, IdxMix, "vm.cb.m");
      return TruncOrSame(M, Ty, "vm.cb.t");
    }
    Value *IdxMix =
        PreIdxMul ? PreIdxMul : B.CreateMul(Idx, RegMul32, "vm.cb.im");
    Value *M = B.CreateXor(DispatchCommitMask32, IdxMix, "vm.cb.m");
    return TruncOrSame(M, Ty, "vm.cb.t");
  };
  auto EmitBoolCommitJump = [&](Type *Ty, Value *Index, Value *ShareA,
                                Value *ShareB) {
    unsigned N = PoolIndex(Ty);
    CommitTarget &CT = CommitTargets[N];
    if (!CT.BB) {
      CT.BB = BasicBlock::Create(C, "vm.commit." + std::to_string(N), &T);
      IRBuilder<> CB(CT.BB);
      CT.IdxPhi = CB.CreatePHI(I32, 8, "vm.cm.idx");
      CT.APhi = CB.CreatePHI(Ty, 8, "vm.cm.a");
      CT.BPhi = CB.CreatePHI(Ty, 8, "vm.cm.b");
    }
    Value *InA = ShareA;
    if (Value *CB = CommitBlind(Ty, Index))
      InA = B.CreateXor(ShareA, CB, "vm.cb.a");
    BasicBlock *FromBB = B.GetInsertBlock();
    CT.IdxPhi->addIncoming(Index, FromBB);
    CT.APhi->addIncoming(InA, FromBB);
    CT.BPhi->addIncoming(ShareB, FromBB);
    B.CreateBr(CT.BB);
  };
  auto EmitAddCommitJump = [&](Type *Ty, Value *Index, Value *ShareU,
                               Value *ShareW) {
    if (cast<IntegerType>(Ty)->getBitWidth() == 1) {
      EmitBoolCommitJump(Ty, Index, ShareU, ShareW);
      return;
    }
    unsigned N = PoolIndex(Ty);
    CommitTarget &CT = CommitTargets[N];
    if (!CT.AddBB) {
      CT.AddBB =
          BasicBlock::Create(C, "vm.commit.add." + std::to_string(N), &T);
      IRBuilder<> CB(CT.AddBB);
      CT.AddIdxPhi = CB.CreatePHI(I32, 8, "vm.cma.idx");
      CT.AddUPhi = CB.CreatePHI(Ty, 8, "vm.cma.u");
      CT.AddWPhi = CB.CreatePHI(Ty, 8, "vm.cma.w");
    }
    Value *InU = ShareU;
    if (Value *CB = CommitBlind(Ty, Index))
      InU = B.CreateAdd(ShareU, CB, "vm.cba.u");
    BasicBlock *FromBB = B.GetInsertBlock();
    CT.AddIdxPhi->addIncoming(Index, FromBB);
    CT.AddUPhi->addIncoming(InU, FromBB);
    CT.AddWPhi->addIncoming(ShareW, FromBB);
    B.CreateBr(CT.AddBB);
  };
  auto ReadReg = [&](Type *Ty, Value *Index) -> Value * {
    if (!UseRegMask || !Ty->isIntegerTy())
      return B.CreateLoad(Ty, Address(Ty, Index), "vm.value");
    auto [V, BW] = ReadAff(Ty, Index);
    return B.CreateXor(V, BW, "vm.reg.dec");
  };
  auto WriteRegCore = [&](Type *Ty, Value *Index, Value *Val, bool IsInit) {
    if (!UseRegMask || !Ty->isIntegerTy()) {
      B.CreateStore(Val, Address(Ty, Index));
      return;
    }
    AffWrite W = BeginWriteB(Ty, Index, IsInit);
    Value *V = B.CreateXor(Val, W.BW, "vm.reg.enc");
    FinishWriteX(Ty, Index, V, W.BNT, W.CurStep, !IsInit, W.SlotKey, W.AddM);
  };
  auto WriteReg = [&](Type *Ty, Value *Index, Value *Val) -> bool {
    if (!UseRegMask || !Ty->isIntegerTy()) {
      B.CreateStore(Val, Address(Ty, Index));
      return false;
    }
    Value *PreMask = TruncOrSame(
        DispatchPcMix64 ? DispatchPcMix64 : RegSaltShrVal, Ty, "vm.reg.pm");
    Value *Masked = B.CreateXor(Val, PreMask, "vm.reg.pre");
    EmitBoolCommitJump(Ty, Index, Masked, PreMask);
    return true;
  };
  // Dual-share masked value:
  //   IsAdd == false (Boolean share):  x = A ^ B
  //   IsAdd == true  (Additive share): x = A + B (mod 2^W)
  struct MaskedVal {
    Value *A = nullptr;
    Value *B = nullptr;
    bool IsAdd = false;
  };
  auto InitDynMaskState = [&]() -> Value * {
    Value *St = B.CreateLoad(I64, StepCell, "vm.msk.s0");
    Value *Base = B.CreateXor(St, RegSaltVal, "vm.msk.init");
    return DispatchPcMix64 ? B.CreateAdd(Base, DispatchPcMix64, "vm.msk.pc")
                           : Base;
  };
  auto NextDynMask = [&](Value *&MaskState, Type *Ty) -> Value * {
    MaskState = B.CreateAdd(
        MaskState, ConstantInt::get(I64, nextRandom(OpaqueSeed) | UINT64_C(1)),
        "vm.msk.st");
    return TruncOrSame(MaskState, Ty, "vm.msk.r");
  };
  auto ToAdd = [&](MaskedVal MV, Value *& /*MaskState*/) -> MaskedVal {
    if (MV.IsAdd)
      return MV;
    auto *ITy = cast<IntegerType>(MV.A->getType());
    if (ITy->getBitWidth() == 1)
      return {MV.A, MV.B, true};
    // Non-Goubin B2A using (a ^ b) == (a | b) - (a & b):
    //   U = (a | b),  W = -(a & b)  =>  U + W == a ^ b (mod 2^W)
    // Eliminates the textbook `and; sub lsl #1` signature in handlers.
    Value *VF = B.CreateFreeze(MV.A, "vm.b2a.vf");
    Value *BF = B.CreateFreeze(MV.B, "vm.b2a.bf");
    Value *U = B.CreateOr(VF, BF, "vm.b2a.u");
    Value *W = B.CreateSub(ConstantInt::get(ITy, 0),
                           B.CreateAnd(VF, BF, "vm.b2a.and"), "vm.b2a.w");
    return {U, W, true};
  };
  auto ToBoolWithMask = [&](MaskedVal MV, Value *MOut,
                            bool Unroll = false) -> MaskedVal {
    if (!MV.IsAdd) {
      Value *Re = B.CreateXor(B.CreateXor(MV.A, MOut, "vm.msk.re1"), MV.B,
                              "vm.msk.re");
      return {Re, MOut, false};
    }
    auto *ITy = cast<IntegerType>(MV.A->getType());
    unsigned Bits = ITy->getBitWidth();
    Value *UF = B.CreateFreeze(MV.A, "vm.a2b.uf");
    Value *WF = B.CreateFreeze(MV.B, "vm.a2b.wf");
    if (Bits == 1) {
      Value *V = B.CreateXor(B.CreateXor(UF, MOut, "vm.a2b.pm"), WF, "vm.a2b.v");
      return {V, MOut, false};
    }
    Value *P0 = B.CreateXor(UF, WF, "vm.a2b.p0");
    Value *G0 = B.CreateAnd(UF, WF, "vm.a2b.g0");
    Value *GFinal = nullptr;
    if (Unroll || Bits <= 16) {
      Value *G = G0;
      Value *P = P0;
      for (unsigned Shift = 1; Shift < Bits; Shift <<= 1) {
        Value *SAmt = ConstantInt::get(ITy, Shift);
        Value *GS = B.CreateShl(G, SAmt, "vm.a2b.gs");
        G = B.CreateOr(G, B.CreateAnd(P, GS, "vm.a2b.pg"), "vm.a2b.gn");
        if (Shift * 2 < Bits) {
          Value *PS = B.CreateShl(P, SAmt, "vm.a2b.ps");
          P = B.CreateAnd(P, PS, "vm.a2b.pn");
        }
      }
      GFinal = G;
    } else {
      BasicBlock *PreBB = B.GetInsertBlock();
      BasicBlock *LoopBB = BasicBlock::Create(C, "vm.a2b.loop", &T);
      BasicBlock *ExitBB = BasicBlock::Create(C, "vm.a2b.exit", &T);
      B.CreateBr(LoopBB);
      B.SetInsertPoint(LoopBB);
      PHINode *GPhi = B.CreatePHI(ITy, 2, "vm.a2b.g");
      PHINode *PPhi = B.CreatePHI(ITy, 2, "vm.a2b.p");
      PHINode *SPhi = B.CreatePHI(I32, 2, "vm.a2b.s");
      GPhi->addIncoming(G0, PreBB);
      PPhi->addIncoming(P0, PreBB);
      SPhi->addIncoming(B.getInt32(1), PreBB);
      Value *SAmt = B.CreateZExtOrTrunc(SPhi, ITy, "vm.a2b.sa");
      Value *GS = B.CreateShl(GPhi, SAmt, "vm.a2b.gs");
      Value *GNext =
          B.CreateOr(GPhi, B.CreateAnd(PPhi, GS, "vm.a2b.pg"), "vm.a2b.gn");
      Value *PS = B.CreateShl(PPhi, SAmt, "vm.a2b.ps");
      Value *PNext = B.CreateAnd(PPhi, PS, "vm.a2b.pn");
      Value *SNext = B.CreateShl(SPhi, B.getInt32(1), "vm.a2b.sn");
      GPhi->addIncoming(GNext, LoopBB);
      PPhi->addIncoming(PNext, LoopBB);
      SPhi->addIncoming(SNext, LoopBB);
      Value *Done = B.CreateICmpUGE(SNext, B.getInt32(Bits), "vm.a2b.done");
      B.CreateCondBr(Done, ExitBB, LoopBB);
      B.SetInsertPoint(ExitBB);
      GFinal = GNext;
    }
    Value *Carry = B.CreateShl(GFinal, ConstantInt::get(ITy, 1), "vm.a2b.c");
    Value *VOut =
        B.CreateXor(B.CreateXor(P0, MOut, "vm.a2b.pm"), Carry, "vm.a2b.v");
    return {VOut, MOut, false};
  };
  auto EnsureBool = [&](MaskedVal MV, Value *&MaskState) -> MaskedVal {
    if (!MV.IsAdd)
      return MV;
    return ToBoolWithMask(MV, NextDynMask(MaskState, MV.A->getType()));
  };
  auto UnmaskShare = [&](MaskedVal MV) -> Value * {
    return MV.IsAdd ? B.CreateAdd(MV.A, MV.B, "vm.msk.unadd")
                    : B.CreateXor(MV.A, MV.B, "vm.msk.unxor");
  };
  auto CommitMaskedStore = [&](Type *Ty, Value *DstIdx, MaskedVal MV,
                               const char *FixName) {
    if (FixName && isa<Instruction>(MV.A))
      MV.A->setName(FixName);
    if (MV.IsAdd) {
      EmitAddCommitJump(Ty, DstIdx, MV.A, MV.B);
    } else {
      EmitBoolCommitJump(Ty, DstIdx, MV.A, MV.B);
    }
  };
  auto EmitMaskedValEqCmp = [&](ICmpInst *Cmp, MaskedVal LHS, MaskedVal RHS,
                                Value *&MaskState, uint64_t &SeedIn,
                                bool UseCubic,
                                Value *TagDelta32 = nullptr) -> Value * {
    auto *ITy = cast<IntegerType>(LHS.A->getType());
    unsigned W = ITy->getBitWidth();
    if (!P.EnableOpaqueDispatch || !CanBarrier ||
        !(W == 8 || W == 16 || W == 32 || W == 64)) {
      Value *L = nullptr;
      Value *R = nullptr;
      if (LHS.IsAdd && RHS.IsAdd) {
        L = B.CreateSub(LHS.A, RHS.A, "vm.aff.cmpl");
        R = B.CreateSub(RHS.B, LHS.B, "vm.aff.cmpr");
      } else {
        MaskedVal X = EnsureBool(LHS, MaskState);
        MaskedVal Y = EnsureBool(RHS, MaskState);
        L = B.CreateXor(X.A, Y.A, "vm.aff.cmpl");
        R = B.CreateXor(X.B, Y.B, "vm.aff.cmpr");
      }
      return UseCubic ? emitCubicEqICmp(B, Cmp->getPredicate(), L, R, SeedIn,
                                        /*FreezeOperands=*/true)
                      : B.CreateICmp(Cmp->getPredicate(), L, R, "vm.aff.icmp");
    }
    (void)UseCubic;
    // Tier 19 branchless multi-limb secret-rotated nonlinear dynamic equality:
    //   1) Normalize to Boolean shares and rotate all 4 shares by an invocation-
    //      dynamic odd bit count `rot` (for W >= 16), splicing low/high halves
    //      across limb boundaries.
    //   2) Split 64-bit into two 32-bit limbs (32-bit into two 16-bit limbs).
    //      Per limb, use non-Goubin `(a|b)+R` / `(a&b)+R` cross-swapped affine
    //      scaling `U = (A+D)*S + M`, `V = (C+B)*S + M` (odd S), then apply a
    //      seeded 2-round Klimov-Shamir + xorshift + odd-mul bijection Pi(·).
    //      Limb 1's (S1, M1) are entangled symmetrically with Limb 0's (P0+Q0).
    //   3) Branchless zero-reduction via opaque-barriered `((zext(D32)-1)>>63)`,
    //      eliminating `cmp`/`cset`/`sete` and textbook Goubin B2A beacons.
    Value *LocalMask = MaskState ? MaskState : InitDynMaskState();
    MaskedVal LM = LHS.IsAdd ? ToBoolWithMask(LHS, NextDynMask(LocalMask, ITy))
                             : LHS;
    MaskedVal RM = RHS.IsAdd ? ToBoolWithMask(RHS, NextDynMask(LocalMask, ITy))
                             : RHS;
    Value *LA = B.CreateFreeze(LM.A, "vm.eq.laf");
    Value *LB = B.CreateFreeze(LM.B, "vm.eq.lbf");
    Value *RA = B.CreateFreeze(RM.A, "vm.eq.raf");
    Value *RB = B.CreateFreeze(RM.B, "vm.eq.rbf");
    Value *PcMix64 = DispatchPcMix64 ? DispatchPcMix64 : RegSaltShrVal;
    Value *TagCur64 = B.CreateLoad(I64, TagCell, "vm.eq.tag");
    Value *DynEnt64 = B.CreateMul(
        B.CreateXor(B.CreateXor(LocalMask, PcMix64, "vm.eq.e0"), TagCur64,
                    "vm.eq.e1"),
        ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)), "vm.eq.ent");
    DynEnt64 = B.CreateXor(
        DynEnt64, B.CreateLShr(DynEnt64, ConstantInt::get(I64, 23), "vm.eq.es"),
        "vm.eq.ent2");
    // 4-way cross-masked share scrambling before rotation/limb-splitting:
    //   PA = (LA ^ M1) ^ M2,  PB = (RB ^ M1) ^ M3
    //   QA = (RA ^ M1) ^ M2,  QB = (LB ^ M1) ^ M3
    // No pair among {PA, PB, QA, QB} XORs to lhs, rhs, or lhs^rhs (and PA != PB
    // even when lhs == 0), while (PA ^ PB) == (QA ^ QB) iff lhs == rhs.
    uint64_t WMask = widthMask64(W);
    Value *M1 = TruncOrSame(
        B.CreateMul(DynEnt64,
                    ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)),
                    "vm.eq.m1p"),
        ITy, "vm.eq.m1");
    Value *M2 = TruncOrSame(
        B.CreateXor(DynEnt64, ConstantInt::get(I64, nextRandom(SeedIn)),
                    "vm.eq.m2x"),
        ITy, "vm.eq.m2");
    Value *M3 = B.CreateMul(
        B.CreateXor(M1, ConstantInt::get(ITy, nextRandom(SeedIn) & WMask),
                    "vm.eq.m3x"),
        ConstantInt::get(ITy, (nextRandom(SeedIn) | UINT64_C(1)) & WMask),
        "vm.eq.m3");
    Value *PA = B.CreateXor(B.CreateXor(LA, M1, "vm.eq.pa0"), M2, "vm.eq.pa");
    Value *PB = B.CreateXor(B.CreateXor(RB, M1, "vm.eq.pb0"), M3, "vm.eq.pb");
    Value *QA = B.CreateXor(B.CreateXor(RA, M1, "vm.eq.qa0"), M2, "vm.eq.qa");
    Value *QB = B.CreateXor(B.CreateXor(LB, M1, "vm.eq.qb0"), M3, "vm.eq.qb");
    if (W >= 16) {
      Value *Rot = B.CreateOr(
          B.CreateAnd(TruncOrSame(DynEnt64, ITy, "vm.eq.rt"),
                      ConstantInt::get(ITy, W - 1), "vm.eq.rm"),
          ConstantInt::get(ITy, 1), "vm.eq.rot");
      Function *FshlFn =
          Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {ITy});
      PA = B.CreateCall(FshlFn, {PA, PA, Rot}, "vm.eq.rla");
      PB = B.CreateCall(FshlFn, {PB, PB, Rot}, "vm.eq.rlb");
      QA = B.CreateCall(FshlFn, {QA, QA, Rot}, "vm.eq.rra");
      QB = B.CreateCall(FshlFn, {QB, QB, Rot}, "vm.eq.rrb");
    }
    LA = PA;
    LB = PB;
    RA = QA;
    RB = QB;
    auto EmitLimbDiff =
        [&](IntegerType *LimbTy, Value *La, Value *Lb, Value *Ra, Value *Rb,
            Value *Ent) -> std::pair<Value *, Value *> {
      unsigned LW = LimbTy->getBitWidth();
      uint64_t LMask = widthMask64(LW);
      auto RandOdd = [&](uint64_t Fallback) -> uint64_t {
        uint64_t V = (nextRandom(SeedIn) | UINT64_C(1)) & LMask;
        return V == 1 ? (Fallback & LMask) : V;
      };
      Value *RL = B.CreateAdd(
          B.CreateMul(Ent, ConstantInt::get(LimbTy, RandOdd(3)), "vm.eq.rl0"),
          ConstantInt::get(LimbTy, nextRandom(SeedIn) & LMask), "vm.eq.rl");
      Value *RR = B.CreateMul(
          B.CreateXor(Ent, ConstantInt::get(LimbTy, nextRandom(SeedIn) & LMask),
                      "vm.eq.rr0"),
          ConstantInt::get(LimbTy, RandOdd(5)), "vm.eq.rr");
      Value *S0 =
          B.CreateMul(Ent, ConstantInt::get(LimbTy, RandOdd(7)), "vm.eq.s0");
      Value *S1 = B.CreateXor(
          S0, B.CreateLShr(S0, ConstantInt::get(LimbTy, LW / 2 - 1), "vm.eq.s1"),
          "vm.eq.s2");
      Value *Scale = B.CreateOr(
          B.CreateMul(S1, ConstantInt::get(LimbTy, RandOdd(11)), "vm.eq.s3"),
          ConstantInt::get(LimbTy, 1), "vm.eq.s");
      Value *MaskM = B.CreateMul(
          B.CreateXor(Ent, ConstantInt::get(LimbTy, nextRandom(SeedIn) & LMask),
                      "vm.eq.m0"),
          ConstantInt::get(LimbTy, RandOdd(13)), "vm.eq.m");
      Value *AL = B.CreateAdd(B.CreateOr(La, Lb, "vm.eq.lo"), RL, "vm.eq.a");
      Value *BL = B.CreateAdd(B.CreateAnd(La, Lb, "vm.eq.la"), RL, "vm.eq.b");
      Value *CR = B.CreateAdd(B.CreateOr(Ra, Rb, "vm.eq.ro"), RR, "vm.eq.c");
      Value *DR = B.CreateAdd(B.CreateAnd(Ra, Rb, "vm.eq.ra"), RR, "vm.eq.d");
      Value *U = B.CreateAdd(
          B.CreateMul(B.CreateAdd(AL, DR, "vm.eq.ad"), Scale, "vm.eq.us"),
          MaskM, "vm.eq.u");
      Value *V = B.CreateAdd(
          B.CreateMul(B.CreateAdd(CR, BL, "vm.eq.cb"), Scale, "vm.eq.vs"),
          MaskM, "vm.eq.v");
      uint64_t C1O = RandOdd(3);
      uint64_t C1A = nextRandom(SeedIn) & LMask;
      uint64_t C1K = (nextRandom(SeedIn) | UINT64_C(5)) & LMask;
      uint64_t C2O = RandOdd(5);
      uint64_t C2A = nextRandom(SeedIn) & LMask;
      uint64_t C2K = (nextRandom(SeedIn) | UINT64_C(5)) & LMask;
      uint64_t C3O = RandOdd(7);
      unsigned Sh1 = LW / 2 - 1;
      unsigned Sh2 = LW / 3;
      auto EvalPi = [&](Value *Z) -> Value * {
        Value *T = B.CreateAdd(
            B.CreateMul(Z, ConstantInt::get(LimbTy, C1O), "vm.eq.p1m"),
            ConstantInt::get(LimbTy, C1A), "vm.eq.p1a");
        T = B.CreateAdd(
            T,
            B.CreateOr(B.CreateMul(T, T, "vm.eq.p1q"),
                       ConstantInt::get(LimbTy, C1K), "vm.eq.p1k"),
            "vm.eq.p1t");
        T = B.CreateXor(
            T, B.CreateLShr(T, ConstantInt::get(LimbTy, Sh1), "vm.eq.p1s"),
            "vm.eq.p1x");
        T = B.CreateAdd(
            B.CreateMul(T, ConstantInt::get(LimbTy, C2O), "vm.eq.p2m"),
            ConstantInt::get(LimbTy, C2A), "vm.eq.p2a");
        T = B.CreateAdd(
            T,
            B.CreateOr(B.CreateMul(T, T, "vm.eq.p2q"),
                       ConstantInt::get(LimbTy, C2K), "vm.eq.p2k"),
            "vm.eq.p2t");
        T = B.CreateXor(
            T, B.CreateLShr(T, ConstantInt::get(LimbTy, Sh2), "vm.eq.p2s"),
            "vm.eq.p2x");
        return B.CreateMul(T, ConstantInt::get(LimbTy, C3O), "vm.eq.p3");
      };
      Value *P = EvalPi(U);
      Value *Q = EvalPi(V);
      Value *Sym = B.CreateAdd(P, Q, "vm.eq.sym");
      Value *KOut = B.CreateOr(
          B.CreateMul(B.CreateXor(Sym, Ent, "vm.eq.ko0"),
                      ConstantInt::get(LimbTy, RandOdd(17)), "vm.eq.ko1"),
          ConstantInt::get(LimbTy, 1), "vm.eq.k");
      Value *Diff =
          B.CreateMul(B.CreateSub(P, Q, "vm.eq.pq"), KOut, "vm.eq.df");
      return {Diff, Sym};
    };
    Value *D32 = nullptr;
    if (W == 64 || W == 32) {
      unsigned HalfW = W / 2;
      IntegerType *HalfTy = IntegerType::get(C, HalfW);
      Value *ShiftC = ConstantInt::get(ITy, HalfW);
      Value *La0 = B.CreateTrunc(LA, HalfTy, "vm.eq.la0");
      Value *Lb0 = B.CreateTrunc(LB, HalfTy, "vm.eq.lb0");
      Value *Ra0 = B.CreateTrunc(RA, HalfTy, "vm.eq.ra0");
      Value *Rb0 = B.CreateTrunc(RB, HalfTy, "vm.eq.rb0");
      Value *La1 =
          B.CreateTrunc(B.CreateLShr(LA, ShiftC, "vm.eq.las"), HalfTy, "vm.eq.la1");
      Value *Lb1 =
          B.CreateTrunc(B.CreateLShr(LB, ShiftC, "vm.eq.lbs"), HalfTy, "vm.eq.lb1");
      Value *Ra1 =
          B.CreateTrunc(B.CreateLShr(RA, ShiftC, "vm.eq.ras"), HalfTy, "vm.eq.ra1");
      Value *Rb1 =
          B.CreateTrunc(B.CreateLShr(RB, ShiftC, "vm.eq.rbs"), HalfTy, "vm.eq.rb1");
      Value *Ent0 = TruncOrSame(DynEnt64, HalfTy, "vm.eq.ent0");
      auto [Diff0, Sym0] = EmitLimbDiff(HalfTy, La0, Lb0, Ra0, Rb0, Ent0);
      uint64_t HMask = widthMask64(HalfW);
      Value *Ent1 = B.CreateAdd(
          B.CreateXor(
              B.CreateMul(Sym0,
                          ConstantInt::get(
                              HalfTy, (nextRandom(SeedIn) | UINT64_C(1)) & HMask),
                          "vm.eq.e1m"),
              TruncOrSame(
                  B.CreateLShr(DynEnt64, ConstantInt::get(I64, HalfW), "vm.eq.eh"),
                  HalfTy, "vm.eq.e1h"),
              "vm.eq.e1x"),
          ConstantInt::get(HalfTy, nextRandom(SeedIn) & HMask), "vm.eq.ent1");
      auto [Diff1, Sym1] = EmitLimbDiff(HalfTy, La1, Lb1, Ra1, Rb1, Ent1);
      (void)Sym1;
      if (HalfW == 32) {
        D32 = B.CreateOr(Diff0, Diff1, "vm.eq.dor");
      } else {
        Value *D0Z = B.CreateZExt(Diff0, I32, "vm.eq.d0z");
        Value *D1Z = B.CreateShl(B.CreateZExt(Diff1, I32, "vm.eq.d1z"),
                                 B.getInt32(16), "vm.eq.d1s");
        D32 = B.CreateOr(D0Z, D1Z, "vm.eq.dor");
      }
    } else {
      Value *Ent0 = TruncOrSame(DynEnt64, ITy, "vm.eq.ent0");
      auto [Diff0, Sym0] = EmitLimbDiff(ITy, LA, LB, RA, RB, Ent0);
      (void)Sym0;
      D32 = B.CreateZExt(Diff0, I32, "vm.eq.dz");
    }
    if (MaskState)
      MaskState = LocalMask;
    if (TagDelta32)
      D32 = B.CreateOr(D32, TagDelta32, "vm.eq.td");
    FunctionType *Bar32Ty = FunctionType::get(I32, {I32}, false);
    InlineAsm *Bar32 =
        InlineAsm::get(Bar32Ty, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *D32Bar = B.CreateCall(Bar32Ty, Bar32, {D32}, "vm.eq.dbar");
    D32Bar->setDoesNotAccessMemory();
    D32Bar->setDoesNotThrow();
    D32Bar->addFnAttr(Attribute::WillReturn);
    Value *D64 = B.CreateZExt(D32Bar, I64, "vm.eq.d64");
    Value *Sub =
        B.CreateAdd(D64, ConstantInt::get(I64, ~UINT64_C(0)), "vm.eq.sub");
    FunctionType *Bar64Ty = FunctionType::get(I64, {I64}, false);
    InlineAsm *Bar64 =
        InlineAsm::get(Bar64Ty, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *SubBar = B.CreateCall(Bar64Ty, Bar64, {Sub}, "vm.eq.sbar");
    SubBar->setDoesNotAccessMemory();
    SubBar->setDoesNotThrow();
    SubBar->addFnAttr(Attribute::WillReturn);
    Value *EqBit = B.CreateTrunc(
        B.CreateLShr(SubBar, ConstantInt::get(I64, 63), "vm.eq.shr"),
        B.getInt1Ty(), "vm.eq.bit");
    return Cmp->getPredicate() == ICmpInst::ICMP_NE
               ? B.CreateXor(EqBit, B.getInt1(true), "vm.eq.ne")
               : EqBit;
  };
  // Tier 21 32-bit-halves 64-bit dynamic equality: compares two 64-bit values
  // kept strictly as 32-bit masked halves (Lo, Hi) using cross-limb fshl.i32
  // rotation so no 64-bit expected register or 2-share pair ever materializes.
  auto EmitMaskedValEqCmp64Halves =
      [&](ICmpInst *Cmp, MaskedVal LLo, MaskedVal LHi, MaskedVal RLo,
          MaskedVal RHi, Value *&MaskState, uint64_t &SeedIn,
          Value *TagDelta32 = nullptr) -> Value * {
    Value *LocalMask = MaskState ? MaskState : InitDynMaskState();
    auto ToBool32Unrolled = [&](MaskedVal MV) -> MaskedVal {
      return MV.IsAdd ? ToBoolWithMask(MV, NextDynMask(LocalMask, I32),
                                       /*Unroll=*/true)
                      : MV;
    };
    MaskedVal LL = ToBool32Unrolled(LLo);
    MaskedVal LH = ToBool32Unrolled(LHi);
    MaskedVal RL = ToBool32Unrolled(RLo);
    MaskedVal RH = ToBool32Unrolled(RHi);

    Value *LLoA = B.CreateFreeze(LL.A, "vm.eq.lalo");
    Value *LLoB = B.CreateFreeze(LL.B, "vm.eq.lblo");
    Value *LHiA = B.CreateFreeze(LH.A, "vm.eq.lahi");
    Value *LHiB = B.CreateFreeze(LH.B, "vm.eq.lbhi");
    Value *RLoA = B.CreateFreeze(RL.A, "vm.eq.ralo");
    Value *RLoB = B.CreateFreeze(RL.B, "vm.eq.rblo");
    Value *RHiA = B.CreateFreeze(RH.A, "vm.eq.rahi");
    Value *RHiB = B.CreateFreeze(RH.B, "vm.eq.rbhi");

    Value *PcMix64 = DispatchPcMix64 ? DispatchPcMix64 : RegSaltShrVal;
    Value *TagCur64 = B.CreateLoad(I64, TagCell, "vm.eq.tag");
    Value *DynEnt64 = B.CreateMul(
        B.CreateXor(B.CreateXor(LocalMask, PcMix64, "vm.eq.e0"), TagCur64,
                    "vm.eq.e1"),
        ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)), "vm.eq.ent");
    DynEnt64 = B.CreateXor(
        DynEnt64, B.CreateLShr(DynEnt64, ConstantInt::get(I64, 23), "vm.eq.es"),
        "vm.eq.ent2");

    auto Derive32Masks = [&](Value *Ent64, Value *&M1, Value *&M2, Value *&M3) {
      M1 = B.CreateTrunc(
          B.CreateMul(Ent64,
                      ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)),
                      "vm.eq.m1p"),
          I32, "vm.eq.m1");
      M2 = B.CreateTrunc(
          B.CreateXor(Ent64, ConstantInt::get(I64, nextRandom(SeedIn)),
                      "vm.eq.m2x"),
          I32, "vm.eq.m2");
      M3 = B.CreateMul(
          B.CreateXor(M1,
                      ConstantInt::get(I32, nextRandom(SeedIn) & 0xffffffffULL),
                      "vm.eq.m3x"),
          ConstantInt::get(I32, (nextRandom(SeedIn) | UINT64_C(1)) &
                                    0xffffffffULL),
          "vm.eq.m3");
    };
    Value *M1Lo = nullptr, *M2Lo = nullptr, *M3Lo = nullptr;
    Value *M1Hi = nullptr, *M2Hi = nullptr, *M3Hi = nullptr;
    Derive32Masks(DynEnt64, M1Lo, M2Lo, M3Lo);
    Value *EntHi64 = B.CreateXor(
        B.CreateMul(DynEnt64,
                    ConstantInt::get(I64, nextRandom(SeedIn) | UINT64_C(1)),
                    "vm.eq.eh0"),
        B.CreateLShr(DynEnt64, ConstantInt::get(I64, 19), "vm.eq.eh1"),
        "vm.eq.eh");
    Derive32Masks(EntHi64, M1Hi, M2Hi, M3Hi);

    Value *PALo = B.CreateXor(B.CreateXor(LLoA, M1Lo, "vm.eq.pal0"), M2Lo,
                              "vm.eq.palo");
    Value *PBLo = B.CreateXor(B.CreateXor(RLoB, M1Lo, "vm.eq.pbl0"), M3Lo,
                              "vm.eq.pblo");
    Value *QALo = B.CreateXor(B.CreateXor(RLoA, M1Lo, "vm.eq.qal0"), M2Lo,
                              "vm.eq.qalo");
    Value *QBLo = B.CreateXor(B.CreateXor(LLoB, M1Lo, "vm.eq.qbl0"), M3Lo,
                              "vm.eq.qblo");
    Value *PAHi = B.CreateXor(B.CreateXor(LHiA, M1Hi, "vm.eq.pah0"), M2Hi,
                              "vm.eq.pahi");
    Value *PBHi = B.CreateXor(B.CreateXor(RHiB, M1Hi, "vm.eq.pbh0"), M3Hi,
                              "vm.eq.pbhi");
    Value *QAHi = B.CreateXor(B.CreateXor(RHiA, M1Hi, "vm.eq.qah0"), M2Hi,
                              "vm.eq.qahi");
    Value *QBHi = B.CreateXor(B.CreateXor(LHiB, M1Hi, "vm.eq.qbh0"), M3Hi,
                              "vm.eq.qbhi");

    Value *Rot32 = B.CreateOr(
        B.CreateAnd(B.CreateTrunc(DynEnt64, I32, "vm.eq.rt"),
                    ConstantInt::get(I32, 30), "vm.eq.rm"),
        ConstantInt::get(I32, 1), "vm.eq.rot");
    Function *Fshl32 =
        Intrinsic::getOrInsertDeclaration(&M, Intrinsic::fshl, {I32});
    Value *La0 = B.CreateCall(Fshl32, {PALo, PAHi, Rot32}, "vm.eq.rla0");
    Value *La1 = B.CreateCall(Fshl32, {PAHi, PALo, Rot32}, "vm.eq.rla1");
    Value *Lb0 = B.CreateCall(Fshl32, {PBLo, PBHi, Rot32}, "vm.eq.rlb0");
    Value *Lb1 = B.CreateCall(Fshl32, {PBHi, PBLo, Rot32}, "vm.eq.rlb1");
    Value *Ra0 = B.CreateCall(Fshl32, {QALo, QAHi, Rot32}, "vm.eq.rra0");
    Value *Ra1 = B.CreateCall(Fshl32, {QAHi, QALo, Rot32}, "vm.eq.rra1");
    Value *Rb0 = B.CreateCall(Fshl32, {QBLo, QBHi, Rot32}, "vm.eq.rrb0");
    Value *Rb1 = B.CreateCall(Fshl32, {QBHi, QBLo, Rot32}, "vm.eq.rrb1");

    auto EmitLimbDiff32 = [&](Value *La, Value *Lb, Value *Ra, Value *Rb,
                              Value *Ent) -> std::pair<Value *, Value *> {
      uint64_t LMask = 0xffffffffULL;
      auto RandOdd = [&](uint64_t Fallback) -> uint64_t {
        uint64_t V = (nextRandom(SeedIn) | UINT64_C(1)) & LMask;
        return V == 1 ? (Fallback & LMask) : V;
      };
      Value *RLv = B.CreateAdd(
          B.CreateMul(Ent, ConstantInt::get(I32, RandOdd(3)), "vm.eq.rl0"),
          ConstantInt::get(I32, nextRandom(SeedIn) & LMask), "vm.eq.rl");
      Value *RRv = B.CreateMul(
          B.CreateXor(Ent, ConstantInt::get(I32, nextRandom(SeedIn) & LMask),
                      "vm.eq.rr0"),
          ConstantInt::get(I32, RandOdd(5)), "vm.eq.rr");
      Value *S0 =
          B.CreateMul(Ent, ConstantInt::get(I32, RandOdd(7)), "vm.eq.s0");
      Value *S1 = B.CreateXor(
          S0, B.CreateLShr(S0, ConstantInt::get(I32, 15), "vm.eq.s1"),
          "vm.eq.s2");
      Value *Scale = B.CreateOr(
          B.CreateMul(S1, ConstantInt::get(I32, RandOdd(11)), "vm.eq.s3"),
          ConstantInt::get(I32, 1), "vm.eq.s");
      Value *MaskM = B.CreateMul(
          B.CreateXor(Ent, ConstantInt::get(I32, nextRandom(SeedIn) & LMask),
                      "vm.eq.m0"),
          ConstantInt::get(I32, RandOdd(13)), "vm.eq.m");
      Value *AL = B.CreateAdd(B.CreateOr(La, Lb, "vm.eq.lo"), RLv, "vm.eq.a");
      Value *BL = B.CreateAdd(B.CreateAnd(La, Lb, "vm.eq.la"), RLv, "vm.eq.b");
      Value *CR = B.CreateAdd(B.CreateOr(Ra, Rb, "vm.eq.ro"), RRv, "vm.eq.c");
      Value *DR = B.CreateAdd(B.CreateAnd(Ra, Rb, "vm.eq.ra"), RRv, "vm.eq.d");
      Value *U = B.CreateAdd(
          B.CreateMul(B.CreateAdd(AL, DR, "vm.eq.ad"), Scale, "vm.eq.us"),
          MaskM, "vm.eq.u");
      Value *V = B.CreateAdd(
          B.CreateMul(B.CreateAdd(CR, BL, "vm.eq.cb"), Scale, "vm.eq.vs"),
          MaskM, "vm.eq.v");
      uint64_t C1O = RandOdd(3);
      uint64_t C1A = nextRandom(SeedIn) & LMask;
      uint64_t C1K = (nextRandom(SeedIn) | UINT64_C(5)) & LMask;
      uint64_t C2O = RandOdd(5);
      uint64_t C2A = nextRandom(SeedIn) & LMask;
      uint64_t C2K = (nextRandom(SeedIn) | UINT64_C(5)) & LMask;
      uint64_t C3O = RandOdd(7);
      auto EvalPi = [&](Value *Z) -> Value * {
        Value *T = B.CreateAdd(
            B.CreateMul(Z, ConstantInt::get(I32, C1O), "vm.eq.p1m"),
            ConstantInt::get(I32, C1A), "vm.eq.p1a");
        T = B.CreateAdd(
            T,
            B.CreateOr(B.CreateMul(T, T, "vm.eq.p1q"),
                       ConstantInt::get(I32, C1K), "vm.eq.p1k"),
            "vm.eq.p1t");
        T = B.CreateXor(
            T, B.CreateLShr(T, ConstantInt::get(I32, 15), "vm.eq.p1s"),
            "vm.eq.p1x");
        T = B.CreateAdd(
            B.CreateMul(T, ConstantInt::get(I32, C2O), "vm.eq.p2m"),
            ConstantInt::get(I32, C2A), "vm.eq.p2a");
        T = B.CreateAdd(
            T,
            B.CreateOr(B.CreateMul(T, T, "vm.eq.p2q"),
                       ConstantInt::get(I32, C2K), "vm.eq.p2k"),
            "vm.eq.p2t");
        T = B.CreateXor(
            T, B.CreateLShr(T, ConstantInt::get(I32, 10), "vm.eq.p2s"),
            "vm.eq.p2x");
        return B.CreateMul(T, ConstantInt::get(I32, C3O), "vm.eq.p3");
      };
      Value *P = EvalPi(U);
      Value *Q = EvalPi(V);
      Value *Sym = B.CreateAdd(P, Q, "vm.eq.sym");
      Value *KOut = B.CreateOr(
          B.CreateMul(B.CreateXor(Sym, Ent, "vm.eq.ko0"),
                      ConstantInt::get(I32, RandOdd(17)), "vm.eq.ko1"),
          ConstantInt::get(I32, 1), "vm.eq.k");
      Value *Diff =
          B.CreateMul(B.CreateSub(P, Q, "vm.eq.pq"), KOut, "vm.eq.df");
      return {Diff, Sym};
    };

    Value *Ent0 = B.CreateTrunc(DynEnt64, I32, "vm.eq.ent0");
    auto [Diff0, Sym0] = EmitLimbDiff32(La0, Lb0, Ra0, Rb0, Ent0);
    Value *Ent1 = B.CreateAdd(
        B.CreateXor(
            B.CreateMul(
                Sym0,
                ConstantInt::get(I32, (nextRandom(SeedIn) | UINT64_C(1)) &
                                          0xffffffffULL),
                "vm.eq.e1m"),
            B.CreateTrunc(
                B.CreateLShr(DynEnt64, ConstantInt::get(I64, 32), "vm.eq.ehs"),
                I32, "vm.eq.e1h"),
            "vm.eq.e1x"),
        ConstantInt::get(I32, nextRandom(SeedIn) & 0xffffffffULL),
        "vm.eq.ent1");
    auto [Diff1, Sym1] = EmitLimbDiff32(La1, Lb1, Ra1, Rb1, Ent1);
    (void)Sym1;
    Value *D32 = B.CreateOr(Diff0, Diff1, "vm.eq.dor");
    if (MaskState)
      MaskState = LocalMask;
    if (TagDelta32)
      D32 = B.CreateOr(D32, TagDelta32, "vm.eq.td");
    FunctionType *Bar32Ty = FunctionType::get(I32, {I32}, false);
    InlineAsm *Bar32 =
        InlineAsm::get(Bar32Ty, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *D32Bar = B.CreateCall(Bar32Ty, Bar32, {D32}, "vm.eq.dbar");
    D32Bar->setDoesNotAccessMemory();
    D32Bar->setDoesNotThrow();
    D32Bar->addFnAttr(Attribute::WillReturn);
    Value *D64 = B.CreateZExt(D32Bar, I64, "vm.eq.d64");
    Value *Sub =
        B.CreateAdd(D64, ConstantInt::get(I64, ~UINT64_C(0)), "vm.eq.sub");
    FunctionType *Bar64Ty = FunctionType::get(I64, {I64}, false);
    InlineAsm *Bar64 =
        InlineAsm::get(Bar64Ty, "", "=r,0", /*hasSideEffects=*/false);
    CallInst *SubBar = B.CreateCall(Bar64Ty, Bar64, {Sub}, "vm.eq.sbar");
    SubBar->setDoesNotAccessMemory();
    SubBar->setDoesNotThrow();
    SubBar->addFnAttr(Attribute::WillReturn);
    Value *EqBit = B.CreateTrunc(
        B.CreateLShr(SubBar, ConstantInt::get(I64, 63), "vm.eq.shr"),
        B.getInt1Ty(), "vm.eq.bit");
    return Cmp->getPredicate() == ICmpInst::ICMP_NE
               ? B.CreateXor(EqBit, B.getInt1(true), "vm.eq.ne")
               : EqBit;
  };
  auto EmitMaskedAffEqCmp = [&](ICmpInst *Cmp, Value *X0, Value *B0, Value *X1,
                                Value *B1, uint64_t &SeedIn, bool UseCubic,
                                bool CheckIntegrity = false) -> Value * {
    Value *DummyState = nullptr;
    Value *TagDelta32 =
        (CheckIntegrity && UseRegMask) ? FoldDelta(EmitTagDelta(), I32) : nullptr;
    return EmitMaskedValEqCmp(Cmp, {X0, B0, false}, {X1, B1, false}, DummyState,
                              SeedIn, UseCubic, TagDelta32);
  };
  auto HasFoldedConstICmp = [&](const Instruction *I, unsigned &VarOpIdx,
                                const ConstantInt *&CI) -> bool {
    if (!P.FoldConstICmp || !I)
      return false;
    for (unsigned O = 0; O != 2; ++O) {
      if (foldedConstICmpOperand(*I, O, P.FoldConstICmp)) {
        VarOpIdx = 1 - O;
        CI = cast<ConstantInt>(I->getOperand(O));
        return true;
      }
    }
    return false;
  };
  // Constant equality ICmp folding under `--vm-opaque-dispatch`:
  // - For non-trivial 32/64-bit constants (C > 255 and -C > 255) on supported
  //   64-bit targets, emits a 512-bit RSA trapdoor point-function check
  //   Mont(Pad(x)^65537 mod N) == T via shared helper `__lyra_pf_check`
  //   (two 256-bit primes p, q generated and immediately discarded at compile
  //   time; zero false positives by CRT; dual-share VarMV masked directly into
  //   L0 = zext(x) ^ P0 so plaintext x never materializes).
  // - For narrow/small constants or once the per-function trapdoor budget is
  //   reached, retains the 7-step Klimov-Shamir quadratic + xorshift bijection
  //   Pi(x) == Pi(C) directly over dual-share masked VarMV.
  constexpr unsigned MaxTrapdoorSitesPerFunc = 8;
  auto EmitFoldedConstICmp =
      [&](const ICmpInst *Cmp, MaskedVal VarMV, const ConstantInt *CI,
          uint64_t &DivSeedRef) -> Value * {
    auto *ITy = cast<IntegerType>(CI->getType());
    unsigned W = ITy->getBitWidth();
    uint64_t Mask = W == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << W) - 1);
    if (CanBarrier &&
        lyra::pfEligibleConstant(W, CI->getZExtValue()) &&
        Out.TrapdoorSites < MaxTrapdoorSitesPerFunc) {
      bool CreatedPf = false;
      if (Function *PfFn =
              lyra::getOrCreatePointFunctionHelper(M, CreatedPf)) {
        if (CreatedPf)
          Out.CreatedPfHelper = PfFn;
        uint64_t P0 = 0;
        std::array<uint64_t, lyra::kPfTableWords> Table{};
        lyra::pfBuildParams(CI->getZExtValue() & Mask, DivSeedRef, P0, Table);
        GlobalVariable *ParamGV = lyra::pfCreateParamGlobal(
            M, P.Name + ".lyra.pf." + std::to_string(Out.TrapdoorSites),
            Table);
        Out.ExtraGlobals.push_back(ParamGV);
        ++Out.TrapdoorSites;

        uint64_t P0Lo = P0 & Mask;
        uint64_t P0Hi = P0 & ~Mask;
        Value *P0LoVal = emitBlindedInt(B, ITy, P0Lo, KeySeed, "vm.pf.p0l.op",
                                        "vm.pf.p0l");
        Value *MaskedX = nullptr;
        if (VarMV.IsAdd) {
          MaskedVal BoolMV = ToBoolWithMask(VarMV, P0LoVal);
          MaskedX = BoolMV.A;
        } else {
          Value *AF = B.CreateFreeze(VarMV.A, "vm.pf.af");
          Value *BF = B.CreateFreeze(VarMV.B, "vm.pf.bf");
          MaskedX =
              B.CreateXor(B.CreateXor(AF, P0LoVal, "vm.pf.m1"), BF, "vm.pf.m2");
        }
        Value *L0 = nullptr;
        if (W == 64) {
          L0 = MaskedX;
        } else {
          Value *P0HiVal = emitBlindedInt(B, I64, P0Hi, KeySeed, "vm.pf.p0h.op",
                                          "vm.pf.p0h");
          L0 = B.CreateXor(B.CreateZExt(MaskedX, I64, "vm.pf.z"), P0HiVal,
                           "vm.pf.l0");
        }
        if (P.EnableKeyedBytecode && CanBarrier)
          ++P.BlindedVmConstants;
        CallInst *Eq = B.CreateCall(PfFn, {L0, ParamGV}, "vm.pf.eq");
        Eq->setCallingConv(PfFn->getCallingConv());
        return Cmp->getPredicate() == ICmpInst::ICMP_NE
                   ? B.CreateXor(Eq, B.getInt1(true), "vm.pf.ne")
                   : static_cast<Value *>(Eq);
      }
    }
    uint64_t M1 = (nextRandom(DivSeedRef) | UINT64_C(1)) & Mask;
    uint64_t M2 = (nextRandom(DivSeedRef) | UINT64_C(1)) & Mask;
    uint64_t M3 = (nextRandom(DivSeedRef) | UINT64_C(1)) & Mask;
    if (M1 == 1)
      M1 = 3 & Mask;
    if (M2 == 1)
      M2 = 5 & Mask;
    if (M3 == 1)
      M3 = 7 & Mask;
    uint64_t K1 = nextRandom(DivSeedRef) & Mask;
    uint64_t K2 = nextRandom(DivSeedRef) & Mask;
    uint64_t K3 = nextRandom(DivSeedRef) & Mask;
    uint64_t C1 = (nextRandom(DivSeedRef) | UINT64_C(5)) & Mask;
    uint64_t C2 = (nextRandom(DivSeedRef) | UINT64_C(5)) & Mask;
    unsigned S1 = W / 2 - 1;
    unsigned S2 = W / 3;
    auto EvalBij = [&](uint64_t V) -> uint64_t {
      V = ((V * M1) + K1) & Mask;
      V = (V + (((V * V) | C1) & Mask)) & Mask;
      V ^= (V >> S1);
      V = ((V * M2) + K2) & Mask;
      V = (V + (((V * V) | C2) & Mask)) & Mask;
      V ^= (V >> S2);
      V = ((V * M3) + K3) & Mask;
      return V;
    };
    uint64_t TargetBits = EvalBij(CI->getZExtValue());
    Value *TargetVal = emitBlindedInt(B, ITy, TargetBits, KeySeed,
                                      "vm.bij.tgt.op", "vm.bij.tgt");
    if (P.EnableKeyedBytecode && CanBarrier)
      ++P.BlindedVmConstants;
    Value *M1Val =
        emitBlindedInt(B, ITy, M1, KeySeed, "vm.bij.m1.op", "vm.bij.m1v");
    Value *M2Val =
        emitBlindedInt(B, ITy, M2, KeySeed, "vm.bij.m2.op", "vm.bij.m2v");
    Value *M3Val =
        emitBlindedInt(B, ITy, M3, KeySeed, "vm.bij.m3.op", "vm.bij.m3v");
    Value *K1C = ConstantInt::get(ITy, K1);
    Value *Y = nullptr;
    if (VarMV.IsAdd) {
      Y = B.CreateAdd(B.CreateAdd(B.CreateMul(VarMV.A, M1Val, "vm.bij.um"),
                                  K1C, "vm.bij.uk"),
                      B.CreateMul(VarMV.B, M1Val, "vm.bij.mm"), "vm.bij.a1");
    } else {
      Value *VF = B.CreateFreeze(VarMV.A, "vm.bij.vf");
      Value *MF = B.CreateFreeze(VarMV.B, "vm.bij.mf");
      Value *Carry = B.CreateShl(B.CreateAnd(VF, MF, "vm.bij.and"),
                                 ConstantInt::get(ITy, 1), "vm.bij.c");
      Value *U = B.CreateSub(VF, Carry, "vm.bij.u");
      Y = B.CreateAdd(B.CreateAdd(B.CreateMul(U, M1Val, "vm.bij.um"), K1C,
                                  "vm.bij.uk"),
                      B.CreateMul(MF, M1Val, "vm.bij.mm"), "vm.bij.a1");
    }
    Value *YFrz1 = B.CreateFreeze(Y, "vm.bij.f1");
    Y = B.CreateAdd(
        YFrz1,
        B.CreateOr(B.CreateMul(YFrz1, YFrz1, "vm.bij.sq1"),
                   ConstantInt::get(ITy, C1), "vm.bij.ks1"),
        "vm.bij.t1");
    Y = B.CreateXor(Y, B.CreateLShr(Y, ConstantInt::get(ITy, S1), "vm.bij.s1"),
                    "vm.bij.x1");
    Y = B.CreateAdd(B.CreateMul(Y, M2Val, "vm.bij.m2"),
                    ConstantInt::get(ITy, K2), "vm.bij.a2");
    Value *YFrz2 = B.CreateFreeze(Y, "vm.bij.f2");
    Y = B.CreateAdd(
        YFrz2,
        B.CreateOr(B.CreateMul(YFrz2, YFrz2, "vm.bij.sq2"),
                   ConstantInt::get(ITy, C2), "vm.bij.ks2"),
        "vm.bij.t2");
    Y = B.CreateXor(Y, B.CreateLShr(Y, ConstantInt::get(ITy, S2), "vm.bij.s2"),
                    "vm.bij.x2");
    Y = B.CreateAdd(B.CreateMul(Y, M3Val, "vm.bij.m3"),
                    ConstantInt::get(ITy, K3), "vm.bij.a3");
    return P.EnableHandlerNonlinear
               ? emitCubicEqICmp(B, Cmp->getPredicate(), Y, TargetVal,
                                 DivSeedRef, /*FreezeOperands=*/true)
               : B.CreateICmp(Cmp->getPredicate(), Y, TargetVal, "vm.bij.cmp");
  };
  auto EmitMaskedAnd =
      [&](MaskedVal X, MaskedVal Y, Value *MOut, bool Diversify,
          uint64_t &DivSeedRef, const std::array<int64_t, 16> *Avoid,
          std::array<int64_t, 16> *OutCoeffs) -> MaskedVal {
    Value *T0 =
        B.CreateXor(MOut, B.CreateAnd(X.A, Y.A, "vm.mand.vv"), "vm.mand.0");
    Value *T1 =
        B.CreateXor(T0, B.CreateAnd(X.A, Y.B, "vm.mand.vm"), "vm.mand.1");
    Value *T2 =
        B.CreateXor(T1, B.CreateAnd(X.B, Y.A, "vm.mand.mv"), "vm.mand.2");
    Value *Term3 = B.CreateAnd(X.B, Y.B, "vm.mand.mm");
    Value *VOut = Diversify
                      ? emitDiversifiedBinary(B, Instruction::Xor, T2, Term3,
                                              DivSeedRef, Avoid, OutCoeffs,
                                              P.EnableHandlerNonlinear,
                                              &P.NonlinearDiversifiedHandlers,
                                              /*FreezeOperands=*/true)
                      : B.CreateXor(T2, Term3, "vm.mand.v");
    return {VOut, MOut, false};
  };
  auto EmitMaskedInst =
      [&](Instruction *Inst, ArrayRef<MaskedVal> Ops, bool Diversify,
          bool CubicICmp, Value *&MaskState, uint64_t &DivSeedRef,
          const std::array<int64_t, 16> *Avoid,
          std::array<int64_t, 16> *OutCoeffs, bool CheckIntegrity = false,
          Value **SharedTagDelta32 = nullptr) -> MaskedVal {
    Type *DstTy = Inst->getType();
    unsigned Opc = Inst->getOpcode();
    switch (Opc) {
    case Instruction::Xor: {
      MaskedVal X = EnsureBool(Ops[0], MaskState);
      MaskedVal Y = EnsureBool(Ops[1], MaskState);
      Value *V = Diversify
                     ? emitDiversifiedBinary(B, Instruction::Xor, X.A, Y.A,
                                             DivSeedRef, Avoid, OutCoeffs,
                                             P.EnableHandlerNonlinear,
                                             &P.NonlinearDiversifiedHandlers,
                                             /*FreezeOperands=*/true)
                     : B.CreateXor(X.A, Y.A, "vm.mxor.v");
      Value *M = B.CreateXor(X.B, Y.B, "vm.mxor.m");
      return {V, M, false};
    }
    case Instruction::And: {
      MaskedVal X = EnsureBool(Ops[0], MaskState);
      MaskedVal Y = EnsureBool(Ops[1], MaskState);
      return EmitMaskedAnd(X, Y, NextDynMask(MaskState, DstTy), Diversify,
                           DivSeedRef, Avoid, OutCoeffs);
    }
    case Instruction::Or: {
      MaskedVal X = EnsureBool(Ops[0], MaskState);
      MaskedVal Y = EnsureBool(Ops[1], MaskState);
      if (LLVMGetIsDisjoint(wrap(Inst)) != 0) {
        Value *V = Diversify
                       ? emitDiversifiedBinary(B, Instruction::Xor, X.A, Y.A,
                                               DivSeedRef, Avoid, OutCoeffs,
                                               P.EnableHandlerNonlinear,
                                               &P.NonlinearDiversifiedHandlers,
                                               /*FreezeOperands=*/true)
                       : B.CreateXor(X.A, Y.A, "vm.mor.dv");
        return {V, B.CreateXor(X.B, Y.B, "vm.mor.dm"), false};
      }
      MaskedVal NX{B.CreateNot(X.A, "vm.mor.nx"), X.B, false};
      MaskedVal NY{B.CreateNot(Y.A, "vm.mor.ny"), Y.B, false};
      MaskedVal A = EmitMaskedAnd(NX, NY, NextDynMask(MaskState, DstTy),
                                  Diversify, DivSeedRef, Avoid, OutCoeffs);
      return {B.CreateNot(A.A, "vm.mor.v"), A.B, false};
    }
    case Instruction::Add: {
      MaskedVal X = ToAdd(Ops[0], MaskState);
      MaskedVal Y = ToAdd(Ops[1], MaskState);
      Value *U = Diversify
                     ? emitDiversifiedBinary(B, Instruction::Add, X.A, Y.A,
                                             DivSeedRef, Avoid, OutCoeffs,
                                             P.EnableHandlerNonlinear,
                                             &P.NonlinearDiversifiedHandlers,
                                             /*FreezeOperands=*/true)
                     : B.CreateAdd(X.A, Y.A, "vm.aff.add");
      Value *W = B.CreateAdd(X.B, Y.B, "vm.aff.add.b");
      return {U, W, true};
    }
    case Instruction::Sub: {
      MaskedVal X = ToAdd(Ops[0], MaskState);
      MaskedVal Y = ToAdd(Ops[1], MaskState);
      Value *U = Diversify
                     ? emitDiversifiedBinary(B, Instruction::Sub, X.A, Y.A,
                                             DivSeedRef, Avoid, OutCoeffs,
                                             P.EnableHandlerNonlinear,
                                             &P.NonlinearDiversifiedHandlers,
                                             /*FreezeOperands=*/true)
                     : B.CreateSub(X.A, Y.A, "vm.aff.sub");
      Value *W = B.CreateSub(X.B, Y.B, "vm.aff.sub.b");
      return {U, W, true};
    }
    case Instruction::Mul: {
      MaskedVal X = ToAdd(Ops[0], MaskState);
      MaskedVal Y = ToAdd(Ops[1], MaskState);
      Value *R = NextDynMask(MaskState, DstTy);
      Value *U = B.CreateAdd(
          B.CreateAdd(B.CreateMul(X.A, Y.A, "vm.mmul.uu"),
                      B.CreateMul(X.A, Y.B, "vm.mmul.uw"), "vm.mmul.u1"),
          R, "vm.aff.mul.s");
      Value *W = B.CreateSub(
          B.CreateAdd(B.CreateMul(X.B, Y.A, "vm.mmul.wu"),
                      B.CreateMul(X.B, Y.B, "vm.mmul.ww"), "vm.mmul.w1"),
          R, "vm.mmul.w");
      return {U, W, true};
    }
    case Instruction::Shl:
    case Instruction::LShr:
    case Instruction::AShr: {
      MaskedVal X = EnsureBool(Ops[0], MaskState);
      Value *Amt = Ops.size() > 1 ? UnmaskShare(Ops[1]) : Inst->getOperand(1);
      if (Opc == Instruction::Shl)
        return {B.CreateShl(X.A, Amt, "vm.mshl.v"),
                B.CreateShl(X.B, Amt, "vm.mshl.m"), false};
      if (Opc == Instruction::LShr)
        return {B.CreateLShr(X.A, Amt, "vm.mlshr.v"),
                B.CreateLShr(X.B, Amt, "vm.mlshr.m"), false};
      return {B.CreateAShr(X.A, Amt, "vm.mashr.v"),
              B.CreateAShr(X.B, Amt, "vm.mashr.m"), false};
    }
    case Instruction::Trunc:
      return {B.CreateTrunc(Ops[0].A, DstTy, "vm.mtrunc.a"),
              B.CreateTrunc(Ops[0].B, DstTy, "vm.mtrunc.b"), Ops[0].IsAdd};
    case Instruction::Freeze:
      return {B.CreateFreeze(Ops[0].A, "vm.mfrz.a"),
              B.CreateFreeze(Ops[0].B, "vm.mfrz.b"), Ops[0].IsAdd};
    case Instruction::ZExt: {
      MaskedVal X = EnsureBool(Ops[0], MaskState);
      return {B.CreateZExt(X.A, DstTy, "vm.mzext.v"),
              B.CreateZExt(X.B, DstTy, "vm.mzext.m"), false};
    }
    case Instruction::SExt: {
      MaskedVal X = EnsureBool(Ops[0], MaskState);
      return {B.CreateSExt(X.A, DstTy, "vm.msext.v"),
              B.CreateSExt(X.B, DstTy, "vm.msext.m"), false};
    }
    case Instruction::ICmp: {
      auto *Cmp = cast<ICmpInst>(Inst);
      unsigned VarOpIdx = 0;
      const ConstantInt *FoldCI = nullptr;
      Value *Cond = nullptr;
      if (HasFoldedConstICmp(Cmp, VarOpIdx, FoldCI)) {
        Cond = EmitFoldedConstICmp(Cmp, Ops[0], FoldCI, DivSeedRef);
      } else {
        ICmpInst::Predicate Pred = Cmp->getPredicate();
        if ((Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE) &&
            Cmp->getOperand(0)->getType()->isIntegerTy()) {
          Value *TD32 = nullptr;
          if (CheckIntegrity && UseRegMask) {
            if (SharedTagDelta32 && *SharedTagDelta32) {
              TD32 = *SharedTagDelta32;
            } else {
              TD32 = FoldDelta(EmitTagDelta(), I32);
              if (SharedTagDelta32)
                *SharedTagDelta32 = TD32;
            }
          }
          Cond = EmitMaskedValEqCmp(Cmp, Ops[0], Ops[1], MaskState, DivSeedRef,
                                    CubicICmp, TD32);
        } else {
          Cond = B.CreateICmp(Pred, UnmaskShare(Ops[0]), UnmaskShare(Ops[1]),
                              "vm.mcmp.p");
        }
      }
      Value *M1 = NextDynMask(MaskState, B.getInt1Ty());
      return {B.CreateXor(Cond, M1, "vm.mcmp.v"), M1, false};
    }
    case Instruction::Select: {
      Value *CondPlain = UnmaskShare(Ops[0]);
      Value *MOut = NextDynMask(MaskState, DstTy);
      MaskedVal TV = ToBoolWithMask(Ops[1], MOut);
      MaskedVal FV = ToBoolWithMask(Ops[2], MOut);
      return {B.CreateSelect(CondPlain, TV.A, FV.A, "vm.aff.sel"), MOut, false};
    }
    case Instruction::Call: {
      auto *Call = cast<CallInst>(Inst);
      if (lyraPureScalarBarrier(*Call)) {
        auto *Clone = cast<CallInst>(Call->clone());
        Clone->setDebugLoc(DebugLoc());
        Clone->dropDbgRecords();
        Clone->setArgOperand(0, Ops[0].A);
        Clone->setAttributes(callAttributes(*Call));
        if (Clone->getTailCallKind() == CallInst::TCK_Tail)
          Clone->setTailCallKind(CallInst::TCK_None);
        B.Insert(Clone);
        return {Clone, Ops[0].B, Ops[0].IsAdd};
      }
      Intrinsic::ID ID = scalarIntegerIntrinsic(*Call);
      if (ID == Intrinsic::fshl || ID == Intrinsic::fshr) {
        MaskedVal X = EnsureBool(Ops[0], MaskState);
        MaskedVal Y = EnsureBool(Ops[1], MaskState);
        Value *Amt =
            Ops.size() > 2 ? UnmaskShare(Ops[2]) : Call->getArgOperand(2);
        Function *IntrFn = Intrinsic::getOrInsertDeclaration(&M, ID, {DstTy});
        return {B.CreateCall(IntrFn, {X.A, Y.A, Amt}, "vm.mfsh.v"),
                B.CreateCall(IntrFn, {X.B, Y.B, Amt}, "vm.mfsh.m"), false};
      }
      if (ID == Intrinsic::bswap || ID == Intrinsic::bitreverse) {
        MaskedVal X = EnsureBool(Ops[0], MaskState);
        Function *IntrFn = Intrinsic::getOrInsertDeclaration(&M, ID, {DstTy});
        return {B.CreateCall(IntrFn, {X.A}, "vm.mbit.v"),
                B.CreateCall(IntrFn, {X.B}, "vm.mbit.m"), false};
      }
      break;
    }
    default:
      break;
    }
    Instruction *Clone = Inst->clone();
    Clone->setDebugLoc(DebugLoc());
    Clone->dropDbgRecords();
    unsigned RefPos = 0;
    for (unsigned O = 0; O != Clone->getNumOperands(); ++O)
      if (!fixedOperand(*Inst, O) &&
          !foldedConstICmpOperand(*Inst, O, P.FoldConstICmp))
        Clone->setOperand(O, UnmaskShare(Ops[RefPos++]));
    if (auto *Call = dyn_cast<CallInst>(Clone)) {
      Call->setAttributes(callAttributes(cast<CallInst>(*Inst)));
      if (Call->getTailCallKind() == CallInst::TCK_Tail)
        Call->setTailCallKind(CallInst::TCK_None);
    }
    B.Insert(Clone);
    Value *MOut = NextDynMask(MaskState, DstTy);
    return {B.CreateXor(Clone, MOut, "vm.mfall.v"), MOut, false};
  };
  auto CanEmitMaskedOperation = [&](const Instruction *I) -> bool {
    if (!UseRegMask || !I || !I->getType()->isIntegerTy())
      return false;
    for (unsigned O = 0; O != I->getNumOperands(); ++O)
      if (!fixedOperand(*I, O) && !I->getOperand(O)->getType()->isIntegerTy())
        return false;
    unsigned Opc = I->getOpcode();
    if (Opc == Instruction::Add || Opc == Instruction::Sub ||
        Opc == Instruction::Mul || Opc == Instruction::Xor ||
        Opc == Instruction::And || Opc == Instruction::Or ||
        Opc == Instruction::Shl || Opc == Instruction::LShr ||
        Opc == Instruction::AShr || Opc == Instruction::Trunc ||
        Opc == Instruction::ZExt || Opc == Instruction::SExt ||
        Opc == Instruction::Select)
      return true;
    if (auto *C = dyn_cast<CallInst>(I)) {
      if (lyraPureScalarBarrier(*C))
        return true;
      Intrinsic::ID ID = scalarIntegerIntrinsic(*C);
      return ID == Intrinsic::fshl || ID == Intrinsic::fshr ||
             ID == Intrinsic::bswap || ID == Intrinsic::bitreverse;
    }
    return false;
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
  if (UseRegMask) {
    B.CreateStore(ConstantInt::get(I64, 0), TagCell);
    for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
      if (!NonceStorage[PoolIdx])
        continue;
      uint32_t NSize = NoncePoolMask[PoolIdx] + 1;
      auto *ArrTy = cast<ArrayType>(NonceStorage[PoolIdx]->getAllocatedType());
      Type *NTy = ArrTy->getElementType();
      auto *SArrTy = cast<ArrayType>(Storage[PoolIdx]->getAllocatedType());
      Type *STy = SArrTy->getElementType();
      BasicBlock *PreBB = B.GetInsertBlock();
      BasicBlock *LoopBB = BasicBlock::Create(C, "vm.zinit.loop", &T);
      BasicBlock *ExitBB = BasicBlock::Create(C, "vm.zinit.exit", &T);
      B.CreateBr(LoopBB);
      B.SetInsertPoint(LoopBB);
      PHINode *IdxPhi = B.CreatePHI(I32, 2, "vm.zinit.i");
      IdxPhi->addIncoming(B.getInt32(0), PreBB);
      B.CreateStore(
          ConstantInt::get(NTy, 0),
          B.CreateInBoundsGEP(ArrTy, NonceStorage[PoolIdx],
                              {B.getInt32(0), IdxPhi}, "vm.zinit.np"));
      B.CreateStore(
          ConstantInt::get(STy, 0),
          B.CreateInBoundsGEP(SArrTy, Storage[PoolIdx],
                              {B.getInt32(0), IdxPhi}, "vm.zinit.sp"));
      Value *NextI = B.CreateAdd(IdxPhi, B.getInt32(1), "vm.zinit.in");
      IdxPhi->addIncoming(NextI, LoopBB);
      B.CreateCondBr(
          B.CreateICmpEQ(NextI, B.getInt32(NSize), "vm.zinit.done"), ExitBB,
          LoopBB);
      B.SetInsertPoint(ExitBB);
    }
  }
  for (Argument &A : F.args())
    Initialize(&A, T.getArg(A.getArgNo()));
  for (size_t I = 0; I != P.Allocas.size(); ++I)
    Initialize(P.Allocas[I], ClonedAllocas[I]);
  SmallVector<Constant *, 32> OrderedConstants(P.Constants.begin(),
                                               P.Constants.end());
  if (UseRegMask && OrderedConstants.size() > 1) {
    for (size_t I = OrderedConstants.size(); I > 1; --I) {
      size_t J = static_cast<size_t>(nextRandom(OpaqueSeed) % I);
      std::swap(OrderedConstants[I - 1], OrderedConstants[J]);
    }
  }
  SmallVector<SmallVector<ConstantInt *, 32>, 16> PooledConstInits(
      P.Pools.size());
  SmallVector<Constant *, 32> InlineConstants;
  for (Constant *K : OrderedConstants) {
    if (auto *CI = dyn_cast<ConstantInt>(K); CI && IsAffType(CI->getType())) {
      unsigned Width = CI->getBitWidth();
      if (Width == 8 || Width == 16 || Width == 32 || Width == 64) {
        PooledConstInits[PoolIndex(CI->getType())].push_back(CI);
        continue;
      }
    }
    InlineConstants.push_back(K);
  }
  for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
    auto &List = PooledConstInits[PoolIdx];
    if (List.size() < 2) {
      for (ConstantInt *CI : List)
        InlineConstants.push_back(CI);
      List.clear();
    }
  }
  for (Constant *K : InlineConstants) {
    if (auto *CI = dyn_cast<ConstantInt>(K); CI && IsAffType(CI->getType())) {
      auto *ITy = cast<IntegerType>(CI->getType());
      unsigned Width = ITy->getBitWidth();
      uint64_t Mask =
          Width == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
      uint64_t Scaled = (CI->getZExtValue() ^ AffA64) & Mask;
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
      Value *EncConst = B.CreateXor(B.CreateXor(ScaledVal, W.BW, "vm.msk.c1"),
                                    AffA(ITy), "vm.aff.const");
      FinishWriteX(ITy, IdxVal, EncConst, W.BNT, W.CurStep,
                   /*AdvanceStep=*/false, W.SlotKey, W.AddM);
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
  for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
    const auto &List = PooledConstInits[PoolIdx];
    if (List.empty())
      continue;
    auto *ITy = cast<IntegerType>(P.Pools[PoolIdx].Ty);
    unsigned Width = ITy->getBitWidth();
    uint64_t Mask = Width == 64 ? ~UINT64_C(0) : ((UINT64_C(1) << Width) - 1);
    uint32_t N = static_cast<uint32_t>(List.size());
    uint32_t IdxKey = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    uint32_t IdxStride = static_cast<uint32_t>(nextRandom(OpaqueSeed)) | 1u;
    uint64_t ValStride64 = nextRandom(OpaqueSeed) | UINT64_C(1);
    uint64_t NonceBase64 = nextRandom(OpaqueSeed) | UINT64_C(1);
    uint64_t NonceStride64 = nextRandom(OpaqueSeed) | UINT64_C(1);
    SmallVector<Constant *, 32> EncIdxs;
    SmallVector<Constant *, 32> EncVals;
    EncIdxs.reserve(N);
    EncVals.reserve(N);
    for (uint32_t K = 0; K != N; ++K) {
      ConstantInt *CI = List[K];
      Register R = P.Registers.lookup(CI);
      uint32_t PhysIdx = RegLogToPhys[R.Pool][R.Index];
      uint32_t EncIdx = PhysIdx ^ static_cast<uint32_t>(IdxKey + K * IdxStride);
      uint64_t EntryKey =
          (AffA64 ^ (static_cast<uint64_t>(K) * ValStride64)) & Mask;
      uint64_t EncVal = (CI->getZExtValue() ^ EntryKey) & Mask;
      EncIdxs.push_back(ConstantInt::get(I32, EncIdx));
      EncVals.push_back(ConstantInt::get(ITy, EncVal));
    }
    ArrayType *IdxArrTy = ArrayType::get(I32, N);
    ArrayType *ValArrTy = ArrayType::get(ITy, N);
    auto *IdxGV = new GlobalVariable(
        M, IdxArrTy, true, GlobalValue::PrivateLinkage,
        ConstantArray::get(IdxArrTy, EncIdxs),
        P.Name + ".lyra.vm.cidx." + std::to_string(PoolIdx));
    IdxGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    IdxGV->setAlignment(Align(4));
    Out.ExtraGlobals.push_back(IdxGV);
    auto *ValGV = new GlobalVariable(
        M, ValArrTy, true, GlobalValue::PrivateLinkage,
        ConstantArray::get(ValArrTy, EncVals),
        P.Name + ".lyra.vm.cval." + std::to_string(PoolIdx));
    ValGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
    ValGV->setAlignment(Align(Width / 8));
    Out.ExtraGlobals.push_back(ValGV);
    if (P.EnableKeyedBytecode && CanBarrier)
      P.BlindedVmConstants += N;
    BasicBlock *PreBB = B.GetInsertBlock();
    BasicBlock *LoopBB = BasicBlock::Create(C, "vm.cinit.loop", &T);
    BasicBlock *ExitBB = BasicBlock::Create(C, "vm.cinit.exit", &T);
    B.CreateBr(LoopBB);
    B.SetInsertPoint(LoopBB);
    PHINode *IdxPhi = B.CreatePHI(I32, 2, "vm.cinit.i");
    IdxPhi->addIncoming(B.getInt32(0), PreBB);
    Value *RawIdx = B.CreateLoad(
        I32, B.CreateInBoundsGEP(IdxArrTy, IdxGV, {B.getInt32(0), IdxPhi},
                                 "vm.cinit.ip"),
        "vm.cinit.ri");
    Value *IdxMask = B.CreateAdd(
        B.getInt32(IdxKey),
        B.CreateMul(IdxPhi, B.getInt32(IdxStride), "vm.cinit.is"),
        "vm.cinit.im");
    Value *PhysIdx = B.CreateXor(RawIdx, IdxMask, "vm.cinit.pi");
    Value *EncC = B.CreateLoad(
        ITy, B.CreateInBoundsGEP(ValArrTy, ValGV, {B.getInt32(0), IdxPhi},
                                 "vm.cinit.vp"),
        "vm.cinit.rv");
    Value *I64Idx = B.CreateZExt(IdxPhi, I64, "vm.cinit.i64");
    Value *ITyIdx = TruncOrSame(I64Idx, ITy, "vm.cinit.ity");
    Value *EntryKey = B.CreateXor(
        AffA(ITy),
        B.CreateMul(ITyIdx, ConstantInt::get(ITy, ValStride64 & Mask),
                    "vm.cinit.ks"),
        "vm.cinit.key");
    Value *InitMix = B.CreateXor(
        RegSaltVal,
        B.CreateAdd(
            ConstantInt::get(I64, NonceBase64),
            B.CreateMul(I64Idx, ConstantInt::get(I64, NonceStride64),
                        "vm.cinit.ns"),
            "vm.cinit.nb"),
        "vm.rm.init.b");
    bool Wide = Width > 32;
    IntegerType *NTy = Wide ? I64 : cast<IntegerType>(I32);
    Value *SlotKey = ComputeSlotKey(Wide, PhysIdx);
    Value *BNT = TruncOrSame(InitMix, NTy, "vm.rm.bnt");
    auto [BW, AddM] = DeriveSlotMasks(ITy, BNT, SlotKey);
    Value *EncConst = B.CreateXor(B.CreateXor(EncC, BW, "vm.msk.c1"), EntryKey,
                                  "vm.aff.const");
    FinishWriteX(ITy, PhysIdx, EncConst, BNT, nullptr, /*AdvanceStep=*/false,
                 SlotKey, AddM);
    Value *NextI = B.CreateAdd(IdxPhi, B.getInt32(1), "vm.cinit.next");
    IdxPhi->addIncoming(NextI, LoopBB);
    B.CreateCondBr(B.CreateICmpEQ(NextI, B.getInt32(N), "vm.cinit.done"),
                   ExitBB, LoopBB);
    B.SetInsertPoint(ExitBB);
  }
  BasicBlock *EntryTail = B.GetInsertBlock();
  B.CreateBr(Dispatch);

  B.SetInsertPoint(Dispatch);
  PHINode *PC = B.CreatePHI(I32, P.Handlers.size() + 1, "vm.pc");
  PC->addIncoming(InitPcVal, EntryTail);
  PHINode *DispCnt =
      UseRegMask ? B.CreatePHI(I32, P.Handlers.size() + 1, "vm.disp.cnt")
                 : nullptr;
  Value *NextDisp = nullptr;
  if (DispCnt) {
    DispCnt->addIncoming(B.getInt32(0), EntryTail);
    NextDisp = B.CreateAdd(DispCnt, B.getInt32(1), "vm.disp.next");
  }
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
  if (UseRegMask && PcKey) {
    DispatchPcMix32 = B.CreateXor(PcKey, RegSaltShr32, "vm.disp.pm32");
    DispatchPcMix64 = B.CreateXor(B.CreateZExt(PcKey, I64, "vm.disp.pc64"),
                                  RegSaltShrVal, "vm.disp.pm64");
    Value *CntMix64 = B.CreateMul(
        B.CreateXor(B.CreateZExt(DispCnt, I64, "vm.disp.c64"), DispatchPcMix64,
                    "vm.disp.cx"),
        RegStepMulVal, "vm.disp.cm");
    DispatchCommitMask64 = B.CreateXor(
        CntMix64,
        B.CreateLShr(CntMix64, ConstantInt::get(I64, 21), "vm.disp.cs"),
        "vm.disp.cb64");
    DispatchCommitMask32 =
        B.CreateTrunc(DispatchCommitMask64, I32, "vm.disp.cb32");
  }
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
  Value *DispatchTagMask = nullptr;
  if (DispCnt) {
    BasicBlock *PreBB = B.GetInsertBlock();
    BasicBlock *CheckBB = BasicBlock::Create(C, "vm.tag.chk", &T);
    BasicBlock *JoinBB = BasicBlock::Create(C, "vm.tag.join", &T);
    Value *PhaseVal =
        B.CreateAnd(DispCnt, B.getInt32(TagCheckMask), "vm.tag.phase");
    B.CreateCondBr(
        B.CreateICmpEQ(PhaseVal, B.getInt32(TagCheckPhase), "vm.tag.go"),
        CheckBB, JoinBB);
    B.SetInsertPoint(CheckBB);
    Value *Delta = EmitTagDelta();
    Value *MaskVal = FoldDelta(Delta, I32);
    BasicBlock *CheckEndBB = B.GetInsertBlock();
    B.CreateBr(JoinBB);
    B.SetInsertPoint(JoinBB);
    PHINode *MaskPhi = B.CreatePHI(I32, 2, "vm.tag.dm");
    MaskPhi->addIncoming(B.getInt32(0), PreBB);
    MaskPhi->addIncoming(MaskVal, CheckEndBB);
    DispatchTagMask = MaskPhi;
  }
  Value *DispatchKey = Field(0);
  if (DispatchTagMask)
    DispatchKey = B.CreateXor(DispatchKey, DispatchTagMask, "vm.disp.tag");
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
      if (UseRegMask) {
        // Tier 21: hoist tag integrity verification before ReadAff / Dag.Ops
        // (Storage/NonceStorage/TagCell are unmodified until CommitMaskedStore)
        // so intermediate 64-bit masked shares are never spilled across
        // vm.tag.loop.
        bool NeedTagDelta = false;
        for (const DagOp &Op : H.Dag.Ops) {
          if (!Op.CheckIntegrity)
            continue;
          if (auto *Cmp = dyn_cast<ICmpInst>(Op.Inst)) {
            unsigned UnusedVar = 0;
            const ConstantInt *UnusedCI = nullptr;
            ICmpInst::Predicate Pred = Cmp->getPredicate();
            if (!HasFoldedConstICmp(Cmp, UnusedVar, UnusedCI) &&
                (Pred == ICmpInst::ICMP_EQ || Pred == ICmpInst::ICMP_NE) &&
                Cmp->getOperand(0)->getType()->isIntegerTy()) {
              NeedTagDelta = true;
              break;
            }
          }
        }
        Value *DagTagDelta32 =
            NeedTagDelta ? FoldDelta(EmitTagDelta(), I32) : nullptr;

        // Tier 21: detect internal 64-bit dynamic equality comparisons whose
        // operands are single-use internal `(zext(hi32) << 32) | zext(lo32)`
        // packers, so we skip emitting 64-bit shares entirely and compare via
        // 32-bit cross-rotated halves (EmitMaskedValEqCmp64Halves).
        struct DagHalvesEqInfo {
          bool Active = false;
          bool Packed[2] = {false, false};
          int32_t LoRef[2] = {0, 0};
          int32_t HiRef[2] = {0, 0};
        };
        SmallVector<bool, MaxSuperDagOps> SkipDagOp(H.Dag.Ops.size(), false);
        SmallVector<DagHalvesEqInfo, MaxSuperDagOps> HalvesEq(H.Dag.Ops.size());
        if (P.EnableOpaqueDispatch && CanBarrier) {
          SmallVector<unsigned, MaxSuperDagOps> InternalUses(H.Dag.Ops.size(),
                                                             0);
          for (const DagOp &Op : H.Dag.Ops) {
            for (int32_t Ref : Op.OperandRef) {
              if (Ref < 0)
                ++InternalUses[static_cast<size_t>(-1 - Ref)];
            }
          }
          if (!H.Dag.Ops.empty())
            ++InternalUses[H.Dag.Ops.size() - 1];

          auto MatchDagPack64 = [&](int32_t Ref, int32_t &LoRef, int32_t &HiRef,
                                    SmallVectorImpl<size_t> &PackNodes) -> bool {
            if (Ref >= 0)
              return false;
            size_t PackIdx = static_cast<size_t>(-1 - Ref);
            if (InternalUses[PackIdx] != 1)
              return false;
            const DagOp &PO = H.Dag.Ops[PackIdx];
            unsigned Opc = PO.Inst->getOpcode();
            if ((Opc != Instruction::Or && Opc != Instruction::Add) ||
                !PO.Inst->getType()->isIntegerTy(64) ||
                PO.OperandRef.size() != 2)
              return false;
            for (unsigned Order = 0; Order != 2; ++Order) {
              int32_t LoZRef = PO.OperandRef[Order];
              int32_t HiShlRef = PO.OperandRef[1 - Order];
              if (LoZRef >= 0 || HiShlRef >= 0)
                continue;
              size_t LoZIdx = static_cast<size_t>(-1 - LoZRef);
              size_t HiShlIdx = static_cast<size_t>(-1 - HiShlRef);
              if (InternalUses[LoZIdx] != 1 || InternalUses[HiShlIdx] != 1)
                continue;
              const DagOp &LoZOp = H.Dag.Ops[LoZIdx];
              if (!isa<ZExtInst>(LoZOp.Inst) || LoZOp.OperandRef.size() != 1 ||
                  !LoZOp.Inst->getOperand(0)->getType()->isIntegerTy(32))
                continue;
              const DagOp &HiShlOp = H.Dag.Ops[HiShlIdx];
              if (HiShlOp.Inst->getOpcode() != Instruction::Shl ||
                  HiShlOp.OperandRef.size() != 1)
                continue;
              auto *Amt = dyn_cast<ConstantInt>(HiShlOp.Inst->getOperand(1));
              if (!Amt || !Amt->equalsInt(32))
                continue;
              int32_t HiZRef = HiShlOp.OperandRef[0];
              if (HiZRef >= 0)
                continue;
              size_t HiZIdx = static_cast<size_t>(-1 - HiZRef);
              if (InternalUses[HiZIdx] != 1)
                continue;
              const DagOp &HiZOp = H.Dag.Ops[HiZIdx];
              if (!isa<ZExtInst>(HiZOp.Inst) || HiZOp.OperandRef.size() != 1 ||
                  !HiZOp.Inst->getOperand(0)->getType()->isIntegerTy(32))
                continue;
              LoRef = LoZOp.OperandRef[0];
              HiRef = HiZOp.OperandRef[0];
              PackNodes.assign({PackIdx, LoZIdx, HiShlIdx, HiZIdx});
              return true;
            }
            return false;
          };

          for (size_t Idx = 0; Idx != H.Dag.Ops.size(); ++Idx) {
            const DagOp &Op = H.Dag.Ops[Idx];
            auto *Cmp = dyn_cast<ICmpInst>(Op.Inst);
            if (!Cmp)
              continue;
            unsigned UnusedVar = 0;
            const ConstantInt *UnusedCI = nullptr;
            if (HasFoldedConstICmp(Cmp, UnusedVar, UnusedCI))
              continue;
            ICmpInst::Predicate Pred = Cmp->getPredicate();
            if ((Pred != ICmpInst::ICMP_EQ && Pred != ICmpInst::ICMP_NE) ||
                !Cmp->getOperand(0)->getType()->isIntegerTy(64) ||
                Op.OperandRef.size() != 2)
              continue;
            DagHalvesEqInfo Info;
            SmallVector<size_t, 8> AllSkip;
            for (unsigned Side = 0; Side != 2; ++Side) {
              SmallVector<size_t, 4> SideSkip;
              if (MatchDagPack64(Op.OperandRef[Side], Info.LoRef[Side],
                                 Info.HiRef[Side], SideSkip)) {
                Info.Packed[Side] = true;
                Info.Active = true;
                AllSkip.append(SideSkip.begin(), SideSkip.end());
              }
            }
            if (Info.Active) {
              HalvesEq[Idx] = Info;
              for (size_t S : AllSkip)
                SkipDagOp[S] = true;
            }
          }
        }

        Value *MaskState = InitDynMaskState();
        SmallVector<MaskedVal, MaxSuperDagInputs> ExtVals;
        SmallVector<MaskedVal, MaxSuperDagInputs> ExtAddCache;
        ExtVals.reserve(H.Dag.InputTypes.size());
        ExtAddCache.resize(H.Dag.InputTypes.size());
        for (size_t K = 0; K != H.Dag.InputTypes.size(); ++K) {
          auto [Vk, Bk] = ReadAff(H.Dag.InputTypes[K], Field(2 + K));
          ExtVals.push_back({Vk, Bk, false});
        }
        SmallVector<MaskedVal, MaxSuperDagOps> IntVals;
        SmallVector<MaskedVal, MaxSuperDagOps> IntBoolCache;
        SmallVector<MaskedVal, MaxSuperDagOps> IntAddCache;
        IntVals.reserve(H.Dag.Ops.size());
        IntBoolCache.resize(H.Dag.Ops.size());
        IntAddCache.resize(H.Dag.Ops.size());
        auto NeedsAddInput = [](const Instruction *Inst, unsigned ArgIdx) {
          unsigned Opc = Inst->getOpcode();
          return (Opc == Instruction::Add || Opc == Instruction::Sub ||
                  Opc == Instruction::Mul) &&
                 ArgIdx < 2;
        };
        auto NeedsBoolInput = [](const Instruction *Inst, unsigned ArgIdx) {
          unsigned Opc = Inst->getOpcode();
          if (Opc == Instruction::Xor || Opc == Instruction::And ||
              Opc == Instruction::Or || Opc == Instruction::ZExt ||
              Opc == Instruction::SExt)
            return true;
          if (Opc == Instruction::Shl || Opc == Instruction::LShr ||
              Opc == Instruction::AShr)
            return ArgIdx == 0;
          if (auto *C = dyn_cast<CallInst>(Inst)) {
            Intrinsic::ID ID = scalarIntegerIntrinsic(*C);
            if (ID == Intrinsic::fshl || ID == Intrinsic::fshr)
              return ArgIdx < 2;
            if (ID == Intrinsic::bswap || ID == Intrinsic::bitreverse)
              return ArgIdx == 0;
          }
          return false;
        };
        auto ResolveRaw = [&](int32_t Ref) -> MaskedVal {
          return Ref >= 0 ? ExtVals[static_cast<size_t>(Ref)]
                          : IntVals[static_cast<size_t>(-1 - Ref)];
        };
        auto ResolveFor = [&](int32_t Ref, const Instruction *Consumer,
                              unsigned ArgIdx) -> MaskedVal {
          if (Ref >= 0) {
            size_t Idx = static_cast<size_t>(Ref);
            if (NeedsAddInput(Consumer, ArgIdx)) {
              if (!ExtAddCache[Idx].A)
                ExtAddCache[Idx] = ToAdd(ExtVals[Idx], MaskState);
              return ExtAddCache[Idx];
            }
            return ExtVals[Idx];
          }
          size_t Idx = static_cast<size_t>(-1 - Ref);
          MaskedVal Base = IntVals[Idx];
          if (NeedsAddInput(Consumer, ArgIdx) && !Base.IsAdd) {
            if (!IntAddCache[Idx].A)
              IntAddCache[Idx] = ToAdd(Base, MaskState);
            return IntAddCache[Idx];
          }
          if (NeedsBoolInput(Consumer, ArgIdx) && Base.IsAdd) {
            if (!IntBoolCache[Idx].A)
              IntBoolCache[Idx] = EnsureBool(Base, MaskState);
            return IntBoolCache[Idx];
          }
          return Base;
        };
        for (size_t Idx = 0; Idx != H.Dag.Ops.size(); ++Idx) {
          if (SkipDagOp[Idx]) {
            IntVals.push_back({nullptr, nullptr, false});
            continue;
          }
          const DagOp &Op = H.Dag.Ops[Idx];
          if (HalvesEq[Idx].Active) {
            const DagHalvesEqInfo &Info = HalvesEq[Idx];
            auto ExtractHalves =
                [&](unsigned Side) -> std::pair<MaskedVal, MaskedVal> {
              if (Info.Packed[Side]) {
                return {ResolveRaw(Info.LoRef[Side]),
                        ResolveRaw(Info.HiRef[Side])};
              }
              MaskedVal Full = ResolveRaw(Op.OperandRef[Side]);
              if (Full.IsAdd)
                Full = ToBoolWithMask(Full, NextDynMask(MaskState, I64),
                                      /*Unroll=*/true);
              MaskedVal Lo{B.CreateTrunc(Full.A, I32, "vm.eq.slo"),
                           B.CreateTrunc(Full.B, I32, "vm.eq.smlo"), false};
              MaskedVal Hi{
                  B.CreateTrunc(
                      B.CreateLShr(Full.A, ConstantInt::get(I64, 32),
                                   "vm.eq.shis"),
                      I32, "vm.eq.shi"),
                  B.CreateTrunc(
                      B.CreateLShr(Full.B, ConstantInt::get(I64, 32),
                                   "vm.eq.smhis"),
                      I32, "vm.eq.smhi"),
                  false};
              return {Lo, Hi};
            };
            auto [LLo, LHi] = ExtractHalves(0);
            auto [RLo, RHi] = ExtractHalves(1);
            Value *Cond = EmitMaskedValEqCmp64Halves(
                cast<ICmpInst>(Op.Inst), LLo, LHi, RLo, RHi, MaskState, DivSeed,
                Op.CheckIntegrity ? DagTagDelta32 : nullptr);
            Value *M1 = NextDynMask(MaskState, B.getInt1Ty());
            IntVals.push_back(
                {B.CreateXor(Cond, M1, "vm.mcmp.v"), M1, false});
            continue;
          }
          SmallVector<MaskedVal, 4> OpArgs;
          OpArgs.reserve(Op.OperandRef.size());
          for (unsigned K = 0; K != Op.OperandRef.size(); ++K)
            OpArgs.push_back(ResolveFor(Op.OperandRef[K], Op.Inst, K));
          IntVals.push_back(EmitMaskedInst(
              Op.Inst, OpArgs, Op.Diversify, Op.CubicICmp, MaskState, DivSeed,
              nullptr, nullptr, Op.CheckIntegrity, &DagTagDelta32));
        }
        unsigned LastOpc = H.Dag.Ops.back().Inst->getOpcode();
        const char *FixName = LastOpc == Instruction::Mul ? "vm.aff.mul.fix"
                              : LastOpc == Instruction::Add ? "vm.aff.add.fix"
                              : LastOpc == Instruction::Sub ? "vm.aff.sub.fix"
                                                            : "vm.reg.enc";
        CommitMaskedStore(H.Dag.ResultType, Field(1), IntVals.back(), FixName);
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
              if (!fixedOperand(*Op.Inst, O) &&
                  !fixedDagShiftOperand(*Op.Inst, O))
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
        if (!WriteReg(H.Dag.ResultType, Field(1), IntVals.back()))
          Next = FallthroughNext();
      }
      break;
    }
    case Kind::SuperBinary:
    case Kind::SuperBranch:
    case Kind::SuperSelect: {
      if (H.K == Kind::SuperBinary && UseRegMask) {
        Type *Ty = H.Source->getType();
        Value *MaskState = InitDynMaskState();
        auto [V0, B0] = ReadAff(Ty, Field(2));
        auto [V1, B1] = ReadAff(Ty, Field(3));
        MaskedVal FirstMV = EmitMaskedInst(
            H.Source, {{V0, B0, false}, {V1, B1, false}}, H.DiversifyFirst,
            false, MaskState, DivSeed, nullptr, nullptr);
        auto [VO, BO] = ReadAff(Ty, Field(4));
        MaskedVal OtherMV{VO, BO, false};
        MaskedVal LMV = (H.Forward == 0) ? FirstMV : OtherMV;
        MaskedVal RMV = (H.Forward == 0) ? OtherMV : FirstMV;
        MaskedVal OutMV = EmitMaskedInst(H.Second, {LMV, RMV},
                                         H.DiversifySecond, false, MaskState,
                                         DivSeed, nullptr, nullptr);
        unsigned SecOpc = H.Second->getOpcode();
        const char *FixName = SecOpc == Instruction::Mul ? "vm.aff.mul.fix"
                              : SecOpc == Instruction::Add ? "vm.aff.add.fix"
                              : SecOpc == Instruction::Sub ? "vm.aff.sub.fix"
                                                           : "vm.reg.enc";
        CommitMaskedStore(H.Second->getType(), Field(1), OutMV, FixName);
        break;
      }
      Value *FirstVal = nullptr;
      unsigned FoldVarOpIdx = 0;
      const ConstantInt *FoldCI = nullptr;
      if (H.K == Kind::SuperBinary && H.DiversifyFirst) {
        Value *Op0 = ReadReg(H.Source->getOperand(0)->getType(), Field(2));
        Value *Op1 = ReadReg(H.Source->getOperand(1)->getType(), Field(3));
        FirstVal = emitDiversifiedBinary(B, H.Source->getOpcode(), Op0, Op1,
                                         DivSeed, nullptr, nullptr,
                                         P.EnableHandlerNonlinear,
                                         &P.NonlinearDiversifiedHandlers,
                                         P.EnableOpaqueDispatch);
      } else if (HasFoldedConstICmp(H.Source, FoldVarOpIdx, FoldCI)) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        auto [XV, BV] = ReadAff(OpTy, Field(2 + FoldVarOpIdx));
        FirstVal = EmitFoldedConstICmp(Cmp, {XV, BV, false}, FoldCI, DivSeed);
      } else if (H.CubicICmp) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        if (IsAffEqCmp(Cmp)) {
          auto [X0, B0] = ReadAff(OpTy, Field(2));
          auto [X1, B1] = ReadAff(OpTy, Field(3));
          FirstVal = EmitMaskedAffEqCmp(Cmp, X0, B0, X1, B1, DivSeed,
                                        /*UseCubic=*/true, H.CheckIntegrity);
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
        FirstVal = EmitMaskedAffEqCmp(Cmp, X0, B0, X1, B1, DivSeed,
                                      /*UseCubic=*/false, H.CheckIntegrity);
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
        Value *Other = ReadReg(H.Second->getType(), Field(4));
        Value *ResVal = nullptr;
        if (H.DiversifySecond) {
          Value *LHS = (H.Forward == 0) ? FirstVal : Other;
          Value *RHS = (H.Forward == 0) ? Other : FirstVal;
          ResVal = emitDiversifiedBinary(B, H.Second->getOpcode(), LHS, RHS,
                                         DivSeed, nullptr, nullptr,
                                         P.EnableHandlerNonlinear,
                                         &P.NonlinearDiversifiedHandlers,
                                         P.EnableOpaqueDispatch);
        } else {
          Instruction *Second = H.Second->clone();
          Second->setDebugLoc(DebugLoc());
          Second->dropDbgRecords();
          Second->setOperand(H.Forward, FirstVal);
          Second->setOperand(1 - H.Forward, Other);
          B.Insert(Second);
          ResVal = Second;
        }
        if (!WriteReg(H.Second->getType(), Field(1), ResVal))
          Next = FallthroughNext();
      } else if (H.K == Kind::SuperSelect) {
        Type *SelTy = H.Second->getType();
        if (IsAffType(SelTy)) {
          auto [TV, TB] = ReadAff(SelTy, Field(4));
          auto [FV, FB] = ReadAff(SelTy, Field(5));
          Value *SelA = B.CreateSelect(FirstVal, TV, FV, "vm.aff.sel");
          Value *SelB = B.CreateSelect(FirstVal, TB, FB, "vm.aff.selb");
          EmitBoolCommitJump(SelTy, Field(1), SelA, SelB);
        } else {
          Instruction *Second = H.Second->clone();
          Second->setDebugLoc(DebugLoc());
          Second->dropDbgRecords();
          Second->setOperand(0, FirstVal);
          Second->setOperand(1, ReadReg(SelTy, Field(4)));
          Second->setOperand(2, ReadReg(SelTy, Field(5)));
          B.Insert(Second);
          if (!WriteReg(SelTy, Field(1), Second))
            Next = FallthroughNext();
        }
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
      if (CanEmitMaskedOperation(H.Source)) {
        Value *MaskState = InitDynMaskState();
        SmallVector<MaskedVal, 4> OpArgs;
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O) {
          if (!fixedOperand(*H.Source, O)) {
            auto [VO, BO] =
                ReadAff(H.Source->getOperand(O)->getType(), Field(2 + O));
            OpArgs.push_back({VO, BO, false});
          }
        }
        const std::array<int64_t, 16> *Avoid =
            (H.DiversifyFirst && H.Variant > 0 && HasCoeffs[H.PrimaryHandler])
                ? &HandlerCoeffs[H.PrimaryHandler]
                : nullptr;
        MaskedVal Res = EmitMaskedInst(
            H.Source, OpArgs, H.DiversifyFirst, false, MaskState, DivSeed,
            Avoid, H.DiversifyFirst ? &HandlerCoeffs[HIdx] : nullptr);
        if (H.DiversifyFirst)
          HasCoeffs[HIdx] = true;
        unsigned Opc = H.Source->getOpcode();
        const char *FixName = Opc == Instruction::Mul ? "vm.aff.mul.fix"
                              : Opc == Instruction::Add ? "vm.aff.add.fix"
                              : Opc == Instruction::Sub ? "vm.aff.sub.fix"
                                                        : "vm.reg.enc";
        CommitMaskedStore(H.Source->getType(), Field(1), Res, FixName);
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
        if (!WriteReg(H.Source->getType(), Field(1), Res))
          Next = FallthroughNext();
        break;
      }
      {
        unsigned FoldVarOpIdx = 0;
        const ConstantInt *FoldCI = nullptr;
        if (HasFoldedConstICmp(H.Source, FoldVarOpIdx, FoldCI)) {
          auto *Cmp = cast<ICmpInst>(H.Source);
          Type *OpTy = Cmp->getOperand(0)->getType();
          auto [XV, BV] = ReadAff(OpTy, Field(2 + FoldVarOpIdx));
          Value *Res =
              EmitFoldedConstICmp(Cmp, {XV, BV, false}, FoldCI, DivSeed);
          if (!WriteReg(Cmp->getType(), Field(1), Res))
            Next = FallthroughNext();
          break;
        }
      }
      if (H.CubicICmp) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        Value *Res = nullptr;
        if (IsAffEqCmp(Cmp)) {
          auto [X0, B0] = ReadAff(OpTy, Field(2));
          auto [X1, B1] = ReadAff(OpTy, Field(3));
          Res = EmitMaskedAffEqCmp(Cmp, X0, B0, X1, B1, DivSeed,
                                   /*UseCubic=*/true, H.CheckIntegrity);
        } else {
          Value *LHS = ReadReg(OpTy, Field(2));
          Value *RHS = ReadReg(OpTy, Field(3));
          Res = emitCubicEqICmp(B, Cmp->getPredicate(), LHS, RHS, DivSeed,
                                P.EnableOpaqueDispatch);
        }
        if (!WriteReg(Cmp->getType(), Field(1), Res))
          Next = FallthroughNext();
        break;
      }
      if (IsAffEqCmp(H.Source)) {
        auto *Cmp = cast<ICmpInst>(H.Source);
        Type *OpTy = Cmp->getOperand(0)->getType();
        auto [X0, B0] = ReadAff(OpTy, Field(2));
        auto [X1, B1] = ReadAff(OpTy, Field(3));
        Value *Res = EmitMaskedAffEqCmp(Cmp, X0, B0, X1, B1, DivSeed,
                                        /*UseCubic=*/false, H.CheckIntegrity);
        if (!WriteReg(Cmp->getType(), Field(1), Res))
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
      if (Clone->getType()->isVoidTy() ||
          !WriteReg(Clone->getType(), Field(1), Clone))
        Next = FallthroughNext();
      break;
    }
    case Kind::Copy: {
      if (IsAffType(H.Ty)) {
        auto [SV, SB] = ReadAff(H.Ty, Field(2));
        EmitBoolCommitJump(H.Ty, Field(1), SV, SB);
      } else {
        Value *V = ReadReg(H.Ty, Field(2));
        if (!WriteReg(H.Ty, Field(1), V))
          Next = FallthroughNext();
      }
      break;
    }
    case Kind::CopyJump: {
      if (IsAffType(H.Ty)) {
        auto [SV, SB] = ReadAff(H.Ty, Field(2));
        EmitBoolCommitJump(H.Ty, Field(1), SV, SB);
      } else {
        Value *V = ReadReg(H.Ty, Field(2));
        if (!WriteReg(H.Ty, Field(1), V))
          Next = Field(3);
      }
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
      if (SelB) {
        Selector = B.CreateXor(Selector, Immediate, "vm.aff.sw.lhs");
        Immediate = B.CreateXor(SelB, AffA(H.Ty), "vm.aff.sw.imm");
      }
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
    case Kind::SwitchCasePf: {
      auto [SelV, SelB] = ReadAff(H.Ty, Field(2));
      Value *PfIdx = Field(3);
      Value *ParamPtr = B.CreateLoad(
          PointerType::get(C, 0),
          B.CreateInBoundsGEP(SwParamTblTy, SwParamTbl, {B.getInt32(0), PfIdx},
                              "vm.pf.swp.gep"),
          "vm.pf.swp");
      Value *EncP0 = B.CreateLoad(
          I64,
          B.CreateInBoundsGEP(SwP0TblTy, SwP0Tbl, {B.getInt32(0), PfIdx},
                              "vm.pf.sw0.gep"),
          "vm.pf.sw0.enc");
      Value *P0Val = B.CreateXor(EncP0, SwP0KeyVal, "vm.pf.sw0");
      unsigned W = cast<IntegerType>(H.Ty)->getBitWidth();
      Value *AF = B.CreateFreeze(SelV, "vm.pf.sw.af");
      Value *BF = B.CreateFreeze(SelB, "vm.pf.sw.bf");
      Value *L0 = nullptr;
      if (W == 64) {
        L0 = B.CreateXor(B.CreateXor(AF, P0Val, "vm.pf.sw.m1"), BF,
                         "vm.pf.sw.l0");
      } else {
        Value *P0Lo = B.CreateTrunc(P0Val, I32, "vm.pf.sw.p0l");
        Value *Masked32 = B.CreateXor(B.CreateXor(AF, P0Lo, "vm.pf.sw.m1"), BF,
                                      "vm.pf.sw.m2");
        Value *P0Hi = B.CreateAnd(
            P0Val, ConstantInt::get(I64, UINT64_C(0xffffffff00000000)),
            "vm.pf.sw.p0h");
        L0 = B.CreateXor(B.CreateZExt(Masked32, I64, "vm.pf.sw.z"), P0Hi,
                         "vm.pf.sw.l0");
      }
      CallInst *Matches = B.CreateCall(SwPfFn, {L0, ParamPtr}, "vm.pf.sw.eq");
      Matches->setCallingConv(SwPfFn->getCallingConv());
      Next = SelectPC(Matches, Field(5), Field(6));
      break;
    }
    case Kind::Return: {
      Value *RetVal = H.Ty->isVoidTy() ? nullptr : ReadReg(H.Ty, Field(2));
      if (UseRegMask && RetVal && H.Ty->isIntegerTy()) {
        Value *RetDelta = EmitTagDelta();
        RetVal = B.CreateXor(RetVal, FoldDelta(RetDelta, H.Ty), "vm.ret.tag");
      }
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
        if (TagCell) {
          uint64_t TBytes = DL.getTypeAllocSize(TagCell->getAllocatedType());
          if (TBytes != 0) {
            B.CreateMemSetInline(TagCell, TagCell->getAlign(), B.getInt8(0),
                                 ConstantInt::get(I64, TBytes),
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
    if (!Next)
      continue;
    B.CreateBr(Dispatch);
    PC->addIncoming(Next, B.GetInsertBlock());
    if (DispCnt)
      DispCnt->addIncoming(NextDisp, B.GetInsertBlock());
  }
  for (unsigned PoolIdx = 0; PoolIdx != P.Pools.size(); ++PoolIdx) {
    CommitTarget &CT = CommitTargets[PoolIdx];
    Type *Ty = P.Pools[PoolIdx].Ty;
    if (CT.AddBB) {
      B.SetInsertPoint(CT.AddBB);
      Value *Mix = TruncOrSame(
          DispatchPcMix64 ? DispatchPcMix64 : RegSaltShrVal, Ty, "vm.cma.mix");
      Value *UIn = CT.AddUPhi;
      Value *WIn = CT.AddWPhi;
      if (Value *CB = CommitBlind(Ty, CT.AddIdxPhi)) {
        UIn = B.CreateSub(B.CreateAdd(UIn, Mix, "vm.cma.re1"), CB, "vm.cma.u2");
        WIn = B.CreateSub(WIn, Mix, "vm.cma.w2");
      }
      Value *MOut = B.CreateXor(WIn, Mix, "vm.cma.m");
      MaskedVal BoolOut =
          ToBoolWithMask({UIn, WIn, true}, MOut, /*Unroll=*/true);
      EmitBoolCommitJump(Ty, CT.AddIdxPhi, BoolOut.A, BoolOut.B);
    }
    if (!CT.BB)
      continue;
    B.SetInsertPoint(CT.BB);
    AffWrite W = BeginWriteB(Ty, CT.IdxPhi, /*IsInit=*/false);
    Value *BW = W.BW;
    if (Value *CB = CommitBlind(Ty, CT.IdxPhi, W.IdxMul))
      BW = B.CreateXor(BW, CB, "vm.cm.bwadj");
    Value *EncV = B.CreateXor(B.CreateXor(CT.APhi, BW, "vm.cm.m1"), CT.BPhi,
                              "vm.reg.enc");
    FinishWriteX(Ty, CT.IdxPhi, EncV, W.BNT, W.CurStep, /*AdvanceStep=*/true,
                 W.SlotKey, W.AddM);
    Value *Next = FallthroughNext();
    BasicBlock *CommitEnd = B.GetInsertBlock();
    B.CreateBr(Dispatch);
    PC->addIncoming(Next, CommitEnd);
    if (DispCnt)
      DispCnt->addIncoming(NextDisp, CommitEnd);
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

bool isPureSpeculatableDiamondInst(const Instruction &I) {
  if (isa<PHINode>(I) || I.isTerminator() || I.hasMetadataOtherThanDebugLoc() ||
      I.mayHaveSideEffects() || I.mayReadOrWriteMemory())
    return false;
  if (!I.getType()->isIntegerTy() || !safeType(I.getType()))
    return false;
  if (const auto *C = dyn_cast<CallInst>(&I)) {
    if (C->hasOperandBundles())
      return false;
    switch (scalarIntegerIntrinsic(*C)) {
    case Intrinsic::bswap:
    case Intrinsic::bitreverse:
    case Intrinsic::ctpop:
    case Intrinsic::fshl:
    case Intrinsic::fshr:
    case Intrinsic::smin:
    case Intrinsic::smax:
    case Intrinsic::umin:
    case Intrinsic::umax:
    case Intrinsic::uadd_sat:
    case Intrinsic::usub_sat:
    case Intrinsic::sadd_sat:
    case Intrinsic::ssub_sat:
      return true;
    default:
      return false;
    }
  }
  switch (I.getOpcode()) {
  case Instruction::Add:
  case Instruction::Sub:
  case Instruction::Mul:
  case Instruction::And:
  case Instruction::Or:
  case Instruction::Xor:
  case Instruction::Freeze:
    return true;
  case Instruction::Trunc:
  case Instruction::ZExt:
  case Instruction::SExt:
  case Instruction::ICmp:
    return I.getOperand(0)->getType()->isIntegerTy() &&
           safeType(I.getOperand(0)->getType());
  case Instruction::Select:
    return I.getOperand(0)->getType()->isIntegerTy(1) &&
           I.getOperand(1)->getType()->isIntegerTy() &&
           safeType(I.getOperand(1)->getType());
  case Instruction::Shl:
  case Instruction::LShr:
  case Instruction::AShr: {
    const auto *Amt = dyn_cast<ConstantInt>(I.getOperand(1));
    unsigned W = cast<IntegerType>(I.getType())->getBitWidth();
    return Amt && Amt->getValue().ult(W);
  }
  default:
    return false;
  }
}

bool matchPureDiamond(BasicBlock *Pred, BasicBlock *&ThenBB,
                      BasicBlock *&ElseBB, BasicBlock *&MergeBB) {
  auto *Br = dyn_cast<CondBrInst>(Pred->getTerminator());
  if (!Br)
    return false;
  ThenBB = Br->getSuccessor(0);
  ElseBB = Br->getSuccessor(1);
  if (ThenBB == ElseBB || ThenBB == Pred || ElseBB == Pred)
    return false;
  if (ThenBB->hasAddressTaken() || ElseBB->hasAddressTaken())
    return false;
  if (ThenBB->getSinglePredecessor() != Pred ||
      ElseBB->getSinglePredecessor() != Pred)
    return false;
  if (!ThenBB->phis().empty() || !ElseBB->phis().empty())
    return false;
  auto *ThenBr = dyn_cast<UncondBrInst>(ThenBB->getTerminator());
  auto *ElseBr = dyn_cast<UncondBrInst>(ElseBB->getTerminator());
  if (!ThenBr || !ElseBr)
    return false;
  MergeBB = ThenBr->getSuccessor();
  if (ElseBr->getSuccessor() != MergeBB || MergeBB == Pred ||
      MergeBB == ThenBB || MergeBB == ElseBB || MergeBB->hasAddressTaken())
    return false;
  unsigned MergePreds = 0;
  for (BasicBlock *P : predecessors(MergeBB)) {
    if (P != ThenBB && P != ElseBB)
      return false;
    ++MergePreds;
  }
  if (MergePreds != 2)
    return false;
  unsigned NumPhis = 0;
  for (const PHINode &Phi : MergeBB->phis()) {
    if (!Phi.getType()->isIntegerTy() || !safeType(Phi.getType()) ||
        Phi.getNumIncomingValues() != 2 || Phi.hasMetadataOtherThanDebugLoc())
      return false;
    ++NumPhis;
  }
  if (NumPhis == 0 || NumPhis > 4)
    return false;
  constexpr unsigned MaxArmInsts = 20;
  auto CheckArm = [&](BasicBlock *Arm) -> bool {
    unsigned Count = 0;
    for (const Instruction &I : *Arm) {
      if (I.isTerminator())
        continue;
      if (++Count > MaxArmInsts || !isPureSpeculatableDiamondInst(I))
        return false;
      for (const User *U : I.users()) {
        const auto *UI = dyn_cast<Instruction>(U);
        if (!UI)
          return false;
        if (UI->getParent() == Arm)
          continue;
        if (UI->getParent() == MergeBB && isa<PHINode>(UI))
          continue;
        return false;
      }
    }
    return true;
  };
  return CheckArm(ThenBB) && CheckArm(ElseBB);
}

bool hasPureDiamond(Function &F) {
  for (BasicBlock &BB : F) {
    BasicBlock *ThenBB = nullptr;
    BasicBlock *ElseBB = nullptr;
    BasicBlock *MergeBB = nullptr;
    if (matchPureDiamond(&BB, ThenBB, ElseBB, MergeBB))
      return true;
  }
  return false;
}

// Collapses pure, non-trapping, poison-free integer branch diamonds on a
// temporary clone before VM DAG selection so split arms and merge PHIs fold
// directly into masked SuperDags without spilling across VM branch records.
unsigned ifConvertPureDiamonds(Function &WorkF) {
  constexpr unsigned MaxDiamonds = 8;
  unsigned Converted = 0;
  bool Changed = true;
  while (Changed && Converted < MaxDiamonds) {
    Changed = false;
    for (BasicBlock &BB : WorkF) {
      BasicBlock *ThenBB = nullptr;
      BasicBlock *ElseBB = nullptr;
      BasicBlock *MergeBB = nullptr;
      if (!matchPureDiamond(&BB, ThenBB, ElseBB, MergeBB))
        continue;
      auto *CondBr = cast<CondBrInst>(BB.getTerminator());
      Value *Cond = CondBr->getCondition();
      for (BasicBlock *Arm : {ThenBB, ElseBB}) {
        for (Instruction &I : *Arm) {
          if (I.isTerminator())
            continue;
          I.dropPoisonGeneratingFlags();
          if (auto *Call = dyn_cast<CallInst>(&I))
            Call->setAttributes(AttributeList());
        }
        BB.splice(CondBr->getIterator(), Arm, Arm->begin(),
                  Arm->getTerminator()->getIterator());
      }
      IRBuilder<> IB(CondBr);
      SmallVector<PHINode *, 4> Phis;
      for (PHINode &Phi : MergeBB->phis())
        Phis.push_back(&Phi);
      for (PHINode *Phi : Phis) {
        Value *TV = Phi->getIncomingValueForBlock(ThenBB);
        Value *FV = Phi->getIncomingValueForBlock(ElseBB);
        Value *Sel = IB.CreateSelect(Cond, TV, FV, "vm.ifconv");
        Phi->replaceAllUsesWith(Sel);
        Phi->eraseFromParent();
      }
      CondBr->eraseFromParent();
      SmallPtrSet<BasicBlock *, 4> UpdatedSuccs;
      for (BasicBlock *Succ : successors(MergeBB)) {
        if (UpdatedSuccs.insert(Succ).second)
          Succ->replacePhiUsesWith(MergeBB, &BB);
      }
      BB.splice(BB.end(), MergeBB);
      ThenBB->eraseFromParent();
      ElseBB->eraseFromParent();
      MergeBB->eraseFromParent();
      ++Converted;
      Changed = true;
      break;
    }
  }
  return Converted;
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
  const uint64_t MaxInsts =
      EnableOpaqueDispatch ? MaxInstructionsOpaque : MaxInstructionsLegacy;
  const uint64_t Before = F->getInstructionCount();
  if (Before < 4 || Before > MaxInsts)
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

  struct TempWorkFunction {
    Function *Fn = nullptr;
    ~TempWorkFunction() {
      if (Fn) {
        Fn->removeDeadConstantUsers();
        Fn->eraseFromParent();
      }
    }
  } WorkGuard;
  Function *PlanF = F;
  if (EnableSuperinstructions && EnableOpaqueDispatch && hasPureDiamond(*F)) {
    Function *WorkF = Function::Create(
        F->getFunctionType(), GlobalValue::InternalLinkage, F->getAddressSpace(),
        "", F->getParent());
    WorkGuard.Fn = WorkF;
    WorkF->setCallingConv(F->getCallingConv());
    WorkF->setAttributes(F->getAttributes());
    ValueToValueMapTy VMap;
    for (auto OldIt = F->arg_begin(), NewIt = WorkF->arg_begin();
         OldIt != F->arg_end(); ++OldIt, ++NewIt) {
      VMap[&*OldIt] = &*NewIt;
    }
    SmallVector<ReturnInst *, 8> ClonedReturns;
    CloneFunctionInto(WorkF, F, VMap, CloneFunctionChangeType::LocalChangesOnly,
                      ClonedReturns);
    WorkF->setLinkage(GlobalValue::InternalLinkage);
    WorkF->setVisibility(GlobalValue::DefaultVisibility);
    WorkF->setDLLStorageClass(GlobalValue::DefaultStorageClass);
    WorkF->setDSOLocal(true);
    WorkF->setComdat(nullptr);
    WorkF->clearMetadata();
    for (BasicBlock &BB : *WorkF) {
      for (Instruction &I : BB) {
        I.setDebugLoc(DebugLoc());
        I.dropDbgRecords();
      }
    }
    ifConvertPureDiamonds(*WorkF);
    if (verifyFunction(*WorkF, &errs()))
      return -1;
    PlanF = WorkF;
  }

  Plan P(*PlanF, EnableHandlerDiversify != 0, EnableKeyedBytecode != 0,
         EnableHandlerNonlinear != 0, EnableOpaqueDispatch != 0, F->getName());
  P.computeLoopBlocks();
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
  const uint64_t MaxAdded = EnableOpaqueDispatch ? 8192 : 4096;
  if (Added > MaxAdded)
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
  C.CreatedPfHelper = nullptr;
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

// Collects every defined function in the module that either contains a natural
// CFG loop (`!LoopInfo::empty()`) or is transitively directly called from
// inside any natural loop in the module. Cold callees invoked only outside
// loops (even from a caller that also contains a loop) remain eligible.
extern "C" int32_t lyra_collect_loop_hot_functions(LLVMModuleRef ModuleRef,
                                                   LLVMValueRef *OutFns,
                                                   size_t Capacity,
                                                   size_t *OutCount) {
  if (!ModuleRef || !OutCount)
    return -1;
  *OutCount = 0;
  auto *M = unwrap(ModuleRef);
  SmallPtrSet<const Function *, 32> HasLoop;
  SmallPtrSet<const Function *, 32> InLoopCallees;
  SmallVector<const Function *, 32> Worklist;

  auto EnqueueInLoopCallee = [&](const Function *Callee) {
    if (Callee && !Callee->isDeclaration() &&
        InLoopCallees.insert(Callee).second)
      Worklist.push_back(Callee);
  };

  for (const Function &F : *M) {
    if (F.isDeclaration() || F.empty())
      continue;
    bool WellTerminated = true;
    for (const BasicBlock &BB : F) {
      if (!BB.getTerminator()) {
        WellTerminated = false;
        break;
      }
    }
    if (!WellTerminated)
      continue;
    DominatorTree DT(const_cast<Function &>(F));
    LoopInfo LI(DT);
    if (LI.empty())
      continue;
    HasLoop.insert(&F);
    for (const BasicBlock &BB : F) {
      if (!LI.getLoopFor(&BB))
        continue;
      for (const Instruction &I : BB) {
        auto *CB = dyn_cast<CallBase>(&I);
        if (!CB)
          continue;
        const Value *CalleeVal = CB->getCalledOperand();
        if (CalleeVal)
          CalleeVal = CalleeVal->stripPointerCasts();
        if (auto *Callee = dyn_cast_or_null<Function>(CalleeVal))
          EnqueueInLoopCallee(Callee);
      }
    }
  }

  while (!Worklist.empty()) {
    const Function *Cur = Worklist.pop_back_val();
    for (const BasicBlock &BB : *Cur) {
      for (const Instruction &I : BB) {
        auto *CB = dyn_cast<CallBase>(&I);
        if (!CB)
          continue;
        const Value *CalleeVal = CB->getCalledOperand();
        if (CalleeVal)
          CalleeVal = CalleeVal->stripPointerCasts();
        if (auto *Callee = dyn_cast_or_null<Function>(CalleeVal))
          EnqueueInLoopCallee(Callee);
      }
    }
  }

  size_t Written = 0;
  for (Function &F : *M) {
    if (!HasLoop.contains(&F) && !InLoopCallees.contains(&F))
      continue;
    if (Written >= Capacity || !OutFns)
      return -1;
    OutFns[Written++] = wrap(&F);
  }
  *OutCount = Written;
  return 0;
}
