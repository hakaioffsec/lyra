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
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Support/raw_ostream.h"
#include <array>
#include <cstdint>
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
  if (F.hasFnAttribute("lyra.vm") || unsafeCC(F.getCallingConv()) ||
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

bool unsafeCall(const CallInst &C) {
  if (unsafeCC(C.getCallingConv()) || C.getFunctionType()->isVarArg() ||
      C.isInlineAsm() || C.hasOperandBundles() || C.isMustTailCall() ||
      unsafeAttributes(C.getAttributes()))
    return true;
  const Function *F = directCallee(C);
  if (F && (F->isIntrinsic() || F->isVarArg() ||
            F->getFunctionType() != C.getFunctionType() ||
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

// Struct member indices are part of the handler's type contract, not dynamic
// register operands. All other GEP indices keep their exact integer widths.
bool fixedOperand(const Instruction &I, unsigned Operand) {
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
enum class Kind { Operation, Copy, Jump, Branch, SwitchCase, Return, Unreachable };
struct Handler {
  Kind K;
  Instruction *Source;
  Type *Ty;
  uint32_t Opcode = 0;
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
  std::vector<Pool> Pools;
  DenseMap<Value *, Register> Registers;
  DenseMap<PHINode *, Register> Scratch;
  SmallVector<Constant *, 32> Constants;
  SmallVector<AllocaInst *, 8> Allocas;
  std::vector<Handler> Handlers;
  std::vector<Record> Records;
  DenseMap<BasicBlock *, uint32_t> BlockPC;
  std::vector<Edge> Edges;
  unsigned Slots = 0;
  unsigned Switches = 0;
  unsigned SwitchCases = 0;
  Reason Failure = Success;

  explicit Plan(Function &F) : F(F) {}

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

  unsigned handler(Kind K, Instruction *I = nullptr, Type *T = nullptr) {
    for (unsigned H = 0; H != Handlers.size(); ++H) {
      const Handler &Old = Handlers[H];
      if (Old.K == K && Old.Ty == T &&
          (K != Kind::Operation || sameOperation(*Old.Source, *I)))
        return H;
    }
    Handlers.push_back({K, I, T, 0});
    return Handlers.size() - 1;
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
          if (unsafeCall(*C))
            return UnsupportedInstruction;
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
          if (isa<BasicBlock>(V))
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
        if (isa<PHINode, AllocaInst>(I))
          continue;
        auto *S = dyn_cast<SwitchInst>(&I);
        unsigned Needed = S && S->getNumCases() ? S->getNumCases() : 1;
        if (Needed > MaxRecords - Records.size())
          return BytecodeBudget;
        if (auto *B = dyn_cast<UncondBrInst>(&I)) {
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
          unsigned R = append(handler(Kind::Operation, &I));
          if (!I.getType()->isVoidTy())
            Records[R].Words[1] = reg(&I).Index;
          for (unsigned O = 0; O != I.getNumOperands(); ++O)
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
      case Kind::Operation:
        if (!H.Source->getType()->isVoidTy() &&
            !ValidReg(H.Source->getType(), R.Words[1]))
          return false;
        for (unsigned O = 0; O != H.Source->getNumOperands(); ++O)
          if (!ValidReg(H.Source->getOperand(O)->getType(), R.Words[2 + O]))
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
           Slots <= MaxRegisters;
  }
};

// SplitMix64 specifies the mapping independently of stdlib RNG implementations.
uint64_t nextRandom(uint64_t &State) {
  uint64_t Z = (State += UINT64_C(0x9e3779b97f4a7c15));
  Z = (Z ^ (Z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  Z = (Z ^ (Z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return Z ^ (Z >> 31);
}

struct Candidate {
  Function *Body = nullptr;
  GlobalVariable *Code = nullptr;
  ~Candidate() {
    if (Body)
      Body->eraseFromParent();
    if (Code)
      Code->eraseFromParent();
  }
};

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
  SmallVector<Constant *, MaxRecords> Code;
  for (Record &R : P.Records) {
    R.Words[0] = P.Handlers[R.HandlerIndex].Opcode;
    SmallVector<Constant *, RecordWords> Words;
    for (uint32_t W : R.Words)
      Words.push_back(ConstantInt::get(I32, W));
    Code.push_back(ConstantArray::get(RecordTy, Words));
  }
  Out.Code = new GlobalVariable(M, CodeTy, true, GlobalValue::PrivateLinkage,
                                ConstantArray::get(CodeTy, Code),
                                F.getName() + ".lyra.vm.bytecode");
  Out.Code->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
  Out.Code->setAlignment(Align(4));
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
  SmallVector<AllocaInst *, 16> Storage;
  for (const Pool &Pool : P.Pools)
    Storage.push_back(B.CreateAlloca(ArrayType::get(Pool.Ty, Pool.Count), nullptr,
                                    "vm.registers"));
  auto Address = [&](Type *Ty, Value *Index) -> Value * {
    unsigned N = 0;
    while (P.Pools[N].Ty != Ty)
      ++N;
    return B.CreateInBoundsGEP(Storage[N]->getAllocatedType(), Storage[N],
                              {B.getInt32(0), Index}, "vm.slot");
  };
  auto ReadReg = [&](Type *Ty, Value *Index) -> Value * {
    return B.CreateLoad(Ty, Address(Ty, Index), "vm.value");
  };
  auto Initialize = [&](Value *Source, Value *ValueToStore) {
    B.CreateStore(ValueToStore,
                  Address(Source->getType(), B.getInt32(P.Registers.lookup(Source).Index)));
  };
  for (Argument &A : F.args())
    Initialize(&A, T.getArg(A.getArgNo()));
  for (Constant *K : P.Constants)
    Initialize(K, K);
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
  PC->addIncoming(B.getInt32(0), Entry);
  auto Field = [&](unsigned N) -> Value * {
    Value *Ptr = B.CreateInBoundsGEP(CodeTy, Out.Code,
                                    {B.getInt32(0), PC, B.getInt32(N)}, "vm.field");
    return B.CreateLoad(I32, Ptr, "vm.word");
  };
  SwitchInst *Switch = B.CreateSwitch(Field(0), Invalid, P.Handlers.size());
  B.SetInsertPoint(Invalid);
  // All PC transitions and operands are validated compiler-generated state.
  // No source value can create an arbitrary PC or modify immutable bytecode.
  B.CreateUnreachable();

  for (const Handler &H : P.Handlers) {
    BasicBlock *Block = BasicBlock::Create(C, "vm.handler", &T);
    Switch->addCase(B.getInt32(H.Opcode), Block);
    B.SetInsertPoint(Block);
    Value *Next = nullptr;
    switch (H.K) {
    case Kind::Operation: {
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
        B.CreateStore(Clone, Address(Clone->getType(), Field(1)));
      Next = B.CreateAdd(PC, B.getInt32(1), "vm.next");
      break;
    }
    case Kind::Copy: {
      Value *V = ReadReg(H.Ty, Field(2));
      B.CreateStore(V, Address(H.Ty, Field(1)));
      Next = B.CreateAdd(PC, B.getInt32(1), "vm.next");
      break;
    }
    case Kind::Jump:
      Next = Field(2);
      break;
    case Kind::Branch: {
      Value *Condition = ReadReg(B.getInt1Ty(), Field(2));
      Value *TruePC = Field(3);
      Value *FalsePC = Field(4);
      Next = B.CreateSelect(Condition, TruePC, FalsePC, "vm.next");
      break;
    }
    case Kind::SwitchCase: {
      Value *Selector = ReadReg(H.Ty, Field(2));
      Value *Low = B.CreateZExt(Field(3), B.getInt64Ty());
      Value *High = B.CreateZExt(Field(4), B.getInt64Ty());
      Value *Bits = B.CreateOr(Low, B.CreateShl(High, B.getInt64(32)));
      Value *Immediate = B.CreateZExtOrTrunc(Bits, H.Ty);
      Value *Matches = B.CreateICmpEQ(Selector, Immediate);
      Value *MatchPC = Field(5);
      Value *MissPC = Field(6);
      Next = B.CreateSelect(Matches, MatchPC, MissPC, "vm.next");
      break;
    }
    case Kind::Return:
      if (H.Ty->isVoidTy())
        B.CreateRetVoid();
      else
        B.CreateRet(ReadReg(H.Ty, Field(2)));
      continue;
    case Kind::Unreachable:
      B.CreateUnreachable();
      continue;
    }
    B.CreateBr(Dispatch);
    PC->addIncoming(Next, Block);
  }
}
} // namespace

extern "C" int32_t lyra_virtualize_function(LLVMValueRef FunctionRef,
                                           uint64_t Seed,
                                           VirtualizationStats *Stats) {
  if (!Stats)
    return -1;
  *Stats = {};
  if (!FunctionRef)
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

  Plan P(*F);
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
  C.Body->eraseFromParent();
  C.Body = nullptr;
  C.Code = nullptr;
  F->removeFnAttr(Attribute::AlwaysInline);
  F->addFnAttr(Attribute::NoInline);
  F->addFnAttr("lyra.vm");
  Stats->bytecode_records = P.Records.size();
  Stats->register_slots = P.Slots;
  Stats->handlers = P.Handlers.size();
  Stats->instructions_added = Added;
  Stats->switches = P.Switches;
  Stats->switch_cases = P.SwitchCases;
  return 1;
}
