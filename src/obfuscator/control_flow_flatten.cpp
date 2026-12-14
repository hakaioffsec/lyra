// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Analysis/CFG.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/Local.h"
#include <cstdint>

using namespace llvm;

namespace {
// Keep this C ABI and the reason values in sync with control_flow_flatten.rs.
struct FlattenStats {
  uint64_t reason;
  uint64_t blocks;
  uint64_t spill_slots;
  uint64_t instructions_added;
  uint64_t source_switches;
  uint64_t source_switch_cases;
  uint64_t keyed_transitions;
  uint64_t dispatchers;
};
enum Reason : uint64_t {
  Success = 0,
  UnsafeFunction = 1,
  BlockBudget = 2,
  InstructionBudget = 3,
  UnsupportedTerminator = 4,
  UnreachableBlock = 5,
  UnsupportedValue = 6,
  SpillBudget = 7,
  NoControlFlow = 8,
  GrowthBudget = 9,
  SwitchBudget = 10,
  UnsupportedSwitch = 11,
  AlreadyFlattened = 12,
  UnsupportedTarget = 13,
};

uint64_t splitMix64(uint64_t X) {
  X += 0x9e3779b97f4a7c15ULL;
  X = (X ^ (X >> 30)) * 0xbf58476d1ce4e5b9ULL;
  X = (X ^ (X >> 27)) * 0x94d049bb133111ebULL;
  return X ^ (X >> 31);
}

bool supportedKeyedTarget(const Module &M) {
  const StringRef Arch = M.getTargetTriple().getArchName();
  return Arch == "x86_64" || Arch == "aarch64" || Arch == "arm64";
}

bool unsupportedCallingConvention(CallingConv::ID CC) {
  return CC != CallingConv::C && CC != CallingConv::Fast &&
         CC != CallingConv::Cold;
}

bool unsupportedAttributes(AttributeList Attrs) {
  return Attrs.hasFnAttr(Attribute::Naked) ||
         Attrs.hasFnAttr(Attribute::ReturnsTwice) ||
         Attrs.hasFnAttr(Attribute::Convergent) ||
         Attrs.hasFnAttr(Attribute::NoDuplicate) ||
         Attrs.hasFnAttr(Attribute::PresplitCoroutine) || Attrs.hasFnAttr("thunk");
}

bool unsupportedParameter(AttributeSet Attrs) {
  return Attrs.hasAttribute(Attribute::InAlloca) ||
         Attrs.hasAttribute(Attribute::Preallocated) ||
         Attrs.hasAttribute(Attribute::SwiftError) ||
         Attrs.hasAttribute(Attribute::SwiftAsync) ||
         Attrs.hasAttribute(Attribute::Nest);
}

bool unsafeFunction(const Function &F) {
  if (unsupportedCallingConvention(F.getCallingConv()) || F.isVarArg() ||
      F.hasPersonalityFn() || F.hasGC() || F.getAddressSpace() != 0 ||
      F.hasSection() || F.hasPrefixData() || F.hasPrologueData() ||
      unsupportedAttributes(F.getAttributes()) ||
      F.getDataLayout().getAllocaAddrSpace() != 0)
    return true;
  for (unsigned I = 0, E = F.arg_size(); I != E; ++I)
    if (unsupportedParameter(F.getAttributes().getParamAttrs(I)))
      return true;
  return false;
}

// Only frame-independent, non-convergent, non-EH intrinsics with fixed ABI
// semantics are permitted; stack, lifetime, coroutine, GC, debug and
// deoptimization intrinsics remain strictly excluded.
bool safeFlattenIntrinsic(const CallBase &CB, const Function &Callee) {
  const auto *CI = dyn_cast<CallInst>(&CB);
  if (!CI || Callee.getAddressSpace() != 0 ||
      Callee.getFunctionType() != CI->getFunctionType())
    return false;
  switch (Callee.getIntrinsicID()) {
  case Intrinsic::bswap: {
    const auto *T = dyn_cast<IntegerType>(CI->getType());
    return T && T->getBitWidth() <= 128 && T->getBitWidth() % 16 == 0 &&
           CI->arg_size() == 1 && CI->getArgOperand(0)->getType() == T;
  }
  case Intrinsic::bitreverse:
  case Intrinsic::ctpop: {
    const auto *T = dyn_cast<IntegerType>(CI->getType());
    return T && T->getBitWidth() <= 128 && CI->arg_size() == 1 &&
           CI->getArgOperand(0)->getType() == T;
  }
  case Intrinsic::ctlz:
  case Intrinsic::cttz:
  case Intrinsic::abs: {
    const auto *T = dyn_cast<IntegerType>(CI->getType());
    return T && T->getBitWidth() <= 128 && CI->arg_size() == 2 &&
           CI->getArgOperand(0)->getType() == T &&
           CI->getArgOperand(1)->getType()->isIntegerTy(1) &&
           isa<ConstantInt>(CI->getArgOperand(1));
  }
  case Intrinsic::smin:
  case Intrinsic::smax:
  case Intrinsic::umin:
  case Intrinsic::umax:
  case Intrinsic::sadd_sat:
  case Intrinsic::ssub_sat:
  case Intrinsic::uadd_sat:
  case Intrinsic::usub_sat: {
    const auto *T = dyn_cast<IntegerType>(CI->getType());
    return T && T->getBitWidth() <= 128 && CI->arg_size() == 2 &&
           CI->getArgOperand(0)->getType() == T &&
           CI->getArgOperand(1)->getType() == T;
  }
  case Intrinsic::fshl:
  case Intrinsic::fshr: {
    const auto *T = dyn_cast<IntegerType>(CI->getType());
    return T && T->getBitWidth() <= 128 && CI->arg_size() == 3 &&
           CI->getArgOperand(0)->getType() == T &&
           CI->getArgOperand(1)->getType() == T &&
           CI->getArgOperand(2)->getType() == T;
  }
  case Intrinsic::memcpy:
  case Intrinsic::memmove: {
    if (!CI->getType()->isVoidTy() || CI->arg_size() != 4)
      return false;
    auto *Dst = dyn_cast<PointerType>(CI->getArgOperand(0)->getType());
    auto *Src = dyn_cast<PointerType>(CI->getArgOperand(1)->getType());
    auto *Len = dyn_cast<IntegerType>(CI->getArgOperand(2)->getType());
    return Dst && Dst->getAddressSpace() == 0 && Src &&
           Src->getAddressSpace() == 0 && Len &&
           (Len->getBitWidth() == 32 || Len->getBitWidth() == 64) &&
           CI->getArgOperand(3)->getType()->isIntegerTy(1) &&
           isa<ConstantInt>(CI->getArgOperand(3));
  }
  case Intrinsic::memset: {
    if (!CI->getType()->isVoidTy() || CI->arg_size() != 4)
      return false;
    auto *Dst = dyn_cast<PointerType>(CI->getArgOperand(0)->getType());
    auto *Len = dyn_cast<IntegerType>(CI->getArgOperand(2)->getType());
    return Dst && Dst->getAddressSpace() == 0 &&
           CI->getArgOperand(1)->getType()->isIntegerTy(8) && Len &&
           (Len->getBitWidth() == 32 || Len->getBitWidth() == 64) &&
           CI->getArgOperand(3)->getType()->isIntegerTy(1) &&
           isa<ConstantInt>(CI->getArgOperand(3));
  }
  default:
    return false;
  }
}

bool unsafeCall(const CallBase &CB) {
  if (unsupportedCallingConvention(CB.getCallingConv()) ||
      CB.getFunctionType()->isVarArg() || CB.isInlineAsm() ||
      CB.hasOperandBundles() || unsupportedAttributes(CB.getAttributes()))
    return true;
  if (const auto *CI = dyn_cast<CallInst>(&CB))
    if (CI->isMustTailCall())
      return true;
  // Resolve aliases too: call-site attributes need not repeat the callee's ABI.
  const auto *Callee =
      dyn_cast<Function>(CB.getCalledOperand()->stripPointerCastsAndAliases());
  if (Callee &&
      ((Callee->isIntrinsic() && !safeFlattenIntrinsic(CB, *Callee)) ||
       Callee->isVarArg() ||
       unsupportedCallingConvention(Callee->getCallingConv()) ||
       unsupportedAttributes(Callee->getAttributes())))
    return true;
  for (unsigned I = 0, E = CB.arg_size(); I != E; ++I)
    if (unsupportedParameter(CB.getAttributes().getParamAttrs(I)) ||
        (Callee && I < Callee->arg_size() &&
         unsupportedParameter(Callee->getAttributes().getParamAttrs(I))))
      return true;
  return false;
}

bool spillType(Type *T, const DataLayout &DL, unsigned Depth = 0) {
  if (!T->isSized())
    return false;
  if (const auto *IT = dyn_cast<IntegerType>(T))
    return IT->getBitWidth() <= 128;
  if (T->isFloatTy() || T->isDoubleTy())
    return true;
  if (auto *PT = dyn_cast<PointerType>(T))
    return PT->getAddressSpace() == 0 && !DL.isNonIntegralPointerType(PT);
  if (Depth >= 4)
    return false;
  const TypeSize AllocSize = DL.getTypeAllocSize(T);
  if (AllocSize.isScalable() || AllocSize.getFixedValue() == 0 ||
      AllocSize.getFixedValue() > 16)
    return false;
  if (const auto *ST = dyn_cast<StructType>(T)) {
    if (ST->isOpaque() || ST->getNumElements() == 0)
      return false;
    for (Type *Elem : ST->elements())
      if (!spillType(Elem, DL, Depth + 1))
        return false;
    return true;
  }
  if (const auto *AT = dyn_cast<ArrayType>(T)) {
    return AT->getNumElements() > 0 &&
           spillType(AT->getElementType(), DL, Depth + 1);
  }
  return false;
}

bool unsupportedSwitch(const SwitchInst &SI) {
  const Value *Selector = SI.getCondition();
  const auto *SelectorType = dyn_cast<IntegerType>(Selector->getType());
  if (!SelectorType || SelectorType->getBitWidth() > 64 ||
      isa<UndefValue, PoisonValue>(Selector) || SI.hasDbgRecords())
    return true;

  // Only debug locations and well-formed branch-weight hints are safe to drop.
  // Do not let metadata readers assume valid operand shapes during preflight.
  SmallVector<std::pair<unsigned, MDNode *>, 4> Metadata;
  SI.getAllMetadataOtherThanDebugLoc(Metadata);
  for (const auto &Attachment : Metadata) {
    const MDNode *Node = Attachment.second;
    if (Attachment.first != LLVMContext::MD_prof || Node->getNumOperands() < 2)
      return true;
    const auto *Kind = dyn_cast_or_null<MDString>(Node->getOperand(0).get());
    if (!Kind || Kind->getString() != "branch_weights")
      return true;
    unsigned FirstWeight = 1;
    if (const auto *Origin =
            dyn_cast_or_null<MDString>(Node->getOperand(1).get())) {
      if (Origin->getString() != "expected")
        return true;
      ++FirstWeight;
    }
    if (Node->getNumOperands() != FirstWeight + SI.getNumSuccessors())
      return true;
    for (unsigned I = FirstWeight, E = Node->getNumOperands(); I != E; ++I) {
      const auto *Weight =
          mdconst::dyn_extract_or_null<ConstantInt>(Node->getOperand(I));
      if (!Weight || !Weight->getType()->isIntegerTy(32))
        return true;
    }
  }
  return false;
}
} // namespace

// Stats is required. Expected exclusions leave the entire function untouched.
// Invalid API inputs return -1; an invariant failure after mutation is fatal,
// since the caller must never continue with a partially transformed module.
extern "C" int32_t lyra_flatten_function(LLVMValueRef FRef, uint64_t Seed,
                                        bool Keyed, bool Distributed,
                                        FlattenStats *Stats) {
  if (!Stats)
    return -1;
  *Stats = {};
  if (!FRef || (Distributed && !Keyed))
    return -1;
  auto *F = dyn_cast<Function>(unwrap(FRef));
  if (!F || F->isDeclaration() || !F->getParent())
    return -1;
  auto Skip = [&](Reason R) {
    Stats->reason = R;
    return int32_t{0};
  };
  if (F->hasFnAttribute("lyra.flatten"))
    return Skip(AlreadyFlattened);
  if (Keyed && !supportedKeyedTarget(*F->getParent()))
    return Skip(UnsupportedTarget);
  if (unsafeFunction(*F) || (Keyed && F->hasFnAttribute(Attribute::OptimizeNone)))
    return Skip(UnsafeFunction);
  const uint64_t OriginalBlocks = F->size();
  if (OriginalBlocks < 4 || OriginalBlocks > 32)
    return Skip(BlockBudget);
  const uint64_t Before = F->getInstructionCount();
  if (Before > 256)
    return Skip(InstructionBudget);

  BasicBlock &Entry = F->getEntryBlock();
  if (!pred_empty(&Entry) || !Entry.phis().empty())
    return Skip(UnsafeFunction);
  const DataLayout &DL = F->getDataLayout();
  SmallVector<Instruction *, 32> Registers;
  SmallVector<PHINode *, 32> Phis;
  uint64_t Transfers = 0;
  uint64_t SourceSwitches = 0;
  uint64_t SourceSwitchCases = 0;
  uint64_t CriticalEdges = 0;
  uint64_t GrowthBound = 0;
  bool HasConditional = false;
  bool HasNonEntryTransfer = false;

  for (BasicBlock &BB : *F) {
    if (BB.hasAddressTaken() || BB.isEHPad())
      return Skip(UnsafeFunction);
    Instruction *Term = BB.getTerminator();
    if (!Term ||
        !isa<UncondBrInst, CondBrInst, SwitchInst, ReturnInst, UnreachableInst>(
            Term))
      return Skip(UnsupportedTerminator);
    if (const auto *SI = dyn_cast<SwitchInst>(Term)) {
      if (++SourceSwitches > 8 || SI->getNumCases() > 16)
        return Skip(SwitchBudget);
      if (unsupportedSwitch(*SI))
        return Skip(UnsupportedSwitch);
      SourceSwitchCases += SI->getNumCases();
      HasConditional |= SI->getNumCases() != 0;
    }
    if (isa<UncondBrInst, CondBrInst, SwitchInst>(Term)) {
      ++Transfers;
      HasNonEntryTransfer |= &BB != &Entry;
      HasConditional |= isa<CondBrInst>(Term);
      // Match SplitAllCriticalEdges' defaults, counting successor indices,
      // including duplicate destinations, rather than distinct destinations.
      // There are no EH pads or analysis objects requiring special handling.
      if (Term->getNumSuccessors() > 1)
        for (unsigned I = 0, E = Term->getNumSuccessors(); I != E; ++I)
          CriticalEdges += isCriticalEdge(Term, I, false);
    }
    for (Instruction &I : BB) {
      if (const auto *A = dyn_cast<AllocaInst>(&I))
        if (!A->isStaticAlloca() || A->getParent() != &Entry ||
            A->getAddressSpace() != 0 || A->isUsedWithInAlloca() ||
            A->isSwiftError() || !A->getAllocatedType()->isSized() ||
            DL.getTypeAllocSize(A->getAllocatedType()).isScalable())
          return Skip(UnsafeFunction);
      if (isa<VAArgInst>(I))
        return Skip(UnsafeFunction);
      if (const auto *CB = dyn_cast<CallBase>(&I))
        if (unsafeCall(*CB))
          return Skip(UnsafeFunction);

      bool Escapes = false;
      for (const User *U : I.users()) {
        const auto *UI = dyn_cast<Instruction>(U);
        if (!UI)
          return Skip(UnsupportedValue);
        if (UI->getParent() != &BB || isa<PHINode>(UI))
          Escapes = true;
      }
      auto *Phi = dyn_cast<PHINode>(&I);
      if ((Escapes || Phi) && !spillType(I.getType(), DL))
        return Skip(UnsupportedValue);
      // Entry executes exactly once and still dominates the dispatcher. Its
      // definitions need no spill, including values used by non-entry PHIs.
      const bool DemoteRegister = &BB != &Entry && Escapes;
      // An escaping PHI deliberately counts twice: Reg2Mem first demotes its
      // users, then demotes the PHI itself to preserve parallel/cyclic copies.
      if (Registers.size() + Phis.size() + DemoteRegister + (Phi != nullptr) > 32)
        return Skip(SpillBudget);
      if (DemoteRegister) {
        Registers.push_back(&I);
        GrowthBound += 2 + I.getNumUses();
      }
      if (Phi) {
        Phis.push_back(Phi);
        GrowthBound += 2 + Phi->getNumIncomingValues();
      }
    }
  }
  if (!HasConditional || !HasNonEntryTransfer)
    return Skip(NoControlFlow);

  SmallPtrSet<BasicBlock *, 32> Reachable;
  SmallVector<BasicBlock *, 32> Pending;
  Reachable.insert(&Entry);
  Pending.push_back(&Entry);
  while (!Pending.empty())
    for (BasicBlock *Successor : successors(Pending.pop_back_val()))
      if (Reachable.insert(Successor).second)
        Pending.push_back(Successor);
  if (Reachable.size() != OriginalBlocks)
    return Skip(UnreachableBlock);
  if (OriginalBlocks - 1 + CriticalEdges > 64)
    return Skip(BlockBudget);
  // Each source case needs at most one equality comparison and one select.
  // The transfer allowance also covers the store for a default-only switch.
  GrowthBound += CriticalEdges + 2 * (Transfers + CriticalEdges) +
                 2 * SourceSwitchCases + 4;
  const unsigned PlannedDispatchers =
      Distributed ? ((OriginalBlocks - 1 + CriticalEdges) < 6 ? 2u : 3u) : 1u;
  if (Keyed)
    GrowthBound += 6 + 5 * (Transfers + CriticalEdges);
  if (Distributed)
    GrowthBound += 5 * (PlannedDispatchers - 1);
  const uint64_t MaxGrowth = Keyed ? 1024 : 512;
  if (GrowthBound > MaxGrowth)
    return Skip(GrowthBudget);

  // No IR mutation occurs above this boundary. With only br/switch/ret/
  // unreachable, no EH pads and no analysis objects, every counted critical
  // edge splits into one helper block and one unconditional branch, without
  // adding PHIs. In particular, duplicate switch edges stay distinct so PHI
  // demotion can place each incoming copy on its own edge.
  if (SplitAllCriticalEdges(*F) != CriticalEdges)
    report_fatal_error("control-flow-flatten: critical-edge plan mismatch");
  auto AllocaPoint = Entry.begin();
  while (isa<AllocaInst>(*AllocaPoint))
    ++AllocaPoint;
  // Unlike a temporary marker instruction, this entry instruction stays alive
  // throughout both demotion phases, even when all non-entry PHIs are deleted.
  uint64_t Spills = 0;
  for (auto I = Registers.rbegin(), E = Registers.rend(); I != E; ++I)
    Spills += DemoteRegToStack(**I, false, AllocaPoint) != nullptr;
  for (auto I = Phis.rbegin(), E = Phis.rend(); I != E; ++I)
    Spills += DemotePHIToStack(*I, AllocaPoint) != nullptr;

  const uint64_t Cases = F->size() - 1;
  if (Cases != OriginalBlocks - 1 + CriticalEdges || Spills > 32)
    report_fatal_error("control-flow-flatten: demotion plan mismatch");
  LLVMContext &Context = F->getContext();
  IntegerType *StateType = Type::getInt32Ty(Context);
  IRBuilder<> EntryBuilder(&*AllocaPoint);
  AllocaInst *State =
      EntryBuilder.CreateAlloca(StateType, 0, nullptr, "lyra.flatten.state");
  AllocaInst *Key = nullptr;
  FunctionType *BarrierTy = nullptr;
  InlineAsm *Barrier = nullptr;
  uint32_t KeyMul = 0;
  uint32_t KeyAdd = 0;
  auto MakeBarrier = [&](IRBuilder<> &B, Value *V, const Twine &Name) -> CallInst * {
    CallInst *Call = B.CreateCall(BarrierTy, Barrier, {V}, Name);
    Call->setMemoryEffects(MemoryEffects::none());
    Call->addFnAttr(Attribute::NoUnwind);
    Call->addFnAttr(Attribute::WillReturn);
    return Call;
  };
  if (Keyed) {
    const uint64_t S1 = splitMix64(Seed ^ 0x9e3779b97f4a7c15ULL);
    const uint64_t S2 = splitMix64(S1);
    const uint32_t InitKey = static_cast<uint32_t>(S1) | uint32_t{1};
    KeyMul = (static_cast<uint32_t>(S1 >> 32) | uint32_t{1}) | uint32_t{0x00010001u};
    KeyAdd = static_cast<uint32_t>(S2) | uint32_t{1};
    BarrierTy = FunctionType::get(StateType, {StateType}, false);
    Barrier = InlineAsm::get(BarrierTy, "", "=r,0", /*hasSideEffects=*/false);
    Key = EntryBuilder.CreateAlloca(StateType, 0, nullptr, "lyra.flatten.key");
    Value *InitKeyVal =
        MakeBarrier(EntryBuilder, ConstantInt::get(StateType, InitKey),
                    "lyra.flatten.key.init");
    EntryBuilder.CreateStore(InitKeyVal, Key);
  }
  const unsigned DispatchCount = Distributed ? (Cases < 6 ? 2u : 3u) : 1u;
  SmallVector<BasicBlock *, 3> Dispatches;
  SmallVector<SwitchInst *, 3> Switches;
  for (unsigned D = 0; D != DispatchCount; ++D) {
    std::string Name = Distributed ? ("lyra.flatten.dispatch." + std::to_string(D))
                                   : std::string("lyra.flatten.dispatch");
    Dispatches.push_back(BasicBlock::Create(Context, Name, F));
  }
  BasicBlock *Invalid = BasicBlock::Create(Context, "lyra.flatten.invalid", F);
  IRBuilder<>(Invalid).CreateUnreachable();
  for (unsigned D = 0; D != DispatchCount; ++D) {
    IRBuilder<> DispatchBuilder(Dispatches[D]);
    Value *Current = DispatchBuilder.CreateLoad(
        StateType, State, Keyed ? "lyra.flatten.encoded" : "lyra.flatten.current");
    if (Keyed) {
      Value *Opaque = MakeBarrier(DispatchBuilder, Current, "lyra.flatten.opaque");
      Value *CurKey =
          DispatchBuilder.CreateLoad(StateType, Key, "lyra.flatten.cur_key");
      Current = DispatchBuilder.CreateXor(Opaque, CurKey, "lyra.flatten.current");
    }
    BasicBlock *DefaultDest =
        (D + 1 < DispatchCount) ? Dispatches[D + 1] : Invalid;
    unsigned Hint = static_cast<unsigned>((Cases + DispatchCount - 1) / DispatchCount);
    Switches.push_back(DispatchBuilder.CreateSwitch(Current, DefaultDest, Hint));
  }
  SmallPtrSet<BasicBlock *, 4> Synthetic;
  for (BasicBlock *DB : Dispatches)
    Synthetic.insert(DB);
  Synthetic.insert(Invalid);

  // Wrapping affine arithmetic with an odd stride is a bijection on i32.
  // All case IDs are unique, deterministic and independent of object addresses.
  const uint32_t Base = static_cast<uint32_t>(Seed);
  const uint32_t Stride = static_cast<uint32_t>(Seed >> 32) | uint32_t{1};
  const uint32_t BucketOffset =
      Distributed
          ? static_cast<uint32_t>(
                splitMix64(Seed ^ 0x44495354464c4154ULL) % DispatchCount)
          : 0u;
  uint32_t Index = 0;
  SmallDenseMap<BasicBlock *, ConstantInt *, 128> IDs;
  SmallDenseMap<BasicBlock *, unsigned, 128> Buckets;
  for (BasicBlock &BB : *F) {
    if (&BB == &Entry || Synthetic.contains(&BB))
      continue;
    unsigned Bucket = Distributed ? ((Index + BucketOffset) % DispatchCount) : 0u;
    ConstantInt *ID = ConstantInt::get(StateType, Base + Index++ * Stride);
    IDs.insert({&BB, ID});
    Buckets.insert({&BB, Bucket});
    Switches[Bucket]->addCase(ID, &BB);
  }
  uint64_t KeyedTransitions = 0;
  for (BasicBlock &BB : *F) {
    if (Synthetic.contains(&BB))
      continue;
    Instruction *Term = BB.getTerminator();
    if (!isa<UncondBrInst, CondBrInst, SwitchInst>(Term))
      continue;
    unsigned TargetDispatch = DispatchCount - 1;
    for (unsigned S = 0, E = Term->getNumSuccessors(); S != E; ++S) {
      unsigned B = Buckets.lookup(Term->getSuccessor(S));
      if (B < TargetDispatch)
        TargetDispatch = B;
    }
    IRBuilder<> Builder(Term);
    Value *Next = IDs.lookup(Term->getSuccessor(0));
    if (const auto *Conditional = dyn_cast<CondBrInst>(Term))
      Next = Builder.CreateSelect(Conditional->getCondition(), Next,
                                  IDs.lookup(Term->getSuccessor(1)),
                                  "lyra.flatten.next");
    else if (auto *SI = dyn_cast<SwitchInst>(Term)) {
      // Reuse the selector SSA value: do not reevaluate, freeze or spill it
      // per case. Successors already include any critical-edge helper blocks.
      Value *Selector = SI->getCondition();
      for (const auto &Case : SI->cases()) {
        Value *Matches = Builder.CreateICmpEQ(
            Selector, Case.getCaseValue(), "lyra.flatten.match");
        if (auto *MI = dyn_cast<Instruction>(Matches))
          MI->setMetadata("lyra.synthetic_icmp", MDNode::get(F->getContext(), {}));
        Next = Builder.CreateSelect(Matches, IDs.lookup(Case.getCaseSuccessor()),
                                    Next, "lyra.flatten.next");
      }
    }
    if (Keyed) {
      Value *PrevKey =
          Builder.CreateLoad(StateType, Key, "lyra.flatten.k.prev");
      Value *MulKey = Builder.CreateMul(
          PrevKey, ConstantInt::get(StateType, KeyMul), "lyra.flatten.k.mul");
      Value *NextKey = Builder.CreateXor(
          MulKey, ConstantInt::get(StateType, KeyAdd), "lyra.flatten.k.next");
      Builder.CreateStore(NextKey, Key);
      Next = Builder.CreateXor(Next, NextKey, "lyra.flatten.next.enc");
      ++KeyedTransitions;
    }
    Builder.CreateStore(Next, State);
    // IRBuilder retains the old terminator's debug location, but none of its
    // loop, profile or edge metadata is valid on the new dispatcher edge.
    Builder.CreateBr(Dispatches[TargetDispatch]);
    Term->eraseFromParent();
  }

  const uint64_t After = F->getInstructionCount();
  const uint64_t Added = After > Before ? After - Before : 0;
  if (Added > GrowthBound || Added > MaxGrowth)
    report_fatal_error("control-flow-flatten: instruction growth plan exceeded");
  F->addFnAttr("lyra.flatten");
  if (Distributed)
    F->addFnAttr("lyra.flatten.distributed");
  Stats->reason = Success;
  Stats->blocks = Cases;
  Stats->spill_slots = Spills;
  Stats->instructions_added = Added;
  Stats->source_switches = SourceSwitches;
  Stats->source_switch_cases = SourceSwitchCases;
  Stats->keyed_transitions = KeyedTransitions;
  Stats->dispatchers = DispatchCount;
  return 1;
}
