// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "llvm-c/Core.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/CBindingWrapping.h"
#include "llvm/Support/ModRef.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"
#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

using namespace llvm;

namespace {
// This layout and the reason values are the bulk C ABI used by the Rust driver.
struct ImportSpec {
  const char *symbol;
  const char *anchor;
};
struct ImportStats {
  uint64_t reason;
  uint64_t calls;
  uint64_t instructions_added;
  uint64_t eligible;
};
enum Reason : uint64_t {
  Transformed = 0,
  NotPresent = 1,
  NotDeclaration = 2,
  UnsafeSymbol = 3,
  MissingAnchor = 4,
  UnsafeAnchor = 5,
  UnsupportedTarget = 6,
  UnsupportedUse = 7,
  UnsafeABI = 8,
  StartupDependency = 9,
  EffectContract = 10,
  Budget = 11,
  RuntimeConflict = 12,
  UnusedImport = 13,
};
enum class Platform { Unsupported, Windows, Linux, Darwin };
constexpr uint64_t MaxResolvers = 8;
constexpr uint64_t MaxCalls = 32;
constexpr uint64_t MaxHelperInstructions = 1024;

bool identifier(const char *Text) {
  if (!Text)
    return false;
  for (unsigned I = 0; I <= 128; ++I) {
    unsigned char C = Text[I];
    if (!C)
      return I != 0;
    bool Letter = (C >= 'A' && C <= 'Z') || (C >= 'a' && C <= 'z') || C == '_';
    if (I == 128 || (!Letter && !(I && C >= '0' && C <= '9')))
      return false;
  }
  return false;
}

bool hardeningKey(StringRef Key) {
  return Key.contains_insensitive("ptrauth") ||
         Key.contains_insensitive("cfi") || Key.contains_insensitive("cfguard") ||
         Key.contains_insensitive("cf-protection") ||
         Key.contains_insensitive("branch-target-enforcement") ||
         Key.contains_insensitive("branch-protection") ||
         Key.contains_insensitive("sign-return-address") ||
         Key.contains_insensitive("guarded-control-stack");
}

bool activeSetting(StringRef Value) {
  return Value != "0" && !Value.equals_insensitive("false") &&
         !Value.equals_insensitive("none") && !Value.equals_insensitive("off");
}

// A direct call need not carry the authentication/checks required of an
// indirect call. Likewise an ordinary helper cannot silently opt out of the
// module's signed-return, shadow-stack, or branch-entry ABI.
bool hardened(const Module &M) {
  if (const NamedMDNode *Flags = M.getModuleFlagsMetadata())
    for (const MDNode *Flag : Flags->operands()) {
      if (Flag->getNumOperands() != 3)
        continue;
      const auto *Key = dyn_cast_or_null<MDString>(Flag->getOperand(1).get());
      if (!Key || !hardeningKey(Key->getString()))
        continue;
      const Metadata *Value = Flag->getOperand(2).get();
      if (const auto *K = dyn_cast_or_null<ConstantAsMetadata>(Value)) {
        if (const auto *I = dyn_cast<ConstantInt>(K->getValue()))
          if (I->isZero() && !Key->getString().contains_insensitive("abi"))
            continue;
      }
      if (const auto *S = dyn_cast_or_null<MDString>(Value))
        if (!activeSetting(S->getString()))
          continue;
      return true;
    }
  if (M.getNamedMetadata("cfi.functions"))
    return true;
  for (const Function &F : M) {
    if (F.hasMetadata(LLVMContext::MD_type) ||
        F.hasMetadata(LLVMContext::MD_kcfi_type) ||
        F.hasFnAttribute(Attribute::ShadowCallStack))
      return true;
    if (F.isIntrinsic() && !F.use_empty() &&
        (F.getName().starts_with("llvm.type.") ||
         F.getName().starts_with("llvm.public.type.") ||
         F.getName().starts_with("llvm.icall.") ||
         F.getName().starts_with("llvm.ptrauth.")))
      return true;
    for (Attribute Attr : F.getAttributes().getFnAttrs())
      if (Attr.isStringAttribute() && hardeningKey(Attr.getKindAsString()) &&
          activeSetting(Attr.getValueAsString()))
        return true;
  }
  return false;
}

Platform platform(const Module &M) {
  const DataLayout &D = M.getDataLayout();
  const Triple &T = M.getTargetTriple();
  if (M.getDataLayoutStr().empty() || !D.isLittleEndian() ||
      D.getPointerSizeInBits(0) != 64 || D.getPointerABIAlignment(0) != Align(8) ||
      D.getABITypeAlign(Type::getInt32Ty(M.getContext())) != Align(4) ||
      D.getABITypeAlign(Type::getInt8Ty(M.getContext())) != Align(1) ||
      !D.getNullPtrValue(0).isZero() || D.isNonIntegralAddressSpace(0) ||
      D.getProgramAddressSpace() != 0 || D.getDefaultGlobalsAddressSpace() != 0 ||
      D.getAllocaAddrSpace() != 0 || hardened(M))
    return Platform::Unsupported;
  if (T.getArch() != Triple::x86_64 && T.getArch() != Triple::aarch64)
    return Platform::Unsupported;
  if (T.getSubArch() == Triple::AArch64SubArch_arm64e ||
      T.getSubArch() == Triple::AArch64SubArch_arm64e_x1 ||
      T.getSubArch() == Triple::AArch64SubArch_arm64ec)
    return Platform::Unsupported;
  if (T.isOSWindows() && T.getArch() == Triple::x86_64 &&
      (T.isWindowsMSVCEnvironment() || T.isWindowsGNUEnvironment()))
    return Platform::Windows;
  if (M.getPICLevel() == PICLevel::NotPIC)
    return Platform::Unsupported;
  if (T.isOSLinux() && T.isGNUEnvironment())
    return Platform::Linux;
  if (T.isMacOSX())
    return Platform::Darwin;
  return Platform::Unsupported;
}

bool unsafeAttributes(AttributeList A) {
  return A.hasFnAttr(Attribute::Naked) ||
         A.hasFnAttr(Attribute::ReturnsTwice) ||
         A.hasFnAttr(Attribute::Convergent) ||
         A.hasFnAttr(Attribute::NoDuplicate) ||
         A.hasFnAttr(Attribute::PresplitCoroutine) ||
         A.hasFnAttr(Attribute::OptimizeNone) || A.hasFnAttr("thunk");
}

bool specialABI(AttributeSet A) {
  return A.hasAttribute(Attribute::InAlloca) ||
         A.hasAttribute(Attribute::Preallocated) ||
         A.hasAttribute(Attribute::SwiftError) ||
         A.hasAttribute(Attribute::SwiftAsync) ||
         A.hasAttribute(Attribute::SwiftSelf) || A.hasAttribute(Attribute::Nest);
}

bool specialABI(AttributeList A, unsigned Parameters) {
  if (specialABI(A.getRetAttrs()))
    return true;
  for (unsigned I = 0; I != Parameters; ++I)
    if (specialABI(A.getParamAttrs(I)))
      return true;
  return false;
}

bool restrictiveEffects(AttributeList A) {
  return A.getFnAttrs().getMemoryEffects() != MemoryEffects::unknown() ||
         A.hasFnAttr(Attribute::NoSync) || A.hasFnAttr(Attribute::NoFree) ||
         A.hasFnAttr(Attribute::Speculatable) ||
         A.hasFnAttr(Attribute::WillReturn) || A.hasFnAttr(Attribute::NoCallback);
}

bool startupSection(StringRef S) {
  return S.starts_with(".init_array") || S.starts_with(".preinit_array") ||
         S.starts_with(".fini_array") || S.starts_with(".CRT") ||
         S.contains("mod_init") || S.contains("mod_term") ||
         S == ".text.lyra.preinit" || S == "__TEXT,__lyra_preinit";
}

// Follow function bodies and constant/global initializer tables, not just call
// edges: a constructor can hand a callback table to an external runtime.
void reachable(SmallVectorImpl<const Value *> &Work,
               SmallPtrSetImpl<const Value *> &Seen) {
  while (!Work.empty()) {
    const Value *V = Work.pop_back_val();
    if (!Seen.insert(V).second)
      continue;
    if (const auto *F = dyn_cast<Function>(V)) {
      for (const BasicBlock &BB : *F)
        for (const Instruction &I : BB)
          for (const Use &U : I.operands())
            if (isa<Constant>(U.get()))
              Work.push_back(U.get());
    } else if (const auto *G = dyn_cast<GlobalVariable>(V)) {
      if (G->hasInitializer())
        Work.push_back(G->getInitializer());
    } else if (const auto *C = dyn_cast<Constant>(V)) {
      for (const Use &U : C->operands())
        Work.push_back(U.get());
    }
  }
}

struct Analysis {
  SmallPtrSet<const Value *, 32> Startup;
  SmallPtrSet<const Value *, 32> Effects;
  SmallPtrSet<const Function *, 32> Unsafe;
  DenseMap<const Function *, SmallVector<CallInst *, 8>> Calls;

  Analysis(Module &M, const StringSet<> &Selected) {
    SmallVector<const Value *, 32> StartupRoots, EffectRoots;
    bool RestrictiveIndirect = false;
    for (const GlobalVariable &G : M.globals())
      if (G.getName() == "llvm.global_ctors" ||
          G.getName() == "llvm.global_dtors" || startupSection(G.getSection()))
        StartupRoots.push_back(&G);
    for (Function &F : M) {
      if (F.isDeclaration())
        continue;
      if (F.getName() == "DllMain" || F.getName() == "_DllMainCRTStartup" ||
          F.getName() == "DllMainCRTStartup" ||
          F.hasFnAttribute("lyra.no_imports") || startupSection(F.getSection()))
        StartupRoots.push_back(&F);
      if (restrictiveEffects(F.getAttributes()))
        EffectRoots.push_back(&F);
      bool Bad = unsafeAttributes(F.getAttributes()) || F.hasFnAttribute("lyra.vm") ||
                 F.hasFnAttribute("lyra.runtime") || F.isIntrinsic() || F.hasComdat() ||
                 (!F.hasLocalLinkage() && !F.hasExternalLinkage()) ||
                 F.getName() == "rust_eh_personality" || F.hasGC() ||
                 F.getAddressSpace() != 0 ||
                 specialABI(F.getAttributes(), F.arg_size());
      for (BasicBlock &BB : F)
        for (Instruction &I : BB) {
          if (I.isEHPad())
            Bad = true;
          if (const auto *C = dyn_cast<CallBase>(&I)) {
            const auto *Callee = dyn_cast<Function>(
                C->getCalledOperand()->stripPointerCastsAndAliases());
            if (Callee && C->getCalledOperand() == Callee &&
                Selected.contains(Callee->getName()))
              if (auto *Direct = dyn_cast<CallInst>(&I))
                Calls[Callee].push_back(Direct);
            if (Callee && Callee->getName().starts_with("llvm.coro."))
              Bad = true;
            // A restrictive local call-site contract matters even when neither
            // endpoint function carries that attribute itself. An unresolved
            // indirect edge may reach any address-taken local definition.
            if (restrictiveEffects(C->getAttributes()) ||
                unsafeAttributes(C->getAttributes())) {
              if (Callee && !Callee->isDeclaration())
                EffectRoots.push_back(Callee);
              else if (!Callee && !C->isInlineAsm())
                RestrictiveIndirect = true;
            }
          }
        }
      if (Bad) {
        Unsafe.insert(&F);
        EffectRoots.push_back(&F);
      }
    }
    if (RestrictiveIndirect)
      for (const Function &F : M)
        if (!F.isDeclaration() && F.hasAddressTaken())
          EffectRoots.push_back(&F);
    reachable(StartupRoots, Startup);
    reachable(EffectRoots, Effects);
  }
};

bool ordinaryDeclaration(const Function &F) {
  return F.isDeclaration() && F.hasExternalLinkage() && !F.isIntrinsic() &&
         F.getAddressSpace() == 0 && !F.hasSection() && !F.hasComdat() &&
         !F.hasPrefixData() && !F.hasPrologueData() && !F.hasPersonalityFn() &&
         !F.hasGC() && !unsafeAttributes(F.getAttributes());
}

bool unsupportedDeclarationMetadata(const Function &F) {
  SmallVector<std::pair<unsigned, MDNode *>, 4> Metadata;
  F.getAllMetadata(Metadata);
  // Clang attaches a DISubprogram to optimized declarations under -g.
  // It describes the removed declaration, not a runtime ABI/effect contract.
  // Original call-site debug locations remain on the rewritten calls.
  for (const auto &Entry : Metadata)
    if (Entry.first != LLVMContext::MD_dbg)
      return true;
  return false;
}

bool runtimeName(StringRef Name) {
  return Name == "GetLastError" || Name == "SetLastError" ||
         Name == "GetModuleHandleExW" || Name == "GetProcAddress" ||
         Name == "ExitProcess" || Name == "__errno_location" ||
         Name == "__error" || Name == "dladdr" || Name == "dlopen" ||
         Name == "dlsym" || Name == "dlclose" || Name == "_exit";
}

struct Plan {
  Function *Target = nullptr;
  Function *Anchor = nullptr;
  ArrayRef<CallInst *> Calls;
};

Reason prepare(Module &M, const ImportSpec &Spec, Platform OS,
               const Analysis &A, Plan &P) {
  GlobalValue *Named = M.getNamedValue(Spec.symbol);
  if (!Named)
    return NotPresent;
  P.Target = dyn_cast<Function>(Named);
  if (!P.Target || !P.Target->isDeclaration())
    return NotDeclaration;
  if (OS == Platform::Unsupported)
    return UnsupportedTarget;
  Function &F = *P.Target;
  if (!ordinaryDeclaration(F) || F.isUsedByMetadata() || unsupportedDeclarationMetadata(F) ||
      runtimeName(F.getName()) || !M.getModuleInlineAsm().empty())
    return UnsafeSymbol;
  if (OS == Platform::Windows && !F.hasDLLImportStorageClass())
    return UnsafeSymbol;
  if (OS != Platform::Windows &&
      (F.isDSOLocal() || F.getVisibility() != GlobalValue::DefaultVisibility))
    return UnsafeSymbol;
  P.Anchor = M.getFunction(Spec.anchor);
  if (!M.getNamedValue(Spec.anchor))
    return MissingAnchor;
  if (!P.Anchor || !ordinaryDeclaration(*P.Anchor) ||
      (OS == Platform::Windows && !P.Anchor->hasDLLImportStorageClass()) ||
      (OS != Platform::Windows &&
       (P.Anchor->isDSOLocal() ||
        P.Anchor->getVisibility() != GlobalValue::DefaultVisibility)))
    return UnsafeAnchor;
  if (F.isVarArg() || F.getCallingConv() != CallingConv::C ||
      specialABI(F.getAttributes(), F.arg_size()))
    return UnsafeABI;
  if (F.use_empty())
    return UnusedImport;
  for (Use &U : F.uses()) {
    auto *C = dyn_cast<CallInst>(U.getUser());
    if (!C || !C->isCallee(&U) || C->getCalledOperand() != &F ||
        C->isInlineAsm() || C->hasOperandBundles() || C->isMustTailCall() ||
        C->getMetadata(LLVMContext::MD_prof) ||
        C->getMetadata(LLVMContext::MD_callees) ||
        C->getMetadata(LLVMContext::MD_callee_type) ||
        C->getMetadata(LLVMContext::MD_call_target) ||
        C->getMetadata(LLVMContext::MD_type) ||
        C->getMetadata(LLVMContext::MD_kcfi_type) ||
        C->getMetadata(LLVMContext::MD_callback) ||
        C->getMetadata(LLVMContext::MD_memprof) ||
        C->getMetadata(LLVMContext::MD_callsite) ||
        C->getMetadata(LLVMContext::MD_inline_history) ||
        C->getMetadata(LLVMContext::MD_callgraph))
      return UnsupportedUse;
  }
  // The module scan records source order, independent of LLVM use-list order.
  P.Calls = A.Calls.find(&F)->second;
  for (CallInst *C : P.Calls) {
    if (C->getFunctionType() != F.getFunctionType() ||
        C->getCallingConv() != CallingConv::C ||
        unsafeAttributes(C->getAttributes()) ||
        specialABI(C->getAttributes(), C->arg_size()))
      return UnsafeABI;
    const Function *Caller = C->getFunction();
    if (A.Startup.contains(Caller))
      return StartupDependency;
    if (A.Unsafe.contains(Caller))
      return UnsupportedUse;
    if (A.Effects.contains(Caller))
      return EffectContract;
  }
  return Transformed;
}

// Resolve only these exact operating-system APIs. In particular, getOrInsert-
// Function's bitcast/suffixed-name behavior is not a substitute for validation.
struct API {
  const char *Name;
  FunctionType *Type;
  bool ErrorAccessor;
  Function *Fn = nullptr;
};

std::vector<API> runtimeAPIs(LLVMContext &C, Platform OS) {
  Type *P = PointerType::getUnqual(C);
  Type *I = Type::getInt32Ty(C);
  Type *V = Type::getVoidTy(C);
  auto Ty = [](Type *R, std::initializer_list<Type *> Args) {
    return FunctionType::get(R, ArrayRef<Type *>(Args), false);
  };
  if (OS == Platform::Windows)
    return {{"GetLastError", Ty(I, {}), true},
            {"SetLastError", Ty(V, {I}), false},
            {"GetModuleHandleExW", Ty(I, {I, P, P}), false},
            {"GetProcAddress", Ty(P, {P, P}), false},
            {"ExitProcess", Ty(V, {I}), false}};
  return {{OS == Platform::Darwin ? "__error" : "__errno_location", Ty(P, {}), true},
          {"dladdr", Ty(I, {P, P}), false},
          {"dlopen", Ty(P, {P, I}), false},
          {"dlsym", Ty(P, {P, P}), false},
          {"dlclose", Ty(I, {P}), false},
          {"_exit", Ty(V, {I}), false}};
}

bool runtimeABI(AttributeSet A) {
  return specialABI(A) || A.hasAttribute(Attribute::StructRet) ||
         A.hasAttribute(Attribute::ByVal) || A.hasAttribute(Attribute::ByRef) ||
         A.hasAttribute(Attribute::InReg) || A.hasAttribute(Attribute::SExt) ||
         A.hasAttribute(Attribute::ZExt);
}

bool validateAPIs(Module &M, std::vector<API> &APIs) {
  for (API &A : APIs) {
    GlobalValue *V = M.getNamedValue(A.Name);
    if (!V)
      continue;
    A.Fn = dyn_cast<Function>(V);
    if (!A.Fn || !ordinaryDeclaration(*A.Fn) || A.Fn->getFunctionType() != A.Type ||
        A.Fn->getCallingConv() != CallingConv::C ||
        runtimeABI(A.Fn->getAttributes().getRetAttrs()) ||
        (!A.ErrorAccessor && restrictiveEffects(A.Fn->getAttributes())))
      return false;
    for (unsigned I = 0; I != A.Fn->arg_size(); ++I)
      if (runtimeABI(A.Fn->getAttributes().getParamAttrs(I)))
        return false;
  }
  return true;
}

// Candidate owns every newly installed value until its helper is verified and
// the plan commits. Expected exclusions never leave API declarations behind.
struct Candidate {
  Function *Helper = nullptr;
  GlobalVariable *Cache = nullptr;
  SmallVector<Function *, 8> NewAPIs;
  bool Installed = false;
  ~Candidate() {
    if (Installed)
      return;
    if (Helper)
      Helper->eraseFromParent();
    if (Cache)
      Cache->eraseFromParent();
    for (Function *F : NewAPIs)
      F->eraseFromParent();
  }
};

uint64_t randomWord(uint64_t &State) {
  uint64_t X = (State += UINT64_C(0x9e3779b97f4a7c15));
  X = (X ^ (X >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  X = (X ^ (X >> 27)) * UINT64_C(0x94d049bb133111eb);
  return X ^ (X >> 31);
}

Value *decodeName(IRBuilder<> &B, StringRef Name, uint64_t &State) {
  ArrayType *BufferTy = ArrayType::get(B.getInt8Ty(), Name.size() + 1);
  Value *Buffer = B.CreateAlloca(BufferTy, nullptr, "name.buffer");
  FunctionType *BarrierTy = FunctionType::get(B.getInt8Ty(), {B.getInt8Ty()}, false);
  InlineAsm *Barrier = InlineAsm::get(BarrierTy, "", "=r,0", false);
  for (unsigned I = 0; I <= Name.size(); ++I) {
    uint8_t Plain = I == Name.size() ? 0 : static_cast<uint8_t>(Name[I]);
    uint8_t Key;
    do {
      Key = static_cast<uint8_t>(randomWord(State));
    } while (!Key || Key == Plain);
    CallInst *Opaque = B.CreateCall(BarrierTy, Barrier, {B.getInt8(Plain ^ Key)});
    Opaque->setMemoryEffects(MemoryEffects::none());
    Opaque->addFnAttr(Attribute::NoUnwind);
    Opaque->addFnAttr(Attribute::WillReturn);
    Value *Decoded = B.CreateXor(Opaque, B.getInt8(Key));
    Value *Slot = B.CreateInBoundsGEP(BufferTy, Buffer, {B.getInt32(0), B.getInt32(I)});
    B.CreateStore(Decoded, Slot);
  }
  return Buffer;
}

void buildHelper(Module &M, const Plan &P, Platform OS, uint64_t State,
                 uint64_t Serial, std::vector<API> &APIs, Candidate &Out) {
  LLVMContext &C = M.getContext();
  Type *Ptr = PointerType::getUnqual(C);
  for (API &A : APIs) {
    if (!A.Fn) {
      A.Fn = Function::Create(A.Type, GlobalValue::ExternalLinkage, 0, A.Name, &M);
      if (OS == Platform::Windows)
        A.Fn->setDLLStorageClass(GlobalValue::DLLImportStorageClass);
      Out.NewAPIs.push_back(A.Fn);
    }
  }
  Function *H = Function::Create(FunctionType::get(Ptr, false),
                                 GlobalValue::InternalLinkage, 0,
                                 "__lyra_ir_" + std::to_string(Serial), &M);
  Out.Helper = H;
  H->addFnAttr(Attribute::NoInline);
  H->addFnAttr(Attribute::NoUnwind);
  H->addFnAttr("lyra.runtime");
  H->addFnAttr("lyra.import_resolver");
  H->addFnAttr("lyra.import_calls", std::to_string(P.Calls.size()));
  Out.Cache = new GlobalVariable(
      M, Ptr, false, GlobalValue::PrivateLinkage,
      ConstantPointerNull::get(cast<PointerType>(Ptr)),
      "__lyra_import_cache_" + std::to_string(Serial));
  Out.Cache->setAlignment(Align(8));
  BasicBlock *Entry = BasicBlock::Create(C, "entry", H);
  BasicBlock *Cached = BasicBlock::Create(C, "cached", H);
  BasicBlock *Resolve = BasicBlock::Create(C, "resolve", H);
  BasicBlock *Fail = BasicBlock::Create(C, "fail", H);
  BasicBlock *Success = BasicBlock::Create(C, "bound", H);
  IRBuilder<> B(Entry);
  LoadInst *Address = B.CreateLoad(Ptr, Out.Cache, "cached.address");
  Address->setAlignment(Align(8));
  Address->setAtomic(AtomicOrdering::Acquire);
  B.CreateCondBr(B.CreateIsNotNull(Address), Cached, Resolve);
  B.SetInsertPoint(Cached);
  B.CreateRet(Address);
  B.SetInsertPoint(Resolve);
  auto Call = [&](unsigned Index, ArrayRef<Value *> Args) {
    CallInst *Result = B.CreateCall(APIs[Index].Fn, Args);
    Result->setDoesNotThrow();
    return Result;
  };
  auto Guard = [&](Value *Condition, BasicBlock *Failure, const char *Name) {
    BasicBlock *Next = BasicBlock::Create(C, Name, H);
    B.CreateCondBr(Condition, Next, Failure);
    B.SetInsertPoint(Next);
  };
  auto NonNull = [&](Value *V) { return B.CreateIsNotNull(V); };
  Value *Saved = nullptr;
  Value *ErrorPointer = nullptr;
  Value *Result = nullptr;
  if (OS == Platform::Windows) {
    Saved = Call(0, {});
    Value *ProviderSlot = B.CreateAlloca(Ptr, nullptr, "provider");
    Value *TargetSlot = B.CreateAlloca(Ptr, nullptr, "target");
    // FROM_ADDRESS | UNCHANGED_REFCOUNT. The real anchor operand, not its
    // spelling, both identifies and retains the statically loaded provider.
    Value *Found = Call(2, {B.getInt32(6), P.Anchor, ProviderSlot});
    Guard(B.CreateICmpNE(Found, B.getInt32(0)), Fail, "provider.found");
    Value *Provider = B.CreateLoad(Ptr, ProviderSlot);
    Value *Name = decodeName(B, P.Target->getName(), State);
    Result = Call(3, {Provider, Name});
    Guard(NonNull(Result), Fail, "symbol.found");
    Found = Call(2, {B.getInt32(6), Result, TargetSlot});
    Guard(B.CreateICmpNE(Found, B.getInt32(0)), Fail, "image.found");
    Value *TargetImage = B.CreateLoad(Ptr, TargetSlot);
    B.CreateCondBr(B.CreateICmpEQ(Provider, TargetImage), Success, Fail);
    B.SetInsertPoint(Fail);
    Call(1, {Saved});
    Call(4, {B.getInt32(127)})->setDoesNotReturn();
    B.CreateUnreachable();
    B.SetInsertPoint(Success);
    Call(1, {Saved});
  } else {
    ErrorPointer = Call(0, {});
    Saved = B.CreateLoad(B.getInt32Ty(), ErrorPointer);
    StructType *InfoTy = StructType::get(C, {Ptr, Ptr, Ptr, Ptr});
    Value *Info = B.CreateAlloca(InfoTy, nullptr, "provider.info");
    Value *TargetInfo = B.CreateAlloca(InfoTy, nullptr, "target.info");
    Value *Found = Call(1, {P.Anchor, Info});
    Guard(B.CreateICmpNE(Found, B.getInt32(0)), Fail, "provider.found");
    Value *Path = B.CreateLoad(Ptr, B.CreateStructGEP(InfoTy, Info, 0));
    Guard(NonNull(Path), Fail, "path.found");
    Guard(B.CreateICmpNE(B.CreateLoad(B.getInt8Ty(), Path), B.getInt8(0)),
          Fail, "path.nonempty");
    Value *ProviderBase = B.CreateLoad(Ptr, B.CreateStructGEP(InfoTy, Info, 1));
    Value *Handle = Call(2, {Path, B.getInt32(OS == Platform::Darwin ? 0x111 : 5)});
    Guard(NonNull(Handle), Fail, "handle.found");
    BasicBlock *CloseFail = BasicBlock::Create(C, "close.fail", H);
    Value *Name = decodeName(B, P.Target->getName(), State);
    Result = Call(3, {Handle, Name});
    Guard(NonNull(Result), CloseFail, "symbol.found");
    Found = Call(1, {Result, TargetInfo});
    Guard(B.CreateICmpNE(Found, B.getInt32(0)), CloseFail, "image.found");
    Value *TargetBase = B.CreateLoad(Ptr, B.CreateStructGEP(InfoTy, TargetInfo, 1));
    B.CreateCondBr(B.CreateICmpEQ(ProviderBase, TargetBase), Success, CloseFail);
    B.SetInsertPoint(CloseFail);
    Call(4, {Handle});
    B.CreateBr(Fail);
    B.SetInsertPoint(Fail);
    B.CreateStore(Saved, ErrorPointer);
    Call(5, {B.getInt32(127)})->setDoesNotReturn();
    B.CreateUnreachable();
    B.SetInsertPoint(Success);
    // Every acquired NOLOAD reference is released, on either outcome, before
    // restoring errno. The original anchor dependency retains provider lifetime.
    Value *Closed = Call(4, {Handle});
    Guard(B.CreateICmpEQ(Closed, B.getInt32(0)), Fail, "handle.closed");
    B.CreateStore(Saved, ErrorPointer);
  }
  // Only a successfully validated address is published, after closing any
  // temporary handle and restoring error state. Racing cold callers resolve
  // the same ordinary export and may store the same pointer: no lock or busy
  // state is needed. The static anchor, not the cache, owns provider lifetime.
  StoreInst *Published = B.CreateStore(Result, Out.Cache);
  Published->setAlignment(Align(8));
  Published->setAtomic(AtomicOrdering::Release);
  B.CreateRet(Result);
}

AttributeList indirectAttributes(const CallInst &C, const Function &F) {
  AttributeList A = C.getAttributes();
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
  Inherit(AttributeList::ReturnIndex, F.getAttributes().getRetAttrs());
  for (unsigned I = 0; I != C.arg_size(); ++I)
    Inherit(I + AttributeList::FirstArgIndex, F.getAttributes().getParamAttrs(I));
  return A;
}
} // namespace

extern "C" int32_t lyra_obfuscate_imports(LLVMModuleRef ModuleRef,
                                          const ImportSpec *Specs,
                                          uint32_t Count, uint64_t Seed,
                                          ImportStats *Stats) {
  if (!ModuleRef || Count > 64 || (Count && (!Specs || !Stats)))
    return -1;
  for (uint32_t I = 0; I != Count; ++I)
    Stats[I] = {};
  // Validate the whole configuration before inspecting or mutating the module,
  // including callers of this C ABI that bypass the Rust mapping parser.
  StringSet<> Selected;
  for (uint32_t I = 0; I != Count; ++I)
    if (!identifier(Specs[I].symbol) || !identifier(Specs[I].anchor) ||
        StringRef(Specs[I].symbol) == Specs[I].anchor ||
        !Selected.insert(Specs[I].symbol).second)
      return -1;
  for (uint32_t I = 0; I != Count; ++I)
    if (Selected.contains(Specs[I].anchor))
      return -1;
  if (!Count)
    return 0;
  Module &M = *unwrap(ModuleRef);
  Platform OS = platform(M);
  Analysis A(M, Selected);
  uint64_t Resolvers = 0, Rewritten = 0;
  for (const Function &F : M) {
    if (!F.hasFnAttribute("lyra.import_resolver"))
      continue;
    ++Resolvers;
    uint64_t Calls = 0;
    Attribute Mark = F.getFnAttribute("lyra.import_calls");
    if (!Mark.isStringAttribute() || Mark.getValueAsString().getAsInteger(10, Calls) ||
        !Calls || Calls > MaxCalls || F.isDeclaration() ||
        F.getInstructionCount() > MaxHelperInstructions)
      return -1;
    Rewritten += Calls;
  }
  if (Resolvers > MaxResolvers || Rewritten > MaxCalls)
    return -1;

  std::vector<Plan> Plans(Count);
  std::vector<API> APIs = runtimeAPIs(M.getContext(), OS);
  bool APIsValid = validateAPIs(M, APIs);
  for (uint32_t I = 0; I != Count; ++I) {
    Reason R = prepare(M, Specs[I], OS, A, Plans[I]);
    if (R == Transformed && !APIsValid)
      R = RuntimeConflict;
    Stats[I].reason = R;
  }
  for (uint32_t I = 0; I != Count; ++I) {
    if (Stats[I].reason != Transformed)
      continue;
    Plan &P = Plans[I];
    Stats[I].eligible = 1;
    if (Resolvers == MaxResolvers || P.Calls.size() > MaxCalls - Rewritten) {
      Stats[I].reason = Budget;
      Stats[I].calls = P.Calls.size();
      continue;
    }
    Candidate C;
    uint64_t State = Seed ^ (UINT64_C(0xd1b54a32d192ed03) * (I + 1));
    buildHelper(M, P, OS, State, Resolvers, APIs, C);
    uint64_t Added = C.Helper->getInstructionCount();
    if (Added > MaxHelperInstructions || verifyFunction(*C.Helper, &errs()))
      return -1;
    // No failure-producing operation remains. Keep each original instruction,
    // operands, metadata and ABI; only its callee changes to the resolved value.
    for (CallInst *Call : P.Calls) {
      AttributeList Attrs = indirectAttributes(*Call, *P.Target);
      IRBuilder<> B(Call);
      CallInst *Address = B.CreateCall(C.Helper, {}, "import.address");
      Address->setDoesNotThrow();
      Call->setAttributes(Attrs);
      Call->setCalledOperand(Address);
      if (Call->getTailCallKind() == CallInst::TCK_Tail)
        Call->setTailCallKind(CallInst::TCK_None);
    }
    P.Target->eraseFromParent();
    C.Installed = true;
    ++Resolvers;
    Rewritten += P.Calls.size();
    Stats[I].calls = P.Calls.size();
    Stats[I].instructions_added = Added + P.Calls.size();
  }
  return 0;
}
