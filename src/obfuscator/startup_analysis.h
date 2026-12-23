// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef LYRA_STARTUP_ANALYSIS_H
#define LYRA_STARTUP_ANALYSIS_H

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

namespace lyra {
inline bool startupSection(llvm::StringRef S) {
  if (S.starts_with(".init_array") || S.starts_with(".preinit_array") ||
      S.starts_with(".fini_array") || S.starts_with(".CRT") ||
      S.contains("mod_init") || S.contains("mod_term") ||
      S == ".text.lyra.preinit")
    return true;
  const auto Parts = S.split(',');
  return Parts.first.trim() == "__TEXT" &&
         Parts.second.split(',').first.trim() == "__lyra_preinit";
}

// Follow bodies and constant/global initializer tables, not just call edges:
// startup code can hand a callback table to an external runtime. This also
// follows aliases through Constant operands without making them rewrite sites.
inline void reachable(llvm::SmallVectorImpl<const llvm::Value *> &Work,
                      llvm::SmallPtrSetImpl<const llvm::Value *> &Seen) {
  while (!Work.empty()) {
    const llvm::Value *V = Work.pop_back_val();
    if (!Seen.insert(V).second)
      continue;
    if (const auto *F = llvm::dyn_cast<llvm::Function>(V)) {
      const bool IsStringCtor =
          F->hasFnAttribute("lyra.string_ctor") ||
          F->getName().starts_with("lyra_decrypt_strings_stub_");
      for (const llvm::BasicBlock &BB : *F)
        for (const llvm::Instruction &I : BB)
          for (const llvm::Use &U : I.operands())
            if (const auto *C = llvm::dyn_cast<llvm::Constant>(U.get())) {
              if (IsStringCtor) {
                // Lyra's string-decryption startup stub only decrypts byte
                // slices via its runtime helper; it never invokes function
                // pointers stored in sibling fields of decrypted structs.
                // Follow called helpers and mark directly decrypted globals
                // as seen without expanding unrelated sibling initializers.
                if (llvm::isa<llvm::Function>(C)) {
                  Work.push_back(C);
                } else if (const auto *G =
                               llvm::dyn_cast<llvm::GlobalVariable>(C)) {
                  Seen.insert(G);
                } else if (const auto *CE =
                               llvm::dyn_cast<llvm::ConstantExpr>(C)) {
                  for (const llvm::Use &CU : CE->operands())
                    if (const auto *G =
                            llvm::dyn_cast<llvm::GlobalVariable>(CU.get()))
                      Seen.insert(G);
                }
              } else {
                Work.push_back(C);
              }
            }
    } else if (const auto *G = llvm::dyn_cast<llvm::GlobalVariable>(V)) {
      if (G->hasInitializer())
        Work.push_back(G->getInitializer());
    } else if (const auto *C = llvm::dyn_cast<llvm::Constant>(V)) {
      for (const llvm::Use &U : C->operands())
        Work.push_back(U.get());
    }
  }
}

inline void startupRoots(const llvm::Module &M, llvm::StringRef Boundary,
                         llvm::SmallVectorImpl<const llvm::Value *> &Roots) {
  for (const llvm::GlobalVariable &G : M.globals())
    if (G.getName() == "llvm.global_ctors" ||
        G.getName() == "llvm.global_dtors" || startupSection(G.getSection()))
      Roots.push_back(&G);
  for (const llvm::Function &F : M)
    if (!F.isDeclaration() &&
        (F.getName() == "DllMain" || F.getName() == "_DllMainCRTStartup" ||
         F.getName() == "DllMainCRTStartup" || F.hasFnAttribute(Boundary) ||
         startupSection(F.getSection())))
      Roots.push_back(&F);
}
} // namespace lyra
#endif
