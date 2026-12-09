// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "clang/Options/Options.h"
#include "llvm-c/Core.h"
#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Option/Arg.h"
#include "llvm/Option/ArgList.h"
#include "llvm/Support/Allocator.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/StringSaver.h"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <limits>
#include <string>
#include <utility>

namespace {
bool fail(char **error, const char *message) {
  *error = LLVMCreateMessage(message);
  return false;
}

bool tokenizeCLEnvironment(const char *value, llvm::StringSaver &saver,
                           llvm::SmallVectorImpl<const char *> &tokens,
                           char **error) {
  if (!value)
    return true;
  llvm::cl::TokenizeWindowsCommandLine(value, saver, tokens);
  for (const char *token : tokens) {
    // The tokenizer owns these copies; never modify the caller's environment.
    if (char *hash = std::strchr(const_cast<char *>(token), '#'))
      *hash = '=';
    // Clang injects CL/_CL_ after response expansion. LLVM has no quoting
    // escape for a literal leading @ in our normalized response transport.
    if (token[0] == '@')
      return fail(error, "unsupported CL/_CL_ environment argument beginning "
                         "with '@': response indirection cannot be preserved");
  }
  return true;
}
} // namespace

extern "C" bool lyra_prepare_clang_plan(
    const char *driver, const char *const *args, size_t count,
    const char *cl_env, const char *cl_tail_env, const char *private_diagnostics,
    char **response, char **original_diagnostics, char **error) {
  *response = nullptr;
  *original_diagnostics = nullptr;
  *error = nullptr;

  // LLVM's option/response parsers use unsigned argument indices.
  constexpr size_t MaxArgs = std::numeric_limits<unsigned>::max() - 2;
  if (count > MaxArgs)
    return fail(error, "too many Clang arguments");

  const auto &table = clang::getDriverOptTable();
  llvm::StringRef name = llvm::sys::path::filename(driver);
#ifdef _WIN32
  bool clangCL = name.equals_insensitive("clang-cl") ||
                 name.equals_insensitive("clang-cl.exe");
#else
  bool clangCL = name == "clang-cl" || name == "clang-cl.exe";
#endif
  llvm::StringRef modePrefix =
      table.getOptionPrefixedName(clang::options::OPT_driver_mode);
  enum { Default, Posix, Windows } quoting = Default;
  llvm::SmallVector<const char *, 64> argv;
  argv.reserve(count + 1);
  argv.push_back(driver);
  for (size_t i = 0; i != count; ++i) {
    argv.push_back(args[i]);
    llvm::StringRef arg(args[i]);
    // These are deliberately raw scans, including option values and tokens
    // after --, matching getDriverMode/expandResponseFiles in LLVM 23.1.6.
    if (arg == "--rsp-quoting=posix")
      quoting = Posix;
    else if (arg == "--rsp-quoting=windows")
      quoting = Windows;
    if (arg.consume_front(modePrefix))
      clangCL = arg == "cl";
  }

  llvm::BumpPtrAllocator allocator;
  llvm::StringSaver saver(allocator);
  auto tokenizer = quoting == Windows || (quoting == Default && clangCL)
                       ? llvm::cl::TokenizeWindowsCommandLine
                       : llvm::cl::TokenizeGNUCommandLine;
  bool markEOLs = clangCL;
  if (argv.size() > 1 && llvm::StringRef(argv[1]).starts_with("-cc1"))
    markEOLs = false;
  llvm::cl::ExpansionContext expansion(allocator, tokenizer);
  expansion.setMarkEOLs(markEOLs);
  if (llvm::Error err = expansion.expandResponseFiles(argv))
    return fail(error, llvm::toString(std::move(err)).c_str());

  // Match the driver's integrated-tool EOL cleanup after response expansion.
  if (markEOLs) {
    auto first = std::find_if(argv.begin() + 1, argv.end(),
                              [](const char *arg) { return arg != nullptr; });
    if (first != argv.end() && llvm::StringRef(*first).starts_with("-cc1"))
      argv.erase(std::remove(argv.begin(), argv.end(), nullptr), argv.end());
  }

  if (clangCL) {
    llvm::SmallVector<const char *, 8> environment;
    if (!tokenizeCLEnvironment(cl_env, saver, environment, error))
      return false;
    argv.insert(argv.begin() + 1, environment.begin(), environment.end());
    environment.clear();
    if (!tokenizeCLEnvironment(cl_tail_env, saver, environment, error))
      return false;
    argv.append(environment.begin(), environment.end());
  }
  if (argv.size() - 1 > MaxArgs)
    return fail(error, "too many expanded Clang arguments");

  unsigned missingIndex, missingCount;
  // Exactly the unfiltered parse used by CreateAndPopulateDiagOpts, not the
  // later mode-filtered driver parse. Like Clang, retain its partial parse on
  // missing values; the child driver owns argument diagnostics.
  auto parsed = table.ParseArgs(llvm::ArrayRef(argv).drop_front(), missingIndex,
                                missingCount);
  const char *original = nullptr;
  if (const auto *arg = parsed.getLastArg(
          clang::options::OPT_diagnostic_serialized_file,
          clang::options::OPT__serialize_diags)) {
    // An empty last value disables serialization; do not enable a consumer.
    if (arg->getValue()[0] != '\0') {
      original = arg->getValue();
      // Both pinned options are Separate: index + 1 is their value in the
      // parsed slice, plus one for argv[0]. Do not re-render or move any option.
      argv[arg->getIndex() + 2] = private_diagnostics;
    }
  }

  std::string text;
  for (const char *arg : llvm::ArrayRef(argv).drop_front()) {
    if (!arg) {
      text.push_back('\n');
      continue;
    }
    // LLVM's POSIX tokenizer unescapes backslashes even inside single quotes.
    // Double quotes with escaped backslashes/quotes preserve every token byte,
    // including empty strings and embedded newlines (which are not EOL marks).
    text.push_back('"');
    for (; *arg; ++arg) {
      if (*arg == '\\' || *arg == '"')
        text.push_back('\\');
      text.push_back(*arg);
    }
    text += "\" ";
  }
  // No synthetic EOF newline: /link consumes through an actual EOL sentinel.
  *response = LLVMCreateMessage(text.c_str());
  if (original)
    *original_diagnostics = LLVMCreateMessage(original);
  return true;
}
