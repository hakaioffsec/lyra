"""Rebuild the genuine pinned Clang driver without modifying its base SDK."""

import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import shlex
import tempfile
import time


DRIVER_SOURCES = ("driver.cpp", "cc1_main.cpp", "cc1as_main.cpp",
                  "cc1gen_reproducer_main.cpp")

# Keep the recipe here: build_llvm hashes this file as an SDK identity input.
CMAKE = r'''cmake_minimum_required(VERSION 3.24)
project(LyraPrivateClang LANGUAGES C CXX)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
find_package(LLVM ${PINNED_VERSION} EXACT REQUIRED CONFIG
  PATHS "${SDK}/lib/cmake/llvm" NO_DEFAULT_PATH)
find_package(Clang ${PINNED_VERSION} EXACT REQUIRED CONFIG
  PATHS "${SDK}/lib/cmake/clang" NO_DEFAULT_PATH)
if(NOT LLVM_PACKAGE_VERSION VERSION_EQUAL PINNED_VERSION)
  message(FATAL_ERROR "Clang imported a different LLVM version")
endif()
if(NOT "${LLVM_ENABLE_ASSERTIONS}" STREQUAL "${EXPECTED_ASSERTIONS}")
  message(FATAL_ERROR "LLVM assertion ABI differs from llvm-config")
endif()
if(NOT "${LLVM_ENABLE_RTTI}" STREQUAL "${EXPECTED_RTTI}")
  message(FATAL_ERROR "LLVM RTTI ABI differs from llvm-config")
endif()
# Package metadata may set this variable; assert our native CRT after importing it.
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
include_directories(SYSTEM ${LLVM_INCLUDE_DIRS} ${CLANG_INCLUDE_DIRS})
if(MSVC)
  if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    # Match the native bridge build: generated Clang options require conforming
    # macro expansion, not MSVC's legacy preprocessor.
    add_compile_options(/Zc:preprocessor)
  endif()
  if(LLVM_ENABLE_RTTI)
    add_compile_options(/GR)
  else()
    add_compile_options(/GR-)
  endif()
  if(LLVM_ENABLE_EH)
    add_compile_options(/EHsc)
  else()
    add_compile_options(/EHs-c-)
  endif()
else()
  if(LLVM_ENABLE_RTTI)
    add_compile_options(-frtti)
  else()
    add_compile_options(-fno-rtti)
  endif()
  if(LLVM_ENABLE_EH)
    add_compile_options(-fexceptions)
  else()
    add_compile_options(-fno-exceptions)
  endif()
endif()
if(LLVM_ENABLE_ASSERTIONS)
  if(MSVC)
    add_compile_options(/UNDEBUG)
  else()
    add_compile_options(-UNDEBUG)
  endif()
else()
  add_compile_definitions(NDEBUG)
endif()
get_target_property(driver_type clangDriver TYPE)
if(NOT driver_type STREQUAL "STATIC_LIBRARY")
  message(FATAL_ERROR "clangDriver must be an imported static library")
endif()
# Capture the stock location before changing only this target's locations.
get_target_property(configurations clangDriver IMPORTED_CONFIGURATIONS)
get_target_property(stock_driver clangDriver IMPORTED_LOCATION)
foreach(configuration IN LISTS configurations)
  string(TOUPPER "${configuration}" configuration)
  get_target_property(location clangDriver "IMPORTED_LOCATION_${configuration}")
  if(location)
    file(APPEND "${CMAKE_BINARY_DIR}/stock-driver-locations.txt" "${location}\n")
  endif()
  set_property(TARGET clangDriver PROPERTY "IMPORTED_LOCATION_${configuration}" "${PRIVATE_ARCHIVE}")
endforeach()
if(stock_driver)
  file(APPEND "${CMAKE_BINARY_DIR}/stock-driver-locations.txt" "${stock_driver}\n")
endif()
set_property(TARGET clangDriver PROPERTY IMPORTED_LOCATION "${PRIVATE_ARCHIVE}")
add_library(replacementDriver OBJECT "${PINNED_SOURCE}/clang/lib/Driver/Driver.cpp")
target_include_directories(replacementDriver PRIVATE "${PINNED_SOURCE}/clang/lib/Driver")
set(TOOL_NAME clang)
set(INITLLVM_ARGS ", /*InstallPipeSignalExitHandler=*/true, /*NeedsPOSIXUtilitySignalHandling=*/true")
configure_file("${SDK}/lib/cmake/llvm/llvm-driver-template.cpp.in"
  "${CMAKE_BINARY_DIR}/clang-driver.cpp" @ONLY)
set(driver_dir "${PINNED_SOURCE}/clang/tools/driver")
add_executable(private-clang "${driver_dir}/driver.cpp" "${driver_dir}/cc1_main.cpp"
  "${driver_dir}/cc1as_main.cpp" "${driver_dir}/cc1gen_reproducer_main.cpp"
  "${CMAKE_BINARY_DIR}/clang-driver.cpp")
target_link_libraries(private-clang PRIVATE clangBasic clangCodeGen clangDriver
  clangFrontend clangFrontendTool clangOptions clangSerialization)
# Follow the imported Clang graph, not a package-wide preference that a prior
# static-LLD preparation may have changed. Mixing static and shared LLVM can
# duplicate global registries in the compiler.
set(driver_pending clangBasic clangCodeGen clangDriver clangFrontend
  clangFrontendTool clangOptions clangSerialization)
set(driver_seen)
set(driver_uses_shared_llvm OFF)
while(driver_pending)
  list(POP_FRONT driver_pending driver_dependency)
  string(REGEX REPLACE "^\\$<LINK_ONLY:([^>]+)>$" "\\1"
    driver_dependency "${driver_dependency}")
  if(driver_dependency IN_LIST driver_seen OR NOT TARGET "${driver_dependency}")
    continue()
  endif()
  list(APPEND driver_seen "${driver_dependency}")
  if(driver_dependency STREQUAL "LLVM")
    get_target_property(driver_llvm_type LLVM TYPE)
    if(driver_llvm_type STREQUAL "SHARED_LIBRARY")
      set(driver_uses_shared_llvm ON)
      break()
    endif()
  endif()
  get_target_property(driver_dependencies "${driver_dependency}" INTERFACE_LINK_LIBRARIES)
  if(driver_dependencies)
    list(APPEND driver_pending ${driver_dependencies})
  endif()
endwhile()
if(driver_uses_shared_llvm)
  target_link_libraries(private-clang PRIVATE LLVM)
else()
  include("${LLVM_CMAKE_DIR}/LLVM-Config.cmake")
  llvm_map_components_to_libnames(driver_llvm_libraries ${LLVM_TARGETS_TO_BUILD}
    Analysis CodeGen Core IPO AggressiveInstCombine InstCombine Instrumentation
    MC MCParser ObjCARCOpts Option ScalarOpts Support TargetParser TransformUtils Vectorize)
  target_link_libraries(private-clang PRIVATE ${driver_llvm_libraries})
endif()
set_target_properties(private-clang PROPERTIES OUTPUT_NAME clang ENABLE_EXPORTS ON
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin" BUILD_RPATH "${SDK}/lib")
if(MSVC)
  target_link_options(private-clang PRIVATE "/MAP:${CMAKE_BINARY_DIR}/clang-link.map")
elseif(APPLE)
  target_link_options(private-clang PRIVATE "-Wl,-map,${CMAKE_BINARY_DIR}/clang-link.map")
else()
  target_link_options(private-clang PRIVATE "-Wl,-Map,${CMAKE_BINARY_DIR}/clang-link.map")
endif()
file(GENERATE OUTPUT "${CMAKE_BINARY_DIR}/clang-targets.txt" CONTENT
  "$<TARGET_OBJECTS:replacementDriver>\n$<TARGET_FILE:clangDriver>\n$<TARGET_FILE:private-clang>\n${CMAKE_C_COMPILER}\n${CMAKE_CXX_COMPILER}\n")
file(WRITE "${CMAKE_BINARY_DIR}/clang-abi.txt"
  "LLVM=${LLVM_PACKAGE_VERSION}\nASSERTIONS=${LLVM_ENABLE_ASSERTIONS}\nRTTI=${LLVM_ENABLE_RTTI}\nEH=${LLVM_ENABLE_EH}\nTARGETS=${LLVM_TARGETS_TO_BUILD}\nSHARED_LLVM=${driver_uses_shared_llvm}\nPACKAGE_LINK_LLVM_DYLIB=${LLVM_LINK_LLVM_DYLIB}\nFLAGS=${CMAKE_CXX_FLAGS}\n")
'''


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def apply_patch(source, patch, relative):
    """Apply one fixed, single-hunk patch, with no fuzz or already-patched bypass."""
    lines = patch.read_text(encoding="utf-8").splitlines(keepends=True)
    if (len(lines) < 4 or lines[0].rstrip("\r\n") != "--- a/" + relative
            or lines[1].rstrip("\r\n") != "+++ b/" + relative
            or not re.fullmatch(r"@@ -\d+,(\d+) \+\d+,(\d+) @@\r?\n", lines[2])
            or any(not line.startswith((" ", "+", "-")) for line in lines[3:])):
        raise RuntimeError(f"Expected fixed single-hunk patch: {patch}")
    counts = re.fullmatch(r"@@ -\d+,(\d+) \+\d+,(\d+) @@\r?\n", lines[2])
    before_lines = [line[1:] for line in lines[3:] if line.startswith((" ", "-"))]
    after_lines = [line[1:] for line in lines[3:] if line.startswith((" ", "+"))]
    if (len(before_lines), len(after_lines)) != tuple(map(int, counts.groups())):
        raise RuntimeError(f"Incorrect fixed patch hunk counts: {patch}")
    before, after = "".join(before_lines), "".join(after_lines)
    target = source / relative
    with target.open("r", encoding="utf-8", newline="") as stream:
        original = stream.read()
    if not before or original.count(before) != 1:
        raise RuntimeError(f"Pinned {target.name} patch context did not match exactly once")
    with target.open("w", encoding="utf-8", newline="") as stream:
        stream.write(original.replace(before, after, 1))


def private_directory(prefix, relative):
    """Reject links in writable containers, before any publication takes place."""
    current = prefix
    for part in (None, *Path(relative).parts):
        if part is not None:
            current /= part
        if current.is_symlink() or (hasattr(current, "is_junction") and current.is_junction()):
            raise RuntimeError(f"SDK container must be a real directory: {current}")
        if current.exists() and not current.is_dir():
            raise RuntimeError(f"SDK container is not a directory: {current}")
    return current


def aliases(prefix):
    suffix = ".exe" if os.name == "nt" else ""
    names = {name + suffix for name in ("clang", "clang++", "clang-cl", "clang-cpp")}
    directory = prefix / "bin"
    reference = directory / ("clang" + suffix)
    if directory.is_dir() and reference.is_file():
        pattern = r"(?:[\w.+-]+-)?clang(?:\+\+|-cl|-cpp)?(?:-\d+(?:\.\d+)*)?(?:\.exe)?"
        reference_hash = None
        reference_size = reference.stat().st_size
        for entry in directory.iterdir():
            if entry.name in names or not entry.is_file():
                continue
            if not (re.fullmatch(pattern, entry.name) or entry.name == "clang-dxc" + suffix):
                continue
            # A similarly named wrapper or another compiler is not an alias.
            if not entry.samefile(reference):
                if entry.stat().st_size != reference_size:
                    continue
                if reference_hash is None:
                    reference_hash = digest(reference)
                if digest(entry) != reference_hash:
                    continue
            names.add(entry.name)
    return sorted(names)


def replace_path(source, destination, *, attempts=12, initial_delay=0.05,
                 max_delay=0.5, is_windows=None, sleep=time.sleep):
    """Replace destination with source, retrying transient Windows lock errors."""
    source = Path(source)
    destination = Path(destination)
    windows = (os.name == "nt") if is_windows is None else bool(is_windows)
    total = max(1, int(attempts))
    for attempt in range(total):
        try:
            source.replace(destination)
            return
        except OSError as error:
            winerror = getattr(error, "winerror", None)
            transient = (
                isinstance(error, PermissionError)
                or winerror in (5, 32)
                or error.errno in (errno.EACCES, errno.EPERM)
            )
            if not windows or not transient or attempt + 1 >= total:
                raise
            sleep(min(max_delay, initial_delay * (2 ** attempt)))


def _copy_replace(source, destination):
    descriptor, name = tempfile.mkstemp(prefix=".lyra-clang-", dir=destination.parent)
    os.close(descriptor)
    temporary = Path(name)
    try:
        shutil.copyfile(source, temporary)
        shutil.copymode(source, temporary)
        replace_path(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def _link_replace(source, destination):
    descriptor, name = tempfile.mkstemp(prefix=".lyra-clang-", dir=destination.parent)
    os.close(descriptor)
    temporary = Path(name)
    temporary.unlink()
    try:
        try:
            os.link(source, temporary)
        except OSError as error:
            if error.errno not in (errno.EPERM, errno.EACCES, errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
                raise
            # Some SDK filesystems cannot hard-link. Preserve private ownership
            # with a real copy there, rather than a link into the build or stock.
            shutil.copyfile(source, temporary)
            shutil.copymode(source, temporary)
        replace_path(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def publish(prefix, compiler, archive):
    """Publish private copies; never follow destination links into the stock SDK."""
    expected = "clangDriver.lib" if os.name == "nt" else "libclangDriver.a"
    if archive.name != expected:
        raise RuntimeError(f"Unexpected private Clang archive name: {archive.name}")
    for directory in ("bin", "lib"):
        private_directory(prefix, directory)
    destinations = [(compiler, prefix / "bin" / name) for name in aliases(prefix)]
    destinations.append((archive, prefix / "lib" / archive.name))
    for source, destination in destinations:
        if not source.is_file():
            raise RuntimeError(f"Missing rebuilt Clang output: {source}")
        if destination.is_dir() and not destination.is_symlink():
            raise RuntimeError(f"Refusing directory at Clang output: {destination}")
    for directory in (prefix / "bin", prefix / "lib"):
        directory.mkdir(parents=True, exist_ok=True)
    primary = prefix / "bin" / ("clang.exe" if os.name == "nt" else "clang")
    _copy_replace(compiler, primary)
    compiler_hash = digest(primary)
    outputs = {}
    for source, destination in destinations:
        if source == compiler:
            if destination != primary:
                _link_replace(primary, destination)
            checksum = compiler_hash
        else:
            _copy_replace(source, destination)
            checksum = digest(destination)
        outputs[destination.relative_to(prefix).as_posix()] = checksum
    return outputs


def base_inputs(base):
    """Include real Clang link inputs and package/resource/config metadata."""
    archive = base / "lib" / ("clangDriver.lib" if os.name == "nt" else "libclangDriver.a")
    required = [archive, base / "lib/cmake/clang/ClangConfig.cmake",
                base / "lib/cmake/llvm/llvm-driver-template.cpp.in",
                base / "include/clang/Config/config.h"]
    for path in required:
        if not path.is_file():
            raise RuntimeError(f"Base SDK lacks a genuine Clang build input: {path}")
    files = list(required)
    files += [path for path in (base / "lib").iterdir() if path.is_file()
              and (path.name.endswith((".a", ".lib", ".dylib", ".so")) or ".so." in path.name)]
    for relative in ("lib/cmake/clang", "lib/clang", "etc/clang"):
        files += [path for path in (base / relative).rglob("*") if path.is_file()]
    # Windows DLLs and all existing driver aliases are compiler inputs too.
    driver_aliases = set(aliases(base))
    files += [path for path in (base / "bin").iterdir() if path.is_file()
              and (path.suffix.lower() in (".dll", ".cfg") or path.name in driver_aliases)]
    return files


def materialize_cmake(prefix):
    private_directory(prefix, "lib")
    directory = prefix / "lib/cmake"
    temporary = Path(tempfile.mkdtemp(prefix=".lyra-clang-cmake-", dir=prefix / "lib"))
    try:
        shutil.copytree(directory, temporary, dirs_exist_ok=True, symlinks=False)
        if directory.is_symlink():
            directory.unlink()
        else:
            shutil.rmtree(directory)
        replace_path(temporary, directory)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def dependencies(prefix, logs, capture):
    suffix = ".exe" if os.name == "nt" else ""
    executable = prefix / "bin" / ("clang" + suffix)
    command = (["otool", "-L", executable] if platform.system() == "Darwin" else
               [prefix / "bin" / ("llvm-readobj" + suffix),
                "--coff-imports" if os.name == "nt" else "--needed-libs", executable])
    text = capture(command)
    (logs / "clang-dependencies.log").write_text(
        "$ " + subprocess.list2cmdline(list(map(str, command))) + "\n" + text + "\n", encoding="utf-8")
    if re.search(r"(?:libclang-cpp[^\s/]*\.(?:so|dylib)|(?:lib)?clang-cpp[^\s/]*\.dll)",
                 text, re.IGNORECASE):
        raise RuntimeError("Private Clang depends on a stock shared Clang driver")
    if os.name == "nt" and re.search(
            r"(?:msvcrt|msvcp|vcruntime|ucrtbase)\w*\.dll|api-ms-win-crt-", text, re.IGNORECASE):
        raise RuntimeError("Private Clang depends on a shared MSVC CRT")


def prepare(base, prefix, work, source, logs, metadata, jobs):
    """Use the installed imported graph, replacing exactly its Driver object."""
    # Import lazily so the filesystem helpers remain usable independently.
    import build_llvm as builder

    materialize_cmake(prefix)
    build = work / "clang-build"
    recipe = work / "clang-recipe"
    for path in (build, recipe):
        private_directory(work, path.relative_to(work))
        path.mkdir(exist_ok=True)
    (recipe / "CMakeLists.txt").write_text(CMAKE, encoding="utf-8")
    # CMake appends imported locations; start a fresh provenance record on retry.
    (build / "stock-driver-locations.txt").unlink(missing_ok=True)
    archive_name = "clangDriver.lib" if os.name == "nt" else "libclangDriver.a"
    stock_archive = base / "lib" / archive_name
    private_archive = build / archive_name
    flags = builder.replacement_flags(metadata, os.name == "nt")
    mode = {"release": "Release", "relwithdebinfo": "RelWithDebInfo",
            "minsizerel": "MinSizeRel"}[metadata["build_mode"].lower()]
    options = [f"-DSDK={prefix.as_posix()}", f"-DPINNED_SOURCE={source.as_posix()}",
               f"-DPINNED_VERSION={builder.VERSION}", f"-DPRIVATE_ARCHIVE={private_archive.as_posix()}",
               f"-DEXPECTED_ASSERTIONS={metadata['assertions']}",
               "-DEXPECTED_RTTI=" + ("ON" if metadata["rtti"] == "YES" else "OFF"),
               "-DCMAKE_BUILD_TYPE=" + mode,
               "-DCMAKE_CXX_FLAGS=" + (subprocess.list2cmdline(flags) if os.name == "nt"
                                       else shlex.join(flags)),
               "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded"]
    if os.name == "nt" and metadata.get("windows_dependency_repair"):
        installs = work / "windows-dependencies"
        options += [
            f"-DZLIB_INCLUDE_DIR={(installs / 'zlib-install/include').as_posix()}",
            f"-DZLIB_LIBRARY={(prefix / 'lib/zs.lib').as_posix()}",
            f"-DZLIB_LIBRARY_RELEASE={(prefix / 'lib/zs.lib').as_posix()}",
            f"-Dzstd_INCLUDE_DIR={(installs / 'zstd-install/include').as_posix()}",
            f"-Dzstd_LIBRARY={(prefix / 'lib/zstd_static.lib').as_posix()}",
            f"-Dzstd_STATIC_LIBRARY={(prefix / 'lib/zstd_static.lib').as_posix()}",
            f"-DLIBXML2_INCLUDE_DIR={(installs / 'libxml2-install/include/libxml2').as_posix()}",
            f"-DLIBXML2_LIBRARIES={(prefix / 'lib/libxml2s.lib').as_posix()}"]
    commands = []

    def execute(command, log):
        commands.append(list(map(str, command)))
        builder.run(command, logs / log)

    execute(["cmake", "-S", recipe, "-B", build, "-G", "Ninja", *options], "clang-configure.log")
    locations = (build / "stock-driver-locations.txt").read_text(encoding="utf-8").splitlines()
    if not locations or any(digest(Path(path)) != digest(stock_archive) for path in set(locations)):
        raise RuntimeError("Imported clangDriver does not match the base SDK archive")
    records = (build / "clang-targets.txt").read_text(encoding="utf-8").splitlines()
    if len(records) != 5 or ";" in records[0] or Path(records[1]).resolve() != private_archive.resolve():
        raise RuntimeError("Unexpected genuine Clang build target provenance")
    obj, _, executable, cc, cxx = map(Path, records)
    execute(["cmake", "--build", build, "--target", "replacementDriver", "--parallel", jobs],
            "clang-object.log")
    ar = builder.sdk_tool(base, "llvm-ar")
    members = builder.capture([ar, "t", stock_archive]).splitlines()
    matches = [(index, name) for index, name in enumerate(members)
               if re.fullmatch(r"Driver(?:\.cpp)?\.(?:o|obj)", Path(name.replace("\\", "/")).name)]
    if len(matches) != 1:
        raise RuntimeError("Expected exactly one Driver object in the stock clangDriver archive")
    index, member = matches[0]
    replacement = build / Path(member.replace("\\", "/")).name
    _copy_replace(obj, replacement)
    if os.name == "nt":
        from windows_llvm_sdk import is_release_static_crt
        for path in (stock_archive, replacement):
            text = builder.capture([builder.sdk_tool(base, "llvm-readobj"), "--coff-directives", path])
            (logs / (path.name + "-crt.log")).write_text(text + "\n", encoding="utf-8")
            if not is_release_static_crt(text):
                raise RuntimeError(f"Clang input must use release static MSVC CRT: {path}")
    _copy_replace(stock_archive, private_archive)
    private_archive.chmod(private_archive.stat().st_mode | 0o200)
    execute([ar, "rcsD", private_archive, replacement], "clang-archive.log")
    after = builder.capture([ar, "t", private_archive]).splitlines()
    if (len(after) != len(members) or after[:index] != members[:index]
            or after[index + 1:] != members[index + 1:]
            or Path(after[index].replace("\\", "/")).name != replacement.name):
        raise RuntimeError("Clang archive replacement changed members other than Driver")
    execute(["cmake", "--build", build, "--target", "private-clang", "--parallel", jobs,
             "--", "-d", "keeprsp"], "clang-build.log")
    command = builder.capture(["ninja", "-C", build, "-t", "commands", "-s",
                               executable.relative_to(build).as_posix()])
    tokens = builder.link_command_arguments(command)
    for token in tuple(tokens):
        if token.startswith("@"):
            response = Path(token[1:])
            tokens.extend(builder.arguments((response if response.is_absolute() else build / response)
                                           .read_text(encoding="utf-8-sig")))
    selected = {(Path(token) if Path(token).is_absolute() else build / token).resolve()
                for token in tokens if Path(token).name == archive_name}
    if selected != {private_archive.resolve()}:
        raise RuntimeError("Clang link did not select exactly the private clangDriver archive")
    link_map = (build / "clang-link.map").read_text(encoding="utf-8", errors="replace")
    if not any(private_archive.stem in line and re.search(r"\bDriver(?:\.cpp)?\.(?:o|obj)", line)
               for line in link_map.splitlines()):
        raise RuntimeError("Native Clang link map lacks the private Driver archive member")
    (logs / "clang-link-command.log").write_text(command + "\n", encoding="utf-8")
    for name in ("clang-link.map", "clang-targets.txt", "clang-abi.txt", "CMakeCache.txt",
                 "compile_commands.json", "clang-driver.cpp"):
        shutil.copyfile(build / name, logs / ("clang-" + name if not name.startswith("clang-") else name))
    shutil.copyfile(recipe / "CMakeLists.txt", logs / "clang-CMakeLists.txt")
    outputs = publish(prefix, executable, private_archive)
    dependencies(prefix, logs, builder.capture)
    outputs.update({path.relative_to(prefix).as_posix(): digest(path)
                    for path in (prefix / "lib/cmake").rglob("*") if path.is_file()})
    inputs = [stock_archive, replacement, obj, cc, cxx, recipe / "CMakeLists.txt",
              build / "clang-driver.cpp", prefix / "lib/cmake/llvm/llvm-driver-template.cpp.in"]
    inputs += [path for tree in ("clang/lib/Driver", "clang/tools/driver")
               for path in (source / tree).rglob("*") if path.is_file()]
    provenance = {"commands": commands, "link_command": command,
                  "inputs": {str(path): digest(path) for path in inputs},
                  "base_archive_member": member, "archive_member": after[index],
                  "archive_sha256": digest(private_archive), "compiler_sha256": digest(executable),
                  "boundary": "Private Clang driver; imported backend libraries retain their SDK ABI"}
    (logs / "clang-provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    outputs["logs/clang-provenance.json"] = digest(logs / "clang-provenance.json")
    return {"outputs": outputs, "clang": provenance}


def validate_cached(prefix, state):
    """Require every driver alias/archive to be a hashed, privately owned output."""
    for relative in ("bin", "lib"):
        private_directory(prefix, relative)
    names = ["bin/" + name for name in aliases(prefix)]
    names.append("lib/" + ("clangDriver.lib" if os.name == "nt" else "libclangDriver.a"))
    for name in names:
        path = prefix / name
        if (path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(prefix.resolve())
                or state.get("outputs", {}).get(name) != digest(path)):
            raise RuntimeError(f"Cached Clang output is not private and hash verified: {name}")
