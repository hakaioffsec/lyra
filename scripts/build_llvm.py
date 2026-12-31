#!/usr/bin/env python3
"""Prepare a private LLVM 23 SDK.

With --base-prefix, rebuild CodeGenPrepare and statically relink upstream llc,
and rebuild the genuine Clang driver with the compilation-database safety fix.
Clang retains its imported backend linkage; opt/shared LLVM remain stock.
Lyra's backend consumers still link the patched CodeGen archive statically.
Without --base-prefix, build the complete SDK from the pinned source archive.
With --with-lld, also build and qualify LLD against that patched static archive.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import urllib.request

import clang_sdk
import clang_driver_regress

VERSION = "23.1.6"
ARCHIVE = f"llvm-project-{VERSION}.src.tar.xz"
URL = f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{VERSION}/{ARCHIVE}"
SHA256 = "d3b86ab29cfb4445a6652e5c2642ccc75e04e38084dde3701d323320f35a31da"
SIZE = 179172364
ROOT = Path(__file__).resolve().parent.parent
PATCH = ROOT / "patches/llvm23-static-alloca-unmerge.patch"
CLANG_PATCH = ROOT / "patches/clang23-dry-run-database.patch"
MARKER = ".lyra-llvm-sdk.json"
OPTIONS = [
    "-DCMAKE_BUILD_TYPE=Release",
    "-DLLVM_ENABLE_PROJECTS=clang",
    "-DLLVM_TARGETS_TO_BUILD=X86;ARM;AArch64;RISCV;BPF;NVPTX;WebAssembly",
    "-DLLVM_ENABLE_ASSERTIONS=OFF",
    "-DLLVM_INCLUDE_TESTS=OFF",
    "-DLLVM_INCLUDE_BENCHMARKS=OFF",
    "-DLLVM_INCLUDE_EXAMPLES=OFF",
    "-DLLVM_ENABLE_BINDINGS=OFF",
    "-DLLVM_ENABLE_LIBXML2=OFF",
    "-DLLVM_ENABLE_ZSTD=OFF",
    "-DLLVM_ENABLE_ZLIB=OFF",
    "-DLLVM_ENABLE_TERMINFO=OFF",
    "-DLLVM_ENABLE_LIBEDIT=OFF",
    "-DLLVM_ENABLE_CURL=OFF",
    "-DLLVM_BUILD_LLVM_DYLIB=OFF",
    "-DLLVM_LINK_LLVM_DYLIB=OFF",
    "-DBUILD_SHARED_LIBS=OFF",
    "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded",
    "-DLLVM_USE_CRT_RELEASE=MT",
]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _provider_digest(path):
    # Homebrew writes install-time epoch/CLI metadata into INSTALL_RECEIPT.json
    # and sbom.spdx.json even when pouring the exact same pinned bottle; hash
    # all stable content fields so private-SDK caches hit across clean runners.
    if path.name == "INSTALL_RECEIPT.json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return digest(path)
        if isinstance(data, dict):
            normalized = {k: v for k, v in data.items() if k not in ("time", "homebrew_version")}
            encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
            return hashlib.sha256(encoded).hexdigest()
    elif path.name == "sbom.spdx.json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return digest(path)
        if isinstance(data, dict):
            normalized = dict(data)
            info = normalized.get("creationInfo")
            if isinstance(info, dict):
                stripped = {k: v for k, v in info.items() if k not in ("created", "creators")}
                if stripped:
                    normalized["creationInfo"] = stripped
                else:
                    normalized.pop("creationInfo", None)
            encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
            return hashlib.sha256(encoded).hexdigest()
    return digest(path)


replace_path = clang_sdk.replace_path


def save(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    replace_path(temporary, path)


def claim(path, identity):
    if path.is_symlink():
        raise RuntimeError(f"Refusing symlink directory: {path}")
    marker = path / MARKER
    if marker.exists():
        state = json.loads(marker.read_text(encoding="utf-8"))
        if state.get("identity") != identity:
            raise RuntimeError(f"SDK identity mismatch: {path}; choose a new directory")
        return state
    if path.exists() and any(path.iterdir()):
        raise RuntimeError(f"Refusing unowned nonempty directory: {path}")
    path.mkdir(parents=True, exist_ok=True)
    state = {"identity": identity, "complete": False}
    save(marker, state)
    return state


def run(command, log, timeout=None):
    print("Running: " + " ".join(map(str, command)), flush=True)
    with log.open("a", encoding="utf-8") as stream:
        stream.write("\n$ " + " ".join(map(str, command)) + "\n")
        stream.flush()
        try:
            subprocess.run(list(map(str, command)), stdout=stream,
                           stderr=subprocess.STDOUT, check=True, timeout=timeout)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise RuntimeError(f"Command failed: {error}; see {log}") from error


def regress(prefix, logs):
    suffix = ".exe" if os.name == "nt" else ""
    tool = lambda name: prefix / "bin" / (name + suffix)
    required = ["llc", "opt", "clang", "clang++", "llvm-config", "llvm-ar",
                "llvm-as", "llvm-dis", "llvm-nm", "llvm-strip", "llvm-objdump"]
    for name in required:
        if not tool(name).is_file():
            raise RuntimeError(f"Installed SDK lacks {name}")
    version = subprocess.check_output([tool("llvm-config"), "--version"],
                                      text=True, timeout=30).strip()
    if version != VERSION:
        raise RuntimeError(f"Unexpected installed LLVM version: {version}")
    for name in ("static_alloca", "nonstatic_control"):
        source = ROOT / f"tests/llvm23_{name}.ir"
        run([tool("opt"), "-passes=verify", "-disable-output", source],
            logs / "regression.log", 30)
        run([tool("llc"), "-O2", "-mtriple=x86_64-unknown-linux-gnu",
             "-verify-machineinstrs", source, "-o", logs / f"{name}.s"],
            logs / "regression.log", 30)
    prepared = logs / "nonstatic-control.mir"
    run([tool("llc"), "-O2", "-mtriple=x86_64-unknown-linux-gnu",
         "-stop-after=codegenprepare", ROOT / "tests/llvm23_nonstatic_control.ir",
         "-o", prepared], logs / "regression.log", 30)
    text = prepared.read_text(encoding="utf-8")
    if not re.search(r"getelementptr(?: inbounds)? i8, ptr %p8, i64 16", text):
        raise RuntimeError(f"Nonstatic address unmerge was not preserved; see {prepared}")


def capture(command):
    return subprocess.check_output(list(map(str, command)), text=True, timeout=120).strip()


def arguments(text):
    if os.name != "nt":
        return shlex.split(text)
    # llvm-config uses Windows command-line quoting, not POSIX shell quoting.
    import ctypes
    from ctypes import wintypes
    split = ctypes.windll.shell32.CommandLineToArgvW
    split.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    split.restype = ctypes.POINTER(wintypes.LPWSTR)
    count = ctypes.c_int()
    argv = split("args " + text, ctypes.byref(count))
    if not argv:
        raise RuntimeError("Cannot parse Windows compiler flags")
    try:
        return list(argv[1:count.value])
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.cast(argv, ctypes.c_void_p))


def sdk_tool(prefix, name):
    return prefix / "bin" / (name + (".exe" if os.name == "nt" else ""))


def config(prefix, *options):
    return capture([sdk_tool(prefix, "llvm-config"), *options])


def sdk_configuration(prefix):
    return {
        "cxxflags": config(prefix, "--cxxflags"), "ldflags": config(prefix, "--ldflags"),
        "system_libs": config(prefix, "--link-static", "--system-libs"),
        "build_mode": config(prefix, "--build-mode"),
        "assertions": config(prefix, "--assertion-mode"),
        "rtti": config(prefix, "--has-rtti"), "host_target": config(prefix, "--host-target"),
    }


def replacement_flags(metadata, windows):
    mode, assertions = metadata["build_mode"], metadata["assertions"]
    # CMake build types are case-insensitive; official Linux bundles report RELEASE.
    mode = mode.lower()
    if mode not in ("release", "relwithdebinfo", "minsizerel") or assertions not in ("ON", "OFF"):
        raise RuntimeError(
            f"Unsupported base SDK configuration: build mode {mode!r}, assertions {assertions!r}; "
            "targeted preparation requires Release, RelWithDebInfo, or MinSizeRel with "
            "assertion mode ON/OFF. Select a matching optimized SDK or omit --base-prefix "
            "to build from source.")
    # llvm-config carries the SDK's language, standard-library ABI, RTTI and EH
    # flags. Installed generated headers remain authoritative for ABI checks.
    flags = arguments(metadata["cxxflags"])
    if windows:
        flags += ["/std:c++17", "/O1" if mode == "minsizerel" else "/O2",
                  "/UNDEBUG" if assertions == "ON" else "/DNDEBUG",
                  "/MT", "/DLLVM_BUILD_STATIC"]
        if mode == "relwithdebinfo":
            flags += ["/Zi"]
    else:
        flags += ["-Os" if mode == "minsizerel" else "-O2",
                  "-UNDEBUG" if assertions == "ON" else "-DNDEBUG",
                  "-fPIC", "-fvisibility-inlines-hidden", "-DLLVM_BUILD_STATIC"]
        if mode == "relwithdebinfo":
            flags += ["-g"]
    return flags


def write_msvc_response(path, command):
    # cl applies /link only to the remainder of its response-file line.
    path.write_text(subprocess.list2cmdline(list(map(str, command))) + "\n", encoding="utf-8")


def base_sdk(base):
    if config(base, "--version") != VERSION:
        raise RuntimeError(f"Base SDK must be exactly LLVM {VERSION}")
    tools = ("llvm-ar", "llvm-config", "llc", "opt", "clang", "clang++",
             "llvm-as", "llvm-dis", "llvm-nm", "llvm-strip", "llvm-objdump", "llvm-readobj")
    for name in tools:
        if not sdk_tool(base, name).is_file():
            raise RuntimeError(f"Incomplete base SDK: missing {name}")
    if Path(config(base, "--prefix")).resolve() != base:
        raise RuntimeError("Base llvm-config does not resolve its own SDK")
    libdir = Path(config(base, "--libdir"))
    includedir = Path(config(base, "--includedir"))
    if libdir.resolve() != base / "lib" or includedir.resolve() != base / "include":
        raise RuntimeError("Base SDK requires conventional private include/lib directories")
    libraries = [libdir / name for name in arguments(config(
        base, "--link-static", "--libnames", "all"))]
    if not libraries or any(not path.is_file() for path in libraries):
        raise RuntimeError("Base SDK is missing static LLVM libraries")
    codegen = [path for path in libraries if path.name in ("libLLVMCodeGen.a", "LLVMCodeGen.lib")]
    if len(codegen) != 1:
        raise RuntimeError("Expected exactly one static LLVMCodeGen archive")
    headers = sorted(path for path in includedir.rglob("*") if path.is_file())
    if not headers or not (includedir / "llvm/Config/llvm-config.h").is_file():
        raise RuntimeError("Base SDK lacks installed LLVM configuration headers")
    cmake_files = [path for path in (libdir / "cmake/llvm").rglob("*") if path.is_file()]
    # Hash all static link inputs and installed headers, not just version text.
    files = sorted(set(libraries + headers + cmake_files + clang_sdk.base_inputs(base)
                       + [sdk_tool(base, name) for name in tools]))
    provider = [path for path in base.iterdir() if path.is_file()]
    if (base / ".brew").is_dir():
        provider += [path for path in (base / ".brew").rglob("*") if path.is_file()]
    hashes = {str(path.relative_to(base)): digest(path) for path in files}
    hashes.update({str(path.relative_to(base)): _provider_digest(path) for path in sorted(provider)})
    return {"prefix": str(base), "files": hashes, **sdk_configuration(base)}, libraries, codegen[0]


def clone_sdk(base, prefix):
    # Preflight writable containers on every platform, including Windows junctions.
    for relative in ("bin", "lib", "share"):
        clang_sdk.private_directory(prefix, relative)
    if os.name == "nt" and prefix.exists():
        for directory, children, _ in os.walk(prefix, followlinks=False):
            for child in children:
                clang_sdk.private_directory(prefix, (Path(directory) / child).relative_to(prefix))
    if os.name != "nt":
        # Keep writable containers private. Link unchanged SDK contents instead
        # of duplicating root-owned packages or following cyclic build symlinks.
        for source in base.iterdir():
            if source.name in (MARKER, "logs"):
                continue
            destination = prefix / source.name
            if source.name in ("bin", "lib", "share") and source.is_dir():
                if destination.is_symlink():
                    raise RuntimeError(f"SDK container must be a real directory: {destination}")
                destination.mkdir(exist_ok=True)
                entries = source.iterdir()
            else:
                entries = (source,)
            for entry in entries:
                if entry == base / "share/lyra-llvm-source-licenses":
                    continue  # Regenerated from this build's verified source and patch.
                target = destination / entry.name if entry != source else destination
                if target.is_symlink() or target.is_file():
                    target.unlink()
                elif target.exists():
                    raise RuntimeError(f"Use a fresh SDK prefix; directory already exists: {target}")
                if entry == base / "bin/llvm-config":
                    shutil.copy2(entry, target)
                else:
                    target.symlink_to(entry.resolve(), target_is_directory=entry.is_dir())
        return

    def copy_file(source, destination):
        destination = Path(destination)
        if destination.exists() or destination.is_symlink():
            destination.unlink()
        # A private copy avoids changing read-only attributes on the stock SDK.
        shutil.copyfile(source, destination)
        return str(destination)

    for source in base.iterdir():
        if source.name in (MARKER, "logs"):
            continue
        destination = prefix / source.name
        if source.is_dir():
            shutil.copytree(source, destination, copy_function=copy_file, dirs_exist_ok=True)
        else:
            copy_file(source, destination)


def targeted(base, prefix, work, source, logs, metadata, libraries, codegen):
    clone_sdk(base, prefix)
    preparation = {}
    if os.name == "nt" and metadata["windows_dependency_repair"]:
        from windows_llvm_sdk import prepare
        preparation = prepare(base, prefix, work, source, metadata, run, capture)
    if (Path(config(prefix, "--prefix")).resolve() != prefix.resolve()
            or Path(config(prefix, "--libdir")).resolve() != (prefix / "lib").resolve()
            or Path(config(prefix, "--includedir")).resolve() != (prefix / "include").resolve()):
        raise RuntimeError("Copied llvm-config does not relocate to the private SDK")
    expected = [prefix / path.relative_to(base) for path in libraries]
    actual = arguments(config(prefix, "--link-static", "--libnames", "all"))
    if actual != [path.name for path in expected]:
        raise RuntimeError("Private llvm-config resolves different static libraries")
    private_configuration = sdk_configuration(prefix)
    for key in ("build_mode", "assertions", "rtti", "host_target"):
        if private_configuration[key] != metadata[key]:
            raise RuntimeError(f"Private SDK changed base {key}: "
                               f"{metadata[key]!r} -> {private_configuration[key]!r}")
    if (os.name == "nt" and not metadata["windows_dependency_repair"]
            and private_configuration["system_libs"] != metadata["system_libs"]):
        raise RuntimeError("Copied Windows SDK changed its disabled-dependency configuration")
    ar = sdk_tool(base, "llvm-ar")
    members = capture([ar, "t", codegen]).splitlines()
    matches = [(index, name) for index, name in enumerate(members) if re.fullmatch(
        r"CodeGenPrepare(?:\.cpp)?\.(?:o|obj)", Path(name.replace("\\", "/")).name)]
    if len(matches) != 1:
        raise RuntimeError("Expected exactly one CodeGenPrepare object in the base archive")
    member_index, source_member = matches[0]
    member = Path(source_member.replace("\\", "/")).name
    compiler = arguments(os.environ.get("CXX", "cl" if os.name == "nt" else "c++"))
    if not compiler or shutil.which(compiler[0]) is None:
        raise RuntimeError("Missing native C++ compiler; Windows requires a VS developer shell")
    flags = replacement_flags(private_configuration, os.name == "nt")
    if os.name == "nt":
        from windows_llvm_sdk import is_release_static_crt
        stock_object = work / ("stock-" + member)
        with stock_object.open("wb") as stream:
            subprocess.run([ar, "p", codegen, source_member], stdout=stream, check=True)
        directives = capture([sdk_tool(base, "llvm-readobj"), "--coff-directives", stock_object])
        if not is_release_static_crt(directives):
            raise RuntimeError("Windows base SDK must use release static MSVC CRT (/MT)")
    objects = []
    commands = []
    for relative, name in (("lib/CodeGen/CodeGenPrepare.cpp", member),
                           ("tools/llc/llc.cpp", "llc" + Path(member).suffix),
                           ("tools/llc/NewPMDriver.cpp", "NewPMDriver" + Path(member).suffix)):
        output = work / name
        command = [*compiler, *flags]
        if os.name == "nt":
            command += ["/c", str(source / "llvm" / relative), f"/Fo{output}"]
        else:
            command += ["-c", source / "llvm" / relative, "-o", output]
        run(command, logs / "compile.log")
        commands.append(list(map(str, command)))
        objects.append(output)
    private_archive = work / codegen.name
    # copy2 would overwrite a preexisting hard link: always unlink first.
    private_archive.unlink(missing_ok=True)
    shutil.copy2(codegen, private_archive)
    private_archive.chmod(private_archive.stat().st_mode | 0o200)
    run([ar, "rs", private_archive, objects[0]], logs / "archive.log")
    replaced = capture([ar, "t", private_archive]).splitlines()
    if (len(replaced) != len(members)
            or replaced[:member_index] != members[:member_index]
            or replaced[member_index + 1:] != members[member_index + 1:]
            or Path(replaced[member_index].replace("\\", "/")).name != member):
        raise RuntimeError("Archive replacement changed members other than CodeGenPrepare")
    destination = prefix / codegen.relative_to(base)
    replace_path(private_archive, destination)
    system = arguments(private_configuration["system_libs"])
    link = [*compiler, *objects[1:]]
    ldflags = arguments(private_configuration["ldflags"])
    if os.name == "nt":
        link += ["/MT", f"/Fe{work / 'llc.exe'}", "/link", *ldflags, *expected, *system]
    else:
        link += [*ldflags]
        # System dependencies can live outside the SDK (for example Homebrew).
        # Derive search paths from llvm-config's absolute system library inputs.
        for directory in sorted({str(Path(flag).parent) for flag in system
                                 if Path(flag).is_absolute()}):
            link += [f"-L{directory}", f"-Wl,-rpath,{directory}"]
        if platform.system() == "Linux":
            link += ["-Wl,--export-dynamic", "-Wl,--start-group", *expected,
                     "-Wl,--end-group", *system]
        else:
            link += ["-Wl,-export_dynamic", *expected, *system]
        link += ["-o", work / "llc"]
    if os.name == "nt":
        response = work / "link.rsp"
        write_msvc_response(response, link[len(compiler):])
        run([*compiler, f"@{response}"], logs / "link.log")
    else:
        run(link, logs / "link.log")
    built_llc = work / ("llc.exe" if os.name == "nt" else "llc")
    replace_path(built_llc, sdk_tool(prefix, "llc"))
    if platform.system() == "Darwin":
        dependencies = capture(["otool", "-L", sdk_tool(prefix, "llc")])
    else:
        dependencies = capture([sdk_tool(base, "llvm-readobj"),
                                "--coff-imports" if os.name == "nt" else "--needed-libs",
                                sdk_tool(prefix, "llc")])
    if re.search(r"(?:libLLVM[^\s/]*\.(?:so|dylib)|LLVM[^\s/]*\.dll)",
                 dependencies, re.IGNORECASE):
        raise RuntimeError("Patched llc unexpectedly depends on a stock shared LLVM library")
    (logs / "llc-dependencies.log").write_text(dependencies + "\n", encoding="utf-8")
    # Retain upstream and bundled dependency licensing with the modified SDK.
    licenses = prefix / "share" / "lyra-llvm-source-licenses"
    if licenses.is_symlink():
        raise RuntimeError("SDK license directory must not link to the stock installation")
    licenses.mkdir(parents=True, exist_ok=True)
    for path in source.rglob("*"):
        if path.is_file() and path.name.upper().startswith(("LICENSE", "NOTICE", "COPYING")):
            destination = licenses / path.relative_to(source)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, destination)
    shutil.copy2(PATCH, licenses / PATCH.name)
    shutil.copy2(CLANG_PATCH, licenses / CLANG_PATCH.name)
    outputs = dict(preparation.get("outputs", {}))
    outputs.update({str(path.relative_to(prefix)): digest(path) for path in
                    (sdk_tool(prefix, "llc"), sdk_tool(prefix, "llvm-config"),
                     prefix / codegen.relative_to(base))})
    outputs.update({str(path.relative_to(prefix)): digest(path)
                    for path in licenses.rglob("*") if path.is_file()})
    return {**preparation, "compile_commands": commands, "link_command": list(map(str, link)),
        "configuration": private_configuration,
        "base_archive_member": source_member, "archive_member": replaced[member_index],
        "outputs": outputs,
        "boundary": "Patched llc/static LLVMCodeGen and Clang driver; opt/shared LLVM backend unchanged"}


def lto_paths(windows=None):
    windows = os.name == "nt" if windows is None else windows
    suffix = ".exe" if windows else ""
    return ("lib/LLVMCodeGen.lib" if windows else "lib/libLLVMCodeGen.a",
            "bin/lld" + suffix,
            {flavor: "bin/" + name + suffix for flavor, name in
             (("elf", "ld.lld"), ("macho", "ld64.lld"), ("coff", "lld-link"))})


def lto_receipt(outputs):
    archive, linker, flavors = lto_paths()
    required = (archive, linker, *flavors.values())
    if any(not re.fullmatch(r"[0-9a-f]{64}", outputs.get(name, "")) for name in required):
        raise RuntimeError("Incomplete LTO output hashes")
    if any(outputs[name] != outputs[linker] for name in flavors.values()):
        raise RuntimeError("LLD flavor differs from the qualified linker")
    return {"schema": 1, "llvm_linkage": "static", "codegen_archive": archive,
            "codegen_sha256": outputs[archive], "linker": linker,
            "linker_sha256": outputs[linker], "flavors": flavors,
            "regressions": ["full_lto_native"]}


def validate_cached_lto(prefix, state):
    expected = lto_receipt(state.get("outputs", {}))
    if state.get("lto") != expected:
        raise RuntimeError("Cached SDK LTO receipt is missing or inconsistent")
    for name in (expected["codegen_archive"], expected["linker"], *expected["flavors"].values()):
        path = prefix / name
        if not path.resolve().is_relative_to(prefix.resolve()):
            raise RuntimeError(f"Cached LTO output escapes the private SDK: {name}")


def private_lld_cmake(prefix):
    """Materialize metadata before editing: REALPATH must see our SDK, not stock."""
    directory = prefix / "lib/cmake"
    if (prefix / "lib").is_symlink():
        raise RuntimeError("SDK lib container must be a real directory")
    if not (directory / "llvm/LLVMConfig.cmake").is_file():
        raise RuntimeError("--with-lld requires installed LLVM CMake metadata")
    temporary = prefix / "lib/.lyra-lld-cmake"
    if temporary.exists() or temporary.is_symlink():
        raise RuntimeError(f"Remove incomplete private CMake staging directory: {temporary}")
    shutil.copytree(directory, temporary, symlinks=False)
    # copyfile creates new inodes, even for a tree of hard links; stock stays untouched.
    config_file = temporary / "llvm/LLVMConfig.cmake"
    text = config_file.read_text(encoding="utf-8")
    for name, value in (("LLVM_LINK_LLVM_DYLIB", "OFF"),
                        ("CMAKE_MSVC_RUNTIME_LIBRARY", "MultiThreaded")):
        pattern = r"(?m)^set\(" + name + r"\s+[^\r\n]*\)\s*$"
        text, count = re.subn(pattern, f"set({name} {value})", text)
        if count > 1:
            raise RuntimeError(f"Ambiguous installed CMake setting: {name}")
        if count == 0:
            text += f"\nset({name} {value})\n"
    config_file.chmod(config_file.stat().st_mode | 0o200)
    config_file.write_text(text, encoding="utf-8")
    if directory.is_symlink():
        directory.unlink()
    else:
        shutil.rmtree(directory)
    replace_path(temporary, directory)
    return directory / "llvm"


def lld_options(metadata, windows):
    flags = replacement_flags(metadata, windows)
    if metadata["rtti"] not in ("YES", "NO"):
        raise RuntimeError("Unsupported base SDK RTTI configuration")
    mode = {"release": "Release", "relwithdebinfo": "RelWithDebInfo",
            "minsizerel": "MinSizeRel"}[metadata["build_mode"].lower()]
    return [
        "-DCMAKE_BUILD_TYPE=" + mode,
        "-DCMAKE_CXX_FLAGS=" + (subprocess.list2cmdline(flags) if windows else shlex.join(flags)),
        "-DLLVM_ENABLE_ASSERTIONS=" + metadata["assertions"],
        "-DLLVM_ENABLE_RTTI=" + ("ON" if metadata["rtti"] == "YES" else "OFF"),
        "-DLLVM_INCLUDE_TESTS=OFF", "-DLLVM_INCLUDE_DOCS=OFF",
        "-DLLVM_ENABLE_SPHINX=OFF", "-DLLVM_ENABLE_DOXYGEN=OFF",
        "-DLLVM_LINK_LLVM_DYLIB=OFF", "-DLLVM_BUILD_LLVM_DYLIB=OFF",
        "-DBUILD_SHARED_LIBS=OFF", "-DLLVM_TOOL_LLVM_DRIVER_BUILD=OFF",
        "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded",
        "-DLLVM_USE_CRT_RELEASE=MT", "-DLLVM_USE_CRT_RELWITHDEBINFO=MT",
        "-DLLVM_USE_CRT_MINSIZEREL=MT",
    ]


def lld_probe(work):
    # Run at the end of the top-level configure, once all target properties exist.
    # The generated target path and native link map are evidence, not cache flags.
    probe = work / "lld-provenance.cmake"
    probe.write_text(r'''if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
  function(lyra_lld_provenance)
    get_target_property(kind LLVMCodeGen TYPE)
    if(NOT kind STREQUAL "STATIC_LIBRARY" OR LLVM_LINK_LLVM_DYLIB OR BUILD_SHARED_LIBS)
      message(FATAL_ERROR "LLD must use static LLVMCodeGen")
    endif()
    if(MSVC AND NOT CMAKE_MSVC_RUNTIME_LIBRARY STREQUAL "MultiThreaded")
      message(FATAL_ERROR "LLD requires the static release MSVC CRT")
    endif()
    if(MSVC)
      target_link_options(lld PRIVATE "/MAP:${CMAKE_BINARY_DIR}/lyra-lld.map")
    elseif(APPLE)
      target_link_options(lld PRIVATE "LINKER:-map,${CMAKE_BINARY_DIR}/lyra-lld.map")
    else()
      target_link_options(lld PRIVATE "LINKER:-Map,${CMAKE_BINARY_DIR}/lyra-lld.map")
    endif()
    file(GENERATE OUTPUT "${CMAKE_BINARY_DIR}/lyra-lld-targets.txt"
      CONTENT "$<TARGET_FILE:LLVMCodeGen>\n$<TARGET_FILE:lld>\n${LLVM_ENABLE_ASSERTIONS}\n${LLVM_ENABLE_RTTI}\n")
  endfunction()
  cmake_language(DEFER CALL lyra_lld_provenance)
endif()
''', encoding="utf-8")
    return "-DCMAKE_PROJECT_INCLUDE=" + probe.as_posix()


def lld_targets(build, metadata=None, archive=None):
    records = (build / "lyra-lld-targets.txt").read_text(encoding="utf-8").splitlines()
    if len(records) != 4:
        raise RuntimeError("Missing LLD target provenance")
    codegen, linker = map(Path, records[:2])
    if archive is not None and codegen.resolve() != archive.resolve():
        raise RuntimeError("LLD selected a different LLVMCodeGen archive")
    if metadata is not None and records[2:] != [
            metadata["assertions"], "ON" if metadata["rtti"] == "YES" else "OFF"]:
        raise RuntimeError("LLD changed the prepared SDK assertion/RTTI ABI")
    return codegen, linker


def build_targeted_lld(prefix, work, source, logs, jobs, *, windows_repair=False):
    metadata = sdk_configuration(prefix)
    cmake_dir = private_lld_cmake(prefix)
    build = work / "lld-build"
    options = lld_options(metadata, os.name == "nt")
    if os.name == "nt" and windows_repair:
        # Reuse the already-built dependencies, not stock machine-specific paths.
        installs = work / "windows-dependencies"
        options += [
            f"-DZLIB_INCLUDE_DIR={(installs / 'zlib-install/include').as_posix()}",
            f"-DZLIB_LIBRARY={(prefix / 'lib/zs.lib').as_posix()}",
            f"-DZLIB_LIBRARY_RELEASE={(prefix / 'lib/zs.lib').as_posix()}",
            f"-Dzstd_INCLUDE_DIR={(installs / 'zstd-install/include').as_posix()}",
            f"-Dzstd_LIBRARY={(prefix / 'lib/zstd_static.lib').as_posix()}",
            f"-Dzstd_STATIC_LIBRARY={(prefix / 'lib/zstd_static.lib').as_posix()}",
            f"-DLIBXML2_INCLUDE_DIR={(installs / 'libxml2-install/include/libxml2').as_posix()}",
            f"-DLIBXML2_LIBRARIES={(prefix / 'lib/libxml2s.lib').as_posix()}",
        ]
    run(["cmake", "-S", source / "lld", "-B", build, "-G", "Ninja",
         f"-DLLVM_DIR={cmake_dir.as_posix()}", f"-DLLVM_CMAKE_DIR={cmake_dir.as_posix()}",
         f"-DCMAKE_INSTALL_PREFIX={prefix.as_posix()}", *options, lld_probe(work)],
        logs / "lld-configure.log")
    archive = prefix / lto_paths()[0]
    lld_targets(build, metadata, archive)
    run(["cmake", "--build", build, "--target", "lld", "--parallel", jobs,
         "--", "-d", "keeprsp"], logs / "lld-build.log")
    return build


def link_command_arguments(command):
    # CMake's cmd /C quotes enclose a shell program, not one Windows argv
    # argument. Remove that envelope before applying native argument quoting.
    wrapper = re.fullmatch(r'\s*(?:"([^"]+)"|(\S+))\s+/C\s+"(.*)"\s*',
                           command, re.IGNORECASE | re.DOTALL)
    if wrapper and (wrapper[1] or wrapper[2]).replace("\\", "/").rsplit("/", 1)[-1].lower() == "cmd.exe":
        body = wrapper[3]
        start = re.match(r"\s*cd\s+\.\s*&&\s*", body, re.IGNORECASE)
        if not start:
            raise RuntimeError("Unsupported CMake link wrapper working directory")
        body = body[start.end():]
        quoted = False
        for index, character in enumerate(body):
            if character == '"':
                quoted = not quoted
            elif not quoted and character == "^":
                raise RuntimeError("Unsupported escaping in CMake link wrapper")
            elif not quoted and body.startswith("&&", index):
                # Post-link alias/copy commands are not evidence of link inputs.
                body = body[:index]
                break
        if quoted:
            raise RuntimeError("Unterminated quoting in CMake link command")
        return arguments(body)
    tokens = arguments(command)
    if tokens and tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower() == "cmd.exe":
        raise RuntimeError("Unsupported CMake command-shell link wrapper")
    return tokens


def lld_link_evidence(build, archive, linker):
    command = capture(["ninja", "-C", build, "-t", "commands", "-s",
                       linker.relative_to(build).as_posix()])
    tokens = link_command_arguments(command)
    # MSVC's final native link commonly uses a Ninja response file.
    for token in tuple(tokens):
        if token.startswith("@"):
            response = Path(token[1:])
            tokens.extend(arguments((response if response.is_absolute() else build / response)
                                    .read_text(encoding="utf-8-sig")))
    archives = {(Path(token) if Path(token).is_absolute() else build / token).resolve()
                for token in tokens if Path(token).name == archive.name}
    if archives != {archive.resolve()}:
        raise RuntimeError("LLD link command does not select exactly the patched CodeGen archive")
    link_map = (build / "lyra-lld.map").read_text(encoding="utf-8", errors="replace")
    if not any(archive.stem in line and "CodeGenPrepare" in line
               for line in link_map.splitlines()):
        raise RuntimeError("LLD native link map lacks the CodeGenPrepare archive member")
    return command


def lld_dependencies(prefix, logs):
    linker = sdk_tool(prefix, "lld")
    command = (["otool", "-L", linker] if platform.system() == "Darwin" else
               [sdk_tool(prefix, "llvm-readobj"),
                "--coff-imports" if os.name == "nt" else "--needed-libs", linker])
    dependencies = capture(command)
    (logs / "lld-dependencies.log").write_text(dependencies + "\n", encoding="utf-8")
    if re.search(r"(?:lib(?:LLVM|LTO)[^\s/]*\.(?:so|dylib)|(?:LLVM|LTO)[^\s/]*\.dll)",
                 dependencies, re.IGNORECASE):
        raise RuntimeError("LLD depends on shared LLVM code generation")
    if os.name == "nt" and re.search(
            r"(?:msvcrt|msvcp|vcruntime|ucrtbase)\w*\.dll|api-ms-win-crt-",
            dependencies, re.IGNORECASE):
        raise RuntimeError("LLD depends on a shared MSVC CRT")


def publish_lld(prefix, linker):
    if (prefix / "bin").is_symlink():
        raise RuntimeError("SDK bin container must be a real directory")
    _, name, flavors = lto_paths()
    # Do not invoke upstream install over an overlay: a stock alias can be
    # followed by file(INSTALL). Rename private copies over every destination.
    for relative in (name, *flavors.values()):
        destination = prefix / relative
        temporary = destination.with_name(destination.name + ".lyra-new")
        temporary.unlink(missing_ok=True)
        shutil.copyfile(linker, temporary)
        shutil.copymode(linker, temporary)
        replace_path(temporary, destination)


def planned_linker_path(program, *, windows=None):
    windows = os.name == "nt" if windows is None else windows
    path = Path(program)
    if windows:
        if not path.is_absolute() and path.parent == Path("."):
            raise RuntimeError("A qualified Windows linker plan requires an explicit path")
        if path.name.lower() in ("lld-link", "ld.lld", "ld64.lld"):
            if path.exists():
                raise RuntimeError("Ambiguous suffix-free Windows linker path")
            path = path.with_name(path.name + ".exe")
    return path.resolve()


def validate_lto_plan(text, linker):
    commands = [arguments(line.strip()) for line in text.splitlines()
                if line.lstrip().startswith('"')]
    if (len(commands) != 1 or not commands[0]
            or planned_linker_path(commands[0][0]) != linker.resolve()
            or any(token in ("-cc1", "-cc1as") for command in commands for token in command)):
        raise RuntimeError("Full-LTO oracle must link bitcode directly with the prepared LLD")


def regress_full_lto(prefix, logs):
    directory = logs / "full-lto-native"
    directory.mkdir(exist_ok=True)
    first, second = directory / "value.c", directory / "main.c"
    first.write_text("volatile int input = 19;\nint value(int x) { return x * 2 + 4; }\n",
                     encoding="utf-8")
    second.write_text('#include <stdio.h>\nextern volatile int input;\n'
                      'extern int value(int);\nint main(void) { int n = value(input);\n'
                      'printf("full-lto:%d\\n", n); return n != 42; }\n', encoding="utf-8")
    host = config(prefix, "--host-target").lower()
    flavor = "macho" if platform.system() == "Darwin" else (
        "coff" if os.name == "nt" or "windows" in host else "elf")
    linker = prefix / lto_paths()[2][flavor]
    objects = [directory / (name + (".obj" if os.name == "nt" else ".o"))
               for name in ("value", "main")]
    log = logs / "full-lto-native.log"
    for source, obj in zip((first, second), objects):
        run([sdk_tool(prefix, "clang"), "-O2", "-flto=full", "-c", source, "-o", obj], log, 60)
        with obj.open("rb") as stream:
            if stream.read(4) not in (b"BC\xc0\xde", b"\xde\xc0\x17\x0b"):
                raise RuntimeError("Full-LTO oracle compilation did not produce LLVM bitcode")
    executable = directory / ("oracle.exe" if os.name == "nt" else "oracle")
    command = [sdk_tool(prefix, "clang"), "-O2", "-flto=full", "-fuse-ld=lld",
               *([] if flavor == "coff" else ["--ld-path=" + str(linker)]),
               *objects, "-o", executable]
    plan = subprocess.run(list(map(str, [*command, "-###"])), check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                          timeout=30).stdout
    (directory / "link-plan.log").write_text(plan, encoding="utf-8")
    validate_lto_plan(plan, linker)
    run(command, log, 60)
    result = capture([executable])
    (directory / "stdout.log").write_text(result + "\n", encoding="utf-8")
    if result != "full-lto:42":
        raise RuntimeError("Independent two-TU full-LTO native oracle failed")


def finish_lld(prefix, build, logs, state):
    archive, linker = lld_targets(build)
    installed_archive = prefix / lto_paths()[0]
    checksum = digest(installed_archive)
    if archive.is_symlink() or digest(archive) != checksum:
        raise RuntimeError("LLD CodeGen archive differs from the patched SDK archive")
    recorded = state.get("outputs", {}).get(lto_paths()[0])
    if recorded is not None and recorded != checksum:
        raise RuntimeError("Patched CodeGen archive changed before LLD qualification")
    command = lld_link_evidence(build, archive, linker)
    (logs / "lld-link-command.log").write_text(command + "\n", encoding="utf-8")
    shutil.copyfile(build / "lyra-lld.map", logs / "lld-link.map")
    shutil.copyfile(build / "lyra-lld-targets.txt", logs / "lld-targets.txt")
    shutil.copyfile(build / "CMakeCache.txt", logs / "lld-CMakeCache.txt")
    publish_lld(prefix, linker)
    lld_dependencies(prefix, logs)
    regress_full_lto(prefix, logs)
    outputs = state.setdefault("outputs", {})
    codegen_name, linker_name, flavors = lto_paths()
    outputs[codegen_name] = checksum
    for name in (linker_name, *flavors.values()):
        outputs[name] = digest(prefix / name)
    # Materialized metadata is part of the cached build identity as well.
    for path in (prefix / "lib/cmake").rglob("*"):
        if path.is_file():
            outputs[path.relative_to(prefix).as_posix()] = digest(path)
    state["lto"] = lto_receipt(outputs)


def _filesystem_path(path):
    """Use extended Windows paths for archive I/O, not compiler arguments."""
    if os.name != "nt":
        return path
    path = os.path.abspath(path)
    if path.startswith("\\\\?\\"):
        return path
    if path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + path[2:]
    return "\\\\?\\" + path


def _extract_source(archive, source, targeted, with_lld=False, *, windows_repair=True):
    filesystem_source = _filesystem_path(source)
    if os.path.exists(filesystem_source):
        shutil.rmtree(filesystem_source)
    print("Extracting verified LLVM source", flush=True)
    with tarfile.open(archive, "r:xz") as tar:
        members = tar.getmembers()
        for member in members:
            if not Path(member.name).parts or Path(member.name).parts[0] != source.name:
                raise RuntimeError(f"Unexpected source archive entry: {member.name}")
        if targeted:
            required = {f"{source.name}/llvm/{name}" for name in (
                "lib/CodeGen/CodeGenPrepare.cpp", "tools/llc/llc.cpp",
                "tools/llc/NewPMDriver.cpp", "tools/llc/NewPMDriver.h")}
            required.update(f"{source.name}/clang/{name}" for name in (
                "lib/Driver/Driver.cpp",
                *(f"tools/driver/{name}" for name in clang_sdk.DRIVER_SOURCES)))
            configure_trees = {f"{source.name}/{name}" for name in
                               ("llvm", "cmake", "third-party")} if os.name == "nt" and windows_repair else set()
            configure_trees.update(f"{source.name}/clang/{name}" for name in
                                   ("lib/Driver", "tools/driver"))
            if with_lld:
                configure_trees.update(f"{source.name}/{name}" for name in ("lld", "cmake"))
                required.update(f"{source.name}/{name}" for name in
                                ("lld/CMakeLists.txt", "cmake/Modules/CMakePolicy.cmake",
                                 "libunwind/include/mach-o/compact_unwind_encoding.h"))
            if with_lld:
                # LLD always configures docs/, but disabled docs need no prose,
                # test corpus, test utilities or unit-test sources.
                lld_root = f"{source.name}/lld/"
                members = [member for member in members if not (
                    member.name.startswith((lld_root + "test/", lld_root + "unittests/"))
                    or member.name.startswith(lld_root + "docs/")
                    and member.name != lld_root + "docs/CMakeLists.txt"
                    and not Path(member.name).name.upper().startswith(
                        ("LICENSE", "NOTICE", "COPYING")))]
            members = [member for member in members if (
                any(member.name == tree or member.name.startswith(tree + "/")
                    for tree in configure_trees)
                or member.isfile() and (member.name in required
                    or Path(member.name).name.upper().startswith(
                        ("LICENSE", "NOTICE", "COPYING"))))]
            if not required.issubset(member.name for member in members):
                raise RuntimeError("Pinned source archive lacks targeted compiler sources")
        if os.name == "nt":
            # Extended paths do not translate '/'. tarfile normalizes ordinary
            # file writes, but not directory fixups or link-target lookups.
            # Normalize the complete member index so link fallbacks still match.
            for member in tar.getmembers():
                member.name = member.name.replace("/", "\\")
                member.linkname = member.linkname.replace("/", "\\")
        tar.extractall(_filesystem_path(source.parent), members=members, filter="data")


def main():
    if sys.version_info < (3, 12):
        raise RuntimeError("Python 3.12 or newer is required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", required=True, type=Path)
    parser.add_argument("--base-prefix", type=Path,
                        help="Exact 23.1.6 SDK; rebuild static CodeGen, llc and the genuine Clang driver")
    parser.add_argument("--source-archive", type=Path,
                        help="Reuse a local source archive (size and SHA-256 are verified)")
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--jobs", type=int, default=min(5, os.cpu_count() or 1))
    parser.add_argument("--with-lld", action="store_true",
                        help="Build a static patched LLD and run a native two-TU full-LTO oracle")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    # Keep the final path component unresolved so claim() can reject symlinks.
    prefix = Path(os.path.abspath(args.prefix.expanduser()))
    work = Path(os.path.abspath((args.work_dir or prefix.with_name(
        prefix.name + "-build")).expanduser()))
    if (prefix.resolve() == work.resolve() or prefix.resolve() in work.resolve().parents
            or work.resolve() in prefix.resolve().parents):
        parser.error("prefix and work directory must be separate, non-nested directories")
    base = args.base_prefix.expanduser().resolve() if args.base_prefix else None
    if base and any(path.resolve() == base or base in path.resolve().parents
                    or path.resolve() in base.parents for path in (prefix, work)):
        parser.error("base SDK, private prefix and work directory must be separate")
    metadata, libraries, codegen = base_sdk(base) if base else (None, None, None)
    if metadata:
        replacement_flags(metadata, os.name == "nt")
    if base and os.name == "nt":
        from windows_llvm_sdk import requires_dependency_repair
        metadata["windows_dependency_repair"] = requires_dependency_repair(
            (base / "lib/cmake/llvm/LLVMConfig.cmake").read_text(encoding="utf-8"),
            metadata["system_libs"])
    if os.name == "nt":
        # Keep CMake's compiler probes aligned with the native targeted build,
        # even when the cloned SDK's clang appears earlier on PATH.
        os.environ.setdefault("CC", "cl")
        os.environ.setdefault("CXX", "cl")
    compiler = arguments(os.environ.get("CXX", "cl" if os.name == "nt" else "c++"))
    compiler_version = subprocess.run(
        [*compiler, *([] if os.name == "nt" else ["--version"])],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False).stdout
    compiler_files = {}
    for command in (compiler, arguments(os.environ.get("CC", "cl" if os.name == "nt" else "cc"))):
        if not command or not (executable := shutil.which(command[0])):
            raise RuntimeError("Missing native compiler; Windows requires a VS developer shell")
        compiler_files[str(Path(executable).resolve())] = digest(Path(executable))
    options = list(OPTIONS)
    if args.with_lld:
        options[options.index("-DLLVM_ENABLE_PROJECTS=clang")] = "-DLLVM_ENABLE_PROJECTS=clang;lld"
        options += ["-DLLVM_TOOL_LLVM_DRIVER_BUILD=OFF", "-DLLVM_INCLUDE_DOCS=OFF"]
    identity = {"schema": 4, "mode": "targeted" if base else "source",
                "builder_sha256": digest(Path(__file__)),
                "clang_patch_sha256": digest(CLANG_PATCH),
                "clang_helper_sha256": digest(Path(__file__).with_name("clang_sdk.py")),
                "clang_regression_sha256": digest(Path(__file__).with_name("clang_driver_regress.py")),
                "compiler_files": compiler_files,
                "version": VERSION, "source_url": URL,
                "source_sha256": SHA256, "source_size": SIZE,
                "patch_sha256": digest(PATCH), "cmake_options": options if not base else None,
                "base_sdk": metadata, "compiler": compiler, "compiler_version": compiler_version,
                "platform": platform.system(), "architecture": platform.machine(),
                "compiler_environment": {key: os.environ.get(key) for key in
                    ("CC", "CXX", "CFLAGS", "CXXFLAGS", "LDFLAGS", "SDKROOT",
                     "MACOSX_DEPLOYMENT_TARGET", "INCLUDE", "LIB", "CL", "_CL_",
                     "CMAKE_PREFIX_PATH", "CMAKE_INCLUDE_PATH", "CMAKE_LIBRARY_PATH",
                     "PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR")}}
    if args.with_lld:
        identity["with_lld"] = True
    if base and os.name == "nt":
        identity["windows_helper_sha256"] = digest(Path(__file__).with_name("windows_llvm_sdk.py"))
    state = claim(prefix, identity)
    for relative in ("bin", "lib", "share"):
        clang_sdk.private_directory(prefix, relative)
    logs = prefix / "logs"
    logs.mkdir(exist_ok=True)
    if state["complete"]:
        for name, checksum in state.get("outputs", {}).items():
            if digest(prefix / name) != checksum:
                raise RuntimeError(f"Cached patched SDK output changed: {name}")
        if args.with_lld:
            validate_cached_lto(prefix, state)
            lld_dependencies(prefix, logs)
            regress_full_lto(prefix, logs)
        clang_sdk.validate_cached(prefix, state)
        clang_sdk.dependencies(prefix, logs, capture)
        regress(prefix, logs)
        clang_driver_regress.regress(prefix, logs)
        print(f"Verified cached LLVM SDK: {prefix}", flush=True)
        return
    for executable in ("cmake", "ninja"):
        if shutil.which(executable) is None:
            raise RuntimeError(f"Missing prerequisite: {executable}")
    if not any(shutil.which(name) for name in ("clang++", "g++", "cl")):
        raise RuntimeError("Missing C++ compiler; on Windows use a Visual Studio developer shell")
    claim(work, identity)
    archive = args.source_archive.expanduser().resolve() if args.source_archive else work / ARCHIVE
    if args.source_archive and not archive.is_file():
        raise RuntimeError(f"Source archive does not exist: {archive}")
    if not archive.exists():
        temporary = archive.with_suffix(".download")
        print(f"Downloading {URL}", flush=True)
        with urllib.request.urlopen(URL, timeout=120) as response, temporary.open("wb") as out:
            shutil.copyfileobj(response, out)
        if temporary.stat().st_size != SIZE or digest(temporary) != SHA256:
            raise RuntimeError(f"Source checksum mismatch: {temporary}")
        replace_path(temporary, archive)
    if archive.stat().st_size != SIZE or digest(archive) != SHA256:
        raise RuntimeError(f"Source checksum mismatch: {archive}")
    source = work / f"llvm-project-{VERSION}.src"
    extracted = work / "source-ready.json"
    if not extracted.exists():
        _extract_source(archive, source, base is not None, args.with_lld,
                        windows_repair=bool(metadata and metadata.get("windows_dependency_repair")))
        clang_sdk.apply_patch(source, PATCH, "llvm/lib/CodeGen/CodeGenPrepare.cpp")
        clang_sdk.apply_patch(source, CLANG_PATCH, "clang/lib/Driver/Driver.cpp")
        save(extracted, identity)
    elif json.loads(extracted.read_text(encoding="utf-8")) != identity:
        raise RuntimeError("Extracted source identity mismatch")
    if base:
        state.update(targeted(base, prefix, work, source, logs, metadata, libraries, codegen))
        clang_state = clang_sdk.prepare(
            base, prefix, work, source, logs,
            {**sdk_configuration(prefix),
             "windows_dependency_repair": metadata.get("windows_dependency_repair", False)},
            args.jobs)
        state["outputs"].update(clang_state.pop("outputs"))
        state.update(clang_state)
        if args.with_lld:
            build = build_targeted_lld(
                prefix, work, source, logs, args.jobs,
                windows_repair=metadata.get("windows_dependency_repair", False))
    else:
        build = work / "build"
        run(["cmake", "-S", source / "llvm", "-B", build, "-G", "Ninja",
             f"-DCMAKE_INSTALL_PREFIX={prefix}", *options,
             *([lld_probe(work)] if args.with_lld else [])], logs / "configure.log")
        run(["cmake", "--build", build, "--parallel", args.jobs,
             *(["--", "-d", "keeprsp"] if args.with_lld else [])], logs / "build.log")
        run(["cmake", "--install", build], logs / "install.log")
        shutil.copy2(build / "CMakeCache.txt", logs / "CMakeCache.txt")
        # Upstream install may create links. Publish owned copies of all driver
        # modes and the archive before recording the same receipt as targeted SDKs.
        archive_name = "clangDriver.lib" if os.name == "nt" else "libclangDriver.a"
        state["outputs"] = clang_sdk.publish(
            prefix, sdk_tool(prefix, "clang"), prefix / "lib" / archive_name)
        for path in (sdk_tool(prefix, "llc"), sdk_tool(prefix, "llvm-config"),
                     prefix / lto_paths()[0]):
            state["outputs"][path.relative_to(prefix).as_posix()] = digest(path)
        licenses = prefix / "share/lyra-llvm-source-licenses"
        clang_sdk.private_directory(prefix, "share/lyra-llvm-source-licenses")
        licenses.mkdir(parents=True, exist_ok=True)
        for path in source.rglob("*"):
            if path.is_file() and path.name.upper().startswith(("LICENSE", "NOTICE", "COPYING")):
                destination = licenses / path.relative_to(source)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, destination)
        for patch in (PATCH, CLANG_PATCH):
            shutil.copy2(patch, licenses / patch.name)
        state["outputs"].update({path.relative_to(prefix).as_posix(): digest(path)
                                 for path in licenses.rglob("*") if path.is_file()})
        clang_sdk.dependencies(prefix, logs, capture)
    regress(prefix, logs)
    clang_driver_regress.regress(prefix, logs)
    if args.with_lld:
        finish_lld(prefix, build, logs, state)
    state["complete"] = True
    state["regressions"] = ["static_alloca", "nonstatic_control", "clang_driver_outputs"]
    save(prefix / MARKER, state)
    print(f"Installed and verified LLVM SDK: {prefix}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
