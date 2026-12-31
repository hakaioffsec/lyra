#!/usr/bin/env python3
"""Install the pinned native Rust toolchain and prepare the private LLVM SDK."""

import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys
import tarfile
import tomllib
import urllib.request

from build_llvm import (
    ARCHIVE as LLVM_SOURCE_ARCHIVE,
    MARKER as LLVM_SDK_MARKER,
    SHA256 as LLVM_SOURCE_SHA256,
    URL as LLVM_SOURCE_URL,
    VERSION as LLVM_VERSION,
)


ROOT = Path(__file__).resolve().parent.parent
RUST_VERSION = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
LLVM_MAJOR = LLVM_VERSION.split(".")[0]
WINDOWS_LLVM_URL = (
    f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{LLVM_VERSION}/"
    f"clang%2Bllvm-{LLVM_VERSION}-x86_64-pc-windows-msvc.tar.xz"
)
WINDOWS_LLVM_SHA256 = "16af05919cf36958dfb4ddaa4fc4d9d4ff577f5daeb76bc112ea49cd8ced82b2"
WINDOWS_ARM64_LLVM_URL = (
    f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{LLVM_VERSION}/"
    f"clang%2Bllvm-{LLVM_VERSION}-aarch64-pc-windows-msvc.tar.xz"
)
WINDOWS_ARM64_LLVM_SHA256 = "fa5a25df6a1405fdfb9942f4d5cc73bfc3b8b31cfd43ee2fbd43bd2e3168be01"
LINUX_LLVM_URL = (
    f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{LLVM_VERSION}/"
    f"LLVM-{LLVM_VERSION}-Linux-X64.tar.xz"
)
LINUX_LLVM_SHA256 = "bd4d1c434ff69ef06d19e7934c04708da677e5f2eb51f5bcf052ab91818f0094"
LINUX_ARM64_LLVM_URL = (
    f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{LLVM_VERSION}/"
    f"LLVM-{LLVM_VERSION}-Linux-ARM64.tar.xz"
)
LINUX_ARM64_LLVM_SHA256 = "e9daa167da28b9e31d30046f05f98e3e7da3647cdbe1c1863e8b223c07ccf291"
# Both LLVM and LLD are 23.1.6 in this Homebrew/core snapshot.
# Keep formulae, bottle digests, and dependency recipes together.
MACOS_CORE_REVISION = "ccea6598a2f2d81578b554139608a7b15e3047e7"
MACOS_CORE_URL = "https://github.com/Homebrew/homebrew-core.git"
TARGETS = {
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("Linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Windows", "amd64"): "x86_64-pc-windows-msvc",
    ("Windows", "arm64"): "aarch64-pc-windows-msvc",
    ("Windows", "aarch64"): "aarch64-pc-windows-msvc",
}


def run(*args: str, capture: bool = False) -> str:
    print("+ " + shlex.join(str(arg) for arg in args), flush=True)
    executable = shutil.which(str(args[0]))
    if executable is None:
        raise RuntimeError(f"Required executable not found: {args[0]}")
    result = subprocess.run(
        [executable, *(str(arg) for arg in args[1:])],
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        timeout=2400,
    )
    return result.stdout.strip() if capture else ""


def export(name: str, value: str) -> None:
    if "\n" in value or "\r" in value:
        raise RuntimeError(f"Unexpected multiline environment value: {name}")
    os.environ[name] = value
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as stream:
        stream.write(f"{name}={value}\n")


def add_path(path: Path) -> None:
    os.environ["PATH"] = str(path) + os.pathsep + os.environ["PATH"]
    with Path(os.environ["GITHUB_PATH"]).open("a", encoding="utf-8") as stream:
        stream.write(f"{path}\n")


def download(url: str, destination: Path, digest: str | None = None) -> None:
    print(f"Downloading {url}", flush=True)
    sha256 = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=120) as source, destination.open("wb") as output:
        while block := source.read(1024 * 1024):
            output.write(block)
            sha256.update(block)
    if digest is not None and sha256.hexdigest() != digest:
        raise RuntimeError(f"SHA256 mismatch for {destination.name}: {sha256.hexdigest()}")


def install_linux(temp: Path, machine: str) -> Path:
    release = platform.freedesktop_os_release()
    if release.get("ID") != "ubuntu" or release.get("VERSION_CODENAME") != "noble":
        raise RuntimeError(f"Expected Ubuntu noble, got {release}")
    run("sudo", "apt-get", "update")
    # Distribution packages supply system dependencies only. apt.llvm.org's
    # moving package index does not retain the exact LLVM patch release.
    run(
        "sudo", "apt-get", "install", "-y", "--no-install-recommends",
        "ca-certificates", "build-essential", "pkg-config", "cmake", "ninja-build",
        "musl-tools",
        "libffi-dev", "libzstd-dev", "zlib1g-dev", "libxml2-dev", "liblzma-dev", "libedit-dev", "libncurses-dev",
    )
    if machine == "aarch64":
        return install_archive(temp, LINUX_ARM64_LLVM_URL, LINUX_ARM64_LLVM_SHA256)
    return install_archive(temp, LINUX_LLVM_URL, LINUX_LLVM_SHA256)


def pin_homebrew_core(core: Path, remote: str, revision: str) -> None:
    core.mkdir(parents=True, exist_ok=True)
    if not (core / ".git").is_dir():
        if any(core.iterdir()):
            raise RuntimeError(f"Refusing to replace a non-Git Homebrew/core directory: {core}")
        run("git", "init", str(core))
        run("git", "-C", str(core), "remote", "add", "origin", remote)
    elif run("git", "-C", str(core), "status", "--porcelain",
             "--untracked-files=all", capture=True):
        raise RuntimeError(f"Refusing to change a dirty Homebrew/core checkout: {core}")
    run("git", "-C", str(core), "fetch", "--depth=1", remote, revision)
    run("git", "-C", str(core), "checkout", "--detach", revision)


def install_macos() -> Path:
    export("SDKROOT", run("xcrun", "--sdk", "macosx", "--show-sdk-path", capture=True))
    run("brew", "update")
    # Use the immutable Git recipes, not the rolling formula API. Disable later
    # automatic updates and unrelated dependent upgrades on this disposable CI runner.
    export("HOMEBREW_NO_AUTO_UPDATE", "1")
    export("HOMEBREW_NO_INSTALL_FROM_API", "1")
    export("HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK", "1")
    # Bottle SHA256 digests are pinned by MACOS_CORE_REVISION; older bottles
    # (e.g. z3 5.4.1) may lack newer Homebrew provenance attestations.
    export("HOMEBREW_NO_VERIFY_ATTESTATIONS", "1")
    core = Path(run("brew", "--repository", capture=True)) / "Library/Taps/homebrew/homebrew-core"
    pin_homebrew_core(core, MACOS_CORE_URL, MACOS_CORE_REVISION)
    formulae = ("llvm", "lld")
    info = json.loads(run("brew", "info", "--json=v2", *formulae, capture=True))
    by_name = {formula["name"]: formula for formula in info["formulae"]}
    for name in formulae:
        version = by_name[name]["versions"]["stable"]
        if version != LLVM_VERSION:
            raise RuntimeError(f"Expected Homebrew {name} {LLVM_VERSION}, got {version}")
    run("brew", "install", "--force-bottle", "cmake", "ninja", "pkgconf")
    for name in formulae:
        # A runner can already have a newer keg. Reinstall from the pinned
        # recipe rather than accepting Homebrew's 'already installed' result.
        action = "reinstall" if by_name[name]["installed"] else "install"
        run("brew", action, "--force-bottle", name)
    prefix = Path(run("brew", "--prefix", formulae[0], capture=True))
    libraries = []
    for dependency in run("brew", "deps", "--installed", formulae[0], capture=True).splitlines():
        library = Path(run("brew", "--prefix", dependency, capture=True)) / "lib"
        if library.is_dir():
            libraries.append(library)
    # llvm-sys needs explicit paths for keg-only system dependencies.
    export("CARGO_ENCODED_RUSTFLAGS", "\x1f".join(f"-Lnative={path}" for path in libraries))
    export("LIBRARY_PATH", os.pathsep.join(str(path) for path in libraries))
    add_path(Path(run("brew", "--prefix", formulae[1], capture=True)) / "bin")
    return prefix


def windows_msvc_config(machine: str) -> dict[str, str]:
    normalized = machine.lower()
    if normalized in ("amd64", "x86_64"):
        return {
            "target": "x86_64-pc-windows-msvc",
            "vs_component": "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "arch": "x64",
            "llvm_url": WINDOWS_LLVM_URL,
            "llvm_sha256": WINDOWS_LLVM_SHA256,
        }
    if normalized in ("arm64", "aarch64"):
        return {
            "target": "aarch64-pc-windows-msvc",
            "vs_component": "Microsoft.VisualStudio.Component.VC.Tools.ARM64",
            "arch": "arm64",
            "llvm_url": WINDOWS_ARM64_LLVM_URL,
            "llvm_sha256": WINDOWS_ARM64_LLVM_SHA256,
        }
    raise RuntimeError(f"Unsupported Windows architecture: {machine}")


def initialize_msvc(temp: Path, machine: str = "amd64") -> None:
    cfg = windows_msvc_config(machine)
    vswhere = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio/Installer/vswhere.exe"
    installation = run(
        str(vswhere), "-latest", "-products", "*", "-requires",
        cfg["vs_component"], "-property", "installationPath", capture=True,
    )
    if not installation:
        raise RuntimeError(f"No Visual Studio installation with native {cfg['arch']} build tools")
    script = temp / "msvc-env.cmd"
    script.write_text(
        f'@call "{installation}\\Common7\\Tools\\VsDevCmd.bat" -no_logo -arch={cfg["arch"]} -host_arch={cfg["arch"]}\n'
        '@if errorlevel 1 exit /b %errorlevel%\n@set\n',
        encoding="utf-8",
    )
    values = run("cmd.exe", "/d", "/c", str(script), capture=True)
    # Import the actual developer environment, rather than guessing SDK versions.
    for line in values.splitlines():
        name, separator, value = line.partition("=")
        if not separator or not name or name.startswith("="):
            continue
        if name.upper() == "PATH":
            for entry in reversed(value.split(os.pathsep)):
                if entry:
                    add_path(Path(entry))
        elif name.upper() not in {"GITHUB_ENV", "GITHUB_PATH"} and not name.upper().startswith(("GITHUB_", "RUNNER_")):
            if os.environ.get(name) != value:
                export(name, value)
    run("where.exe", "cl.exe")
    run("where.exe", "link.exe")
    run("where.exe", "lib.exe")


def install_archive(temp: Path, url: str, digest: str) -> Path:
    archive = temp / f"llvm-{LLVM_VERSION}.tar.xz"
    download(url, archive, digest)
    prefix = temp / "stock"
    unpacked = temp / "llvm-unpack"
    unpacked.mkdir()
    # Avoid Git tar's drive-letter parsing and native tar's stalled extraction.
    # Python's data filter also rejects paths and links escaping the destination.
    # On Unix, pipe through multi-threaded `xz -dc -T0` when available so
    # decompression pipelines across cores while still extracting via Python's
    # `filter="data"` safety check.
    xz = shutil.which("xz") if os.name != "nt" else None
    if xz:
        print("Extracting verified LLVM archive with xz -T0 + Python filter", flush=True)
        proc = subprocess.Popen(
            [xz, "-dc", "-T0", str(archive)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        succeeded = False
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as bundle:
                for index, member in enumerate(bundle, 1):
                    bundle.extract(member, unpacked, filter="data")
                    if index % 1000 == 0:
                        print(f"Extracted {index} LLVM archive entries", flush=True)
            succeeded = True
        finally:
            if proc.stdout is not None:
                proc.stdout.close()
            if not succeeded and proc.poll() is None:
                proc.terminate()
            stderr_text = ""
            if proc.stderr is not None:
                stderr_text = proc.stderr.read().decode("utf-8", errors="replace")
                proc.stderr.close()
            rc = proc.wait()
        if succeeded and rc != 0:
            raise RuntimeError(f"xz decompression failed ({rc}): {stderr_text.strip()}")
    else:
        print("Extracting verified LLVM archive with Python", flush=True)
        with tarfile.open(archive, mode="r:xz") as bundle:
            for index, member in enumerate(bundle, 1):
                bundle.extract(member, unpacked, filter="data")
                if index % 1000 == 0:
                    print(f"Extracted {index} LLVM archive entries", flush=True)
    roots = list(unpacked.iterdir())
    if len(roots) != 1 or not roots[0].is_dir():
        raise RuntimeError("Expected one top-level LLVM bundle directory")
    roots[0].rename(prefix)
    unpacked.rmdir()
    print("LLVM archive extraction complete", flush=True)
    archive.unlink()
    return prefix


def install_windows(temp: Path, machine: str = "amd64") -> Path:
    cfg = windows_msvc_config(machine)
    initialize_msvc(temp, machine)
    return install_archive(temp, cfg["llvm_url"], cfg["llvm_sha256"])


def configure_windows_linker(prefix: Path) -> None:
    llvm_config = prefix / "bin/llvm-config.exe"
    system_libs = shlex.split(run(str(llvm_config), "--link-static", "--system-libs", capture=True), posix=False)
    print(f"LLVM system libraries: {system_libs}", flush=True)
    search_paths = [prefix / "lib", *(Path(path) for path in os.environ.get("LIB", "").split(os.pathsep) if path)]
    for library in system_libs:
        library = library.strip('"')
        if not library.lower().endswith(".lib"):
            raise RuntimeError(f"Unexpected LLVM system library flag: {library}")
        if not any((path / library).is_file() for path in search_paths):
            raise RuntimeError(f"LLVM system dependency missing from archive and MSVC SDK: {library}")
    export("LIB", os.pathsep.join(str(path) for path in search_paths))
    # LLVM's official MSVC archive uses /MT. Rust must use that CRT too.
    # With crt-static, llvm-sys bundles system import libraries into its rlib;
    # rustc needs explicit native search paths, not only the linker's LIB.
    # Encoded flags keep SDK paths containing spaces as single arguments.
    rustflags = ["-C", "target-feature=+crt-static"]
    rustflags.extend(f"-Lnative={path}" for path in search_paths)
    export("CARGO_ENCODED_RUSTFLAGS", "\x1f".join(rustflags))


def main() -> None:
    host = (platform.system(), platform.machine().lower())
    target = TARGETS.get(host)
    if target is None or target != os.environ.get("LYRA_CI_EXPECTED_TARGET"):
        raise RuntimeError(f"Unexpected native platform {host}; expected {os.environ.get('LYRA_CI_EXPECTED_TARGET')}")
    temp = Path(os.environ["RUNNER_TEMP"]) / "lyra-toolchain"
    temp.mkdir(parents=True, exist_ok=True)
    if host[0] == "Linux":
        stock = install_linux(temp, host[1])
    elif host[0] == "Darwin":
        stock = install_macos()
    else:
        stock = install_windows(temp, host[1])
    suffix = ".exe" if host[0] == "Windows" else ""
    version = run(str(stock / "bin" / ("llvm-config" + suffix)), "--version", capture=True)
    if version != LLVM_VERSION:
        raise RuntimeError(f"Expected stock LLVM {LLVM_VERSION}, got {version}")
    add_path(stock / "bin")
    if host[0] != "Windows":
        export("CXX", shlex.quote(str(stock / "bin/clang++")))
    downloads = temp / "downloads"
    downloads.mkdir(exist_ok=True)
    source = downloads / LLVM_SOURCE_ARCHIVE
    if not source.exists():
        download(LLVM_SOURCE_URL, source, LLVM_SOURCE_SHA256)
    prefix = temp / "private"
    build_cmd = (
        sys.executable, str(ROOT / "scripts/build_llvm.py"),
        "--prefix", str(prefix), "--base-prefix", str(stock), "--with-lld",
        "--work-dir", str(temp / "build"), "--source-archive", str(source), "--jobs", "4",
    )
    cached_prefix = (prefix / LLVM_SDK_MARKER).is_file()
    try:
        try:
            run(*build_cmd)
        except subprocess.CalledProcessError:
            if not cached_prefix:
                raise
            print(
                "Cached private LLVM SDK did not match current runner environment; rebuilding cleanly.",
                flush=True,
            )
            def _force_remove(func, path, _exc):
                os.chmod(path, 0o700)
                func(path)
            shutil.rmtree(prefix, onexc=_force_remove)
            shutil.rmtree(temp / "build", ignore_errors=True)
            run(*build_cmd)
    finally:
        receipt = prefix / LLVM_SDK_MARKER
        if receipt.is_file():
            logs = temp.parent / "lyra-ci-logs"
            logs.mkdir(exist_ok=True)
            shutil.copyfile(receipt, logs / "sdk-receipt.json")
    if host[0] == "Windows":
        configure_windows_linker(prefix)
    for tool in ("llvm-config", "clang", "clang++", "opt", "llc", "llvm-as", "llvm-dis", "llvm-ar"):
        if not (prefix / "bin" / (tool + suffix)).is_file():
            raise RuntimeError(f"LLVM development tool missing: {tool}")
    for header in ("llvm-c/Core.h", "llvm/Transforms/Utils/CodeExtractor.h", "llvm/Config/abi-breaking.h"):
        if not (prefix / "include" / header).is_file():
            raise RuntimeError(f"LLVM development header missing: {header}")
    version = run(str(prefix / "bin" / ("llvm-config" + suffix)), "--version", capture=True)
    if version != LLVM_VERSION:
        raise RuntimeError(f"Expected private LLVM {LLVM_VERSION}, got {version}")
    add_path(prefix / "bin")
    export("LLVM_SYS_231_PREFIX", str(prefix))
    export("LYRA_LLVM_BIN", str(prefix / "bin"))
    export("RUSTUP_TOOLCHAIN", RUST_VERSION)
    run("rustup", "toolchain", "install", RUST_VERSION, "--profile", "minimal", "--component", "rustfmt")
    rust_info = run("rustc", "-vV", capture=True)
    print(rust_info, flush=True)
    details = dict(line.split(": ", 1) for line in rust_info.splitlines() if ": " in line)
    if details.get("host") != target or details.get("release") != RUST_VERSION:
        raise RuntimeError(f"Unexpected Rust compiler: {rust_info}")
    if details.get("LLVM version", "").split(".")[0] != LLVM_MAJOR:
        raise RuntimeError(f"Rust must emit LLVM {LLVM_MAJOR} IR: {rust_info}")
    run("clang", "--version")
    run("opt", "--version")
    print(f"Verified native target {target}, Rust {RUST_VERSION}, LLVM {version}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Toolchain setup failed: {error}", file=sys.stderr, flush=True)
        sys.exit(1)
