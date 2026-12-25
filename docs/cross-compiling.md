# Cross-Compiling with Lyra

Lyra transforms LLVM IR and lowers target objects through its prepared LLVM 23.1.6 `llc`, which supports all enabled LLVM backends (`x86_64`, `aarch64`, etc.) from any host. Cross-compiling only requires:

1. The matching Rust `std` target (`rustup +1.101.0 target add <triple>`).
2. A cross-linker for the target triple (via `.cargo/config.toml`, `CARGO_TARGET_<TRIPLE>_LINKER`, or `LYRA_REAL_LINKER`).
3. The prepared host LLVM 23.1.6 SDK (`LYRA_LLVM_BIN`).

Lyra's `lyra_wrapper` automatically preserves Cargo's `-C linker=...` setting when intercepting target builds and forwards it to the linker shim.

## Cross-compiling Rust with Zig (`zig cc` / `zig c++`)

Rather than invoking `cargo-zigbuild` as an outer wrapper (which competes with Lyra's own Cargo invocation and `RUSTC_WRAPPER` orchestration), configure a thin Zig linker script and invoke `lyra --target <triple>` directly. This keeps Lyra's archive interception, patched `llc` lowering, and target-only crate selection intact while using Zig's bundled cross-compilation sysroots.

### Linux x86-64 static (`x86_64-unknown-linux-musl`)

```sh
rustup +1.101.0 target add x86_64-unknown-linux-musl

cat > /tmp/zig-cc-x86_64-musl.sh <<'EOF'
#!/bin/sh
exec zig cc -target x86_64-linux-musl "$@"
EOF
chmod +x /tmp/zig-cc-x86_64-musl.sh

RUSTFLAGS="-C link-self-contained=no" \
LYRA_REAL_LINKER=/tmp/zig-cc-x86_64-musl.sh \
lyra --project ./my-app --target x86_64-unknown-linux-musl \
  --output ./my-app-linux-musl --preset balanced-vm --seed 42
```

Notes:
- `-C link-self-contained=no` prevents duplicate `_start` definitions between Zig's `crt1.o` and Rust's bundled `rcrt1.o`.
- The resulting binary is a statically linked x86-64 ELF executable with zero shared library dependencies.

### Linux x86-64 glibc (`x86_64-unknown-linux-gnu`)

Pin an explicit glibc baseline (for example `2.31`) for portable Linux deployment:

```sh
rustup +1.101.0 target add x86_64-unknown-linux-gnu

cat > /tmp/zig-cc-x86_64-gnu.sh <<'EOF'
#!/bin/sh
exec zig cc -target x86_64-linux-gnu.2.31 "$@"
EOF
chmod +x /tmp/zig-cc-x86_64-gnu.sh

LYRA_REAL_LINKER=/tmp/zig-cc-x86_64-gnu.sh \
lyra --project ./my-app --target x86_64-unknown-linux-gnu \
  --output ./my-app-linux-gnu --preset balanced-vm --seed 42
```

### Windows x86-64 UCRT (`x86_64-pc-windows-gnullvm`)

`x86_64-pc-windows-gnullvm` is the recommended Windows cross-target: it links against Windows' built-in UCRT (`api-ms-win-crt-*.dll`, `KERNEL32.dll`, `ntdll.dll`) with no `vcruntime140.dll`, `libgcc`, or `libwinpthread` runtime DLLs.

```sh
rustup +1.101.0 target add x86_64-pc-windows-gnullvm

cat > /tmp/zig-cxx-win-gnullvm.sh <<'EOF'
#!/bin/sh
args=""
for a in "$@"; do
  case "$a" in
    -nolibc|-lmsvcrt) ;;
    *) args="$args $(printf '%s' "$a" | sed "s/'/'\\\\''/g; s/^/'/; s/\$/'/")" ;;
  esac
done
eval "exec zig c++ -target x86_64-windows-gnu $args"
EOF
chmod +x /tmp/zig-cxx-win-gnullvm.sh

LYRA_REAL_LINKER=/tmp/zig-cxx-win-gnullvm.sh \
lyra --project ./my-app --target x86_64-pc-windows-gnullvm \
  --output ./my-app-win64.exe --preset balanced-vm --seed 42
```

Notes:
- Stripping `-nolibc` and `-lmsvcrt` lets Zig supply its UCRT and unwinder libraries cleanly (`zig c++` provides `_Unwind_Resume` for Rust panic unwinding).
- You can also configure the script in `.cargo/config.toml` under `[target.<triple>] linker = "/path/to/script.sh"` instead of `LYRA_REAL_LINKER`.
- If your Cargo dependency graph compiles C/C++ build-script crates (`cc` crate), set `CC_<triple_with_underscores>` / `CXX_<triple_with_underscores>` to the matching Zig wrapper and `AR_<triple_with_underscores>="$LYRA_LLVM_BIN/llvm-ar"`.

## Cross-compiling Rust with `cross` (`cross-rs`)

`cross` runs Cargo inside a target-specific Docker/Podman container. Because Lyra invokes its own `lyra_wrapper`, `lyra_linker`, and prepared LLVM 23.1.6 SDK (`LYRA_LLVM_BIN`), all three executables and the SDK must be accessible inside the container.

Recommended pattern (custom container image via `Cross.toml` or direct container execution):

```dockerfile
# Dockerfile.lyra-cross (example for Linux x86-64 host -> aarch64-unknown-linux-gnu)
FROM ghcr.io/cross-rs/aarch64-unknown-linux-gnu:main

# Install pinned Rust 1.101.0 and copy the host-arch (x86_64) Lyra binaries + prepared LLVM 23.1.6 SDK
COPY lyra-linux-x86_64/bin/ /opt/lyra/bin/
COPY lyra-llvm23-sdk/ /opt/lyra-llvm23/

ENV PATH="/opt/lyra/bin:${PATH}"
ENV LYRA_LLVM_BIN="/opt/lyra-llvm23/bin"
ENV RUSTUP_TOOLCHAIN="1.101.0"
```

Run `lyra` directly inside the container with your repository bind-mounted:

```sh
docker run --rm -v "$PWD:/work" -w /work lyra-cross-aarch64 \
  lyra --project /work --target aarch64-unknown-linux-gnu \
  --output /work/dist/my-app-aarch64 --preset balanced-vm --seed 42
```

Inside a `cross-rs` base image, `CARGO_TARGET_<TRIPLE>_LINKER` and `CC_<triple>` are already pre-configured for the container's cross-toolchain, and Lyra automatically forwards them.

## Cross-compiling C and C++ (`lyra cc` and `lyra cmake`)

Pass the target triple and sysroot directly to Clang inside `lyra cc`, or via a CMake toolchain file (`-DCMAKE_TOOLCHAIN_FILE=...`) in `lyra cmake`:

```sh
# Example: Linux x86-64 object from macOS ARM64 using Zig or a target sysroot
lyra cc --preset balanced-vm --seed 42 -- \
  "$LYRA_LLVM_BIN/clang" --target=x86_64-unknown-linux-musl \
  --sysroot=/path/to/musl-sysroot -O2 -c app.c -o app.o
zig cc -target x86_64-linux-musl app.o -o app
```

For Windows GNU/GNU LLVM C/C++ with an LLVM-MinGW 23.1.6 sysroot, pass `--target=x86_64-pc-windows-gnullvm --sysroot=<mingw-prefix>` to `$LYRA_LLVM_BIN/clang` / `clang++`.

## Limits and verification

- Always test cross-compiled binaries on the real target OS or matching architecture container (`docker run --platform linux/amd64 ...`, native Windows, or native Linux ARM64) before shipping.
- `--import-obfuscate` on Windows GNU / `gnullvm` Rust targets leaves imports unobfuscated (see [docs/passes.md](passes.md#import-obfuscation-contract)).
- Full-LTO (`-flto=full`) cross-linking requires an SDK prepared with `--with-lld` (`scripts/build_llvm.py --with-lld`).
- Native CI qualifies Linux x86-64 (including static `x86_64-unknown-linux-musl` Rust and C execution via `scripts/musl_smoke.py`), Linux ARM64 (including static `aarch64-unknown-linux-musl` Rust and C execution via `scripts/musl_smoke.py`), macOS ARM64, and Windows x86-64 MSVC (including CI-enforced `x86_64-pc-windows-gnullvm` UCRT Rust executable and `cdylib` smoke via `scripts/gnullvm_rust_smoke.py` plus `x86_64-pc-windows-gnullvm` UCRT and `x86_64-pc-windows-gnu` MSVCRT C/C++ Clang/PCH/wide-string suites via pinned LLVM-MinGW 23.1.6 in `scripts/setup_mingw.py`). Windows ARM64 (`aarch64-pc-windows-msvc`) SDK setup, cross-target `llc` COFF lowering, and release `.zip` packaging plumbing are wired against the pinned upstream `clang+llvm-23.1.6-aarch64-pc-windows-msvc.tar.xz` archive in `scripts/setup_ci.py` and `scripts/package_release.py`, while native Windows ARM64 runtime qualification remains pending `windows-11-arm` CI runner availability. Cross-compiled targets outside this matrix rely on the same patched LLVM 23.1.6 backend but are not a substitute for native target testing.
