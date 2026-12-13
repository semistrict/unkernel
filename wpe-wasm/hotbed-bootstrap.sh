#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
# Bootstrap a Linux x86_64 hotbed workspace for building WPE/WebKitGTK 6.0 + GNOME Web (Epiphany) on wali64.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLCHAIN="$ROOT/vendor/toolchain"
SRC="$ROOT/vendor/src"
BUILD="$ROOT/vendor/build"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 16)}"

mkdir -p "$TOOLCHAIN" "$SRC" "$BUILD"

echo "==> 1. Installing Linux host build packages"
if command -v apt-get >/dev/null 2>&1; then
	SUDO=""
	[ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"
	if ! command -v gperf >/dev/null 2>&1 || ! command -v sassc >/dev/null 2>&1 || ! command -v meson >/dev/null 2>&1 || ! command -v glib-compile-resources >/dev/null 2>&1; then
		$SUDO apt-get update -qq
		$SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
			cmake ninja-build meson pkg-config python3 python3-pip ruby perl \
			bison flex gperf libglib2.0-dev-bin sassc gettext itstool \
			desktop-file-utils ccache rsync curl xz-utils bzip2 zstd unzip git \
			clang lld llvm g++ make libexpat1-dev libxml2-utils libjson-perl \
			>/dev/null
	fi
fi

echo "==> 2. Installing wasi-sdk 34.0 (clang 23.1.0 + wasm-ld)"
if [ ! -x "$TOOLCHAIN/wasi-sdk/bin/clang" ]; then
	curl -fsSL "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-34/wasi-sdk-34.0-x86_64-linux.tar.gz" \
		-o "$BUILD/wasi-sdk.tar.gz"
	rm -rf "$TOOLCHAIN/wasi-sdk"
	mkdir -p "$TOOLCHAIN/wasi-sdk"
	tar -xf "$BUILD/wasi-sdk.tar.gz" --strip-components=1 -C "$TOOLCHAIN/wasi-sdk"
	rm -f "$BUILD/wasi-sdk.tar.gz"
fi
"$TOOLCHAIN/wasi-sdk/bin/clang" --version | head -n 1

echo "==> 3. Installing Zig (for compiler_rt + libc++/libc++abi + Linux UAPI)"
if ! command -v zig >/dev/null 2>&1 && [ ! -x "$TOOLCHAIN/zig/zig" ]; then
	ZIG_URL="$(python3 -c '
import json, urllib.request
idx = json.loads(urllib.request.urlopen("https://ziglang.org/download/index.json").read())
for k in ["0.16.0", "0.15.2", "master"]:
    if k in idx and "x86_64-linux" in idx[k]:
        print(idx[k]["x86_64-linux"]["tarball"])
        break
')"
	echo "Downloading $ZIG_URL"
	curl -fsSL "$ZIG_URL" -o "$BUILD/zig.tar.xz"
	rm -rf "$TOOLCHAIN/zig"
	mkdir -p "$TOOLCHAIN/zig"
	tar -xf "$BUILD/zig.tar.xz" --strip-components=1 -C "$TOOLCHAIN/zig"
	rm -f "$BUILD/zig.tar.xz"
fi
if [ -x "$TOOLCHAIN/zig/zig" ]; then
	export PATH="$TOOLCHAIN/zig:$PATH"
fi
zig version

echo "==> 4. Building patched Binaryen (wasm-opt --spill-pointers + --fpcast-emu)"
BINARYEN_SHA="e100f018f2f5f84592e3a512a46bc5c83a596d60"
if [ ! -x "$BUILD/binaryen/bin/wasm-opt" ]; then
	if [ ! -d "$SRC/binaryen/.git" ] || [ "$(git -C "$SRC/binaryen" rev-parse HEAD 2>/dev/null || true)" != "$BINARYEN_SHA" ]; then
		rm -rf "$SRC/binaryen"
		mkdir -p "$SRC/binaryen"
		git -C "$SRC/binaryen" init -q
		git -C "$SRC/binaryen" remote add origin https://github.com/WebAssembly/binaryen.git
		git -C "$SRC/binaryen" fetch --depth 1 origin "$BINARYEN_SHA"
		git -C "$SRC/binaryen" checkout -q FETCH_HEAD
	fi
	if ! git -C "$SRC/binaryen" diff --quiet; then
		echo "binaryen already patched"
	elif [ -f "$ROOT/bun-wasm/patches/binaryen-wasm64-spill.patch" ]; then
		git -C "$SRC/binaryen" apply "$ROOT/bun-wasm/patches/binaryen-wasm64-spill.patch"
	fi
	HOST_CC="$(command -v /usr/bin/clang || command -v /usr/bin/cc || command -v cc)"
	HOST_CXX="$(command -v /usr/bin/clang++ || command -v /usr/bin/c++ || command -v c++)"
	rm -rf "$BUILD/binaryen"
	cmake -S "$SRC/binaryen" -B "$BUILD/binaryen" -G Ninja \
		-DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=OFF -DENABLE_WERROR=OFF \
		-DCMAKE_C_COMPILER="$HOST_CC" -DCMAKE_CXX_COMPILER="$HOST_CXX" \
		> "$BUILD/binaryen.log" 2>&1 || { tail -n 40 "$BUILD/binaryen.log"; exit 1; }
	ninja -C "$BUILD/binaryen" -j "$JOBS" wasm-opt >> "$BUILD/binaryen.log" 2>&1 || { tail -n 40 "$BUILD/binaryen.log"; exit 1; }
fi
"$BUILD/binaryen/bin/wasm-opt" --version

echo "==> 5. Fetching WebKit 2.52.4 (aec9d2ad958) and applying wali64 patch"
if [ ! -d "$SRC/wpe-webkit/.git" ]; then
	rm -rf "$SRC/wpe-webkit"
	mkdir -p "$SRC/wpe-webkit"
	git -C "$SRC/wpe-webkit" init -q
	git -C "$SRC/wpe-webkit" remote add origin https://github.com/WebKit/WebKit.git
	git -C "$SRC/wpe-webkit" fetch --depth 1 --filter=blob:none origin aec9d2ad958e716ab4bca4bf03007e6edac7323f
	git -C "$SRC/wpe-webkit" checkout -q FETCH_HEAD
fi
git -C "$SRC/wpe-webkit" checkout -- .
git -C "$SRC/wpe-webkit" apply "$ROOT/wpe-wasm/patches/wpe-webkit-wali64.patch"

echo "=== HOTBED BOOTSTRAP COMPLETE ==="
