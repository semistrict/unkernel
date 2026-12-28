#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Build musl libc (static libc.a + sysroot headers) for wasm64-unkernel.
#
# Output: $KW_BUILD/unikernel/sysroot/{include,lib/libc.a,lib/crt0.o}
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
. "$root/kernel/tools/env.sh"

MUSL_VERSION=1.2.5
MUSL_URL="https://musl.libc.org/releases/musl-${MUSL_VERSION}.tar.gz"
MUSL_SHA256=a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4

out="${KW_UNIKERNEL_OUT:-$build/unikernel}"
sysroot="$out/sysroot"
src="$vendor/src/musl-${MUSL_VERSION}-wasm64"
obj="$out/musl-build"
jobs="${JOBS:-$(nproc)}"

clang_bin="${CLANG:-}"
if [ -z "$clang_bin" ]; then
	for c in "$vendor/toolchain/bin/clang" /usr/lib/llvm-22/bin/clang "$(command -v clang-22 || true)" "$(command -v clang || true)"; do
		if [ -n "$c" ] && [ -x "$c" ]; then
			clang_bin="$c"
			break
		fi
	done
fi
ar_bin="${LLVM_AR:-$(dirname "$clang_bin")/llvm-ar}"
ranlib_bin="${LLVM_RANLIB:-$(dirname "$clang_bin")/llvm-ranlib}"
[ -x "$ar_bin" ] || ar_bin="$(command -v llvm-ar)"
[ -x "$ranlib_bin" ] || ranlib_bin="$(command -v llvm-ranlib)"

if [ ! -f "$src/Makefile" ]; then
	fetch_verified "$MUSL_URL" "$vendor/downloads/musl-${MUSL_VERSION}.tar.gz" "$MUSL_SHA256"
	rm -rf "$src.tmp"
	mkdir -p "$src.tmp"
	tar xzf "$vendor/downloads/musl-${MUSL_VERSION}.tar.gz" --strip-components=1 -C "$src.tmp"
	mv "$src.tmp" "$src"
fi

MUSL_SRC="$src" OBJ="$obj" SYSROOT="$sysroot" CLANG="$clang_bin" AR="$ar_bin" RANLIB="$ranlib_bin" \
	ZIG="${zig:-}" JOBS="$jobs" "$here/build-sysroot.sh"

echo "unikernel musl sysroot ready: $sysroot (libc.a $(du -h "$sysroot/lib/libc.a" | cut -f1))"
