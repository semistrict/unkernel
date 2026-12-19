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

# Populate arch/wasm64 from aarch64 ABI headers + our wasm64 overrides.
rm -rf "$src/arch/wasm64"
mkdir -p "$src/arch/wasm64"
cp -a "$src/arch/aarch64/." "$src/arch/wasm64/"
cp -a "$here/arch/wasm64/." "$src/arch/wasm64/"

# Install our wasm64 thread/setjmp/signal/string implementations.
for sub in thread setjmp signal string; do
	rm -rf "$src/src/$sub/wasm64"
	mkdir -p "$src/src/$sub/wasm64"
	cp -a "$here/src/$sub/wasm64/." "$src/src/$sub/wasm64/"
done
# wasm_throw_longjmp.S is assembled explicitly below with EH flags.
rm -f "$src/src/setjmp/wasm64/wasm_throw_longjmp.S"

# Let musl's configure recognize wasm64* targets.
if ! grep -q 'wasm64\*' "$src/configure"; then
	python3 - "$src/configure" << 'PYEOF'
import sys
p = sys.argv[1]
s = open(p).read()
needle = "aarch64*) ARCH=aarch64 ;;"
assert needle in s, "could not find aarch64 case in musl configure"
s = s.replace(needle, needle + "\nwasm64*) ARCH=wasm64 ;;", 1)
open(p, "w").write(s)
PYEOF
fi

mkdir -p "$obj"
clang_res="$("$clang_bin" -print-resource-dir)"
WASM_FEATURES="-matomics -mbulk-memory -msimd128 -mrelaxed-simd -mtail-call -mextended-const -mexception-handling -mllvm -wasm-enable-sjlj -mllvm -wasm-use-legacy-eh=false"
CFLAGS_WASM64="--target=wasm64-unknown-unknown -O3 $WASM_FEATURES -isystem $clang_res/include -fno-builtin -Wno-shift-op-parentheses -Wno-bitwise-op-parentheses -Wno-logical-op-parentheses -Wno-string-plus-int -Wno-dangling-else -Wno-unknown-pragmas -Wno-ignored-attributes"

(
	cd "$obj"
	CC="$clang_bin" \
	AR="$ar_bin" \
	RANLIB="$ranlib_bin" \
	CFLAGS="$CFLAGS_WASM64" \
	"$src/configure" \
		--target=wasm64-unknown-unknown \
		--prefix="$sysroot" \
		--disable-shared \
		--enable-static \
		--with-malloc=oldmalloc \
		--disable-wrapper
	make -j"$jobs" lib/libc.a
	make install-headers install-libs
)

# Expose sigsetjmp as a macro calling __sigsetjmp_save + setjmp so LLVM lowers
# sigsetjmp call sites into Wasm EH try_table in the caller's stack frame.
python3 - "$sysroot/include/setjmp.h" << 'PYEOF'
import sys
p = sys.argv[1]
s = open(p).read()
marker = "void __sigsetjmp_save(sigjmp_buf, int);"
if marker not in s:
	needle = "int sigsetjmp (sigjmp_buf, int) __setjmp_attr;"
	assert needle in s, "could not find sigsetjmp declaration in setjmp.h"
	replacement = (
		needle + "\n"
		"void __sigsetjmp_save(sigjmp_buf, int);\n"
		"#define sigsetjmp(buf, save) (__sigsetjmp_save((buf), (save)), setjmp((buf)))"
	)
	s = s.replace(needle, replacement, 1)
	open(p, "w").write(s)
PYEOF

# Install kw_unikernel.h, compile crt0.o, and archive main adapters + Wasm EH throw helper into libc.a.
cp "$root/unikernel/include/kw_unikernel.h" "$sysroot/include/kw_unikernel.h"
"$clang_bin" --target=wasm64-unknown-unknown -O2 $WASM_FEATURES -nostdinc \
	-isystem "$sysroot/include" \
	-c "$root/unikernel/crt/crt0.c" \
	-o "$sysroot/lib/crt0.o"
"$clang_bin" --target=wasm64-unknown-unknown -O2 $WASM_FEATURES -nostdinc \
	-isystem "$sysroot/include" \
	-c "$root/unikernel/crt/main_void.c" \
	-o "$obj/main_void.o"
"$clang_bin" --target=wasm64-unknown-unknown -O2 $WASM_FEATURES -nostdinc \
	-isystem "$sysroot/include" \
	-c "$root/unikernel/crt/main_envp.c" \
	-o "$obj/main_envp.o"
"$clang_bin" --target=wasm64-unknown-unknown -mexception-handling -mllvm -wasm-use-legacy-eh=false \
	-c "$here/src/setjmp/wasm64/wasm_throw_longjmp.S" \
	-o "$obj/wasm_throw_longjmp.o"
"$ar_bin" rcs "$sysroot/lib/libc.a" "$obj/main_void.o" "$obj/main_envp.o" "$obj/wasm_throw_longjmp.o"

# Build wasm64 compiler-rt (128-bit float/int helpers used by musl printf/math)
if [ -n "${zig:-}" ] && [ -x "$zig" ]; then
	zig_lib="$("$zig" env | sed -n 's/.*\.lib_dir = "\([^"]*\)".*/\1/p' | head -1)"
	if [ -f "$zig_lib/compiler_rt.zig" ]; then
		"$zig" build-lib -target wasm64-freestanding \
			-mcpu mvp+bulk_memory+sign_ext+nontrapping_fptoint+mutable_globals \
			-OReleaseSmall -femit-bin="$sysroot/lib/libcompiler_rt.a" \
			"$zig_lib/compiler_rt.zig"
	fi
fi

echo "unikernel musl sysroot ready: $sysroot (libc.a $(du -h "$sysroot/lib/libc.a" | cut -f1))"
