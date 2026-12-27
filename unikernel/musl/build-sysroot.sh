#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Build a wasm64 musl sysroot from an extracted musl source tree, which it changes:
#
#   MUSL_SRC=... OBJ=... SYSROOT=... build-sysroot.sh
#
#   CLANG, AR, RANLIB   LLVM 22's (default: from PATH)
#   ZIG                 also build libcompiler_rt.a, from its library
#   PIC=1               position-independent code, for programs that the kernel
#                       loads at any address of its memory (wasm-ld -pie)
#
# Output: $SYSROOT/{include,lib/libc.a,lib/libcompiler_rt.a}, and where a program starts: lib/crt0.o
# in the kernel's image, lib/crt0_program.o in a file, lib/crt0_fork.o in a file if it uses fork().
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
uk="$(dirname "$here")"
: "${MUSL_SRC:?}" "${OBJ:?}" "${SYSROOT:?}"
clang="${CLANG:-clang}"
ar="${AR:-llvm-ar}"
ranlib="${RANLIB:-llvm-ranlib}"
mkdir -p "$OBJ" "$SYSROOT/include" "$SYSROOT/lib"
OBJ="$(cd "$OBJ" && pwd)"
SYSROOT="$(cd "$SYSROOT" && pwd)"
MUSL_SRC="$(cd "$MUSL_SRC" && pwd)"

# arch/wasm64: aarch64's ABI headers under ours.
copy_tree() {
	mkdir -p "$2"
	cp -R "$1/." "$2/"
	chmod -R u+w "$2"
}
rm -rf "$MUSL_SRC/arch/wasm64"
copy_tree "$MUSL_SRC/arch/aarch64" "$MUSL_SRC/arch/wasm64"
copy_tree "$here/arch/wasm64" "$MUSL_SRC/arch/wasm64"
for sub in process thread setjmp signal string time; do
	rm -rf "$MUSL_SRC/src/$sub/wasm64"
	copy_tree "$here/src/$sub/wasm64" "$MUSL_SRC/src/$sub/wasm64"
done
# Assembled below, with flags of its own.
rm -f "$MUSL_SRC/src/setjmp/wasm64/wasm_throw_longjmp.S"
python3 "$here/patch-musl.py" "$MUSL_SRC"

target=(--target=wasm64-unknown-unknown)
eh=(-mexception-handling -mllvm -wasm-use-legacy-eh=false)
features=(-matomics -mbulk-memory -msimd128 -mrelaxed-simd -mtail-call -mextended-const
	"${eh[@]}" -mllvm -wasm-enable-sjlj)
zig_pic=()
if [ "${PIC:-0}" = 1 ]; then
	# Every symbol is the program's own, so nothing needs a GOT entry, and its TLS block is
	# at a fixed offset from the thread pointer.
	features+=(-fPIE -ftls-model=local-exec)
	zig_pic=(-fPIC)
fi
clang_include="$("$clang" -print-resource-dir)/include"

(
	cd "$OBJ"
	CC="$clang" AR="$ar" RANLIB="$ranlib" \
	CFLAGS="${target[*]} -O3 -ffunction-sections -fdata-sections ${features[*]} -isystem $clang_include -fno-builtin -Wno-shift-op-parentheses -Wno-bitwise-op-parentheses -Wno-logical-op-parentheses -Wno-string-plus-int -Wno-dangling-else -Wno-unknown-pragmas -Wno-ignored-attributes" \
	"$MUSL_SRC/configure" --target=wasm64-unknown-unknown --prefix="$SYSROOT" \
		--disable-shared --enable-static --with-malloc=oldmalloc --disable-wrapper
	make -j"${JOBS:-$(getconf _NPROCESSORS_ONLN)}" lib/libc.a
	make install-headers install-libs
)

# The first functions of programs, and what libc.a has besides musl: what those in files share, the
# adapters between the forms of main() and the throw of longjmp().
cp "$uk/include/kw_unikernel.h" "$uk/include/vfork_call.h" "$SYSROOT/include/"
crt_cc() {
	"$clang" "${target[@]}" -O2 "${features[@]}" -nostdinc -isystem "$SYSROOT/include" \
		-isystem "$clang_include" -c "$1" -o "$2"
}
for crt0 in crt0 crt0_program crt0_fork; do
	crt_cc "$uk/crt/$crt0.c" "$SYSROOT/lib/$crt0.o"
done
for object in run_program main_void main_envp; do
	crt_cc "$uk/crt/$object.c" "$OBJ/$object.o"
done
"$clang" "${target[@]}" "${eh[@]}" -c "$here/src/setjmp/wasm64/wasm_throw_longjmp.S" \
	-o "$OBJ/wasm_throw_longjmp.o"
"$ar" rcs "$SYSROOT/lib/libc.a" "$OBJ"/{run_program,main_void,main_envp,wasm_throw_longjmp}.o

# compiler-rt: the 128-bit helpers of printf() and libm.
if [ -n "${ZIG:-}" ]; then
	zig_lib="$("$ZIG" env | sed -n 's/.*\.lib_dir = "\([^"]*\)".*/\1/p' | head -n 1)"
	rm -rf "$OBJ/zig-rt"
	mkdir -p "$OBJ/zig-rt"
	cp "$zig_lib/compiler_rt.zig" "$OBJ/zig-rt/"
	copy_tree "$zig_lib/compiler_rt" "$OBJ/zig-rt/compiler_rt"
	# LLVM's soft-float comparisons return i32 on wasm64; Zig 0.15 returned c_long
	# (Zig 0.16+ returns i32 directly and removed the isAARCH64() branch).
	python3 - "$OBJ/zig-rt/compiler_rt/comparef.zig" <<'PYEOF'
import sys
p = sys.argv[1]
s = open(p).read()
old = "else if (builtin.cpu.arch.isAARCH64())"
if old in s:
    open(p, "w").write(s.replace(old, "else if (builtin.cpu.arch.isAARCH64() or builtin.cpu.arch == .wasm64)", 1))
PYEOF
	ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$OBJ/zig-cache}" \
	ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$OBJ/zig-local}" \
	"$ZIG" build-lib -target wasm64-freestanding \
		-mcpu mvp+atomics+bulk_memory+sign_ext+nontrapping_fptoint+mutable_globals \
		-OReleaseSmall ${zig_pic[@]+"${zig_pic[@]}"} \
		-femit-bin="$SYSROOT/lib/libcompiler_rt.a" "$OBJ/zig-rt/compiler_rt.zig"
fi
