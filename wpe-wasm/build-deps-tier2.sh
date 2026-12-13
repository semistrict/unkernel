#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
# Stage 2B: Cross-compile Tier 2 WPE WebKit 2.52.4 deps for wasm64-wali-linux-musl:
#   pcre2, libffi (typed wasm64), glib 2.82, glib-networking (OpenSSL),
#   libsoup 3.6, libgpg-error, libgcrypt, libtasn1, libxkbcommon, libepoxy,
#   host wayland-scanner + libwayland-client + wayland-protocols.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SYSROOT="$ROOT/vendor/build/sysroot-wpe-wali64"
WASI_SDK="$ROOT/vendor/toolchain/wasi-sdk"
TC="$ROOT/wpe-wasm/toolchains"
TC_CMAKE="$TC/wpe-wali64.cmake"
BUILD_ROOT="$ROOT/vendor/build/wpe-deps-wali64"
MESON_CROSS="$BUILD_ROOT/meson-wali64.ini"
DL="$BUILD_ROOT/dl"
HOST_PREFIX="$BUILD_ROOT/host"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 8)}"
sedi() { if [ "$(uname -s)" = "Darwin" ]; then sed -i '' "$@"; else sed -i "$@"; fi; }

mkdir -p "$DL" "$HOST_PREFIX/bin"
export CC="$TC/wpe-cc"
export CXX="$TC/wpe-cxx"
export AR="$WASI_SDK/bin/llvm-ar"
export RANLIB="$WASI_SDK/bin/llvm-ranlib"
export PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig:$SYSROOT/share/pkgconfig"
export PKG_CONFIG_PATH=""
export PATH="$HOST_PREFIX/bin:/opt/homebrew/opt/bison/bin:$PATH"

# 0. wasm64 runtime fixes (__atomic_*, __*tf2, __wrap___wali_startup)
if [ ! -f "$SYSROOT/lib/libwasm64_rt_fix.a" ] || [ "$TC/wasm64_rt_fix.c" -nt "$SYSROOT/lib/libwasm64_rt_fix.a" ]; then
	echo "==> Building libwasm64_rt_fix.a"
	"$CC" -O2 -c "$TC/wasm64_rt_fix.c" -o "$BUILD_ROOT/wasm64_rt_fix.o"
	"$AR" rcs "$SYSROOT/lib/libwasm64_rt_fix.a" "$BUILD_ROOT/wasm64_rt_fix.o"
fi

fetch_unpack() {
	local name="$1" url="$2" dir="$3"
	if [ ! -d "$DL/$dir" ]; then
		echo "==> Downloading $name"
		local ext="${url##*.}"
		local tarf="$DL/$name.tar.$ext"
		curl -fsSL "$url" -o "$tarf"
		tar -xf "$tarf" -C "$DL"
	fi
}

# 1. pcre2 (required by GLib)
if [ ! -f "$BUILD_ROOT/.done-pcre2" ]; then
	fetch_unpack pcre2 "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.44/pcre2-10.44.tar.bz2" "pcre2-10.44"
	echo "==> Building pcre2"
	rm -rf "$BUILD_ROOT/pcre2"
	cmake -S "$DL/pcre2-10.44" -B "$BUILD_ROOT/pcre2" -G Ninja \
		-DCMAKE_TOOLCHAIN_FILE="$TC_CMAKE" -DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_INSTALL_PREFIX="$SYSROOT" -DCMAKE_INSTALL_LIBDIR=lib \
		-DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON \
		-DPCRE2_BUILD_PCRE2_8=ON -DPCRE2_SUPPORT_JIT=OFF \
		-DPCRE2_BUILD_PCRE2GREP=OFF -DPCRE2_BUILD_TESTS=OFF \
		> "$BUILD_ROOT/pcre2.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/pcre2.log"; exit 1; }
	ninja -C "$BUILD_ROOT/pcre2" -j "$JOBS" install >> "$BUILD_ROOT/pcre2.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/pcre2.log"; exit 1; }
	touch "$BUILD_ROOT/.done-pcre2"
	echo "[pcre2] OK"
fi

# 2. Strictly-typed wasm64 libffi (supports GLib/GObject signal marshaling with exact call_indirect signatures)
if [ ! -f "$BUILD_ROOT/.done-libffi" ]; then
	echo "==> Building typed wasm64 libffi"
	mkdir -p "$BUILD_ROOT/libffi"
	cat > "$SYSROOT/include/ffi.h" <<'EOF'
#ifndef LIBFFI_H
#define LIBFFI_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef uint64_t ffi_arg;
typedef int64_t ffi_sarg;
typedef enum { FFI_OK = 0, FFI_BAD_TYPEDEF = 1, FFI_BAD_ABI = 2, FFI_BAD_ARGTYPE = 3 } ffi_status;
typedef enum { FFI_DEFAULT_ABI = 1 } ffi_abi;
#define FFI_TYPE_VOID       0
#define FFI_TYPE_INT        1
#define FFI_TYPE_FLOAT      2
#define FFI_TYPE_DOUBLE     3
#define FFI_TYPE_LONGDOUBLE 4
#define FFI_TYPE_UINT8      5
#define FFI_TYPE_SINT8      6
#define FFI_TYPE_UINT16     7
#define FFI_TYPE_SINT16     8
#define FFI_TYPE_UINT32     9
#define FFI_TYPE_SINT32     10
#define FFI_TYPE_UINT64     11
#define FFI_TYPE_SINT64     12
#define FFI_TYPE_STRUCT     13
#define FFI_TYPE_POINTER    14
typedef struct _ffi_type {
	size_t size;
	unsigned short alignment;
	unsigned short type;
	struct _ffi_type **elements;
} ffi_type;
typedef struct {
	ffi_abi abi;
	unsigned nargs;
	ffi_type **arg_types;
	ffi_type *rtype;
	unsigned bytes;
	unsigned flags;
} ffi_cif;
extern ffi_type ffi_type_void;
extern ffi_type ffi_type_uint8, ffi_type_sint8;
extern ffi_type ffi_type_uint16, ffi_type_sint16;
extern ffi_type ffi_type_uint32, ffi_type_sint32;
extern ffi_type ffi_type_uint64, ffi_type_sint64;
extern ffi_type ffi_type_float, ffi_type_double, ffi_type_longdouble;
extern ffi_type ffi_type_pointer;
#define ffi_type_uchar  ffi_type_uint8
#define ffi_type_schar  ffi_type_sint8
#define ffi_type_ushort ffi_type_uint16
#define ffi_type_sshort ffi_type_sint16
#define ffi_type_uint   ffi_type_uint32
#define ffi_type_sint   ffi_type_sint32
#define ffi_type_ulong  ffi_type_uint64
#define ffi_type_slong  ffi_type_sint64
#define FFI_FN(f) ((void (*)(void))(f))
ffi_status ffi_prep_cif(ffi_cif *cif, ffi_abi abi, unsigned int nargs, ffi_type *rtype, ffi_type **atypes);
ffi_status ffi_prep_cif_var(ffi_cif *cif, ffi_abi abi, unsigned int nfixedargs, unsigned int ntotalargs, ffi_type *rtype, ffi_type **atypes);
void ffi_call(ffi_cif *cif, void (*fn)(void), void *rvalue, void **avalue);
typedef struct { ffi_cif *cif; void (*fun)(ffi_cif*, void*, void**, void*); void *user_data; } ffi_closure;
void *ffi_closure_alloc(size_t size, void **code);
void ffi_closure_free(void *writable);
ffi_status ffi_prep_closure_loc(ffi_closure *closure, ffi_cif *cif, void (*fun)(ffi_cif*, void*, void**, void*), void *user_data, void *codeloc);
#ifdef __cplusplus
}
#endif
#endif
EOF
	python3 - "$BUILD_ROOT/libffi/ffi_wasm64.c" <<'PYEOF'
import sys, itertools

out = ["""#include <ffi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

ffi_type ffi_type_void       = { 0, 1, FFI_TYPE_VOID, NULL };
ffi_type ffi_type_uint8      = { 1, 1, FFI_TYPE_UINT8, NULL };
ffi_type ffi_type_sint8      = { 1, 1, FFI_TYPE_SINT8, NULL };
ffi_type ffi_type_uint16     = { 2, 2, FFI_TYPE_UINT16, NULL };
ffi_type ffi_type_sint16     = { 2, 2, FFI_TYPE_SINT16, NULL };
ffi_type ffi_type_uint32     = { 4, 4, FFI_TYPE_UINT32, NULL };
ffi_type ffi_type_sint32     = { 4, 4, FFI_TYPE_SINT32, NULL };
ffi_type ffi_type_uint64     = { 8, 8, FFI_TYPE_UINT64, NULL };
ffi_type ffi_type_sint64     = { 8, 8, FFI_TYPE_SINT64, NULL };
ffi_type ffi_type_float      = { 4, 4, FFI_TYPE_FLOAT, NULL };
ffi_type ffi_type_double     = { 8, 8, FFI_TYPE_DOUBLE, NULL };
ffi_type ffi_type_longdouble = { 16, 16, FFI_TYPE_LONGDOUBLE, NULL };
ffi_type ffi_type_pointer    = { 8, 8, FFI_TYPE_POINTER, NULL };

ffi_status ffi_prep_cif(ffi_cif *cif, ffi_abi abi, unsigned int nargs, ffi_type *rtype, ffi_type **atypes) {
	if (!cif || !rtype) return FFI_BAD_TYPEDEF;
	cif->abi = abi; cif->nargs = nargs; cif->rtype = rtype; cif->arg_types = atypes; cif->bytes = 0; cif->flags = 0;
	return FFI_OK;
}
ffi_status ffi_prep_cif_var(ffi_cif *cif, ffi_abi abi, unsigned int nfixedargs, unsigned int ntotalargs, ffi_type *rtype, ffi_type **atypes) {
	(void)nfixedargs;
	return ffi_prep_cif(cif, abi, ntotalargs, rtype, atypes);
}
void *ffi_closure_alloc(size_t size, void **code) {
	void *p = calloc(1, size ? size : sizeof(ffi_closure));
	if (code) *code = p;
	return p;
}
void ffi_closure_free(void *writable) { free(writable); }
ffi_status ffi_prep_closure_loc(ffi_closure *closure, ffi_cif *cif, void (*fun)(ffi_cif*, void*, void**, void*), void *user_data, void *codeloc) {
	(void)codeloc;
	if (!closure) return FFI_BAD_TYPEDEF;
	closure->cif = cif; closure->fun = fun; closure->user_data = user_data;
	return FFI_OK;
}

/* Kind codes: 0=void, 1=i32, 2=i64, 3=f64, 4=f32 */
static int kind_of(const ffi_type *t) {
	switch (t->type) {
	case FFI_TYPE_VOID: return 0;
	case FFI_TYPE_UINT8: case FFI_TYPE_SINT8:
	case FFI_TYPE_UINT16: case FFI_TYPE_SINT16:
	case FFI_TYPE_UINT32: case FFI_TYPE_SINT32:
	case FFI_TYPE_INT: return 1;
	case FFI_TYPE_UINT64: case FFI_TYPE_SINT64:
	case FFI_TYPE_POINTER: return 2;
	case FFI_TYPE_DOUBLE: return 3;
	case FFI_TYPE_FLOAT: return 4;
	default: return 2;
	}
}
static uint32_t read_i32(const ffi_type *t, const void *p) {
	switch (t->type) {
	case FFI_TYPE_UINT8: return *(const uint8_t *)p;
	case FFI_TYPE_SINT8: return (uint32_t)(int32_t)*(const int8_t *)p;
	case FFI_TYPE_UINT16: return *(const uint16_t *)p;
	case FFI_TYPE_SINT16: return (uint32_t)(int32_t)*(const int16_t *)p;
	default: return *(const uint32_t *)p;
	}
}
static uint64_t read_i64(const void *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static double read_f64(const void *p) { double v; memcpy(&v, p, 8); return v; }
static float read_f32(const void *p) { float v; memcpy(&v, p, 4); return v; }

void ffi_call(ffi_cif *cif, void (*fn)(void), void *rvalue, void **avalue) {
	unsigned n = cif->nargs;
	int rk = kind_of(cif->rtype);
	uint32_t a32[16] = {0}; uint64_t a64[16] = {0}; double af64[16] = {0}; float af32[16] = {0};
	uint64_t key = (uint64_t)rk;
	for (unsigned i = 0; i < n && i < 16; i++) {
		int k = kind_of(cif->arg_types[i]);
		key = (key << 3) | (uint64_t)k;
		if (k == 1) a32[i] = read_i32(cif->arg_types[i], avalue[i]);
		else if (k == 2) a64[i] = read_i64(avalue[i]);
		else if (k == 3) af64[i] = read_f64(avalue[i]);
		else if (k == 4) af32[i] = read_f32(avalue[i]);
	}
	uint64_t key_n = ((uint64_t)n << 56) | key;
	switch (key_n) {
"""]

c_types = {0: "void", 1: "uint32_t", 2: "uint64_t", 3: "double", 4: "float"}
arg_arr = {1: "a32", 2: "a64", 3: "af64", 4: "af32"}
seen = set()

def emit_case(rk, aks):
	key = rk
	for k in aks:
		key = (key << 3) | k
	kn = (len(aks) << 56) | key
	if kn in seen: return
	seen.add(kn)
	rt = c_types[rk]
	plist = ", ".join(c_types[k] for k in aks) if aks else "void"
	alist = ", ".join(f"{arg_arr[k]}[{i}]" for i, k in enumerate(aks))
	call = f"(({rt} (*)({plist}))fn)({alist})"
	if rk == 0:
		body = f"{call}; break;"
	elif rk == 1:
		body = f"uint32_t r = {call}; if (rvalue) *(ffi_arg *)rvalue = r; break;"
	elif rk == 2:
		body = f"uint64_t r = {call}; if (rvalue) *(ffi_arg *)rvalue = r; break;"
	elif rk == 3:
		body = f"double r = {call}; if (rvalue) *(double *)rvalue = r; break;"
	else:
		body = f"float r = {call}; if (rvalue) *(float *)rvalue = r; break;"
	out.append(f"\tcase 0x{kn:x}ULL: {{ {body} }}\n")

# All i32/i64 combinations for 0..6 args across void/i32/i64/f64 returns
for rk in (0, 1, 2, 3):
	for n in range(0, 7):
		for aks in itertools.product((1, 2), repeat=n):
			emit_case(rk, aks)
# All Wayland/GObject (ptr, ptr, ...) callbacks with 7..10 i32/i64 args (wl_output.geometry, wp_presentation, xdg_*, etc.)
for n in (7, 8, 9, 10):
	for tail in itertools.product((1, 2), repeat=n - 2):
		emit_case(0, (2, 2) + tail)
for rk in (1, 2):
	for n in (7, 8):
		emit_case(rk, (2,) * n)
		for pos in range(n):
			aks = [2] * n; aks[pos] = 1
			emit_case(rk, tuple(aks))
for rk in (0, 1, 2, 3):
	for aks in [
		(2, 3, 2), (2, 3, 3, 2), (2, 3, 3, 3, 2), (2, 3, 3, 3, 3, 2),
		(2, 1, 3, 3, 2), (2, 2, 3, 3, 2), (2, 3, 1, 2), (2, 4, 2), (2, 4, 4, 2),
		# 11..12-arg Wayland events (all i32 after (data, obj))
		(2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1),
		(2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1),
	]:
		emit_case(rk, aks)

out.append("""\tdefault:
		fprintf(stderr, "libffi-wasm64: unsupported signature nargs=%u rk=%d key=0x%llx\\n", n, rk, (unsigned long long)key_n);
		abort();
	}
}
""")
with open(sys.argv[1], "w") as f:
	f.write("".join(out))
PYEOF
	"$CC" -O2 -c "$BUILD_ROOT/libffi/ffi_wasm64.c" -o "$BUILD_ROOT/libffi/ffi_wasm64.o"
	"$AR" rcs "$SYSROOT/lib/libffi.a" "$BUILD_ROOT/libffi/ffi_wasm64.o"
	cat > "$SYSROOT/lib/pkgconfig/libffi.pc" <<EOF
prefix=$SYSROOT
libdir=\${prefix}/lib
includedir=\${prefix}/include
Name: libffi
Description: Foreign Function Interface (wasm64 typed)
Version: 3.4.6
Libs: -L\${libdir} -lffi
Cflags: -I\${includedir}
EOF
	touch "$BUILD_ROOT/.done-libffi"
	echo "[libffi] OK"
fi

# 3. GLib 2.82.4 (libglib, libgobject, libgio, libgmodule, libgthread)
if [ ! -f "$BUILD_ROOT/.done-glib" ]; then
	fetch_unpack glib "https://download.gnome.org/sources/glib/2.82/glib-2.82.4.tar.xz" "glib-2.82.4"
	# On LP64 variadic syscall(__NR_futex, ...), pass G_MUTEX_STATE_CONTENDED as 8-byte gsize to match futex varargs.
	sedi 's/(gsize) FUTEX_WAIT_PRIVATE, G_MUTEX_STATE_CONTENDED,/(gsize) FUTEX_WAIT_PRIVATE, (gsize) G_MUTEX_STATE_CONTENDED,/g' "$DL/glib-2.82.4/glib/gthread-posix.c"
	echo "==> Building glib 2.82.4"
	rm -rf "$BUILD_ROOT/glib"
	meson setup "$BUILD_ROOT/glib" "$DL/glib-2.82.4" \
		--cross-file "$MESON_CROSS" \
		--prefix "$SYSROOT" --libdir lib \
		-Dtests=false -Dinstalled_tests=false -Dnls=disabled \
		-Dselinux=disabled -Dlibmount=disabled -Dxattr=false \
		-Dsysprof=disabled -Dman-pages=disabled -Ddocumentation=false \
		-Dintrospection=disabled -Dlibelf=disabled -Dglib_assert=false \
		-Dc_args="-O2 -D__kernel_time_t=long" \
		> "$BUILD_ROOT/glib.log" 2>&1 || { tail -n 50 "$BUILD_ROOT/glib.log"; exit 1; }
	ninja -C "$BUILD_ROOT/glib" -j "$JOBS" install >> "$BUILD_ROOT/glib.log" 2>&1 || { tail -n 50 "$BUILD_ROOT/glib.log"; exit 1; }
	touch "$BUILD_ROOT/.done-glib"
	echo "[glib] OK"
fi

# 4. glib-networking 2.80.1 (OpenSSL TLS backend for GIO / libsoup3, built as static libgioopenssl.a)
if [ ! -f "$BUILD_ROOT/.done-glib-networking" ]; then
	fetch_unpack glib-networking "https://download.gnome.org/sources/glib-networking/2.80/glib-networking-2.80.1.tar.xz" "glib-networking-2.80.1"
	echo "==> Building glib-networking 2.80.1 (OpenSSL static)"
	sedi 's/module = static_library(/module = shared_module(/g' "$DL/glib-networking-2.80.1/tls/openssl/meson.build"
	rm -rf "$BUILD_ROOT/glib-networking"
	meson setup "$BUILD_ROOT/glib-networking" "$DL/glib-networking-2.80.1" \
		--cross-file "$MESON_CROSS" \
		--prefix "$SYSROOT" --libdir lib \
		-Dopenssl=enabled -Dgnutls=disabled -Dlibproxy=disabled -Dgnome_proxy=disabled \
		-Dinstalled_tests=false \
		> "$BUILD_ROOT/glib-networking.log" 2>&1 || { tail -n 50 "$BUILD_ROOT/glib-networking.log"; exit 1; }
	ninja -C "$BUILD_ROOT/glib-networking" -j "$JOBS" tls/base/libtlsbase.a tls/openssl/libgioopenssl.a >> "$BUILD_ROOT/glib-networking.log" 2>&1 || { tail -n 50 "$BUILD_ROOT/glib-networking.log"; exit 1; }
	# Repack as non-thin archives so wasm-ld can link them outside the meson build dir
	rm -f "$SYSROOT/lib/libtlsbase.a" "$SYSROOT/lib/libgioopenssl.a"
	"$AR" rcs "$SYSROOT/lib/libtlsbase.a" "$BUILD_ROOT/glib-networking/tls/base/libtlsbase.a.p/"*.o
	"$AR" rcs "$SYSROOT/lib/libgioopenssl.a" "$BUILD_ROOT/glib-networking/tls/openssl/libgioopenssl."*.p/*.o
	touch "$BUILD_ROOT/.done-glib-networking"
	echo "[glib-networking] OK"
fi

# 5. libsoup 3.6.1 (HTTP/1.1 + HTTP/2 for WPENetworkProcess)
if [ ! -f "$BUILD_ROOT/.done-libsoup" ]; then
	fetch_unpack libsoup "https://download.gnome.org/sources/libsoup/3.6/libsoup-3.6.1.tar.xz" "libsoup-3.6.1"
	sedi 's/^Requires\.private:/Requires:/g' "$SYSROOT/lib/pkgconfig/libbrotlidec.pc" "$SYSROOT/lib/pkgconfig/libbrotlienc.pc" 2>/dev/null || true
	echo "==> Building libsoup 3.6.1"
	rm -rf "$BUILD_ROOT/libsoup"
	meson setup "$BUILD_ROOT/libsoup" "$DL/libsoup-3.6.1" \
		--cross-file "$MESON_CROSS" \
		--prefix "$SYSROOT" --libdir lib \
		-Dgssapi=disabled -Dntlm=disabled -Dbrotli=enabled -Dtls_check=false \
		-Dtests=false -Dvapi=disabled -Dintrospection=disabled -Ddocs=disabled -Dsysprof=disabled \
		> "$BUILD_ROOT/libsoup.log" 2>&1 || { tail -n 50 "$BUILD_ROOT/libsoup.log"; exit 1; }
	ninja -C "$BUILD_ROOT/libsoup" -j "$JOBS" install >> "$BUILD_ROOT/libsoup.log" 2>&1 || { tail -n 50 "$BUILD_ROOT/libsoup.log"; exit 1; }
	touch "$BUILD_ROOT/.done-libsoup"
	echo "[libsoup] OK"
fi

# 6. libtasn1 4.19.0
if [ ! -f "$BUILD_ROOT/.done-libtasn1" ]; then
	fetch_unpack libtasn1 "https://ftp.gnu.org/gnu/libtasn1/libtasn1-4.19.0.tar.gz" "libtasn1-4.19.0"
	echo "==> Building libtasn1 4.19.0"
	rm -rf "$BUILD_ROOT/libtasn1"
	mkdir -p "$BUILD_ROOT/libtasn1"
	(
		cd "$BUILD_ROOT/libtasn1"
		"$DL/libtasn1-4.19.0/configure" --host=x86_64-unknown-linux-musl --prefix="$SYSROOT" \
			--disable-shared --enable-static --disable-doc \
			CC="$CC" AR="$AR" RANLIB="$RANLIB" CFLAGS="-O2" \
			> "$BUILD_ROOT/libtasn1.log" 2>&1
		make -j "$JOBS" -C lib install >> "$BUILD_ROOT/libtasn1.log" 2>&1
	) || { tail -n 40 "$BUILD_ROOT/libtasn1.log"; exit 1; }
	touch "$BUILD_ROOT/.done-libtasn1"
	echo "[libtasn1] OK"
fi

# 7. libgpg-error 1.51 + libgcrypt 1.11.0 (WebCrypto in WPE WebKit)
if [ ! -f "$BUILD_ROOT/.done-libgpg-error" ]; then
	fetch_unpack libgpg-error "https://gnupg.org/ftp/gcrypt/libgpg-error/libgpg-error-1.51.tar.bz2" "libgpg-error-1.51"
	echo "==> Building libgpg-error 1.51"
	rm -rf "$BUILD_ROOT/libgpg-error"
	mkdir -p "$BUILD_ROOT/libgpg-error"
	# Write explicit 40-byte lock-obj-pub header for LP64 musl wasm64 (sizeof(pthread_mutex_t)==40).
	# Override gen-lock-obj.sh so make never parses wasm64 .o files and emits empty _priv[].
	cat > "$DL/libgpg-error-1.51/src/gen-lock-obj.sh" <<'GENLOCK'
#!/bin/sh
cat <<'EOF'
## lock-obj-pub.x86_64-pc-linux-musl.h
typedef struct
{
  long _vers;
  union {
    volatile char _priv[40];
    long _x_align;
    long *_xp_align;
  } u;
} gpgrt_lock_t;

#define GPGRT_LOCK_INITIALIZER {1,{{0,0,0,0,0,0,0,0, \
                                    0,0,0,0,0,0,0,0, \
                                    0,0,0,0,0,0,0,0, \
                                    0,0,0,0,0,0,0,0, \
                                    0,0,0,0,0,0,0,0}}}
EOF
GENLOCK
	chmod +x "$DL/libgpg-error-1.51/src/gen-lock-obj.sh"
	"$DL/libgpg-error-1.51/src/gen-lock-obj.sh" > "$DL/libgpg-error-1.51/src/syscfg/lock-obj-pub.linux-musl.h"
	cp -f "$DL/libgpg-error-1.51/src/syscfg/lock-obj-pub.linux-musl.h" \
		"$DL/libgpg-error-1.51/src/syscfg/lock-obj-pub.x86_64-pc-linux-musl.h"
	(
		cd "$BUILD_ROOT/libgpg-error"
		"$DL/libgpg-error-1.51/configure" --host=x86_64-pc-linux-musl --build=x86_64-pc-linux-gnu --prefix="$SYSROOT" \
			--disable-shared --enable-static --disable-doc --disable-nls --disable-tests \
			CC="$CC" AR="$AR" RANLIB="$RANLIB" CFLAGS="-O2" \
			> "$BUILD_ROOT/libgpg-error.log" 2>&1
		make -j "$JOBS" -C src install >> "$BUILD_ROOT/libgpg-error.log" 2>&1
	) || { tail -n 40 "$BUILD_ROOT/libgpg-error.log"; exit 1; }
	grep -q '_priv\[40\]' "$SYSROOT/include/gpg-error.h"
	touch "$BUILD_ROOT/.done-libgpg-error"
	echo "[libgpg-error] OK"
fi

if [ ! -f "$BUILD_ROOT/.done-libgcrypt" ]; then
	fetch_unpack libgcrypt "https://gnupg.org/ftp/gcrypt/libgcrypt/libgcrypt-1.11.0.tar.bz2" "libgcrypt-1.11.0"
	echo "==> Building libgcrypt 1.11.0"
	rm -rf "$BUILD_ROOT/libgcrypt"
	mkdir -p "$BUILD_ROOT/libgcrypt"
	(
		cd "$BUILD_ROOT/libgcrypt"
		"$DL/libgcrypt-1.11.0/configure" --host=x86_64-pc-linux-musl --prefix="$SYSROOT" \
			--disable-shared --enable-static --disable-asm --disable-doc \
			--with-libgpg-error-prefix="$SYSROOT" \
			CC="$CC" AR="$AR" RANLIB="$RANLIB" CFLAGS="-O2" \
			> "$BUILD_ROOT/libgcrypt.log" 2>&1
		make -j "$JOBS" -C compat >> "$BUILD_ROOT/libgcrypt.log" 2>&1
		make -j "$JOBS" -C mpi >> "$BUILD_ROOT/libgcrypt.log" 2>&1
		make -j "$JOBS" -C cipher >> "$BUILD_ROOT/libgcrypt.log" 2>&1
		make -j "$JOBS" -C random >> "$BUILD_ROOT/libgcrypt.log" 2>&1
		make -j "$JOBS" -C src install >> "$BUILD_ROOT/libgcrypt.log" 2>&1
	) || { tail -n 40 "$BUILD_ROOT/libgcrypt.log"; exit 1; }
	touch "$BUILD_ROOT/.done-libgcrypt"
	echo "[libgcrypt] OK"
fi

# 8. libxkbcommon 1.7.0
if [ ! -f "$BUILD_ROOT/.done-libxkbcommon" ]; then
	fetch_unpack libxkbcommon "https://xkbcommon.org/download/libxkbcommon-1.7.0.tar.xz" "libxkbcommon-1.7.0"
	echo "==> Building libxkbcommon 1.7.0"
	rm -rf "$BUILD_ROOT/libxkbcommon"
	meson setup "$BUILD_ROOT/libxkbcommon" "$DL/libxkbcommon-1.7.0" \
		--cross-file "$MESON_CROSS" \
		--prefix "$SYSROOT" --libdir lib \
		-Denable-x11=false -Denable-wayland=false -Denable-docs=false \
		-Denable-tools=false -Denable-xkbregistry=false \
		> "$BUILD_ROOT/libxkbcommon.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libxkbcommon.log"; exit 1; }
	ninja -C "$BUILD_ROOT/libxkbcommon" -j "$JOBS" install >> "$BUILD_ROOT/libxkbcommon.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libxkbcommon.log"; exit 1; }
	touch "$BUILD_ROOT/.done-libxkbcommon"
	echo "[libxkbcommon] OK"
fi

# 9. libepoxy 1.5.10 (GL/EGL dispatch headers + lib for WPE WebKit)
if [ ! -f "$BUILD_ROOT/.done-libepoxy" ]; then
	fetch_unpack libepoxy "https://github.com/anholt/libepoxy/archive/refs/tags/1.5.10.tar.gz" "libepoxy-1.5.10"
	ANGLE_INC="$ROOT/vendor/src/wpe-webkit/Source/ThirdParty/ANGLE/include"
	if [ -d "$ANGLE_INC/EGL" ]; then
		cp -R "$ANGLE_INC/EGL" "$ANGLE_INC/KHR" "$ANGLE_INC/GLES2" "$ANGLE_INC/GLES3" "$SYSROOT/include/"
		cat > "$SYSROOT/lib/pkgconfig/egl.pc" <<EOF
prefix=$SYSROOT
includedir=\${prefix}/include
Name: egl
Description: Khronos EGL headers
Version: 1.5
Cflags: -I\${includedir}
EOF
	fi
	echo "==> Building libepoxy 1.5.10"
	rm -rf "$BUILD_ROOT/libepoxy"
	meson setup "$BUILD_ROOT/libepoxy" "$DL/libepoxy-1.5.10" \
		--cross-file "$MESON_CROSS" \
		--prefix "$SYSROOT" --libdir lib \
		-Degl=yes -Dglx=no -Dx11=false -Dtests=false -Ddocs=false \
		> "$BUILD_ROOT/libepoxy.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libepoxy.log"; exit 1; }
	ninja -C "$BUILD_ROOT/libepoxy" -j "$JOBS" install >> "$BUILD_ROOT/libepoxy.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libepoxy.log"; exit 1; }
	touch "$BUILD_ROOT/.done-libepoxy"
	echo "[libepoxy] OK"
fi

# 10. Wayland 1.23.1 (host wayland-scanner + cross libwayland-client) + wayland-protocols 1.38
if [ ! -f "$BUILD_ROOT/.done-wayland" ]; then
	fetch_unpack wayland "https://gitlab.freedesktop.org/wayland/wayland/-/releases/1.23.1/downloads/wayland-1.23.1.tar.xz" "wayland-1.23.1"
	if [ ! -x "$HOST_PREFIX/bin/wayland-scanner" ]; then
		echo "==> Building host wayland-scanner"
		rm -rf "$BUILD_ROOT/wayland-host"
		env -u CC -u CXX -u AR -u RANLIB -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_PATH \
			meson setup "$BUILD_ROOT/wayland-host" "$DL/wayland-1.23.1" \
			--prefix "$HOST_PREFIX" --libdir lib \
			-Dlibraries=false -Dscanner=true -Ddocumentation=false -Dtests=false -Ddtd_validation=false \
			> "$BUILD_ROOT/wayland-host.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/wayland-host.log"; exit 1; }
		ninja -C "$BUILD_ROOT/wayland-host" -j "$JOBS" install >> "$BUILD_ROOT/wayland-host.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/wayland-host.log"; exit 1; }
	fi
	echo "==> Building cross wayland 1.23.1"
	WSPC="$(find "$HOST_PREFIX" -name 'wayland-scanner.pc' | head -n 1)"
	mkdir -p "$HOST_PREFIX/lib/pkgconfig"
	[ -n "$WSPC" ] && cp -f "$WSPC" "$HOST_PREFIX/lib/pkgconfig/wayland-scanner.pc" 2>/dev/null || true
	cp -f "$HOST_PREFIX/lib/pkgconfig/wayland-scanner.pc" "$SYSROOT/lib/pkgconfig/wayland-scanner.pc"
	rm -rf "$BUILD_ROOT/wayland"
	meson setup "$BUILD_ROOT/wayland" "$DL/wayland-1.23.1" \
		--cross-file "$MESON_CROSS" \
		--build.pkg-config-path "$HOST_PREFIX/lib/pkgconfig" \
		--prefix "$SYSROOT" --libdir lib \
		-Dlibraries=true -Dscanner=false -Ddocumentation=false -Dtests=false -Ddtd_validation=false \
		> "$BUILD_ROOT/wayland.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/wayland.log"; exit 1; }
	ninja -C "$BUILD_ROOT/wayland" -j "$JOBS" install >> "$BUILD_ROOT/wayland.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/wayland.log"; exit 1; }
	touch "$BUILD_ROOT/.done-wayland"
	echo "[wayland] OK"
fi

if [ ! -f "$BUILD_ROOT/.done-wayland-protocols" ]; then
	fetch_unpack wayland-protocols "https://gitlab.freedesktop.org/wayland/wayland-protocols/-/releases/1.38/downloads/wayland-protocols-1.38.tar.xz" "wayland-protocols-1.38"
	echo "==> Installing wayland-protocols 1.38"
	rm -rf "$BUILD_ROOT/wayland-protocols"
	meson setup "$BUILD_ROOT/wayland-protocols" "$DL/wayland-protocols-1.38" \
		--cross-file "$MESON_CROSS" \
		--prefix "$SYSROOT" --libdir lib -Dtests=false \
		> "$BUILD_ROOT/wayland-protocols.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/wayland-protocols.log"; exit 1; }
	ninja -C "$BUILD_ROOT/wayland-protocols" -j "$JOBS" install >> "$BUILD_ROOT/wayland-protocols.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/wayland-protocols.log"; exit 1; }
	touch "$BUILD_ROOT/.done-wayland-protocols"
	echo "[wayland-protocols] OK"
fi

echo "=== TIER 2 WPE DEPS COMPLETE ==="
ls -lh "$SYSROOT/lib/"*.a
