#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
# Stage 2A: Seed sysroot-wpe-wali64 and cross-compile Tier 1 C/C++ deps
# (zlib, expat, libpng, libjpeg-turbo, libwebp, sqlite3, libxml2, brotli,
#  nghttp2, libpsl, openssl, freetype, fontconfig, harfbuzz) for wasm64-wali-linux-musl.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BASE_SYSROOT="$ROOT/vendor/build/sysroot-wali64"
SYSROOT="$ROOT/vendor/build/sysroot-wpe-wali64"
WASI_SDK="$ROOT/vendor/toolchain/wasi-sdk"
TC="$ROOT/wpe-wasm/toolchains"
TC_CMAKE="$TC/wpe-wali64.cmake"
CACHE_DEPS="$ROOT/vendor/webkit-browser/third_party/build-deps"
BUILD_ROOT="$ROOT/vendor/build/wpe-deps-wali64"
DL="$BUILD_ROOT/dl"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 8)}"

chmod +x "$TC/wpe-cc" "$TC/wpe-cxx"
mkdir -p "$SYSROOT/lib/pkgconfig" "$SYSROOT/share/pkgconfig" "$BUILD_ROOT" "$DL"

if [ ! -d "$CACHE_DEPS/zlib" ]; then
	CACHE_DEPS="$DL/tier1-src"
	mkdir -p "$CACHE_DEPS"
	fetch_dir() {
		local name="$1" url="$2"
		if [ ! -d "$CACHE_DEPS/$name" ]; then
			echo "==> Downloading $name"
			local f="$DL/$name.dl"
			curl -fsSL "$url" -o "$f"
			mkdir -p "$CACHE_DEPS/$name"
			case "$url" in
				*.zip) unzip -q "$f" -d "$CACHE_DEPS/$name-tmp" && mv "$CACHE_DEPS/$name-tmp/"*/* "$CACHE_DEPS/$name/" && rm -rf "$CACHE_DEPS/$name-tmp" ;;
				*) tar -xf "$f" --strip-components=1 -C "$CACHE_DEPS/$name" ;;
			esac
		fi
	}
	fetch_dir zlib "https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.xz"
	fetch_dir libpng "https://download.sourceforge.net/libpng/libpng-1.6.44.tar.xz"
	fetch_dir libjpeg-turbo "https://github.com/libjpeg-turbo/libjpeg-turbo/releases/download/3.0.4/libjpeg-turbo-3.0.4.tar.gz"
	fetch_dir libwebp "https://storage.googleapis.com/downloads.webmproject.org/releases/webp/libwebp-1.4.0.tar.gz"
	fetch_dir sqlite "https://www.sqlite.org/2025/sqlite-amalgamation-3490100.zip"
	fetch_dir libxml2 "https://download.gnome.org/sources/libxml2/2.13/libxml2-2.13.5.tar.xz"
	fetch_dir brotli "https://github.com/google/brotli/archive/refs/tags/v1.1.0.tar.gz"
	fetch_dir nghttp2 "https://github.com/nghttp2/nghttp2/releases/download/v1.64.0/nghttp2-1.64.0.tar.xz"
	fetch_dir libpsl "https://github.com/rockdaboot/libpsl/releases/download/0.21.5/libpsl-0.21.5.tar.gz"
	if [ ! -f "$CACHE_DEPS/openssl.tar.gz" ]; then
		echo "==> Downloading openssl"
		curl -fsSL "https://github.com/openssl/openssl/releases/download/openssl-3.5.0/openssl-3.5.0.tar.gz" -o "$CACHE_DEPS/openssl.tar.gz"
	fi
	fetch_dir freetype "https://download.savannah.gnu.org/releases/freetype/freetype-2.13.3.tar.xz"
	fetch_dir fontconfig "https://www.freedesktop.org/software/fontconfig/release/fontconfig-2.15.0.tar.xz"
	fetch_dir harfbuzz "https://github.com/harfbuzz/harfbuzz/releases/download/10.1.0/harfbuzz-10.1.0.tar.xz"
fi

echo "==> Seeding sysroot-wpe-wali64 from sysroot-wali64 (libc, libc++, ICU 77.1)"
rsync -a "$BASE_SYSROOT/" "$SYSROOT/"
if [ ! -f "$SYSROOT/include/linux/mman.h" ] || [ ! -f "$SYSROOT/include/asm/types.h" ]; then
	rm -rf "$SYSROOT/include/linux" "$SYSROOT/include/asm-generic" "$SYSROOT/include/asm"
	mkdir -p "$SYSROOT/include/linux" "$SYSROOT/include/asm-generic" "$SYSROOT/include/asm"
	ZIG_UAPI="$ROOT/vendor/toolchain/zig/lib/libc/include"
	if [ -d "$ZIG_UAPI/any-linux-any/linux" ]; then
		rsync -a "$ZIG_UAPI/any-linux-any/linux/" "$SYSROOT/include/linux/"
		rsync -a "$ZIG_UAPI/any-linux-any/asm-generic/" "$SYSROOT/include/asm-generic/"
		[ -d "$ZIG_UAPI/any-linux-any/asm" ] && rsync -a "$ZIG_UAPI/any-linux-any/asm/" "$SYSROOT/include/asm/"
		[ -d "$ZIG_UAPI/x86-linux-any/asm" ] && rsync -a "$ZIG_UAPI/x86-linux-any/asm/" "$SYSROOT/include/asm/"
	elif [ -d /usr/include/linux ]; then
		rsync -a /usr/include/linux/ "$SYSROOT/include/linux/"
		rsync -a /usr/include/asm-generic/ "$SYSROOT/include/asm-generic/"
		for d in /usr/include/x86_64-linux-gnu/asm /usr/include/aarch64-linux-gnu/asm /usr/include/asm; do
			[ -d "$d" ] && rsync -a "$d/" "$SYSROOT/include/asm/" && break
		done
	fi
fi

echo "==> Building libwasm64_rt_fix.a (required by wpe-cc/wpe-cxx linker invocations)"
"$TC/wpe-cc" -O2 -c "$TC/wasm64_rt_fix.c" -o "$BUILD_ROOT/wasm64_rt_fix.o"
"$WASI_SDK/bin/llvm-ar" rcs "$SYSROOT/lib/libwasm64_rt_fix.a" "$BUILD_ROOT/wasm64_rt_fix.o"

# Generate ICU pkg-config files for Meson/CMake consumers (harfbuzz, libxml2, WebKit)
cat > "$SYSROOT/lib/pkgconfig/icu-uc.pc" <<EOF
prefix=$SYSROOT
libdir=\${prefix}/lib
includedir=\${prefix}/include
Name: icu-uc
Description: International Components for Unicode: Common and Data libraries
Version: 77.1
Libs: -L\${libdir} -licuuc -licudata -lc++ -lc++abi
Cflags: -I\${includedir}
EOF
cat > "$SYSROOT/lib/pkgconfig/icu-i18n.pc" <<EOF
prefix=$SYSROOT
libdir=\${prefix}/lib
includedir=\${prefix}/include
Name: icu-i18n
Description: International Components for Unicode: Internationalization library
Version: 77.1
Requires: icu-uc
Libs: -L\${libdir} -licui18n
Cflags: -I\${includedir}
EOF
cat > "$SYSROOT/lib/pkgconfig/icu-io.pc" <<EOF
prefix=$SYSROOT
libdir=\${prefix}/lib
includedir=\${prefix}/include
Name: icu-io
Description: International Components for Unicode: Stream and I/O Library
Version: 77.1
Requires: icu-i18n
Libs: -L\${libdir} -licuio
Cflags: -I\${includedir}
EOF

# Generate Meson cross file pointing at this repo's absolute paths
cat > "$BUILD_ROOT/meson-wali64.ini" <<EOF
[binaries]
c = '$TC/wpe-cc'
cpp = '$TC/wpe-cxx'
ar = '$WASI_SDK/bin/llvm-ar'
ranlib = '$WASI_SDK/bin/llvm-ranlib'
strip = '$WASI_SDK/bin/llvm-strip'
pkg-config = '$(command -v pkg-config)'

[built-in options]
default_library = 'static'
c_args = ['-O2']
cpp_args = ['-O2']

[properties]
needs_exe_wrapper = true
pkg_config_libdir = ['$SYSROOT/lib/pkgconfig', '$SYSROOT/share/pkgconfig']
growing_stack = false
have_c99_vsnprintf = true
have_c99_snprintf = true
have_unix98_printf = true

[host_machine]
system = 'linux'
cpu_family = 'wasm64'
cpu = 'wasm64'
endian = 'little'
EOF

export CC="$TC/wpe-cc"
export CXX="$TC/wpe-cxx"
export AR="$WASI_SDK/bin/llvm-ar"
export RANLIB="$WASI_SDK/bin/llvm-ranlib"
export PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig:$SYSROOT/share/pkgconfig"
export PKG_CONFIG_PATH=""

build_cmake() {
	local name="$1" src="$2"; shift 2
	local stamp="$BUILD_ROOT/.done-$name"
	if [ -f "$stamp" ]; then echo "[$name] cached"; return; fi
	echo "==> Building $name"
	local b="$BUILD_ROOT/$name"
	rm -rf "$b"
	cmake -S "$src" -B "$b" -G Ninja \
		-DCMAKE_TOOLCHAIN_FILE="$TC_CMAKE" \
		-DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_INSTALL_PREFIX="$SYSROOT" \
		-DCMAKE_INSTALL_LIBDIR=lib \
		-DBUILD_SHARED_LIBS=OFF \
		"$@" > "$BUILD_ROOT/$name.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/$name.log"; exit 1; }
	ninja -C "$b" -j "$JOBS" install >> "$BUILD_ROOT/$name.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/$name.log"; exit 1; }
	touch "$stamp"
	echo "[$name] OK"
}

# 1. zlib (build static target only)
if [ ! -f "$BUILD_ROOT/.done-zlib" ]; then
	echo "==> Building zlib"
	rm -rf "$BUILD_ROOT/zlib"
	cmake -S "$CACHE_DEPS/zlib" -B "$BUILD_ROOT/zlib" -G Ninja \
		-DCMAKE_TOOLCHAIN_FILE="$TC_CMAKE" -DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_INSTALL_PREFIX="$SYSROOT" -DCMAKE_INSTALL_LIBDIR=lib \
		-DZLIB_BUILD_EXAMPLES=OFF -DZLIB_BUILD_TESTING=OFF \
		> "$BUILD_ROOT/zlib.log" 2>&1
	ninja -C "$BUILD_ROOT/zlib" -j "$JOBS" zlibstatic >> "$BUILD_ROOT/zlib.log" 2>&1
	cp -f "$BUILD_ROOT/zlib/libz.a" "$SYSROOT/lib/libz.a"
	cp -f "$CACHE_DEPS/zlib/zlib.h" "$BUILD_ROOT/zlib/zconf.h" "$SYSROOT/include/"
	cp -f "$BUILD_ROOT/zlib/zlib.pc" "$SYSROOT/lib/pkgconfig/zlib.pc"
	touch "$BUILD_ROOT/.done-zlib"
	echo "[zlib] OK"
fi

# 2. expat (needed by fontconfig & wayland)
if [ ! -f "$BUILD_ROOT/.done-expat" ]; then
	if [ ! -d "$DL/expat-2.6.4" ]; then
		curl -fsSL "https://github.com/libexpat/libexpat/releases/download/R_2_6_4/expat-2.6.4.tar.xz" -o "$DL/expat.tar.xz"
		tar -xf "$DL/expat.tar.xz" -C "$DL"
	fi
	build_cmake expat "$DL/expat-2.6.4" -DEXPAT_BUILD_TOOLS=OFF -DEXPAT_BUILD_EXAMPLES=OFF -DEXPAT_BUILD_TESTS=OFF -DEXPAT_BUILD_DOCS=OFF -DEXPAT_SHARED_LIBS=OFF
fi

# 3. libpng
build_cmake libpng "$CACHE_DEPS/libpng" -DPNG_SHARED=OFF -DPNG_TESTS=OFF -DPNG_TOOLS=OFF -DPNG_HARDWARE_OPTIMIZATIONS=OFF

# 4. libjpeg-turbo
build_cmake libjpeg-turbo "$CACHE_DEPS/libjpeg-turbo" -DENABLE_SHARED=OFF -DENABLE_STATIC=ON -DWITH_SIMD=OFF -DWITH_TURBOJPEG=OFF

# 5. libwebp
build_cmake libwebp "$CACHE_DEPS/libwebp" \
	-DWEBP_BUILD_ANIM_UTILS=OFF -DWEBP_BUILD_CWEBP=OFF -DWEBP_BUILD_DWEBP=OFF \
	-DWEBP_BUILD_GIF2WEBP=OFF -DWEBP_BUILD_IMG2WEBP=OFF -DWEBP_BUILD_VWEBP=OFF \
	-DWEBP_BUILD_WEBPINFO=OFF -DWEBP_BUILD_LIBWEBPMUX=ON -DWEBP_BUILD_WEBPMUX=OFF \
	-DWEBP_BUILD_EXTRAS=OFF -DWEBP_ENABLE_SIMD=OFF

# 6. sqlite3 (amalgamation)
if [ ! -f "$BUILD_ROOT/.done-sqlite3" ]; then
	echo "==> Building sqlite3"
	mkdir -p "$BUILD_ROOT/sqlite3"
	"$CC" -O2 -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_JSON1 \
		-DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_UNLOCK_NOTIFY \
		-c "$CACHE_DEPS/sqlite/sqlite3.c" -o "$BUILD_ROOT/sqlite3/sqlite3.o"
	"$AR" rcs "$SYSROOT/lib/libsqlite3.a" "$BUILD_ROOT/sqlite3/sqlite3.o"
	cp -f "$CACHE_DEPS/sqlite/sqlite3.h" "$CACHE_DEPS/sqlite/sqlite3ext.h" "$SYSROOT/include/"
	cat > "$SYSROOT/lib/pkgconfig/sqlite3.pc" <<EOF
prefix=$SYSROOT
libdir=\${prefix}/lib
includedir=\${prefix}/include
Name: SQLite
Description: SQL database engine
Version: 3.49.1
Libs: -L\${libdir} -lsqlite3
Cflags: -I\${includedir}
EOF
	touch "$BUILD_ROOT/.done-sqlite3"
	echo "[sqlite3] OK"
fi

# 7. libxml2
build_cmake libxml2 "$CACHE_DEPS/libxml2" \
	-DLIBXML2_WITH_PYTHON=OFF -DLIBXML2_WITH_TESTS=OFF -DLIBXML2_WITH_PROGRAMS=OFF \
	-DLIBXML2_WITH_LZMA=OFF -DLIBXML2_WITH_ICONV=OFF -DLIBXML2_WITH_ICU=ON \
	-DLIBXML2_WITH_ZLIB=ON -DLIBXML2_WITH_HTTP=OFF -DLIBXML2_WITH_FTP=OFF -DLIBXML2_WITH_THREADS=ON

# 8. brotli
build_cmake brotli "$CACHE_DEPS/brotli" -DBROTLI_DISABLE_TESTS=ON -DBROTLI_BUNDLED_MODE=OFF

# 9. nghttp2
build_cmake nghttp2 "$CACHE_DEPS/nghttp2" -DENABLE_LIB_ONLY=ON -DBUILD_STATIC_LIBS=ON -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF

# 10. libpsl (Meson)
if [ ! -f "$BUILD_ROOT/.done-libpsl" ]; then
	echo "==> Building libpsl"
	rm -rf "$BUILD_ROOT/libpsl"
	meson setup "$BUILD_ROOT/libpsl" "$CACHE_DEPS/libpsl" \
		--cross-file "$BUILD_ROOT/meson-wali64.ini" \
		--prefix "$SYSROOT" --libdir lib \
		-Druntime=libicu -Dbuiltin=true -Dtests=false \
		> "$BUILD_ROOT/libpsl.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libpsl.log"; exit 1; }
	ninja -C "$BUILD_ROOT/libpsl" -j "$JOBS" install >> "$BUILD_ROOT/libpsl.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libpsl.log"; exit 1; }
	touch "$BUILD_ROOT/.done-libpsl"
	echo "[libpsl] OK"
fi

# 11. OpenSSL (pure-C linux-generic64 for wasm64 LP64, fresh unpack from tarball)
if [ ! -f "$BUILD_ROOT/.done-openssl" ]; then
	echo "==> Building openssl"
	rm -rf "$BUILD_ROOT/openssl"
	mkdir -p "$BUILD_ROOT/openssl"
	tar -xf "$CACHE_DEPS/openssl.tar.gz" --strip-components=1 -C "$BUILD_ROOT/openssl"
	(
		cd "$BUILD_ROOT/openssl"
		./Configure linux-generic64 \
			no-asm no-shared no-dso no-engine no-tests no-apps no-docs no-ui-console no-afalgeng no-async \
			--prefix="$SYSROOT" --libdir=lib \
			CC="$CC" AR="$AR" RANLIB="$RANLIB" CFLAGS="-O2" \
			> "$BUILD_ROOT/openssl.log" 2>&1
		make -j "$JOBS" build_libs >> "$BUILD_ROOT/openssl.log" 2>&1
		make install_dev >> "$BUILD_ROOT/openssl.log" 2>&1
	) || { tail -n 40 "$BUILD_ROOT/openssl.log"; exit 1; }
	touch "$BUILD_ROOT/.done-openssl"
	echo "[openssl] OK"
fi

# 12. freetype
build_cmake freetype "$CACHE_DEPS/freetype" \
	-DFT_DISABLE_BZIP2=ON -DFT_DISABLE_HARFBUZZ=ON -DFT_DISABLE_BROTLI=OFF \
	-DFT_REQUIRE_ZLIB=ON -DFT_REQUIRE_PNG=ON

# 13. fontconfig (Meson)
if [ ! -f "$BUILD_ROOT/.done-fontconfig" ]; then
	echo "==> Building fontconfig"
	rm -rf "$BUILD_ROOT/fontconfig"
	meson setup "$BUILD_ROOT/fontconfig" "$CACHE_DEPS/fontconfig" \
		--cross-file "$BUILD_ROOT/meson-wali64.ini" \
		--prefix "$SYSROOT" --libdir lib \
		-Ddefault-fonts-dirs=/usr/share/fonts -Dcache-dir=/tmp/fc-cache \
		-Ddoc=disabled -Dtests=disabled -Dtools=disabled -Dcache-build=disabled -Dnls=disabled \
		> "$BUILD_ROOT/fontconfig.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/fontconfig.log"; exit 1; }
	ninja -C "$BUILD_ROOT/fontconfig" -j "$JOBS" install >> "$BUILD_ROOT/fontconfig.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/fontconfig.log"; exit 1; }
	touch "$BUILD_ROOT/.done-fontconfig"
	echo "[fontconfig] OK"
fi

# 14. harfbuzz (Meson: builds libharfbuzz.a + libharfbuzz-icu.a + .pc files cleanly)
if [ ! -f "$BUILD_ROOT/.done-harfbuzz" ]; then
	echo "==> Building harfbuzz"
	rm -rf "$BUILD_ROOT/harfbuzz"
	meson setup "$BUILD_ROOT/harfbuzz" "$CACHE_DEPS/harfbuzz" \
		--cross-file "$BUILD_ROOT/meson-wali64.ini" \
		--prefix "$SYSROOT" --libdir lib \
		-Dfreetype=enabled -Dicu=enabled -Dglib=disabled -Dgobject=disabled \
		-Dcairo=disabled -Dtests=disabled -Ddocs=disabled -Dutilities=disabled \
		-Dbenchmark=disabled -Dintrospection=disabled -Dcpp_args="-O2 -DHB_NO_PRAGMA_GCC_DIAGNOSTIC_ERROR -Wno-unused-template" \
		> "$BUILD_ROOT/harfbuzz.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/harfbuzz.log"; exit 1; }
	ninja -C "$BUILD_ROOT/harfbuzz" -j "$JOBS" install >> "$BUILD_ROOT/harfbuzz.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/harfbuzz.log"; exit 1; }
	touch "$BUILD_ROOT/.done-harfbuzz"
	echo "[harfbuzz] OK"
fi

echo "=== TIER 1 WPE DEPS COMPLETE ==="
ls -lh "$SYSROOT/lib/"*.a
