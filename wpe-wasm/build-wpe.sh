#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
# Configure & build WPE WebKit 2.52.4 (WPEPlatform 2.0 + Skia + Wayland/Headless + MiniBrowser)
# for wasm64-wali-linux-musl (wali64).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/vendor/src/wpe-webkit"
BUILD="$ROOT/vendor/build/wpe-webkit-wali64"
SYSROOT="$ROOT/vendor/build/sysroot-wpe-wali64"
HOST_BIN="$ROOT/vendor/build/wpe-deps-wali64/host/bin"

export PATH="/opt/homebrew/opt/bison/bin:$HOST_BIN:/opt/homebrew/bin:/usr/bin:/bin:$PATH"
export PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig:$SYSROOT/share/pkgconfig"
export PKG_CONFIG_PATH=""

JOBS="${JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || nproc || echo 8)}"
MODE="${1:-all}"

if [ "$MODE" = "configure" ] || [ "$MODE" = "all" ]; then
	mkdir -p "$BUILD"
	cmake -S "$SRC" -B "$BUILD" -G Ninja \
		-DCMAKE_TOOLCHAIN_FILE="$ROOT/wpe-wasm/toolchains/wpe-wali64.cmake" \
		-DPORT=WPE \
		-DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_INSTALL_PREFIX=/usr \
		-DCMAKE_C_FLAGS="-O2 -Wno-unused-command-line-argument" \
		-DCMAKE_CXX_FLAGS="-O2 -Wno-unused-command-line-argument" \
		-DUSE_SKIA=ON \
		-DUSE_SYSTEM_MALLOC=ON \
		-DENABLE_C_LOOP=ON \
		-DENABLE_JIT=OFF \
		-DENABLE_DFG_JIT=OFF \
		-DENABLE_FTL_JIT=OFF \
		-DENABLE_WEBASSEMBLY=OFF \
		-DENABLE_SAMPLING_PROFILER=OFF \
		-DENABLE_WPE_PLATFORM=ON \
		-DENABLE_WPE_PLATFORM_HEADLESS=ON \
		-DENABLE_WPE_PLATFORM_WAYLAND=ON \
		-DENABLE_WPE_PLATFORM_DRM=OFF \
		-DENABLE_WPE_LEGACY_API=OFF \
		-DENABLE_WPE_QT_API=OFF \
		-DENABLE_MINIBROWSER=ON \
		-DENABLE_GPU_PROCESS=OFF \
		-DENABLE_WEBGL=OFF \
		-DUSE_GBM=OFF \
		-DUSE_LIBDRM=OFF \
		-DUSE_ATK=OFF \
		-DUSE_LIBBACKTRACE=OFF \
		-DENABLE_BUBBLEWRAP_SANDBOX=OFF \
		-DENABLE_INTROSPECTION=OFF \
		-DENABLE_DOCUMENTATION=OFF \
		-DENABLE_JOURNALD_LOG=OFF \
		-DUSE_GSTREAMER=OFF \
		-DGLIB_COMPILE_RESOURCES_EXECUTABLE=/opt/homebrew/bin/glib-compile-resources \
		-DENABLE_VIDEO=OFF \
		-DENABLE_WEB_AUDIO=OFF \
		-DENABLE_MEDIA_STREAM=OFF \
		-DENABLE_MEDIA_RECORDER=OFF \
		-DENABLE_MEDIA_SESSION=OFF \
		-DENABLE_WEB_CODECS=OFF \
		-DENABLE_WEB_RTC=OFF \
		-DENABLE_SPEECH_SYNTHESIS=OFF \
		-DENABLE_GAMEPAD=OFF \
		-DENABLE_XSLT=OFF \
		-DENABLE_PDFJS=OFF \
		-DENABLE_WEBDRIVER=OFF \
		-DENABLE_WEBDRIVER_BIDI=OFF \
		-DENABLE_MHTML=OFF \
		-DENABLE_NOTIFICATIONS=OFF \
		-DUSE_AVIF=OFF \
		-DUSE_JPEGXL=OFF \
		-DUSE_LCMS=OFF \
		-DUSE_WOFF2=OFF \
		-DUSE_LIBHYPHEN=OFF \
		-DUSE_SYSPROF_CAPTURE=OFF \
		-DENABLE_API_TESTS=OFF \
		-DENABLE_LAYOUT_TESTS=OFF
fi

if [ "$MODE" = "build" ] || [ "$MODE" = "all" ]; then
	ninja -C "$BUILD" -j"$JOBS" MiniBrowser WPEWebProcess WPENetworkProcess
fi

if [ "$MODE" = "dist" ] || [ "$MODE" = "build" ] || [ "$MODE" = "all" ]; then
	DIST="$ROOT/vendor/build/wpe-wali64-dist"
	mkdir -p "$DIST"
	WOPT=(
		"$ROOT/vendor/build/binaryen/bin/wasm-opt"
		--enable-memory64 --enable-threads --enable-bulk-memory --enable-sign-ext
		--enable-nontrapping-float-to-int --enable-mutable-globals --enable-simd
		--enable-multivalue --enable-reference-types --enable-tail-call
		--fpcast-emu --pass-arg=max-func-params@40 --strip-debug
	)
	"${WOPT[@]}" "$BUILD/bin/MiniBrowser" -o "$DIST/MiniBrowser" &
	P1=$!
	"${WOPT[@]}" "$BUILD/bin/WPENetworkProcess" -o "$DIST/WPENetworkProcess" &
	P2=$!
	"${WOPT[@]}" --spill-pointers "$BUILD/bin/WPEWebProcess" -o "$DIST/WPEWebProcess" &
	P3=$!
	wait "$P1" && wait "$P2" && wait "$P3"
	chmod 755 "$DIST/MiniBrowser" "$DIST/WPENetworkProcess" "$DIST/WPEWebProcess"
	ls -lh "$DIST/MiniBrowser" "$DIST/WPENetworkProcess" "$DIST/WPEWebProcess"
fi
