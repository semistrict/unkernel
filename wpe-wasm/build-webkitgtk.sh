#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
# Configure, build, and install WebKitGTK 6.0 (GTK4 + Skia CPU + Wayland)
# for wasm64-wali-linux-musl (wali64).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/vendor/src/wpe-webkit"
BUILD="$ROOT/vendor/build/webkitgtk-wali64"
SYSROOT="$ROOT/vendor/build/sysroot-wpe-wali64"
HOST_BIN="$ROOT/vendor/build/wpe-deps-wali64/host/bin"

export PATH="$HOST_BIN:/opt/homebrew/opt/bison/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$PATH"
export PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig:$SYSROOT/share/pkgconfig"
export PKG_CONFIG_PATH=""

JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 8)}"
MODE="${1:-all}"
GLIB_RES="$(command -v glib-compile-resources)"

if [ "$MODE" = "configure" ] || [ "$MODE" = "all" ]; then
	mkdir -p "$BUILD"
	cmake -S "$SRC" -B "$BUILD" -G Ninja \
		-DCMAKE_TOOLCHAIN_FILE="$ROOT/wpe-wasm/toolchains/wpe-wali64.cmake" \
		-DPORT=GTK \
		-DUSE_GTK4=ON \
		-DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_INSTALL_PREFIX="$SYSROOT" \
		-DCMAKE_INSTALL_LIBDIR=lib \
		-DCMAKE_C_FLAGS="-O2 -Wno-unused-command-line-argument" \
		-DCMAKE_CXX_FLAGS="-O2 -Wno-unused-command-line-argument" \
		-DENABLE_WAYLAND_TARGET=ON \
		-DENABLE_X11_TARGET=OFF \
		-DUSE_SKIA=ON \
		-DUSE_SYSTEM_MALLOC=ON \
		-DENABLE_C_LOOP=ON \
		-DENABLE_JIT=OFF \
		-DENABLE_DFG_JIT=OFF \
		-DENABLE_FTL_JIT=OFF \
		-DENABLE_WEBASSEMBLY=OFF \
		-DENABLE_SAMPLING_PROFILER=OFF \
		-DENABLE_MINIBROWSER=ON \
		-DENABLE_GPU_PROCESS=OFF \
		-DENABLE_WEBGL=OFF \
		-DENABLE_SPELLCHECK=OFF \
		-DUSE_GBM=OFF \
		-DUSE_LIBDRM=OFF \
		-DUSE_ATK=OFF \
		-DUSE_LIBBACKTRACE=OFF \
		-DENABLE_BUBBLEWRAP_SANDBOX=OFF \
		-DENABLE_INTROSPECTION=OFF \
		-DENABLE_DOCUMENTATION=OFF \
		-DENABLE_JOURNALD_LOG=OFF \
		-DUSE_GSTREAMER=OFF \
		-DGLIB_COMPILE_RESOURCES_EXECUTABLE="$GLIB_RES" \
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
	ninja -C "$BUILD" -j"$JOBS" WebKit WebKitWebProcess WebKitNetworkProcess MiniBrowser
fi
