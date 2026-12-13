#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
# Cross-compile GTK4 + libadwaita + WebKitGTK 6.0 + GNOME Web (Epiphany 47.2)
# dependencies for wasm64-wali-linux-musl (wali64).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SYSROOT="$ROOT/vendor/build/sysroot-wpe-wali64"
WASI_SDK="$ROOT/vendor/toolchain/wasi-sdk"
TC="$ROOT/wpe-wasm/toolchains"
TC_CMAKE="$TC/wpe-wali64.cmake"
CACHE_DEPS="$ROOT/vendor/webkit-browser/third_party/build-deps"
BUILD_ROOT="$ROOT/vendor/build/wpe-deps-wali64"
MESON_CROSS="$BUILD_ROOT/meson-wali64.ini"
DL="$BUILD_ROOT/dl"
HOST_PREFIX="$BUILD_ROOT/host"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 8)}"
sedi() { if [ "$(uname -s)" = "Darwin" ]; then sed -i '' "$@"; else sed -i "$@"; fi; }
[ -d "$CACHE_DEPS/harfbuzz" ] || CACHE_DEPS="$DL/tier1-src"

mkdir -p "$DL" "$HOST_PREFIX/bin"
export CC="$TC/wpe-cc"
export CXX="$TC/wpe-cxx"
export AR="$WASI_SDK/bin/llvm-ar"
export RANLIB="$WASI_SDK/bin/llvm-ranlib"
export PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig:$SYSROOT/share/pkgconfig"
export PKG_CONFIG_PATH=""
export PATH="$HOST_PREFIX/bin:/opt/homebrew/opt/bison/bin:/opt/homebrew/bin:$PATH"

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

# Ensure host glib tools are pinned in a cross-file overlay so meson never executes wasm64 host binaries
MESON_GTK_CROSS="$BUILD_ROOT/meson-gtk-wali64.ini"
cp "$MESON_CROSS" "$MESON_GTK_CROSS"
python3 - "$MESON_GTK_CROSS" "$HOST_PREFIX" <<'PYEOF'
import sys, shutil
path, host_prefix = sys.argv[1], sys.argv[2]
txt = open(path).read()
tools = {
    "glib-compile-resources": shutil.which("glib-compile-resources") or "/opt/homebrew/bin/glib-compile-resources",
    "glib-compile-schemas": shutil.which("glib-compile-schemas") or "/opt/homebrew/bin/glib-compile-schemas",
    "glib-mkenums": shutil.which("glib-mkenums") or "/opt/homebrew/bin/glib-mkenums",
    "glib-genmarshal": shutil.which("glib-genmarshal") or "/opt/homebrew/bin/glib-genmarshal",
    "gdbus-codegen": shutil.which("gdbus-codegen") or "/opt/homebrew/bin/gdbus-codegen",
    "wayland-scanner": f"{host_prefix}/bin/wayland-scanner",
}
add = "\n".join(f"{k} = '{v}'" for k, v in tools.items() if v)
txt = txt.replace("[binaries]\n", f"[binaries]\n{add}\n", 1)
txt = txt.replace("c_args = ['-O2']", "c_args = ['-O2', '-DGLIB_VERSION_2_84=0x025400', '-DGLIB_VERSION_2_86=0x025600', '-DGLIB_VERSION_2_88=0x025800']", 1)
open(path, "w").write(txt)
PYEOF

# 1. pixman 0.44.2
if [ ! -f "$BUILD_ROOT/.done-pixman" ]; then
	fetch_unpack pixman "https://www.cairographics.org/releases/pixman-0.44.2.tar.gz" "pixman-0.44.2"
	echo "==> Building pixman 0.44.2"
	rm -rf "$BUILD_ROOT/pixman"
	meson setup "$BUILD_ROOT/pixman" "$DL/pixman-0.44.2" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dtests=disabled -Ddemos=disabled -Dgtk=disabled -Dlibpng=enabled \
		-Dmmx=disabled -Dsse2=disabled -Dssse3=disabled -Dvmx=disabled \
		-Darm-simd=disabled -Dneon=disabled -Da64-neon=disabled -Dmips-dspr2=disabled -Drvv=disabled -Dloongson-mmi=disabled \
		> "$BUILD_ROOT/pixman.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/pixman.log"; exit 1; }
	ninja -C "$BUILD_ROOT/pixman" -j "$JOBS" install >> "$BUILD_ROOT/pixman.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/pixman.log"; exit 1; }
	touch "$BUILD_ROOT/.done-pixman"
	echo "[pixman] OK"
fi

# 2. cairo 1.18.2
if [ ! -f "$BUILD_ROOT/.done-cairo" ]; then
	fetch_unpack cairo "https://www.cairographics.org/releases/cairo-1.18.2.tar.xz" "cairo-1.18.2"
	echo "==> Building cairo 1.18.2"
	rm -rf "$BUILD_ROOT/cairo"
	meson setup "$BUILD_ROOT/cairo" "$DL/cairo-1.18.2" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dfontconfig=enabled -Dfreetype=enabled -Dpng=enabled -Dzlib=enabled -Dglib=enabled \
		-Dxcb=disabled -Dxlib=disabled -Dxlib-xcb=disabled -Dquartz=disabled -Dtee=disabled \
		-Dtests=disabled -Dspectre=disabled -Dsymbol-lookup=disabled -Ddwrite=disabled \
		-Dgtk_doc=false -Dgtk2-utils=disabled \
		> "$BUILD_ROOT/cairo.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/cairo.log"; exit 1; }
	ninja -C "$BUILD_ROOT/cairo" -j "$JOBS" install >> "$BUILD_ROOT/cairo.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/cairo.log"; exit 1; }
	touch "$BUILD_ROOT/.done-cairo"
	echo "[cairo] OK"
fi

# 3. fribidi 1.0.16
if [ ! -f "$BUILD_ROOT/.done-fribidi" ]; then
	fetch_unpack fribidi "https://github.com/fribidi/fribidi/releases/download/v1.0.16/fribidi-1.0.16.tar.xz" "fribidi-1.0.16"
	echo "==> Building fribidi 1.0.16"
	rm -rf "$BUILD_ROOT/fribidi"
	meson setup "$BUILD_ROOT/fribidi" "$DL/fribidi-1.0.16" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Ddocs=false -Dtests=false -Dbin=false \
		> "$BUILD_ROOT/fribidi.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/fribidi.log"; exit 1; }
	ninja -C "$BUILD_ROOT/fribidi" -j "$JOBS" install >> "$BUILD_ROOT/fribidi.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/fribidi.log"; exit 1; }
	touch "$BUILD_ROOT/.done-fribidi"
	echo "[fribidi] OK"
fi

# 4. harfbuzz (with glib + gobject + cairo enabled for Pango & GTK4)
if [ ! -f "$BUILD_ROOT/.done-harfbuzz-gobject" ]; then
	echo "==> Rebuilding harfbuzz with glib + gobject + cairo"
	rm -rf "$BUILD_ROOT/harfbuzz"
	meson setup "$BUILD_ROOT/harfbuzz" "$CACHE_DEPS/harfbuzz" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dfreetype=enabled -Dicu=enabled -Dglib=enabled -Dgobject=enabled \
		-Dcairo=enabled -Dtests=disabled -Ddocs=disabled -Dutilities=disabled \
		-Dbenchmark=disabled -Dintrospection=disabled -Dcpp_args="-O2 -DHB_NO_PRAGMA_GCC_DIAGNOSTIC_ERROR -Wno-unused-template" \
		> "$BUILD_ROOT/harfbuzz.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/harfbuzz.log"; exit 1; }
	ninja -C "$BUILD_ROOT/harfbuzz" -j "$JOBS" install >> "$BUILD_ROOT/harfbuzz.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/harfbuzz.log"; exit 1; }
	touch "$BUILD_ROOT/.done-harfbuzz-gobject"
	echo "[harfbuzz-gobject] OK"
fi

# 5. pango 1.54.0
if [ ! -f "$BUILD_ROOT/.done-pango" ]; then
	fetch_unpack pango "https://download.gnome.org/sources/pango/1.54/pango-1.54.0.tar.xz" "pango-1.54.0"
	sedi "s/'-Werror=unused-but-set-variable'/'-Wno-unused-but-set-variable'/g" "$DL/pango-1.54.0/meson.build"
	echo "==> Building pango 1.54.0"
	rm -rf "$BUILD_ROOT/pango"
	meson setup "$BUILD_ROOT/pango" "$DL/pango-1.54.0" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dc_args="-O2 -Wno-error=unused-but-set-variable -Wno-error=unused-but-set-global" \
		-Dcairo=enabled -Dfreetype=enabled -Dfontconfig=enabled \
		-Dxft=disabled -Dlibthai=disabled -Dintrospection=disabled \
		-Dbuild-testsuite=false -Dbuild-examples=false -Ddocumentation=false \
		> "$BUILD_ROOT/pango.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/pango.log"; exit 1; }
	ninja -C "$BUILD_ROOT/pango" -j "$JOBS" install >> "$BUILD_ROOT/pango.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/pango.log"; exit 1; }
	touch "$BUILD_ROOT/.done-pango"
	echo "[pango] OK"
fi

# 6. graphene 1.10.8
if [ ! -f "$BUILD_ROOT/.done-graphene" ]; then
	fetch_unpack graphene "https://download.gnome.org/sources/graphene/1.10/graphene-1.10.8.tar.xz" "graphene-1.10.8"
	echo "==> Building graphene 1.10.8"
	rm -rf "$BUILD_ROOT/graphene"
	meson setup "$BUILD_ROOT/graphene" "$DL/graphene-1.10.8" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dgobject_types=true -Dintrospection=disabled -Dgtk_doc=false \
		-Dtests=false -Dinstalled_tests=false \
		-Dsse2=false -Darm_neon=false -Dgcc_vector=false \
		> "$BUILD_ROOT/graphene.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/graphene.log"; exit 1; }
	ninja -C "$BUILD_ROOT/graphene" -j "$JOBS" install >> "$BUILD_ROOT/graphene.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/graphene.log"; exit 1; }
	touch "$BUILD_ROOT/.done-graphene"
	echo "[graphene] OK"
fi

# 7. gdk-pixbuf 2.42.12 (builtin PNG/JPEG/BMP/GIF/ICO/TGA/XPM loaders, no dlopen!)
if [ ! -f "$BUILD_ROOT/.done-gdk-pixbuf" ]; then
	fetch_unpack gdk-pixbuf "https://download.gnome.org/sources/gdk-pixbuf/2.42/gdk-pixbuf-2.42.12.tar.xz" "gdk-pixbuf-2.42.12"
	echo "==> Building gdk-pixbuf 2.42.12"
	rm -rf "$BUILD_ROOT/gdk-pixbuf"
	meson setup "$BUILD_ROOT/gdk-pixbuf" "$DL/gdk-pixbuf-2.42.12" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dc_link_args="-lpng16 -ljpeg -lz" \
		-Dbuiltin_loaders=all -Dpng=enabled -Djpeg=enabled -Dtiff=disabled -Dothers=enabled \
		-Dintrospection=disabled -Dman=false -Dgtk_doc=false \
		-Dtests=false -Dinstalled_tests=false -Dgio_sniffing=false -Drelocatable=false \
		> "$BUILD_ROOT/gdk-pixbuf.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/gdk-pixbuf.log"; exit 1; }
	ninja -C "$BUILD_ROOT/gdk-pixbuf" -j "$JOBS" install >> "$BUILD_ROOT/gdk-pixbuf.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/gdk-pixbuf.log"; exit 1; }
	touch "$BUILD_ROOT/.done-gdk-pixbuf"
	echo "[gdk-pixbuf] OK"
fi

# 8. gsettings-desktop-schemas 47.1
if [ ! -f "$BUILD_ROOT/.done-gsettings-desktop-schemas" ]; then
	fetch_unpack gsettings-desktop-schemas "https://download.gnome.org/sources/gsettings-desktop-schemas/47/gsettings-desktop-schemas-47.1.tar.xz" "gsettings-desktop-schemas-47.1"
	echo "==> Building gsettings-desktop-schemas 47.1"
	rm -rf "$BUILD_ROOT/gsettings-desktop-schemas"
	meson setup "$BUILD_ROOT/gsettings-desktop-schemas" "$DL/gsettings-desktop-schemas-47.1" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dintrospection=false \
		> "$BUILD_ROOT/gsettings-desktop-schemas.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/gsettings-desktop-schemas.log"; exit 1; }
	ninja -C "$BUILD_ROOT/gsettings-desktop-schemas" -j "$JOBS" install >> "$BUILD_ROOT/gsettings-desktop-schemas.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/gsettings-desktop-schemas.log"; exit 1; }
	touch "$BUILD_ROOT/.done-gsettings-desktop-schemas"
	echo "[gsettings-desktop-schemas] OK"
fi

# 8b. libdrm headers (GTK4 only uses drm_fourcc.h, no link) + iso-codes.pc
if [ ! -f "$SYSROOT/include/libdrm/drm_fourcc.h" ]; then
	fetch_unpack libdrm "https://dri.freedesktop.org/libdrm/libdrm-2.4.123.tar.xz" "libdrm-2.4.123"
	mkdir -p "$SYSROOT/include/libdrm"
	cp -f "$DL/libdrm-2.4.123/include/drm/"*.h "$SYSROOT/include/libdrm/"
	cat > "$SYSROOT/lib/pkgconfig/libdrm.pc" <<EOF
prefix=$SYSROOT
includedir=\${prefix}/include
Name: libdrm
Description: Userspace interface to kernel DRM services (headers only)
Version: 2.4.123
Cflags: -I\${includedir} -I\${includedir}/libdrm
EOF
fi
cat > "$SYSROOT/share/pkgconfig/iso-codes.pc" <<EOF
prefix=/usr
domains=iso_639_2 iso_639_3 iso_639_5 iso_3166_1 iso_3166_2 iso_4217 iso_15924
Name: iso-codes
Description: ISO country, language, script and currency codes
Version: 4.16.0
EOF

# 9. GTK 4.16.12 (Wayland + Cairo CPU renderer)
if [ ! -f "$BUILD_ROOT/.done-gtk4" ]; then
	fetch_unpack gtk4 "https://download.gnome.org/sources/gtk/4.16/gtk-4.16.12.tar.xz" "gtk-4.16.12"
	# WebAssembly fenv.h only defines FE_TONEAREST; build libgtk-4 as static library
	grep -q 'FE_UPWARD 0' "$DL/gtk-4.16.12/gtk/gtkcssnumbervalue.c" || sedi 's/#include <fenv.h>/#include <fenv.h>\n#ifndef FE_UPWARD\n#define FE_UPWARD 0\n#define FE_DOWNWARD 0\n#define FE_TOWARDZERO 0\n#endif/' "$DL/gtk-4.16.12/gtk/gtkcssnumbervalue.c"
	sedi "s/libgtk = shared_library('gtk-4',/libgtk = library('gtk-4',/" "$DL/gtk-4.16.12/gtk/meson.build"
	sedi "s/shared_module('printbackend-file',/static_library('printbackend-file',/" "$DL/gtk-4.16.12/modules/printbackends/meson.build"
	sedi "s/subdir('tools')/# subdir('tools')/" "$DL/gtk-4.16.12/meson.build"
	sedi "s|subdir('docs/reference')|# subdir('docs/reference')|" "$DL/gtk-4.16.12/meson.build"
	echo "==> Building GTK 4.16.12"
	rm -rf "$BUILD_ROOT/gtk4"
	meson setup "$BUILD_ROOT/gtk4" "$DL/gtk-4.16.12" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dwayland-backend=true -Dx11-backend=false -Dbroadway-backend=false \
		-Dmedia-gstreamer=disabled -Dprint-cups=disabled -Dvulkan=disabled \
		-Dcloudproviders=disabled -Dtracker=disabled -Dcolord=disabled \
		-Dintrospection=disabled -Dbuild-demos=false -Dbuild-examples=false \
		-Dbuild-tests=false -Dbuild-testsuite=false -Dman-pages=false -Ddocumentation=false \
		-Df16c=disabled \
		> "$BUILD_ROOT/gtk4.log" 2>&1 || { tail -n 50 "$BUILD_ROOT/gtk4.log"; exit 1; }
	ninja -C "$BUILD_ROOT/gtk4" -j "$JOBS" install >> "$BUILD_ROOT/gtk4.log" 2>&1 || { tail -n 50 "$BUILD_ROOT/gtk4.log"; exit 1; }
	touch "$BUILD_ROOT/.done-gtk4"
	echo "[gtk4] OK"
fi

# 10. libadwaita 1.6.4
if [ ! -f "$BUILD_ROOT/.done-libadwaita" ]; then
	fetch_unpack libadwaita "https://download.gnome.org/sources/libadwaita/1.6/libadwaita-1.6.4.tar.xz" "libadwaita-1.6.4"
	# Build native host sassc (if not already installed) so libadwaita compiles its SCSS themes cleanly
	if ! command -v sassc >/dev/null 2>&1 && [ ! -x "$HOST_PREFIX/bin/sassc" ]; then
		echo "==> Building host sassc"
		if [ ! -d "$DL/libsass-3.6.6" ]; then
			curl -fsSL "https://github.com/sass/libsass/archive/refs/tags/3.6.6.tar.gz" -o "$DL/libsass.tar.gz"
			tar -xf "$DL/libsass.tar.gz" -C "$DL"
		fi
		if [ ! -d "$DL/sassc-3.6.2" ]; then
			curl -fsSL "https://github.com/sass/sassc/archive/refs/tags/3.6.2.tar.gz" -o "$DL/sassc.tar.gz"
			tar -xf "$DL/sassc.tar.gz" -C "$DL"
		fi
		(
			cd "$DL/libsass-3.6.6"
			env -u CC -u CXX -u AR -u RANLIB -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_PATH \
				make -j "$JOBS" BUILD=static > "$BUILD_ROOT/sassc-host.log" 2>&1
			env -u CC -u CXX -u AR -u RANLIB -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_PATH \
				cc -O2 -I"$DL/libsass-3.6.6/include" -I"$DL/sassc-3.6.2" -c "$DL/sassc-3.6.2/sassc.c" -o "$BUILD_ROOT/sassc.o" >> "$BUILD_ROOT/sassc-host.log" 2>&1
			env -u CC -u CXX -u AR -u RANLIB -u PKG_CONFIG_LIBDIR -u PKG_CONFIG_PATH \
				c++ "$BUILD_ROOT/sassc.o" "$DL/libsass-3.6.6/lib/libsass.a" -o "$HOST_PREFIX/bin/sassc" >> "$BUILD_ROOT/sassc-host.log" 2>&1
		) || { tail -n 30 "$BUILD_ROOT/sassc-host.log"; exit 1; }
	fi
	# Patch out optional appstream (only used by *_new_from_appdata)
	python3 - "$DL/libadwaita-1.6.4" <<'PYEOF'
import os, re, sys
root = sys.argv[1]
mb = os.path.join(root, "src/meson.build")
s = open(mb).read()
if "appstream_dep = dependency" in s:
    s = re.sub(r"appstream_dep = dependency\([^)]*default_options : \[[^\]]*\],?\s*\)", "appstream_dep = []", s)
    open(mb, "w").write(s)
for fn, ctor in [("src/adw-about-dialog.c", "adw_about_dialog_new"), ("src/adw-about-window.c", "adw_about_window_new")]:
    p = os.path.join(root, fn)
    t = open(p).read()
    t = t.replace("#include <appstream.h>", "")
    t = re.sub(r"static gboolean\nget_release_for_version[\s\S]*?\n\}\n", "", t)
    t = re.sub(
        rf"((?:AdwDialog|GtkWidget) \*\n{ctor[:-4]}_new_from_appdata\s*\([^)]*\)\n\{{)[\s\S]*?\n\}}\n",
        rf"\1\n  (void)resource_path; (void)release_notes_version;\n  return {ctor} ();\n}}\n",
        t,
    )
    open(p, "w").write(t)
PYEOF
	echo "==> Building libadwaita 1.6.4"
	rm -rf "$BUILD_ROOT/libadwaita"
	meson setup "$BUILD_ROOT/libadwaita" "$DL/libadwaita-1.6.4" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dintrospection=disabled -Dvapi=false -Dtests=false -Dexamples=false -Dgtk_doc=false \
		> "$BUILD_ROOT/libadwaita.log" 2>&1 || { tail -n 50 "$BUILD_ROOT/libadwaita.log"; exit 1; }
	ninja -C "$BUILD_ROOT/libadwaita" -j "$JOBS" install >> "$BUILD_ROOT/libadwaita.log" 2>&1 || { tail -n 50 "$BUILD_ROOT/libadwaita.log"; exit 1; }
	touch "$BUILD_ROOT/.done-libadwaita"
	echo "[libadwaita] OK"
fi

# 11. json-glib 1.10.0
if [ ! -f "$BUILD_ROOT/.done-json-glib" ]; then
	fetch_unpack json-glib "https://download.gnome.org/sources/json-glib/1.10/json-glib-1.10.0.tar.xz" "json-glib-1.10.0"
	echo "==> Building json-glib 1.10.0"
	rm -rf "$BUILD_ROOT/json-glib"
	meson setup "$BUILD_ROOT/json-glib" "$DL/json-glib-1.10.0" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dintrospection=disabled -Ddocumentation=disabled -Dman=false -Dtests=false -Dnls=disabled \
		> "$BUILD_ROOT/json-glib.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/json-glib.log"; exit 1; }
	ninja -C "$BUILD_ROOT/json-glib" -j "$JOBS" install >> "$BUILD_ROOT/json-glib.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/json-glib.log"; exit 1; }
	touch "$BUILD_ROOT/.done-json-glib"
	echo "[json-glib] OK"
fi

# 12. nettle 3.10 (mini-gmp, provides nettle + hogweed with zero GMP dep)
if [ ! -f "$BUILD_ROOT/.done-nettle" ]; then
	fetch_unpack nettle "https://ftp.gnu.org/gnu/nettle/nettle-3.10.tar.gz" "nettle-3.10"
	echo "==> Building nettle 3.10"
	rm -rf "$BUILD_ROOT/nettle"
	mkdir -p "$BUILD_ROOT/nettle"
	(
		cd "$BUILD_ROOT/nettle"
		"$DL/nettle-3.10/configure" --host=x86_64-pc-linux-musl --prefix="$SYSROOT" \
			--enable-mini-gmp --disable-assembler --disable-shared --enable-static \
			--disable-documentation --disable-openssl \
			CC="$CC" AR="$AR" RANLIB="$RANLIB" CFLAGS="-O2" \
			> "$BUILD_ROOT/nettle.log" 2>&1
		make -j "$JOBS" libnettle.a libhogweed.a >> "$BUILD_ROOT/nettle.log" 2>&1
		make install-headers install-static install-pkgconfig >> "$BUILD_ROOT/nettle.log" 2>&1
	) || { tail -n 40 "$BUILD_ROOT/nettle.log"; exit 1; }
	touch "$BUILD_ROOT/.done-nettle"
	echo "[nettle] OK"
fi

# 13. libarchive 3.7.7
if [ ! -f "$BUILD_ROOT/.done-libarchive" ]; then
	fetch_unpack libarchive "https://github.com/libarchive/libarchive/releases/download/v3.7.7/libarchive-3.7.7.tar.xz" "libarchive-3.7.7"
	echo "==> Building libarchive 3.7.7"
	rm -rf "$BUILD_ROOT/libarchive"
	cmake -S "$DL/libarchive-3.7.7" -B "$BUILD_ROOT/libarchive" -G Ninja \
		-DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
		-DCMAKE_TOOLCHAIN_FILE="$TC_CMAKE" -DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_INSTALL_PREFIX="$SYSROOT" -DCMAKE_INSTALL_LIBDIR=lib \
		-DBUILD_SHARED_LIBS=OFF -DENABLE_TEST=OFF -DENABLE_TAR=OFF -DENABLE_CPIO=OFF -DENABLE_CAT=OFF -DENABLE_UNZIP=OFF \
		-DENABLE_ACL=OFF -DENABLE_XATTR=OFF -DENABLE_ICONV=OFF -DENABLE_LIBXML2=OFF -DENABLE_EXPAT=OFF \
		-DENABLE_BZip2=OFF -DENABLE_LZMA=OFF -DENABLE_ZSTD=OFF -DENABLE_LZ4=OFF -DENABLE_LZO=OFF -DENABLE_OPENSSL=OFF \
		-DENABLE_ZLIB=ON \
		> "$BUILD_ROOT/libarchive.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libarchive.log"; exit 1; }
	ninja -C "$BUILD_ROOT/libarchive" -j "$JOBS" install >> "$BUILD_ROOT/libarchive.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libarchive.log"; exit 1; }
	touch "$BUILD_ROOT/.done-libarchive"
	echo "[libarchive] OK"
fi

# 14. libsecret 0.21.4 (uses existing libgcrypt)
if [ ! -f "$BUILD_ROOT/.done-libsecret" ]; then
	fetch_unpack libsecret "https://download.gnome.org/sources/libsecret/0.21/libsecret-0.21.4.tar.xz" "libsecret-0.21.4"
	echo "==> Building libsecret 0.21.4"
	rm -rf "$BUILD_ROOT/libsecret"
	meson setup "$BUILD_ROOT/libsecret" "$DL/libsecret-0.21.4" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dc_link_args="-lgpg-error" \
		-Dcrypto=libgcrypt -Dmanpage=false -Dvapi=false -Dintrospection=false -Dgtk_doc=false -Dbash_completion=disabled -Dtpm2=false \
		> "$BUILD_ROOT/libsecret.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libsecret.log"; exit 1; }
	ninja -C "$BUILD_ROOT/libsecret" -j "$JOBS" install >> "$BUILD_ROOT/libsecret.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libsecret.log"; exit 1; }
	touch "$BUILD_ROOT/.done-libsecret"
	echo "[libsecret] OK"
fi

# 15. libportal 0.8.1 (GTK4 backend)
if [ ! -f "$BUILD_ROOT/.done-libportal" ]; then
	fetch_unpack libportal "https://github.com/flatpak/libportal/releases/download/0.8.1/libportal-0.8.1.tar.xz" "libportal-0.8.1"
	echo "==> Building libportal 0.8.1"
	rm -rf "$BUILD_ROOT/libportal"
	meson setup "$BUILD_ROOT/libportal" "$DL/libportal-0.8.1" \
		--cross-file "$MESON_GTK_CROSS" --prefix "$SYSROOT" --libdir lib \
		-Dbackend-gtk4=enabled -Dbackend-gtk3=disabled -Dbackend-qt5=disabled -Dbackend-qt6=disabled \
		-Dintrospection=false -Dvapi=false -Ddocs=false -Dtests=false -Dportal-tests=false \
		> "$BUILD_ROOT/libportal.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libportal.log"; exit 1; }
	ninja -C "$BUILD_ROOT/libportal" -j "$JOBS" install >> "$BUILD_ROOT/libportal.log" 2>&1 || { tail -n 40 "$BUILD_ROOT/libportal.log"; exit 1; }
	touch "$BUILD_ROOT/.done-libportal"
	echo "[libportal] OK"
fi

# 16. iso-codes pkg-config metadata
cat > "$SYSROOT/share/pkgconfig/iso-codes.pc" <<EOF
prefix=/usr
domains=iso_639_2 iso_639_3 iso_639_5 iso_3166_1 iso_3166_2 iso_4217 iso_15924
Name: iso-codes
Description: ISO country, language, script and currency codes
Version: 4.16.0
EOF

echo "=== GTK4 + LIBADWAITA + EPIPHANY DEPS COMPLETE ==="
ls -lh "$SYSROOT/lib/"*.a
