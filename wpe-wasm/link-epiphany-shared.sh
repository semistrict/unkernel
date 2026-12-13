#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
# Link dynamically linked wasm64 (dylink.0) shared libraries (.so) and tiny --pie
# executables for GNOME Web (Epiphany 47.2) + WebKitGTK 6.0 from the -fPIC build tree.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SYSROOT="$ROOT/vendor/build/sysroot-wpe-wali64"
BASE_SHARED="$ROOT/vendor/build/sysroot-wali64/lib/shared"
WASI_SDK="$ROOT/vendor/toolchain/wasi-sdk"
WASM_LD="$WASI_SDK/bin/wasm-ld"
WASM_OPT="$ROOT/vendor/build/binaryen/bin/wasm-opt"
BUILD_ROOT="$ROOT/vendor/build/wpe-deps-wali64"
GTK_WEBKIT_BUILD="$ROOT/vendor/build/webkitgtk-wali64"
EPHY_BUILD="$BUILD_ROOT/epiphany"
DIST="$ROOT/vendor/build/epiphany-wali64-shared"
LIBDIR="$DIST/lib"
RAW_LIB="$DIST/.raw-lib"
RAW_BIN="$DIST/.raw-bin"

mkdir -p "$LIBDIR" "$RAW_LIB" "$RAW_BIN" "$DIST/schemas"

SHARED_FLAGS=(
	-mwasm64 --experimental-pic --shared --shared-memory --import-memory
	--allow-undefined --allow-multiple-definition
	--export-if-defined=__wasm_call_ctors
	--export-if-defined=__wasm_apply_data_relocs
	--export-if-defined=__wasm_init_tls
	--export-if-defined=__tls_size
	--export-if-defined=__tls_align
)
SHARED_EXPORT_ALL=("${SHARED_FLAGS[@]}" --export-all --no-gc-sections)

PIE_FLAGS=(
	-mwasm64 --experimental-pic --pie --shared-memory --import-memory
	--export-dynamic --allow-undefined --no-gc-sections --entry=_start
	--export-if-defined=__main_argc_argv
	--export-if-defined=__main_void
	--export-if-defined=__wasm_call_ctors
	--export-if-defined=__wasm_apply_data_relocs
	--export-if-defined=__wasm_init_tls
	--export-if-defined=__tls_size
	--export-if-defined=__tls_align
)

echo "==> 1. Staging base shared libraries (libc, libc++, ICU 77.1)"
for so in libc.so libc++.so libicudata.so libicuuc.so libicui18n.so libicuio.so; do
	cp -f "$BASE_SHARED/$so" "$RAW_LIB/$so"
done

echo "==> 2. Linking libgtk4-platform.so (Tier 1 + Tier 2 + GTK4 + Libadwaita)"
PLATFORM_ARCHIVES=(
	libadwaita-1.a
	libgtk-4.a
	libportal-gtk4.a
	libportal.a
	libsecret-1.a
	libjson-glib-1.0.a
	libarchive.a
	libnettle.a
	libhogweed.a
	libgdk_pixbuf-2.0.a
	libgraphene-1.0.a
	libpangocairo-1.0.a
	libpangoft2-1.0.a
	libpango-1.0.a
	libfribidi.a
	libcairo-gobject.a
	libcairo.a
	libpixman-1.a
	libwayland-client.a
	libwayland-egl.a
	libxkbcommon.a
	libepoxy.a
	libsoup-3.0.a
	libgioopenssl.a
	libtlsbase.a
	libgio-2.0.a
	libgobject-2.0.a
	libgmodule-2.0.a
	libgthread-2.0.a
	libglib-2.0.a
	libffi.a
	libpcre2-8.a
	libpcre2-posix.a
	libharfbuzz-gobject.a
	libharfbuzz-icu.a
	libharfbuzz.a
	libfreetype.a
	libfontconfig.a
	libexpat.a
	libssl.a
	libcrypto.a
	libnghttp2.a
	libpsl.a
	libbrotlidec.a
	libbrotlienc.a
	libbrotlicommon.a
	libxml2.a
	libsqlite3.a
	libpng16.a
	libjpeg.a
	libtiff4.a
	libwebpmux.a
	libwebpdemux.a
	libwebp.a
	libsharpyuv.a
	libgcrypt.a
	libgpg-error.a
	libtasn1.a
	libz.a
)
PLAT_PATHS=()
for a in "${PLATFORM_ARCHIVES[@]}"; do
	if [ -f "$SYSROOT/lib/$a" ]; then
		PLAT_PATHS+=("$SYSROOT/lib/$a")
	fi
done

"$WASM_LD" "${SHARED_EXPORT_ALL[@]}" \
	--whole-archive "${PLAT_PATHS[@]}" --no-whole-archive \
	"$RAW_LIB/libicuio.so" "$RAW_LIB/libicui18n.so" "$RAW_LIB/libicuuc.so" \
	"$RAW_LIB/libicudata.so" "$RAW_LIB/libc++.so" "$RAW_LIB/libc.so" \
	-o "$RAW_LIB/libgtk4-platform.so"

echo "==> 3. Linking libjavascriptcoregtk-6.0.so (JSC + WTF)"
"$WASM_LD" "${SHARED_EXPORT_ALL[@]}" \
	--whole-archive \
	"$GTK_WEBKIT_BUILD/lib/libjavascriptcoregtk-6.0.a" \
	"$GTK_WEBKIT_BUILD/lib/libWTFGTK.a" \
	--no-whole-archive \
	"$RAW_LIB/libgtk4-platform.so" \
	"$RAW_LIB/libicui18n.so" "$RAW_LIB/libicuuc.so" "$RAW_LIB/libicudata.so" \
	"$RAW_LIB/libc++.so" "$RAW_LIB/libc.so" \
	-o "$RAW_LIB/libjavascriptcoregtk-6.0.so"

echo "==> 4. Linking libwebkitgtk-6.0.so (WebKit + WebCore + PAL + Skia + xdg-mime)"
"$WASM_LD" "${SHARED_FLAGS[@]}" \
	--export-if-defined=WebKitResourcesGResourceBundle_get_resource \
	--export-if-defined=ModernMediaControlsGResourceBundle_get_resource \
	--whole-archive \
	"$GTK_WEBKIT_BUILD/lib/libwebkitgtk-6.0.a" \
	"$GTK_WEBKIT_BUILD/lib/libWebCore.a" \
	"$GTK_WEBKIT_BUILD/lib/libPAL.a" \
	"$GTK_WEBKIT_BUILD/lib/libSkia.a" \
	"$GTK_WEBKIT_BUILD/lib/libxdgmime.a" \
	--no-whole-archive \
	"$RAW_LIB/libjavascriptcoregtk-6.0.so" \
	"$RAW_LIB/libgtk4-platform.so" \
	"$RAW_LIB/libicui18n.so" "$RAW_LIB/libicuuc.so" "$RAW_LIB/libicudata.so" \
	"$RAW_LIB/libc++.so" "$RAW_LIB/libc.so" \
	-o "$RAW_LIB/libwebkitgtk-6.0.so"

echo "==> 5. Linking tiny --pie executables (WebKitWebProcess, WebKitNetworkProcess, MiniBrowser, epiphany)"
COMMON_SOS=(
	"$RAW_LIB/libwebkitgtk-6.0.so"
	"$RAW_LIB/libjavascriptcoregtk-6.0.so"
	"$RAW_LIB/libgtk4-platform.so"
	"$RAW_LIB/libicuio.so"
	"$RAW_LIB/libicui18n.so"
	"$RAW_LIB/libicuuc.so"
	"$RAW_LIB/libicudata.so"
	"$RAW_LIB/libc++.so"
	"$RAW_LIB/libc.so"
)

mapfile -t WP_OBJS < <(find "$GTK_WEBKIT_BUILD/Source/WebKit/CMakeFiles/WebProcess.dir" -name '*.o' | sort)
"$WASM_LD" "${PIE_FLAGS[@]}" "$SYSROOT/lib/crt1.o" "${WP_OBJS[@]}" "${COMMON_SOS[@]}" -o "$RAW_BIN/WebKitWebProcess"

mapfile -t NP_OBJS < <(find "$GTK_WEBKIT_BUILD/Source/WebKit/CMakeFiles/NetworkProcess.dir" -name '*.o' | sort)
"$WASM_LD" "${PIE_FLAGS[@]}" "$SYSROOT/lib/crt1.o" "${NP_OBJS[@]}" "${COMMON_SOS[@]}" -o "$RAW_BIN/WebKitNetworkProcess"

mapfile -t MB_OBJS < <(find "$GTK_WEBKIT_BUILD/Tools/MiniBrowser/gtk/CMakeFiles/MiniBrowser.dir" -name '*.o' | sort)
"$WASM_LD" "${PIE_FLAGS[@]}" "$SYSROOT/lib/crt1.o" "${MB_OBJS[@]}" "${COMMON_SOS[@]}" -o "$RAW_BIN/MiniBrowser"

mapfile -t EPHY_OBJS < <(find "$EPHY_BUILD/src/epiphany.p" -name '*.o' | sort)
EPHY_LIBS=()
for lib in \
	"$EPHY_BUILD/src/libephymain.a" \
	"$EPHY_BUILD/lib/libephymisc.a" \
	"$EPHY_BUILD/lib/sync/libephysync.a" \
	"$EPHY_BUILD/lib/autofill/libephyautofill.a"; do
	[ -f "$lib" ] && EPHY_LIBS+=("$lib")
done
"$WASM_LD" "${PIE_FLAGS[@]}" "$SYSROOT/lib/crt1.o" "${EPHY_OBJS[@]}" "${EPHY_LIBS[@]}" "${COMMON_SOS[@]}" -o "$RAW_BIN/epiphany"

echo "==> 6. Post-processing all .so and --pie binaries with Binaryen (--fpcast-emu / --spill-pointers)"
WOPT=(
	"$WASM_OPT"
	--enable-memory64 --enable-threads --enable-bulk-memory --enable-sign-ext
	--enable-nontrapping-float-to-int --enable-mutable-globals --enable-simd
	--enable-multivalue --enable-reference-types --enable-tail-call
	--fpcast-emu --pass-arg=max-func-params@40 --strip-debug
)

pids=()
for so in libc.so libc++.so libicudata.so libicuuc.so libicui18n.so libicuio.so libgtk4-platform.so libwebkitgtk-6.0.so; do
	"${WOPT[@]}" "$RAW_LIB/$so" -o "$LIBDIR/$so" &
	pids+=($!)
done
for so in libjavascriptcoregtk-6.0.so; do
	"${WOPT[@]}" --spill-pointers "$RAW_LIB/$so" -o "$LIBDIR/$so" &
	pids+=($!)
done
for bin in epiphany MiniBrowser WebKitNetworkProcess WebKitWebProcess; do
	"${WOPT[@]}" "$RAW_BIN/$bin" -o "$DIST/$bin" &
	pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
chmod 755 "$DIST/epiphany" "$DIST/MiniBrowser" "$DIST/WebKitNetworkProcess" "$DIST/WebKitWebProcess"

# Copy compiled GSettings schemas
if [ -f "$ROOT/vendor/build/epiphany-wali64-dist/schemas/gschemas.compiled" ]; then
	cp -f "$ROOT/vendor/build/epiphany-wali64-dist/schemas/gschemas.compiled" "$DIST/schemas/"
fi

rm -rf "$RAW_LIB" "$RAW_BIN"

echo "=== DYNAMICALLY LINKED GNOME WEB (EPIPHANY 47.2) WALI64 BUILD COMPLETE ==="
ls -lh "$DIST/epiphany" "$DIST/MiniBrowser" "$DIST/WebKitNetworkProcess" "$DIST/WebKitWebProcess" "$LIBDIR/"*.so
du -sh "$DIST" "$LIBDIR"

echo "==> 7. Validating cross-DSO symbol closure"
python3 - "$DIST" "$LIBDIR" <<'PYEOF'
import glob, os, sys
dist, libdir = sys.argv[1:3]

def read_uleb(b, i):
    v = s = 0
    while True:
        c = b[i]; i += 1
        v |= (c & 0x7f) << s
        if not (c & 0x80): return v, i
        s += 7

def read_str(b, i):
    n, i = read_uleb(b, i)
    return b[i:i+n].decode("utf-8", "replace"), i + n

def parse_mod(path):
    b = open(path, "rb").read()
    i = 8; imports = []; exports = set()
    while i < len(b):
        sid = b[i]; i += 1
        sz, i = read_uleb(b, i)
        end = i + sz
        if sid == 2:
            cnt, j = read_uleb(b, i)
            for _ in range(cnt):
                mod, j = read_str(b, j)
                fld, j = read_str(b, j)
                kind = b[j]; j += 1
                if kind == 0: _, j = read_uleb(b, j)
                elif kind == 1:
                    t = b[j]; j += 1
                    if t in (0x63, 0x64): _, j = read_uleb(b, j)
                    fl = b[j]; j += 1; _, j = read_uleb(b, j)
                    if fl & 1: _, j = read_uleb(b, j)
                elif kind == 2:
                    fl = b[j]; j += 1; _, j = read_uleb(b, j)
                    if fl & 1: _, j = read_uleb(b, j)
                elif kind == 3:
                    t = b[j]; j += 1
                    if t in (0x63, 0x64): _, j = read_uleb(b, j)
                    j += 1
                elif kind == 4:
                    j += 1; _, j = read_uleb(b, j)
                imports.append((mod, fld, kind))
        elif sid == 7:
            cnt, j = read_uleb(b, i)
            for _ in range(cnt):
                nm, j = read_str(b, j)
                kind = b[j]; j += 1
                _, j = read_uleb(b, j)
                exports.add((nm, kind))
            break
        i = end
    return imports, exports

all_exp = {}
mod_data = {}
for p in sorted(glob.glob(os.path.join(libdir, "*.so"))):
    imps, exps = parse_mod(p)
    mod_data[os.path.basename(p)] = (imps, exps)
    for nm, kind in exps:
        all_exp.setdefault(nm, set()).add(kind)

builtin_env = {"memory", "__indirect_function_table", "__stack_pointer", "__memory_base", "__table_base", "__stack_low", "__stack_high"}
for bin_name in ("epiphany", "MiniBrowser", "WebKitWebProcess", "WebKitNetworkProcess"):
    p = os.path.join(dist, bin_name)
    imps, exps = parse_mod(p)
    avail = {k: set(v) for k, v in all_exp.items()}
    for nm, kind in exps:
        avail.setdefault(nm, set()).add(kind)
    missing = []
    for mname, (mimps, _) in [(bin_name, (imps, exps))] + list(mod_data.items()):
        for mod, fld, kind in mimps:
            if mod == "wali": continue
            if mod == "env" and fld in builtin_env: continue
            if mod in ("GOT.mem", "GOT.func") and fld in builtin_env: continue
            if fld not in avail:
                missing.append(f"{mname}: {mod}.{fld}")
    print(f"[{bin_name}] missing={len(missing)}")
    for x in missing[:30]:
        print(f"  MISSING {x}")
PYEOF
