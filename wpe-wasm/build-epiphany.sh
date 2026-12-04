#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
# Build GNOME Web (Epiphany 47.2) + WebKitGTK 6.0 for wasm64-wali-linux-musl (wali64).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SYSROOT="$ROOT/vendor/build/sysroot-wpe-wali64"
WASI_SDK="$ROOT/vendor/toolchain/wasi-sdk"
TC="$ROOT/wpe-wasm/toolchains"
BUILD_ROOT="$ROOT/vendor/build/wpe-deps-wali64"
GTK_WEBKIT_BUILD="$ROOT/vendor/build/webkitgtk-wali64"
MESON_GTK_CROSS="$BUILD_ROOT/meson-gtk-wali64.ini"
DL="$BUILD_ROOT/dl"
HOST_PREFIX="$BUILD_ROOT/host"
WORK="$BUILD_ROOT/epiphany-stage"
DIST="$ROOT/vendor/build/epiphany-wali64-dist"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 8)}"

mkdir -p "$WORK/wk-stage" "$WORK/pkgconfig" "$WORK/bin" "$DIST/schemas"
printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/gtk4-update-icon-cache"
chmod +x "$WORK/bin/gtk4-update-icon-cache"

export PATH="$WORK/bin:$HOST_PREFIX/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$PATH"
export PKG_CONFIG_LIBDIR="$WORK/pkgconfig:$SYSROOT/lib/pkgconfig:$SYSROOT/share/pkgconfig"
export PKG_CONFIG_PATH=""

echo "==> 1. Staging WebKitGTK 6.0 headers and patched .pc files"
python3 - "$GTK_WEBKIT_BUILD/Source/JavaScriptCore/cmake_install.cmake" "$GTK_WEBKIT_BUILD/Source/WebKit/cmake_install.cmake" "$WORK/wk-stage" <<'PYEOF'
import os, re, shutil, sys
jsc_cmake, wk_cmake, out = sys.argv[1:4]
for cm in (jsc_cmake, wk_cmake):
    txt = open(cm).read()
    for m in re.finditer(r'file\(INSTALL DESTINATION "\$\{CMAKE_INSTALL_PREFIX\}/([^"]+)" TYPE FILE FILES\s+(.*?)\)', txt, re.S):
        dest = os.path.join(out, m.group(1))
        os.makedirs(dest, exist_ok=True)
        for p in re.findall(r'"([^"]+)"', m.group(2)):
            if os.path.isfile(p):
                shutil.copy2(p, dest)
PYEOF

WK_STAGE_INC="$WORK/wk-stage/include"
cp -f "$GTK_WEBKIT_BUILD/Source/JavaScriptCore/javascriptcoregtk-6.0.pc" \
      "$GTK_WEBKIT_BUILD/Source/WebKit/webkitgtk-6.0.pc" \
      "$GTK_WEBKIT_BUILD/Source/WebKit/webkitgtk-web-process-extension-6.0.pc" \
      "$WORK/pkgconfig/"

python3 - "$WORK/pkgconfig" "$GTK_WEBKIT_BUILD/lib" "$SYSROOT/lib" "$WK_STAGE_INC" <<'PYEOF'
import os, sys
pcdir, wklib, syslib, wkinc = sys.argv[1:5]

jsc_pc = os.path.join(pcdir, "javascriptcoregtk-6.0.pc")
if os.path.exists(jsc_pc):
    txt = open(jsc_pc).read()
    txt = txt.replace("includedir=${prefix}/include", f"includedir={wkinc}")
    txt = txt.replace("Libs: -L${libdir} -ljavascriptcoregtk-6.0",
                      f"Libs: -L{wklib} -L{syslib} -ljavascriptcoregtk-6.0 -lWTFGTK -lc++ -lc++abi -licui18n -licuuc -licudata")
    open(jsc_pc, "w").write(txt)

extra = (
    f"-L{wklib} -L{syslib} "
    "-Wl,--undefined=adw_get_resource -Wl,--undefined=adw_stylesheet_get_resource "
    "-Wl,--undefined=_gtk_get_resource -Wl,--undefined=_gdk_get_resource -Wl,--undefined=_gsk_get_resource "
    "-Wl,--undefined=WebKitResourcesGResourceBundle_get_resource -Wl,--undefined=ModernMediaControlsGResourceBundle_get_resource "
    "-lwebkitgtk-6.0 -lWebCore -lPAL -ljavascriptcoregtk-6.0 -lWTFGTK -lSkia -lxdgmime "
    "-lgioopenssl -ltlsbase -lssl -lcrypto -lnghttp2 -lpsl -lbrotlidec -lbrotlicommon "
    "-lwebp -lwebpmux -lwebpdemux -lsharpyuv -lsoup-3.0 -lxml2 -lsqlite3 "
    "-lharfbuzz-icu -lharfbuzz-gobject -lharfbuzz -lfreetype -lfontconfig -lexpat "
    "-lpng16 -ljpeg -lgcrypt -lgpg-error -ltasn1 -lsecret-1 -lc++ -lc++abi -licui18n -licuuc -licudata -lz"
)
for name in ("webkitgtk-6.0.pc", "webkitgtk-web-process-extension-6.0.pc"):
    p = os.path.join(pcdir, name)
    if os.path.exists(p):
        txt = open(p).read()
        txt = txt.replace("includedir=${prefix}/include", f"includedir={wkinc}")
        txt = txt.replace("-L${libdir} -lwebkitgtk-6.0", extra, 1)
        open(p, "w").write(txt)
PYEOF

python3 - "$MESON_GTK_CROSS" "$WORK/meson-epiphany.ini" "$WORK/pkgconfig" <<'PYEOF'
import sys
src, dst, pcdir = sys.argv[1:4]
txt = open(src).read()
txt = txt.replace("pkg_config_libdir = [", f"pkg_config_libdir = ['{pcdir}', ")
txt = txt.replace("pkg_config_libdir = '", f"pkg_config_libdir = '{pcdir}:")
open(dst, "w").write(txt)
PYEOF

echo "==> 2. Fetching and preparing GNOME Web (Epiphany 47.2)"
mkdir -p "$DL"
if [ ! -d "$DL/epiphany-47.2" ]; then
	curl -fsSL "https://download.gnome.org/sources/epiphany/47/epiphany-47.2.tar.xz" -o "$DL/epiphany.tar.xz"
	tar -xf "$DL/epiphany.tar.xz" -C "$DL"
fi
chmod -R u+w "$DL/epiphany-47.2"

# Patch Epiphany 47.2 for static wali64 (static internal libs; remove unused gstreamer/gcr-4/gck-2)
python3 - "$DL/epiphany-47.2" <<'PYEOF'
import glob, os, sys
root = sys.argv[1]

# 1. Remove gstreamer/gcr-4/gck-2 from top-level meson.build and skip tests/help
mb = os.path.join(root, "meson.build")
s = open(mb).read()
s = s.replace("gck_dep = dependency('gck-2')", "gck_dep = declare_dependency()")
s = s.replace("gcr_dep = dependency('gcr-4', version: '>= 3.9.0')", "gcr_dep = declare_dependency()")
s = s.replace("gstreamer_dep = dependency('gstreamer-1.0')", "gstreamer_dep = declare_dependency()")
s = s.replace("subdir('help')", "# subdir('help')")
s = s.replace("subdir('tests')", "# subdir('tests')")
open(mb, "w").write(s)

# 2. Build internal Epiphany libraries as static_library
for rel in [
    "lib/autofill/meson.build",
    "lib/meson.build",
    "lib/sync/meson.build",
    "src/meson.build",
    "embed/web-process-extension/meson.build",
]:
    p = os.path.join(root, rel)
    t = open(p).read()
    t = t.replace("shared_library(", "static_library(")
    t = t.replace("shared_module(", "static_library(")
    open(p, "w").write(t)

# 3. Replace single gst_version_string() call in About troubleshooting info
wc = os.path.join(root, "src/window-commands.c")
t = open(wc).read()
t = t.replace("#include <gst/gst.h>", '#define gst_version_string() "GStreamer disabled"')
open(wc, "w").write(t)

# 4. Lightweight stub for smartcard client cert manager (no p11-kit/gck-2)
ccm = os.path.join(root, "embed/ephy-client-certificate-manager.c")
open(ccm, "w").write("""#include "config.h"
#include "ephy-client-certificate-manager.h"

struct EphyClientCertificateManager { int unused; };

EphyClientCertificateManager *
ephy_client_certificate_manager_request_certificate (WebKitWebView               *web_view,
                                                     WebKitAuthenticationRequest *request)
{
  (void)web_view;
  if (request)
    webkit_authentication_request_cancel (request);
  return NULL;
}

void
ephy_client_certificate_manager_request_certificate_pin (EphyClientCertificateManager *self,
                                                         WebKitWebView                *web_view,
                                                         WebKitAuthenticationRequest  *request)
{
  (void)self; (void)web_view;
  if (request)
    webkit_authentication_request_cancel (request);
}

void
ephy_client_certificate_manager_free (EphyClientCertificateManager *self)
{
  g_free (self);
}
""")

# 5. Lightweight AdwDialog for certificate viewer (no gcr-4)
cdlg = os.path.join(root, "src/ephy-certificate-dialog.c")
open(cdlg, "w").write("""#include "config.h"
#include "ephy-certificate-dialog.h"

struct _EphyCertificateDialog {
  AdwDialog parent_instance;
};

G_DEFINE_FINAL_TYPE (EphyCertificateDialog, ephy_certificate_dialog, ADW_TYPE_DIALOG)

static void ephy_certificate_dialog_class_init (EphyCertificateDialogClass *klass) { (void)klass; }
static void ephy_certificate_dialog_init (EphyCertificateDialog *self) { (void)self; }

AdwDialog *
ephy_certificate_dialog_new (const char          *address,
                             GTlsCertificate     *certificate,
                             GTlsCertificateFlags tls_errors,
                             EphySecurityLevel    security_level)
{
  AdwDialog *dlg;
  GtkWidget *lbl;
  (void)certificate; (void)security_level;
  dlg = g_object_new (EPHY_TYPE_CERTIFICATE_DIALOG, "title", address ? address : "Certificate", NULL);
  lbl = gtk_label_new (tls_errors == 0 ? "TLS certificate verified." : "TLS certificate has verification warnings.");
  gtk_widget_set_margin_top (lbl, 24);
  gtk_widget_set_margin_bottom (lbl, 24);
  gtk_widget_set_margin_start (lbl, 24);
  gtk_widget_set_margin_end (lbl, 24);
  adw_dialog_set_child (dlg, lbl);
  return dlg;
}
""")

# 6. Avoid duplicate symbol collision with static libadwaita-1.a
for p in glob.glob(os.path.join(root, "src/webextension/*.[ch]")):
    txt = open(p).read()
    nt = txt.replace("adw_widget_compute_expand", "ephy_adw_widget_compute_expand") \
            .replace("adw_widget_get_request_mode", "ephy_adw_widget_get_request_mode")
    if nt != txt:
        open(p, "w").write(nt)

# 7. Don't abort() in xdp_portal_new() when running without a D-Bus session bus (e.g. unkernel Alpine)
fh = os.path.join(root, "lib/ephy-file-helpers.c")
t = open(fh).read()
t = t.replace("global_portal = xdp_portal_new ();", "global_portal = xdp_portal_initable_new (NULL);")
open(fh, "w").write(t)

# 8. Explicitly register static GResource bundles from libadwaita, libgtk-4, and libwebkitgtk-6.0
em = os.path.join(root, "src/ephy-main.c")
t = open(em).read()
if "adw_get_resource" not in t:
    reg = """
extern GResource *adw_get_resource (void);
extern GResource *adw_stylesheet_get_resource (void);
extern GResource *_gtk_get_resource (void);
extern GResource *_gdk_get_resource (void);
extern GResource *_gsk_get_resource (void);
extern GResource *WebKitResourcesGResourceBundle_get_resource (void);
extern GResource *ModernMediaControlsGResourceBundle_get_resource (void);
static void ephy_register_static_resources (void) {
  g_resources_register (adw_get_resource ());
  g_resources_register (adw_stylesheet_get_resource ());
  g_resources_register (_gtk_get_resource ());
  g_resources_register (_gdk_get_resource ());
  g_resources_register (_gsk_get_resource ());
  g_resources_register (WebKitResourcesGResourceBundle_get_resource ());
  g_resources_register (ModernMediaControlsGResourceBundle_get_resource ());
}
int
main (int   argc,"""
    t = t.replace("int\nmain (int   argc,", reg, 1)
    t = t.replace("  g_setenv (\"PULSE_PROP_application.icon_name\"", "  ephy_register_static_resources ();\n  g_setenv (\"PULSE_PROP_application.icon_name\"", 1)
    open(em, "w").write(t)
PYEOF

echo "==> 3. Configuring and building GNOME Web (Epiphany 47.2)"
rm -rf "$BUILD_ROOT/epiphany"
meson setup "$BUILD_ROOT/epiphany" "$DL/epiphany-47.2" \
	--cross-file "$WORK/meson-epiphany.ini" \
	--prefix /usr --libdir lib \
	-Dunit_tests=disabled -Dgranite=disabled \
	> "$BUILD_ROOT/epiphany.log" 2>&1 || { tail -n 60 "$BUILD_ROOT/epiphany.log"; exit 1; }
ninja -C "$BUILD_ROOT/epiphany" -j "$JOBS" src/epiphany data/org.gnome.Epiphany.enums.xml >> "$BUILD_ROOT/epiphany.log" 2>&1 || { tail -n 80 "$BUILD_ROOT/epiphany.log"; exit 1; }

echo "==> 4. Post-processing wasm64 binaries with Binaryen (--fpcast-emu / --spill-pointers)"
WOPT=(
	"$ROOT/vendor/build/binaryen/bin/wasm-opt"
	--enable-memory64 --enable-threads --enable-bulk-memory --enable-sign-ext
	--enable-nontrapping-float-to-int --enable-mutable-globals --enable-simd
	--enable-multivalue --enable-reference-types --enable-tail-call
	--fpcast-emu --pass-arg=max-func-params@40 --strip-debug
)
"${WOPT[@]}" "$BUILD_ROOT/epiphany/src/epiphany" -o "$DIST/epiphany" &
P1=$!
"${WOPT[@]}" "$GTK_WEBKIT_BUILD/bin/WebKitNetworkProcess" -o "$DIST/WebKitNetworkProcess" &
P2=$!
"${WOPT[@]}" --spill-pointers "$GTK_WEBKIT_BUILD/bin/WebKitWebProcess" -o "$DIST/WebKitWebProcess" &
P3=$!
"${WOPT[@]}" "$GTK_WEBKIT_BUILD/bin/MiniBrowser" -o "$DIST/MiniBrowser" &
P4=$!
wait "$P1" && wait "$P2" && wait "$P3" && wait "$P4"
chmod 755 "$DIST/epiphany" "$DIST/WebKitNetworkProcess" "$DIST/WebKitWebProcess" "$DIST/MiniBrowser"

echo "==> 5. Compiling GSettings schemas (gsettings-desktop-schemas + gtk4 + epiphany)"
rm -f "$DIST/schemas/"*
cp -f "$SYSROOT/share/glib-2.0/schemas/"*.xml "$DIST/schemas/" 2>/dev/null || true
cp -f "$DL/epiphany-47.2/data/org.gnome.epiphany.gschema.xml" "$DIST/schemas/"
cp -f "$BUILD_ROOT/epiphany/data/org.gnome.Epiphany.enums.xml" "$DIST/schemas/"
glib-compile-schemas --strict "$DIST/schemas"

echo "=== GNOME WEB (EPIPHANY 47.2) WALI64 BUILD COMPLETE ==="
ls -lh "$DIST/epiphany" "$DIST/MiniBrowser" "$DIST/WebKitNetworkProcess" "$DIST/WebKitWebProcess" "$DIST/schemas/gschemas.compiled"
