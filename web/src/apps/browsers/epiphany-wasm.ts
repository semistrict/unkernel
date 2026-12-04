// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
// GNOME Web (Wasm): Epiphany 47.2 + WebKitGTK 6.0 (2.52.4) compiled to
// wasm64-wali-linux-musl (wali64), running natively on the browser's Wasm
// engine via kwwasi over the page's Wayland desktop (wayland.ts) with GTK4's
// Cairo software renderer (GSK_RENDERER=cairo) and Skia CPU in WebKitWebProcess.
import type { TerminalApp } from "../types.ts";

/** GNOME Web compass icon (crafted). */
export const GNOME_WEB_ICON = {
	svg: '<circle cx="12" cy="12" r="9.5" fill="none" stroke="currentColor" stroke-width="1.8"/><polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76" fill="currentColor"/><circle cx="12" cy="12" r="1.3" fill="#0f172a"/>',
};

const SETUP_SH = `#!/bin/sh
set -e
if [ -f dist/kwwasi ]; then
	if ! cmp -s dist/kwwasi /usr/lib/kw/kwwasi 2>/dev/null; then
		install -d /usr/lib/kw
		install -m 755 dist/kwwasi /usr/lib/kw/kwwasi
	fi
fi
mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
if [ ! -e /proc/sys/fs/binfmt_misc/wasi ]; then
	printf ':wasi:M::\\x00asm\\x01\\x00\\x00\\x00::/usr/lib/kw/kwwasi:P' > /proc/sys/fs/binfmt_misc/register
fi
if [ ! -f /opt/epiphany-wasm/.ready-shared ] || [ -f dist/epiphany-shared.tar.zst ]; then
	if [ ! -f dist/epiphany-shared.tar.zst ]; then
		echo "epiphany-wasm: bundle not found in dist/ (start the Vite dev server with vendor/build/epiphany-wali64-bundle built)" >&2
		exit 1
	fi
	rm -rf /opt/epiphany-wasm
	install -d /opt/epiphany-wasm
	echo "Unpacking dynamically linked GNOME Web (Wasm) into /opt/epiphany-wasm..."
	zstd -dc dist/epiphany-shared.tar.zst | tar -xf - -C /opt/epiphany-wasm
	chmod 755 /opt/epiphany-wasm/epiphany /opt/epiphany-wasm/WebKitNetworkProcess /opt/epiphany-wasm/WebKitWebProcess
	rm -f dist/epiphany-shared.tar.zst
	touch /opt/epiphany-wasm/.ready-shared
fi
`;

const LAUNCH_SH = `#!/bin/sh
set -e
PROF="$HOME/.local/share/epiphany-wasm-prof"
mkdir -p "$PROF" "$PROF/config/gtk-4.0"
[ -f "$PROF/.migrated" ] || echo 38 > "$PROF/.migrated"
# Pin GTK's Xft DPI to 96 (96 * 1024 = 98304) so WebKitGTK does not fall back
# to raw wl_output physical DPI (~220 DPI on HiDPI) and double-zoom web pages.
printf '[Settings]\\ngtk-xft-dpi=98304\\n' > "$PROF/config/gtk-4.0/settings.ini"
export XDG_CONFIG_HOME="$PROF/config"
export LD_LIBRARY_PATH=/opt/epiphany-wasm/lib
export GDK_BACKEND=wayland
export GSK_RENDERER=cairo
export GSETTINGS_SCHEMA_DIR=/opt/epiphany-wasm/schemas
export WEBKIT_EXEC_PATH=/opt/epiphany-wasm
export WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1
export WEBKIT_DISABLE_DMABUF_RENDERER=1
export XKB_CONFIG_ROOT=/usr/share/X11/xkb
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
export FONTCONFIG_FILE=/etc/fonts/fonts.conf
export NO_AT_BRIDGE=1
unset DBUS_SESSION_BUS_ADDRESS
exec /opt/epiphany-wasm/epiphany --profile="$PROF" --private-instance https://example.com/
`;

interface WaliManifest {
	files: { name: string; sha256: string; size: number }[];
}

export default {
	id: "epiphany-wasm",
	title: "GNOME Web (Wasm)",
	desc: "GNOME Web 47.2 + WebKitGTK 6.0 compiled to wasm64 (wali64), running natively on the browser's Wasm engine",
	icon: GNOME_WEB_ICON,
	colors: ["#0ea5e9", "#0f172a"],
	needs: { net: true, wayland: true },
	packages: { debian: ["zstd", "adwaita-icon-theme", "xkb-data", "fonts-dejavu-core", "ca-certificates"] },
	waylandIds: ["epiphany"],
	bundle: {
		path: "dist",
		unless: "test -f /opt/epiphany-wasm/.ready-shared && test -x /opt/epiphany-wasm/epiphany",
		async files() {
			const res = await fetch("/_wali/epiphany/manifest.json", { cache: "no-store" });
			if (!res.ok) throw new Error(`GNOME Web (Wasm) bundle unavailable (HTTP ${res.status})`);
			const m = (await res.json()) as WaliManifest;
			return m.files.map((f) => ({
				url: new URL(`/_wali/epiphany/${f.name}`, location.href).href,
				sha256: f.sha256,
				size: f.size,
				cors: true,
			}));
		},
	},
	files: {
		"setup.sh": { content: SETUP_SH, mode: 0o755 },
		"launch.sh": { content: LAUNCH_SH, mode: 0o755 },
	},
	commands: ["$SUDO ./setup.sh", "./launch.sh"],
} satisfies TerminalApp;
