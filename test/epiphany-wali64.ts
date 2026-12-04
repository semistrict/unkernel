// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
// End-to-end test of GNOME Web (Epiphany 47.2) + WebKitGTK 6.0 (2.52.4)
// running natively as wasm64-wali-linux-musl (wali64) inside unkernel Linux,
// composited live over Wayland via wland/headless.
import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createKernel, directBackend, NetStack, nodeFs, serveWasiPrograms } from "../js/node.ts";
// @ts-ignore wland lives under web/node_modules
import { createHeadless, encodePNG } from "../web/node_modules/wland/dist/headless.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distro = path.join(root, "vendor/build/distro/alpine.erofs");
const kwwasiBin = path.join(root, "vendor/build/kwwasi");
const wlandrBin = path.join(root, "vendor/build/wlandr");
const useShared = process.env.EPIPHANY_SHARED === "1";
const ephyDist = path.join(root, useShared ? "vendor/build/epiphany-wali64-shared" : "vendor/build/epiphany-wali64-dist");
const outDir = path.join(root, "vendor/build/epiphany-test-out");
const fontsDir = path.join(root, "vendor/build/wpe-test-fonts");

const required: readonly [string, string][] = [
	["distro", distro],
	["kwwasi", kwwasiBin],
	["wlandr", wlandrBin],
	["epiphany", path.join(ephyDist, "epiphany")],
];
for (const [label, p] of required) {
	if (!existsSync(p)) throw new Error(`missing ${label}: ${p}`);
}

mkdirSync(outDir, { recursive: true });
mkdirSync(fontsDir, { recursive: true });
for (const src of [
	"/System/Library/Fonts/Supplemental/Arial.ttf",
	"/System/Library/Fonts/Supplemental/Courier New.ttf",
	"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
	"/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]) {
	const dst = path.join(fontsDir, path.basename(src));
	if (existsSync(src) && !existsSync(dst)) copyFileSync(src, dst);
}

const vm = await createKernel({
	distro,
	net: new NetStack({ backend: directBackend() }),
	log: () => {},
	mounts: {
		"/mnt/ephy": { fs: nodeFs(ephyDist), readOnly: true },
		"/mnt/kw": { fs: nodeFs(path.dirname(kwwasiBin)), readOnly: true },
		"/mnt/out": { fs: nodeFs(outDir) },
		"/mnt/fonts": { fs: nodeFs(fontsDir), readOnly: true },
	},
});
const wasi = serveWasiPrograms(vm.vsock!, {
	log: (m) => {
		if (!m.includes("SYS_sched_")) process.stderr.write(`[wasi] ${m}\n`);
	},
});

const listener = vm.vsock!.listen(1023);
let commits = 0;
let lastTitles: string[] = [];
const headless = await createHeadless({
	link: listener,
	width: 1280,
	height: 800,
	scale: 1,
	background: [0x1e, 0x1e, 0x24, 0xff],
	onEvent(ev: { type: string; detail?: string }) {
		if (ev.type === "commit") commits++;
		else if (ev.type === "open") console.log("[wland] relay connected");
		else if (ev.type === "error") console.error(`[wland] error: ${ev.detail}`);
	},
	onWindowsChange() {
		const wins = headless.windows();
		lastTitles = wins.map((w: { title?: string; appId?: string; width: number; height: number }) =>
			`${w.appId ?? "?"}:"${w.title ?? ""}"(${w.width}x${w.height})`);
		if (wins.length > 0) console.log(`[wland] windows: ${lastTitles.join(", ")}`);
	},
});

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

try {
	console.log("=== Step 1: Register binfmt_misc + fonts.conf + version checks ===");
	const r1 = await vm.exec("sh", ["-c", `
		set -e
		mkdir -p /usr/lib/kw /tmp/ephy-xdg /tmp/ephy-cache /tmp/ephy-data /tmp/ephy-config /tmp/ephy-prof /etc/fonts /tmp/fc-cache /etc/xkb
		echo 38 > /tmp/ephy-prof/.migrated
		chmod 700 /tmp/ephy-xdg
		cp /mnt/kw/kwwasi /usr/lib/kw/kwwasi
		cp /mnt/kw/wlandr /usr/lib/kw/wlandr
		chmod 755 /usr/lib/kw/kwwasi /usr/lib/kw/wlandr
		mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
		[ -e /proc/sys/fs/binfmt_misc/wasi ] || echo -n ':wasi:M::\\x00asm\\x01\\x00\\x00\\x00::/usr/lib/kw/kwwasi:P' > /proc/sys/fs/binfmt_misc/register
		cat > /etc/fonts/fonts.conf <<'FC'
<?xml version="1.0"?>
<fontconfig>
  <dir>/mnt/fonts</dir>
  <dir>/usr/share/fonts</dir>
  <cachedir>/tmp/fc-cache</cachedir>
  <alias><family>sans-serif</family><prefer><family>Arial</family><family>DejaVu Sans</family></prefer></alias>
  <alias><family>monospace</family><prefer><family>Courier New</family><family>DejaVu Sans Mono</family></prefer></alias>
</fontconfig>
FC
		export LD_LIBRARY_PATH=/mnt/ephy/lib
		export GSETTINGS_SCHEMA_DIR=/mnt/ephy/schemas
		export WEBKIT_EXEC_PATH=/mnt/ephy
		echo "Epiphany: $(/mnt/ephy/epiphany --version)"
	`], { user: "root" });
	console.log(r1.stdout.trim());
	if (r1.stderr) console.error("[step1 stderr]", r1.stderr);
	assert.equal(r1.exitCode, 0, `version check failed: ${r1.stderr}`);
	assert.match(r1.stdout, /Web (47\.2|[0-9a-f]{7})|Epiphany 47\.2|47\.2/);

	const browserCmd = process.env.TEST_BROWSER === "MiniBrowser"
		? "/mnt/ephy/MiniBrowser https://example.com/"
		: "/mnt/ephy/epiphany --profile=/tmp/ephy-prof --private-instance https://example.com/";
	const outName = process.env.TEST_BROWSER === "MiniBrowser" ? "minibrowser-https.png" : "epiphany-https.png";
	console.log(`=== Step 2: Launch wlandr + ${process.env.TEST_BROWSER || "GNOME Web (Epiphany 47.2)"} on https://example.com/ ===`);
	const runP = vm.exec("sh", ["-c", `
		export LD_LIBRARY_PATH=/mnt/ephy/lib
		export XDG_RUNTIME_DIR=/tmp/ephy-xdg
		export XDG_CACHE_HOME=/tmp/ephy-cache
		export XDG_DATA_HOME=/tmp/ephy-data
		export XDG_CONFIG_HOME=/tmp/ephy-config
		export XDG_DATA_DIRS=/mnt/ephy/share:/usr/share
		export HOME=/root
		export WAYLAND_DISPLAY=wayland-0
		export GDK_BACKEND=wayland
		export GSK_RENDERER=cairo
		export GSETTINGS_SCHEMA_DIR=/mnt/ephy/schemas
		export WEBKIT_EXEC_PATH=/mnt/ephy
		export WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1
		export WEBKIT_DISABLE_DMABUF_RENDERER=1
		export FONTCONFIG_FILE=/etc/fonts/fonts.conf
		export XKB_CONFIG_ROOT=/mnt/ephy/xkb
		export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
		export NO_AT_BRIDGE=1
		unset DBUS_SESSION_BUS_ADDRESS

		/usr/lib/kw/wlandr --display wayland-0 --buffers copy --link vsock:2:1023 > /tmp/wlandr.log 2>&1 &
		WPID=$!
		i=0
		while [ ! -S "$XDG_RUNTIME_DIR/wayland-0" ] && [ $i -lt 50 ]; do
			sleep 0.1
			i=$((i+1))
		done
		ls -la "$XDG_RUNTIME_DIR/wayland-0" || { cat /tmp/wlandr.log; exit 1; }

		${browserCmd} > /tmp/ephy.out 2> /tmp/ephy.err &
		EPID=$!
		echo "started epiphany pid=$EPID"
		sleep 12
		echo "=== epiphany still alive? ==="
		kill -0 $EPID 2>/dev/null && echo "YES" || echo "NO"
		echo "=== ephy.err ==="
		cat /tmp/ephy.err | head -n 60
		echo "=== wlandr.log ==="
		cat /tmp/wlandr.log | tail -n 30
		kill $EPID $WPID 2>/dev/null || true
		wait $EPID 2>/dev/null || true
	`], { user: "root" });

	// Poll for window map & live HTTPS title ("Example Domain"), dismiss the default-browser prompt via Escape, and capture PNG
	let shotTaken = false;
	let sawExampleDomain = false;
	let dismissedDialog = false;
	const deadline = Date.now() + 28000;
	while (Date.now() < deadline) {
		await sleep(500);
		const wins = headless.windows();
		const hasTitle = wins.some((w: { title?: string }) => (w.title ?? "").includes("Example Domain"));
		if (hasTitle && !sawExampleDomain) {
			sawExampleDomain = true;
			console.log(`[ok] GNOME Web loaded live HTTPS page: ${lastTitles.join(", ")}`);
		}
		if (sawExampleDomain && !dismissedDialog) {
			await sleep(1500);
			// Press Escape (evdev KEY_ESC = 1) via wland/headless to dismiss the "Set as Default Browser?" AdwAlertDialog
			headless.keyDown(1);
			await sleep(50);
			headless.keyUp(1);
			dismissedDialog = true;
			await sleep(1500);
			const img = headless.screenshot();
			const png = await encodePNG(img);
			writeFileSync(path.join(outDir, outName), png);
			shotTaken = true;
			console.log(`[ok] final screenshot saved (${img.width}x${img.height}, commits=${commits}, ${png.length} bytes)`);
			break;
		}
		if (wins.length > 0 && commits > 0 && !shotTaken) {
			const img = headless.screenshot();
			const png = await encodePNG(img);
			writeFileSync(path.join(outDir, outName), png);
			shotTaken = true;
			console.log(`[ok] first window frame captured (${img.width}x${img.height}, commits=${commits})`);
		}
	}

	const r2 = await runP;
	console.log("STEP2 EXIT:", r2.exitCode);
	console.log(r2.stdout);
	if (r2.stderr) console.error("[step2 stderr]", r2.stderr);

	assert.ok(shotTaken, `Epiphany never mapped a Wayland window (commits=${commits}, windows=${JSON.stringify(lastTitles)})`);
	assert.ok(sawExampleDomain, `Epiphany never loaded https://example.com/ (windows=${JSON.stringify(lastTitles)})`);
	console.log(`[stats] dsoCached=${wasi.stats.dsoCached} dsoHits=${wasi.stats.dsoHits}`);
	if (useShared) {
		assert.ok(wasi.stats.dsoCached >= 9, `expected >= 9 cached DSOs, got ${wasi.stats.dsoCached}`);
		assert.ok(wasi.stats.dsoHits >= 18, `expected >= 18 cross-process DSO cache hits, got ${wasi.stats.dsoHits}`);
	}
	console.log(`=== PASS: GNOME Web (${useShared ? "DYNAMICALLY LINKED" : "static"} wali64) rendered live over Wayland! ===`);
} finally {
	headless.dispose();
	listener.close();
	wasi.close();
	vm.stop();
}
