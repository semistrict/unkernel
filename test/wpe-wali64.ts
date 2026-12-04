// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
// End-to-end test of multi-process WPE WebKit 2.52.4 (MiniBrowser + WPEWebProcess + WPENetworkProcess)
// running natively as wasm64-wali-linux-musl (wali64) inside unkernel Linux.
import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createKernel, directBackend, NetStack, nodeFs, serveWasiPrograms } from "../js/node.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distro = path.join(root, "vendor/build/distro/alpine.erofs");
const kwwasiBin = path.join(root, "vendor/build/kwwasi");
const wpeDist = path.join(root, process.env.WPE_DEBUG ? "vendor/build/wpe-webkit-wali64/bin" : "vendor/build/wpe-wali64-dist");
const outDir = path.join(root, "vendor/build/wpe-test-out");
const fontsDir = path.join(root, "vendor/build/wpe-test-fonts");

if (!existsSync(distro)) throw new Error(`missing ${distro}`);
if (!existsSync(kwwasiBin)) throw new Error(`missing ${kwwasiBin}`);
if (!existsSync(path.join(wpeDist, "MiniBrowser"))) throw new Error(`missing ${wpeDist}/MiniBrowser`);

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
for (const f of ["local.png", "https.png"]) {
	rmSync(path.join(outDir, f), { force: true });
}

const mounts: Record<string, { fs: ReturnType<typeof nodeFs>; readOnly?: boolean }> = {
	"/mnt/wpe": { fs: nodeFs(wpeDist), readOnly: true },
	"/mnt/kw": { fs: nodeFs(path.dirname(kwwasiBin)), readOnly: true },
	"/mnt/out": { fs: nodeFs(outDir) },
	"/mnt/fonts": { fs: nodeFs(fontsDir), readOnly: true },
};

const vm = await createKernel({
	distro,
	net: new NetStack({ backend: directBackend() }),
	log: () => {},
	mounts,
});
const wasi = serveWasiPrograms(vm.vsock!, {
	log: (m) => {
		if (!m.includes("SYS_sched_")) process.stderr.write(`[wasi] ${m}\n`);
	},
});

function assertValidPng(filePath: string) {
	assert.ok(existsSync(filePath), `expected screenshot at ${filePath}`);
	const buf = readFileSync(filePath);
	assert.ok(buf.length > 2000, `screenshot ${filePath} too small (${buf.length} bytes)`);
	assert.deepEqual([...buf.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], `invalid PNG header in ${filePath}`);
	const width = buf.readUInt32BE(16);
	const height = buf.readUInt32BE(20);
	console.log(`[ok] ${path.basename(filePath)}: ${width}x${height} (${buf.length} bytes)`);
}

try {
	console.log("=== Step 1: Register binfmt_misc + fonts.conf + MiniBrowser --version ===");
	const r1 = await vm.exec("sh", ["-c", `
		set -e
		mkdir -p /usr/lib/kw /tmp/wpe-cache /tmp/wpe-data /tmp/wpe-xdg /etc/fonts /tmp/fc-cache
		cp /mnt/kw/kwwasi /usr/lib/kw/kwwasi
		chmod 755 /usr/lib/kw/kwwasi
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
		WEBKIT_EXEC_PATH=/mnt/wpe /mnt/wpe/MiniBrowser --version
	`], { user: "root" });
	assert.equal(r1.exitCode, 0, `version failed: ${r1.stderr}`);
	assert.match(r1.stdout, /WPE WebKit 2\.52\.4/);
	console.log(r1.stdout.trim());

	console.log("=== Step 2: Multi-process HTTP + JS beacon + Skia CPU screenshot ===");
	const r2 = await vm.exec("sh", ["-c", `
		export WEBKIT_EXEC_PATH=/mnt/wpe
		export XDG_RUNTIME_DIR=/tmp/wpe-xdg
		export XDG_CACHE_HOME=/tmp/wpe-cache
		export XDG_DATA_HOME=/tmp/wpe-data
		export HOME=/root
		export WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1
		cat > /tmp/handler.sh <<'EOF'
#!/bin/sh
read -r reqline
reqline=$(printf '%s' "$reqline" | tr -d '\r')
echo "$reqline" >> /tmp/reqs.log
while read -r hdr; do
  hdr=$(printf '%s' "$hdr" | tr -d '\r')
  [ -z "$hdr" ] && break
done
case "$reqline" in
  "GET /beacon"*)
    printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'
    ;;
  *)
    HTML='<!doctype html><html><head><title>WPE 2.52.4 on WALI64</title><style>
body { margin: 0; font-family: Arial, sans-serif; background: linear-gradient(135deg, #0f172a, #1e3a5f); color: #f8fafc; padding: 40px; }
.card { background: rgba(255,255,255,0.1); border: 2px solid #38bdf8; border-radius: 16px; padding: 28px; max-width: 680px; }
h1 { margin: 0 0 12px; color: #38bdf8; font-size: 36px; }
.badge { display: inline-block; background: #22c55e; color: #052e16; font-weight: bold; padding: 6px 14px; border-radius: 999px; }
#out { margin-top: 16px; font-family: "Courier New", monospace; font-size: 15px; color: #fde68a; }
canvas { margin-top: 20px; border-radius: 8px; background: #020617; }
</style></head><body><div class="card">
<span class="badge">LIVE ON UNKERNEL LINUX</span>
<h1>WPE WebKit 2.52.4 (WALI64)</h1>
<p>Multi-process WebKit2 (MiniBrowser + WPEWebProcess + WPENetworkProcess) running natively as wasm64-wali-linux-musl with Skia CPU rendering.</p>
<div id="out">running js...</div>
<canvas id="c" width="600" height="160"></canvas>
</div><script>
const ans = 6 * 7;
const info = "ans=" + ans + "&w=" + window.innerWidth + "x" + window.innerHeight + "&ua=" + encodeURIComponent(navigator.userAgent);
document.getElementById("out").textContent = "JS OK: 6 * 7 = " + ans + " | viewport " + window.innerWidth + "x" + window.innerHeight;
const ctx = document.getElementById("c").getContext("2d");
for (let i = 0; i < 6; i++) {
  ctx.fillStyle = ["#ef4444","#f97316","#eab308","#22c55e","#3b82f6","#a855f7"][i];
  ctx.fillRect(20 + i * 95, 25, 75, 110);
}
fetch("/beacon?" + info);
</script></body></html>'
    LEN=$(printf '%s' "$HTML" | wc -c)
    printf 'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' "$LEN" "$HTML"
    ;;
esac
EOF
		chmod 755 /tmp/handler.sh
		rm -f /tmp/reqs.log
		( while true; do nc -l -p 18080 -e /tmp/handler.sh || break; done ) &
		SRVPID=$!
		sleep 0.3
		timeout 20 /mnt/wpe/MiniBrowser --headless --size=800x600 --screenshot=/mnt/out/local.png 'http://127.0.0.1:18080/'
		RC=$?
		kill $SRVPID 2>/dev/null || true
		echo "MINI_RC=$RC"
		echo "=== REQS ==="
		cat /tmp/reqs.log 2>/dev/null || true
	`], { user: "root" });
	console.log(r2.stdout);
	if (r2.stderr.trim()) console.error("stderr:\n" + r2.stderr);
	assert.match(r2.stdout, /GET \/ HTTP\/1\.1/);
	assert.match(r2.stdout, /GET \/beacon\?ans=42&w=800x600&ua=Mozilla/);
	assert.match(r2.stdout, /SCREENSHOT: \/mnt\/out\/local\.png \(800x600\) title=WPE 2\.52\.4 on WALI64/);
	assertValidPng(path.join(outDir, "local.png"));

	if (!process.env.WPE_SKIP_HTTPS) {
		console.log("=== Step 3: Live HTTPS load + screenshot (https://example.com/) ===");
		const r3 = await vm.exec("sh", ["-c", `
			export WEBKIT_EXEC_PATH=/mnt/wpe
			export XDG_RUNTIME_DIR=/tmp/wpe-xdg
			export XDG_CACHE_HOME=/tmp/wpe-cache
			export XDG_DATA_HOME=/tmp/wpe-data
			export HOME=/root
			export WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1
			ls -la /etc/ssl/certs/ca-certificates.crt 2>/dev/null || echo "no system ca-certificates.crt"
			timeout 25 /mnt/wpe/MiniBrowser --headless --size=1024x768 --screenshot=/mnt/out/https.png 'https://example.com/'
			echo "HTTPS_RC=$?"
		`], { user: "root" });
		console.log(r3.stdout);
		if (r3.stderr.trim()) console.error("stderr:\n" + r3.stderr);
		assert.match(r3.stdout, /SCREENSHOT: \/mnt\/out\/https\.png \(1024x768\) title=Example Domain/);
		assertValidPng(path.join(outDir, "https.png"));
	}

	console.log("ALL WPE WEBKIT 2.52.4 WALI64 TESTS PASSED!");
} finally {
	wasi.close();
	await vm.stop();
}
