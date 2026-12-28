// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// End-to-end integration test for the kwjs host-JS execution device/bridge +
// WebContainers-style Node.js shim running against a real Linux 7.3 kernel
// (Alpine) with real Linux syscalls, TCP/IP stack, inotify, PTYs, subprocesses,
// signals, and guest-FS SQLite persistence.
//
// Run:
//   UNKERNEL_TEST_KERNEL=.../unkernel.wasm UNKERNEL_TEST_DISTRO_DIR=.../distro node --test test/js-host.test.ts

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it, before, after } from "node:test";
import { fileURLToPath } from "node:url";
import { createKernel, nodeFs, serveJsPrograms, type JsExecServer, type KernelHandle } from "../js/node.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const zig = process.env.ZIG ?? "zig";

const kernelPath = process.env.UNKERNEL_TEST_KERNEL
	? path.resolve(process.env.UNKERNEL_TEST_KERNEL)
	: path.join(root, "vendor/build/bundle/unkernel.wasm");
const distroPath = path.join(
	path.resolve(process.env.UNKERNEL_TEST_DISTRO_DIR ?? path.join(root, "vendor/build/distro")),
	"alpine.erofs",
);

const haveBundle = existsSync(kernelPath) && existsSync(distroPath);

describe("kwjs host-JS bridge + WebContainers-style Node.js shim (real Linux 7.3 guest)", { skip: !haveBundle && `missing ${kernelPath} or ${distroPath}` }, () => {
	let tmpDir: string;
	let vm: KernelHandle;
	let jsServer: JsExecServer;

	const sh = (cmd: string, input?: string) => vm.exec("sh", ["-c", cmd], { input, user: "root" });

	before(async () => {
		tmpDir = mkdtempSync(path.join(tmpdir(), "kwjs-test-"));
		execFileSync(zig, [
			"cc", "-target", "aarch64-linux-musl", "-mcpu=generic", "-O2", "-s", "-static",
			"-Wall", "-Wextra", "-Werror",
			"-o", path.join(tmpDir, "kwjs"),
			path.join(root, "guest/src/kwjs.c"),
		]);

		vm = await createKernel({
			kernel: kernelPath,
			distro: distroPath,
			log: () => {},
			mounts: { "/mnt/kwjs": { fs: nodeFs(tmpDir), readOnly: true } },
		});
		jsServer = serveJsPrograms(vm.vsock!, {
			log: (m) => process.stderr.write(`${m}\n`),
		});

		const setup = await sh(`set -e
			install -m 755 /mnt/kwjs/kwjs /usr/local/bin/kwjs
			ln -sf /usr/local/bin/kwjs /usr/local/bin/node
			mkdir -p /tmp/jswork
		`);
		assert.equal(setup.exitCode, 0, setup.stderr);
	});

	after(async () => {
		jsServer?.close();
		await vm?.stop();
		if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
	});

	it("runs CLI flags, process metadata, stdio pipes, and exit codes", async () => {
		const ver = await sh("node -v");
		assert.equal(ver.exitCode, 0, ver.stderr);
		assert.match(ver.stdout.trim(), /^v22\./);

		const ev = await sh(`FOO=bar node -e 'console.log(process.env.FOO, process.platform, process.arch, process.pid > 1, process.cwd())'`);
		assert.equal(ev.exitCode, 0, ev.stderr);
		assert.equal(ev.stdout.trim(), "bar linux arm64 true /root");

		const pr = await sh(`node -p "6 * 7"`);
		assert.equal(pr.exitCode, 0, pr.stderr);
		assert.equal(pr.stdout.trim(), "42");

		const piped = await sh(`printf "hello-from-pipe" | node -e '
			const chunks = [];
			process.stdin.on("data", c => chunks.push(c));
			process.stdin.on("end", () => process.stdout.write("GOT:" + Buffer.concat(chunks).toString()));
		'`);
		assert.equal(piped.exitCode, 0, piped.stderr);
		assert.equal(piped.stdout, "GOT:hello-from-pipe");

		const ex = await sh(`node -e 'process.exit(42)'`);
		assert.equal(ex.exitCode, 42);
	});

	it("exercises real Linux fs syscalls and Linux inotify fs.watch()", async () => {
		const r = await sh(`node -e '
			const fs = require("node:fs");
			const path = require("node:path");
			const assert = require("node:assert");

			const dir = fs.mkdtempSync("/tmp/jswork/fs-");
			const f = path.join(dir, "hello.txt");
			fs.writeFileSync(f, "line1\\n");
			fs.appendFileSync(f, "line2\\n");
			assert.strictEqual(fs.readFileSync(f, "utf8"), "line1\\nline2\\n");

			const st = fs.statSync(f);
			assert.ok(st.isFile() && st.size === 12);

			const link = path.join(dir, "sym.txt");
			fs.symlinkSync(f, link);
			assert.strictEqual(fs.readlinkSync(link), f);
			assert.strictEqual(fs.realpathSync(link), f);
			assert.ok(fs.lstatSync(link).isSymbolicLink());

			const ents = fs.readdirSync(dir, { withFileTypes: true }).map(d => d.name + ":" + (d.isSymbolicLink() ? "L" : "F")).sort();
			assert.deepStrictEqual(ents, ["hello.txt:F", "sym.txt:L"]);

			const cp = path.join(dir, "copy.txt");
			fs.copyFileSync(f, cp);
			assert.strictEqual(fs.readFileSync(cp, "utf8"), "line1\\nline2\\n");

			fs.rmSync(dir, { recursive: true });
			assert.strictEqual(fs.existsSync(dir), false);
			console.log("FS_OK");
		'`);
		assert.equal(r.exitCode, 0, r.stderr);
		assert.equal(r.stdout.trim(), "FS_OK");

		// Real Linux inotify: node watches /tmp/jswork/watchdir while a real guest sh writes a file!
		const w = await sh(`mkdir -p /tmp/jswork/watchdir && node -e '
			const fs = require("node:fs");
			const { spawn } = require("node:child_process");
			const watcher = fs.watch("/tmp/jswork/watchdir", (ev, name) => {
				if (name === "ping.txt") {
					console.log("WATCH_GOT:" + ev + ":" + name);
					watcher.close();
				}
			});
			spawn("sh", ["-c", "sleep 0.05 && echo hi > /tmp/jswork/watchdir/ping.txt"]);
		'`);
		assert.equal(w.exitCode, 0, w.stderr);
		assert.match(w.stdout, /WATCH_GOT:(rename|change):ping\.txt/);
	});

	it("loads CJS, ESM, JSON, and node_modules with package.json exports from guest FS", async () => {
		const r = await sh(`set -e
			mkdir -p /tmp/jswork/modtest/node_modules/demo-pkg/dist
			cat > /tmp/jswork/modtest/node_modules/demo-pkg/package.json << 'EOF'
{
  "name": "demo-pkg",
  "type": "module",
  "exports": {
    ".": { "import": "./dist/index.mjs", "require": "./dist/index.cjs" },
    "./sub": "./dist/sub.mjs"
  }
}
EOF
			echo 'export const greet = (n) => "esm-hello-" + n;' > /tmp/jswork/modtest/node_modules/demo-pkg/dist/index.mjs
			echo 'module.exports = { greet: (n) => "cjs-hello-" + n };' > /tmp/jswork/modtest/node_modules/demo-pkg/dist/index.cjs
			echo 'export default 99;' > /tmp/jswork/modtest/node_modules/demo-pkg/dist/sub.mjs
			cat > /tmp/jswork/modtest/app.mjs << 'EOF'
import { greet } from "demo-pkg";
import subVal from "demo-pkg/sub";
import path from "node:path";
const dyn = await import("node:os");
console.log(greet("world"), subVal, path.basename(import.meta.filename), dyn.platform());
EOF
			node /tmp/jswork/modtest/app.mjs
		`);
		assert.equal(r.exitCode, 0, r.stderr);
		assert.equal(r.stdout.trim(), "esm-hello-world 99 app.mjs linux");
	});

	it("runs real Linux http.createServer + client + raw WebSocket upgrade handoff", async () => {
		const r = await sh(`node -e '
			const http = require("node:http");
			const net = require("node:net");
			const assert = require("node:assert");

			const server = http.createServer((req, res) => {
				const chunks = [];
				req.on("data", c => chunks.push(c));
				req.on("end", () => {
					const body = Buffer.concat(chunks).toString();
					res.writeHead(200, { "Content-Type": "application/json" });
					res.end(JSON.stringify({ method: req.method, url: req.url, body }));
				});
			});

			server.on("upgrade", (req, socket, head) => {
				socket.write(
					"HTTP/1.1 101 Switching Protocols\\r\\n" +
					"Upgrade: websocket\\r\\n" +
					"Connection: Upgrade\\r\\n\\r\\n"
				);
				if (head.length) socket.write(head);
				socket.on("data", (d) => {
					socket.write("ECHO:" + d.toString());
					socket.end();
				});
			});

			server.listen(0, "127.0.0.1", () => {
				const { port } = server.address();
				// 1. Real HTTP POST through Linux loopback
				const req = http.request({ host: "127.0.0.1", port, path: "/api/test", method: "POST" }, (res) => {
					let out = "";
					res.on("data", c => out += c);
					res.on("end", () => {
						const j = JSON.parse(out);
						assert.strictEqual(j.method, "POST");
						assert.strictEqual(j.url, "/api/test");
						assert.strictEqual(j.body, "payload-123");

						// 2. Raw HTTP/1.1 Upgrade (WebSocket style) over raw socket
						const client = net.connect(port, "127.0.0.1", () => {
							client.write("GET /ws HTTP/1.1\\r\\nHost: localhost\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\n\\r\\n");
						});
						let wsBuf = "";
						let upgraded = false;
						client.on("data", (chunk) => {
							wsBuf += chunk.toString();
							if (!upgraded && wsBuf.includes("\\r\\n\\r\\n")) {
								upgraded = true;
								assert.ok(wsBuf.includes("101 Switching Protocols"));
								wsBuf = "";
								client.write("raw-ws-frame");
							} else if (upgraded && wsBuf.includes("ECHO:raw-ws-frame")) {
								console.log("HTTP_AND_UPGRADE_OK");
								client.destroy();
								server.close();
							}
						});
					});
				});
				req.end("payload-123");
			});
		'`);
		assert.equal(r.exitCode, 0, r.stderr);
		assert.equal(r.stdout.trim(), "HTTP_AND_UPGRADE_OK");
	});

	it("spawns real Linux subprocesses and recursively forks host-JS node children", async () => {
		const r = await sh(`node -e '
			const cp = require("node:child_process");
			const assert = require("node:assert");

			const u = cp.execFileSync("uname", ["-s", "-m"], { encoding: "utf8" }).trim();
			assert.strictEqual(u, "Linux aarch64");

			// Recursive node -> node spawn over real Linux pipes!
			const child = cp.spawn(process.execPath, ["-e", "console.log(\\"CHILD_PID_DIFF:\\" + (process.pid !== " + process.pid + "))"]);
			let out = "";
			child.stdout.on("data", d => out += d.toString());
			child.on("close", (code) => {
				assert.strictEqual(code, 0);
				console.log(u + "|" + out.trim());
			});
		'`);
		assert.equal(r.exitCode, 0, r.stderr);
		assert.equal(r.stdout.trim(), "Linux aarch64|CHILD_PID_DIFF:true");
	});

	it("runs real Linux PTYs via first-class node-pty shim", async () => {
		const r = await sh(`node -e '
			const pty = require("node-pty");
			const term = pty.spawn("/bin/sh", ["-c", "stty size; [ -t 0 ] && echo IS_TTY_YES"], { cols: 100, rows: 35 });
			let out = "";
			term.onData((d) => { out += d; });
			term.onExit(({ exitCode }) => {
				const clean = out.replace(/\\r/g, "").trim().split("\\n").map(s => s.trim()).join("|");
				console.log("PTY:" + exitCode + ":" + clean);
			});
		'`);
		assert.equal(r.exitCode, 0, r.stderr);
		assert.equal(r.stdout.trim(), "PTY:0:35 100|IS_TTY_YES");
	});

	it("persists real SQLite 3.51.3 databases (JSON1/CTEs/transactions) on guest Linux FS via node:sqlite", async () => {
		const r1 = await sh(`node -e '
			const { DatabaseSync } = require("node:sqlite");
			const fs = require("node:fs");
			const assert = require("node:assert");
			const db = new DatabaseSync("/tmp/jswork/app.db");
			db.exec("BEGIN; CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, meta TEXT); COMMIT;");
			assert.strictEqual(db.isOpen, true);
			assert.strictEqual(db.isTransaction, false);
			db.exec("BEGIN");
			assert.strictEqual(db.isTransaction, true);
			const ins = db.prepare("INSERT INTO items (name, meta) VALUES (?, ?)");
			ins.run("apple", JSON.stringify({ qty: 3 }));
			ins.run("banana", JSON.stringify({ qty: 7 }));
			db.prepare("UPDATE items SET meta = json_set(meta, \\x27$.qty\\x27, ?) WHERE name = ?").run(10, "apple");
			db.exec("COMMIT");
			db.close();
			const magic = fs.readFileSync("/tmp/jswork/app.db").subarray(0, 15).toString("utf8");
			assert.strictEqual(magic, "SQLite format 3");
			console.log("DB_WRITTEN:" + magic);
		'`);
		assert.equal(r1.exitCode, 0, r1.stderr);
		assert.equal(r1.stdout.trim(), "DB_WRITTEN:SQLite format 3");

		// Second independent node process runs CTE + JSON1 query against real SQLite file on disk
		const r2 = await sh(`node -e '
			const { DatabaseSync } = require("node:sqlite");
			const db = new DatabaseSync("/tmp/jswork/app.db");
			const rows = db.prepare("WITH q AS (SELECT name, json_extract(meta, \\x27$.qty\\x27) AS qty FROM items) SELECT name, qty FROM q ORDER BY name ASC").all();
			db.close();
			console.log(JSON.stringify(rows));
		'`);
		assert.equal(r2.exitCode, 0, r2.stderr);
		assert.equal(r2.stdout.trim(), `[{"name":"apple","qty":10},{"name":"banana","qty":7}]`);
	});

	it("supports host-accelerated crypto, zlib, caught SIGTERM, and instant SIGKILL worker termination", async () => {
		const cz = await sh(`node -e '
			const crypto = require("node:crypto");
			const zlib = require("node:zlib");
			const assert = require("node:assert");

			const digest = crypto.createHash("sha256").update("hello").digest("hex");
			assert.strictEqual(digest, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
			const gz = zlib.gzipSync("hello-rekernel-host-js");
			assert.strictEqual(zlib.gunzipSync(gz).toString("utf8"), "hello-rekernel-host-js");
			console.log("CRYPTO_ZLIB_OK");
		'`);
		assert.equal(cz.exitCode, 0, cz.stderr);
		assert.equal(cz.stdout.trim(), "CRYPTO_ZLIB_OK");

		// Caught SIGTERM delivers signal to JS handler cleanly
		const sig = await sh(`node -e '
			process.on("SIGTERM", () => {
				console.log("CAUGHT_SIGTERM");
				process.exit(7);
			});
			setTimeout(() => {}, 10000);
		' &
			pid=$!
			sleep 0.15
			kill -TERM "$pid"
			wait "$pid"
			echo "EXIT=$?"
		`);
		assert.match(sig.stdout, /CAUGHT_SIGTERM/);
		assert.match(sig.stdout, /EXIT=7/);

		// Uncaught SIGKILL on a tight infinite JS loop terminates the Worker immediately!
		const killed = await sh(`node -e 'while (true) {}' &
			pid=$!
			sleep 0.15
			kill -9 "$pid"
			wait "$pid" 2>/dev/null || true
			echo "KILLED_OK"
		`);
		assert.match(killed.stdout, /KILLED_OK/);
		// Wait briefly for host cleanup
		await new Promise((r) => setTimeout(r, 100));
		assert.equal(jsServer.stats.running, 0);
	});

	it("supports child_process.fork() AF_UNIX IPC, non-blocking fs.read(0), and cyclic v8.serialize()", async () => {
		// Real multi-process AF_UNIX IPC with large payload + disconnect
		const ipc = await sh(`set -e
			cat > /tmp/jswork/ipc-child.js << 'EOF'
process.on("message", (m) => {
	process.send({ len: m.data.length, doubled: m.x * 2, pid: process.pid });
	setTimeout(() => process.disconnect(), 10);
});
EOF
			node -e '
				const assert = require("node:assert/strict");
				const { fork } = require("node:child_process");
				const c = fork("/tmp/jswork/ipc-child.js");
				c.on("message", (m) => {
					assert.equal(m.len, 150000);
					assert.equal(m.doubled, 42);
					assert.ok(m.pid > 0 && m.pid !== process.pid);
					console.log("FORK_IPC_OK");
				});
				c.send({ x: 21, data: "A".repeat(150000) });
			'
		`);
		assert.equal(ipc.exitCode, 0, ipc.stderr);
		assert.equal(ipc.stdout.trim(), "FORK_IPC_OK");

		// Non-blocking epoll-backed fs.read(0) on a pipe must not block timers
		const pipeRead = await sh(`(sleep 0.08; printf "PING") | node -e '
			const fs = require("node:fs");
			const assert = require("node:assert/strict");
			let timerRan = false;
			setTimeout(() => { timerRan = true; }, 10);
			const buf = Buffer.alloc(16);
			fs.read(0, buf, 0, 16, null, (err, n) => {
				assert.ifError(err);
				assert.equal(buf.subarray(0, n).toString("utf8"), "PING");
				assert.equal(timerRan, true, "timer must run while fs.read(0) waits on pipe");
				console.log("ASYNC_PIPE_READ_OK");
			});
		'`);
		assert.equal(pipeRead.exitCode, 0, pipeRead.stderr);
		assert.equal(pipeRead.stdout.trim(), "ASYNC_PIPE_READ_OK");

		// Cyclic v8.serialize/deserialize + Node 22 builtins (MD5, crypto.hash, parseArgs, url.parse, Console, EventEmitterAsyncResource)
		const b = await sh(`node -e '
			const assert = require("node:assert/strict");
			const v8 = require("node:v8");
			const crypto = require("node:crypto");
			const util = require("node:util");
			const url = require("node:url");
			const { Console } = require("node:console");
			const { EventEmitterAsyncResource } = require("node:events");
			const { Blob } = require("node:buffer");

			const cyc = { name: "root", map: new Map([["k", 1]]), set: new Set([2]), re: /abc/gi, bi: 9n };
			cyc.self = cyc;
			const out = v8.deserialize(v8.serialize(cyc));
			assert.equal(out.self, out);
			assert.equal(out.map.get("k"), 1);
			assert.equal(out.set.has(2), true);
			assert.equal(out.re.source, "abc");
			assert.equal(out.bi, 9n);

			assert.equal(crypto.createHash("md5").update("hello").digest("hex"), "5d41402abc4b2a76b9719d911017c592");
			assert.equal(crypto.hash("sha256", "hello", "hex"), "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
			assert.equal(util.format(), "");
			const parsed = util.parseArgs({ args: ["-v", "--port", "3000", "app.ts"], options: { verbose: { type: "boolean", short: "v" }, port: { type: "string" } }, allowPositionals: true });
			assert.deepEqual(parsed.values, { verbose: true, port: "3000" });
			assert.deepEqual(parsed.positionals, ["app.ts"]);
			assert.deepEqual(url.parse("/a?x=1&x=2", true).query, { x: ["1", "2"] });

			let logged = "";
			const con = new Console({ stdout: { write: (s) => { logged += s; } } });
			con.log("ok");
			assert.equal(logged, "ok\\n");
			assert.ok(new EventEmitterAsyncResource("t") instanceof EventEmitterAsyncResource);
			assert.equal(typeof Blob, "function");
			console.log("BUILTINS_OK");
		'`);
		assert.equal(b.exitCode, 0, b.stderr);
		assert.equal(b.stdout.trim(), "BUILTINS_OK");
	});

	it("handles nearest package.json scope, Module hooks, concurrent ESM imports, new Function import(), and node --test", async () => {
		const mod = await sh(`set -e
			mkdir -p /tmp/jswork/esm-app/node_modules/cjs-dep/bin
			echo '{"name":"esm-app","type":"module"}' > /tmp/jswork/esm-app/package.json
			echo '{"name":"cjs-dep"}' > /tmp/jswork/esm-app/node_modules/cjs-dep/package.json
			cat > /tmp/jswork/esm-app/node_modules/cjs-dep/bin/tool << 'EOF'
#!/usr/bin/env node
const path = require("node:path");
console.log("CJS_BIN_OK:" + path.basename(__filename));
EOF
			node /tmp/jswork/esm-app/node_modules/cjs-dep/bin/tool

			# Concurrent independent imports of an async ESM module must await init (no TDZ error)
			cat > /tmp/jswork/esm-app/slow.mjs << 'EOF'
await new Promise((r) => setTimeout(r, 20));
const ready = "INITIALIZED";
export function getReady() { return ready; }
EOF
			cat > /tmp/jswork/esm-app/race.mjs << 'EOF'
import assert from "node:assert/strict";
import Module from "node:module";
const dyn = new Function("s", "return import(s)");
const [a, b] = await Promise.all([
	dyn("/tmp/jswork/esm-app/slow.mjs"),
	import("./slow.mjs"),
]);
assert.equal(a.getReady(), "INITIALIZED");
assert.equal(b.getReady(), "INITIALIZED");
assert.equal(typeof Module.prototype.require, "function");
assert.equal(typeof Module._resolveFilename, "function");
const dataMod = await import("data:text/javascript,export const x = 7;");
assert.equal(dataMod.x, 7);
console.log("LOADER_RACE_OK");
EOF
			node /tmp/jswork/esm-app/race.mjs

			# Built-in node --test runner
			cat > /tmp/jswork/esm-app/sample.test.mjs << 'EOF'
import { describe, it, mock } from "node:test";
import assert from "node:assert/strict";
describe("suite", () => {
	it("runs assertions and mocks", () => {
		const fn = mock.fn((n) => n + 1);
		assert.equal(fn(41), 42);
		assert.equal(fn.mock.callCount(), 1);
	});
});
EOF
			node --test /tmp/jswork/esm-app/sample.test.mjs
		`);
		assert.equal(mod.exitCode, 0, mod.stderr);
		assert.match(mod.stdout, /CJS_BIN_OK:tool/);
		assert.match(mod.stdout, /LOADER_RACE_OK/);
		assert.match(mod.stdout, /pass 1/);
	});

	it("supports proxy-process socket stdio inheritance, _handle.setBlocking, sized read(), and half-closed finished()", async () => {
		const res = await sh(`node -e '
			const assert = require("node:assert/strict");
			const net = require("node:net");
			const fs = require("node:fs");
			const util = require("node:util");
			const { spawn } = require("node:child_process");
			const { Readable, PassThrough, finished } = require("node:stream");

			// 1. Sized Readable.read(n) slices chunks cleanly and waits until n bytes exist
			const r = new Readable();
			r.push(Buffer.from("0123456789"));
			assert.equal(r.read(24), null);
			r.push(Buffer.from("abcdefghijklmnopEXTRA"));
			assert.equal(r.read(24).toString(), "0123456789abcdefghijklmn");
			assert.equal(r.read().toString(), "opEXTRA");
			assert.equal(util.getSystemErrorName(-9), "EBADF");

			// 2. finished() honors { readable: true, writable: false } on Duplex
			const pt = new PassThrough();
			let finishedCalled = false;
			finished(pt, { readable: true, writable: false }, () => { finishedCalled = true; });
			pt.write("hello");
			assert.equal(finishedCalled, false);
			pt.on("data", () => {});
			pt.end();

			// 2b. 0-byte PassThrough with "readable" listener emits "readable" on push(null),
			// and pipe() from an already-ended Readable still ends the destination.
			const ptEmpty = new PassThrough();
			let emptyReadableFired = false;
			ptEmpty.on("readable", () => {
				emptyReadableFired = true;
				ptEmpty.read();
			});
			assert.equal(ptEmpty.read(), null);
			ptEmpty.end();
			const endedSrc = new Readable();
			endedSrc.push(null);
			endedSrc.resume();
			const ptLate = new PassThrough();
			let lateEnded = false;
			ptLate.on("end", () => { lateEnded = true; });
			setTimeout(() => {
				endedSrc.pipe(ptLate);
				ptLate.resume();
				setTimeout(() => {
					assert.equal(emptyReadableFired, true);
					assert.equal(ptEmpty.readableEnded, true);
					assert.equal(lateEnded, true);
				}, 20);
			}, 10);

			// 3. Unix socket passed as child stdio (Effect NodeChildProcessSpawner proxy pattern)
			const sockPath = "/tmp/jswork/proxy-stdio.sock";
			try { fs.unlinkSync(sockPath); } catch {}
			const srv = net.createServer((srvSock) => {
				const onReadable = () => {
					const hdr = srvSock.read(24);
					if (!hdr) return;
					srvSock.off("readable", onReadable);
					assert.equal(hdr.length, 24);
					assert.equal(hdr.toString("utf8"), "HDR_01234567890123456789");
					const chunks = [];
					srvSock.on("data", (c) => chunks.push(c));
					srvSock.on("end", () => {
						const body = Buffer.concat(chunks).toString("utf8").trim();
						assert.equal(body, "SOCKET_STDIO_OK");
						srv.close();
						try { fs.unlinkSync(sockPath); } catch {}
						console.log("PROXY_STDIO_PASS");
					});
				};
				srvSock.on("readable", onReadable);
			});
			srv.listen(sockPath, () => {
				const cli = net.connect(sockPath);
				cli.pause();
				cli.once("connect", () => {
					cli.write("HDR_01234567890123456789", (err) => {
						assert.ifError(err);
						assert.equal(cli._handle.setBlocking(true), 0);
						const child = spawn("/bin/sh", ["-c", "echo SOCKET_STDIO_OK"], { stdio: ["ignore", cli, "ignore"] });
						cli.destroy();
						child.on("error", (e) => { throw e; });
					});
				});
			});
		'`);
		assert.equal(res.exitCode, 0, res.stderr);
		assert.equal(res.stdout.trim(), "PROXY_STDIO_PASS");
	});
});
