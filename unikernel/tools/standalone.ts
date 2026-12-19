// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Generate zero-dependency standalone Node 26+ (.mjs) and browser (.html)
// runner wrappers for a native wasm64 unkernel unikernel.

export interface StandaloneOptions {
	/** Filename of the sibling .wasm (ignored when inlineWasm is provided). */
	wasmFile: string;
	/** If provided, embed the .wasm module inline as base64 (single-file mode). */
	inlineWasm?: Uint8Array;
	/** Display name of the unikernel. */
	name: string;
	/** Default guest RAM in MiB. */
	memoryMiB: number;
}

const RUNTIME_CORE = String.raw`
const ERRNO = { SUCCESS: 0, AGAIN: 6, BADF: 8, INVAL: 28, NOENT: 44, NOTDIR: 54, ROFS: 69 };
const EVENTTYPE_CLOCK = 0, EVENTTYPE_FD_READ = 1;
const FILETYPE_CHARACTER_DEVICE = 2, FILETYPE_DIRECTORY = 3, FILETYPE_REGULAR_FILE = 4;
const OFLAGS_CREAT = 1, OFLAGS_DIRECTORY = 2, OFLAGS_TRUNC = 8;
const SUBCLOCKFLAGS_ABSTIME = 1;
const IRQ_CONSOLE = 1;
const EXIT_PANIC = 253;
const STACK_DROPPED = Symbol("stack-dropped");
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function parseUnikernelSections(mod) {
	const sec = (n) => WebAssembly.Module.customSections(mod, n)[0];
	const initrd = sec("unkernel.initrd");
	const cmdline = sec("unkernel.cmdline");
	const meta = sec("unkernel.unikernel");
	return {
		initrd: initrd ? new Uint8Array(initrd) : null,
		cmdline: cmdline ? decoder.decode(cmdline) : "console=hvc0 quiet",
		meta: meta ? JSON.parse(decoder.decode(meta)) : null,
	};
}

function appendArgsToCmdline(base, extraArgs) {
	if (!extraArgs.length) return base;
	const quoted = extraArgs.map((a) => (/[\s"'\\]/.test(a) ? JSON.stringify(a) : a)).join(" ");
	return base.includes(" -- ") || base.endsWith(" --") ? base + " " + quoted : base + " -- " + quoted;
}

export async function runUnikernel(wasmBytes, opts = {}) {
	if (typeof WebAssembly.Suspending !== "function" || typeof WebAssembly.promising !== "function") {
		throw new Error("JSPI (WebAssembly.Suspending / WebAssembly.promising) is required (Node 24.20+)");
	}
	const mod = await WebAssembly.compile(wasmBytes);
	const bundled = parseUnikernelSections(mod);
	const memoryMiB = opts.memoryMiB ?? bundled.meta?.memoryMiB ?? 64;
	const cmdline = appendArgsToCmdline(opts.cmdline ?? bundled.cmdline, opts.args ?? []);
	const initrd = opts.initrd !== undefined ? opts.initrd : bundled.initrd;
	const writeOut = opts.write ?? (() => {});
	const writeErr = opts.writeErr ?? (() => {});
	const getConsoleSize = opts.consoleSize ?? (() => (24 << 16) | 80);

	const pages = BigInt(Math.max(16, memoryMiB) * 16);
	const memory = new WebAssembly.Memory({ initial: pages, maximum: pages, address: "i64" });
	let u8 = new Uint8Array(memory.buffer);
	let dv = new DataView(memory.buffer);
	const refreshViews = () => {
		if (u8.buffer !== memory.buffer) {
			u8 = new Uint8Array(memory.buffer);
			dv = new DataView(memory.buffer);
		}
	};

	const args = [encoder.encode("vmlinux\0"), encoder.encode(cmdline + "\0")];
	const files = new Map();
	if (initrd) files.set("initrd", initrd);
	const fds = new Map([
		[0, { type: "stdin" }],
		[1, { type: "stdout" }],
		[2, { type: "stderr" }],
		[3, { type: "dir", name: encoder.encode("/"), files }],
	]);

	const stdinQueue = [];
	let stdinOffset = 0;
	let irqAddr = 0;
	let idleWake = null;
	let result = null;
	let stderrText = "";
	const resumers = new Map();
	let retFromFork = null;
	let resolveExit;
	const exited = new Promise((r) => { resolveExit = r; });

	const dropStack = () => {
		const p = Promise.reject(STACK_DROPPED);
		p.catch(() => {});
		return p;
	};

	const finish = (res) => {
		if (result) return;
		result = res;
		if (idleWake) { const w = idleWake; idleWake = null; w(); }
		for (const r of resumers.values()) { try { r(0n); } catch {} }
		resumers.clear();
		resolveExit(res);
	};

	const pushInput = (bytes) => {
		if (!bytes.length || result) return;
		stdinQueue.push(bytes);
		if (irqAddr) {
			refreshViews();
			dv.setUint32(irqAddr, dv.getUint32(irqAddr, true) | IRQ_CONSOLE, true);
		}
		if (idleWake) { const w = idleWake; idleWake = null; w(); }
	};

	const hasStdin = () => stdinQueue.length > 0;
	const readStdin = (ptr, len) => {
		let total = 0;
		refreshViews();
		while (total < len && stdinQueue.length) {
			const head = stdinQueue[0];
			const take = Math.min(len - total, head.length - stdinOffset);
			u8.set(head.subarray(stdinOffset, stdinOffset + take), ptr + total);
			total += take;
			stdinOffset += take;
			if (stdinOffset >= head.length) { stdinQueue.shift(); stdinOffset = 0; }
		}
		return total;
	};

	const monoNs = () => Math.round(performance.now() * 1e6);
	const realNs = () => BigInt(Date.now()) * 1000000n;
	const yieldTick = () => new Promise((r) => setTimeout(r, 0));

	const wasi = {
		args_sizes_get(argc, size) {
			refreshViews();
			dv.setUint32(argc, args.length, true);
			dv.setUint32(size, args.reduce((n, a) => n + a.length, 0), true);
			return ERRNO.SUCCESS;
		},
		args_get(argv, buf) {
			refreshViews();
			args.forEach((a, i) => {
				dv.setUint32(argv + 4 * i, buf, true);
				u8.set(a, buf);
				buf += a.length;
			});
			return ERRNO.SUCCESS;
		},
		clock_time_get(id, _prec, out) {
			if (id === 0) {
				const ms = Date.now();
				const msHi = Math.floor(ms / 4294967296);
				const prodLo = (ms >>> 0) * 1000000;
				const carry = Math.floor(prodLo / 4294967296);
				dv.setUint32(out, (prodLo - carry * 4294967296) >>> 0, true);
				dv.setUint32(out + 4, (msHi * 1000000 + carry) >>> 0, true);
				return ERRNO.SUCCESS;
			}
			if (id > 3) return ERRNO.INVAL;
			const ns = monoNs();
			dv.setUint32(out, ns >>> 0, true);
			dv.setUint32(out + 4, Math.floor(ns / 4294967296), true);
			return ERRNO.SUCCESS;
		},
		random_get(buf, len) {
			refreshViews();
			for (let off = 0; off < len; off += 65536) {
				const n = Math.min(len - off, 65536);
				u8.set(crypto.getRandomValues(new Uint8Array(n)), buf + off);
			}
			return ERRNO.SUCCESS;
		},
		fd_write(fd, iovs, n, nwritten) {
			const f = fds.get(fd);
			if (!f || (f.type !== "stdout" && f.type !== "stderr")) return ERRNO.BADF;
			refreshViews();
			let total = 0;
			for (let i = 0; i < n; i++) {
				const p = dv.getUint32(iovs + i * 8, true);
				const len = dv.getUint32(iovs + i * 8 + 4, true);
				if (!len) continue;
				const slice = u8.slice(p, p + len);
				if (f.type === "stdout") writeOut(slice);
				else { stderrText = (stderrText + decoder.decode(slice)).slice(-4096); writeErr(slice); }
				total += len;
			}
			dv.setUint32(nwritten, total, true);
			return ERRNO.SUCCESS;
		},
		fd_read(fd, iovs, n, nread) {
			const f = fds.get(fd);
			if (!f) return ERRNO.BADF;
			refreshViews();
			let total = 0;
			if (f.type === "stdin") {
				for (let i = 0; i < n; i++) {
					const p = dv.getUint32(iovs + i * 8, true);
					const len = dv.getUint32(iovs + i * 8 + 4, true);
					const got = readStdin(p, len);
					total += got;
					if (got < len) break;
				}
				if (!total && n) return ERRNO.AGAIN;
			} else if (f.type === "file") {
				for (let i = 0; i < n; i++) {
					const p = dv.getUint32(iovs + i * 8, true);
					const len = dv.getUint32(iovs + i * 8 + 4, true);
					const take = Math.min(len, f.data.length - f.pos);
					u8.set(f.data.subarray(f.pos, f.pos + take), p);
					f.pos += take;
					total += take;
					if (take < len) break;
				}
			} else return ERRNO.BADF;
			dv.setUint32(nread, total, true);
			return ERRNO.SUCCESS;
		},
		fd_close(fd) {
			const f = fds.get(fd);
			if (!f || f.type !== "file") return ERRNO.BADF;
			fds.delete(fd);
			return ERRNO.SUCCESS;
		},
		fd_filestat_get(fd, buf) {
			const f = fds.get(fd);
			if (!f) return ERRNO.BADF;
			refreshViews();
			for (let j = 0; j < 64; j += 8) dv.setBigUint64(buf + j, 0n, true);
			dv.setUint8(buf + 16, f.type === "file" ? FILETYPE_REGULAR_FILE : f.type === "dir" ? FILETYPE_DIRECTORY : FILETYPE_CHARACTER_DEVICE);
			dv.setBigUint64(buf + 24, 1n, true);
			if (f.type === "file") dv.setBigUint64(buf + 32, BigInt(f.data.length), true);
			return ERRNO.SUCCESS;
		},
		fd_prestat_get(fd, buf) {
			const f = fds.get(fd);
			if (!f || f.type !== "dir") return ERRNO.BADF;
			refreshViews();
			dv.setUint32(buf, 0, true);
			dv.setUint32(buf + 4, f.name.length, true);
			return ERRNO.SUCCESS;
		},
		fd_prestat_dir_name(fd, path, len) {
			const f = fds.get(fd);
			if (!f || f.type !== "dir") return ERRNO.BADF;
			refreshViews();
			u8.set(f.name.subarray(0, len), path);
			return ERRNO.SUCCESS;
		},
		path_open(dirfd, _df, path, pathLen, oflags, _rb, _ri, _ff, opened) {
			const d = fds.get(dirfd);
			if (!d) return ERRNO.BADF;
			if (d.type !== "dir") return ERRNO.NOTDIR;
			if (oflags & (OFLAGS_CREAT | OFLAGS_TRUNC)) return ERRNO.ROFS;
			refreshViews();
			const name = decoder.decode(u8.slice(path, path + pathLen)).replace(/^(\.?\/)+/, "");
			const data = d.files.get(name);
			if (!data) return ERRNO.NOENT;
			if (oflags & OFLAGS_DIRECTORY) return ERRNO.NOTDIR;
			let fd = 4;
			while (fds.has(fd)) fd++;
			fds.set(fd, { type: "file", data, pos: 0 });
			dv.setUint32(opened, fd, true);
			return ERRNO.SUCCESS;
		},
		poll_oneoff: new WebAssembly.Suspending((inPtr, outPtr, nsubs, neventsPtr) => {
			if (result) return dropStack();
			refreshViews();
			const subs = [];
			let waitMs = Infinity;
			let clockUserdata = 0n;
			let stdinSub = null;
			for (let i = 0; i < nsubs; i++) {
				const b = inPtr + i * 48;
				const userdata = dv.getBigUint64(b, true);
				const tag = dv.getUint8(b + 8);
				if (tag === EVENTTYPE_CLOCK) {
					const clockId = dv.getUint32(b + 16, true);
					const timeout = dv.getBigUint64(b + 24, true);
					const flags = dv.getUint16(b + 40, true);
					let ms;
					if (flags & SUBCLOCKFLAGS_ABSTIME) {
						const now = clockId === 0 ? realNs() : BigInt(monoNs());
						ms = timeout <= now ? 0 : Number(timeout - now) / 1e6;
					} else {
						ms = Number(timeout) / 1e6;
					}
					if (ms < waitMs) { waitMs = ms; clockUserdata = userdata; }
					subs.push({ tag, userdata });
				} else if (tag === EVENTTYPE_FD_READ) {
					const fd = dv.getUint32(b + 16, true);
					if (fd === 0) stdinSub = userdata;
					subs.push({ tag, userdata, fd });
				}
			}
			const writeEvents = (evs) => {
				refreshViews();
				evs.forEach((ev, i) => {
					const b = outPtr + i * 32;
					for (let j = 0; j < 32; j += 8) dv.setBigUint64(b + j, 0n, true);
					dv.setBigUint64(b, ev.userdata, true);
					dv.setUint16(b + 8, 0, true);
					dv.setUint8(b + 10, ev.type);
					dv.setBigUint64(b + 16, ev.nbytes ?? 0n, true);
				});
				dv.setUint32(neventsPtr, evs.length, true);
				return ERRNO.SUCCESS;
			};
			const ready = [];
			if (stdinSub !== null && hasStdin()) ready.push({ userdata: stdinSub, type: EVENTTYPE_FD_READ, nbytes: 1n });
			if (waitMs <= 0) ready.push({ userdata: clockUserdata, type: EVENTTYPE_CLOCK });
			if (ready.length) return writeEvents(ready);
			return new Promise((resolve) => {
				let timer = null;
				const done = () => {
					if (timer !== null) { clearTimeout(timer); timer = null; }
					idleWake = null;
					if (result) { resolve(dropStack()); return; }
					const evs = [];
					if (stdinSub !== null && hasStdin()) evs.push({ userdata: stdinSub, type: EVENTTYPE_FD_READ, nbytes: 1n });
					if (!evs.length) evs.push({ userdata: clockUserdata, type: EVENTTYPE_CLOCK });
					resolve(writeEvents(evs));
				};
				idleWake = done;
				if (waitMs !== Infinity) timer = setTimeout(done, Math.max(0, Math.ceil(waitMs)));
			});
		}),
		sched_yield: new WebAssembly.Suspending(() => {
			if (result) return dropStack();
			return yieldTick().then(() => (result ? dropStack() : ERRNO.SUCCESS));
		}),
		proc_exit: new WebAssembly.Suspending((code) => {
			if (code === EXIT_PANIC) {
				finish({ code, kind: "panic", reason: stderrText.trim() || "kernel panic" });
			} else {
				finish({ code, kind: "halt", reason: "halt" });
			}
			return dropStack();
		}),
	};

	const unkernel = {
		wasm_driver_console_size: () => getConsoleSize(),
		wasm_dump_stacktrace: () => {},
		wasm_init_flag: () => 0n,
		wasm_cpu_count: () => 1,
		wasm_cpu_start: () => -19,
		wasm_stack_drop: () => {},
		wasm_snapshot_point: new WebAssembly.Suspending(() => 0),
		wasm_switch_to: new WebAssembly.Suspending((prev, next, isNew, prevDead) => {
			if (result) return dropStack();
			const parked = prevDead ? dropStack() : new Promise((r) => resumers.set(prev, r));
			if (isNew) {
				resumers.delete(next);
				queueMicrotask(() => {
					retFromFork(prev, next).catch((e) => {
						if (e !== STACK_DROPPED) finish({ code: 254, kind: "trap", reason: String(e), error: e });
					});
				});
			} else {
				const resume = resumers.get(next);
				if (resume) { resumers.delete(next); resume(prev); }
				else finish({ code: 255, kind: "fatal", reason: "switch to unknown task " + next });
			}
			return parked;
		}),
		// Stubs for optional paravirtual devices (probe returns -ENODEV / 0 disks)
		wasm_driver_block_info: () => 0,
		wasm_driver_block_submit: () => -19,
		wasm_driver_block_reap: () => 0n,
		wasm_driver_net_init: () => -19n,
		wasm_driver_net_send: () => 0n,
		wasm_driver_net_rx_len: () => 0n,
		wasm_driver_net_recv: () => 0n,
		wasm_driver_vsock_init: () => -19,
		wasm_driver_vsock_send: () => -19,
		wasm_driver_vsock_keep: () => 0,
		wasm_driver_vsock_rx_len: () => 0,
		wasm_driver_vsock_recv: () => 0,
		wasm_driver_shm_init: () => -19,
		wasm_driver_shm_request: () => 0,
		wasm_driver_shm_attach: () => {},
		wasm_driver_shm_detach: () => {},
		wasm_driver_shm_reply: () => {},
		kw_host_jit_caps: () => 0,
		kw_host_jit_compile: () => 0,
		kw_host_jit_free: () => {},
	};

	const imports = { env: { memory }, unkernel, wasi_snapshot_preview1: wasi };
	for (const imp of WebAssembly.Module.imports(mod)) {
		const m = (imports[imp.module] ??= {});
		if (!(imp.name in m)) {
			m[imp.name] = /^wasm_driver_\w+_init$/.test(imp.name) ? () => -19 : () => {
				throw new Error("unresolved import " + imp.module + "." + imp.name);
			};
		}
	}

	const inst = await WebAssembly.instantiate(mod, imports);
	const exports = inst.exports;
	if (exports.wasm_host_irqs instanceof WebAssembly.Global) {
		irqAddr = Number(exports.wasm_host_irqs.value);
	}
	retFromFork = WebAssembly.promising(exports.ret_from_fork);
	const start = WebAssembly.promising(exports._start);
	start().catch((e) => {
		if (e !== STACK_DROPPED) finish({ code: 254, kind: "trap", reason: String(e), error: e });
	});

	return { exited, write: pushInput, stop: () => finish({ code: 0, kind: "stopped", reason: "stopped" }) };
}
`;

export function generateNodeStandalone(opts: StandaloneOptions): string {
	const loadWasm = opts.inlineWasm
		? `const wasmBytes = Buffer.from(${JSON.stringify(Buffer.from(opts.inlineWasm).toString("base64"))}, "base64");`
		: `const wasmBytes = readFileSync(new URL(${JSON.stringify("./" + opts.wasmFile)}, import.meta.url));`;

	return `#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Standalone Node 26+ wasm64 unkernel unikernel runner for ${opts.name}.
import { readFileSync } from "node:fs";
import v8 from "node:v8";
try { v8.setFlagsFromString("--wasm-tiering-budget=1000"); } catch {}
${RUNTIME_CORE}

if (import.meta.url === \`file://\${process.argv[1]}\`) {
	const rawArgs = process.argv.slice(2);
	let memoryMiB = ${opts.memoryMiB};
	const appArgs = [];
	let passthrough = false;
	for (let i = 0; i < rawArgs.length; i++) {
		const a = rawArgs[i];
		if (!passthrough && a === "--") { passthrough = true; continue; }
		if (!passthrough && a === "--mem" && i + 1 < rawArgs.length) { memoryMiB = Number(rawArgs[++i]); continue; }
		appArgs.push(a);
	}
	${loadWasm}
	const vm = await runUnikernel(wasmBytes, {
		memoryMiB,
		args: appArgs,
		write: (b) => process.stdout.write(b),
		writeErr: (b) => process.stderr.write(b),
		consoleSize: () => (((process.stdout.rows || 24) & 0xffff) << 16) | ((process.stdout.columns || 80) & 0xffff),
	});
	if (!process.stdin.isTTY) {
		process.stdin.on("data", (chunk) => vm.write(new Uint8Array(chunk)));
	}
	const res = await vm.exited;
	if (res.kind === "panic" || res.kind === "trap" || res.kind === "fatal") {
		process.stderr.write(\`[unikernel] \${res.kind}: \${res.reason}\\n\`);
	}
	process.exit(res.code);
}
`;
}

export function generateHtmlStandalone(opts: StandaloneOptions): string {
	const loadWasm = opts.inlineWasm
		? `const b64 = ${JSON.stringify(Buffer.from(opts.inlineWasm).toString("base64"))};
const bin = atob(b64);
const wasmBytes = new Uint8Array(bin.length);
for (let i = 0; i < bin.length; i++) wasmBytes[i] = bin.charCodeAt(i);`
		: `const resp = await fetch(${JSON.stringify("./" + opts.wasmFile)});
if (!resp.ok) throw new Error(\`fetch \${resp.status}\`);
const wasmBytes = new Uint8Array(await resp.arrayBuffer());`;

	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>${opts.name} — wasm64 unikernel</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; background: #0d1117; color: #e6edf3; font: 14px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; display: flex; flex-direction: column; height: 100vh; }
  header { padding: 10px 16px; border-bottom: 1px solid #30363d; display: flex; gap: 12px; align-items: center; }
  .badge { padding: 2px 8px; border-radius: 999px; background: #1f6feb33; color: #58a6ff; font-size: 12px; }
  .badge.ok { background: #23863633; color: #3fb950; }
  .badge.err { background: #da363333; color: #f85149; }
  pre { flex: 1; margin: 0; padding: 16px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
  form { display: flex; border-top: 1px solid #30363d; }
  input { flex: 1; background: #161b22; color: inherit; border: 0; padding: 10px 14px; font: inherit; outline: none; }
  button { background: #238636; color: #fff; border: 0; padding: 10px 16px; font: inherit; cursor: pointer; }
</style>
</head>
<body>
<header>
  <strong>${opts.name}</strong>
  <span class="badge" id="status">booting…</span>
</header>
<pre id="out"></pre>
<form id="f"><input id="in" placeholder="send stdin + Enter" autocomplete="off" /><button type="submit">Send</button></form>
<script type="module">
${RUNTIME_CORE.replace(/^export /m, "")}
const out = document.getElementById("out");
const status = document.getElementById("status");
const dec = new TextDecoder();
const enc = new TextEncoder();
const append = (b) => { out.textContent += dec.decode(b, { stream: true }); out.scrollTop = out.scrollHeight; };
try {
	${loadWasm}
	const vm = await runUnikernel(wasmBytes, {
		memoryMiB: ${opts.memoryMiB},
		write: append,
		writeErr: append,
	});
	status.textContent = "running";
	document.getElementById("f").addEventListener("submit", (e) => {
		e.preventDefault();
		const inp = document.getElementById("in");
		vm.write(enc.encode(inp.value + "\\n"));
		inp.value = "";
	});
	const res = await vm.exited;
	status.textContent = \`exit \${res.code} (\${res.kind})\`;
	status.className = res.code === 0 ? "badge ok" : "badge err";
} catch (e) {
	status.textContent = "error";
	status.className = "badge err";
	out.textContent += "\\n[error] " + (e?.stack || e);
}
</script>
</body>
</html>
`;
}
