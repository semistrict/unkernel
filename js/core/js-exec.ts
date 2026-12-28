// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Host side of kwjs (guest/src/kwjs.c, AF_VSOCK port 1023): accepts guest
// host-JS process connections, assigns a SharedArrayBuffer synchronous syscall
// channel + isolated JS Worker per guest process, bridges synchronous syscalls
// over Atomics.waitAsync (never blocking the host/kernel thread), and forwards
// async epoll/signal OP_EVENTS from the guest's watcher connection into the
// Worker's native JS event loop via postMessage.
//
// Universal: zero node: imports, zero DOM globals.

import type { Vsock, VsockConnection, VsockListener } from "./vsock.ts";
import {
	H_CRYPTO, H_ZLIB, JS_CH_DATA, JS_CH_INITIAL, JS_CH_LEN, JS_CH_MAX, JS_CH_REP, JS_CH_REQ,
	JS_EXEC_PORT, JS_MAX_FRAME, JS_PROTOCOL_VERSION, JS_TOKEN_BYTES, JsEnc,
	OP_EVENT_CONN, OP_EVENTS, OP_EXIT, OP_READY, OP_REPLY, OP_START,
	jsChannelRoom, type JsEvent, type JsFromWorker, type JsProgramEndpoint, type JsStartInfo,
} from "./js-protocol.ts";
import { hostClockNs } from "./wasi-program.ts";
import { sharedMemoryAvailable } from "./worker-shared.ts";
import { errorText } from "./output.ts";

const CRYPTO_ALGS = ["SHA-1", "SHA-256", "SHA-384", "SHA-512"] as const;
const ZLIB_FORMATS = ["gzip", "deflate", "deflate-raw"] as const;
/** Maximum output bytes accepted from host zlib compression/decompression (guards against decompression bombs). */
const MAX_ZLIB_OUTPUT = 32 << 20;
/** Maximum START frame payload and argument/environment counts. */
const MAX_JS_START_BYTES = 4 << 20;
const MAX_JS_ARGC = 8192;
const MAX_JS_ENVC = 4096;
/** Maximum concurrent guest JS sessions per server. */
const MAX_JS_SESSIONS = 64;

async function runHostCrypto(payload: Uint8Array): Promise<{ err: number; data: Uint8Array }> {
	if (payload.byteLength < 8) return { err: 22, data: new Uint8Array(0) };
	const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
	const kind = dv.getUint32(0, true);
	const alg = CRYPTO_ALGS[dv.getUint32(4, true)];
	if (!alg) return { err: 22, data: new Uint8Array(0) };
	try {
		if (kind === 0) {
			const data = payload.subarray(8);
			const out = await crypto.subtle.digest(alg, data as BufferSource);
			return { err: 0, data: new Uint8Array(out) };
		}
		if (kind === 1) {
			if (payload.byteLength < 12) return { err: 22, data: new Uint8Array(0) };
			const keyLen = dv.getUint32(8, true);
			if (12 + keyLen > payload.byteLength) return { err: 22, data: new Uint8Array(0) };
			const keyBytes = payload.subarray(12, 12 + keyLen);
			const data = payload.subarray(12 + keyLen);
			const key = await crypto.subtle.importKey("raw", keyBytes as BufferSource, { name: "HMAC", hash: alg }, false, ["sign"]);
			const out = await crypto.subtle.sign("HMAC", key, data as BufferSource);
			return { err: 0, data: new Uint8Array(out) };
		}
		return { err: 38, data: new Uint8Array(0) };
	} catch {
		return { err: 5, data: new Uint8Array(0) };
	}
}

async function runHostZlib(payload: Uint8Array): Promise<{ err: number; data: Uint8Array }> {
	if (payload.byteLength < 4) return { err: 22, data: new Uint8Array(0) };
	const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
	const mode = dv.getUint32(0, true);
	const fmt = ZLIB_FORMATS[mode >> 1];
	if (!fmt) return { err: 22, data: new Uint8Array(0) };
	const decompress = (mode & 1) === 1;
	const input = payload.subarray(4);
	try {
		const stream = decompress ? new DecompressionStream(fmt) : new CompressionStream(fmt);
		const writer = stream.writable.getWriter();
		const writeDone = writer.write(input as BufferSource).then(() => writer.close());
		writeDone.catch(() => {});
		const chunks: Uint8Array[] = [];
		let total = 0;
		const reader = stream.readable.getReader();
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			if (value) {
				total += value.byteLength;
				if (total > MAX_ZLIB_OUTPUT) {
					await reader.cancel().catch(() => {});
					await writer.abort().catch(() => {});
					return { err: 27, data: new Uint8Array(0) }; // EFBIG
				}
				chunks.push(value);
			}
		}
		await writeDone;
		const out = new Uint8Array(total);
		let off = 0;
		for (const c of chunks) {
			out.set(c, off);
			off += c.byteLength;
		}
		return { err: 0, data: out };
	} catch {
		return { err: 22, data: new Uint8Array(0) };
	}
}

export { JS_EXEC_PORT } from "./js-protocol.ts";
export type { JsFromWorker, JsProgramEndpoint, JsProgramPort, JsStartInfo, JsToWorker } from "./js-protocol.ts";

export interface JsExecOptions {
	/** Vsock port to listen on (default JS_EXEC_PORT, 1023). */
	port?: number;
	/** Optional diagnostic logger. */
	log?: (msg: string) => void;
	/** Idle workers kept warm for fast startup (default 2). */
	idleWorkers?: number;
}

export interface JsExecSpawn {
	/** Spawn a worker running serveJsProgram() (js/core/js-runtime.ts). */
	spawn: () => JsProgramEndpoint;
	/** Optional lazy loader for compiled universal SQLite 3 Wasm module (`node:sqlite`). */
	loadSqliteModule?: () => Promise<WebAssembly.Module | undefined>;
	/** Optional lazy loader for compiled rustls Wasm module (`node:tls` / `node:https`). */
	loadTlsModule?: () => Promise<WebAssembly.Module | undefined>;
}

export interface JsExecStats {
	started: number;
	running: number;
	failed: number;
	syscalls: number;
	events: number;
	workers: number;
	idle: number;
}

export interface JsExecServer {
	readonly port: number;
	readonly stats: JsExecStats;
	close(): void;
}

export function jsSharedChannelAvailable(): boolean {
	return sharedMemoryAvailable() &&
		typeof Atomics.waitAsync === "function" &&
		typeof (SharedArrayBuffer.prototype as { grow?: unknown }).grow === "function";
}

class ByteReader {
	#reader: ReadableStreamDefaultReader<Uint8Array>;
	#chunks: Uint8Array[] = [];
	#have = 0;

	constructor(stream: ReadableStream<Uint8Array>) {
		this.#reader = stream.getReader();
	}

	async exact(n: number): Promise<Uint8Array | null> {
		if (!(await this.#fill(n))) return null;
		const c = this.#chunks[0]!;
		if (c.length === n) {
			this.#chunks.shift();
			this.#have -= n;
			return c;
		}
		const out = new Uint8Array(n);
		this.#take(out);
		return out;
	}

	async into(out: Uint8Array): Promise<boolean> {
		if (!(await this.#fill(out.length))) return false;
		this.#take(out);
		return true;
	}

	async #fill(n: number): Promise<boolean> {
		while (this.#have < n) {
			let r: ReadableStreamReadResult<Uint8Array>;
			try {
				r = await this.#reader.read();
			} catch {
				return false;
			}
			if (r.done) return false;
			this.#chunks.push(r.value);
			this.#have += r.value.length;
		}
		return true;
	}

	#take(out: Uint8Array): void {
		const n = out.length;
		let at = 0;
		while (at < n) {
			const c = this.#chunks[0]!;
			const take = Math.min(c.length, n - at);
			out.set(c.subarray(0, take), at);
			at += take;
			if (take === c.length) this.#chunks.shift();
			else this.#chunks[0] = c.subarray(take);
		}
		this.#have -= n;
	}

	cancel(): void {
		this.#reader.cancel().catch(() => {});
	}
}

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();
const view = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, b.byteLength);
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

interface RunContext {
	log: (msg: string) => void;
	stats: JsExecStats;
	pool: JsWorkerPool;
	sessions: Map<string, JsSession>;
	getSqliteModule: () => Promise<WebAssembly.Module | undefined>;
	getTlsModule: () => Promise<WebAssembly.Module | undefined>;
}

/**
 * Start the host-JS execution server on `vsock` (default port 1023).
 *
 * SECURITY: Host JS execution runs outside the guest sandbox (JS constructor wrapping is
 * defense-in-depth, not a security boundary). Enable for trusted guests only.
 */
export function serveJsProgramsWith(vsock: Vsock, opts: JsExecOptions & JsExecSpawn): JsExecServer {
	const port = opts.port ?? JS_EXEC_PORT;
	const log = opts.log ?? (() => {});
	const stats: JsExecStats = {
		started: 0, running: 0, failed: 0, syscalls: 0, events: 0, workers: 0, idle: 0,
	};
	const pool = new JsWorkerPool(opts.spawn, opts.idleWorkers ?? 2, stats);
	let sqlitePromise: Promise<WebAssembly.Module | undefined> | undefined;
	const getSqliteModule = () => {
		if (!opts.loadSqliteModule) return Promise.resolve(undefined);
		return (sqlitePromise ??= opts.loadSqliteModule().catch(() => undefined));
	};
	let tlsPromise: Promise<WebAssembly.Module | undefined> | undefined;
	const getTlsModule = () => {
		if (!opts.loadTlsModule) return Promise.resolve(undefined);
		return (tlsPromise ??= opts.loadTlsModule().catch(() => undefined));
	};
	// Start compiling sqlite3.wasm and kw_tls.wasm eagerly in the background if available
	if (opts.loadSqliteModule) void getSqliteModule();
	if (opts.loadTlsModule) void getTlsModule();
	const ctx: RunContext = { log, stats, pool, sessions: new Map(), getSqliteModule, getTlsModule };
	const listener: VsockListener = vsock.listen(port, (conn) => {
		void acceptConn(conn, ctx).catch((e) => log(`[kwjs] ${errorText(e)}`));
	});
	const close = () => {
		listener.close();
		for (const s of [...ctx.sessions.values()]) s.end();
		pool.close();
	};
	void listener.accept().then(close);
	return { port, stats, close };
}

async function acceptConn(conn: VsockConnection, ctx: RunContext): Promise<void> {
	const reader = new ByteReader(conn.readable);
	const head = await reader.exact(8);
	if (!head) return conn.reset();
	const hv = view(head);
	const op = hv.getUint32(0, true);
	const len = hv.getUint32(4, true);
	if ((op !== OP_START && op !== OP_EVENT_CONN) || len > (op === OP_START ? MAX_JS_START_BYTES : JS_MAX_FRAME)) {
		ctx.log(`[kwjs] bad first frame (op ${op}, ${len} bytes)`);
		return conn.reset();
	}
	const payload = await reader.exact(len);
	if (!payload) return conn.reset();
	if (op === OP_START) {
		await startSession(conn, reader, payload, ctx);
	} else {
		attachEventConn(conn, reader, payload, ctx);
	}
}

function attachEventConn(conn: VsockConnection, reader: ByteReader, payload: Uint8Array, ctx: RunContext): void {
	if (payload.length !== 4 + JS_TOKEN_BYTES) {
		conn.reset();
		return;
	}
	const dv = view(payload);
	const version = dv.getUint32(0, true);
	const tokenHex = hex(payload.subarray(4, 4 + JS_TOKEN_BYTES));
	const session = version === JS_PROTOCOL_VERSION ? ctx.sessions.get(tokenHex) : undefined;
	if (!session || session.ended) {
		conn.reset();
		return;
	}
	session.attachEvents(conn, reader);
}

function parseStart(payload: Uint8Array, hostNowNs: bigint): { version: number; start: JsStartInfo } {
	const dv = view(payload);
	let at = 0;
	const u16 = () => { const v = dv.getUint16(at, true); at += 2; return v; };
	const u32 = () => { const v = dv.getUint32(at, true); at += 4; return v; };
	const u64 = () => { const v = dv.getBigUint64(at, true); at += 8; return v; };
	const str = () => {
		const n = u32();
		if (at + n > payload.length) throw new RangeError("truncated START string");
		const s = utf8Dec.decode(payload.subarray(at, at + n));
		at += n;
		return s;
	};
	const version = u32();
	const _flags = u32();
	void _flags;
	const pid = u32(), ppid = u32(), uid = u32(), gid = u32(), euid = u32(), egid = u32();
	const ttyMask = u32();
	const rows = u16(), cols = u16();
	const realNs = u64(), monoNs = u64();
	const cwd = str();
	const execPath = str();
	const argc = u32();
	if (argc > MAX_JS_ARGC || argc * 4 > payload.length - at) throw new RangeError("too many START arguments");
	const argv: string[] = [];
	for (let i = 0; i < argc; i++) argv.push(str());
	const envc = u32();
	if (envc > MAX_JS_ENVC || envc * 4 > payload.length - at) throw new RangeError("too many START environment variables");
	const env: Record<string, string> = {};
	for (let i = 0; i < envc; i++) {
		const kv = str();
		const eq = kv.indexOf("=");
		if (eq > 0) env[kv.slice(0, eq)] = kv.slice(eq + 1);
	}
	return {
		version,
		start: {
			pid, ppid, uid, gid, euid, egid, ttyMask, rows, cols,
			clockRealOffsetNs: realNs - hostNowNs,
			clockMonoOffsetNs: monoNs - hostNowNs,
			cwd: cwd || "/",
			execPath: execPath || "/usr/lib/kw/kwjs",
			argv,
			env,
		},
	};
}

async function startSession(conn: VsockConnection, reader: ByteReader, payload: Uint8Array, ctx: RunContext): Promise<void> {
	const hostNow = hostClockNs();
	let parsed: { version: number; start: JsStartInfo };
	try {
		parsed = parseStart(payload, hostNow);
	} catch (e) {
		ctx.log(`[kwjs] bad START frame: ${(e as Error).message}`);
		conn.reset();
		return;
	}
	const writer = conn.writable.getWriter();
	const sendExit = (code: number, msg = "") => {
		const frame = new JsEnc().u32(code).bytes(utf8Enc.encode(msg)).frame(OP_EXIT);
		writer.write(frame).catch(() => {});
		writer.close().catch(() => {});
	};
	if (parsed.version !== JS_PROTOCOL_VERSION) {
		sendExit(126, `kwjs: protocol version ${parsed.version}, host speaks ${JS_PROTOCOL_VERSION}\n`);
		return;
	}
	if (!jsSharedChannelAvailable()) {
		sendExit(126, "kwjs: host requires SharedArrayBuffer + Atomics.waitAsync (cross-origin isolation in browsers, or Node)\n");
		return;
	}
	if (ctx.sessions.size >= MAX_JS_SESSIONS) {
		sendExit(126, `kwjs: too many concurrent JS sessions (max ${MAX_JS_SESSIONS})\n`);
		return;
	}

	const token = new Uint8Array(JS_TOKEN_BYTES);
	crypto.getRandomValues(token);
	const tokenHex = hex(token);
	writer.write(new JsEnc().bytes(token).frame(OP_READY)).catch(() => {});

	const [sqliteModule, tlsModule] = await Promise.all([ctx.getSqliteModule(), ctx.getTlsModule()]);
	const session = new JsSession(ctx, tokenHex, parsed.start, conn, reader, writer, sqliteModule, tlsModule);
	session.start();
}

class JsSession {
	ended = false;
	#ctx: RunContext;
	#token: string;
	#start: JsStartInfo;
	#conn: VsockConnection;
	#reader: ByteReader;
	#writer: WritableStreamDefaultWriter<Uint8Array | string>;
	#sqliteModule: WebAssembly.Module | undefined;
	#tlsModule: WebAssembly.Module | undefined;
	#eventConn: VsockConnection | undefined;
	#eventReader: ByteReader | undefined;
	#worker: PooledWorker | undefined;
	#ctl: Int32Array | undefined;
	#replyHead = new Uint8Array(8);
	#replyView = view(this.#replyHead);

	constructor(
		ctx: RunContext,
		token: string,
		start: JsStartInfo,
		conn: VsockConnection,
		reader: ByteReader,
		writer: WritableStreamDefaultWriter<Uint8Array | string>,
		sqliteModule?: WebAssembly.Module,
		tlsModule?: WebAssembly.Module,
	) {
		this.#ctx = ctx;
		this.#token = token;
		this.#start = start;
		this.#conn = conn;
		this.#reader = reader;
		this.#writer = writer;
		this.#sqliteModule = sqliteModule;
		this.#tlsModule = tlsModule;
	}

	start(): void {
		const ctx = this.#ctx;
		let worker: PooledWorker;
		try {
			worker = ctx.pool.take();
		} catch (e) {
			this.#sendExit(126, `kwjs: cannot start worker: ${(e as Error)?.message ?? e}\n`);
			return;
		}
		this.#worker = worker;
		ctx.sessions.set(this.#token, this);
		ctx.stats.started++;
		ctx.stats.running++;

		const channel = new SharedArrayBuffer(JS_CH_INITIAL, { maxByteLength: JS_CH_MAX });
		this.#ctl = new Int32Array(channel, 0, JS_CH_DATA / 4);

		worker.on = {
			message: (m) => {
				if (m.t === "exit") {
					this.end({ code: m.code });
				} else if (m.t === "log") {
					ctx.log(m.msg);
				}
			},
			gone: (err) => {
				if (this.ended) return;
				ctx.stats.failed++;
				this.end({ code: 134, msg: `kwjs: worker crashed: ${err ? errorText(err) : "ended unexpectedly"}\n` });
			},
		};

		// When guest process is killed (Ctrl-C, SIGTERM, SIGKILL, VM stop), terminate worker immediately!
		void this.#conn.closed.then(() => {
			if (this.ended) return;
			this.end();
		});

		void this.#serveChannel(channel).catch((e) => {
			if (!this.ended) {
				ctx.log(`[kwjs] channel error: ${errorText(e)}`);
				this.#conn.reset();
				this.end();
			}
		});

		worker.ep.post({ t: "start", start: this.#start, channel, sqliteModule: this.#sqliteModule, tlsModule: this.#tlsModule });
	}

	attachEvents(conn: VsockConnection, reader: ByteReader): void {
		if (this.ended) {
			conn.reset();
			return;
		}
		this.#eventConn = conn;
		this.#eventReader = reader;
		void this.#readEvents(reader).catch((e) => {
			if (!this.ended) this.#ctx.log(`[kwjs] event stream error: ${errorText(e)}`);
		});
	}

	async #readEvents(reader: ByteReader): Promise<void> {
		const head = new Uint8Array(8);
		const hv = view(head);
		while (!this.ended) {
			if (!(await reader.into(head))) break;
			const op = hv.getUint32(0, true);
			const len = hv.getUint32(4, true);
			if (op !== OP_EVENTS || len < 4 || len > JS_MAX_FRAME) break;
			const body = await reader.exact(len);
			if (!body || this.ended) break;
			const bv = view(body);
			const count = bv.getUint32(0, true);
			if (4 + count * 8 > body.length) break;
			const events: JsEvent[] = [];
			for (let i = 0; i < count; i++) {
				events.push({
					fd: bv.getInt32(4 + i * 8, true),
					events: bv.getUint32(8 + i * 8, true),
				});
			}
			this.#ctx.stats.events += events.length;
			this.#worker?.ep.post({ t: "events", events });
		}
	}

	async #serveChannel(channel: SharedArrayBuffer): Promise<void> {
		const ctl = this.#ctl!;
		const opView = new Uint32Array(channel, JS_CH_DATA, 1);
		let seen = 0;
		for (;;) {
			const w = Atomics.waitAsync(ctl, JS_CH_REQ, seen);
			if (w.async) await w.value;
			if (this.ended) return;
			const seq = Atomics.load(ctl, JS_CH_REQ);
			if (seq === seen) continue;
			seen = seq;
			const reqLen = Atomics.load(ctl, JS_CH_LEN);
			const opCode = opView[0]!;
			let repLen = 0;

			if (opCode === H_CRYPTO || opCode === H_ZLIB) {
				const payload = new Uint8Array(channel, JS_CH_DATA + 8, Math.max(0, reqLen - 8)).slice();
				const res = opCode === H_CRYPTO ? await runHostCrypto(payload) : await runHostZlib(payload);
				if (this.ended) return;
				const total = 4 + res.data.length;
				if (!jsChannelRoom(channel, total)) {
					new DataView(channel, JS_CH_DATA, 4).setInt32(0, 12, true);
					repLen = 4;
				} else {
					new DataView(channel, JS_CH_DATA, total).setInt32(0, res.err, true);
					new Uint8Array(channel, JS_CH_DATA + 4, res.data.length).set(res.data);
					repLen = total;
				}
			} else {
				this.#ctx.stats.syscalls++;
				const frame = new Uint8Array(channel, JS_CH_DATA, reqLen);
				await this.#writer.write(frame);
				const okHead = await this.#reader.into(this.#replyHead);
				const rLen = okHead && this.#replyView.getUint32(0, true) === OP_REPLY
					? this.#replyView.getUint32(4, true)
					: -1;
				if (rLen < 4 || this.ended) {
					if (!this.ended) {
						this.#conn.reset();
						this.end();
					}
					return;
				}
				if (!jsChannelRoom(channel, rLen)) {
					this.#ctx.log(`[kwjs] oversized reply (${rLen} bytes)`);
					this.#conn.reset();
					this.end();
					return;
				}
				const target = new Uint8Array(channel, JS_CH_DATA, rLen);
				if (!(await this.#reader.into(target))) {
					if (!this.ended) {
						this.#conn.reset();
						this.end();
					}
					return;
				}
				repLen = rLen;
			}
			Atomics.store(ctl, JS_CH_LEN, repLen);
			Atomics.store(ctl, JS_CH_REP, seq);
			Atomics.notify(ctl, JS_CH_REP);
		}
	}

	#sendExit(code: number, msg = ""): void {
		const frame = new JsEnc().u32(code).bytes(utf8Enc.encode(msg)).frame(OP_EXIT);
		this.#writer.write(frame).catch(() => {});
		this.#writer.close().catch(() => {});
	}

	end(status?: { code: number; msg?: string }): void {
		if (this.ended) return;
		this.ended = true;
		const ctx = this.#ctx;
		ctx.sessions.delete(this.#token);
		ctx.stats.running--;
		if (this.#ctl) Atomics.notify(this.#ctl, JS_CH_REQ);
		this.#reader.cancel();
		if (status) this.#sendExit(status.code, status.msg ?? "");
		if (this.#eventReader) this.#eventReader.cancel();
		if (this.#eventConn) this.#eventConn.close();
		const w = this.#worker;
		this.#worker = undefined;
		if (w) ctx.pool.release(w);
	}
}

interface PooledWorker {
	ep: JsProgramEndpoint;
	on: { message(m: JsFromWorker): void; gone(err?: unknown): void } | undefined;
	alive: boolean;
}

class JsWorkerPool {
	#spawn: () => JsProgramEndpoint;
	#idle: PooledWorker[] = [];
	#max: number;
	#stats: JsExecStats;
	#closed = false;

	constructor(spawn: () => JsProgramEndpoint, max: number, stats: JsExecStats) {
		this.#spawn = spawn;
		this.#max = max;
		this.#stats = stats;
		// Pre-warm one worker immediately so the first guest `node` invocation has zero cold-spawn lag
		if (max > 0) {
			try {
				this.#idle.push(this.#create());
				this.#stats.idle++;
			} catch {
				// Ignore pre-warm errors
			}
		}
	}

	#create(): PooledWorker {
		const w: PooledWorker = { ep: this.#spawn(), on: undefined, alive: true };
		this.#stats.workers++;
		const gone = (err?: unknown) => {
			if (!w.alive) return;
			w.alive = false;
			this.#stats.workers--;
			const idx = this.#idle.indexOf(w);
			if (idx >= 0) {
				this.#idle.splice(idx, 1);
				this.#stats.idle--;
			}
			const on = w.on;
			w.on = undefined;
			on?.gone(err);
		};
		w.ep.listen({
			message: (m) => w.on?.message(m),
			error: (e) => {
				gone(e);
				w.ep.terminate();
			},
			exit: () => gone(),
		});
		return w;
	}

	take(): PooledWorker {
		const idle = this.#idle.pop();
		if (idle) {
			this.#stats.idle--;
			return idle;
		}
		return this.#create();
	}

	release(w: PooledWorker): void {
		w.on = undefined;
		// Always terminate used JS workers so every guest process starts in a fresh JS realm.
		if (w.alive) w.ep.terminate();
		// Pre-warm a fresh idle worker for the next invocation if pool is open.
		if (!this.#closed && this.#idle.length < this.#max) {
			try {
				this.#idle.push(this.#create());
				this.#stats.idle++;
			} catch {
				// Ignore pre-warm errors
			}
		}
	}

	close(): void {
		this.#closed = true;
		for (const w of [...this.#idle]) w.ep.terminate();
	}
}
