// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Host side of kwwasm64 (AF_VSOCK port 1025): caches compiled pure-wasm64
// WebAssembly.Modules, spawns isolated memory64 Workers per guest process (and
// sibling Workers sharing WebAssembly.Memory for kw_uk_clone threads), and
// bridges synchronous SharedArrayBuffer syscalls over Atomics.waitAsync to the
// guest Linux 7.3 kernel.
// Universal: zero node: imports, zero DOM globals.

import type { Vsock, VsockConnection, VsockListener } from "./vsock.ts";
import {
	W64_CH_DATA, W64_CH_INITIAL, W64_CH_LEN, W64_CH_MAX, W64_CH_REP, W64_CH_REQ,
	W64_MAX_FRAME, W64_OP_BYTES, W64_OP_EXIT, W64_OP_NEED_BYTES, W64_OP_READY,
	W64_OP_REPLY, W64_OP_START, W64_OP_SYSCALL,
	WASM64_EXEC_PORT, w64ChannelRoom,
	type W64FromWorker, type W64ProgramEndpoint, type W64StartInfo,
} from "./wasm64-protocol.ts";

export { WASM64_EXEC_PORT } from "./wasm64-protocol.ts";
export type { W64FromWorker, W64ProgramEndpoint, W64ProgramPort, W64StartInfo, W64ToWorker } from "./wasm64-protocol.ts";

export interface Wasm64ExecOptions {
	port?: number;
	log?: (msg: string) => void;
}

export interface Wasm64ExecSpawn {
	spawn: () => W64ProgramEndpoint;
}

export interface Wasm64ExecServer {
	readonly port: number;
	close(): void;
}

const td = new TextDecoder();

class FrameReader {
	private reader: ReadableStreamDefaultReader<Uint8Array>;
	private chunks: Uint8Array[] = [];
	private total = 0;

	constructor(readable: ReadableStream<Uint8Array>) {
		this.reader = readable.getReader();
	}

	private async need(n: number): Promise<boolean> {
		while (this.total < n) {
			let r: ReadableStreamReadResult<Uint8Array>;
			try {
				r = await this.reader.read();
			} catch {
				return false;
			}
			if (r.done) return false;
			this.chunks.push(r.value);
			this.total += r.value.byteLength;
		}
		return true;
	}

	private take(n: number): Uint8Array {
		const out = new Uint8Array(n);
		let off = 0;
		while (off < n) {
			const c = this.chunks[0]!;
			const take = Math.min(n - off, c.byteLength);
			out.set(c.subarray(0, take), off);
			off += take;
			if (take === c.byteLength) this.chunks.shift();
			else this.chunks[0] = c.subarray(take);
			this.total -= take;
		}
		return out;
	}

	async readFrame(): Promise<{ op: number; payload: Uint8Array } | null> {
		if (!(await this.need(8))) return null;
		const hdr = this.take(8);
		const dv = new DataView(hdr.buffer, hdr.byteOffset, 8);
		const len = dv.getUint32(0, true);
		const op = dv.getUint32(4, true);
		if (len > W64_MAX_FRAME) return null;
		if (len === 0) return { op, payload: new Uint8Array(0) };
		if (!(await this.need(len))) return null;
		return { op, payload: this.take(len) };
	}

	cancel(): void {
		this.reader.cancel().catch(() => {});
	}
}

function sendFrame(writer: WritableStreamDefaultWriter<Uint8Array>, op: number, payload?: Uint8Array): void {
	const len = payload ? payload.byteLength : 0;
	const frame = new Uint8Array(8 + len);
	const dv = new DataView(frame.buffer);
	dv.setUint32(0, len, true);
	dv.setUint32(4, op, true);
	if (payload && len > 0) frame.set(payload, 8);
	void writer.write(frame).catch(() => {});
}

function parseStart(buf: Uint8Array): W64StartInfo {
	const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
	let off = 0;
	const readU32 = () => { const v = dv.getUint32(off, true); off += 4; return v; };
	const readU64 = () => { const v = dv.getBigUint64(off, true); off += 8; return v; };
	const readStr = () => {
		const n = readU32();
		const s = td.decode(buf.subarray(off, off + n));
		off += n;
		return s;
	};
	const pid = readU32();
	const path = readStr();
	const fileSize = Number(readU64());
	const mtimeNs = readU64();
	const argc = readU32();
	const argv: string[] = [];
	for (let i = 0; i < argc; i++) argv.push(readStr());
	const envc = readU32();
	const envp: string[] = [];
	for (let i = 0; i < envc; i++) envp.push(readStr());
	return { pid, path, fileSize, mtimeNs, argv, envp };
}

export function serveWasm64ProgramsWith(vsock: Vsock, opts: Wasm64ExecOptions & Wasm64ExecSpawn): Wasm64ExecServer {
	const port = opts.port ?? WASM64_EXEC_PORT;
	const log = opts.log ?? (() => {});
	const moduleCache = new Map<string, Promise<WebAssembly.Module>>();
	const activeWorkers = new Set<W64ProgramEndpoint>();
	let nextProcId = 1;
	let closed = false;

	const listener: VsockListener = vsock.listen(port, (conn) => {
		if (closed) { conn.reset(); return; }
		void handleConnection(conn).catch((e) => {
			log(`kwwasm64: connection error: ${e instanceof Error ? e.message : String(e)}`);
			try { conn.reset(); } catch { /* ignore */ }
		});
	});

	async function handleConnection(conn: VsockConnection): Promise<void> {
		const reader = new FrameReader(conn.readable);
		const writer = conn.writable.getWriter();

		const startFrame = await reader.readFrame();
		if (!startFrame || startFrame.op !== W64_OP_START) {
			conn.reset();
			return;
		}
		const info = parseStart(startFrame.payload);
		const cacheKey = `${info.path}:${info.fileSize}:${info.mtimeNs}`;

		let modPromise = moduleCache.get(cacheKey);
		if (modPromise) {
			const rep = new Uint8Array(4);
			new DataView(rep.buffer).setUint32(0, 0, true);
			sendFrame(writer, W64_OP_NEED_BYTES, rep);
		} else {
			const rep = new Uint8Array(4);
			new DataView(rep.buffer).setUint32(0, 1, true);
			sendFrame(writer, W64_OP_NEED_BYTES, rep);

			const parts: Uint8Array[] = [];
			let totalBytes = 0;
			for (;;) {
				const f = await reader.readFrame();
				if (!f || f.op !== W64_OP_BYTES) {
					conn.reset();
					return;
				}
				if (f.payload.byteLength === 0) break;
				parts.push(f.payload);
				totalBytes += f.payload.byteLength;
			}
			const full = new Uint8Array(totalBytes);
			let off = 0;
			for (const p of parts) { full.set(p, off); off += p.byteLength; }
			modPromise = WebAssembly.compile(full);
			moduleCache.set(cacheKey, modPromise);
			modPromise.catch(() => moduleCache.delete(cacheKey));
		}

		const module = await modPromise;
		const procId = nextProcId++;
		let done = false;
		const procWorkers = new Set<W64ProgramEndpoint>();
		const pendingReplies = new Map<number, (payload: Uint8Array) => void>();
		let nextSeq = 1;

		const cleanup = (exitCode?: number) => {
			if (done) return;
			done = true;
			if (exitCode !== undefined) {
				const b = new Uint8Array(4);
				new DataView(b.buffer).setInt32(0, exitCode, true);
				try { sendFrame(writer, W64_OP_EXIT, b); } catch { /* ignore */ }
			}
			for (const w of procWorkers) {
				activeWorkers.delete(w);
				try { w.terminate(); } catch { /* ignore */ }
			}
			procWorkers.clear();
			for (const cb of pendingReplies.values()) cb(new Uint8Array(0));
			pendingReplies.clear();
			try { writer.close().catch(() => {}); } catch { /* ignore */ }
		};

		// Background reader for guest W64_OP_REPLY frames
		void (async () => {
			for (;;) {
				const f = await reader.readFrame();
				if (!f) break;
				if (f.op === W64_OP_REPLY && f.payload.byteLength >= 4) {
					const seq = new DataView(f.payload.buffer, f.payload.byteOffset, 4).getUint32(0, true);
					const cb = pendingReplies.get(seq);
					if (cb) {
						pendingReplies.delete(seq);
						cb(f.payload.subarray(4));
					}
				}
			}
			cleanup();
		})();

		const attachThreadChannel = (tid: number, sab: SharedArrayBuffer) => {
			const ctrl = new Int32Array(sab, 0, 16);
			const loop = async () => {
				let lastReq = Atomics.load(ctrl, W64_CH_REQ);
				while (!done) {
					const cur = Atomics.load(ctrl, W64_CH_REQ);
					if (cur === lastReq) {
						const wait = Atomics.waitAsync(ctrl, W64_CH_REQ, lastReq);
						if (wait.async) await wait.value;
						continue;
					}
					lastReq = cur;
					const len = Atomics.load(ctrl, W64_CH_LEN);
					const body = new Uint8Array(len);
					body.set(new Uint8Array(sab, W64_CH_DATA, len));

					const seq = nextSeq++;
					const wire = new Uint8Array(8 + len);
					const wdv = new DataView(wire.buffer);
					wdv.setUint32(0, seq, true);
					wdv.setUint32(4, tid, true);
					wire.set(body, 8);

					const reply = await new Promise<Uint8Array>((resolve) => {
						pendingReplies.set(seq, resolve);
						sendFrame(writer, W64_OP_SYSCALL, wire);
					});
					if (done) break;

					if (w64ChannelRoom(sab, reply.byteLength)) {
						new Uint8Array(sab, W64_CH_DATA, reply.byteLength).set(reply);
						Atomics.store(ctrl, W64_CH_LEN, reply.byteLength);
					} else {
						Atomics.store(ctrl, W64_CH_LEN, 0);
					}
					Atomics.store(ctrl, W64_CH_REP, lastReq);
					Atomics.notify(ctrl, W64_CH_REP, 1);
				}
			};
			void loop();
		};

		const spawnThread = (
			tid: number,
			extra?: { memory: WebAssembly.Memory; metaOff: number; fn: number; arg: bigint; stack: bigint; tls: bigint; ctid: bigint },
		) => {
			const sab = new SharedArrayBuffer(W64_CH_INITIAL, { maxByteLength: W64_CH_MAX });
			attachThreadChannel(tid, sab);
			const ep = opts.spawn();
			procWorkers.add(ep);
			activeWorkers.add(ep);
			ep.listen({
				message: (m: W64FromWorker) => {
					if (done) return;
					if (m.type === "clone") {
						spawnThread(m.childTid, {
							memory: m.memory,
							metaOff: m.metaOff,
							fn: m.fn,
							arg: m.arg,
							stack: m.stack,
							tls: m.tls,
							ctid: m.ctid,
						});
					} else if (m.type === "exit") {
						if (m.tid === 0 || m.group) {
							cleanup(m.code);
						} else {
							procWorkers.delete(ep);
							activeWorkers.delete(ep);
							try { ep.terminate(); } catch { /* ignore */ }
						}
					} else if (m.type === "log") {
						log(`[w64:t${m.tid}] ${m.message}`);
					} else if (m.type === "error") {
						log(`kwwasm64[${info.path}:tid=${m.tid}]: ${m.message}`);
						if (m.tid === 0) cleanup(1);
					}
				},
				error: (e) => {
					log(`kwwasm64[${info.path}:tid=${tid}] worker error: ${String(e)}`);
					if (tid === 0) cleanup(1);
				},
				exit: () => {
					procWorkers.delete(ep);
					activeWorkers.delete(ep);
					if (tid === 0 && !done) cleanup(1);
				},
			});
			ep.post({
				type: "run",
				id: procId,
				tid,
				pid: info.pid,
				path: info.path,
				module,
				memory: extra?.memory,
				metaOff: extra?.metaOff,
				sab,
				argv: info.argv,
				envp: info.envp,
				threadFn: extra?.fn,
				threadArg: extra?.arg,
				threadStack: extra?.stack,
				threadTls: extra?.tls,
				threadCtid: extra?.ctid,
			});
		};

		sendFrame(writer, W64_OP_READY);
		spawnThread(0);
	}

	return {
		port,
		close() {
			closed = true;
			listener.close();
			for (const w of activeWorkers) {
				try { w.terminate(); } catch { /* ignore */ }
			}
			activeWorkers.clear();
		},
	};
}
