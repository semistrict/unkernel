// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js `node:tls` backed by pure-Rust rustls + webpki-roots
// (`kw_tls.wasm`) running directly inside the kwjs worker over real guest
// Linux TCP sockets (`net.Socket` -> tailscale0 / eth0).

import { ShimBuffer, type BufferEncoding } from "./buffer.ts";
import { Duplex } from "./stream.ts";

interface KwTlsExports {
	memory: WebAssembly.Memory;
	alloc(len: number): number;
	dealloc(ptr: number, len: number): void;
	tls_last_error(outPtr: number, cap: number): number;
	tls_new(hostPtr: number, hostLen: number, alpnPtr: number, alpnLen: number, insecure: number): number;
	tls_feed_net(handle: number, ptr: number, len: number): number;
	tls_pull_net(handle: number, outPtr: number, cap: number): number;
	tls_write_plain(handle: number, ptr: number, len: number): number;
	tls_read_plain(handle: number, outPtr: number, cap: number): number;
	tls_is_handshaking(handle: number): number;
	tls_send_close(handle: number): void;
	tls_free(handle: number): void;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

let registeredModule: WebAssembly.Module | null = null;
let engine: KwTlsExports | null = null;

export function registerTlsWasmModule(mod: WebAssembly.Module): void {
	registeredModule = mod;
	engine = null;
}

export function hasTlsEngine(): boolean {
	return registeredModule !== null || engine !== null;
}

function getEngine(): KwTlsExports {
	if (engine) return engine;
	if (!registeredModule) {
		throw new Error("tls: kw_tls.wasm module is not loaded");
	}
	let mem: WebAssembly.Memory | null = null;
	const inst = new WebAssembly.Instance(registeredModule, {
		env: {
			random_fill(ptr: number, len: number) {
				if (!mem || len <= 0) return;
				const dst = new Uint8Array(mem.buffer, ptr, len);
				for (let off = 0; off < len; off += 65536) {
					crypto.getRandomValues(dst.subarray(off, Math.min(len, off + 65536)));
				}
			},
			now_secs() {
				return Date.now() / 1000;
			},
		},
	});
	const ex = inst.exports as unknown as KwTlsExports;
	mem = ex.memory;
	engine = ex;
	return ex;
}

function lastError(ex: KwTlsExports): string {
	const cap = 512;
	const p = ex.alloc(cap);
	try {
		const n = ex.tls_last_error(p, cap);
		return dec.decode(new Uint8Array(ex.memory.buffer, p, n)) || "TLS error";
	} finally {
		ex.dealloc(p, cap);
	}
}

export function createTlsModule(netMod: Record<string, any>): Record<string, any> {
	class TLSSocket extends Duplex {
		encrypted = true;
		authorized = false;
		authorizationError: Error | null = null;
		alpnProtocol: string | false = false;
		servername = "";
		remoteAddress: string | undefined;
		remotePort: number | undefined;
		remoteFamily: string | undefined;
		localAddress: string | undefined;
		localPort: number | undefined;

		#raw: any;
		#handle = 0;
		#handshakeDone = false;
		#eof = false;
		#closed = false;
		#pendingWrites: Array<{ buf: Uint8Array; cb: (err?: Error | null) => void }> = [];
		#wantFinal = false;
		#finalCb: ((err?: Error | null) => void) | null = null;
		#rejectUnauthorized: boolean;
		#alpn: string;

		constructor(rawSocket: any, opts: Record<string, any> = {}) {
			super();
			this.#raw = rawSocket;
			this.servername = String(opts.servername ?? opts.host ?? "");
			this.#rejectUnauthorized = opts.rejectUnauthorized !== false;
			if (Array.isArray(opts.ALPNProtocols)) {
				this.#alpn = opts.ALPNProtocols.map((p: unknown) =>
					typeof p === "string" ? p : dec.decode(p as Uint8Array),
				).join(",");
			} else if (typeof opts.ALPNProtocols === "string") {
				this.#alpn = opts.ALPNProtocols;
			} else {
				this.#alpn = "http/1.1";
			}

			rawSocket.on("error", (err: Error) => {
				if (!this.#closed) this.destroy(err);
			});
			rawSocket.on("data", (chunk: Uint8Array) => this.#onNetData(chunk));
			rawSocket.on("end", () => {
				if (!this.#eof && !this.#closed) {
					this.#eof = true;
					this.push(null);
				}
			});
			rawSocket.on("close", (hadErr: boolean) => {
				if (!this.#closed) {
					this.#cleanup();
					if (!this.#eof) {
						this.#eof = true;
						this.push(null);
					}
					this.emit("close", hadErr);
				}
			});

			const startHandshake = () => {
				if (this.#closed || this.#handle !== 0) return;
				this.remoteAddress = rawSocket.remoteAddress;
				this.remotePort = rawSocket.remotePort;
				this.remoteFamily = rawSocket.remoteFamily;
				this.localAddress = rawSocket.localAddress;
				this.localPort = rawSocket.localPort;
				try {
					const ex = getEngine();
					const hb = enc.encode(this.servername || rawSocket.remoteAddress || "localhost");
					const hp = ex.alloc(hb.length || 1);
					if (hb.length) new Uint8Array(ex.memory.buffer, hp, hb.length).set(hb);
					const ab = enc.encode(this.#alpn);
					const ap = ex.alloc(ab.length || 1);
					if (ab.length) new Uint8Array(ex.memory.buffer, ap, ab.length).set(ab);
					const h = ex.tls_new(hp, hb.length, ap, ab.length, this.#rejectUnauthorized ? 0 : 1);
					ex.dealloc(hp, hb.length || 1);
					ex.dealloc(ap, ab.length || 1);
					if (!h) {
						throw new Error(`tls_new(${this.servername}): ${lastError(ex)}`);
					}
					this.#handle = h;
					this.#flushOutgoing(ex);
				} catch (e) {
					this.destroy(e instanceof Error ? e : new Error(String(e)));
				}
			};

			if (rawSocket.connecting) {
				rawSocket.once("connect", startHandshake);
			} else {
				queueMicrotask(startHandshake);
			}
		}

		#flushOutgoing(ex: KwTlsExports): void {
			if (!this.#handle || this.#closed) return;
			const cap = 65536;
			const p = ex.alloc(cap);
			try {
				for (;;) {
					const n = ex.tls_pull_net(this.#handle, p, cap);
					if (n < 0) throw new Error(`tls_pull_net: ${lastError(ex)}`);
					if (n === 0) break;
					const copy = ShimBuffer.from(new Uint8Array(ex.memory.buffer, p, n));
					this.#raw.write(copy);
				}
			} finally {
				ex.dealloc(p, cap);
			}
		}

		#flushPlainWrites(ex: KwTlsExports): void {
			if (!this.#handle || this.#closed || !this.#handshakeDone) return;
			while (this.#pendingWrites.length > 0) {
				const item = this.#pendingWrites.shift()!;
				if (item.buf.byteLength > 0) {
					const p = ex.alloc(item.buf.byteLength);
					try {
						new Uint8Array(ex.memory.buffer, p, item.buf.byteLength).set(item.buf);
						const rc = ex.tls_write_plain(this.#handle, p, item.buf.byteLength);
						if (rc < 0) {
							const err = new Error(`tls_write_plain: ${lastError(ex)}`);
							item.cb(err);
							this.destroy(err);
							return;
						}
					} finally {
						ex.dealloc(p, item.buf.byteLength);
					}
				}
				this.#flushOutgoing(ex);
				item.cb(null);
			}
			if (this.#wantFinal) {
				this.#wantFinal = false;
				const cb = this.#finalCb;
				this.#finalCb = null;
				ex.tls_send_close(this.#handle);
				this.#flushOutgoing(ex);
				this.#raw.end();
				cb?.(null);
			}
		}

		#onNetData(chunk: Uint8Array): void {
			if (this.#closed || !this.#handle || !chunk || chunk.byteLength === 0) return;
			let ex: KwTlsExports;
			try {
				ex = getEngine();
				const p = ex.alloc(chunk.byteLength);
				try {
					new Uint8Array(ex.memory.buffer, p, chunk.byteLength).set(chunk);
					const rc = ex.tls_feed_net(this.#handle, p, chunk.byteLength);
					if (rc < 0) {
						throw new Error(`TLS handshake/record failed (${this.servername}): ${lastError(ex)}`);
					}
				} finally {
					ex.dealloc(p, chunk.byteLength);
				}
				this.#flushOutgoing(ex);

				if (!this.#handshakeDone && ex.tls_is_handshaking(this.#handle) === 0) {
					this.#handshakeDone = true;
					this.authorized = true;
					this.#flushPlainWrites(ex);
					this.emit("secureConnect");
					this.emit("connect");
					this.emit("ready");
				}

				if (this.#closed || !this.#handle) return;
				const rcap = 65536;
				const rp = ex.alloc(rcap);
				try {
					for (;;) {
						if (this.#closed || !this.#handle) break;
						const n = ex.tls_read_plain(this.#handle, rp, rcap);
						if (n > 0) {
							this.push(ShimBuffer.from(new Uint8Array(ex.memory.buffer, rp, n)));
						} else if (n === -1) {
							if (!this.#eof) {
								this.#eof = true;
								this.push(null);
							}
							break;
						} else if (n < -1) {
							throw new Error(`tls_read_plain: ${lastError(ex)}`);
						} else {
							break;
						}
					}
				} finally {
					ex.dealloc(rp, rcap);
				}
			} catch (e) {
				this.destroy(e instanceof Error ? e : new Error(String(e)));
			}
		}

		override _write(chunk: unknown, encName: BufferEncoding, cb: (err?: Error | null) => void): void {
			if (this.#closed) {
				cb(new Error("This socket has been ended by the other party"));
				return;
			}
			const buf = typeof chunk === "string" ? ShimBuffer.from(chunk, encName) : (chunk as Uint8Array);
			if (!this.#handle || !this.#handshakeDone) {
				this.#pendingWrites.push({ buf: new Uint8Array(buf), cb });
				return;
			}
			try {
				const ex = getEngine();
				if (buf.byteLength > 0) {
					const p = ex.alloc(buf.byteLength);
					try {
						new Uint8Array(ex.memory.buffer, p, buf.byteLength).set(buf);
						const rc = ex.tls_write_plain(this.#handle, p, buf.byteLength);
						if (rc < 0) {
							const err = new Error(`tls_write_plain: ${lastError(ex)}`);
							cb(err);
							this.destroy(err);
							return;
						}
					} finally {
						ex.dealloc(p, buf.byteLength);
					}
				}
				this.#flushOutgoing(ex);
				cb(null);
			} catch (e) {
				const err = e instanceof Error ? e : new Error(String(e));
				cb(err);
				this.destroy(err);
			}
		}

		override _final(cb: (err?: Error | null) => void): void {
			if (this.#closed) { cb(null); return; }
			if (!this.#handle || !this.#handshakeDone) {
				this.#wantFinal = true;
				this.#finalCb = cb;
				return;
			}
			try {
				const ex = getEngine();
				ex.tls_send_close(this.#handle);
				this.#flushOutgoing(ex);
				this.#raw.end();
			} catch {}
			cb(null);
		}

		#cleanup(): void {
			if (this.#handle) {
				const h = this.#handle;
				this.#handle = 0;
				try { getEngine().tls_free(h); } catch {}
			}
			while (this.#pendingWrites.length > 0) {
				const w = this.#pendingWrites.shift()!;
				try { w.cb(new Error("TLS socket closed")); } catch {}
			}
			if (this.#finalCb) {
				const cb = this.#finalCb;
				this.#finalCb = null;
				try { cb(null); } catch {}
			}
		}

		override destroy(err?: Error): this {
			if (this.#closed) return this;
			this.#closed = true;
			this.#cleanup();
			try { this.#raw.destroy(); } catch {}
			return super.destroy(err);
		}

		setNoDelay(enable = true): this { this.#raw.setNoDelay?.(enable); return this; }
		setKeepAlive(enable = false, delay?: number): this { this.#raw.setKeepAlive?.(enable, delay); return this; }
		setTimeout(ms: number, cb?: () => void): this { this.#raw.setTimeout?.(ms, cb); return this; }
		ref(): this { this.#raw.ref?.(); return this; }
		unref(): this { this.#raw.unref?.(); return this; }
		address() { return this.#raw.address?.() ?? {}; }
		getProtocol(): string { return "TLSv1.3"; }
		getPeerCertificate(): Record<string, unknown> { return {}; }
		getCipher() { return { name: "TLS_AES_256_GCM_SHA384", version: "TLSv1.3" }; }
	}

	function connect(
		portOrOpts: number | Record<string, any>,
		hostOrOptsOrCb?: string | Record<string, any> | (() => void),
		optsOrCb?: Record<string, any> | (() => void),
		maybeCb?: () => void,
	): TLSSocket {
		let opts: Record<string, any> = {};
		let cb: (() => void) | undefined;
		if (typeof portOrOpts === "object" && portOrOpts !== null) {
			opts = { ...portOrOpts };
			if (typeof hostOrOptsOrCb === "function") cb = hostOrOptsOrCb as () => void;
		} else {
			opts.port = portOrOpts;
			if (typeof hostOrOptsOrCb === "string") {
				opts.host = hostOrOptsOrCb;
				if (typeof optsOrCb === "function") cb = optsOrCb as () => void;
				else if (optsOrCb) { opts = { ...opts, ...optsOrCb }; cb = maybeCb; }
			} else if (typeof hostOrOptsOrCb === "function") {
				cb = hostOrOptsOrCb as () => void;
			} else if (hostOrOptsOrCb) {
				opts = { ...opts, ...hostOrOptsOrCb };
				cb = typeof optsOrCb === "function" ? (optsOrCb as () => void) : maybeCb;
			}
		}
		const host = opts.host ?? opts.servername ?? "localhost";
		const port = opts.port ?? 443;
		const rawSock = opts.socket ?? netMod.createConnection({ host, port });
		const tlsSock = new TLSSocket(rawSock, { ...opts, host, servername: opts.servername ?? host });
		if (cb) tlsSock.once("secureConnect", cb);
		return tlsSock;
	}

	const mod = {
		TLSSocket,
		connect,
		createSecureContext: (opts?: Record<string, unknown>) => ({ context: opts ?? {} }),
		createServer: () => { throw new Error("tls.createServer is not implemented in host-JS shim"); },
		checkServerIdentity: () => undefined,
		rootCertificates: [] as string[],
		// The engine trusts the webpki roots it was built with, and cannot list or replace them.
		getCACertificates: (_type?: string): string[] => [],
		setDefaultCACertificates: (_certs: readonly string[]): void => {},
		DEFAULT_MIN_VERSION: "TLSv1.2",
		DEFAULT_MAX_VERSION: "TLSv1.3",
		hasTlsEngine,
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}
