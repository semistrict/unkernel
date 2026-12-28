// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js `node:net` backed by real guest Linux sockets + epoll
// watcher (IPv4, IPv6, Unix domain sockets, non-blocking connect, backpressure).

import {
	EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLOUT, EPOLLRDHUP, O_NONBLOCK,
} from "../js-protocol.ts";
import { ShimBuffer, type BufferEncoding } from "./buffer.ts";
import { makeErrnoError } from "./errors.ts";
import { EventEmitter } from "./events.ts";
import { Duplex } from "./stream.ts";
import type { EventLoop, SockAddrInfo, SyscallClient } from "./syscall.ts";

const AF_UNIX = 1;
const AF_INET = 2;
const AF_INET6 = 10;
const SOCK_STREAM = 1;

const SOL_SOCKET = 1;
const SO_REUSEADDR = 2;
const SO_ERROR = 4;
const SO_KEEPALIVE = 9;
const IPPROTO_TCP = 6;
const TCP_NODELAY = 1;

export function isIPv4(input: string): boolean {
	const parts = input.split(".");
	if (parts.length !== 4) return false;
	for (const p of parts) {
		if (!/^\d{1,3}$/.test(p)) return false;
		const n = Number(p);
		if (n < 0 || n > 255 || (p.length > 1 && p[0] === "0")) return false;
	}
	return true;
}

export function isIPv6(input: string): boolean {
	if (!input.includes(":")) return false;
	return /^[0-9a-fA-F:.]+$/.test(input);
}

export function isIP(input: string): number {
	if (isIPv4(input)) return 4;
	if (isIPv6(input)) return 6;
	return 0;
}

export interface AddressInfo {
	address: string;
	family: string;
	port: number;
}

export function createNetModule(sys: SyscallClient, loop: EventLoop): Record<string, any> {
	class Socket extends Duplex {
		fd = -1;
		connecting = false;
		remoteAddress: string | undefined;
		remotePort: number | undefined;
		remoteFamily: string | undefined;
		localAddress: string | undefined;
		localPort: number | undefined;
		bytesRead = 0;
		bytesWritten = 0;
		allowHalfOpen: boolean;

		#writeQueue: Array<{ buf: Uint8Array; off: number; cb?: (err?: Error | null) => void }> = [];
		#wantOut = false;
		#watching = false;
		#refd = false;
		#eof = false;
		#paused = false;
		#handleObj: { readonly fd: number; setBlocking(blocking: boolean): number } | null = null;

		get _handle(): { readonly fd: number; setBlocking(blocking: boolean): number } | null {
			if (this.fd < 0 || this.destroyed) return null;
			if (!this.#handleObj) {
				const self = this;
				this.#handleObj = {
					get fd() { return self.fd; },
					setBlocking(blocking: boolean): number {
						if (self.fd < 0 || self.destroyed) return -9; // -EBADF
						const fl = sys.fcntl(self.fd, 3 /* F_GETFL */);
						if (fl.err) return -fl.err;
						const next = blocking ? (fl.res & ~O_NONBLOCK) : (fl.res | O_NONBLOCK);
						const st = sys.fcntl(self.fd, 4 /* F_SETFL */, next);
						return st.err ? -st.err : 0;
					},
				};
			}
			return this.#handleObj;
		}

		constructor(opts?: { fd?: number; allowHalfOpen?: boolean; peer?: SockAddrInfo }) {
			super();
			this.allowHalfOpen = !!opts?.allowHalfOpen;
			if (opts?.fd !== undefined && opts.fd >= 0) {
				this._attachAccepted(opts.fd, opts.peer);
			}
		}

		/** @internal */
		_attachAccepted(fd: number, peer?: SockAddrInfo): void {
			this.fd = fd;
			if (peer) {
				this.remoteAddress = peer.address;
				this.remotePort = peer.port;
				this.remoteFamily = peer.family === AF_INET6 ? "IPv6" : peer.family === AF_UNIX ? "Unix" : "IPv4";
			}
			const loc = sys.sockName(fd, false);
			if (!loc.err && loc.addr) {
				this.localAddress = loc.addr.address;
				this.localPort = loc.addr.port;
			}
			this.ref();
			this.#startWatch();
		}

		ref(): this {
			if (!this.destroyed && !this.#refd) {
				this.#refd = true;
				loop.ref(this);
			}
			return this;
		}

		unref(): this {
			if (this.#refd) {
				this.#refd = false;
				loop.unref(this);
			}
			return this;
		}

		setNoDelay(enable = true): this {
			if (this.fd >= 0) sys.sockSetOpt(this.fd, IPPROTO_TCP, TCP_NODELAY, enable ? 1 : 0);
			return this;
		}

		setKeepAlive(enable = false): this {
			if (this.fd >= 0) sys.sockSetOpt(this.fd, SOL_SOCKET, SO_KEEPALIVE, enable ? 1 : 0);
			return this;
		}

		setTimeout(_timeout: number, _cb?: () => void): this {
			return this;
		}

		address(): AddressInfo | Record<string, never> {
			if (this.fd < 0) return {};
			const r = sys.sockName(this.fd, false);
			if (r.err || !r.addr) return {};
			return {
				address: r.addr.address,
				family: r.addr.family === AF_INET6 ? "IPv6" : "IPv4",
				port: r.addr.port,
			};
		}

		connect(portOrOpts: number | string | { port?: number; host?: string; path?: string }, hostOrCb?: string | (() => void), maybeCb?: () => void): this {
			let port = 0;
			let host = "127.0.0.1";
			let unixPath: string | undefined;
			let cb: (() => void) | undefined;

			if (typeof portOrOpts === "object") {
				port = portOrOpts.port ?? 0;
				host = portOrOpts.host ?? "127.0.0.1";
				unixPath = portOrOpts.path;
				if (typeof hostOrCb === "function") cb = hostOrCb;
			} else if (typeof portOrOpts === "string") {
				unixPath = portOrOpts;
				if (typeof hostOrCb === "function") cb = hostOrCb;
			} else {
				port = portOrOpts;
				if (typeof hostOrCb === "string") {
					host = hostOrCb;
					cb = maybeCb;
				} else if (typeof hostOrCb === "function") {
					cb = hostOrCb;
				}
			}
			if (cb) this.once("connect", cb);

			let family = AF_INET;
			let addr = host;
			if (unixPath) {
				family = AF_UNIX;
				addr = unixPath;
			} else if (host === "localhost") {
				addr = "127.0.0.1";
			} else if (isIP(host) === 6) {
				family = AF_INET6;
			} else if (isIP(host) === 0) {
				const dns = sys.dnsLookup(host, 0);
				if (dns.err || dns.results.length === 0) {
					queueMicrotask(() => this.destroy(makeErrnoError(dns.err || 2, "getaddrinfo", host)));
					return this;
				}
				const first = dns.results.find((r) => r.family === 4) ?? dns.results[0]!;
				family = first.family === 6 ? AF_INET6 : AF_INET;
				addr = first.address;
			}

			const opened = sys.sockOpen(family, SOCK_STREAM | O_NONBLOCK, 0);
			if (opened.err) {
				queueMicrotask(() => this.destroy(makeErrnoError(opened.err, "socket")));
				return this;
			}
			this.fd = opened.fd;
			this.connecting = true;
			this.remoteAddress = addr;
			this.remotePort = port;
			this.remoteFamily = family === AF_INET6 ? "IPv6" : family === AF_UNIX ? "Unix" : "IPv4";
			this.ref();

			const err = sys.sockConnect(this.fd, family, port, addr);
			if (err === 0) {
				this.connecting = false;
				this.#refreshLocal();
				this.#startWatch();
				queueMicrotask(() => {
					if (!this.destroyed) {
						this.emit("connect");
						this.emit("ready");
					}
				});
			} else if (err === 115 || err === 11) { // EINPROGRESS / EAGAIN
				this.#wantOut = true;
				this.#startWatch();
			} else {
				this.connecting = false;
				const e = makeErrnoError(err, "connect");
				e.address = addr;
				e.port = port;
				queueMicrotask(() => this.destroy(e));
			}
			return this;
		}

		#refreshLocal(): void {
			if (this.fd < 0) return;
			const loc = sys.sockName(this.fd, false);
			if (!loc.err && loc.addr) {
				this.localAddress = loc.addr.address;
				this.localPort = loc.addr.port;
			}
		}

		#desiredEvents(): number {
			let mask = EPOLLRDHUP | EPOLLONESHOT;
			if (!this.#eof && !this.#paused) mask |= EPOLLIN;
			if (this.connecting || this.#wantOut || this.#writeQueue.length > 0) mask |= EPOLLOUT;
			return mask;
		}

		#startWatch(): void {
			if (this.fd < 0 || this.destroyed) return;
			this.#watching = true;
			loop.watchFd(this.fd, this.#desiredEvents(), (revents) => this.#onEpoll(revents));
		}

		#rearm(): void {
			if (this.fd < 0 || this.destroyed || !this.#watching) return;
			loop.rearmFd(this.fd, this.#desiredEvents());
		}

		#onEpoll(revents: number): void {
			if (this.destroyed || this.fd < 0) return;

			// Finish pending non-blocking connect()
			if (this.connecting && (revents & (EPOLLOUT | EPOLLERR | EPOLLHUP))) {
				const soErr = sys.sockGetOpt(this.fd, SOL_SOCKET, SO_ERROR);
				this.connecting = false;
				this.#wantOut = false;
				if (soErr.err || soErr.val !== 0) {
					const e = makeErrnoError(soErr.val || soErr.err, "connect");
					e.address = this.remoteAddress;
					e.port = this.remotePort;
					this.destroy(e);
					return;
				}
				this.#refreshLocal();
				this.emit("connect");
				this.emit("ready");
			}

			// Flush pending writes
			if ((revents & EPOLLOUT) && this.#writeQueue.length > 0) {
				this.#flushWrites();
			}

			// Read available bytes
			if (!this.destroyed && !this.#eof && !this.#paused && (revents & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR))) {
				this.#drainReads();
			}

			if (!this.destroyed && (revents & EPOLLERR) && !this.#eof) {
				const soErr = sys.sockGetOpt(this.fd, SOL_SOCKET, SO_ERROR);
				if (soErr.val !== 0) {
					this.destroy(makeErrnoError(soErr.val, "read"));
					return;
				}
			}

			if (!this.destroyed) {
				if (this.#eof && this.writableEnded && this.#writeQueue.length === 0) {
					if (this.readableEnded) {
						this.destroy();
					} else {
						// Close kernel fd now that both sides finished, but keep
						// buffered unread chunks deliverable until "end" is emitted.
						if (this.fd >= 0) {
							const fd = this.fd;
							this.fd = -1;
							this.#watching = false;
							loop.unwatchFd(fd);
							sys.close(fd);
							this.unref();
						}
						this.once("end", () => {
							if (!this.destroyed) this.destroy();
						});
					}
				} else {
					this.#rearm();
				}
			}
		}

		#drainReads(): void {
			while (!this.destroyed && !this.#eof && !this.#paused && this.fd >= 0) {
				const r = sys.sockRecv(this.fd, 65536, 1 /* MSG_DONTWAIT */);
				if (r.err === 11) return; // EAGAIN
				if (r.err) {
					this.destroy(makeErrnoError(r.err, "read"));
					return;
				}
				if (r.data.length === 0) {
					this.#eof = true;
					try {
						this.push(null);
					} finally {
						if (!this.allowHalfOpen && !this.writableEnded) this.end();
					}
					return;
				}
				this.bytesRead += r.data.length;
				this.push(ShimBuffer.from(r.data));
			}
		}

		#flushWrites(): void {
			while (this.#writeQueue.length > 0 && !this.destroyed && this.fd >= 0) {
				const item = this.#writeQueue[0]!;
				const slice = item.buf.subarray(item.off);
				const r = sys.sockSend(this.fd, slice, 1 /* MSG_DONTWAIT */);
				if (r.err === 11) { // EAGAIN
					this.#wantOut = true;
					this.#rearm();
					return;
				}
				if (r.err) {
					this.#writeQueue.shift();
					const err = makeErrnoError(r.err, "write");
					item.cb?.(err);
					this.destroy(err);
					return;
				}
				item.off += r.n;
				this.bytesWritten += r.n;
				if (item.off >= item.buf.length) {
					this.#writeQueue.shift();
					item.cb?.(null);
				}
			}
			this.#wantOut = false;
			if (this.writableEnded && this.#writeQueue.length === 0 && this.fd >= 0 && !this.destroyed) {
				sys.sockShutdown(this.fd, 1 /* SHUT_WR */);
				if (this.#eof && this.readableEnded) this.destroy();
			} else {
				this.emit("drain");
			}
		}

		override pause(): this {
			this.#paused = true;
			this.#rearm();
			return super.pause();
		}

		override resume(): this {
			this.#paused = false;
			super.resume();
			if (!this.destroyed && this.fd >= 0 && !this.#eof) {
				// Defer socket read draining to a microtask so callers like `ws`
				// that attach `socket.on("data", ...)` before setting readyState=OPEN
				// and attaching higher-level listeners never receive synchronous data.
				queueMicrotask(() => {
					if (!this.destroyed && this.fd >= 0 && !this.#eof && !this.#paused) {
						try {
							this.#drainReads();
						} finally {
							this.#rearm();
						}
					}
				});
			}
			return this;
		}

		override _write(chunk: unknown, enc: BufferEncoding, cb: (err?: Error | null) => void): void {
			const buf = typeof chunk === "string" ? ShimBuffer.from(chunk, enc) : (chunk as Uint8Array);
			if (this.destroyed || this.fd < 0) {
				cb(new Error("Socket is closed"));
				return;
			}
			if (!this.connecting && this.#writeQueue.length === 0) {
				const r = sys.sockSend(this.fd, buf, 1 /* MSG_DONTWAIT */);
				if (r.err === 0) {
					this.bytesWritten += r.n;
					if (r.n >= buf.length) {
						cb(null);
						return;
					}
					this.#writeQueue.push({ buf, off: r.n, cb });
					this.#wantOut = true;
					this.#rearm();
					return;
				}
				if (r.err !== 11) {
					const err = makeErrnoError(r.err, "write");
					cb(err);
					this.destroy(err);
					return;
				}
			}
			this.#writeQueue.push({ buf, off: 0, cb });
			this.#wantOut = true;
			this.#rearm();
		}

		override _final(cb: (err?: Error | null) => void): void {
			if (this.#writeQueue.length === 0 && this.fd >= 0 && !this.destroyed) {
				sys.sockShutdown(this.fd, 1 /* SHUT_WR */);
			}
			cb(null);
		}

		override destroy(err?: Error): this {
			if (this.destroyed) return this;
			if (this.fd >= 0) {
				const fd = this.fd;
				this.fd = -1;
				this.#watching = false;
				loop.unwatchFd(fd);
				sys.close(fd);
			}
			this.unref();
			return super.destroy(err);
		}

		destroySoon(): void {
			if (this.writable) this.end();
			else this.destroy();
		}
	}

	class Server extends EventEmitter {
		listening = false;
		#fd = -1;
		#addr: AddressInfo | string | null = null;
		#refd = false;
		#allowHalfOpen: boolean;
		#connections = new Set<Socket>();

		constructor(optsOrListener?: { allowHalfOpen?: boolean } | ((s: Socket) => void), maybeListener?: (s: Socket) => void) {
			super();
			if (typeof optsOrListener === "function") {
				this.#allowHalfOpen = false;
				this.on("connection", optsOrListener);
			} else {
				this.#allowHalfOpen = !!optsOrListener?.allowHalfOpen;
				if (maybeListener) this.on("connection", maybeListener);
			}
		}

		listen(
			portOrOpts?: number | string | { port?: number; host?: string; path?: string; backlog?: number },
			hostOrCb?: string | number | (() => void),
			backlogOrCb?: number | (() => void),
			maybeCb?: () => void,
		): this {
			let port = 0;
			let host = "0.0.0.0";
			let unixPath: string | undefined;
			let backlog = 511;
			let cb: (() => void) | undefined;

			if (typeof portOrOpts === "object" && portOrOpts !== null) {
				port = portOrOpts.port ?? 0;
				host = portOrOpts.host ?? "0.0.0.0";
				unixPath = portOrOpts.path;
				backlog = portOrOpts.backlog ?? 511;
				if (typeof hostOrCb === "function") cb = hostOrCb;
			} else if (typeof portOrOpts === "string") {
				unixPath = portOrOpts;
				if (typeof hostOrCb === "function") cb = hostOrCb;
			} else {
				port = portOrOpts ?? 0;
				if (typeof hostOrCb === "string") {
					host = hostOrCb;
					if (typeof backlogOrCb === "number") { backlog = backlogOrCb; cb = maybeCb; }
					else if (typeof backlogOrCb === "function") cb = backlogOrCb;
				} else if (typeof hostOrCb === "number") {
					backlog = hostOrCb;
					if (typeof backlogOrCb === "function") cb = backlogOrCb;
				} else if (typeof hostOrCb === "function") {
					cb = hostOrCb;
				}
			}
			if (cb) this.once("listening", cb);

			let family = AF_INET;
			let bindAddr = host;
			if (unixPath) {
				family = AF_UNIX;
				bindAddr = unixPath;
			} else if (host === "localhost") {
				bindAddr = "127.0.0.1";
			} else if (isIP(host) === 6) {
				family = AF_INET6;
			}

			const opened = sys.sockOpen(family, SOCK_STREAM | O_NONBLOCK, 0);
			if (opened.err) {
				queueMicrotask(() => this.emit("error", makeErrnoError(opened.err, "socket")));
				return this;
			}
			const fd = opened.fd;
			sys.sockSetOpt(fd, SOL_SOCKET, SO_REUSEADDR, 1);

			const bErr = sys.sockBind(fd, family, port, bindAddr);
			if (bErr) {
				sys.close(fd);
				const e = makeErrnoError(bErr, "bind");
				e.address = bindAddr;
				e.port = port;
				queueMicrotask(() => this.emit("error", e));
				return this;
			}
			const lErr = sys.sockListen(fd, backlog);
			if (lErr) {
				sys.close(fd);
				queueMicrotask(() => this.emit("error", makeErrnoError(lErr, "listen")));
				return this;
			}

			this.#fd = fd;
			this.listening = true;
			const sn = sys.sockName(fd, false);
			if (!sn.err && sn.addr) {
				this.#addr = sn.addr.family === AF_UNIX
					? sn.addr.address
					: { address: sn.addr.address, family: sn.addr.family === AF_INET6 ? "IPv6" : "IPv4", port: sn.addr.port };
			} else {
				this.#addr = unixPath ?? { address: bindAddr, family: family === AF_INET6 ? "IPv6" : "IPv4", port };
			}

			this.ref();
			loop.watchFd(fd, EPOLLIN | EPOLLONESHOT, () => this.#onAccept());
			queueMicrotask(() => {
				if (this.listening) this.emit("listening");
			});
			return this;
		}

		#onAccept(): void {
			if (!this.listening || this.#fd < 0) return;
			for (;;) {
				const r = sys.sockAccept(this.#fd, O_NONBLOCK);
				if (r.err === 11 || r.err === 4 || r.err === 103) break; // EAGAIN / EINTR / ECONNABORTED
				if (r.err) {
					if (!this.listening || this.#fd < 0) return;
					if (r.err === 22 || r.err === 9) return; // EINVAL / EBADF on closed or torn-down listener
					if (this.listenerCount("error") > 0) {
						this.emit("error", makeErrnoError(r.err, "accept"));
					}
					break;
				}
				const sock = new Socket({ fd: r.fd, allowHalfOpen: this.#allowHalfOpen, peer: r.peer });
				this.#connections.add(sock);
				sock.once("close", () => this.#connections.delete(sock));
				this.emit("connection", sock);
			}
			if (this.listening && this.#fd >= 0) {
				loop.rearmFd(this.#fd, EPOLLIN | EPOLLONESHOT);
			}
		}

		address(): AddressInfo | string | null {
			return this.#addr;
		}

		ref(): this {
			if (this.listening && !this.#refd) {
				this.#refd = true;
				loop.ref(this);
			}
			return this;
		}

		unref(): this {
			if (this.#refd) {
				this.#refd = false;
				loop.unref(this);
			}
			return this;
		}

		close(cb?: (err?: Error) => void): this {
			if (cb) this.once("close", cb);
			if (!this.listening && this.#fd < 0) {
				queueMicrotask(() => this.emit("close"));
				return this;
			}
			this.listening = false;
			if (this.#fd >= 0) {
				const fd = this.#fd;
				this.#fd = -1;
				loop.unwatchFd(fd);
				sys.close(fd);
			}
			this.unref();
			queueMicrotask(() => this.emit("close"));
			return this;
		}

		closeAllConnections(): void {
			for (const s of [...this.#connections]) s.destroy();
		}
	}

	function createServer(optsOrListener?: { allowHalfOpen?: boolean } | ((s: Socket) => void), maybeListener?: (s: Socket) => void): Server {
		return new Server(optsOrListener, maybeListener);
	}

	function createConnection(portOrOpts: number | string | { port?: number; host?: string; path?: string }, hostOrCb?: string | (() => void), maybeCb?: () => void): Socket {
		const s = new Socket();
		return s.connect(portOrOpts, hostOrCb, maybeCb);
	}

	function parseIpv4BigInt(ip: string): bigint | null {
		const parts = ip.split(".");
		if (parts.length !== 4) return null;
		let v = 0n;
		for (const p of parts) {
			const n = Number(p);
			if (!/^\d+$/.test(p) || n < 0 || n > 255) return null;
			v = (v << 8n) | BigInt(n);
		}
		return v;
	}

	function parseIpv6BigInt(ip: string): bigint | null {
		const clean = ip.split("%", 1)[0]!;
		const halves = clean.split("::");
		if (halves.length > 2) return null;
		const left = halves[0] ? halves[0].split(":") : [];
		const right = halves[1] ? halves[1].split(":") : [];
		const expandTail = (arr: string[]) => {
			if (arr.length > 0 && arr[arr.length - 1]!.includes(".")) {
				const v4 = parseIpv4BigInt(arr.pop()!);
				if (v4 === null) return null;
				arr.push(((v4 >> 16n) & 0xffffn).toString(16), (v4 & 0xffffn).toString(16));
			}
			return arr;
		};
		if (!expandTail(left) || !expandTail(right)) return null;
		const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
		if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;
		const groups = [...left, ...new Array(missing).fill("0"), ...right];
		let v = 0n;
		for (const g of groups) {
			const n = parseInt(g || "0", 16);
			if (Number.isNaN(n) || n < 0 || n > 0xffff) return null;
			v = (v << 16n) | BigInt(n);
		}
		return v;
	}

	class BlockList {
		#rules: Array<{ type: "ipv4" | "ipv6"; lo: bigint; hi: bigint; text: string }> = [];

		#parse(addr: string, type?: string): { type: "ipv4" | "ipv6"; val: bigint } {
			const t = (type?.toLowerCase() ?? (addr.includes(":") ? "ipv6" : "ipv4")) as "ipv4" | "ipv6";
			const val = t === "ipv6" ? parseIpv6BigInt(addr) : parseIpv4BigInt(addr);
			if (val === null) throw new Error(`Invalid IP address: ${addr}`);
			return { type: t, val };
		}

		addAddress(address: string, type?: string): void {
			const p = this.#parse(address, type);
			this.#rules.push({ type: p.type, lo: p.val, hi: p.val, text: `Address: ${p.type} ${address}` });
		}

		addRange(start: string, end: string, type?: string): void {
			const s = this.#parse(start, type);
			const e = this.#parse(end, s.type);
			this.#rules.push({ type: s.type, lo: s.val, hi: e.val, text: `Range: ${s.type} ${start}-${end}` });
		}

		addSubnet(net: string, prefix: number, type?: string): void {
			const p = this.#parse(net, type);
			const bits = p.type === "ipv6" ? 128 : 32;
			const shift = BigInt(Math.max(0, bits - prefix));
			const mask = shift >= BigInt(bits) ? 0n : ((1n << BigInt(bits)) - 1n) ^ ((1n << shift) - 1n);
			const lo = p.val & mask;
			const hi = lo | ((1n << shift) - 1n);
			this.#rules.push({ type: p.type, lo, hi, text: `Subnet: ${p.type} ${net}/${prefix}` });
		}

		check(address: string, type?: string): boolean {
			try {
				const p = this.#parse(address, type);
				return this.#rules.some((r) => r.type === p.type && p.val >= r.lo && p.val <= r.hi);
			} catch {
				return false;
			}
		}

		get rules(): string[] {
			return this.#rules.map((r) => r.text);
		}
	}

	let defaultAutoSelectFamily = true;
	let defaultAutoSelectFamilyAttemptTimeout = 250;

	const mod = {
		Socket,
		Server,
		BlockList,
		createServer,
		createConnection,
		connect: createConnection,
		isIP,
		isIPv4,
		isIPv6,
		getDefaultAutoSelectFamily: () => defaultAutoSelectFamily,
		setDefaultAutoSelectFamily: (v: boolean) => { defaultAutoSelectFamily = !!v; },
		getDefaultAutoSelectFamilyAttemptTimeout: () => defaultAutoSelectFamilyAttemptTimeout,
		setDefaultAutoSelectFamilyAttemptTimeout: (ms: number) => { defaultAutoSelectFamilyAttemptTimeout = Math.max(10, Number(ms) || 250); },
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}
