// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js `node:http` built on real Linux `node:net` sockets.
// Supports HTTP/1.1 servers & clients, Content-Length, Transfer-Encoding: chunked,
// keep-alive, streaming bodies, and raw `upgrade` socket handoff (WebSockets!).

import { ShimBuffer, type BufferEncoding } from "./buffer.ts";
import { EventEmitter } from "./events.ts";
import { Readable, Writable } from "./stream.ts";

export const METHODS = [
	"ACL", "BIND", "CHECKOUT", "CONNECT", "COPY", "DELETE", "GET", "HEAD",
	"LINK", "LOCK", "M-SEARCH", "MERGE", "MKACTIVITY", "MKCALENDAR", "MKCOL",
	"MOVE", "NOTIFY", "OPTIONS", "PATCH", "POST", "PRI", "PROPFIND", "PROPPATCH",
	"PURGE", "PUT", "REBIND", "REPORT", "SEARCH", "SOURCE", "SUBSCRIBE", "TRACE",
	"UNBIND", "UNLINK", "UNLOCK", "UNSUBSCRIBE",
];

export const STATUS_CODES: Record<number, string> = {
	100: "Continue", 101: "Switching Protocols", 102: "Processing",
	200: "OK", 201: "Created", 202: "Accepted", 204: "No Content", 206: "Partial Content",
	301: "Moved Permanently", 302: "Found", 303: "See Other", 304: "Not Modified", 307: "Temporary Redirect", 308: "Permanent Redirect",
	400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
	408: "Request Timeout", 409: "Conflict", 410: "Gone", 413: "Payload Too Large", 415: "Unsupported Media Type",
	422: "Unprocessable Entity", 426: "Upgrade Required", 429: "Too Many Requests",
	500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout",
};

const CRLF2 = ShimBuffer.from("\r\n\r\n");

function parseHeaders(lines: string[]): { headers: Record<string, string | string[]>; rawHeaders: string[] } {
	const headers: Record<string, string | string[]> = {};
	const rawHeaders: string[] = [];
	for (const line of lines) {
		const idx = line.indexOf(":");
		if (idx <= 0) continue;
		const key = line.slice(0, idx).trim();
		const val = line.slice(idx + 1).trim();
		rawHeaders.push(key, val);
		const lk = key.toLowerCase();
		const prev = headers[lk];
		if (prev === undefined) {
			headers[lk] = val;
		} else if (lk === "set-cookie") {
			headers[lk] = Array.isArray(prev) ? [...prev, val] : [prev, val];
		} else {
			headers[lk] = Array.isArray(prev) ? [...prev, val] : `${prev}, ${val}`;
		}
	}
	return { headers, rawHeaders };
}

export class IncomingMessage extends Readable {
	httpVersion = "1.1";
	httpVersionMajor = 1;
	httpVersionMinor = 1;
	complete = false;
	headers: Record<string, string | string[]> = {};
	rawHeaders: string[] = [];
	method: string | undefined;
	url: string | undefined;
	statusCode: number | undefined;
	statusMessage: string | undefined;
	socket: any;
	connection: any;
	aborted = false;

	constructor(socket: any) {
		super();
		this.socket = socket;
		this.connection = socket;
	}
}

export class ServerResponse extends Writable {
	statusCode = 200;
	statusMessage: string | undefined;
	headersSent = false;
	sendDate = true;
	req: IncomingMessage;
	socket: any;
	connection: any;
	#headers = new Map<string, { name: string; value: string | number | string[] }>();
	#chunked = false;
	#keepAlive: boolean;
	#onFinishCb: () => void;

	constructor(req: IncomingMessage, socket?: any, onFinish?: () => void) {
		super();
		this.req = req;
		this.socket = socket ?? null;
		this.connection = socket ?? null;
		this.#onFinishCb = onFinish ?? (() => {});
		const connHdr = String(req?.headers?.connection ?? "").toLowerCase();
		this.#keepAlive = req?.httpVersion === "1.1" ? !connHdr.includes("close") : connHdr.includes("keep-alive");
	}

	assignSocket(socket: any): void {
		this.socket = socket;
		this.connection = socket;
	}

	detachSocket(_socket?: any): void {
		this.socket = null;
		this.connection = null;
	}

	setHeader(name: string, value: string | number | string[]): this {
		if (this.headersSent) throw new Error("Cannot set headers after they are sent to the client");
		this.#headers.set(name.toLowerCase(), { name, value });
		return this;
	}

	appendHeader(name: string, value: string | number | string[]): this {
		if (this.headersSent) throw new Error("Cannot set headers after they are sent to the client");
		const lk = name.toLowerCase();
		const prev = this.#headers.get(lk);
		const incoming = Array.isArray(value) ? value.map(String) : [String(value)];
		if (!prev) {
			this.#headers.set(lk, { name, value: incoming.length === 1 ? incoming[0]! : incoming });
		} else {
			const existing = Array.isArray(prev.value) ? prev.value.map(String) : [String(prev.value)];
			this.#headers.set(lk, { name: prev.name, value: [...existing, ...incoming] });
		}
		return this;
	}

	setHeaders(headers: Headers | Map<string, string | number | string[]>): this {
		if (this.headersSent) throw new Error("Cannot set headers after they are sent to the client");
		if (headers && typeof (headers as Headers).getSetCookie === "function") {
			const cookies = (headers as Headers).getSetCookie();
			if (cookies.length > 0) this.setHeader("set-cookie", cookies);
		}
		for (const [k, v] of headers.entries()) {
			if (k.toLowerCase() === "set-cookie" && this.#headers.has("set-cookie")) continue;
			this.setHeader(k, v as string | number | string[]);
		}
		return this;
	}

	getHeader(name: string): string | number | string[] | undefined {
		return this.#headers.get(name.toLowerCase())?.value;
	}

	getHeaderNames(): string[] {
		return [...this.#headers.keys()];
	}

	hasHeader(name: string): boolean {
		return this.#headers.has(name.toLowerCase());
	}

	removeHeader(name: string): void {
		if (this.headersSent) throw new Error("Cannot remove headers after they are sent to the client");
		this.#headers.delete(name.toLowerCase());
	}

	getHeaders(): Record<string, string | number | string[]> {
		const out: Record<string, string | number | string[]> = {};
		for (const [k, v] of this.#headers) out[k] = v.value;
		return out;
	}

	_implicitHeader(): void {
		this.writeHead(this.statusCode);
	}

	writeHead(
		statusCode: number,
		statusMessageOrHeaders?: string | Record<string, string | number | string[]> | string[] | Headers | Map<string, any>,
		maybeHeaders?: Record<string, string | number | string[]> | string[] | Headers | Map<string, any>,
	): this {
		this.statusCode = statusCode;
		let hdrs: Record<string, string | number | string[]> | string[] | Headers | Map<string, any> | undefined;
		if (typeof statusMessageOrHeaders === "string" || statusMessageOrHeaders === undefined) {
			if (statusMessageOrHeaders !== undefined) this.statusMessage = statusMessageOrHeaders;
			hdrs = maybeHeaders;
		} else {
			hdrs = statusMessageOrHeaders;
		}
		if (hdrs) {
			if (Array.isArray(hdrs)) {
				for (let i = 0; i + 1 < hdrs.length; i += 2) {
					this.appendHeader(String(hdrs[i]), String(hdrs[i + 1]));
				}
			} else if (typeof (hdrs as Headers | Map<string, any>).entries === "function") {
				this.setHeaders(hdrs as Headers | Map<string, any>);
			} else {
				for (const [k, v] of Object.entries(hdrs)) {
					if (v !== undefined) this.setHeader(k, v);
				}
			}
		}
		return this;
	}

	flushHeaders(): void {
		this.#sendHead(false, 0);
	}

	#sendHead(ending: boolean, bodyLen: number): void {
		if (this.headersSent) return;
		this.headersSent = true;
		const reason = this.statusMessage ?? STATUS_CODES[this.statusCode] ?? "OK";
		if (this.sendDate && !this.#headers.has("date")) {
			this.#headers.set("date", { name: "Date", value: new Date().toUTCString() });
		}
		if (!this.#headers.has("connection")) {
			this.#headers.set("connection", { name: "Connection", value: this.#keepAlive ? "keep-alive" : "close" });
		} else {
			const c = String(this.#headers.get("connection")!.value).toLowerCase();
			if (c.includes("close")) this.#keepAlive = false;
		}
		if (!this.#headers.has("content-length") && !this.#headers.has("transfer-encoding")) {
			if (ending) {
				this.#headers.set("content-length", { name: "Content-Length", value: String(bodyLen) });
			} else {
				this.#headers.set("transfer-encoding", { name: "Transfer-Encoding", value: "chunked" });
				this.#chunked = true;
			}
		} else if (String(this.#headers.get("transfer-encoding")?.value ?? "").toLowerCase().includes("chunked")) {
			this.#chunked = true;
		}

		let head = `HTTP/1.1 ${this.statusCode} ${reason}\r\n`;
		for (const { name, value } of this.#headers.values()) {
			if (Array.isArray(value)) {
				for (const v of value) head += `${name}: ${v}\r\n`;
			} else {
				head += `${name}: ${value}\r\n`;
			}
		}
		head += "\r\n";
		this.socket?.write(head);
	}

	override _write(chunk: unknown, enc: BufferEncoding, cb: (err?: Error | null) => void): void {
		const buf = typeof chunk === "string" ? ShimBuffer.from(chunk, enc) : (chunk as Uint8Array);
		if (!this.headersSent) this.#sendHead(false, buf.length);
		if (buf.length > 0 && this.socket) {
			if (this.#chunked) {
				this.socket.write(`${buf.length.toString(16)}\r\n`);
				this.socket.write(buf);
				this.socket.write("\r\n");
			} else {
				this.socket.write(buf);
			}
		}
		cb(null);
	}

	override end(chunk?: unknown, encoding?: BufferEncoding | (() => void), cb?: () => void): this {
		let callback: (() => void) | undefined = cb;
		let enc: BufferEncoding = "utf8";
		if (typeof chunk === "function") {
			callback = chunk as () => void;
			chunk = undefined;
		} else if (typeof encoding === "function") {
			callback = encoding;
		} else if (encoding) {
			enc = encoding;
		}
		if (this.writableEnded) {
			callback?.();
			return this;
		}
		const buf = chunk === undefined || chunk === null
			? ShimBuffer.alloc(0)
			: typeof chunk === "string"
				? ShimBuffer.from(chunk, enc)
				: (chunk as Uint8Array);
		if (this.socket) {
			if (!this.headersSent) {
				this.#sendHead(true, buf.length);
				if (buf.length > 0) this.socket.write(buf);
			} else {
				if (buf.length > 0) {
					if (this.#chunked) {
						this.socket.write(`${buf.length.toString(16)}\r\n`);
						this.socket.write(buf);
						this.socket.write("\r\n");
					} else {
						this.socket.write(buf);
					}
				}
				if (this.#chunked) this.socket.write("0\r\n\r\n");
			}
		}
		this.writableEnded = true;
		this.writable = false;
		this.writableFinished = true;
		if (!this.#keepAlive && this.socket) this.socket.end();
		callback?.();
		this.emit("finish");
		this.#onFinishCb();
		return this;
	}
}

/** Decode HTTP/1.1 chunked transfer-encoding incrementally. */
class ChunkedDecoder {
	#buf: ShimBuffer = ShimBuffer.alloc(0);
	done = false;
	push(data: Uint8Array): { chunks: ShimBuffer[]; trailing: ShimBuffer } {
		this.#buf = this.#buf.length ? ShimBuffer.concat([this.#buf, data]) : ShimBuffer.from(data);
		const chunks: ShimBuffer[] = [];
		while (!this.done) {
			const crlf = this.#buf.indexOf("\r\n");
			if (crlf === -1) break;
			const sizeLine = this.#buf.subarray(0, crlf).toString("ascii").split(";")[0]!.trim();
			const size = parseInt(sizeLine, 16);
			if (Number.isNaN(size)) {
				this.done = true;
				break;
			}
			if (size === 0) {
				// Need final \r\n (or trailers + \r\n\r\n)
				if (this.#buf.length < crlf + 4) break;
				this.#buf = this.#buf.subarray(crlf + 4);
				this.done = true;
				break;
			}
			const need = crlf + 2 + size + 2;
			if (this.#buf.length < need) break;
			chunks.push(ShimBuffer.from(this.#buf.subarray(crlf + 2, crlf + 2 + size)));
			this.#buf = this.#buf.subarray(need);
		}
		return { chunks, trailing: this.done ? this.#buf : ShimBuffer.alloc(0) };
	}
}

export function createHttpModule(netMod: Record<string, any>, tlsMod?: Record<string, any>, shouldUseDirectTls?: () => boolean): Record<string, any> {
	const NetServer = netMod.Server;

	class HttpServer extends NetServer {
		constructor(optsOrListener?: Record<string, unknown> | ((req: IncomingMessage, res: ServerResponse) => void), maybeListener?: (req: IncomingMessage, res: ServerResponse) => void) {
			super();
			const listener = typeof optsOrListener === "function" ? optsOrListener : maybeListener;
			if (listener) this.on("request", listener);
			this.on("connection", (socket: any) => this.#handleSocket(socket));
		}

		#handleSocket(socket: any): void {
			let buf: ShimBuffer = ShimBuffer.alloc(0);
			let activeReq: IncomingMessage | null = null;
			let remaining = 0;
			let chunked: ChunkedDecoder | null = null;
			let upgraded = false;

			const feed = () => {
				while (!upgraded && buf.length > 0) {
					if (!activeReq) {
						const sep = buf.indexOf(CRLF2);
						if (sep === -1) return;
						const headStr = buf.subarray(0, sep).toString("latin1");
						buf = buf.subarray(sep + 4);
						const lines = headStr.split("\r\n");
						const reqLine = lines.shift() ?? "";
						const [method, url, version] = reqLine.split(" ");
						const { headers, rawHeaders } = parseHeaders(lines);

						const req = new IncomingMessage(socket);
						req.method = method ?? "GET";
						req.url = url ?? "/";
						if (version?.startsWith("HTTP/")) {
							req.httpVersion = version.slice(5);
							const [maj, min] = req.httpVersion.split(".");
							req.httpVersionMajor = Number(maj) || 1;
							req.httpVersionMinor = Number(min) || 1;
						}
						req.headers = headers;
						req.rawHeaders = rawHeaders;

						// First-class HTTP/1.1 Upgrade handling (WebSocket, h2c, etc.):
						// Detach HTTP parser from socket immediately and hand raw socket + head Buffer to listeners!
						const upgradeHdr = headers.upgrade;
						if (upgradeHdr && this.listenerCount("upgrade") > 0) {
							upgraded = true;
							socket.off("data", onData);
							socket.off("end", onEnd);
							const head = buf;
							buf = ShimBuffer.alloc(0);
							this.emit("upgrade", req, socket, head);
							return;
						}

						const te = String(headers["transfer-encoding"] ?? "").toLowerCase();
						const cl = headers["content-length"] !== undefined ? Number(headers["content-length"]) : 0;
						const res = new ServerResponse(req, socket, () => {});
						activeReq = req;

						if (te.includes("chunked")) {
							chunked = new ChunkedDecoder();
							remaining = 0;
						} else if (cl > 0) {
							chunked = null;
							remaining = cl;
						} else {
							chunked = null;
							remaining = 0;
							req.complete = true;
							req.push(null);
							activeReq = null;
						}

						this.emit("request", req, res);
						if (!activeReq) continue;
					}

					if (activeReq && chunked) {
						const dec = chunked.push(buf);
						buf = ShimBuffer.alloc(0);
						for (const c of dec.chunks) activeReq.push(c);
						if (chunked.done) {
							activeReq.complete = true;
							activeReq.push(null);
							activeReq = null;
							chunked = null;
							buf = dec.trailing;
						} else {
							return;
						}
					} else if (activeReq && remaining > 0) {
						const take = Math.min(remaining, buf.length);
						const piece = ShimBuffer.from(buf.subarray(0, take));
						buf = buf.subarray(take);
						remaining -= take;
						activeReq.push(piece);
						if (remaining === 0) {
							activeReq.complete = true;
							activeReq.push(null);
							activeReq = null;
						}
					}
				}
			};

			const onData = (chunk: ShimBuffer) => {
				if (upgraded) return;
				buf = buf.length ? ShimBuffer.concat([buf, chunk]) : chunk;
				feed();
			};
			const onEnd = () => {
				if (upgraded) return;
				if (activeReq) {
					activeReq.complete = true;
					activeReq.push(null);
					activeReq = null;
				}
			};
			socket.on("data", onData);
			socket.on("end", onEnd);
			socket.on("error", () => {});
		}
	}

	class ClientRequest extends Writable {
		#socket: any;
		#protocol: string;
		#method: string;
		#path: string;
		#host: string;
		#port: number;
		#servername: string;
		#rejectUnauthorized: boolean;
		#headers = new Map<string, { name: string; value: string | number | string[] }>();
		#bodyChunks: Uint8Array[] = [];
		#sent = false;
		#upgraded = false;
		aborted = false;
		socket: any = null;
		connection: any = null;

		constructor(opts: { protocol?: string; host?: string; hostname?: string; servername?: string; rejectUnauthorized?: boolean; port?: number; path?: string; method?: string; headers?: Record<string, string | number | string[]> }, cb?: (res: IncomingMessage) => void) {
			super();
			this.#protocol = opts.protocol ?? (opts.port === 443 ? "https:" : "http:");
			this.#host = opts.hostname ?? opts.host ?? "127.0.0.1";
			this.#port = opts.port ?? (this.#protocol === "https:" ? 443 : 80);
			this.#servername = opts.servername ?? this.#host;
			this.#rejectUnauthorized = opts.rejectUnauthorized !== false;
			this.#path = opts.path ?? "/";
			this.#method = (opts.method ?? "GET").toUpperCase();
			if (opts.headers) {
				for (const [k, v] of Object.entries(opts.headers)) {
					if (v !== undefined) this.#headers.set(k.toLowerCase(), { name: k, value: v });
				}
			}
			if (!this.#headers.has("host")) {
				const defPort = this.#protocol === "https:" ? 443 : 80;
				const hostVal = this.#port === defPort ? this.#host : `${this.#host}:${this.#port}`;
				this.#headers.set("host", { name: "Host", value: hostVal });
			}
			if (!this.#headers.has("connection")) {
				this.#headers.set("connection", { name: "Connection", value: "close" });
			}
			if (cb) this.once("response", cb);
		}

		setHeader(name: string, value: string | number | string[]): this {
			this.#headers.set(name.toLowerCase(), { name, value });
			return this;
		}

		getHeader(name: string) {
			return this.#headers.get(name.toLowerCase())?.value;
		}

		getHeaders(): Record<string, string | number | string[]> {
			const out: Record<string, string | number | string[]> = Object.create(null);
			for (const [k, v] of this.#headers) out[k] = v.value;
			return out;
		}

		removeHeader(name: string): void {
			this.#headers.delete(name.toLowerCase());
		}

		flushHeaders(): void {}

		setTimeout(ms: number, cb?: () => void): this {
			if (cb) this.once("timeout", cb);
			if (ms > 0) {
				const t = setTimeout(() => { if (!this.#sent) this.emit("timeout"); }, ms);
				this.once("response", () => clearTimeout(t));
				this.once("error", () => clearTimeout(t));
			}
			return this;
		}

		setNoDelay(): this { return this; }
		setSocketKeepAlive(): this { return this; }

		override _write(chunk: unknown, enc: BufferEncoding, cb: (err?: Error | null) => void): void {
			const buf = typeof chunk === "string" ? ShimBuffer.from(chunk, enc) : (chunk as Uint8Array);
			this.#bodyChunks.push(buf);
			cb(null);
		}

		override _final(cb: (err?: Error | null) => void): void {
			this.#send();
			cb(null);
		}

		#send(): void {
			if (this.#sent) return;
			this.#sent = true;
			const body = this.#bodyChunks.length ? ShimBuffer.concat(this.#bodyChunks) : ShimBuffer.alloc(0);
			if (body.length > 0 && !this.#headers.has("content-length")) {
				this.#headers.set("content-length", { name: "Content-Length", value: String(body.length) });
			}

			let connectHost = this.#host;
			let connectPort = this.#port;
			let reqPath = this.#path;
			let useDirectTls = false;

			if (this.#protocol === "https:") {
				const env = (globalThis as any).process?.env ?? {};
				const proxyUrl = env.REKERNEL_FETCH_PROXY;
				const forceProxy = env.REKERNEL_FORCE_HTTP_PROXY === "1";
				const wantDirectTls = !forceProxy && Boolean(tlsMod?.hasTlsEngine?.()) && (
					!proxyUrl || env.REKERNEL_DIRECT_TLS === "1" || Boolean(shouldUseDirectTls?.())
				);
				if (wantDirectTls) {
					useDirectTls = true;
				} else {
					if (proxyUrl) {
						const pu = new URL(proxyUrl);
						connectHost = pu.hostname;
						connectPort = pu.port ? Number(pu.port) : 8080;
						const hostPort = this.#port && this.#port !== 443 ? `${this.#host}:${this.#port}` : this.#host;
						const p = this.#path.startsWith("/") ? this.#path : `/${this.#path}`;
						reqPath = `/${hostPort}${p}`;
					} else if (typeof globalThis.fetch === "function") {
						const hostPort = this.#port && this.#port !== 443 ? `${this.#host}:${this.#port}` : this.#host;
						const p = this.#path.startsWith("/") ? this.#path : `/${this.#path}`;
						const hdrs: Record<string, string> = {};
						for (const [k, { name, value }] of this.#headers) {
							if (k === "host" || k === "connection" || k === "content-length") continue;
							hdrs[name] = Array.isArray(value) ? value.join(", ") : String(value);
						}
						globalThis.fetch(`https://${hostPort}${p}`, {
							method: this.#method,
							headers: hdrs,
							body: (this.#method === "GET" || this.#method === "HEAD" || body.length === 0) ? undefined : new Uint8Array(body),
						}).then(async (fres) => {
							const res = new IncomingMessage(null);
							res.statusCode = fres.status;
							res.statusMessage = fres.statusText;
							const rh: Record<string, string> = {};
							const rawH: string[] = [];
							fres.headers.forEach((v, k) => { rh[k.toLowerCase()] = v; rawH.push(k, v); });
							res.headers = rh;
							res.rawHeaders = rawH;
							this.emit("response", res);
							if (fres.body) {
								const reader = fres.body.getReader();
								for (;;) {
									const { done, value } = await reader.read();
									if (done) break;
									if (value && value.byteLength) res.push(ShimBuffer.from(value));
								}
							}
							res.complete = true;
							res.push(null);
						}).catch((e) => this.emit("error", e));
						return;
					}
				}
			}

			let head = `${this.#method} ${reqPath} HTTP/1.1\r\n`;
			for (const { name, value } of this.#headers.values()) {
				if (Array.isArray(value)) for (const v of value) head += `${name}: ${v}\r\n`;
				else head += `${name}: ${value}\r\n`;
			}
			head += "\r\n";

			const sock = useDirectTls
				? tlsMod!.connect({
					host: connectHost,
					port: connectPort,
					servername: this.#servername,
					ALPNProtocols: ["http/1.1"],
					rejectUnauthorized: this.#rejectUnauthorized,
				})
				: netMod.createConnection({ host: connectHost, port: connectPort });
			this.#socket = sock;
			this.socket = sock;
			this.connection = sock;
			queueMicrotask(() => {
				if (!this.destroyed) this.emit("socket", sock);
			});
			sock.on("error", (e: Error) => this.emit("error", e));
			sock.on(useDirectTls ? "secureConnect" : "connect", () => {
				sock.write(head);
				if (body.length > 0) sock.write(body);
			});

			let buf: ShimBuffer = ShimBuffer.alloc(0);
			let res: IncomingMessage | null = null;
			let remaining = -1;
			let chunked: ChunkedDecoder | null = null;

			const onData = (chunk: ShimBuffer) => {
				if (this.#upgraded) return;
				buf = buf.length ? ShimBuffer.concat([buf, chunk]) : chunk;
				if (!res) {
					const sep = buf.indexOf(CRLF2);
					if (sep === -1) return;
					const headStr = buf.subarray(0, sep).toString("latin1");
					buf = buf.subarray(sep + 4);
					const lines = headStr.split("\r\n");
					const statusLine = lines.shift() ?? "";
					const m = /^HTTP\/(\d+\.\d+)\s+(\d+)\s*(.*)$/.exec(statusLine);
					const { headers, rawHeaders } = parseHeaders(lines);
					res = new IncomingMessage(sock);
					res.httpVersion = m?.[1] ?? "1.1";
					res.statusCode = m ? Number(m[2]) : 200;
					res.statusMessage = m?.[3] ?? "";
					res.headers = headers;
					res.rawHeaders = rawHeaders;

					if (res.statusCode === 101 && this.listenerCount("upgrade") > 0) {
						this.#upgraded = true;
						sock.off("data", onData);
						const leftover = buf;
						buf = ShimBuffer.alloc(0);
						this.emit("upgrade", res, sock, leftover);
						return;
					}

					const te = String(headers["transfer-encoding"] ?? "").toLowerCase();
					if (te.includes("chunked")) chunked = new ChunkedDecoder();
					else if (headers["content-length"] !== undefined) remaining = Number(headers["content-length"]);
					else if (res.statusCode === 204 || res.statusCode === 304 || this.#method === "HEAD") remaining = 0;
					this.emit("response", res);
					if (remaining === 0 && !res.complete) {
						res.complete = true;
						res.push(null);
						sock.destroy();
						return;
					}
				}

				if (res && buf.length > 0) {
					if (chunked) {
						const dec = chunked.push(buf);
						buf = ShimBuffer.alloc(0);
						for (const c of dec.chunks) res.push(c);
						if (chunked.done) {
							res.complete = true;
							res.push(null);
							sock.destroy();
						}
					} else if (remaining >= 0) {
						const take = Math.min(remaining, buf.length);
						if (take > 0) {
							res.push(ShimBuffer.from(buf.subarray(0, take)));
							buf = buf.subarray(take);
							remaining -= take;
						}
						if (remaining === 0) {
							res.complete = true;
							res.push(null);
							sock.destroy();
						}
					} else {
						res.push(buf);
						buf = ShimBuffer.alloc(0);
					}
				}
			};
			sock.on("data", onData);
			sock.on("end", () => {
				if (res && !res.complete && !this.#upgraded) {
					res.complete = true;
					res.push(null);
				}
			});
		}

		abort(): void {
			this.aborted = true;
			this.#socket?.destroy();
		}

		override destroy(err?: Error): this {
			this.aborted = true;
			this.#socket?.destroy(err);
			return super.destroy(err);
		}
	}

	function normalizeRequestArgs(urlOrOpts: string | URL | Record<string, any>, optsOrCb?: Record<string, any> | ((res: IncomingMessage) => void), maybeCb?: (res: IncomingMessage) => void, defaultProtocol = "http:") {
		let opts: Record<string, any> = {};
		let cb: ((res: IncomingMessage) => void) | undefined;
		if (typeof urlOrOpts === "string" || urlOrOpts instanceof URL) {
			const u = typeof urlOrOpts === "string" ? new URL(urlOrOpts) : urlOrOpts;
			opts = {
				protocol: u.protocol || defaultProtocol,
				hostname: u.hostname,
				port: u.port ? Number(u.port) : (u.protocol === "https:" ? 443 : 80),
				path: `${u.pathname}${u.search}`,
			};
			if (typeof optsOrCb === "function") cb = optsOrCb as (res: IncomingMessage) => void;
			else if (optsOrCb) { opts = { ...opts, ...optsOrCb }; cb = maybeCb; }
		} else {
			opts = { protocol: defaultProtocol, ...urlOrOpts };
			if (!opts.port && opts.protocol === "https:") opts.port = 443;
			cb = typeof optsOrCb === "function" ? (optsOrCb as (res: IncomingMessage) => void) : maybeCb;
		}
		return { opts, cb };
	}

	function request(urlOrOpts: string | URL | Record<string, any>, optsOrCb?: Record<string, any> | ((res: IncomingMessage) => void), maybeCb?: (res: IncomingMessage) => void): ClientRequest {
		const { opts, cb } = normalizeRequestArgs(urlOrOpts, optsOrCb, maybeCb, "http:");
		return new ClientRequest(opts, cb);
	}

	function get(urlOrOpts: string | URL | Record<string, any>, optsOrCb?: Record<string, any> | ((res: IncomingMessage) => void), maybeCb?: (res: IncomingMessage) => void): ClientRequest {
		const req = request(urlOrOpts, optsOrCb, maybeCb);
		req.end();
		return req;
	}

	function httpsRequest(urlOrOpts: string | URL | Record<string, any>, optsOrCb?: Record<string, any> | ((res: IncomingMessage) => void), maybeCb?: (res: IncomingMessage) => void): ClientRequest {
		const { opts, cb } = normalizeRequestArgs(urlOrOpts, optsOrCb, maybeCb, "https:");
		return new ClientRequest(opts, cb);
	}

	function httpsGet(urlOrOpts: string | URL | Record<string, any>, optsOrCb?: Record<string, any> | ((res: IncomingMessage) => void), maybeCb?: (res: IncomingMessage) => void): ClientRequest {
		const req = httpsRequest(urlOrOpts, optsOrCb, maybeCb);
		req.end();
		return req;
	}

	class Agent extends EventEmitter {
		options: Record<string, any>;
		keepAlive: boolean;
		keepAliveMsecs: number;
		maxSockets: number;
		maxTotalSockets: number;
		maxFreeSockets: number;
		maxCachedSessions: number;
		sockets: Record<string, any[]> = Object.create(null);
		freeSockets: Record<string, any[]> = Object.create(null);
		requests: Record<string, any[]> = Object.create(null);

		constructor(options?: Record<string, any>) {
			super();
			this.options = { ...(options ?? {}) };
			this.keepAlive = Boolean(this.options.keepAlive);
			this.keepAliveMsecs = this.options.keepAliveMsecs ?? 1000;
			this.maxSockets = this.options.maxSockets ?? Infinity;
			this.maxTotalSockets = this.options.maxTotalSockets ?? Infinity;
			this.maxFreeSockets = this.options.maxFreeSockets ?? 256;
			this.maxCachedSessions = this.options.maxCachedSessions ?? 100;
			if (this.options.maxCachedSessions === undefined) {
				this.options.maxCachedSessions = this.maxCachedSessions;
			}
		}

		getName(opts: Record<string, any> = {}): string {
			return `${opts.host ?? opts.hostname ?? "localhost"}:${opts.port ?? ""}:${opts.localAddress ?? ""}`;
		}

		createConnection(opts: Record<string, any>, cb?: () => void) {
			return netMod.createConnection(opts, cb);
		}

		destroy(): void {}
	}
	const globalAgent = new Agent();

	function validateHeaderName(name: string): void {
		if (typeof name !== "string" || name.length === 0 || !/^[\^`\-\w!#$%&'*+.|~]+$/.test(name)) {
			throw new TypeError(`Header name must be a valid HTTP token ["${name}"]`);
		}
	}

	function validateHeaderValue(name: string, value: unknown): void {
		if (value === undefined) throw new TypeError(`Invalid value "undefined" for header "${name}"`);
		if (typeof value === "string" && /[\r\n]/.test(value)) {
			throw new TypeError(`Invalid character in header content ["${name}"]`);
		}
	}

	const httpsMod: Record<string, unknown> = {
		Agent,
		globalAgent: new Agent(),
		Server: HttpServer,
		createServer: (optsOrListener?: any, maybeListener?: any) => new HttpServer(optsOrListener, maybeListener),
		request: httpsRequest,
		get: httpsGet,
	};
	httpsMod.default = httpsMod;

	const mod = {
		METHODS,
		STATUS_CODES,
		Server: HttpServer,
		IncomingMessage,
		ServerResponse,
		ClientRequest,
		Agent,
		globalAgent,
		validateHeaderName,
		validateHeaderValue,
		createServer: (optsOrListener?: any, maybeListener?: any) => new HttpServer(optsOrListener, maybeListener),
		request,
		get,
		https: httpsMod,
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}
