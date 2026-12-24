// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js built-in modules: os, util, url, crypto, zlib, tty, timers,
// dns, querystring, assert, string_decoder, worker_threads, perf_hooks,
// diagnostics_channel, async_hooks, console.

import { ERRNO_MAP } from "../js-protocol.ts";
import { ShimBuffer, type BufferEncoding } from "./buffer.ts";
import { checkErr, makeErrnoError } from "./errors.ts";
import { EventEmitter } from "./events.ts";
import type { NodeProcess } from "./process.ts";
import { Transform } from "./stream.ts";
import type { EventLoop, SyscallClient } from "./syscall.ts";

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

// ---- node:os ----
export function createOsModule(sys: SyscallClient, proc: NodeProcess) {
	const u = sys.uname();
	const si = sys.sysinfo();
	const cpus = () => Array.from({ length: Math.max(1, si.nproc) }, () => ({
		model: "unkernel virtual CPU",
		speed: 2400,
		times: { user: 100, nice: 0, sys: 20, idle: 1000, irq: 0 },
	}));
	const mod = {
		EOL: "\n",
		arch: () => "arm64",
		platform: () => "linux",
		type: () => u.sysname || "Linux",
		release: () => u.release || "7.3.0",
		version: () => u.version || "#1 SMP",
		machine: () => u.machine || "aarch64",
		hostname: () => u.nodename || "unkernel",
		homedir: () => proc.env.HOME || "/root",
		tmpdir: () => proc.env.TMPDIR || "/tmp",
		totalmem: () => sys.sysinfo().totalram,
		freemem: () => sys.sysinfo().freeram,
		uptime: () => sys.sysinfo().uptime,
		loadavg: () => [0, 0, 0],
		cpus,
		availableParallelism: () => Math.max(1, si.nproc),
		endianness: () => "LE",
		networkInterfaces: () => ({
			lo: [{ address: "127.0.0.1", netmask: "255.0.0.0", family: "IPv4", mac: "00:00:00:00:00:00", internal: true, cidr: "127.0.0.1/8" }],
		}),
		userInfo: () => ({
			uid: proc.getuid(),
			gid: proc.getgid(),
			username: proc.env.USER || "root",
			homedir: proc.env.HOME || "/root",
			shell: proc.env.SHELL || "/bin/sh",
		}),
		constants: {
			signals: {
				SIGHUP: 1, SIGINT: 2, SIGQUIT: 3, SIGILL: 4, SIGTRAP: 5, SIGABRT: 6,
				SIGBUS: 7, SIGFPE: 8, SIGKILL: 9, SIGUSR1: 10, SIGSEGV: 11, SIGUSR2: 12,
				SIGPIPE: 13, SIGALRM: 14, SIGTERM: 15, SIGCHLD: 17, SIGCONT: 18, SIGSTOP: 19,
				SIGTSTP: 20, SIGWINCH: 28,
			},
			errno: {
				EPERM: 1, ENOENT: 2, ESRCH: 3, EINTR: 4, EIO: 5, EBADF: 9, EAGAIN: 11,
				ENOMEM: 12, EACCES: 13, EBUSY: 16, EEXIST: 17, ENOTDIR: 20, EISDIR: 21,
				EINVAL: 22, EMFILE: 24, ENOSPC: 28, EPIPE: 32, ERANGE: 34, ENOSYS: 38,
				ENOTEMPTY: 39, ELOOP: 40, EADDRINUSE: 98, ECONNRESET: 104, ETIMEDOUT: 110,
				ECONNREFUSED: 111,
			},
		},
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

// ---- node:util ----
export function createUtilModule(proc?: NodeProcess) {
	function inspect(v: unknown, _opts?: unknown): string {
		if (v === null) return "null";
		if (v === undefined) return "undefined";
		if (typeof v === "string") return `'${v}'`;
		if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") return String(v);
		if (typeof v === "symbol") return v.toString();
		if (typeof v === "function") return `[Function: ${v.name || "(anonymous)"}]`;
		if (v instanceof Error) return v.stack || `${v.name}: ${v.message}`;
		if (ShimBuffer.isBuffer(v)) {
			const hex = Array.from(v.subarray(0, 50), (b) => b.toString(16).padStart(2, "0")).join(" ");
			return `<Buffer ${hex}${v.length > 50 ? " ..." : ""}>`;
		}
		if (v instanceof Date) return v.toISOString();
		if (v instanceof RegExp) return v.toString();
		try {
			return JSON.stringify(v, (_k, val) => (typeof val === "bigint" ? `${val}n` : val), 2);
		} catch {
			return Object.prototype.toString.call(v);
		}
	}

	function format(...all: unknown[]): string {
		if (all.length === 0) return "";
		const [f, ...args] = all;
		if (typeof f !== "string") {
			return [f, ...args].map((a) => (typeof a === "string" ? a : inspect(a))).join(" ");
		}
		let i = 0;
		let out = f.replace(/%[sdifjoO%]/g, (m) => {
			if (m === "%%") return "%";
			if (i >= args.length) return m;
			const a = args[i++];
			switch (m) {
				case "%s": return String(a);
				case "%d": return String(Number(a));
				case "%i": return String(parseInt(String(a), 10));
				case "%f": return String(parseFloat(String(a)));
				case "%j": try { return JSON.stringify(a); } catch { return "[Circular]"; }
				default: return inspect(a);
			}
		});
		while (i < args.length) {
			const a = args[i++];
			out += " " + (typeof a === "string" ? a : inspect(a));
		}
		return out;
	}

	function promisify<T extends (...args: any[]) => any>(fn: T) {
		const custom = (fn as unknown as Record<symbol, unknown>)[promisify.custom];
		if (typeof custom === "function") return custom;
		return (...args: any[]) => new Promise((resolve, reject) => {
			fn(...args, (err: unknown, ...vals: unknown[]) => {
				if (err) reject(err);
				else resolve(vals.length <= 1 ? vals[0] : vals);
			});
		});
	}
	promisify.custom = Symbol.for("nodejs.util.promisify.custom");

	function callbackify(fn: (...args: any[]) => Promise<unknown>) {
		return (...args: any[]) => {
			const cb = args.pop() as (err: unknown, val?: unknown) => void;
			fn(...args).then((v) => cb(null, v), (e) => cb(e));
		};
	}

	function inherits(ctor: any, superCtor: any): void {
		ctor.super_ = superCtor;
		Object.setPrototypeOf(ctor.prototype, superCtor.prototype);
	}

	const isBooleanObject = (v: unknown) => typeof v === "object" && v !== null && Object.prototype.toString.call(v) === "[object Boolean]";
	const isNumberObject = (v: unknown) => typeof v === "object" && v !== null && Object.prototype.toString.call(v) === "[object Number]";
	const isStringObject = (v: unknown) => typeof v === "object" && v !== null && Object.prototype.toString.call(v) === "[object String]";
	const isSymbolObject = (v: unknown) => typeof v === "object" && v !== null && Object.prototype.toString.call(v) === "[object Symbol]";
	const isBigIntObject = (v: unknown) => typeof v === "object" && v !== null && Object.prototype.toString.call(v) === "[object BigInt]";

	const types = {
		isUint8Array: (v: unknown) => v instanceof Uint8Array,
		isUint8ClampedArray: (v: unknown) => v instanceof Uint8ClampedArray,
		isUint16Array: (v: unknown) => v instanceof Uint16Array,
		isUint32Array: (v: unknown) => v instanceof Uint32Array,
		isInt8Array: (v: unknown) => v instanceof Int8Array,
		isInt16Array: (v: unknown) => v instanceof Int16Array,
		isInt32Array: (v: unknown) => v instanceof Int32Array,
		isFloat32Array: (v: unknown) => v instanceof Float32Array,
		isFloat64Array: (v: unknown) => v instanceof Float64Array,
		isBigInt64Array: (v: unknown) => typeof BigInt64Array !== "undefined" && v instanceof BigInt64Array,
		isBigUint64Array: (v: unknown) => typeof BigUint64Array !== "undefined" && v instanceof BigUint64Array,
		isDataView: (v: unknown) => v instanceof DataView,
		isArrayBuffer: (v: unknown) => v instanceof ArrayBuffer,
		isSharedArrayBuffer: (v: unknown) => typeof SharedArrayBuffer !== "undefined" && v instanceof SharedArrayBuffer,
		isAnyArrayBuffer: (v: unknown) => v instanceof ArrayBuffer || (typeof SharedArrayBuffer !== "undefined" && v instanceof SharedArrayBuffer),
		isArrayBufferView: (v: unknown) => ArrayBuffer.isView(v),
		isDate: (v: unknown) => v instanceof Date,
		isRegExp: (v: unknown) => v instanceof RegExp,
		isPromise: (v: unknown) => v instanceof Promise,
		isNativeError: (v: unknown) => v instanceof Error,
		isMap: (v: unknown) => v instanceof Map,
		isSet: (v: unknown) => v instanceof Set,
		isWeakMap: (v: unknown) => v instanceof WeakMap,
		isWeakSet: (v: unknown) => v instanceof WeakSet,
		isTypedArray: (v: unknown) => ArrayBuffer.isView(v) && !(v instanceof DataView),
		isBooleanObject,
		isNumberObject,
		isStringObject,
		isSymbolObject,
		isBigIntObject,
		isBoxedPrimitive: (v: unknown) => isBooleanObject(v) || isNumberObject(v) || isStringObject(v) || isSymbolObject(v) || isBigIntObject(v),
		isProxy: (_v: unknown) => false,
		isExternal: (_v: unknown) => false,
		isAsyncFunction: (v: unknown) => Object.prototype.toString.call(v) === "[object AsyncFunction]",
		isGeneratorFunction: (v: unknown) => Object.prototype.toString.call(v) === "[object GeneratorFunction]",
		isGeneratorObject: (v: unknown) => Object.prototype.toString.call(v) === "[object Generator]",
		isArgumentsObject: (v: unknown) => Object.prototype.toString.call(v) === "[object Arguments]",
		isMapIterator: (v: unknown) => Object.prototype.toString.call(v) === "[object Map Iterator]",
		isSetIterator: (v: unknown) => Object.prototype.toString.call(v) === "[object Set Iterator]",
		isModuleNamespaceObject: (v: unknown) => Object.prototype.toString.call(v) === "[object Module]",
	};

	function isDeepStrictEqual(a: unknown, b: unknown, seen = new WeakMap<object, object>()): boolean {
		if (Object.is(a, b)) return true;
		if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false;
		if (Object.getPrototypeOf(a) !== Object.getPrototypeOf(b)) return false;
		if (a instanceof Date && b instanceof Date) return Object.is(a.getTime(), b.getTime());
		if (a instanceof RegExp && b instanceof RegExp) return a.source === b.source && a.flags === b.flags;
		if (ArrayBuffer.isView(a) && ArrayBuffer.isView(b)) {
			if (a.byteLength !== b.byteLength) return false;
			const ua = new Uint8Array(a.buffer, a.byteOffset, a.byteLength);
			const ub = new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
			for (let i = 0; i < ua.length; i++) if (ua[i] !== ub[i]) return false;
			return true;
		}
		if (seen.get(a) === b) return true;
		seen.set(a, b);
		if (Array.isArray(a) && Array.isArray(b)) {
			if (a.length !== b.length) return false;
			for (let i = 0; i < a.length; i++) if (!isDeepStrictEqual(a[i], b[i], seen)) return false;
			return true;
		}
		if (a instanceof Map && b instanceof Map) {
			if (a.size !== b.size) return false;
			for (const [k, v] of a) if (!b.has(k) || !isDeepStrictEqual(v, b.get(k), seen)) return false;
			return true;
		}
		if (a instanceof Set && b instanceof Set) {
			if (a.size !== b.size) return false;
			for (const v of a) if (!b.has(v)) return false;
			return true;
		}
		const ka = Reflect.ownKeys(a);
		const kb = Reflect.ownKeys(b);
		if (ka.length !== kb.length) return false;
		for (const k of ka) {
			if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
			if (!isDeepStrictEqual((a as any)[k], (b as any)[k], seen)) return false;
		}
		return true;
	}

	function parseArgs(config: {
		args?: string[];
		options?: Record<string, { type: "boolean" | "string"; short?: string; multiple?: boolean; default?: boolean | string | string[] | boolean[] }>;
		strict?: boolean;
		allowPositionals?: boolean;
		allowNegative?: boolean;
		tokens?: boolean;
	} = {}) {
		const args = config.args ?? (proc ? proc.argv.slice(2) : []);
		const options = config.options ?? {};
		const strict = config.strict ?? true;
		const allowPositionals = config.allowPositionals ?? !strict;
		const allowNegative = config.allowNegative ?? false;
		const shortMap = new Map<string, string>();
		for (const [longName, spec] of Object.entries(options)) {
			if (spec.short) shortMap.set(spec.short, longName);
		}
		const values: Record<string, unknown> = Object.create(null);
		for (const [longName, spec] of Object.entries(options)) {
			if (spec.default !== undefined) values[longName] = spec.default;
		}
		const positionals: string[] = [];
		const tokens: Array<Record<string, unknown>> = [];
		let afterDashDash = false;
		const setVal = (name: string, val: unknown, multiple: boolean) => {
			if (multiple) {
				if (!Array.isArray(values[name])) values[name] = [];
				(values[name] as unknown[]).push(val);
			} else {
				values[name] = val;
			}
		};
		for (let i = 0; i < args.length; i++) {
			const raw = args[i]!;
			if (afterDashDash) {
				positionals.push(raw);
				tokens.push({ kind: "positional", index: i, value: raw });
				continue;
			}
			if (raw === "--") {
				afterDashDash = true;
				tokens.push({ kind: "option-terminator", index: i });
				continue;
			}
			if (raw.startsWith("--")) {
				const eq = raw.indexOf("=");
				const rawName = eq >= 0 ? raw.slice(2, eq) : raw.slice(2);
				const inlineVal = eq >= 0 ? raw.slice(eq + 1) : undefined;
				let name = rawName;
				let negated = false;
				if (!(name in options) && allowNegative && name.startsWith("no-") && name.slice(3) in options && options[name.slice(3)]?.type === "boolean") {
					name = name.slice(3);
					negated = true;
				}
				const spec = options[name];
				if (!spec) {
					if (strict) throw new TypeError(`Unknown option '--${rawName}'`);
					setVal(name, inlineVal ?? true, false);
					tokens.push({ kind: "option", name, rawName: `--${rawName}`, index: i, value: inlineVal, inlineValue: eq >= 0 });
					continue;
				}
				if (spec.type === "boolean") {
					const val = !negated;
					setVal(name, val, Boolean(spec.multiple));
					tokens.push({ kind: "option", name, rawName: `--${rawName}`, index: i, value: undefined, inlineValue: undefined });
				} else {
					const val = inlineVal !== undefined ? inlineVal : args[++i];
					if (val === undefined && strict) throw new TypeError(`Option '--${name}' argument missing`);
					setVal(name, val ?? "", Boolean(spec.multiple));
					tokens.push({ kind: "option", name, rawName: `--${rawName}`, index: i, value: val, inlineValue: eq >= 0 });
				}
				continue;
			}
			if (raw.startsWith("-") && raw.length > 1) {
				const chars = raw.slice(1);
				for (let j = 0; j < chars.length; j++) {
					const ch = chars[j]!;
					const name = shortMap.get(ch);
					const spec = name ? options[name] : undefined;
					if (!spec || !name) {
						if (strict) throw new TypeError(`Unknown option '-${ch}'`);
						setVal(ch, true, false);
						continue;
					}
					if (spec.type === "boolean") {
						setVal(name, true, Boolean(spec.multiple));
						tokens.push({ kind: "option", name, rawName: `-${ch}`, index: i, value: undefined, inlineValue: undefined });
					} else {
						const rest = chars.slice(j + 1);
						const val = rest.length > 0 ? rest : args[++i];
						if (val === undefined && strict) throw new TypeError(`Option '-${ch}' argument missing`);
						setVal(name, val ?? "", Boolean(spec.multiple));
						tokens.push({ kind: "option", name, rawName: `-${ch}`, index: i, value: val, inlineValue: rest.length > 0 });
						break;
					}
				}
				continue;
			}
			if (!allowPositionals) throw new TypeError(`Unexpected argument '${raw}'`);
			positionals.push(raw);
			tokens.push({ kind: "positional", index: i, value: raw });
		}
		return config.tokens ? { values, positionals, tokens } : { values, positionals };
	}

	const STYLE_CODES: Record<string, [number, number]> = {
		reset: [0, 0], bold: [1, 22], dim: [2, 22], italic: [3, 23], underline: [4, 24],
		black: [30, 39], red: [31, 39], green: [32, 39], yellow: [33, 39], blue: [34, 39],
		magenta: [35, 39], cyan: [36, 39], white: [37, 39], gray: [90, 39], grey: [90, 39],
	};
	function styleText(formatSpec: string | string[], text: string): string {
		const fmts = Array.isArray(formatSpec) ? formatSpec : [formatSpec];
		let out = text;
		for (let i = fmts.length - 1; i >= 0; i--) {
			const pair = STYLE_CODES[fmts[i]!];
			if (pair) out = `\x1b[${pair[0]}m${out}\x1b[${pair[1]}m`;
		}
		return out;
	}

	const mod = {
		format,
		inspect,
		promisify,
		callbackify,
		inherits,
		isDeepStrictEqual,
		parseArgs,
		styleText,
		deprecate: <T extends (...args: any[]) => any>(fn: T, _msg: string) => fn,
		debuglog: () => () => {},
		types,
		TextEncoder,
		TextDecoder,
		stripVTControlCharacters: (s: string) => s.replace(/\x1b\[[0-9;]*[a-zA-Z]/g, ""),
		getSystemErrorName: (errno: number) => ERRNO_MAP[Math.abs(errno)]?.[0] ?? `Unknown system error ${errno}`,
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

// ---- node:url ----
export function createUrlModule() {
	function fileURLToPath(url: string | URL): string {
		const u = typeof url === "string" ? new URL(url) : url;
		if (u.protocol !== "file:") throw new TypeError("The URL must be of scheme file");
		return decodeURIComponent(u.pathname);
	}
	function pathToFileURL(p: string): URL {
		const encoded = p.split("/").map((seg) => encodeURIComponent(seg)).join("/");
		return new URL(`file://${encoded.startsWith("/") ? "" : "/"}${encoded}`);
	}
	function parse(urlStr: string, parseQueryString = false) {
		const parseQuery = (qs: string): Record<string, string | string[]> => {
			const obj: Record<string, string | string[]> = Object.create(null);
			if (!qs) return obj;
			for (const [k, v] of new URLSearchParams(qs)) {
				const prev = obj[k];
				if (prev === undefined) obj[k] = v;
				else if (Array.isArray(prev)) prev.push(v);
				else obj[k] = [prev, v];
			}
			return obj;
		};
		try {
			const u = new URL(urlStr, "http://localhost");
			const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(urlStr);
			const rawQuery = u.search ? u.search.slice(1) : "";
			return {
				protocol: hasScheme ? u.protocol : null,
				slashes: hasScheme,
				host: hasScheme ? u.host : null,
				hostname: hasScheme ? u.hostname : null,
				port: hasScheme && u.port ? u.port : null,
				pathname: u.pathname,
				search: u.search || null,
				query: parseQueryString ? parseQuery(rawQuery) : (rawQuery || null),
				hash: u.hash || null,
				path: `${u.pathname}${u.search}`,
				href: hasScheme ? u.href : urlStr,
			};
		} catch {
			return { pathname: urlStr, path: urlStr, href: urlStr, query: parseQueryString ? Object.create(null) : null };
		}
	}
	const mod = {
		URL,
		URLSearchParams,
		fileURLToPath,
		pathToFileURL,
		parse,
		format: (u: URL | string) => (typeof u === "string" ? u : u.toString()),
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

// ---- node:crypto ----
const HASH_ALGS: Record<string, number> = {
	sha1: 0, "sha-1": 0,
	sha256: 1, "sha-256": 1,
	sha384: 2, "sha-384": 2,
	sha512: 3, "sha-512": 3,
};

// Pure-JS RFC 1321 MD5 (used by Vite, Rollup, Next.js, PostCSS, Webpack for content hashes).
const MD5_S = [
	7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
	5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
	4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
	6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0);

function md5Bytes(input: Uint8Array): Uint8Array {
	const bitLen = input.length * 8;
	const paddedLen = (((input.length + 8) >> 6) + 1) << 6;
	const msg = new Uint8Array(paddedLen);
	msg.set(input);
	msg[input.length] = 0x80;
	const dv = new DataView(msg.buffer);
	dv.setUint32(paddedLen - 8, bitLen >>> 0, true);
	dv.setUint32(paddedLen - 4, Math.floor(bitLen / 0x100000000) >>> 0, true);
	let a0 = 0x67452301 >>> 0;
	let b0 = 0xefcdab89 >>> 0;
	let c0 = 0x98badcfe >>> 0;
	let d0 = 0x10325476 >>> 0;
	const M = new Uint32Array(16);
	for (let off = 0; off < paddedLen; off += 64) {
		for (let j = 0; j < 16; j++) M[j] = dv.getUint32(off + j * 4, true);
		let A = a0, B = b0, C = c0, D = d0;
		for (let i = 0; i < 64; i++) {
			let F: number, g: number;
			if (i < 16) { F = (B & C) | (~B & D); g = i; }
			else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) & 15; }
			else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) & 15; }
			else { F = C ^ (B | ~D); g = (7 * i) & 15; }
			const tmp = (F + A + MD5_K[i]! + M[g]!) >>> 0;
			const s = MD5_S[i]!;
			A = D;
			D = C;
			C = B;
			B = (B + ((tmp << s) | (tmp >>> (32 - s)))) >>> 0;
		}
		a0 = (a0 + A) >>> 0;
		b0 = (b0 + B) >>> 0;
		c0 = (c0 + C) >>> 0;
		d0 = (d0 + D) >>> 0;
	}
	const out = new Uint8Array(16);
	const odv = new DataView(out.buffer);
	odv.setUint32(0, a0, true);
	odv.setUint32(4, b0, true);
	odv.setUint32(8, c0, true);
	odv.setUint32(12, d0, true);
	return out;
}

export function createCryptoModule(sys: SyscallClient) {
	function randomBytes(size: number, cb?: (err: Error | null, buf: ShimBuffer) => void): ShimBuffer | void {
		const buf = ShimBuffer.alloc(size);
		for (let off = 0; off < size; off += 65536) {
			crypto.getRandomValues(buf.subarray(off, Math.min(size, off + 65536)));
		}
		if (cb) { queueMicrotask(() => cb(null, buf)); return; }
		return buf;
	}

	function randomUUID(): string {
		if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
		const b = randomBytes(16) as ShimBuffer;
		b[6] = (b[6]! & 0x0f) | 0x40;
		b[8] = (b[8]! & 0x3f) | 0x80;
		const h = b.toString("hex");
		return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
	}

	function createHash(algorithm: string) {
		const norm = algorithm.toLowerCase();
		const isMd5 = norm === "md5";
		const algId = HASH_ALGS[norm];
		if (!isMd5 && algId === undefined) throw new Error(`Digest method not supported: ${algorithm}`);
		const chunks: Uint8Array[] = [];
		const h = {
			update(data: string | Uint8Array, enc?: BufferEncoding) {
				chunks.push(typeof data === "string" ? ShimBuffer.from(data, enc ?? "utf8") : data);
				return h;
			},
			copy() {
				const c = createHash(algorithm);
				for (const ch of chunks) c.update(ch);
				return c;
			},
			digest(encoding?: BufferEncoding): ShimBuffer | string {
				const all = ShimBuffer.concat(chunks);
				let out: ShimBuffer;
				if (isMd5) {
					out = ShimBuffer.from(md5Bytes(all));
				} else {
					const r = sys.hostCryptoDigest(algId!, all);
					checkErr(r.err, "crypto.digest");
					out = ShimBuffer.from(r.data);
				}
				return encoding ? out.toString(encoding) : out;
			},
		};
		return h;
	}

	function hashOneShot(algorithm: string, data: string | ArrayBufferView, outputEncoding: BufferEncoding | "buffer" = "hex"): ShimBuffer | string {
		const h = createHash(algorithm);
		if (typeof data === "string") {
			h.update(data, "utf8");
		} else {
			h.update(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
		}
		if (outputEncoding === "buffer") return h.digest();
		return h.digest(outputEncoding);
	}

	function createHmac(algorithm: string, key: string | Uint8Array) {
		const algId = HASH_ALGS[algorithm.toLowerCase()];
		if (algId === undefined) throw new Error(`HMAC digest method not supported: ${algorithm}`);
		const keyBytes = typeof key === "string" ? ShimBuffer.from(key, "utf8") : key;
		const chunks: Uint8Array[] = [];
		const h = {
			update(data: string | Uint8Array, enc?: BufferEncoding) {
				chunks.push(typeof data === "string" ? ShimBuffer.from(data, enc ?? "utf8") : data);
				return h;
			},
			digest(encoding?: BufferEncoding): ShimBuffer | string {
				const all = ShimBuffer.concat(chunks);
				const r = sys.hostCryptoHmac(algId, keyBytes, all);
				checkErr(r.err, "crypto.hmac");
				const out = ShimBuffer.from(r.data);
				return encoding ? out.toString(encoding) : out;
			},
		};
		return h;
	}

	function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
		if (a.byteLength !== b.byteLength) throw new RangeError("Input buffers must have the same byte length");
		let diff = 0;
		for (let i = 0; i < a.byteLength; i++) diff |= a[i]! ^ b[i]!;
		return diff === 0;
	}

	const mod = {
		randomBytes,
		randomFillSync: (buf: Uint8Array, off = 0, len = buf.length - off) => {
			for (let i = 0; i < len; i += 65536) {
				const slice = buf.subarray(off + i, off + Math.min(len, i + 65536));
				crypto.getRandomValues(slice as Uint8Array<ArrayBuffer>);
			}
			return buf;
		},
		randomUUID,
		randomInt: (min: number, max?: number) => {
			const lo = max === undefined ? 0 : min;
			const hi = max === undefined ? min : max;
			const arr = new Uint32Array(1);
			crypto.getRandomValues(arr);
			return lo + (arr[0]! % (hi - lo));
		},
		createHash,
		createHmac,
		hash: hashOneShot,
		timingSafeEqual,
		getRandomValues: (arr: ArrayBufferView) => crypto.getRandomValues(arr as Uint8Array<ArrayBuffer>),
		verify: (_alg: string | null, _data: Uint8Array, _key: unknown, _sig: Uint8Array) => false,
		sign: (_alg: string | null, _data: Uint8Array, _key: unknown) => ShimBuffer.alloc(0),
		createCipheriv: () => { throw new Error("crypto.createCipheriv is not supported in host-JS shim"); },
		createDecipheriv: () => { throw new Error("crypto.createDecipheriv is not supported in host-JS shim"); },
		hkdfSync: () => { throw new Error("crypto.hkdfSync is not supported in host-JS shim"); },
		createECDH: () => { throw new Error("crypto.createECDH is not supported in host-JS shim"); },
		createPublicKey: (key: unknown) => ({ type: "public", raw: key }),
		createPrivateKey: (key: unknown) => ({ type: "private", raw: key }),
		diffieHellman: () => { throw new Error("crypto.diffieHellman is not supported in host-JS shim"); },
		webcrypto: crypto,
		subtle: crypto.subtle,
		getHashes: () => ["md5", "sha1", "sha256", "sha384", "sha512"],
		getCiphers: () => [] as string[],
		X509Certificate: class X509Certificate {
			raw: Uint8Array;
			constructor(buf: Uint8Array | string) {
				this.raw = typeof buf === "string" ? utf8Enc.encode(buf) : buf;
			}
		},
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

// ---- node:zlib ----
export function createZlibModule(sys: SyscallClient) {
	// ZLIB_MODES in wasi-program.ts: 0 gzip, 1 gunzip, 2 deflate, 3 inflate, 4 deflateRaw, 5 inflateRaw
	const runSync = (mode: number, input: string | Uint8Array): ShimBuffer => {
		const bytes = typeof input === "string" ? ShimBuffer.from(input, "utf8") : input;
		const r = sys.hostZlib(mode, bytes);
		checkErr(r.err, "zlib");
		return ShimBuffer.from(r.data);
	};
	const runAsync = (mode: number) => (input: string | Uint8Array, optsOrCb: unknown, maybeCb?: (err: Error | null, res?: ShimBuffer) => void) => {
		const cb = typeof optsOrCb === "function" ? (optsOrCb as (err: Error | null, res?: ShimBuffer) => void) : maybeCb!;
		queueMicrotask(() => {
			try { cb(null, runSync(mode, input)); } catch (e) { cb(e as Error); }
		});
	};
	const makeStream = (mode: number) => {
		const chunks: Uint8Array[] = [];
		return new Transform({
			transform(chunk, _enc, cb) { chunks.push(chunk as Uint8Array); cb(); },
			flush(cb) {
				try { cb(null, runSync(mode, ShimBuffer.concat(chunks))); } catch (e) { cb(e as Error); }
			},
		});
	};
	const makeUnsupportedStream = (codec: string) =>
		new Transform({
			transform(_chunk, _enc, cb) {
				cb(new Error(`zlib: ${codec} is not supported in host-JS shim`));
			},
		});
	const makeUnzipStream = () => {
		const chunks: Uint8Array[] = [];
		return new Transform({
			transform(chunk, _enc, cb) { chunks.push(chunk as Uint8Array); cb(); },
			flush(cb) {
				try {
					const buf = ShimBuffer.concat(chunks);
					const mode = buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b ? 1 : 3;
					cb(null, runSync(mode, buf));
				} catch (e) { cb(e as Error); }
			},
		});
	};
	const mod = {
		gzipSync: (b: string | Uint8Array) => runSync(0, b),
		gunzipSync: (b: string | Uint8Array) => runSync(1, b),
		deflateSync: (b: string | Uint8Array) => runSync(2, b),
		inflateSync: (b: string | Uint8Array) => runSync(3, b),
		deflateRawSync: (b: string | Uint8Array) => runSync(4, b),
		inflateRawSync: (b: string | Uint8Array) => runSync(5, b),
		unzipSync: (b: string | Uint8Array) => {
			const buf = typeof b === "string" ? ShimBuffer.from(b, "utf8") : b;
			return runSync(buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b ? 1 : 3, buf);
		},
		brotliCompressSync: () => { throw new Error("zlib: brotliCompressSync is not supported in host-JS shim"); },
		brotliDecompressSync: () => { throw new Error("zlib: brotliDecompressSync is not supported in host-JS shim"); },
		zstdCompressSync: () => { throw new Error("zlib: zstdCompressSync is not supported in host-JS shim"); },
		zstdDecompressSync: () => { throw new Error("zlib: zstdDecompressSync is not supported in host-JS shim"); },
		gzip: runAsync(0),
		gunzip: runAsync(1),
		deflate: runAsync(2),
		inflate: runAsync(3),
		deflateRaw: runAsync(4),
		inflateRaw: runAsync(5),
		unzip: (input: string | Uint8Array, optsOrCb: unknown, maybeCb?: (err: Error | null, res?: ShimBuffer) => void) => {
			const cb = typeof optsOrCb === "function" ? (optsOrCb as (err: Error | null, res?: ShimBuffer) => void) : maybeCb!;
			queueMicrotask(() => {
				try {
					const buf = typeof input === "string" ? ShimBuffer.from(input, "utf8") : input;
					cb(null, runSync(buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b ? 1 : 3, buf));
				} catch (e) { cb(e as Error); }
			});
		},
		brotliCompress: (_input: unknown, optsOrCb: unknown, maybeCb?: (err: Error | null) => void) => {
			const cb = typeof optsOrCb === "function" ? (optsOrCb as (err: Error | null) => void) : maybeCb;
			queueMicrotask(() => cb?.(new Error("zlib: brotliCompress is not supported in host-JS shim")));
		},
		brotliDecompress: (_input: unknown, optsOrCb: unknown, maybeCb?: (err: Error | null) => void) => {
			const cb = typeof optsOrCb === "function" ? (optsOrCb as (err: Error | null) => void) : maybeCb;
			queueMicrotask(() => cb?.(new Error("zlib: brotliDecompress is not supported in host-JS shim")));
		},
		zstdCompress: (_input: unknown, optsOrCb: unknown, maybeCb?: (err: Error | null) => void) => {
			const cb = typeof optsOrCb === "function" ? (optsOrCb as (err: Error | null) => void) : maybeCb;
			queueMicrotask(() => cb?.(new Error("zlib: zstdCompress is not supported in host-JS shim")));
		},
		zstdDecompress: (_input: unknown, optsOrCb: unknown, maybeCb?: (err: Error | null) => void) => {
			const cb = typeof optsOrCb === "function" ? (optsOrCb as (err: Error | null) => void) : maybeCb;
			queueMicrotask(() => cb?.(new Error("zlib: zstdDecompress is not supported in host-JS shim")));
		},
		createGzip: (_opts?: unknown) => makeStream(0),
		createGunzip: (_opts?: unknown) => makeStream(1),
		createDeflate: (_opts?: unknown) => makeStream(2),
		createInflate: (_opts?: unknown) => makeStream(3),
		createDeflateRaw: (_opts?: unknown) => makeStream(4),
		createInflateRaw: (_opts?: unknown) => makeStream(5),
		createUnzip: (_opts?: unknown) => makeUnzipStream(),
		createBrotliCompress: (_opts?: unknown) => makeUnsupportedStream("brotliCompress"),
		createBrotliDecompress: (_opts?: unknown) => makeUnsupportedStream("brotliDecompress"),
		createZstdCompress: (_opts?: unknown) => makeUnsupportedStream("zstdCompress"),
		createZstdDecompress: (_opts?: unknown) => makeUnsupportedStream("zstdDecompress"),
		constants: {
			Z_NO_FLUSH: 0,
			Z_PARTIAL_FLUSH: 1,
			Z_SYNC_FLUSH: 2,
			Z_FULL_FLUSH: 3,
			Z_FINISH: 4,
			Z_BLOCK: 5,
			Z_OK: 0,
			Z_STREAM_END: 1,
			Z_NEED_DICT: 2,
			Z_ERRNO: -1,
			Z_STREAM_ERROR: -2,
			Z_DATA_ERROR: -3,
			Z_MEM_ERROR: -4,
			Z_BUF_ERROR: -5,
			Z_VERSION_ERROR: -6,
			Z_NO_COMPRESSION: 0,
			Z_BEST_SPEED: 1,
			Z_BEST_COMPRESSION: 9,
			Z_DEFAULT_COMPRESSION: -1,
			Z_FILTERED: 1,
			Z_HUFFMAN_ONLY: 2,
			Z_RLE: 3,
			Z_FIXED: 4,
			Z_DEFAULT_STRATEGY: 0,
			Z_DEFAULT_WINDOWBITS: 15,
			Z_DEFAULT_MEMLEVEL: 8,
			Z_DEFAULT_CHUNK: 16384,
			BROTLI_OPERATION_PROCESS: 0,
			BROTLI_OPERATION_FLUSH: 1,
			BROTLI_OPERATION_FINISH: 2,
			BROTLI_OPERATION_EMIT_METADATA: 3,
			BROTLI_PARAM_MODE: 0,
			BROTLI_PARAM_QUALITY: 1,
			BROTLI_PARAM_LGWIN: 2,
			BROTLI_PARAM_LGBLOCK: 3,
			BROTLI_PARAM_SIZE_HINT: 5,
			BROTLI_DECODER_PARAM_DISABLE_RING_BUFFER_REALLOCATION: 0,
			BROTLI_DECODER_PARAM_LARGE_WINDOW: 1,
			ZSTD_e_continue: 0,
			ZSTD_e_flush: 1,
			ZSTD_e_end: 2,
			ZSTD_c_compressionLevel: 100,
			ZSTD_c_windowLog: 101,
			ZSTD_d_windowLogMax: 100,
		},
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

// ---- node:tty ----
export function createTtyModule(sys: SyscallClient) {
	const mod = {
		isatty: (fd: number) => sys.isatty(fd),
		openpty: (rows = 24, cols = 80) => {
			const r = sys.openpty(rows, cols);
			checkErr(r.err, "openpty");
			return { masterFd: r.masterFd, slaveFd: r.slaveFd, slavePath: r.slavePath };
		},
		ReadStream: class TtyReadStream {},
		WriteStream: class TtyWriteStream {},
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

// ---- Ref-counted Node timers (keeps event loop alive like real Node!) ----
export function createTimers(loop: EventLoop): { timers: Record<string, any>; timersPromises: Record<string, any> } {
	const rawSetTimeout = globalThis.setTimeout.bind(globalThis);
	const rawClearTimeout = globalThis.clearTimeout.bind(globalThis);
	const rawSetInterval = globalThis.setInterval.bind(globalThis);
	const rawClearInterval = globalThis.clearInterval.bind(globalThis);
	(globalThis as { __kwRawSetTimeout?: typeof setTimeout }).__kwRawSetTimeout = rawSetTimeout;

	class Timeout {
		#id: ReturnType<typeof setTimeout>;
		#isInterval: boolean;
		#refd = true;
		#cleared = false;

		constructor(id: ReturnType<typeof setTimeout>, isInterval: boolean) {
			this.#id = id;
			this.#isInterval = isInterval;
			loop.ref(this);
		}
		ref(): this {
			if (!this.#cleared && !this.#refd) { this.#refd = true; loop.ref(this); }
			return this;
		}
		unref(): this {
			if (this.#refd) { this.#refd = false; loop.unref(this); }
			return this;
		}
		hasRef(): boolean { return this.#refd && !this.#cleared; }
		refresh(): this { return this; }
		_clear(): void {
			if (this.#cleared) return;
			this.#cleared = true;
			if (this.#refd) { this.#refd = false; loop.unref(this); }
			if (this.#isInterval) rawClearInterval(this.#id);
			else rawClearTimeout(this.#id);
		}
		[Symbol.toPrimitive]() { return Number(this.#id); }
	}

	function setTimeoutNode(fn: (...args: any[]) => void, delay = 0, ...args: any[]): Timeout {
		let handle!: Timeout;
		const id = rawSetTimeout(() => {
			handle._clear();
			fn(...args);
		}, delay);
		handle = new Timeout(id, false);
		return handle;
	}

	function clearTimeoutNode(t?: Timeout | number): void {
		if (t instanceof Timeout) t._clear();
		else if (typeof t === "number") rawClearTimeout(t);
	}

	function setIntervalNode(fn: (...args: any[]) => void, delay = 0, ...args: any[]): Timeout {
		const id = rawSetInterval(() => fn(...args), delay);
		return new Timeout(id, true);
	}

	function clearIntervalNode(t?: Timeout | number): void {
		if (t instanceof Timeout) t._clear();
		else if (typeof t === "number") rawClearInterval(t);
	}

	function setImmediateNode(fn: (...args: any[]) => void, ...args: any[]): Timeout {
		return setTimeoutNode(fn, 0, ...args);
	}

	function clearImmediateNode(t?: Timeout | number): void {
		clearTimeoutNode(t);
	}

	const promises = {
		setTimeout: <T = void>(ms = 0, value?: T) => new Promise<T>((r) => { setTimeoutNode(() => r(value as T), ms); }),
		setImmediate: <T = void>(value?: T) => new Promise<T>((r) => { setImmediateNode(() => r(value as T)); }),
	};

	const mod = {
		setTimeout: setTimeoutNode,
		clearTimeout: clearTimeoutNode,
		setInterval: setIntervalNode,
		clearInterval: clearIntervalNode,
		setImmediate: setImmediateNode,
		clearImmediate: clearImmediateNode,
		promises,
		default: undefined as unknown,
	};
	mod.default = mod;
	return { timers: mod, timersPromises: { ...promises, default: promises } };
}

// ---- node:dns ----
export function createDnsModule(sys: SyscallClient, loop: EventLoop) {
	function lookupSync(hostname: string, opts?: number | { family?: number; all?: boolean }) {
		const family = typeof opts === "number" ? opts : (opts?.family ?? 0);
		const all = typeof opts === "object" && !!opts?.all;
		const r = sys.dnsLookup(hostname, family);
		if (r.err || r.results.length === 0) throw makeErrnoError(r.err || 2, "getaddrinfo", hostname);
		return all ? r.results : r.results[0]!;
	}

	function lookup(hostname: string, optsOrCb: unknown, maybeCb?: (...args: any[]) => void): void {
		const opts = typeof optsOrCb === "function" ? undefined : (optsOrCb as number | { family?: number; all?: boolean });
		const cb = (typeof optsOrCb === "function" ? optsOrCb : maybeCb!) as (...args: any[]) => void;
		loop.beginAsync();
		queueMicrotask(() => {
			try {
				const res = lookupSync(hostname, opts);
				if (Array.isArray(res)) cb(null, res);
				else cb(null, res.address, res.family);
			} catch (e) {
				cb(e);
			} finally {
				loop.endAsync();
			}
		});
	}

	const promises = {
		lookup: (hostname: string, opts?: number | { family?: number; all?: boolean }) =>
			new Promise((res, rej) => {
				try { res(lookupSync(hostname, opts)); } catch (e) { rej(e); }
			}),
	};

	const mod = { lookup, promises, default: undefined as unknown };
	mod.default = mod;
	return { dns: mod, dnsPromises: { ...promises, default: promises } };
}

// ---- node:querystring ----
export function createQuerystringModule() {
	function parse(str: string, sep = "&", eq = "="): Record<string, string | string[]> {
		const out: Record<string, string | string[]> = {};
		if (!str) return out;
		for (const part of str.split(sep)) {
			if (!part) continue;
			const idx = part.indexOf(eq);
			const k = decodeURIComponent((idx >= 0 ? part.slice(0, idx) : part).replace(/\+/g, " "));
			const v = decodeURIComponent((idx >= 0 ? part.slice(idx + 1) : "").replace(/\+/g, " "));
			const prev = out[k];
			if (prev === undefined) out[k] = v;
			else out[k] = Array.isArray(prev) ? [...prev, v] : [prev, v];
		}
		return out;
	}
	function stringify(obj: Record<string, unknown>, sep = "&", eq = "="): string {
		const parts: string[] = [];
		for (const [k, v] of Object.entries(obj)) {
			const ek = encodeURIComponent(k);
			if (Array.isArray(v)) {
				for (const item of v) parts.push(`${ek}${eq}${encodeURIComponent(String(item))}`);
			} else if (v !== undefined) {
				parts.push(`${ek}${eq}${encodeURIComponent(String(v))}`);
			}
		}
		return parts.join(sep);
	}
	const mod = { parse, decode: parse, stringify, encode: stringify, escape: encodeURIComponent, unescape: decodeURIComponent, default: undefined as unknown };
	mod.default = mod;
	return mod;
}

// ---- node:assert ----
export function createAssertModule() {
	class AssertionError extends Error {
		actual: unknown;
		expected: unknown;
		operator: string;
		constructor(opts: { message?: string; actual?: unknown; expected?: unknown; operator?: string }) {
			super(opts.message || `${String(opts.actual)} ${opts.operator ?? "=="} ${String(opts.expected)}`);
			this.name = "AssertionError";
			this.actual = opts.actual;
			this.expected = opts.expected;
			this.operator = opts.operator ?? "==";
		}
	}
	const deepEqualImpl = (a: unknown, b: unknown): boolean => {
		if (Object.is(a, b)) return true;
		if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
		if (a instanceof Uint8Array && b instanceof Uint8Array) {
			if (a.length !== b.length) return false;
			for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
			return true;
		}
		if (Array.isArray(a) !== Array.isArray(b)) return false;
		const ka = Object.keys(a), kb = Object.keys(b);
		if (ka.length !== kb.length) return false;
		for (const k of ka) {
			if (!Object.prototype.hasOwnProperty.call(b, k)) return false;
			if (!deepEqualImpl((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k])) return false;
		}
		return true;
	};
	function ok(val: unknown, msg?: string): asserts val {
		if (!val) throw new AssertionError({ message: msg, actual: val, expected: true, operator: "==" });
	}
	const assertFn = Object.assign(ok, {
		ok,
		AssertionError,
		equal: (a: unknown, b: unknown, msg?: string) => { if (a != b) throw new AssertionError({ message: msg, actual: a, expected: b, operator: "==" }); },
		notEqual: (a: unknown, b: unknown, msg?: string) => { if (a == b) throw new AssertionError({ message: msg, actual: a, expected: b, operator: "!=" }); },
		strictEqual: (a: unknown, b: unknown, msg?: string) => { if (!Object.is(a, b)) throw new AssertionError({ message: msg, actual: a, expected: b, operator: "===" }); },
		notStrictEqual: (a: unknown, b: unknown, msg?: string) => { if (Object.is(a, b)) throw new AssertionError({ message: msg, actual: a, expected: b, operator: "!==" }); },
		deepEqual: (a: unknown, b: unknown, msg?: string) => { if (!deepEqualImpl(a, b)) throw new AssertionError({ message: msg, actual: a, expected: b, operator: "deepEqual" }); },
		deepStrictEqual: (a: unknown, b: unknown, msg?: string) => { if (!deepEqualImpl(a, b)) throw new AssertionError({ message: msg, actual: a, expected: b, operator: "deepStrictEqual" }); },
		ifError: (v: unknown) => { if (v !== null && v !== undefined) throw v; },
		match: (s: string, re: RegExp, msg?: string) => { if (!re.test(s)) throw new AssertionError({ message: msg || `${s} did not match ${re}`, actual: s, expected: re, operator: "match" }); },
		throws: (fn: () => void, expected?: RegExp | ((e: unknown) => boolean) | string) => {
			let threw = false;
			try { fn(); } catch (e) {
				threw = true;
				if (expected instanceof RegExp && !expected.test(String(e))) throw e;
				if (typeof expected === "function" && !expected(e)) throw e;
			}
			if (!threw) throw new AssertionError({ message: "Missing expected exception", operator: "throws" });
		},
		rejects: async (fn: Promise<unknown> | (() => Promise<unknown>)) => {
			let threw = false;
			try { await (typeof fn === "function" ? fn() : fn); } catch { threw = true; }
			if (!threw) throw new AssertionError({ message: "Missing expected rejection", operator: "rejects" });
		},
		fail: (msg?: string) => { throw new AssertionError({ message: msg || "Failed", operator: "fail" }); },
	});
	(assertFn as unknown as Record<string, unknown>).strict = assertFn;
	(assertFn as unknown as Record<string, unknown>).default = assertFn;
	return assertFn;
}

// ---- node:string_decoder ----
export function createStringDecoderModule(): Record<string, any> {
	class StringDecoder {
		#dec: TextDecoder;
		constructor(encoding = "utf8") {
			this.#dec = new TextDecoder(encoding === "utf8" ? "utf-8" : encoding);
		}
		write(buf: Uint8Array): string {
			return this.#dec.decode(buf, { stream: true });
		}
		end(buf?: Uint8Array): string {
			return buf ? this.#dec.decode(buf) : this.#dec.decode();
		}
	}
	return { StringDecoder, default: { StringDecoder } };
}

// ---- node:worker_threads (fast in-worker isolated realm + MessagePort) ----
export interface WorkerSpawnRunner {
	runWorker(
		script: string | URL,
		opts: { eval?: boolean; workerData?: unknown },
		childWorkerThreads: Record<string, unknown>,
	): Promise<void>;
}

export function createWorkerThreadsModule(loop: EventLoop, runner?: WorkerSpawnRunner): Record<string, any> {
	let nextThreadId = 1;

	class ShimMessagePort extends EventEmitter {
		#peer: ShimMessagePort | null = null;
		#closed = false;
		#started = false;
		#queue: unknown[] = [];
		#onClose?: () => void;

		_pair(peer: ShimMessagePort, onClose?: () => void): void {
			this.#peer = peer;
			this.#onClose = onClose;
		}

		_enqueue(value: unknown): void {
			if (this.#closed) return;
			if (this.#started) {
				queueMicrotask(() => {
					if (!this.#closed) this.emit("message", value);
				});
			} else {
				this.#queue.push(value);
			}
		}

		_dequeue(): { message: unknown } | undefined {
			if (this.#queue.length === 0) return undefined;
			return { message: this.#queue.shift() };
		}

		postMessage(value: unknown, _transferList?: unknown[]): void {
			if (this.#closed || !this.#peer || this.#peer.#closed) return;
			this.#peer._enqueue(value);
		}

		override on(event: string | symbol, fn: (...args: any[]) => void): this {
			super.on(event, fn);
			if (event === "message") this.start();
			return this;
		}

		override addListener(event: string | symbol, fn: (...args: any[]) => void): this {
			return this.on(event, fn);
		}

		override once(event: string | symbol, fn: (...args: any[]) => void): this {
			super.once(event, fn);
			if (event === "message") this.start();
			return this;
		}

		start(): void {
			if (this.#started || this.#closed) return;
			this.#started = true;
			if (this.#queue.length > 0) {
				const pending = this.#queue.splice(0, this.#queue.length);
				queueMicrotask(() => {
					for (const msg of pending) {
						if (this.#closed) break;
						this.emit("message", msg);
					}
				});
			}
		}

		close(): void {
			if (this.#closed) return;
			this.#closed = true;
			this.#queue.length = 0;
			this.emit("close");
			this.#onClose?.();
		}

		ref(): this { return this; }
		unref(): this { return this; }
	}

	function receiveMessageOnPort(port: ShimMessagePort): { message: unknown } | undefined {
		return port && typeof port._dequeue === "function" ? port._dequeue() : undefined;
	}

	function moveMessagePortToContext(port: ShimMessagePort): ShimMessagePort {
		return port;
	}

	class ShimMessageChannel {
		port1: ShimMessagePort;
		port2: ShimMessagePort;
		constructor() {
			this.port1 = new ShimMessagePort();
			this.port2 = new ShimMessagePort();
			this.port1._pair(this.port2);
			this.port2._pair(this.port1);
		}
	}

	class ShimWorker extends EventEmitter {
		threadId: number;
		#parentSide: ShimMessagePort;
		#childSide: ShimMessagePort;
		#terminated = false;
		#refd = true;

		constructor(filename: string | URL, options: { eval?: boolean; workerData?: unknown; execArgv?: string[] } = {}) {
			super();
			this.threadId = nextThreadId++;
			this.#parentSide = new ShimMessagePort();
			this.#childSide = new ShimMessagePort();
			this.#parentSide._pair(this.#childSide);
			this.#childSide._pair(this.#parentSide, () => this.#finish(0));
			this.#parentSide.on("message", (msg: unknown) => {
				if (!this.#terminated) this.emit("message", msg);
			});
			loop.ref(this);

			if (!runner) {
				queueMicrotask(() => this.emit("error", new Error("worker_threads runner not initialized")));
				return;
			}

			const childMod: Record<string, unknown> = {
				isMainThread: false,
				threadId: this.threadId,
				parentPort: this.#childSide,
				workerData: options.workerData,
				SHARE_ENV: Symbol.for("nodejs.worker_threads.SHARE_ENV"),
				MessageChannel: ShimMessageChannel,
				MessagePort: ShimMessagePort,
				BroadcastChannel: globalThis.BroadcastChannel,
				Worker: ShimWorker,
				moveMessagePortToContext,
				receiveMessageOnPort,
				getEnvironmentData: (key: unknown) => envData.get(key),
				setEnvironmentData: (key: unknown, val: unknown) => {
					if (val === undefined) envData.delete(key);
					else envData.set(key, val);
				},
			};
			childMod.default = childMod;

			queueMicrotask(() => {
				if (this.#terminated) return;
				this.emit("online");
				void runner.runWorker(filename, options, childMod).catch((err) => {
					if (this.#terminated) return;
					if (this.listenerCount("error") > 0) this.emit("error", err);
					this.#finish(1);
				});
			});
		}

		#finish(code: number): void {
			if (this.#terminated) return;
			this.#terminated = true;
			this.#parentSide.close();
			this.#childSide.close();
			this.unref();
			queueMicrotask(() => this.emit("exit", code));
		}

		postMessage(value: unknown, transferList?: unknown[]): void {
			if (this.#terminated) return;
			this.#parentSide.postMessage(value, transferList);
		}

		terminate(): Promise<number> {
			this.#finish(0);
			return Promise.resolve(0);
		}

		ref(): void {
			if (!this.#terminated && !this.#refd) {
				this.#refd = true;
				loop.ref(this);
			}
		}

		unref(): void {
			if (this.#refd) {
				this.#refd = false;
				loop.unref(this);
			}
		}
	}

	const untransferable = new WeakSet<object>();
	const envData = new Map<unknown, unknown>();
	const mod = {
		isMainThread: true,
		threadId: 0,
		parentPort: null,
		workerData: null,
		SHARE_ENV: Symbol.for("nodejs.worker_threads.SHARE_ENV"),
		MessageChannel: ShimMessageChannel,
		MessagePort: ShimMessagePort,
		BroadcastChannel: globalThis.BroadcastChannel,
		Worker: ShimWorker,
		markAsUncloneable: (_obj: unknown) => {},
		markAsUntransferable: (obj: unknown) => {
			if (obj && (typeof obj === "object" || typeof obj === "function")) untransferable.add(obj as object);
		},
		isMarkedAsUntransferable: (obj: unknown) =>
			Boolean(obj && (typeof obj === "object" || typeof obj === "function") && untransferable.has(obj as object)),
		getEnvironmentData: (key: unknown) => envData.get(key),
		setEnvironmentData: (key: unknown, val: unknown) => {
			if (val === undefined) envData.delete(key);
			else envData.set(key, val);
		},
		moveMessagePortToContext,
		receiveMessageOnPort,
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

// ---- node:perf_hooks / diagnostics_channel / async_hooks ----
export function createPerfHooksModule(): Record<string, any> {
	const perfShim: Record<string, unknown> = {
		now: () => performance.now(),
		timeOrigin: performance.timeOrigin,
		mark: (...a: any[]) => (performance as any).mark?.(...a),
		measure: (...a: any[]) => (performance as any).measure?.(...a),
		clearMarks: (...a: any[]) => (performance as any).clearMarks?.(...a),
		clearMeasures: (...a: any[]) => (performance as any).clearMeasures?.(...a),
		getEntries: () => (performance as any).getEntries?.() ?? [],
		getEntriesByName: (n: string, t?: string) => (performance as any).getEntriesByName?.(n, t) ?? [],
		getEntriesByType: (t: string) => (performance as any).getEntriesByType?.(t) ?? [],
		eventLoopUtilization: (u1?: { idle: number; active: number }, u2?: { idle: number; active: number }) => {
			if (typeof (performance as any).eventLoopUtilization === "function") {
				return (performance as any).eventLoopUtilization(u1, u2);
			}
			const active = performance.now();
			const idle = 0;
			if (u1) {
				const da = Math.max(0, active - u1.active);
				const di = Math.max(0, idle - u1.idle);
				return { idle: di, active: da, utilization: da + di > 0 ? da / (da + di) : 0 };
			}
			return { idle, active, utilization: active > 0 ? 1 : 0 };
		},
		nodeTiming: { name: "node", entryType: "node", startTime: 0, duration: 0, nodeStart: 0, v8Start: 0, bootstrapComplete: 0, environment: 0, loopStart: 0, loopExit: -1, idleTime: 0 },
	};

	const monitorEventLoopDelay = () => ({
		min: 0, max: 0, mean: 0, stddev: 0, exceeds: 0,
		percentiles: new Map<number, number>(),
		percentile: () => 0,
		enable: () => true,
		disable: () => true,
		reset: () => {},
	});

	const mod = {
		performance: perfShim,
		PerformanceObserver: (globalThis as { PerformanceObserver?: unknown }).PerformanceObserver,
		monitorEventLoopDelay,
		constants: {},
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

export function createDiagnosticsChannelModule(): Record<string, any> {
	class Channel {
		name: string | symbol;
		#subs = new Set<(...a: any[]) => void>();
		#stores = new Map<any, (msg: unknown) => unknown>();
		constructor(name: string | symbol) {
			this.name = name;
		}
		get hasSubscribers() {
			return this.#subs.size > 0 || this.#stores.size > 0;
		}
		subscribe(fn: (...a: any[]) => void) {
			this.#subs.add(fn);
		}
		unsubscribe(fn: (...a: any[]) => void) {
			return this.#subs.delete(fn);
		}
		publish(msg: unknown) {
			for (const fn of this.#subs) fn(msg, this.name);
		}
		bindStore(store: any, transform?: (msg: unknown) => unknown) {
			this.#stores.set(store, transform ?? ((m) => m));
		}
		unbindStore(store: any) {
			return this.#stores.delete(store);
		}
		runStores<R>(context: unknown, fn: (...a: any[]) => R, thisArg?: unknown, ...args: any[]): R {
			this.publish(context);
			return fn.apply(thisArg, args);
		}
	}

	const channels = new Map<string | symbol, Channel>();
	const channel = (name: string | symbol): Channel => {
		let ch = channels.get(name);
		if (!ch) {
			ch = new Channel(name);
			channels.set(name, ch);
		}
		return ch;
	};

	class TracingChannel {
		start: Channel;
		end: Channel;
		asyncStart: Channel;
		asyncEnd: Channel;
		error: Channel;
		constructor(nameOrChannels: string | Record<string, Channel>) {
			if (typeof nameOrChannels === "string") {
				this.start = channel(`tracing:${nameOrChannels}:start`);
				this.end = channel(`tracing:${nameOrChannels}:end`);
				this.asyncStart = channel(`tracing:${nameOrChannels}:asyncStart`);
				this.asyncEnd = channel(`tracing:${nameOrChannels}:asyncEnd`);
				this.error = channel(`tracing:${nameOrChannels}:error`);
			} else {
				this.start = nameOrChannels?.start ?? channel("tracing:start");
				this.end = nameOrChannels?.end ?? channel("tracing:end");
				this.asyncStart = nameOrChannels?.asyncStart ?? channel("tracing:asyncStart");
				this.asyncEnd = nameOrChannels?.asyncEnd ?? channel("tracing:asyncEnd");
				this.error = nameOrChannels?.error ?? channel("tracing:error");
			}
		}
		get hasSubscribers() {
			return (
				this.start.hasSubscribers ||
				this.end.hasSubscribers ||
				this.asyncStart.hasSubscribers ||
				this.asyncEnd.hasSubscribers ||
				this.error.hasSubscribers
			);
		}
		subscribe(subscribers: Partial<Record<"start" | "end" | "asyncStart" | "asyncEnd" | "error", (...a: any[]) => void>>) {
			if (!subscribers) return;
			if (subscribers.start) this.start.subscribe(subscribers.start);
			if (subscribers.end) this.end.subscribe(subscribers.end);
			if (subscribers.asyncStart) this.asyncStart.subscribe(subscribers.asyncStart);
			if (subscribers.asyncEnd) this.asyncEnd.subscribe(subscribers.asyncEnd);
			if (subscribers.error) this.error.subscribe(subscribers.error);
		}
		unsubscribe(subscribers: Partial<Record<"start" | "end" | "asyncStart" | "asyncEnd" | "error", (...a: any[]) => void>>) {
			if (!subscribers) return false;
			let ok = true;
			if (subscribers.start) ok = this.start.unsubscribe(subscribers.start) && ok;
			if (subscribers.end) ok = this.end.unsubscribe(subscribers.end) && ok;
			if (subscribers.asyncStart) ok = this.asyncStart.unsubscribe(subscribers.asyncStart) && ok;
			if (subscribers.asyncEnd) ok = this.asyncEnd.unsubscribe(subscribers.asyncEnd) && ok;
			if (subscribers.error) ok = this.error.unsubscribe(subscribers.error) && ok;
			return ok;
		}
		traceSync<R>(fn: (...a: any[]) => R, context: Record<string, any> = {}, thisArg?: unknown, ...args: any[]): R {
			if (!this.hasSubscribers) return fn.apply(thisArg, args);
			this.start.publish(context);
			try {
				const result = fn.apply(thisArg, args);
				context.result = result;
				return result;
			} catch (err) {
				context.error = err;
				this.error.publish(context);
				throw err;
			} finally {
				this.end.publish(context);
			}
		}
		tracePromise<R>(fn: (...a: any[]) => Promise<R>, context: Record<string, any> = {}, thisArg?: unknown, ...args: any[]): Promise<R> {
			if (!this.hasSubscribers) return fn.apply(thisArg, args);
			this.start.publish(context);
			let promise: Promise<R>;
			try {
				promise = fn.apply(thisArg, args);
			} catch (err) {
				context.error = err;
				this.error.publish(context);
				this.end.publish(context);
				throw err;
			}
			this.end.publish(context);
			return promise.then(
				(result) => {
					context.result = result;
					this.asyncStart.publish(context);
					this.asyncEnd.publish(context);
					return result;
				},
				(err) => {
					context.error = err;
					this.error.publish(context);
					this.asyncStart.publish(context);
					this.asyncEnd.publish(context);
					throw err;
				},
			);
		}
		traceCallback<R>(fn: (...a: any[]) => R, position = -1, context: Record<string, any> = {}, thisArg?: unknown, ...args: any[]): R {
			if (!this.hasSubscribers) return fn.apply(thisArg, args);
			const idx = position < 0 ? args.length + position : position;
			const origCb = args[idx];
			if (typeof origCb === "function") {
				args[idx] = (...cbArgs: any[]) => {
					if (cbArgs[0]) {
						context.error = cbArgs[0];
						this.error.publish(context);
					} else {
						context.result = cbArgs[1];
					}
					this.asyncStart.publish(context);
					try {
						return origCb(...cbArgs);
					} finally {
						this.asyncEnd.publish(context);
					}
				};
			}
			this.start.publish(context);
			try {
				return fn.apply(thisArg, args);
			} catch (err) {
				context.error = err;
				this.error.publish(context);
				throw err;
			} finally {
				this.end.publish(context);
			}
		}
	}

	const tracingChannel = (nameOrChannels: string | Record<string, Channel>) => new TracingChannel(nameOrChannels);
	const subscribe = (name: string | symbol, onMessage: (...a: any[]) => void) => channel(name).subscribe(onMessage);
	const unsubscribe = (name: string | symbol, onMessage: (...a: any[]) => void) => channel(name).unsubscribe(onMessage);
	const hasSubscribers = (n: string | symbol) => channels.get(n)?.hasSubscribers ?? false;

	const mod = {
		Channel,
		TracingChannel,
		channel,
		tracingChannel,
		subscribe,
		unsubscribe,
		hasSubscribers,
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

export function createAsyncHooksModule(): Record<string, any> {
	class AsyncLocalStorage<T = unknown> {
		#store: T | undefined;
		getStore(): T | undefined { return this.#store; }
		run<R>(store: T, fn: (...a: any[]) => R, ...args: any[]): R {
			const prev = this.#store;
			this.#store = store;
			try { return fn(...args); } finally { this.#store = prev; }
		}
		enterWith(store: T): void { this.#store = store; }
		exit<R>(fn: (...a: any[]) => R, ...args: any[]): R {
			const prev = this.#store;
			this.#store = undefined;
			try { return fn(...args); } finally { this.#store = prev; }
		}
	}
	let nextAsyncId = 2;
	class AsyncResource {
		#id: number;
		#triggerId: number;
		constructor(_type?: string, opts?: number | { triggerAsyncId?: number }) {
			this.#id = nextAsyncId++;
			this.#triggerId = typeof opts === "number" ? opts : (opts?.triggerAsyncId ?? 1);
		}
		static bind<T extends (...a: any[]) => any>(fn: T, _type?: string, thisArg?: unknown): T {
			return (thisArg !== undefined ? fn.bind(thisArg) : fn) as T;
		}
		runInAsyncScope<R>(fn: (...a: any[]) => R, thisArg?: unknown, ...args: any[]): R {
			return fn.apply(thisArg, args);
		}
		bind<T extends (...a: any[]) => any>(fn: T, thisArg?: unknown): T {
			return (thisArg !== undefined ? fn.bind(thisArg) : fn) as T;
		}
		emitDestroy(): this { return this; }
		asyncId(): number { return this.#id; }
		triggerAsyncId(): number { return this.#triggerId; }
	}
	const mod = { AsyncLocalStorage, AsyncResource, executionAsyncId: () => 1, triggerAsyncId: () => 0, default: undefined as unknown };
	mod.default = mod;
	return mod;
}

// ---- node:sea ----
export function createSeaModule() {
	const mod = {
		isSea: () => false,
		getAsset: (_key: string) => { throw new Error("Not running in a single executable application"); },
		getAssetAsBlob: (_key: string) => { throw new Error("Not running in a single executable application"); },
		getRawAsset: (_key: string) => { throw new Error("Not running in a single executable application"); },
		getAssetKeys: () => [] as string[],
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

// ---- node:readline & node:readline/promises ----
export function createReadlineModules(): { readline: Record<string, any>; readlinePromises: Record<string, any> } {
	class Interface extends EventEmitter {
		#input: any;
		#output: any;
		#buf = "";
		#closed = false;
		#lineQueue: string[] = [];
		#waiters: Array<(r: IteratorResult<string>) => void> = [];

		constructor(opts: { input: any; output?: any; crlfDelay?: number; terminal?: boolean }) {
			super();
			this.#input = opts?.input;
			this.#output = opts?.output;
			if (this.#input && typeof this.#input.on === "function") {
				this.#input.on("data", (chunk: Uint8Array | string) => {
					if (this.#closed) return;
					this.#buf += typeof chunk === "string" ? chunk : utf8Dec.decode(chunk);
					const parts = this.#buf.split(/\r?\n/);
					this.#buf = parts.pop() ?? "";
					for (const line of parts) this.#pushLine(line);
				});
				this.#input.on("end", () => {
					if (this.#buf.length > 0) {
						const last = this.#buf;
						this.#buf = "";
						this.#pushLine(last);
					}
					this.close();
				});
			}
		}

		#pushLine(line: string): void {
			const w = this.#waiters.shift();
			if (w) w({ value: line, done: false });
			else this.#lineQueue.push(line);
			this.emit("line", line);
		}

		question(query: string, cbOrOpts?: any, maybeCb?: (ans: string) => void): any {
			if (this.#output && typeof this.#output.write === "function") this.#output.write(query);
			const cb = typeof cbOrOpts === "function" ? cbOrOpts : maybeCb;
			if (cb) {
				this.once("line", (line: string) => cb(line));
				return;
			}
			return new Promise<string>((resolve) => this.once("line", (line: string) => resolve(line)));
		}

		prompt(): void {}
		pause(): this { this.#input?.pause?.(); return this; }
		resume(): this { this.#input?.resume?.(); return this; }
		write(data: string): void { this.#output?.write?.(data); }

		close(): void {
			if (this.#closed) return;
			this.#closed = true;
			while (this.#waiters.length > 0) this.#waiters.shift()!({ value: undefined as unknown as string, done: true });
			this.emit("close");
		}

		[Symbol.asyncIterator]() {
			return {
				next: (): Promise<IteratorResult<string>> => {
					if (this.#lineQueue.length > 0) return Promise.resolve({ value: this.#lineQueue.shift()!, done: false });
					if (this.#closed) return Promise.resolve({ value: undefined as unknown as string, done: true });
					return new Promise((resolve) => this.#waiters.push(resolve));
				},
			};
		}
	}

	const createInterface = (inputOrOpts: any, output?: any) => {
		const opts = inputOrOpts && typeof inputOrOpts === "object" && "input" in inputOrOpts
			? inputOrOpts
			: { input: inputOrOpts, output };
		return new Interface(opts);
	};

	const emitKeypressEvents = () => {};
	const clearLine = (_s: any, _dir?: number, cb?: () => void) => { cb?.(); return true; };
	const cursorTo = (_s: any, _x?: number, _y?: number, cb?: () => void) => { cb?.(); return true; };
	const moveCursor = (_s: any, _dx?: number, _dy?: number, cb?: () => void) => { cb?.(); return true; };

	const rlPromises = { Interface, createInterface, default: undefined as unknown };
	rlPromises.default = rlPromises;
	const rl = { Interface, createInterface, emitKeypressEvents, clearLine, cursorTo, moveCursor, promises: rlPromises, default: undefined as unknown };
	rl.default = rl;
	return { readline: rl, readlinePromises: rlPromises };
}

// ---- node:stream/consumers & node:stream/web ----
export function createStreamExtraModules() {
	async function collectBytes(stream: AsyncIterable<Uint8Array | string> | ReadableStream<Uint8Array>): Promise<ShimBuffer> {
		const chunks: Uint8Array[] = [];
		if (stream && typeof (stream as ReadableStream<Uint8Array>).getReader === "function") {
			const reader = (stream as ReadableStream<Uint8Array>).getReader();
			for (;;) {
				const { done, value } = await reader.read();
				if (done) break;
				if (value) chunks.push(value);
			}
		} else {
			for await (const c of stream as AsyncIterable<Uint8Array | string>) {
				chunks.push(typeof c === "string" ? ShimBuffer.from(c, "utf8") : c);
			}
		}
		return ShimBuffer.concat(chunks);
	}
	const consumers = {
		buffer: collectBytes,
		arrayBuffer: async (s: any) => {
			const b = await collectBytes(s);
			return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
		},
		blob: async (s: any) => new Blob([await collectBytes(s)]),
		text: async (s: any) => (await collectBytes(s)).toString("utf8"),
		json: async (s: any) => JSON.parse((await collectBytes(s)).toString("utf8")),
		default: undefined as unknown,
	};
	consumers.default = consumers;

	const web = {
		ReadableStream: globalThis.ReadableStream,
		WritableStream: globalThis.WritableStream,
		TransformStream: globalThis.TransformStream,
		ByteLengthQueuingStrategy: globalThis.ByteLengthQueuingStrategy,
		CountQueuingStrategy: globalThis.CountQueuingStrategy,
		TextEncoderStream: (globalThis as any).TextEncoderStream,
		TextDecoderStream: (globalThis as any).TextDecoderStream,
		CompressionStream: (globalThis as any).CompressionStream,
		DecompressionStream: (globalThis as any).DecompressionStream,
		default: undefined as unknown,
	};
	web.default = web;
	return { streamConsumers: consumers, streamWeb: web };
}

// ---- node:v8, node:vm, node:tls, node:dgram, node:http2, node:constants ----
export function createMiscNodeModules(netMod: any): { v8: Record<string, any>; vm: Record<string, any>; tls: Record<string, any>; dgram: Record<string, any>; http2: Record<string, any>; constants: Record<string, number> } {
	const v8 = {
		getHeapStatistics: () => ({
			total_heap_size: 64 * 1024 * 1024,
			total_heap_size_executable: 4 * 1024 * 1024,
			total_physical_size: 48 * 1024 * 1024,
			total_available_size: 1024 * 1024 * 1024,
			used_heap_size: 24 * 1024 * 1024,
			heap_size_limit: 2048 * 1024 * 1024,
			malloced_memory: 0,
			peak_malloced_memory: 0,
			does_zap_garbage: 0,
			number_of_native_contexts: 1,
			number_of_detached_contexts: 0,
			total_global_handles_size: 0,
			used_global_handles_size: 0,
			external_memory: 0,
		}),
		getHeapSpaceStatistics: () => [],
		setFlagsFromString: () => {},
		serialize: (root: unknown): ShimBuffer => {
			// Graph-preserving structured-clone codec supporting cycles, Error, Map, Set,
			// Date, RegExp, Uint8Array/Buffer, ArrayBuffer, BigInt, undefined, NaN, Infinity.
			const seen = new Map<object, number>();
			const nodes: unknown[] = [];
			const enc = (v: unknown): unknown => {
				if (v === null) return null;
				if (v === undefined) return { $t: "u" };
				if (typeof v === "boolean" || typeof v === "string") return v;
				if (typeof v === "number") {
					if (Number.isNaN(v)) return { $t: "n", v: "NaN" };
					if (v === Infinity) return { $t: "n", v: "Inf" };
					if (v === -Infinity) return { $t: "n", v: "-Inf" };
					return v;
				}
				if (typeof v === "bigint") return { $t: "bi", v: v.toString() };
				if (typeof v !== "object") return { $t: "u" };
				const prev = seen.get(v);
				if (prev !== undefined) return { $r: prev };
				const id = nodes.length;
				seen.set(v, id);
				nodes.push(null);
				if (v instanceof Date) {
					nodes[id] = { $t: "d", v: v.getTime() };
				} else if (v instanceof RegExp) {
					nodes[id] = { $t: "re", s: v.source, f: v.flags };
				} else if (v instanceof Error) {
					const extra: Record<string, unknown> = {};
					for (const k of Object.keys(v)) extra[k] = enc((v as unknown as Record<string, unknown>)[k]);
					nodes[id] = { $t: "e", n: v.name, m: v.message, st: v.stack, x: extra };
				} else if (v instanceof Uint8Array) {
					nodes[id] = { $t: ShimBuffer.isBuffer(v) ? "buf" : "u8", b: ShimBuffer.from(v).toString("base64") };
				} else if (v instanceof ArrayBuffer) {
					nodes[id] = { $t: "ab", b: ShimBuffer.from(new Uint8Array(v)).toString("base64") };
				} else if (v instanceof Map) {
					nodes[id] = { $t: "m", e: [...v.entries()].map(([k, val]) => [enc(k), enc(val)]) };
				} else if (v instanceof Set) {
					nodes[id] = { $t: "s", v: [...v.values()].map(enc) };
				} else if (Array.isArray(v)) {
					nodes[id] = { $t: "a", v: v.map(enc) };
				} else {
					const obj: Record<string, unknown> = {};
					for (const k of Object.keys(v)) obj[k] = enc((v as Record<string, unknown>)[k]);
					nodes[id] = { $t: "o", v: obj };
				}
				return { $r: id };
			};
			const entry = enc(root);
			return ShimBuffer.from(JSON.stringify({ r: entry, n: nodes }), "utf8");
		},
		deserialize: (b: Uint8Array): unknown => {
			const payload = JSON.parse(utf8Dec.decode(b)) as { r: unknown; n: any[] };
			const out: unknown[] = new Array(payload.n.length);
			// Pass 1: allocate containers so cyclic references resolve cleanly
			for (let i = 0; i < payload.n.length; i++) {
				const nd = payload.n[i];
				switch (nd.$t) {
					case "d": out[i] = new Date(nd.v); break;
					case "re": out[i] = new RegExp(nd.s, nd.f); break;
					case "e": {
						const err = new Error(nd.m);
						err.name = nd.n || "Error";
						if (nd.st) err.stack = nd.st;
						out[i] = err;
						break;
					}
					case "buf": out[i] = ShimBuffer.from(nd.b, "base64"); break;
					case "u8": out[i] = new Uint8Array(ShimBuffer.from(nd.b, "base64")); break;
					case "ab": {
						const u = ShimBuffer.from(nd.b, "base64");
						out[i] = u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength);
						break;
					}
					case "m": out[i] = new Map(); break;
					case "s": out[i] = new Set(); break;
					case "a": out[i] = []; break;
					case "o": out[i] = {}; break;
				}
			}
			const dec = (v: unknown): unknown => {
				if (v === null || typeof v !== "object") return v;
				const rec = v as Record<string, any>;
				if ("$r" in rec) return out[rec.$r];
				if ("$t" in rec) {
					if (rec.$t === "u") return undefined;
					if (rec.$t === "bi") return BigInt(rec.v);
					if (rec.$t === "n") return rec.v === "NaN" ? Number.NaN : rec.v === "Inf" ? Infinity : -Infinity;
				}
				return v;
			};
			// Pass 2: populate container edges
			for (let i = 0; i < payload.n.length; i++) {
				const nd = payload.n[i];
				if (nd.$t === "a") {
					const arr = out[i] as unknown[];
					for (const item of nd.v) arr.push(dec(item));
				} else if (nd.$t === "o") {
					const obj = out[i] as Record<string, unknown>;
					for (const [k, val] of Object.entries(nd.v)) obj[k] = dec(val);
				} else if (nd.$t === "e" && nd.x) {
					const err = out[i] as Record<string, unknown>;
					for (const [k, val] of Object.entries(nd.x)) err[k] = dec(val);
				} else if (nd.$t === "m") {
					const map = out[i] as Map<unknown, unknown>;
					for (const [k, val] of nd.e) map.set(dec(k), dec(val));
				} else if (nd.$t === "s") {
					const set = out[i] as Set<unknown>;
					for (const val of nd.v) set.add(dec(val));
				}
			}
			return dec(payload.r);
		},
		default: undefined as unknown,
	};
	v8.default = v8;

	const vm = {
		runInThisContext: (code: string) => (0, eval)(code),
		runInNewContext: (code: string, ctx: Record<string, unknown> = {}) => {
			const keys = Object.keys(ctx);
			return new Function(...keys, `return (function() { ${code} })();`)(...keys.map((k) => ctx[k]));
		},
		createContext: (ctx: Record<string, unknown> = {}) => ctx,
		isContext: () => true,
		Script: class Script {
			#code: string;
			constructor(code: string) { this.#code = code; }
			runInThisContext() { return (0, eval)(this.#code); }
			runInNewContext(ctx: Record<string, unknown> = {}) { return vm.runInNewContext(this.#code, ctx); }
		},
		default: undefined as unknown,
	};
	vm.default = vm;

	class TLSSocket extends netMod.Socket {
		encrypted = true;
		authorized = true;
	}
	const tls = {
		TLSSocket,
		connect: (...args: any[]) => netMod.createConnection(...args),
		createServer: (...args: any[]) => netMod.createServer(...args),
		createSecureContext: () => ({}),
		rootCertificates: [] as string[],
		default: undefined as unknown,
	};
	tls.default = tls;

	class DgramSocket extends EventEmitter {
		bind(_port?: number, _addr?: string, cb?: () => void) { cb?.(); return this; }
		close(cb?: () => void) { cb?.(); return this; }
		send(_msg: any, _port?: number, _addr?: string, cb?: (err: Error | null) => void) { cb?.(null); }
		address() { return { address: "0.0.0.0", family: "IPv4", port: 0 }; }
		unref() { return this; }
		ref() { return this; }
	}
	const dgram = {
		Socket: DgramSocket,
		createSocket: () => new DgramSocket(),
		default: undefined as unknown,
	};
	dgram.default = dgram;

	const http2 = {
		constants: { HTTP2_HEADER_STATUS: ":status", HTTP2_HEADER_METHOD: ":method", HTTP2_HEADER_PATH: ":path" },
		createServer: () => { throw new Error("node:http2 server is not supported in kwjs (use node:http)"); },
		connect: () => { throw new Error("node:http2 client is not supported in kwjs (use fetch/http)"); },
		default: undefined as unknown,
	};
	http2.default = http2;

	const constants = { O_RDONLY: 0, O_WRONLY: 1, O_RDWR: 2, O_CREAT: 64, O_EXCL: 128, O_TRUNC: 512, O_APPEND: 1024 };

	return { v8, vm, tls, dgram, http2, constants };
}

// ---- undici lightweight native-host shim (fetch, WebSocket, Agent, request, buildConnector) ----
export function createUndiciModule(httpMod: any, loop?: EventLoop, tlsMod?: any) {
	class Agent {
		options: Record<string, unknown>;
		constructor(options: Record<string, unknown> = {}) { this.options = options; }
		close() { return Promise.resolve(); }
		destroy() { return Promise.resolve(); }
	}
	class Pool extends Agent {}
	class Client extends Agent {}
	function buildConnector(_opts?: Record<string, unknown>) {
		return () => { throw new Error("undici custom connector not supported in kwjs"); };
	}
	const hostFetch = typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined;
	const hostWebSocket = (globalThis as any).WebSocket;

	async function undiciFetch(input: any, init?: any, redirectDepth = 0): Promise<Response> {
		loop?.beginAsync();
		try {
			const isReqObj = input && typeof input === "object" && !(input instanceof URL) && typeof input.url === "string";
			const urlStr = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url;
			const isHttp = !!(urlStr && /^http:\/\//i.test(urlStr));
			const isHttps = !!(urlStr && /^https:\/\//i.test(urlStr));
			const canGuestHttps = isHttps && !!(tlsMod?.hasTlsEngine?.() || (globalThis as any).process?.env?.REKERNEL_FETCH_PROXY);
			// Route all HTTP (loopback + tailnet/LAN) and HTTPS (direct rustls TLS 1.3 over
			// guest Linux sockets, or REKERNEL_FETCH_PROXY fallback) through the guest TCP stack.
			if (urlStr && (isHttp || canGuestHttps)) {
				const signal: AbortSignal | undefined = init?.signal ?? (isReqObj ? input.signal : undefined);
				if (signal?.aborted) {
					throw signal.reason ?? new DOMException("The operation was aborted.", "AbortError");
				}
				const method = (init?.method ?? (isReqObj ? input.method : undefined) ?? "GET").toUpperCase();
				const hdrs: Record<string, string> = {};
				const copyHeaders = (src: any) => {
					if (!src) return;
					if (typeof src.forEach === "function") src.forEach((v: string, k: string) => { hdrs[k] = v; });
					else if (Array.isArray(src)) { for (const [k, v] of src) hdrs[k] = v; }
					else Object.assign(hdrs, src);
				};
				if (isReqObj && input.headers) copyHeaders(input.headers);
				if (init?.headers) copyHeaders(init.headers);

				// Materialize request body (supports string, Uint8Array, ArrayBuffer, URLSearchParams, Blob, ReadableStream, or Request)
				let reqBody: Uint8Array | undefined;
				const rawBody = init?.body !== undefined ? init.body : (isReqObj && method !== "GET" && method !== "HEAD" && input.body ? input : undefined);
				if (rawBody !== undefined && rawBody !== null) {
					if (typeof rawBody === "string") reqBody = utf8Enc.encode(rawBody);
					else if (rawBody instanceof Uint8Array) reqBody = rawBody;
					else if (ArrayBuffer.isView(rawBody)) reqBody = new Uint8Array(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
					else if (rawBody instanceof ArrayBuffer) reqBody = new Uint8Array(rawBody);
					else if (rawBody instanceof URLSearchParams) {
						reqBody = utf8Enc.encode(rawBody.toString());
						if (!Object.keys(hdrs).some((k) => k.toLowerCase() === "content-type")) {
							hdrs["content-type"] = "application/x-www-form-urlencoded;charset=UTF-8";
						}
					} else if (typeof rawBody.arrayBuffer === "function") {
						reqBody = new Uint8Array(await rawBody.arrayBuffer());
					} else if (typeof rawBody.getReader === "function") {
						const reader = rawBody.getReader();
						const parts: Uint8Array[] = [];
						for (;;) {
							const { done, value } = await reader.read();
							if (done) break;
							if (value) parts.push(value instanceof Uint8Array ? value : new Uint8Array(value));
						}
						reqBody = ShimBuffer.concat(parts);
					} else {
						reqBody = utf8Enc.encode(String(rawBody));
					}
				}

				const { status, statusText, headers: respHeaders, bodyStream, req } = await new Promise<{
					status: number;
					statusText: string;
					headers: Record<string, string>;
					bodyStream: ReadableStream<Uint8Array> | null;
					req: any;
				}>((resolve, reject) => {
					const u = new URL(urlStr);
					const reqFn = isHttps ? httpMod.https.request : httpMod.request;
					let settled = false;
					const onAbort = () => {
						const err = signal?.reason ?? new DOMException("The operation was aborted.", "AbortError");
						try { req.destroy(); } catch {}
						if (!settled) { settled = true; reject(err); }
					};
					const req = reqFn({
						protocol: u.protocol,
						hostname: u.hostname === "localhost" ? "127.0.0.1" : u.hostname,
						port: Number(u.port || (isHttps ? 443 : 80)),
						path: u.pathname + u.search,
						method,
						headers: hdrs,
					}, (res: any) => {
						if (settled) return;
						settled = true;
						signal?.removeEventListener("abort", onAbort);
						const status = res.statusCode ?? 200;
						const statusText = res.statusMessage ?? "OK";
						const rh: Record<string, string> = {};
						for (const [k, v] of Object.entries(res.headers ?? {})) {
							if (v === undefined) continue;
							rh[k] = Array.isArray(v) ? v.join(", ") : String(v);
						}
						const isRedirect = !!(rh["location"] && redirectDepth < 8 && (status === 301 || status === 302 || status === 303 || status === 307 || status === 308) && (init?.redirect ?? "follow") !== "manual");
						const noBody = isRedirect || status === 204 || status === 205 || status === 304 || method === "HEAD";
						if (noBody) {
							try { req.destroy(); } catch {}
							resolve({ status, statusText, headers: rh, bodyStream: null, req });
							return;
						}
						// Construct ReadableStream synchronously in the "response" callback so no
						// initial chunk or "end" event emitted immediately after headers is missed.
						let streamClosed = false;
						let loopHeld = true;
						loop?.beginAsync();
						const releaseLoop = () => {
							if (loopHeld) {
								loopHeld = false;
								loop?.endAsync();
							}
						};
						const stream = new ReadableStream<Uint8Array>({
							start(controller) {
								const finishClose = () => {
									if (streamClosed) return;
									streamClosed = true;
									signal?.removeEventListener("abort", onStreamAbort);
									releaseLoop();
									try { controller.close(); } catch {}
								};
								const finishError = (err: unknown) => {
									if (streamClosed) return;
									streamClosed = true;
									signal?.removeEventListener("abort", onStreamAbort);
									releaseLoop();
									try { controller.error(err); } catch {}
								};
								const onStreamAbort = () => {
									try { req.destroy(); } catch {}
									finishError(signal?.reason ?? new DOMException("The operation was aborted.", "AbortError"));
								};
								if (signal) {
									if (signal.aborted) { onStreamAbort(); return; }
									signal.addEventListener("abort", onStreamAbort, { once: true });
								}
								res.on("data", (chunk: Uint8Array) => {
									if (streamClosed || !chunk || chunk.byteLength === 0) return;
									try { controller.enqueue(new Uint8Array(chunk)); } catch {}
								});
								res.on("end", finishClose);
								res.on("close", finishClose);
								res.on("error", finishError);
								if (res.complete) finishClose();
							},
							cancel() {
								streamClosed = true;
								releaseLoop();
								try { req.destroy(); } catch {}
							},
						});
						resolve({ status, statusText, headers: rh, bodyStream: stream, req });
					});
					req.on("error", (err: Error) => {
						signal?.removeEventListener("abort", onAbort);
						if (!settled) { settled = true; reject(err); }
					});
					if (signal) signal.addEventListener("abort", onAbort, { once: true });
					if (reqBody && reqBody.byteLength > 0) req.write(reqBody);
					req.end();
				});

				const loc = respHeaders["location"];
				if (loc && redirectDepth < 8 && (status === 301 || status === 302 || status === 303 || status === 307 || status === 308) && (init?.redirect ?? "follow") !== "manual") {
					try { req.destroy(); } catch {}
					const nextUrl = new URL(loc, urlStr).href;
					const nextInit = status === 303 ? { ...init, method: "GET", body: undefined } : { ...init, body: reqBody };
					return await undiciFetch(nextUrl, nextInit, redirectDepth + 1);
				}

				if (!bodyStream) {
					const resp = new Response(null, { status, statusText, headers: respHeaders });
					Object.defineProperty(resp, "url", { value: urlStr });
					return resp;
				}

				const resp = new Response(bodyStream, { status, statusText, headers: respHeaders });
				Object.defineProperty(resp, "url", { value: urlStr });
				const readAll = async (): Promise<Uint8Array> => {
					loop?.beginAsync();
					try {
						const reader = bodyStream.getReader();
						const parts: Uint8Array[] = [];
						for (;;) {
							const { done, value } = await reader.read();
							if (done) break;
							if (value && value.byteLength) parts.push(value);
						}
						return ShimBuffer.concat(parts);
					} finally {
						loop?.endAsync();
					}
				};
				Object.defineProperties(resp, {
					arrayBuffer: { value: async () => { const b = await readAll(); return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength); } },
					bytes: { value: async () => new Uint8Array(await readAll()) },
					text: { value: async () => new TextDecoder().decode(await readAll()) },
					json: { value: async () => JSON.parse(new TextDecoder().decode(await readAll())) },
				});
				return resp;
			}
			if (!hostFetch) throw new Error("fetch is not available in this host environment");
			return await hostFetch(input, init);
		} finally {
			loop?.endAsync();
		}
	}

	async function request(url: string | URL, opts?: Record<string, any>) {
		const res = await undiciFetch(url, {
			method: opts?.method ?? "GET",
			headers: opts?.headers,
			body: opts?.body,
			signal: opts?.signal,
		});
		const headers: Record<string, string> = {};
		res.headers.forEach((v, k) => { headers[k] = v; });
		const ab = await res.arrayBuffer();
		const buf = ShimBuffer.from(new Uint8Array(ab));
		return {
			statusCode: res.status,
			headers,
			trailers: {},
			body: {
				text: async () => buf.toString("utf8"),
				json: async () => JSON.parse(buf.toString("utf8")),
				arrayBuffer: async () => ab,
				bytes: async () => buf,
				dump: async () => {},
				async *[Symbol.asyncIterator]() { yield buf; },
			},
		};
	}

	const mod = {
		Agent,
		Pool,
		Client,
		Dispatcher: Agent,
		WebSocket: hostWebSocket,
		fetch: undiciFetch,
		request,
		buildConnector,
		Headers: globalThis.Headers,
		Request: globalThis.Request,
		Response: globalThis.Response,
		FormData: globalThis.FormData,
		setGlobalDispatcher: () => {},
		getGlobalDispatcher: () => new Agent(),
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}

// ---- @ff-labs/fff-node (fast JS guest-FS fuzzy file finder shim) ----
export function createFffNodeModule(fsMod: any, pathMod: any): Record<string, any> {
	class FileFinder {
		#basePath: string;
		#files: string[] = [];

		constructor(basePath: string) {
			this.#basePath = basePath;
			this.#scan();
		}

		#scan(): void {
			const out: string[] = [];
			const walk = (dir: string, rel: string) => {
				if (out.length > 50000) return;
				let entries: any[];
				try { entries = fsMod.readdirSync(dir, { withFileTypes: true }); } catch { return; }
				for (const e of entries) {
					if (e.name === ".git" || e.name === "node_modules") continue;
					const nextRel = rel ? `${rel}/${e.name}` : e.name;
					const full = pathMod.join(dir, e.name);
					if (e.isDirectory()) walk(full, nextRel);
					else out.push(nextRel);
				}
			};
			walk(this.#basePath, "");
			this.#files = out;
		}

		static create(opts: { basePath: string }) {
			try {
				return { ok: true, value: new FileFinder(opts.basePath) };
			} catch (e) {
				return { ok: false, error: String(e) };
			}
		}

		async waitForIndexReady(_timeoutMs?: number) {
			return { ok: true, value: true };
		}

		async getScanProgressAsync() {
			return { ok: true, value: { isScanning: false, isWarmupComplete: true, scannedFilesCount: this.#files.length } };
		}

		scanFiles() {
			this.#scan();
			return { ok: true, value: this.#files.length };
		}

		fileSearch(query: string, opts?: { pageSize?: number; maxResults?: number }) {
			const q = (query || "").toLowerCase();
			const limit = opts?.pageSize ?? opts?.maxResults ?? 100;
			const items = [];
			for (const rel of this.#files) {
				if (!q || rel.toLowerCase().includes(q)) {
					items.push({ path: pathMod.join(this.#basePath, rel), relativePath: rel, fileName: pathMod.basename(rel), size: 0, modified: 0, totalFrecencyScore: 0 });
					if (items.length >= limit) break;
				}
			}
			return { ok: true, value: { items, scores: items.map(() => ({ total: 100 })), totalMatched: items.length, totalFiles: this.#files.length } };
		}

		async fileSearchAsync(query: string, opts?: { pageSize?: number; maxResults?: number }) {
			return this.fileSearch(query, opts);
		}

		grep(_query: string, _opts?: any) {
			return { ok: true, value: { items: [], totalMatched: 0, totalFilesSearched: 0 } };
		}

		async grepAsync(query: string, opts?: any) {
			return this.grep(query, opts);
		}

		destroy(): void {
			this.#files = [];
		}
	}

	const mod = { FileFinder, default: { FileFinder } };
	return mod;
}

// ---- console wired directly to guest process.stdout / process.stderr ----
export function createConsole(proc: NodeProcess, util: { format: (...a: unknown[]) => string; inspect: (v: unknown) => string }) {
	const writeOut = (args: unknown[]) => { proc.stdout.write(`${util.format(...args)}\n`); };
	const writeErr = (args: unknown[]) => { proc.stderr.write(`${util.format(...args)}\n`); };
	const timers = new Map<string, number>();
	return {
		log: (...args: unknown[]) => writeOut(args),
		info: (...args: unknown[]) => writeOut(args),
		debug: (...args: unknown[]) => writeOut(args),
		dir: (obj: unknown) => proc.stdout.write(`${util.inspect(obj)}\n`),
		warn: (...args: unknown[]) => writeErr(args),
		error: (...args: unknown[]) => writeErr(args),
		trace: (...args: unknown[]) => writeErr(["Trace:", ...args, "\n", new Error().stack ?? ""]),
		assert: (cond: unknown, ...args: unknown[]) => { if (!cond) writeErr(["Assertion failed:", ...args]); },
		time: (label = "default") => { timers.set(label, performance.now()); },
		timeEnd: (label = "default") => {
			const t0 = timers.get(label);
			if (t0 !== undefined) {
				timers.delete(label);
				writeOut([`${label}: ${(performance.now() - t0).toFixed(3)}ms`]);
			}
		},
		timeLog: (label = "default", ...args: unknown[]) => {
			const t0 = timers.get(label);
			if (t0 !== undefined) writeOut([`${label}: ${(performance.now() - t0).toFixed(3)}ms`, ...args]);
		},
		group: (...args: unknown[]) => { if (args.length) writeOut(args); },
		groupCollapsed: (...args: unknown[]) => { if (args.length) writeOut(args); },
		groupEnd: () => {},
		table: (data: unknown) => writeOut([data]),
		count: () => {},
		countReset: () => {},
		clear: () => {},
		Console: class Console {
			stdout: { write: (s: string) => unknown };
			stderr: { write: (s: string) => unknown };
			constructor(
				stdoutOrOpts: { write?: (s: string) => unknown; stdout?: { write: (s: string) => unknown }; stderr?: { write: (s: string) => unknown } } = proc.stdout,
				stderr?: { write: (s: string) => unknown },
			) {
				if (stdoutOrOpts && typeof stdoutOrOpts === "object" && typeof stdoutOrOpts.write !== "function" && "stdout" in stdoutOrOpts) {
					this.stdout = stdoutOrOpts.stdout ?? proc.stdout;
					this.stderr = stdoutOrOpts.stderr ?? this.stdout;
				} else {
					this.stdout = (stdoutOrOpts as { write: (s: string) => unknown }) ?? proc.stdout;
					this.stderr = stderr ?? this.stdout;
				}
			}
			log(...args: unknown[]) { this.stdout.write(`${util.format(...args)}\n`); }
			info(...args: unknown[]) { this.log(...args); }
			debug(...args: unknown[]) { this.log(...args); }
			warn(...args: unknown[]) { this.stderr.write(`${util.format(...args)}\n`); }
			error(...args: unknown[]) { this.stderr.write(`${util.format(...args)}\n`); }
			dir(obj: unknown) { this.stdout.write(`${util.inspect(obj)}\n`); }
			trace(...args: unknown[]) { this.stderr.write(`Trace: ${util.format(...args)}\n${new Error().stack ?? ""}\n`); }
			assert(cond: unknown, ...args: unknown[]) { if (!cond) this.stderr.write(`Assertion failed${args.length ? `: ${util.format(...args)}` : ""}\n`); }
			time() {}
			timeEnd() {}
			timeLog() {}
			group(...args: unknown[]) { if (args.length) this.log(...args); }
			groupCollapsed(...args: unknown[]) { if (args.length) this.log(...args); }
			groupEnd() {}
			table(data: unknown) { this.log(data); }
			count() {}
			countReset() {}
			clear() {}
		},
	};
}

// Silence unused-helper lint
void utf8Enc;
void utf8Dec;
