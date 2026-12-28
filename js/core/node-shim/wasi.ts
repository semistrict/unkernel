// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// `node:wasi` implementation inside the kwjs host-JS Worker, backed directly
// by the synchronous SharedArrayBuffer POSIX SyscallClient. Supports standard
// `wasi_snapshot_preview1` binaries (e.g. tsgo.wasm) as well as NAPI-RS /
// @emnapi/wasi-threads bindings (@rolldown/binding-wasm32-wasi, etc.).

import { AT_FDCWD, AT_SYMLINK_NOFOLLOW, O_APPEND, O_CREAT, O_DIRECTORY, O_EXCL, O_NONBLOCK, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY } from "../js-protocol.ts";
import type { DirEntryRaw, RawStat, SyscallClient } from "./syscall.ts";

const enc = new TextEncoder();
const dec = new TextDecoder();

// WASI preview 1 errno codes
const WASI_ESUCCESS = 0;
const WASI_E2BIG = 1;
const WASI_EACCES = 2;
const WASI_EADDRINUSE = 3;
const WASI_EADDRNOTAVAIL = 4;
const WASI_EAGAIN = 6;
const WASI_EBADF = 8;
const WASI_EBUSY = 10;
const WASI_ECONNABORTED = 13;
const WASI_ECONNREFUSED = 14;
const WASI_ECONNRESET = 15;
const WASI_EEXIST = 20;
const WASI_EFAULT = 21;
const WASI_EFBIG = 22;
const WASI_EINTR = 27;
const WASI_EINVAL = 28;
const WASI_EIO = 29;
const WASI_EISDIR = 31;
const WASI_ELOOP = 32;
const WASI_EMFILE = 33;
const WASI_ENAMETOOLONG = 37;
const WASI_ENFILE = 41;
const WASI_ENODEV = 43;
const WASI_ENOENT = 44;
const WASI_ENOMEM = 48;
const WASI_ENOSPC = 51;
const WASI_ENOSYS = 52;
const WASI_ENOTCONN = 53;
const WASI_ENOTDIR = 54;
const WASI_ENOTEMPTY = 55;
const WASI_ENOTSOCK = 57;
const WASI_ENOTSUP = 58;
const WASI_EPERM = 63;
const WASI_EPIPE = 64;
const WASI_ERANGE = 68;
const WASI_EROFS = 69;
const WASI_ESPIPE = 70;
const WASI_ETIMEDOUT = 73;
const WASI_EXDEV = 75;

const LINUX_TO_WASI_ERRNO: Record<number, number> = {
	0: WASI_ESUCCESS,
	1: WASI_EPERM,
	2: WASI_ENOENT,
	4: WASI_EINTR,
	5: WASI_EIO,
	7: WASI_E2BIG,
	9: WASI_EBADF,
	11: WASI_EAGAIN,
	12: WASI_ENOMEM,
	13: WASI_EACCES,
	14: WASI_EFAULT,
	16: WASI_EBUSY,
	17: WASI_EEXIST,
	18: WASI_EXDEV,
	19: WASI_ENODEV,
	20: WASI_ENOTDIR,
	21: WASI_EISDIR,
	22: WASI_EINVAL,
	23: WASI_ENFILE,
	24: WASI_EMFILE,
	27: WASI_EFBIG,
	28: WASI_ENOSPC,
	29: WASI_ESPIPE,
	30: WASI_EROFS,
	32: WASI_EPIPE,
	34: WASI_ERANGE,
	36: WASI_ENAMETOOLONG,
	38: WASI_ENOSYS,
	39: WASI_ENOTEMPTY,
	40: WASI_ELOOP,
	88: WASI_ENOTSOCK,
	95: WASI_ENOTSUP,
	98: WASI_EADDRINUSE,
	99: WASI_EADDRNOTAVAIL,
	103: WASI_ECONNABORTED,
	104: WASI_ECONNRESET,
	107: WASI_ENOTCONN,
	110: WASI_ETIMEDOUT,
	111: WASI_ECONNREFUSED,
};

function toWasiErrno(linuxErr: number): number {
	const e = linuxErr < 0 ? -linuxErr : linuxErr;
	return LINUX_TO_WASI_ERRNO[e] ?? WASI_EIO;
}

// WASI filetypes
const FILETYPE_UNKNOWN = 0;
const FILETYPE_BLOCK_DEVICE = 1;
const FILETYPE_CHARACTER_DEVICE = 2;
const FILETYPE_DIRECTORY = 3;
const FILETYPE_REGULAR_FILE = 4;
const FILETYPE_SOCKET_STREAM = 6;
const FILETYPE_SYMBOLIC_LINK = 7;

function modeToWasiFiletype(mode: number): number {
	switch (mode & 0o170000) {
		case 0o060000: return FILETYPE_BLOCK_DEVICE;
		case 0o020000: return FILETYPE_CHARACTER_DEVICE;
		case 0o040000: return FILETYPE_DIRECTORY;
		case 0o100000: return FILETYPE_REGULAR_FILE;
		case 0o120000: return FILETYPE_SYMBOLIC_LINK;
		case 0o140000: return FILETYPE_SOCKET_STREAM;
		default: return FILETYPE_UNKNOWN;
	}
}

function direntTypeToWasi(dt: number): number {
	switch (dt) {
		case 4: return FILETYPE_DIRECTORY;
		case 8: return FILETYPE_REGULAR_FILE;
		case 10: return FILETYPE_SYMBOLIC_LINK;
		case 2: return FILETYPE_CHARACTER_DEVICE;
		case 6: return FILETYPE_BLOCK_DEVICE;
		case 12: return FILETYPE_SOCKET_STREAM;
		default: return FILETYPE_UNKNOWN;
	}
}

const ALL_RIGHTS = 0x1fffffffn;

// Internal symbols matching Node.js's `lib/wasi.js` so `@emnapi/wasi-threads` works natively
const kInstance = Symbol("kInstance");
const kSetMemory = Symbol("kSetMemory");
const kStarted = Symbol("kStarted");

class WasiExitError extends Error {
	code: number;
	constructor(code: number) {
		super(`WASI proc_exit(${code})`);
		this.code = code;
	}
}

interface WasiFdEntry {
	hostFd: number;
	/** Host/guest absolute path for preopened dirs or opened files/dirs */
	hostPath: string;
	/** Virtual preopen name (set only on preopened directories) */
	preopenName?: string;
	isDir: boolean;
	isStdio?: boolean;
	fdflags: number;
	cachedDir?: DirEntryRaw[];
}

export interface WasiOptions {
	version?: "preview1" | "unstable";
	args?: string[];
	env?: Record<string, string | undefined>;
	preopens?: Record<string, string>;
	returnOnExit?: boolean;
	stdin?: number;
	stdout?: number;
	stderr?: number;
}

function joinGuestPath(base: string, rel: string): string {
	let r = rel;
	while (r.startsWith("/")) r = r.slice(1);
	if (!r || r === ".") return base || "/";
	const b = base === "/" ? "" : base.replace(/\/+$/, "");
	return `${b}/${r}`;
}

export function createWasiModule(sys: SyscallClient, proc: { cwd(): string; exit(code?: number): never }): Record<string, unknown> {
	class WASI {
		wasiImport: Record<string, (...args: any[]) => any>;
		[kInstance]: WebAssembly.Instance | undefined = undefined;
		[kStarted] = false;
		[kSetMemory]: (mem: WebAssembly.Memory) => void;

		#memory: WebAssembly.Memory | null = null;
		#args: Uint8Array[];
		#env: Uint8Array[];
		#fds = new Map<number, WasiFdEntry>();
		#nextFd = 3;
		#returnOnExit: boolean;

		constructor(options: WasiOptions = {}) {
			if (options.version !== undefined && options.version !== "preview1" && options.version !== "unstable") {
				throw new Error(`Unsupported WASI version: ${options.version}`);
			}
			this.#returnOnExit = options.returnOnExit ?? true;
			this.#args = (options.args ?? []).map((a) => enc.encode(String(a)));
			const envEntries: Uint8Array[] = [];
			if (options.env) {
				for (const [k, v] of Object.entries(options.env)) {
					if (v !== undefined) envEntries.push(enc.encode(`${k}=${v}`));
				}
			}
			this.#env = envEntries;

			// Standard descriptors 0, 1, 2
			const stdinFd = options.stdin ?? 0;
			const stdoutFd = options.stdout ?? 1;
			const stderrFd = options.stderr ?? 2;
			this.#fds.set(0, { hostFd: stdinFd, hostPath: "", isDir: false, isStdio: true, fdflags: 0 });
			this.#fds.set(1, { hostFd: stdoutFd, hostPath: "", isDir: false, isStdio: true, fdflags: 0 });
			this.#fds.set(2, { hostFd: stderrFd, hostPath: "", isDir: false, isStdio: true, fdflags: 0 });

			// Preopened directories
			const preopens = options.preopens ?? {};
			for (const [guestName, rawHostPath] of Object.entries(preopens)) {
				const hostPath = rawHostPath.startsWith("/") ? rawHostPath : joinGuestPath(proc.cwd(), rawHostPath);
				const opened = sys.openat(AT_FDCWD, hostPath, O_RDONLY | O_DIRECTORY, 0);
				const hostFd = opened.err === 0 ? opened.fd : -1;
				const wfd = this.#nextFd++;
				this.#fds.set(wfd, {
					hostFd,
					hostPath,
					preopenName: guestName,
					isDir: true,
					fdflags: 0,
				});
			}

			this[kSetMemory] = (mem: WebAssembly.Memory) => {
				this.#memory = mem;
			};

			const dv = (): DataView => {
				if (!this.#memory) throw new Error("WASI memory not initialized");
				return new DataView(this.#memory.buffer);
			};
			const u8 = (): Uint8Array => {
				if (!this.#memory) throw new Error("WASI memory not initialized");
				return new Uint8Array(this.#memory.buffer);
			};

			const readStr = (ptr: number, len: number): string => {
				const bytes = u8().subarray(ptr, ptr + len);
				// Copy out if backed by SharedArrayBuffer (TextDecoder rejects SAB views)
				const copy = bytes.buffer instanceof SharedArrayBuffer ? bytes.slice() : bytes;
				return dec.decode(copy);
			};

			const writeFilestat = (bufPtr: number, st: RawStat): void => {
				const d = dv();
				d.setBigUint64(bufPtr + 0, st.dev, true);
				d.setBigUint64(bufPtr + 8, st.ino, true);
				d.setUint8(bufPtr + 16, modeToWasiFiletype(st.mode));
				// 7 bytes padding
				d.setBigUint64(bufPtr + 24, st.nlink, true);
				d.setBigUint64(bufPtr + 32, st.size, true);
				d.setBigUint64(bufPtr + 40, st.atimeNs, true);
				d.setBigUint64(bufPtr + 48, st.mtimeNs, true);
				d.setBigUint64(bufPtr + 56, st.ctimeNs, true);
			};

			const resolvePath = (dirfd: number, pathPtr: number, pathLen: number): { err: number; fullPath: string } => {
				const dir = this.#fds.get(dirfd);
				if (!dir || !dir.isDir) return { err: WASI_EBADF, fullPath: "" };
				const rel = readStr(pathPtr, pathLen);
				return { err: WASI_ESUCCESS, fullPath: joinGuestPath(dir.hostPath, rel) };
			};

			const allocFd = (entry: WasiFdEntry): number => {
				const wfd = this.#nextFd++;
				this.#fds.set(wfd, entry);
				return wfd;
			};

			const imports: Record<string, (...args: any[]) => any> = {
				args_sizes_get: (argcPtr: number, argvBufSizePtr: number): number => {
					const d = dv();
					d.setUint32(argcPtr, this.#args.length, true);
					let total = 0;
					for (const a of this.#args) total += a.length + 1;
					d.setUint32(argvBufSizePtr, total, true);
					return WASI_ESUCCESS;
				},
				args_get: (argvPtr: number, argvBufPtr: number): number => {
					const d = dv();
					const mem = u8();
					let bufOff = argvBufPtr;
					for (let i = 0; i < this.#args.length; i++) {
						d.setUint32(argvPtr + i * 4, bufOff, true);
						const a = this.#args[i]!;
						mem.set(a, bufOff);
						mem[bufOff + a.length] = 0;
						bufOff += a.length + 1;
					}
					return WASI_ESUCCESS;
				},
				environ_sizes_get: (envcPtr: number, envBufSizePtr: number): number => {
					const d = dv();
					d.setUint32(envcPtr, this.#env.length, true);
					let total = 0;
					for (const e of this.#env) total += e.length + 1;
					d.setUint32(envBufSizePtr, total, true);
					return WASI_ESUCCESS;
				},
				environ_get: (envPtr: number, envBufPtr: number): number => {
					const d = dv();
					const mem = u8();
					let bufOff = envBufPtr;
					for (let i = 0; i < this.#env.length; i++) {
						d.setUint32(envPtr + i * 4, bufOff, true);
						const e = this.#env[i]!;
						mem.set(e, bufOff);
						mem[bufOff + e.length] = 0;
						bufOff += e.length + 1;
					}
					return WASI_ESUCCESS;
				},
				clock_res_get: (clockId: number, resPtr: number): number => {
					if (clockId < 0 || clockId > 3) return WASI_EINVAL;
					dv().setBigUint64(resPtr, 1000n, true);
					return WASI_ESUCCESS;
				},
				clock_time_get: (clockId: number, _precision: bigint, timePtr: number): number => {
					let ns: bigint;
					if (clockId === 0) {
						ns = BigInt(Math.trunc(Date.now())) * 1000000n;
					} else if (clockId === 1 || clockId === 2 || clockId === 3) {
						ns = BigInt(Math.trunc(performance.now() * 1000)) * 1000n;
					} else {
						return WASI_EINVAL;
					}
					dv().setBigUint64(timePtr, ns, true);
					return WASI_ESUCCESS;
				},
				random_get: (bufPtr: number, bufLen: number): number => {
					const mem = u8();
					// crypto.getRandomValues caps at 65536 bytes and rejects SharedArrayBuffer views
					const tmp = new Uint8Array(Math.min(bufLen, 65536));
					let off = 0;
					while (off < bufLen) {
						const n = Math.min(tmp.length, bufLen - off);
						const sub = tmp.subarray(0, n);
						crypto.getRandomValues(sub);
						mem.set(sub, bufPtr + off);
						off += n;
					}
					return WASI_ESUCCESS;
				},
				sched_yield: (): number => WASI_ESUCCESS,
				proc_exit: (code: number): never => {
					throw new WasiExitError(code >>> 0);
				},
				proc_raise: (_sig: number): number => WASI_ENOSYS,

				fd_prestat_get: (fd: number, bufPtr: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.preopenName === undefined) return WASI_EBADF;
					const d = dv();
					d.setUint8(bufPtr, 0); // __WASI_PREOPENTYPE_DIR
					d.setUint32(bufPtr + 4, enc.encode(entry.preopenName).length, true);
					return WASI_ESUCCESS;
				},
				fd_prestat_dir_name: (fd: number, pathPtr: number, pathLen: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.preopenName === undefined) return WASI_EBADF;
					const bytes = enc.encode(entry.preopenName);
					if (pathLen < bytes.length) return WASI_ENAMETOOLONG;
					u8().set(bytes, pathPtr);
					return WASI_ESUCCESS;
				},
				fd_fdstat_get: (fd: number, bufPtr: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry) return WASI_EBADF;
					let filetype = entry.isDir ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE;
					if (entry.isStdio) {
						filetype = sys.isatty(entry.hostFd) ? FILETYPE_CHARACTER_DEVICE : FILETYPE_REGULAR_FILE;
					} else if (entry.hostFd >= 0) {
						const st = sys.fstat(entry.hostFd);
						if (!st.err && st.stat) filetype = modeToWasiFiletype(st.stat.mode);
					}
					const d = dv();
					d.setUint8(bufPtr + 0, filetype);
					d.setUint16(bufPtr + 2, entry.fdflags, true);
					d.setBigUint64(bufPtr + 8, ALL_RIGHTS, true);
					d.setBigUint64(bufPtr + 16, ALL_RIGHTS, true);
					return WASI_ESUCCESS;
				},
				fd_fdstat_set_flags: (fd: number, flags: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry) return WASI_EBADF;
					entry.fdflags = flags;
					return WASI_ESUCCESS;
				},
				fd_fdstat_set_rights: (fd: number, _base: bigint, _inheriting: bigint): number => {
					return this.#fds.has(fd) ? WASI_ESUCCESS : WASI_EBADF;
				},
				fd_filestat_get: (fd: number, bufPtr: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry) return WASI_EBADF;
					const st = entry.hostFd >= 0 ? sys.fstat(entry.hostFd) : sys.statat(AT_FDCWD, entry.hostPath, 0);
					if (st.err || !st.stat) return toWasiErrno(st.err || 9);
					writeFilestat(bufPtr, st.stat);
					return WASI_ESUCCESS;
				},
				fd_filestat_set_size: (fd: number, size: bigint): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.hostFd < 0) return WASI_EBADF;
					return toWasiErrno(sys.ftruncate(entry.hostFd, BigInt(size)));
				},
				fd_filestat_set_times: (fd: number, atim: bigint, mtim: bigint, fstFlags: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry) return WASI_EBADF;
					const UTIME_NOW = 0x3fffffffn;
					const UTIME_OMIT = 0x3ffffffen;
					const a = (fstFlags & 2) ? UTIME_NOW : (fstFlags & 1) ? BigInt(atim) : UTIME_OMIT;
					const m = (fstFlags & 8) ? UTIME_NOW : (fstFlags & 4) ? BigInt(mtim) : UTIME_OMIT;
					return toWasiErrno(sys.utimens(entry.hostFd, entry.hostFd >= 0 ? "" : entry.hostPath, a, m, false));
				},
				fd_read: (fd: number, iovsPtr: number, iovsLen: number, nreadPtr: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.hostFd < 0) return WASI_EBADF;
					const d = dv();
					const mem = u8();
					let total = 0;
					for (let i = 0; i < iovsLen; i++) {
						const ptr = d.getUint32(iovsPtr + i * 8, true);
						const len = d.getUint32(iovsPtr + i * 8 + 4, true);
						if (len === 0) continue;
						const r = sys.read(entry.hostFd, len);
						if (r.err) {
							if (total > 0) break;
							return toWasiErrno(r.err);
						}
						mem.set(r.data, ptr);
						total += r.data.length;
						if (r.data.length < len) break;
					}
					d.setUint32(nreadPtr, total, true);
					return WASI_ESUCCESS;
				},
				fd_pread: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nreadPtr: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.hostFd < 0) return WASI_EBADF;
					const d = dv();
					const mem = u8();
					let off = BigInt(offset);
					let total = 0;
					for (let i = 0; i < iovsLen; i++) {
						const ptr = d.getUint32(iovsPtr + i * 8, true);
						const len = d.getUint32(iovsPtr + i * 8 + 4, true);
						if (len === 0) continue;
						const r = sys.pread(entry.hostFd, len, off);
						if (r.err) {
							if (total > 0) break;
							return toWasiErrno(r.err);
						}
						mem.set(r.data, ptr);
						total += r.data.length;
						off += BigInt(r.data.length);
						if (r.data.length < len) break;
					}
					d.setUint32(nreadPtr, total, true);
					return WASI_ESUCCESS;
				},
				fd_write: (fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.hostFd < 0) return WASI_EBADF;
					const d = dv();
					const mem = u8();
					let total = 0;
					for (let i = 0; i < iovsLen; i++) {
						const ptr = d.getUint32(iovsPtr + i * 8, true);
						const len = d.getUint32(iovsPtr + i * 8 + 4, true);
						if (len === 0) continue;
						const chunk = mem.slice(ptr, ptr + len);
						const w = sys.write(entry.hostFd, chunk);
						if (w.err) {
							if (total > 0) break;
							return toWasiErrno(w.err);
						}
						total += w.n;
						if (w.n < len) break;
					}
					d.setUint32(nwrittenPtr, total, true);
					return WASI_ESUCCESS;
				},
				fd_pwrite: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nwrittenPtr: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.hostFd < 0) return WASI_EBADF;
					const d = dv();
					const mem = u8();
					let off = BigInt(offset);
					let total = 0;
					for (let i = 0; i < iovsLen; i++) {
						const ptr = d.getUint32(iovsPtr + i * 8, true);
						const len = d.getUint32(iovsPtr + i * 8 + 4, true);
						if (len === 0) continue;
						const chunk = mem.slice(ptr, ptr + len);
						const w = sys.pwrite(entry.hostFd, chunk, off);
						if (w.err) {
							if (total > 0) break;
							return toWasiErrno(w.err);
						}
						total += w.n;
						off += BigInt(w.n);
						if (w.n < len) break;
					}
					d.setUint32(nwrittenPtr, total, true);
					return WASI_ESUCCESS;
				},
				fd_seek: (fd: number, offset: bigint, whence: number, newOffsetPtr: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.hostFd < 0) return WASI_EBADF;
					const r = sys.lseek(entry.hostFd, BigInt(offset), whence);
					if (r.err) return toWasiErrno(r.err);
					dv().setBigUint64(newOffsetPtr, r.pos, true);
					return WASI_ESUCCESS;
				},
				fd_tell: (fd: number, offsetPtr: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.hostFd < 0) return WASI_EBADF;
					const r = sys.lseek(entry.hostFd, 0n, 1 /* SEEK_CUR */);
					if (r.err) return toWasiErrno(r.err);
					dv().setBigUint64(offsetPtr, r.pos, true);
					return WASI_ESUCCESS;
				},
				fd_close: (fd: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry) return WASI_EBADF;
					this.#fds.delete(fd);
					if (!entry.isStdio && entry.hostFd >= 0) {
						return toWasiErrno(sys.close(entry.hostFd));
					}
					return WASI_ESUCCESS;
				},
				fd_sync: (fd: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.hostFd < 0) return WASI_EBADF;
					return toWasiErrno(sys.fsync(entry.hostFd, false));
				},
				fd_datasync: (fd: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.hostFd < 0) return WASI_EBADF;
					return toWasiErrno(sys.fsync(entry.hostFd, true));
				},
				fd_advise: (fd: number): number => (this.#fds.has(fd) ? WASI_ESUCCESS : WASI_EBADF),
				fd_allocate: (fd: number, offset: bigint, len: bigint): number => {
					const entry = this.#fds.get(fd);
					if (!entry || entry.hostFd < 0) return WASI_EBADF;
					const st = sys.fstat(entry.hostFd);
					if (st.err || !st.stat) return toWasiErrno(st.err || 9);
					const end = BigInt(offset) + BigInt(len);
					if (end > st.stat.size) return toWasiErrno(sys.ftruncate(entry.hostFd, end));
					return WASI_ESUCCESS;
				},
				fd_readdir: (fd: number, bufPtr: number, bufLen: number, cookie: bigint, bufUsedPtr: number): number => {
					const entry = this.#fds.get(fd);
					if (!entry || !entry.isDir) return WASI_EBADF;
					const startIdx = Number(cookie);
					if (startIdx === 0 || !entry.cachedDir) {
						const r = sys.readdir(entry.hostPath);
						if (r.err) return toWasiErrno(r.err);
						entry.cachedDir = r.entries;
					}
					const entries = entry.cachedDir;
					const d = dv();
					const mem = u8();
					let used = 0;
					for (let i = startIdx; i < entries.length; i++) {
						const item = entries[i]!;
						const nameBytes = enc.encode(item.name);
						if (used + 24 > bufLen) {
							used = bufLen;
							break;
						}
						d.setBigUint64(bufPtr + used + 0, BigInt(i + 1), true); // d_next
						d.setBigUint64(bufPtr + used + 8, BigInt(i + 1), true); // d_ino
						d.setUint32(bufPtr + used + 16, nameBytes.length, true); // d_namlen
						d.setUint8(bufPtr + used + 20, direntTypeToWasi(item.type)); // d_type
						const avail = Math.min(nameBytes.length, bufLen - (used + 24));
						mem.set(nameBytes.subarray(0, avail), bufPtr + used + 24);
						used += 24 + avail;
						if (used >= bufLen || avail < nameBytes.length) {
							used = bufLen;
							break;
						}
					}
					d.setUint32(bufUsedPtr, used, true);
					return WASI_ESUCCESS;
				},
				fd_renumber: (from: number, to: number): number => {
					const entry = this.#fds.get(from);
					if (!entry) return WASI_EBADF;
					const prev = this.#fds.get(to);
					if (prev && !prev.isStdio && prev.hostFd >= 0) sys.close(prev.hostFd);
					this.#fds.set(to, entry);
					this.#fds.delete(from);
					return WASI_ESUCCESS;
				},

				path_open: (
					dirfd: number,
					dirflags: number,
					pathPtr: number,
					pathLen: number,
					oflags: number,
					fsRightsBase: bigint,
					_fsRightsInheriting: bigint,
					fdflags: number,
					openedFdPtr: number,
				): number => {
					const res = resolvePath(dirfd, pathPtr, pathLen);
					if (res.err) return res.err;
					const rights = BigInt(fsRightsBase);
					const wantWrite = (rights & (0x40n /* FD_WRITE */ | 0x400000n /* FD_FILESTAT_SET_SIZE */ | 0x100n /* FD_ALLOCATE */)) !== 0n;
					const wantRead = (rights & (0x2n /* FD_READ */ | 0x4000n /* FD_READDIR */)) !== 0n;
					let flags = 0;
					if (oflags & 2 /* O_DIRECTORY */) {
						flags |= O_RDONLY | O_DIRECTORY;
					} else if (wantRead && wantWrite) {
						flags |= O_RDWR;
					} else if (wantWrite) {
						flags |= O_WRONLY;
					} else {
						flags |= O_RDONLY;
					}
					if (oflags & 1) flags |= O_CREAT;
					if (oflags & 4) flags |= O_EXCL;
					if (oflags & 8) flags |= O_TRUNC;
					if (fdflags & 1) flags |= O_APPEND;
					if (fdflags & 8) flags |= O_NONBLOCK;
					if (!(dirflags & 1)) flags |= 0x20000; // O_NOFOLLOW on Linux generic/arm64/wasm64

					const opened = sys.openat(AT_FDCWD, res.fullPath, flags, 0o666);
					if (opened.err) return toWasiErrno(opened.err);
					let isDir = (oflags & 2) !== 0;
					if (!isDir) {
						const st = sys.fstat(opened.fd);
						if (!st.err && st.stat) isDir = (st.stat.mode & 0o170000) === 0o040000;
					}
					const wfd = allocFd({
						hostFd: opened.fd,
						hostPath: res.fullPath,
						isDir,
						fdflags,
					});
					dv().setUint32(openedFdPtr, wfd, true);
					return WASI_ESUCCESS;
				},
				path_filestat_get: (dirfd: number, flags: number, pathPtr: number, pathLen: number, bufPtr: number): number => {
					const res = resolvePath(dirfd, pathPtr, pathLen);
					if (res.err) return res.err;
					const st = sys.statat(AT_FDCWD, res.fullPath, (flags & 1) ? 0 : AT_SYMLINK_NOFOLLOW);
					if (st.err || !st.stat) return toWasiErrno(st.err || 2);
					writeFilestat(bufPtr, st.stat);
					return WASI_ESUCCESS;
				},
				path_filestat_set_times: (dirfd: number, flags: number, pathPtr: number, pathLen: number, atim: bigint, mtim: bigint, fstFlags: number): number => {
					const res = resolvePath(dirfd, pathPtr, pathLen);
					if (res.err) return res.err;
					const UTIME_NOW = 0x3fffffffn;
					const UTIME_OMIT = 0x3ffffffen;
					const a = (fstFlags & 2) ? UTIME_NOW : (fstFlags & 1) ? BigInt(atim) : UTIME_OMIT;
					const m = (fstFlags & 8) ? UTIME_NOW : (fstFlags & 4) ? BigInt(mtim) : UTIME_OMIT;
					return toWasiErrno(sys.utimens(AT_FDCWD, res.fullPath, a, m, !(flags & 1)));
				},
				path_create_directory: (dirfd: number, pathPtr: number, pathLen: number): number => {
					const res = resolvePath(dirfd, pathPtr, pathLen);
					if (res.err) return res.err;
					return toWasiErrno(sys.mkdir(res.fullPath, 0o777, false));
				},
				path_remove_directory: (dirfd: number, pathPtr: number, pathLen: number): number => {
					const res = resolvePath(dirfd, pathPtr, pathLen);
					if (res.err) return res.err;
					return toWasiErrno(sys.rm(res.fullPath, 1 /* rmdir */));
				},
				path_unlink_file: (dirfd: number, pathPtr: number, pathLen: number): number => {
					const res = resolvePath(dirfd, pathPtr, pathLen);
					if (res.err) return res.err;
					return toWasiErrno(sys.rm(res.fullPath, 0 /* unlink */));
				},
				path_rename: (oldFd: number, oldPathPtr: number, oldPathLen: number, newFd: number, newPathPtr: number, newPathLen: number): number => {
					const r1 = resolvePath(oldFd, oldPathPtr, oldPathLen);
					if (r1.err) return r1.err;
					const r2 = resolvePath(newFd, newPathPtr, newPathLen);
					if (r2.err) return r2.err;
					return toWasiErrno(sys.rename(r1.fullPath, r2.fullPath));
				},
				path_symlink: (oldPathPtr: number, oldPathLen: number, dirfd: number, newPathPtr: number, newPathLen: number): number => {
					const target = readStr(oldPathPtr, oldPathLen);
					const r2 = resolvePath(dirfd, newPathPtr, newPathLen);
					if (r2.err) return r2.err;
					return toWasiErrno(sys.symlink(target, r2.fullPath));
				},
				path_readlink: (dirfd: number, pathPtr: number, pathLen: number, bufPtr: number, bufLen: number, bufUsedPtr: number): number => {
					const res = resolvePath(dirfd, pathPtr, pathLen);
					if (res.err) return res.err;
					const r = sys.readlink(res.fullPath);
					if (r.err) return toWasiErrno(r.err);
					const bytes = enc.encode(r.target);
					const n = Math.min(bytes.length, bufLen);
					u8().set(bytes.subarray(0, n), bufPtr);
					dv().setUint32(bufUsedPtr, n, true);
					return WASI_ESUCCESS;
				},
				path_link: (oldFd: number, _oldFlags: number, oldPathPtr: number, oldPathLen: number, newFd: number, newPathPtr: number, newPathLen: number): number => {
					const r1 = resolvePath(oldFd, oldPathPtr, oldPathLen);
					if (r1.err) return r1.err;
					const r2 = resolvePath(newFd, newPathPtr, newPathLen);
					if (r2.err) return r2.err;
					return toWasiErrno(sys.link(r1.fullPath, r2.fullPath));
				},
				poll_oneoff: (inPtr: number, outPtr: number, nsubscriptions: number, neventsPtr: number): number => {
					const d = dv();
					if (nsubscriptions === 0) {
						d.setUint32(neventsPtr, 0, true);
						return WASI_ESUCCESS;
					}
					let minSleepMs = Infinity;
					let clockIdx = -1;
					const fdSubs: Array<{ subIdx: number; userdata: bigint; type: number; hostFd: number; events: number }> = [];
					const clockSubs: Array<{ userdata: bigint; timeoutMs: number }> = [];

					for (let i = 0; i < nsubscriptions; i++) {
						const base = inPtr + i * 48;
						const userdata = d.getBigUint64(base + 0, true);
						const tag = d.getUint8(base + 8);
						if (tag === 0) {
							const clockId = d.getUint32(base + 16, true);
							const timeoutNs = d.getBigUint64(base + 24, true);
							const subflags = d.getUint16(base + 40, true);
							let relMs: number;
							if (subflags & 1 /* ABSTIME */) {
								const nowNs = clockId === 0
									? BigInt(Math.trunc(Date.now())) * 1000000n
									: BigInt(Math.trunc(performance.now() * 1000)) * 1000n;
								relMs = timeoutNs > nowNs ? Number((timeoutNs - nowNs) / 1000000n) : 0;
							} else {
								relMs = Number(timeoutNs / 1000000n);
							}
							clockSubs.push({ userdata, timeoutMs: Math.max(0, relMs) });
							if (relMs < minSleepMs) {
								minSleepMs = relMs;
								clockIdx = clockSubs.length - 1;
							}
						} else if (tag === 1 || tag === 2) {
							const wfd = d.getUint32(base + 16, true);
							const entry = this.#fds.get(wfd);
							fdSubs.push({
								subIdx: i,
								userdata,
								type: tag,
								hostFd: entry ? entry.hostFd : -1,
								events: tag === 1 ? 1 /* POLLIN */ : 4 /* POLLOUT */,
							});
						}
					}

					let outCount = 0;
					if (fdSubs.length > 0) {
						const timeoutMs = Number.isFinite(minSleepMs) ? Math.min(minSleepMs, 60000) : -1;
						const p = sys.poll(fdSubs.map((s) => ({ fd: s.hostFd, events: s.events })), timeoutMs);
						if (!p.err) {
							for (let i = 0; i < fdSubs.length; i++) {
								const rev = p.revents[i] ?? 0;
								if (rev !== 0) {
									const ebase = outPtr + outCount * 32;
									d.setBigUint64(ebase + 0, fdSubs[i]!.userdata, true);
									d.setUint16(ebase + 8, WASI_ESUCCESS, true);
									d.setUint8(ebase + 10, fdSubs[i]!.type);
									d.setBigUint64(ebase + 16, 1n, true);
									d.setUint16(ebase + 24, (rev & 0x10 /* POLLHUP */) ? 1 : 0, true);
									outCount++;
								}
							}
						}
					}
					if (outCount === 0 && clockIdx >= 0) {
						const c = clockSubs[clockIdx]!;
						if (fdSubs.length === 0 && c.timeoutMs > 0) sys.sleepSync(c.timeoutMs);
						const ebase = outPtr + outCount * 32;
						d.setBigUint64(ebase + 0, c.userdata, true);
						d.setUint16(ebase + 8, WASI_ESUCCESS, true);
						d.setUint8(ebase + 10, 0);
						outCount++;
					}
					d.setUint32(neventsPtr, outCount, true);
					return WASI_ESUCCESS;
				},
				sock_accept: (): number => WASI_ENOSYS,
				sock_recv: (): number => WASI_ENOSYS,
				sock_send: (): number => WASI_ENOSYS,
				sock_shutdown: (): number => WASI_ENOSYS,
			};

			this.wasiImport = Object.assign(Object.create(null), imports);
		}

		getImportObject(): { wasi_snapshot_preview1: Record<string, (...args: any[]) => any> } {
			return Object.assign(Object.create(null), { wasi_snapshot_preview1: this.wasiImport });
		}

		start(instance: WebAssembly.Instance): number {
			if (this[kStarted]) throw new Error("WASI instance has already started");
			this[kStarted] = true;
			this[kInstance] = instance;
			const exports = instance.exports as Record<string, unknown>;
			if (exports.memory instanceof WebAssembly.Memory) {
				this[kSetMemory](exports.memory);
			}
			const startFn = exports._start;
			if (typeof startFn !== "function") {
				throw new TypeError("WebAssembly.Instance exports._start is not a function");
			}
			try {
				(startFn as () => void)();
				return 0;
			} catch (err) {
				if (err instanceof WasiExitError) {
					if (this.#returnOnExit) return err.code;
					proc.exit(err.code);
				}
				throw err;
			}
		}

		initialize(instance: WebAssembly.Instance): void {
			if (this[kStarted]) throw new Error("WASI instance has already started");
			this[kStarted] = true;
			this[kInstance] = instance;
			const exports = instance.exports as Record<string, unknown>;
			if (exports.memory instanceof WebAssembly.Memory) {
				this[kSetMemory](exports.memory);
			}
			const initFn = exports._initialize;
			if (typeof initFn === "function") {
				(initFn as () => void)();
			}
		}
	}

	return { WASI, default: { WASI } };
}
