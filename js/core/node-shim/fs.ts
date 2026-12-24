// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js `node:fs` and `node:fs/promises` backed by real guest Linux
// syscalls (including real Linux `inotify` for `fs.watch()`).

import {
	AT_FDCWD, AT_SYMLINK_NOFOLLOW, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLRDHUP,
	O_APPEND, O_CREAT, O_EXCL, O_NONBLOCK, O_RDONLY, O_RDWR, O_SYNC, O_TRUNC, O_WRONLY,
} from "../js-protocol.ts";
import { ShimBuffer, type BufferEncoding } from "./buffer.ts";
import { checkErr, makeErrnoError } from "./errors.ts";
import { EventEmitter } from "./events.ts";
import { Readable, Writable } from "./stream.ts";
import type { EventLoop, RawStat, SyscallClient } from "./syscall.ts";

const utf8Dec = new TextDecoder();

// Linux inotify event masks
const IN_MODIFY = 0x00000002;
const IN_ATTRIB = 0x00000004;
const IN_CLOSE_WRITE = 0x00000008;
const IN_MOVED_FROM = 0x00000040;
const IN_MOVED_TO = 0x00000080;
const IN_CREATE = 0x00000100;
const IN_DELETE = 0x00000200;
const IN_DELETE_SELF = 0x00000400;
const IN_MOVE_SELF = 0x00000800;

export const FS_CONSTANTS = {
	F_OK: 0,
	R_OK: 4,
	W_OK: 2,
	X_OK: 1,
	O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_EXCL, O_TRUNC, O_APPEND, O_NONBLOCK, O_SYNC,
	COPYFILE_EXCL: 1,
	COPYFILE_FICLONE: 2,
	COPYFILE_FICLONE_FORCE: 4,
	S_IFMT: 0o170000,
	S_IFREG: 0o100000,
	S_IFDIR: 0o040000,
	S_IFCHR: 0o020000,
	S_IFBLK: 0o060000,
	S_IFIFO: 0o010000,
	S_IFLNK: 0o120000,
	S_IFSOCK: 0o140000,
};

export class Stats {
	dev: number;
	ino: number;
	mode: number;
	nlink: number;
	uid: number;
	gid: number;
	rdev: number;
	size: number;
	blksize: number;
	blocks: number;
	atimeMs: number;
	mtimeMs: number;
	ctimeMs: number;
	birthtimeMs: number;
	atime: Date;
	mtime: Date;
	ctime: Date;
	birthtime: Date;

	constructor(raw: RawStat) {
		this.dev = Number(raw.dev);
		this.ino = Number(raw.ino);
		this.mode = raw.mode;
		this.nlink = Number(raw.nlink);
		this.uid = raw.uid;
		this.gid = raw.gid;
		this.rdev = Number(raw.rdev);
		this.size = Number(raw.size);
		this.blksize = Number(raw.blksize);
		this.blocks = Number(raw.blocks);
		this.atimeMs = Number(raw.atimeNs) / 1e6;
		this.mtimeMs = Number(raw.mtimeNs) / 1e6;
		this.ctimeMs = Number(raw.ctimeNs) / 1e6;
		this.birthtimeMs = this.ctimeMs;
		this.atime = new Date(this.atimeMs);
		this.mtime = new Date(this.mtimeMs);
		this.ctime = new Date(this.ctimeMs);
		this.birthtime = new Date(this.birthtimeMs);
	}

	isFile(): boolean { return (this.mode & 0o170000) === 0o100000; }
	isDirectory(): boolean { return (this.mode & 0o170000) === 0o040000; }
	isSymbolicLink(): boolean { return (this.mode & 0o170000) === 0o120000; }
	isBlockDevice(): boolean { return (this.mode & 0o170000) === 0o060000; }
	isCharacterDevice(): boolean { return (this.mode & 0o170000) === 0o020000; }
	isFIFO(): boolean { return (this.mode & 0o170000) === 0o010000; }
	isSocket(): boolean { return (this.mode & 0o170000) === 0o140000; }
}

export class BigIntStats {
	dev: bigint;
	ino: bigint;
	mode: bigint;
	nlink: bigint;
	uid: bigint;
	gid: bigint;
	rdev: bigint;
	size: bigint;
	blksize: bigint;
	blocks: bigint;
	atimeMs: bigint;
	mtimeMs: bigint;
	ctimeMs: bigint;
	birthtimeMs: bigint;
	atimeNs: bigint;
	mtimeNs: bigint;
	ctimeNs: bigint;
	birthtimeNs: bigint;
	atime: Date;
	mtime: Date;
	ctime: Date;
	birthtime: Date;

	constructor(raw: RawStat) {
		this.dev = BigInt(raw.dev);
		this.ino = BigInt(raw.ino);
		this.mode = BigInt(raw.mode);
		this.nlink = BigInt(raw.nlink);
		this.uid = BigInt(raw.uid);
		this.gid = BigInt(raw.gid);
		this.rdev = BigInt(raw.rdev);
		this.size = BigInt(raw.size);
		this.blksize = BigInt(raw.blksize);
		this.blocks = BigInt(raw.blocks);
		this.atimeNs = raw.atimeNs;
		this.mtimeNs = raw.mtimeNs;
		this.ctimeNs = raw.ctimeNs;
		this.birthtimeNs = raw.ctimeNs;
		this.atimeMs = raw.atimeNs / 1_000_000n;
		this.mtimeMs = raw.mtimeNs / 1_000_000n;
		this.ctimeMs = raw.ctimeNs / 1_000_000n;
		this.birthtimeMs = this.ctimeMs;
		this.atime = new Date(Number(this.atimeMs));
		this.mtime = new Date(Number(this.mtimeMs));
		this.ctime = new Date(Number(this.ctimeMs));
		this.birthtime = new Date(Number(this.birthtimeMs));
	}

	isFile(): boolean { return (Number(this.mode) & 0o170000) === 0o100000; }
	isDirectory(): boolean { return (Number(this.mode) & 0o170000) === 0o040000; }
	isSymbolicLink(): boolean { return (Number(this.mode) & 0o170000) === 0o120000; }
	isBlockDevice(): boolean { return (Number(this.mode) & 0o170000) === 0o060000; }
	isCharacterDevice(): boolean { return (Number(this.mode) & 0o170000) === 0o020000; }
	isFIFO(): boolean { return (Number(this.mode) & 0o170000) === 0o010000; }
	isSocket(): boolean { return (Number(this.mode) & 0o170000) === 0o140000; }
}

export class Dirent {
	name: string;
	parentPath: string;
	path: string;
	#type: number;

	constructor(name: string, type: number, parentPath: string) {
		this.name = name;
		this.#type = type;
		this.parentPath = parentPath;
		this.path = parentPath;
	}

	// Linux DT_* values: DT_FIFO=1, DT_CHR=2, DT_DIR=4, DT_BLK=6, DT_REG=8, DT_LNK=10, DT_SOCK=12
	isFile(): boolean { return this.#type === 8; }
	isDirectory(): boolean { return this.#type === 4; }
	isSymbolicLink(): boolean { return this.#type === 10; }
	isBlockDevice(): boolean { return this.#type === 6; }
	isCharacterDevice(): boolean { return this.#type === 2; }
	isFIFO(): boolean { return this.#type === 1; }
	isSocket(): boolean { return this.#type === 12; }
}

function toPathStr(p: string | URL | Uint8Array): string {
	if (typeof p === "string") return p;
	if (p instanceof URL) return decodeURIComponent(p.pathname);
	if (p instanceof Uint8Array) return utf8Dec.decode(p);
	throw new TypeError(`Invalid path argument: ${typeof p}`);
}

function parseOpenFlags(flags: string | number = "r"): number {
	if (typeof flags === "number") return flags;
	switch (flags) {
		case "r": return O_RDONLY;
		case "rs":
		case "sr": return O_RDONLY | O_SYNC;
		case "r+": return O_RDWR;
		case "rs+":
		case "sr+": return O_RDWR | O_SYNC;
		case "w": return O_WRONLY | O_CREAT | O_TRUNC;
		case "wx":
		case "xw": return O_WRONLY | O_CREAT | O_EXCL | O_TRUNC;
		case "w+": return O_RDWR | O_CREAT | O_TRUNC;
		case "wx+":
		case "xw+": return O_RDWR | O_CREAT | O_EXCL | O_TRUNC;
		case "a": return O_WRONLY | O_CREAT | O_APPEND;
		case "ax":
		case "xa": return O_WRONLY | O_CREAT | O_EXCL | O_APPEND;
		case "a+": return O_RDWR | O_CREAT | O_APPEND;
		case "ax+":
		case "xa+": return O_RDWR | O_CREAT | O_EXCL | O_APPEND;
		default: throw new Error(`Unknown file open flag: ${flags}`);
	}
}

function toTimeNs(v: number | Date | string): bigint {
	if (v instanceof Date) return BigInt(Math.round(v.getTime())) * 1_000_000n;
	return BigInt(Math.round(Number(v) * 1e9));
}

export function createFsModules(sys: SyscallClient, loop: EventLoop) {
	// ---- Sync implementations ----
	function readFileSync(p: string | URL | number, options?: BufferEncoding | { encoding?: BufferEncoding | null; flag?: string }): ShimBuffer | string {
		const enc = typeof options === "string" ? options : options?.encoding ?? undefined;
		let bytes: Uint8Array;
		if (typeof p === "number") {
			const chunks: Uint8Array[] = [];
			for (;;) {
				const r = sys.read(p, 65536);
				checkErr(r.err, "read");
				if (r.data.length === 0) break;
				chunks.push(r.data);
			}
			bytes = ShimBuffer.concat(chunks);
		} else {
			const pathStr = toPathStr(p);
			const r = sys.readFile(pathStr, 0);
			checkErr(r.err, "open", pathStr);
			bytes = r.data;
		}
		const buf = ShimBuffer.isBuffer(bytes) ? bytes : ShimBuffer.from(bytes);
		return enc ? buf.toString(enc) : buf;
	}

	function writeFileSync(
		p: string | URL | number,
		data: string | Uint8Array | ArrayBufferView,
		options?: BufferEncoding | { encoding?: BufferEncoding; mode?: number; flag?: string | number },
	): void {
		const enc = typeof options === "string" ? options : options?.encoding ?? "utf8";
		const mode = typeof options === "object" && options?.mode !== undefined ? options.mode : 0o666;
		const flag = typeof options === "object" && options?.flag !== undefined ? options.flag : "w";
		const bytes = typeof data === "string"
			? ShimBuffer.from(data, enc)
			: data instanceof Uint8Array
				? data
				: new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
		if (typeof p === "number") {
			let off = 0;
			while (off < bytes.length) {
				const r = sys.write(p, bytes.subarray(off));
				checkErr(r.err, "write");
				off += r.n;
			}
			return;
		}
		const pathStr = toPathStr(p);
		const fl = parseOpenFlags(flag);
		const r = sys.writeFile(pathStr, bytes, fl, mode);
		checkErr(r.err, "open", pathStr);
	}

	function appendFileSync(
		p: string | URL | number,
		data: string | Uint8Array,
		options?: BufferEncoding | { encoding?: BufferEncoding; mode?: number; flag?: string },
	): void {
		const opts = typeof options === "string" ? { encoding: options, flag: "a" } : { ...options, flag: options?.flag ?? "a" };
		writeFileSync(p, data, opts);
	}

	function openSync(p: string | URL, flags: string | number = "r", mode = 0o666): number {
		const pathStr = toPathStr(p);
		const r = sys.openat(AT_FDCWD, pathStr, parseOpenFlags(flags), mode);
		checkErr(r.err, "open", pathStr);
		return r.fd;
	}

	function closeSync(fd: number): void {
		checkErr(sys.close(fd), "close");
	}

	function readSync(fd: number, buffer: Uint8Array, offset: number, length: number, position: number | bigint | null): number {
		const r = position !== null && position !== undefined
			? sys.pread(fd, length, BigInt(position))
			: sys.read(fd, length);
		checkErr(r.err, "read");
		buffer.set(r.data.subarray(0, Math.min(length, r.data.length)), offset);
		return r.data.length;
	}

	function writeSync(fd: number, data: Uint8Array | string, offsetOrPos?: number | null, lengthOrEnc?: number | BufferEncoding, position?: number | null): number {
		let bytes: Uint8Array;
		let pos: number | null = null;
		if (typeof data === "string") {
			pos = typeof offsetOrPos === "number" ? offsetOrPos : null;
			bytes = ShimBuffer.from(data, typeof lengthOrEnc === "string" ? lengthOrEnc : "utf8");
		} else {
			const off = typeof offsetOrPos === "number" ? offsetOrPos : 0;
			const len = typeof lengthOrEnc === "number" ? lengthOrEnc : data.length - off;
			bytes = data.subarray(off, off + len);
			pos = typeof position === "number" ? position : null;
		}
		const r = pos !== null ? sys.pwrite(fd, bytes, BigInt(pos)) : sys.write(fd, bytes);
		checkErr(r.err, "write");
		return r.n;
	}

	function statSync(p: string | URL, opts?: { throwIfNoEntry?: boolean; bigint?: boolean }): Stats | BigIntStats | undefined {
		const pathStr = toPathStr(p);
		const r = sys.statat(AT_FDCWD, pathStr, 0);
		if (r.err === 2 && opts?.throwIfNoEntry === false) return undefined;
		checkErr(r.err, "stat", pathStr);
		return opts?.bigint ? new BigIntStats(r.stat!) : new Stats(r.stat!);
	}

	function lstatSync(p: string | URL, opts?: { throwIfNoEntry?: boolean; bigint?: boolean }): Stats | BigIntStats | undefined {
		const pathStr = toPathStr(p);
		const r = sys.statat(AT_FDCWD, pathStr, AT_SYMLINK_NOFOLLOW);
		if (r.err === 2 && opts?.throwIfNoEntry === false) return undefined;
		checkErr(r.err, "lstat", pathStr);
		return opts?.bigint ? new BigIntStats(r.stat!) : new Stats(r.stat!);
	}

	function fstatSync(fd: number, opts?: { bigint?: boolean }): Stats | BigIntStats {
		const r = sys.fstat(fd);
		checkErr(r.err, "fstat");
		return opts?.bigint ? new BigIntStats(r.stat!) : new Stats(r.stat!);
	}

	function existsSync(p: string | URL): boolean {
		try {
			const pathStr = toPathStr(p);
			return sys.statat(AT_FDCWD, pathStr, 0).err === 0;
		} catch {
			return false;
		}
	}

	function readdirSync(p: string | URL, options?: BufferEncoding | { withFileTypes?: boolean; recursive?: boolean; encoding?: BufferEncoding }): Array<string | Dirent> {
		const pathStr = toPathStr(p);
		const withTypes = typeof options === "object" && !!options?.withFileTypes;
		const recursive = typeof options === "object" && !!options?.recursive;
		const walk = (dir: string, relPrefix: string): Array<string | Dirent> => {
			const r = sys.readdir(dir);
			checkErr(r.err, "scandir", dir);
			const out: Array<string | Dirent> = [];
			for (const e of r.entries) {
				const relName = relPrefix ? `${relPrefix}/${e.name}` : e.name;
				if (withTypes) {
					out.push(new Dirent(e.name, e.type, dir));
				} else {
					out.push(relName);
				}
				if (recursive && e.type === 4) {
					const subDir = dir === "/" ? `/${e.name}` : `${dir}/${e.name}`;
					out.push(...walk(subDir, relName));
				}
			}
			return out;
		};
		return walk(pathStr, "");
	}

	function mkdirSync(p: string | URL, options?: number | { recursive?: boolean; mode?: number }): string | undefined {
		const pathStr = toPathStr(p);
		const mode = typeof options === "number" ? options : (options?.mode ?? 0o777);
		const recursive = typeof options === "object" && !!options?.recursive;
		const err = sys.mkdir(pathStr, mode, recursive);
		checkErr(err, "mkdir", pathStr);
		return recursive ? pathStr : undefined;
	}

	function rmdirSync(p: string | URL, options?: { recursive?: boolean }): void {
		const pathStr = toPathStr(p);
		checkErr(sys.rm(pathStr, options?.recursive ? 2 : 1), "rmdir", pathStr);
	}

	function rmSync(p: string | URL, options?: { recursive?: boolean; force?: boolean }): void {
		const pathStr = toPathStr(p);
		const err = sys.rm(pathStr, options?.recursive ? 2 : 0);
		if (err === 2 && options?.force) return;
		checkErr(err, "rm", pathStr);
	}

	function unlinkSync(p: string | URL): void {
		const pathStr = toPathStr(p);
		checkErr(sys.rm(pathStr, 0), "unlink", pathStr);
	}

	function renameSync(oldPath: string | URL, newPath: string | URL): void {
		const o = toPathStr(oldPath), n = toPathStr(newPath);
		checkErr(sys.rename(o, n), "rename", o, n);
	}

	function copyFileSync(src: string | URL, dst: string | URL, mode = 0): void {
		const s = toPathStr(src), d = toPathStr(dst);
		checkErr(sys.copyFile(s, d, mode), "copyfile", s, d);
	}

	function symlinkSync(target: string | URL, linkPath: string | URL): void {
		const t = toPathStr(target), l = toPathStr(linkPath);
		checkErr(sys.symlink(t, l), "symlink", t, l);
	}

	function linkSync(oldPath: string | URL, newPath: string | URL): void {
		const o = toPathStr(oldPath), n = toPathStr(newPath);
		checkErr(sys.link(o, n), "link", o, n);
	}

	function readlinkSync(p: string | URL): string {
		const pathStr = toPathStr(p);
		const r = sys.readlink(pathStr);
		checkErr(r.err, "readlink", pathStr);
		return r.target;
	}

	function realpathSync(p: string | URL): string {
		const pathStr = toPathStr(p);
		const r = sys.realpath(pathStr);
		checkErr(r.err, "realpath", pathStr);
		return r.resolved;
	}
	(realpathSync as unknown as Record<string, unknown>).native = realpathSync;

	function chmodSync(p: string | URL, mode: number): void {
		const pathStr = toPathStr(p);
		checkErr(sys.chmod(pathStr, mode), "chmod", pathStr);
	}

	function fchmodSync(fd: number, mode: number): void {
		checkErr(sys.fchmod(fd, mode), "fchmod");
	}

	function chownSync(p: string | URL, uid: number, gid: number): void {
		const pathStr = toPathStr(p);
		checkErr(sys.chown(pathStr, uid, gid, false), "chown", pathStr);
	}

	function utimesSync(p: string | URL, atime: number | Date, mtime: number | Date): void {
		const pathStr = toPathStr(p);
		checkErr(sys.utimens(-1, pathStr, toTimeNs(atime), toTimeNs(mtime), false), "utime", pathStr);
	}

	function futimesSync(fd: number, atime: number | Date, mtime: number | Date): void {
		checkErr(sys.utimens(fd, "", toTimeNs(atime), toTimeNs(mtime), false), "futime");
	}

	function accessSync(p: string | URL, mode = 0): void {
		const pathStr = toPathStr(p);
		checkErr(sys.access(pathStr, mode), "access", pathStr);
	}

	function mkdtempSync(prefix: string): string {
		const r = sys.mkdtemp(`${prefix}XXXXXX`);
		checkErr(r.err, "mkdtemp", prefix);
		return r.path;
	}

	function ftruncateSync(fd: number, len = 0): void {
		checkErr(sys.ftruncate(fd, BigInt(len)), "ftruncate");
	}

	function truncateSync(p: string | URL, len = 0): void {
		const pathStr = toPathStr(p);
		checkErr(sys.truncate(pathStr, BigInt(len)), "truncate", pathStr);
	}

	function fsyncSync(fd: number): void {
		checkErr(sys.fsync(fd, false), "fsync");
	}

	function fdatasyncSync(fd: number): void {
		checkErr(sys.fsync(fd, true), "fdatasync");
	}

	function writevSync(fd: number, buffers: ArrayBufferView[], position: number | null = null): number {
		let total = 0;
		let pos = position;
		for (const view of buffers) {
			const u8 = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
			const n = writeSync(fd, u8, 0, u8.byteLength, pos);
			total += n;
			if (pos !== null) pos += n;
		}
		return total;
	}

	function readvSync(fd: number, buffers: ArrayBufferView[], position: number | null = null): number {
		let total = 0;
		let pos = position;
		for (const view of buffers) {
			const u8 = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
			const n = readSync(fd, u8, 0, u8.byteLength, pos);
			total += n;
			if (pos !== null) pos += n;
			if (n < u8.byteLength) break;
		}
		return total;
	}

	function cpSync(src: string | URL, dst: string | URL, opts?: { recursive?: boolean; force?: boolean }): void {
		const s = toPathStr(src), d = toPathStr(dst);
		const st = lstatSync(s)!;
		if (st.isDirectory()) {
			if (!opts?.recursive) throw makeErrnoError(21, "cp", s);
			mkdirSync(d, { recursive: true });
			for (const entry of readdirSync(s) as string[]) {
				cpSync(`${s}/${entry}`, `${d}/${entry}`, opts);
			}
		} else if (st.isSymbolicLink()) {
			const target = readlinkSync(s);
			if (opts?.force !== false) { try { unlinkSync(d); } catch {} }
			symlinkSync(target, d);
		} else {
			copyFileSync(s, d, 0);
		}
	}

	function opendirSync(p: string | URL) {
		const pathStr = toPathStr(p);
		const entries = readdirSync(pathStr, { withFileTypes: true }) as Dirent[];
		let idx = 0;
		return {
			path: pathStr,
			readSync() { return idx < entries.length ? entries[idx++]! : null; },
			async read() { return idx < entries.length ? entries[idx++]! : null; },
			closeSync() { idx = entries.length; },
			async close() { idx = entries.length; },
			async *[Symbol.asyncIterator]() {
				while (idx < entries.length) yield entries[idx++]!;
			},
		};
	}

	function statfsSync(p: string | URL) {
		const pathStr = toPathStr(p);
		const r = sys.statfs(pathStr);
		checkErr(r.err, "statfs", pathStr);
		const s = r.statfs!;
		return {
			type: Number(s.type),
			bsize: Number(s.bsize),
			blocks: Number(s.blocks),
			bfree: Number(s.bfree),
			bavail: Number(s.bavail),
			files: Number(s.files),
			ffree: Number(s.ffree),
		};
	}

	// ---- Real Linux inotify fs.watch() ----
	function watch(
		filename: string | URL,
		optionsOrListener?: { persistent?: boolean; recursive?: boolean; encoding?: BufferEncoding } | ((eventType: string, filename: string | null) => void),
		maybeListener?: (eventType: string, filename: string | null) => void,
	) {
		const pathStr = toPathStr(filename);
		const opts = typeof optionsOrListener === "object" && optionsOrListener ? optionsOrListener : {};
		const listener = typeof optionsOrListener === "function" ? optionsOrListener : maybeListener;
		const persistent = opts.persistent !== false;

		const init = sys.inotifyInit(O_NONBLOCK);
		checkErr(init.err, "inotify_init1", pathStr);
		const ifd = init.fd;
		const mask = IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF;
		const added = sys.inotifyAddWatch(ifd, pathStr, mask);
		if (added.err) {
			sys.close(ifd);
			throw makeErrnoError(added.err, "watch", pathStr);
		}

		const watcher = new EventEmitter() as EventEmitter & { close(): void; ref(): unknown; unref(): unknown };
		let closed = false;
		let refd = false;
		if (listener) watcher.on("change", listener);

		watcher.ref = () => {
			if (!closed && !refd) { refd = true; loop.ref(watcher); }
			return watcher;
		};
		watcher.unref = () => {
			if (refd) { refd = false; loop.unref(watcher); }
			return watcher;
		};
		watcher.close = () => {
			if (closed) return;
			closed = true;
			if (refd) { refd = false; loop.unref(watcher); }
			loop.unwatchFd(ifd);
			sys.close(ifd);
			watcher.emit("close");
		};

		if (persistent) watcher.ref();

		loop.watchFd(ifd, EPOLLIN | EPOLLONESHOT, () => {
			if (closed) return;
			for (;;) {
				const r = sys.read(ifd, 16384);
				if (r.err === 11) break; // EAGAIN
				if (r.err || r.data.length === 0) break;
				const dv = new DataView(r.data.buffer, r.data.byteOffset, r.data.byteLength);
				let off = 0;
				// struct inotify_event: i32 wd, u32 mask, u32 cookie, u32 len, char name[len]
				while (off + 16 <= r.data.length) {
					const evMask = dv.getUint32(off + 4, true);
					const nameLen = dv.getUint32(off + 12, true);
					off += 16;
					let name: string | null = null;
					if (nameLen > 0 && off + nameLen <= r.data.length) {
						let end = off;
						while (end < off + nameLen && r.data[end] !== 0) end++;
						if (end > off) name = utf8Dec.decode(r.data.subarray(off, end));
					}
					off += nameLen;
					const eventType = (evMask & (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF))
						? "rename"
						: "change";
					watcher.emit("change", eventType, name);
				}
			}
			if (!closed) loop.rearmFd(ifd, EPOLLIN | EPOLLONESHOT);
		});

		return watcher;
	}

	// ---- Streams ----
	function createReadStream(p: string | URL, opts?: { encoding?: BufferEncoding; start?: number; end?: number; highWaterMark?: number }) {
		const pathStr = toPathStr(p);
		const chunkSize = opts?.highWaterMark ?? 65536;
		let fd = -1;
		let pos = opts?.start ?? 0;
		const end = opts?.end ?? Infinity;
		const stream = new Readable({
			encoding: opts?.encoding,
			read() {
				if (fd < 0) return;
				const want = Math.min(chunkSize, end - pos + 1);
				if (want <= 0) {
					sys.close(fd);
					fd = -1;
					stream.push(null);
					return;
				}
				const r = sys.pread(fd, want, BigInt(pos));
				if (r.err) {
					sys.close(fd);
					fd = -1;
					stream.destroy(makeErrnoError(r.err, "read", pathStr));
					return;
				}
				if (r.data.length === 0) {
					sys.close(fd);
					fd = -1;
					stream.push(null);
					return;
				}
				pos += r.data.length;
				stream.push(ShimBuffer.from(r.data));
			},
		});
		loop.beginAsync();
		queueMicrotask(() => {
			try {
				fd = openSync(pathStr, "r");
				stream.emit("open", fd);
				stream.emit("ready");
				if (stream.readableFlowing) stream.resume();
			} catch (e) {
				stream.destroy(e as Error);
			} finally {
				loop.endAsync();
			}
		});
		return stream;
	}

	function createWriteStream(p: string | URL, opts?: { flags?: string; mode?: number }) {
		const pathStr = toPathStr(p);
		let fd = -1;
		try {
			fd = openSync(pathStr, opts?.flags ?? "w", opts?.mode ?? 0o666);
		} catch (e) {
			const w = new Writable();
			queueMicrotask(() => w.destroy(e as Error));
			return w;
		}
		const w = new Writable({
			write(chunk, enc, cb) {
				const buf = typeof chunk === "string" ? ShimBuffer.from(chunk, enc) : (chunk as Uint8Array);
				let off = 0;
				while (off < buf.length) {
					const r = sys.write(fd, buf.subarray(off));
					if (r.err) { cb(makeErrnoError(r.err, "write", pathStr)); return; }
					off += r.n;
				}
				cb();
			},
			final(cb) {
				if (fd >= 0) { sys.close(fd); fd = -1; }
				cb();
			},
		});
		queueMicrotask(() => { w.emit("open", fd); w.emit("ready"); });
		return w;
	}

	// ---- Callback & Promise wrappers ----
	function wrapCb<T extends (...a: any[]) => any>(fn: T) {
		return (...args: any[]) => {
			const cb = args.pop() as (err: Error | null, res?: unknown) => void;
			loop.beginAsync();
			queueMicrotask(() => {
				try {
					const res = fn(...args);
					cb(null, res);
				} catch (e) {
					cb(e as Error);
				} finally {
					loop.endAsync();
				}
			});
		};
	}

	function wrapPromise<T extends (...a: any[]) => any>(fn: T) {
		return (...args: Parameters<T>): Promise<ReturnType<T>> => {
			loop.beginAsync();
			return new Promise((resolve, reject) => {
				queueMicrotask(() => {
					try {
						resolve(fn(...args));
					} catch (e) {
						reject(e);
					} finally {
						loop.endAsync();
					}
				});
			});
		};
	}

	const promises = {
		constants: FS_CONSTANTS,
		readFile: wrapPromise(readFileSync),
		writeFile: wrapPromise(writeFileSync),
		appendFile: wrapPromise(appendFileSync),
		stat: wrapPromise(statSync),
		lstat: wrapPromise(lstatSync),
		readdir: wrapPromise(readdirSync),
		mkdir: wrapPromise(mkdirSync),
		rmdir: wrapPromise(rmdirSync),
		rm: wrapPromise(rmSync),
		unlink: wrapPromise(unlinkSync),
		rename: wrapPromise(renameSync),
		copyFile: wrapPromise(copyFileSync),
		symlink: wrapPromise(symlinkSync),
		link: wrapPromise(linkSync),
		readlink: wrapPromise(readlinkSync),
		realpath: wrapPromise(realpathSync),
		chmod: wrapPromise(chmodSync),
		chown: wrapPromise(chownSync),
		utimes: wrapPromise(utimesSync),
		access: wrapPromise(accessSync),
		mkdtemp: wrapPromise(mkdtempSync),
		truncate: wrapPromise(truncateSync),
		statfs: wrapPromise(statfsSync),
		cp: wrapPromise(cpSync),
		opendir: wrapPromise(opendirSync),
		open: wrapPromise((p: string | URL, flags?: string | number, mode?: number) => {
			const fd = openSync(p, flags, mode);
			return {
				fd,
				read: wrapPromise((buf: Uint8Array, off = 0, len = buf.length - off, pos: number | null = null) => {
					const bytesRead = readSync(fd, buf, off, len, pos);
					return { bytesRead, buffer: buf };
				}),
				write: wrapPromise((data: Uint8Array | string, off?: number, len?: number, pos?: number | null) => {
					const bytesWritten = writeSync(fd, data, off, len, pos);
					return { bytesWritten, buffer: data };
				}),
				readFile: wrapPromise((opts?: BufferEncoding | { encoding?: BufferEncoding }) => readFileSync(fd, opts)),
				writeFile: wrapPromise((data: string | Uint8Array, opts?: BufferEncoding | { encoding?: BufferEncoding }) => writeFileSync(fd, data, opts)),
				stat: wrapPromise(() => fstatSync(fd)),
				truncate: wrapPromise((len = 0) => ftruncateSync(fd, len)),
				sync: wrapPromise(() => fsyncSync(fd)),
				datasync: wrapPromise(() => fdatasyncSync(fd)),
				chmod: wrapPromise((m: number) => fchmodSync(fd, m)),
				close: wrapPromise(() => closeSync(fd)),
			};
		}),
		watch: (filename: string | URL, opts?: { persistent?: boolean; recursive?: boolean }) => ({
			async *[Symbol.asyncIterator]() {
				const w = watch(filename, opts);
				const q: Array<{ eventType: string; filename: string | null }> = [];
				let wake: (() => void) | undefined;
				let closed = false;
				w.on("change", (eventType: string, fn: string | null) => {
					q.push({ eventType, filename: fn });
					const k = wake; wake = undefined; k?.();
				});
				w.once("close", () => { closed = true; const k = wake; wake = undefined; k?.(); });
				try {
					while (!closed || q.length > 0) {
						if (q.length > 0) yield q.shift()!;
						else await new Promise<void>((r) => { wake = r; });
					}
				} finally {
					w.close();
				}
			},
		}),
	};

	const realpathCb = Object.assign(wrapCb(realpathSync), { native: wrapCb(realpathSync) });
	(realpathSync as unknown as { native: typeof realpathSync }).native = realpathSync;

	const fdReadQueues = new Map<number, Array<() => void>>();

	function enqueueStreamRead(fd: number, run: (done: () => void) => void): void {
		let q = fdReadQueues.get(fd);
		if (!q) {
			q = [];
			fdReadQueues.set(fd, q);
		}
		const step = () => {
			run(() => {
				const cur = fdReadQueues.get(fd);
				if (!cur) return;
				cur.shift();
				if (cur.length === 0) {
					fdReadQueues.delete(fd);
				} else {
					queueMicrotask(cur[0]!);
				}
			});
		};
		q.push(step);
		if (q.length === 1) queueMicrotask(step);
	}

	const fs = {
		constants: FS_CONSTANTS,
		Stats,
		Dirent,
		promises,
		readFileSync, readFile: wrapCb(readFileSync),
		writeFileSync, writeFile: wrapCb(writeFileSync),
		appendFileSync, appendFile: wrapCb(appendFileSync),
		openSync, open: wrapCb(openSync),
		closeSync, close: wrapCb(closeSync),
		readSync, read: (fd: number, ...rest: any[]) => {
			const cb = rest.pop() as (e: Error | null, n?: number, b?: Uint8Array) => void;
			let buf: Uint8Array;
			let off = 0;
			let len: number;
			let pos: number | null = null;
			if (rest.length === 0) {
				buf = ShimBuffer.alloc(16384);
				len = buf.length;
			} else if (ArrayBuffer.isView(rest[0])) {
				const v = rest[0] as ArrayBufferView;
				buf = v instanceof Uint8Array ? v : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
				if (rest.length === 2 && rest[1] && typeof rest[1] === "object") {
					const o = rest[1] as { offset?: number; length?: number; position?: number | null };
					off = o.offset ?? 0;
					len = o.length ?? (buf.length - off);
					pos = o.position ?? null;
				} else {
					off = rest[1] ?? 0;
					len = rest[2] ?? (buf.length - off);
					pos = rest[3] ?? null;
				}
			} else if (rest[0] && typeof rest[0] === "object") {
				const o = rest[0] as { buffer?: Uint8Array; offset?: number; length?: number; position?: number | null };
				buf = o.buffer ?? ShimBuffer.alloc(16384);
				off = o.offset ?? 0;
				len = o.length ?? (buf.length - off);
				pos = o.position ?? null;
			} else {
				buf = ShimBuffer.alloc(16384);
				len = buf.length;
			}
			loop.beginAsync();
			const finishRead = (err: Error | null, n?: number) => {
				loop.endAsync();
				if (err) cb(err);
				else cb(null, n, buf);
			};
			const st = pos === null ? sys.fstat(fd) : null;
			const ftype = st && st.err === 0 && st.stat ? (st.stat.mode & 0o170000) : 0o100000;
			const isStreamFd = pos === null && (ftype === 0o010000 || ftype === 0o140000 || ftype === 0o020000);
			if (isStreamFd) {
				// Non-blocking epoll-backed async read for pipes/sockets/TTYs (critical for
				// Go-WASM / esbuild --service reading stdin via fs.read(0, ...) while timers run).
				// Queued per fd so concurrent fs.read calls never overwrite each other's epoll callback.
				const fl = sys.fcntl(fd, 3 /* F_GETFL */, 0);
				if (fl.err === 0 && (fl.res & O_NONBLOCK) === 0) sys.fcntl(fd, 4 /* F_SETFL */, fl.res | O_NONBLOCK);
				enqueueStreamRead(fd, (done) => {
					const tryRead = () => {
						const r = sys.read(fd, len);
						if (r.err === 11) { // EAGAIN
							const wErr = loop.watchFd(fd, EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR | EPOLLONESHOT, () => {
								loop.unwatchFd(fd);
								tryRead();
							});
							if (wErr) {
								done();
								finishRead(makeErrnoError(wErr, "read"));
							}
							return;
						}
						done();
						if (r.err) {
							finishRead(makeErrnoError(r.err, "read"));
							return;
						}
						buf.set(r.data.subarray(0, Math.min(len, r.data.length)), off);
						finishRead(null, r.data.length);
					};
					tryRead();
				});
			} else {
				queueMicrotask(() => {
					let n: number;
					try { n = readSync(fd, buf, off, len, pos); }
					catch (e) { finishRead(e as Error); return; }
					finishRead(null, n);
				});
			}
		},
		writeSync, write: (fd: number, data: Uint8Array | string, ...rest: any[]) => {
			const cb = rest.pop() as (e: Error | null, n?: number, d?: unknown) => void;
			loop.beginAsync();
			queueMicrotask(() => {
				try { cb(null, writeSync(fd, data, rest[0], rest[1], rest[2]), data); }
				catch (e) { cb(e as Error); }
				finally { loop.endAsync(); }
			});
		},
		writevSync, writev: (fd: number, buffers: ArrayBufferView[], posOrCb: number | null | ((e: Error | null, n?: number, bufs?: ArrayBufferView[]) => void), maybeCb?: (e: Error | null, n?: number, bufs?: ArrayBufferView[]) => void) => {
			const pos = typeof posOrCb === "function" ? null : posOrCb;
			const cb = (typeof posOrCb === "function" ? posOrCb : maybeCb)!;
			loop.beginAsync();
			queueMicrotask(() => {
				try { cb(null, writevSync(fd, buffers, pos), buffers); }
				catch (e) { cb(e as Error); }
				finally { loop.endAsync(); }
			});
		},
		readvSync, readv: (fd: number, buffers: ArrayBufferView[], posOrCb: number | null | ((e: Error | null, n?: number, bufs?: ArrayBufferView[]) => void), maybeCb?: (e: Error | null, n?: number, bufs?: ArrayBufferView[]) => void) => {
			const pos = typeof posOrCb === "function" ? null : posOrCb;
			const cb = (typeof posOrCb === "function" ? posOrCb : maybeCb)!;
			loop.beginAsync();
			queueMicrotask(() => {
				try { cb(null, readvSync(fd, buffers, pos), buffers); }
				catch (e) { cb(e as Error); }
				finally { loop.endAsync(); }
			});
		},
		cpSync, cp: wrapCb(cpSync),
		opendirSync, opendir: wrapCb(opendirSync),
		statSync, stat: wrapCb(statSync),
		lstatSync, lstat: wrapCb(lstatSync),
		fstatSync, fstat: wrapCb(fstatSync),
		existsSync, exists: (p: string | URL, cb: (ok: boolean) => void) => queueMicrotask(() => cb(existsSync(p))),
		readdirSync, readdir: wrapCb(readdirSync),
		mkdirSync, mkdir: wrapCb(mkdirSync),
		rmdirSync, rmdir: wrapCb(rmdirSync),
		rmSync, rm: wrapCb(rmSync),
		unlinkSync, unlink: wrapCb(unlinkSync),
		renameSync, rename: wrapCb(renameSync),
		copyFileSync, copyFile: wrapCb(copyFileSync),
		symlinkSync, symlink: wrapCb(symlinkSync),
		linkSync, link: wrapCb(linkSync),
		readlinkSync, readlink: wrapCb(readlinkSync),
		realpathSync, realpath: realpathCb,
		chmodSync, chmod: wrapCb(chmodSync),
		fchmodSync, fchmod: wrapCb(fchmodSync),
		chownSync, chown: wrapCb(chownSync),
		utimesSync, utimes: wrapCb(utimesSync),
		futimesSync, futimes: wrapCb(futimesSync),
		accessSync, access: wrapCb(accessSync),
		mkdtempSync, mkdtemp: wrapCb(mkdtempSync),
		ftruncateSync, ftruncate: wrapCb(ftruncateSync),
		truncateSync, truncate: wrapCb(truncateSync),
		fsyncSync, fsync: wrapCb(fsyncSync),
		fdatasyncSync, fdatasync: wrapCb(fdatasyncSync),
		statfsSync, statfs: wrapCb(statfsSync),
		watch,
		createReadStream,
		createWriteStream,
		default: undefined as unknown,
	};
	fs.default = fs;
	return { fs, fsPromises: { ...promises, default: promises } };
}
