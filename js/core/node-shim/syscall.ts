// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Synchronous SharedArrayBuffer syscall bridge + async epoll/signal event loop
// coordinator running inside the host-JS Worker.

import {
	AT_FDCWD, H_CRYPTO, H_ZLIB, JS_CH_DATA, JS_CH_LEN, JS_CH_REP, JS_CH_REQ, JS_CH_SLEEP,
	JsEnc, R_ACCESS, R_CHDIR, R_CHMOD, R_CHOWN, R_CLOSE, R_COPYFILE, R_DNS_LOOKUP,
	R_DUP2, R_FCHMOD, R_FCNTL, R_FSTAT, R_FSYNC, R_FTRUNCATE, R_GETCWD, R_GETIDS,
	R_INOTIFY_ADD, R_INOTIFY_INIT, R_INOTIFY_RM, R_ISATTY, R_LINK, R_LSEEK,
	R_MKDIR, R_MKDTEMP, R_OPENAT, R_OPENPTY, R_PIPE2, R_POLL, R_PREAD, R_PROC_KILL,
	R_PROC_SPAWN, R_PROC_WAITPID, R_PWRITE, R_READ, R_READDIR, R_READFILE,
	R_READLINK, R_REALPATH, R_RENAME, R_RM, R_SIG_SET, R_SOCK_ACCEPT, R_SOCK_BIND,
	R_SOCK_CONNECT, R_SOCK_GETOPT, R_SOCK_LISTEN, R_SOCK_NAME, R_SOCK_OPEN,
	R_SOCK_RECV, R_SOCK_SEND, R_SOCK_SETOPT, R_SOCK_SHUTDOWN, R_STATAT, R_STATFS,
	R_SYMLINK, R_SYSINFO, R_TRUNCATE, R_TTY_RAW, R_TTY_SETWINSZ, R_TTY_WINSIZE, R_UMASK, R_UNAME,
	R_UTIMENS, R_WATCH_CTL, R_WRITE, R_WRITEFILE, WATCH_ADD, WATCH_DEL, WATCH_MOD,
	jsChannelRoom, type JsEvent,
} from "../js-protocol.ts";

const SPIN_MS = 0.2;
const pause: (() => void) | undefined = (Atomics as { pause?: () => void }).pause;
const utf8Dec = new TextDecoder();

export interface SyscallReply {
	err: number;
	data: Uint8Array;
}

export interface RawStat {
	dev: bigint;
	ino: bigint;
	nlink: bigint;
	size: bigint;
	blksize: bigint;
	blocks: bigint;
	rdev: bigint;
	atimeNs: bigint;
	mtimeNs: bigint;
	ctimeNs: bigint;
	mode: number;
	uid: number;
	gid: number;
}

export interface SockAddrInfo {
	family: number;
	port: number;
	address: string;
}

export interface SpawnResult {
	pid: number;
	stdinFd: number;
	stdoutFd: number;
	stderrFd: number;
}

export interface DirEntryRaw {
	type: number;
	name: string;
}

function parseStat(data: Uint8Array): RawStat {
	const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
	return {
		dev: dv.getBigUint64(0, true),
		ino: dv.getBigUint64(8, true),
		nlink: dv.getBigUint64(16, true),
		size: dv.getBigUint64(24, true),
		blksize: dv.getBigUint64(32, true),
		blocks: dv.getBigUint64(40, true),
		rdev: dv.getBigUint64(48, true),
		atimeNs: dv.getBigUint64(56, true),
		mtimeNs: dv.getBigUint64(64, true),
		ctimeNs: dv.getBigUint64(72, true),
		mode: dv.getUint32(80, true),
		uid: dv.getUint32(84, true),
		gid: dv.getUint32(88, true),
	};
}

function parseSockAddr(data: Uint8Array, off = 0): SockAddrInfo {
	const dv = new DataView(data.buffer, data.byteOffset + off, data.byteLength - off);
	const family = dv.getUint16(0, true);
	const port = dv.getUint16(2, true);
	const alen = dv.getUint32(4, true);
	const address = utf8Dec.decode(data.subarray(off + 8, off + 8 + alen));
	return { family, port, address };
}

/** Synchronous POSIX syscall client backed by the SharedArrayBuffer channel. */
export class SyscallClient {
	#sab: SharedArrayBuffer;
	#ctl: Int32Array;
	#seq = 0;

	constructor(sab: SharedArrayBuffer) {
		this.#sab = sab;
		this.#ctl = new Int32Array(sab, 0, JS_CH_DATA / 4);
	}

	/** Synchronous round-trip over the SAB channel (blocks Worker via Atomics.wait). */
	call(op: number, enc: JsEnc): SyscallReply {
		const frame = enc.frame(op);
		if (!jsChannelRoom(this.#sab, frame.length)) return { err: 12, data: new Uint8Array() };
		new Uint8Array(this.#sab, JS_CH_DATA, frame.length).set(frame);
		const seq = ++this.#seq;
		Atomics.store(this.#ctl, JS_CH_LEN, frame.length);
		Atomics.store(this.#ctl, JS_CH_REQ, seq);
		Atomics.notify(this.#ctl, JS_CH_REQ);

		const until = performance.now() + SPIN_MS;
		while (Atomics.load(this.#ctl, JS_CH_REP) !== seq) {
			if (performance.now() >= until) {
				Atomics.wait(this.#ctl, JS_CH_REP, seq - 1);
				break;
			}
			pause?.();
		}
		while (Atomics.load(this.#ctl, JS_CH_REP) !== seq) {
			Atomics.wait(this.#ctl, JS_CH_REP, Atomics.load(this.#ctl, JS_CH_REP));
		}
		const repLen = Atomics.load(this.#ctl, JS_CH_LEN);
		if (repLen < 4) return { err: 5, data: new Uint8Array() };
		const dv = new DataView(this.#sab, JS_CH_DATA, repLen);
		const err = dv.getInt32(0, true);
		// Copy payload out of shared buffer so callers receive an ordinary non-shared Uint8Array
		const data = new Uint8Array(repLen - 4);
		if (repLen > 4) data.set(new Uint8Array(this.#sab, JS_CH_DATA + 4, repLen - 4));
		return { err, data };
	}

	/** Sleep synchronously for `ms` milliseconds using Atomics.wait. */
	sleepSync(ms: number): void {
		if (ms > 0) Atomics.wait(this.#ctl, JS_CH_SLEEP, 0, ms);
	}

	/** Runs nothing in this worker any more. The host, which has the program's status by now, ends it. */
	halt(): never {
		for (;;) Atomics.wait(this.#ctl, JS_CH_SLEEP, 0);
	}

	// ---- FD I/O ----
	read(fd: number, len: number): SyscallReply {
		return this.call(R_READ, new JsEnc().u32(fd).u32(len));
	}
	pread(fd: number, len: number, off: bigint): SyscallReply {
		return this.call(R_PREAD, new JsEnc().u32(fd).u32(len).i64(off));
	}
	write(fd: number, data: Uint8Array): { err: number; n: number } {
		const r = this.call(R_WRITE, new JsEnc(16 + data.length).u32(fd).bytes(data));
		if (r.err) return { err: r.err, n: 0 };
		return { err: 0, n: new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true) };
	}
	pwrite(fd: number, data: Uint8Array, off: bigint): { err: number; n: number } {
		const r = this.call(R_PWRITE, new JsEnc(24 + data.length).u32(fd).i64(off).bytes(data));
		if (r.err) return { err: r.err, n: 0 };
		return { err: 0, n: new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true) };
	}
	lseek(fd: number, off: bigint, whence: number): { err: number; pos: bigint } {
		const r = this.call(R_LSEEK, new JsEnc().u32(fd).u32(whence).i64(off));
		if (r.err) return { err: r.err, pos: 0n };
		return { err: 0, pos: new DataView(r.data.buffer, r.data.byteOffset, 8).getBigUint64(0, true) };
	}
	close(fd: number): number {
		return this.call(R_CLOSE, new JsEnc().u32(fd)).err;
	}
	fstat(fd: number): { err: number; stat?: RawStat } {
		const r = this.call(R_FSTAT, new JsEnc().u32(fd));
		return r.err ? { err: r.err } : { err: 0, stat: parseStat(r.data) };
	}
	ftruncate(fd: number, size: bigint): number {
		return this.call(R_FTRUNCATE, new JsEnc().u32(fd).u64(size)).err;
	}
	fsync(fd: number, datasync = false): number {
		return this.call(R_FSYNC, new JsEnc().u32(fd).u32(datasync ? 1 : 0)).err;
	}
	fcntl(fd: number, cmd: number, arg = 0): { err: number; res: number } {
		const r = this.call(R_FCNTL, new JsEnc().u32(fd).u32(cmd).i32(arg));
		if (r.err) return { err: r.err, res: -1 };
		return { err: 0, res: new DataView(r.data.buffer, r.data.byteOffset, 4).getInt32(0, true) };
	}
	dup2(oldfd: number, newfd: number): { err: number; fd: number } {
		const r = this.call(R_DUP2, new JsEnc().u32(oldfd).u32(newfd));
		if (r.err) return { err: r.err, fd: -1 };
		return { err: 0, fd: new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true) };
	}
	pipe2(flags = 0): { err: number; rfd: number; wfd: number } {
		const r = this.call(R_PIPE2, new JsEnc().u32(flags));
		if (r.err) return { err: r.err, rfd: -1, wfd: -1 };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, 8);
		return { err: 0, rfd: dv.getUint32(0, true), wfd: dv.getUint32(4, true) };
	}
	poll(fds: Array<{ fd: number; events: number }>, timeoutMs: number): { err: number; revents: number[] } {
		const enc = new JsEnc(16 + fds.length * 8).i32(timeoutMs).u32(fds.length);
		for (const f of fds) enc.i32(f.fd).u32(f.events);
		const r = this.call(R_POLL, enc);
		if (r.err) return { err: r.err, revents: [] };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, r.data.byteLength);
		const revents: number[] = [];
		for (let i = 0; i < fds.length; i++) revents.push(dv.getUint32(i * 4, true));
		return { err: 0, revents };
	}

	// ---- Filesystem ----
	openat(dirfd: number, path: string, flags: number, mode = 0o666): { err: number; fd: number } {
		const r = this.call(R_OPENAT, new JsEnc().i32(dirfd).u32(flags).u32(mode).utf8(path));
		if (r.err) return { err: r.err, fd: -1 };
		return { err: 0, fd: new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true) };
	}
	statat(dirfd: number, path: string, flags = 0): { err: number; stat?: RawStat } {
		const r = this.call(R_STATAT, new JsEnc().i32(dirfd).u32(flags).utf8(path));
		return r.err ? { err: r.err } : { err: 0, stat: parseStat(r.data) };
	}
	readFile(path: string, maxLen = 0): SyscallReply {
		// Single-frame R_READFILE is fast (1 RTT) for files under 4 MiB; for larger
		// files (e.g., pnpm.cjs, typescript.js, large bundles/wasm), stream via
		// openat + 2 MiB read chunks so we never exceed vsock/channel frame limits.
		const FAST_CAP = 4 * 1024 * 1024;
		const CHUNK = 2 * 1024 * 1024;
		if (maxLen > 0 && maxLen <= FAST_CAP) {
			return this.call(R_READFILE, new JsEnc().u32(maxLen).utf8(path));
		}
		const first = this.call(R_READFILE, new JsEnc().u32(FAST_CAP).utf8(path));
		if (first.err || first.data.byteLength < FAST_CAP) {
			return first;
		}
		const opened = this.openat(AT_FDCWD, path, 0 /* O_RDONLY */, 0);
		if (opened.err) return first;
		const chunks: Uint8Array[] = [first.data];
		let total = first.data.byteLength;
		try {
			const seeked = this.lseek(opened.fd, BigInt(total), 0 /* SEEK_SET */);
			if (seeked.err) return { err: seeked.err, data: new Uint8Array(0) };
			for (;;) {
				const want = maxLen > 0 ? Math.min(CHUNK, maxLen - total) : CHUNK;
				if (want <= 0) break;
				const r = this.read(opened.fd, want);
				if (r.err) return { err: r.err, data: new Uint8Array(0) };
				if (r.data.byteLength === 0) break;
				chunks.push(r.data);
				total += r.data.byteLength;
			}
		} finally {
			this.close(opened.fd);
		}
		const out = new Uint8Array(total);
		let off = 0;
		for (const c of chunks) {
			out.set(c, off);
			off += c.byteLength;
		}
		return { err: 0, data: out };
	}
	writeFile(path: string, data: Uint8Array, flags: number, mode = 0o666): { err: number; n: number } {
		const FAST_CAP = 4 * 1024 * 1024;
		const CHUNK = 2 * 1024 * 1024;
		if (data.byteLength <= FAST_CAP) {
			const r = this.call(R_WRITEFILE, new JsEnc(32 + path.length + data.length).u32(flags).u32(mode).str(path).bytes(data));
			if (r.err) return { err: r.err, n: 0 };
			return { err: 0, n: new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true) };
		}
		const opened = this.openat(AT_FDCWD, path, flags, mode);
		if (opened.err) return { err: opened.err, n: 0 };
		let written = 0;
		try {
			while (written < data.byteLength) {
				const slice = data.subarray(written, Math.min(data.byteLength, written + CHUNK));
				const w = this.write(opened.fd, slice);
				if (w.err) return { err: w.err, n: written };
				if (w.n === 0) break;
				written += w.n;
			}
		} finally {
			this.close(opened.fd);
		}
		return { err: 0, n: written };
	}
	readdir(path: string): { err: number; entries: DirEntryRaw[] } {
		const r = this.call(R_READDIR, new JsEnc().utf8(path));
		if (r.err) return { err: r.err, entries: [] };
		const entries: DirEntryRaw[] = [];
		const dv = new DataView(r.data.buffer, r.data.byteOffset, r.data.byteLength);
		let at = 0;
		while (at + 3 <= r.data.length) {
			const type = r.data[at]!;
			const nl = dv.getUint16(at + 1, true);
			at += 3;
			const name = utf8Dec.decode(r.data.subarray(at, at + nl));
			at += nl;
			entries.push({ type, name });
		}
		return { err: 0, entries };
	}
	mkdir(path: string, mode = 0o777, recursive = false): number {
		return this.call(R_MKDIR, new JsEnc().u32(mode).u32(recursive ? 1 : 0).utf8(path)).err;
	}
	rm(path: string, flags: number): number {
		return this.call(R_RM, new JsEnc().u32(flags).utf8(path)).err;
	}
	rename(oldPath: string, newPath: string): number {
		return this.call(R_RENAME, new JsEnc().str(oldPath).str(newPath)).err;
	}
	symlink(target: string, linkPath: string): number {
		return this.call(R_SYMLINK, new JsEnc().str(target).str(linkPath)).err;
	}
	link(oldPath: string, newPath: string): number {
		return this.call(R_LINK, new JsEnc().str(oldPath).str(newPath)).err;
	}
	readlink(path: string): { err: number; target: string } {
		const r = this.call(R_READLINK, new JsEnc().utf8(path));
		return r.err ? { err: r.err, target: "" } : { err: 0, target: utf8Dec.decode(r.data) };
	}
	realpath(path: string): { err: number; resolved: string } {
		const r = this.call(R_REALPATH, new JsEnc().utf8(path));
		return r.err ? { err: r.err, resolved: "" } : { err: 0, resolved: utf8Dec.decode(r.data) };
	}
	chmod(path: string, mode: number): number {
		return this.call(R_CHMOD, new JsEnc().u32(mode).utf8(path)).err;
	}
	fchmod(fd: number, mode: number): number {
		return this.call(R_FCHMOD, new JsEnc().u32(fd).u32(mode)).err;
	}
	chown(path: string, uid: number, gid: number, nofollow = false): number {
		return this.call(R_CHOWN, new JsEnc().i32(uid).i32(gid).u32(nofollow ? 1 : 0).utf8(path)).err;
	}
	utimens(fd: number, path: string, atimeNs: bigint, mtimeNs: bigint, nofollow = false): number {
		return this.call(R_UTIMENS, new JsEnc().i32(fd).u32(nofollow ? 1 : 0).i64(atimeNs).i64(mtimeNs).utf8(path)).err;
	}
	access(path: string, mode: number): number {
		return this.call(R_ACCESS, new JsEnc().u32(mode).utf8(path)).err;
	}
	mkdtemp(prefix: string): { err: number; path: string } {
		const r = this.call(R_MKDTEMP, new JsEnc().utf8(prefix));
		return r.err ? { err: r.err, path: "" } : { err: 0, path: utf8Dec.decode(r.data) };
	}
	copyFile(src: string, dst: string, flags = 0): number {
		return this.call(R_COPYFILE, new JsEnc().u32(flags).str(src).str(dst)).err;
	}
	truncate(path: string, size: bigint): number {
		return this.call(R_TRUNCATE, new JsEnc().u64(size).utf8(path)).err;
	}
	statfs(path: string): { err: number; statfs?: { type: bigint; bsize: bigint; blocks: bigint; bfree: bigint; bavail: bigint; files: bigint; ffree: bigint } } {
		const r = this.call(R_STATFS, new JsEnc().utf8(path));
		if (r.err) return { err: r.err };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, 56);
		return {
			err: 0,
			statfs: {
				type: dv.getBigUint64(0, true),
				bsize: dv.getBigUint64(8, true),
				blocks: dv.getBigUint64(16, true),
				bfree: dv.getBigUint64(24, true),
				bavail: dv.getBigUint64(32, true),
				files: dv.getBigUint64(40, true),
				ffree: dv.getBigUint64(48, true),
			},
		};
	}

	// ---- inotify ----
	inotifyInit(flags = 0x800): { err: number; fd: number } {
		const r = this.call(R_INOTIFY_INIT, new JsEnc().u32(flags));
		if (r.err) return { err: r.err, fd: -1 };
		return { err: 0, fd: new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true) };
	}
	inotifyAddWatch(fd: number, path: string, mask: number): { err: number; wd: number } {
		const r = this.call(R_INOTIFY_ADD, new JsEnc().u32(fd).u32(mask).utf8(path));
		if (r.err) return { err: r.err, wd: -1 };
		return { err: 0, wd: new DataView(r.data.buffer, r.data.byteOffset, 4).getInt32(0, true) };
	}
	inotifyRmWatch(fd: number, wd: number): number {
		return this.call(R_INOTIFY_RM, new JsEnc().u32(fd).i32(wd)).err;
	}

	// ---- Networking ----
	sockOpen(domain: number, type: number, proto = 0): { err: number; fd: number } {
		const r = this.call(R_SOCK_OPEN, new JsEnc().u32(domain).u32(type).u32(proto));
		if (r.err) return { err: r.err, fd: -1 };
		return { err: 0, fd: new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true) };
	}
	sockBind(fd: number, family: number, port: number, addr: string): number {
		return this.call(R_SOCK_BIND, new JsEnc().u32(fd).u16(family).u16(port).utf8(addr)).err;
	}
	sockListen(fd: number, backlog = 511): number {
		return this.call(R_SOCK_LISTEN, new JsEnc().u32(fd).u32(backlog)).err;
	}
	sockAccept(fd: number, flags = 0x800): { err: number; fd: number; peer?: SockAddrInfo } {
		const r = this.call(R_SOCK_ACCEPT, new JsEnc().u32(fd).u32(flags));
		if (r.err) return { err: r.err, fd: -1 };
		const nfd = new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true);
		return { err: 0, fd: nfd, peer: parseSockAddr(r.data, 4) };
	}
	sockConnect(fd: number, family: number, port: number, addr: string): number {
		return this.call(R_SOCK_CONNECT, new JsEnc().u32(fd).u16(family).u16(port).utf8(addr)).err;
	}
	sockName(fd: number, peer = false): { err: number; addr?: SockAddrInfo } {
		const r = this.call(R_SOCK_NAME, new JsEnc().u32(fd).u32(peer ? 1 : 0));
		return r.err ? { err: r.err } : { err: 0, addr: parseSockAddr(r.data, 0) };
	}
	sockSetOpt(fd: number, level: number, opt: number, val: number): number {
		return this.call(R_SOCK_SETOPT, new JsEnc().u32(fd).u32(level).u32(opt).i32(val)).err;
	}
	sockGetOpt(fd: number, level: number, opt: number): { err: number; val: number } {
		const r = this.call(R_SOCK_GETOPT, new JsEnc().u32(fd).u32(level).u32(opt));
		if (r.err) return { err: r.err, val: 0 };
		return { err: 0, val: new DataView(r.data.buffer, r.data.byteOffset, 4).getInt32(0, true) };
	}
	sockSend(fd: number, data: Uint8Array, flags = 0): { err: number; n: number } {
		const r = this.call(R_SOCK_SEND, new JsEnc(16 + data.length).u32(fd).u32(flags).bytes(data));
		if (r.err) return { err: r.err, n: 0 };
		return { err: 0, n: new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true) };
	}
	sockRecv(fd: number, len: number, flags = 0): SyscallReply {
		return this.call(R_SOCK_RECV, new JsEnc().u32(fd).u32(len).u32(flags));
	}
	sockShutdown(fd: number, how: number): number {
		return this.call(R_SOCK_SHUTDOWN, new JsEnc().u32(fd).u32(how)).err;
	}
	dnsLookup(host: string, family = 0): { err: number; results: Array<{ family: number; address: string }> } {
		const r = this.call(R_DNS_LOOKUP, new JsEnc().u32(family).utf8(host));
		if (r.err) return { err: r.err, results: [] };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, r.data.byteLength);
		const count = dv.getUint32(0, true);
		let at = 4;
		const results: Array<{ family: number; address: string }> = [];
		for (let i = 0; i < count && at + 6 <= r.data.length; i++) {
			const fam = dv.getUint16(at, true);
			const ilen = dv.getUint32(at + 2, true);
			at += 6;
			const address = utf8Dec.decode(r.data.subarray(at, at + ilen));
			at += ilen;
			results.push({ family: fam, address });
		}
		return { err: 0, results };
	}

	// ---- Subprocesses ----
	procSpawn(opts: {
		exe: string;
		argv: string[];
		cwd?: string;
		env?: string[];
		stdio: [number, number, number];
		searchPath?: boolean;
		inheritEnv?: boolean;
		nonblockPipes?: boolean;
		ptySession?: boolean;
	}): { err: number; res?: SpawnResult } {
		const flags = (opts.searchPath ? 1 : 0) | (opts.inheritEnv ? 2 : 0) | (opts.nonblockPipes ? 4 : 0) | (opts.ptySession ? 8 : 0);
		const enc = new JsEnc(256)
			.u32(flags)
			.i32(opts.stdio[0])
			.i32(opts.stdio[1])
			.i32(opts.stdio[2])
			.str(opts.exe)
			.str(opts.cwd ?? "")
			.u32(opts.argv.length);
		for (const a of opts.argv) enc.str(a);
		const env = opts.env ?? [];
		enc.u32(env.length);
		for (const e of env) enc.str(e);
		const r = this.call(R_PROC_SPAWN, enc);
		if (r.err) return { err: r.err };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, 16);
		return {
			err: 0,
			res: {
				pid: dv.getUint32(0, true),
				stdinFd: dv.getInt32(4, true),
				stdoutFd: dv.getInt32(8, true),
				stderrFd: dv.getInt32(12, true),
			},
		};
	}
	procWaitpid(pid: number, nohang = false): { err: number; pid: number; status: number } {
		const r = this.call(R_PROC_WAITPID, new JsEnc().i32(pid).u32(nohang ? 1 : 0));
		if (r.err) return { err: r.err, pid: -1, status: 0 };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, 8);
		return { err: 0, pid: dv.getInt32(0, true), status: dv.getInt32(4, true) };
	}
	procKill(pid: number, sig: number): number {
		return this.call(R_PROC_KILL, new JsEnc().i32(pid).i32(sig)).err;
	}

	// ---- Process / OS / TTY / PTY ----
	getcwd(): { err: number; cwd: string } {
		const r = this.call(R_GETCWD, new JsEnc());
		return r.err ? { err: r.err, cwd: "/" } : { err: 0, cwd: utf8Dec.decode(r.data) };
	}
	chdir(path: string): number {
		return this.call(R_CHDIR, new JsEnc().utf8(path)).err;
	}
	getids(): { err: number; pid: number; ppid: number; uid: number; gid: number; euid: number; egid: number } {
		const r = this.call(R_GETIDS, new JsEnc());
		if (r.err) return { err: r.err, pid: 0, ppid: 0, uid: 0, gid: 0, euid: 0, egid: 0 };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, 24);
		return {
			err: 0,
			pid: dv.getUint32(0, true),
			ppid: dv.getUint32(4, true),
			uid: dv.getUint32(8, true),
			gid: dv.getUint32(12, true),
			euid: dv.getUint32(16, true),
			egid: dv.getUint32(20, true),
		};
	}
	umask(mask = -1): { err: number; old: number } {
		const r = this.call(R_UMASK, new JsEnc().i32(mask));
		if (r.err) return { err: r.err, old: 0o022 };
		return { err: 0, old: new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true) };
	}
	ttyWinsize(fd: number): { err: number; rows: number; cols: number } {
		const r = this.call(R_TTY_WINSIZE, new JsEnc().u32(fd));
		if (r.err) return { err: r.err, rows: 0, cols: 0 };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, 4);
		return { err: 0, rows: dv.getUint16(0, true), cols: dv.getUint16(2, true) };
	}
	ttySetWinsize(fd: number, rows: number, cols: number): number {
		return this.call(R_TTY_SETWINSZ, new JsEnc().u32(fd).u16(rows).u16(cols)).err;
	}
	ttyRaw(fd: number, raw: boolean): number {
		return this.call(R_TTY_RAW, new JsEnc().u32(fd).u32(raw ? 1 : 0)).err;
	}
	isatty(fd: number): boolean {
		const r = this.call(R_ISATTY, new JsEnc().u32(fd));
		if (r.err) return false;
		return new DataView(r.data.buffer, r.data.byteOffset, 4).getUint32(0, true) !== 0;
	}
	openpty(rows = 24, cols = 80): { err: number; masterFd: number; slaveFd: number; slavePath: string } {
		const r = this.call(R_OPENPTY, new JsEnc().u16(rows).u16(cols));
		if (r.err) return { err: r.err, masterFd: -1, slaveFd: -1, slavePath: "" };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, r.data.byteLength);
		const masterFd = dv.getUint32(0, true);
		const slaveFd = dv.getUint32(4, true);
		const slen = dv.getUint32(8, true);
		const slavePath = utf8Dec.decode(r.data.subarray(12, 12 + slen));
		return { err: 0, masterFd, slaveFd, slavePath };
	}
	uname(): { err: number; sysname: string; nodename: string; release: string; version: string; machine: string } {
		const r = this.call(R_UNAME, new JsEnc());
		if (r.err) return { err: r.err, sysname: "Linux", nodename: "unkernel", release: "7.3.0", version: "", machine: "aarch64" };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, r.data.byteLength);
		let at = 0;
		const nextStr = () => {
			const n = dv.getUint32(at, true);
			at += 4;
			const s = utf8Dec.decode(r.data.subarray(at, at + n));
			at += n;
			return s;
		};
		return { err: 0, sysname: nextStr(), nodename: nextStr(), release: nextStr(), version: nextStr(), machine: nextStr() };
	}
	sysinfo(): { err: number; totalram: number; freeram: number; uptime: number; nproc: number } {
		const r = this.call(R_SYSINFO, new JsEnc());
		if (r.err) return { err: r.err, totalram: 512 * 1024 * 1024, freeram: 256 * 1024 * 1024, uptime: 1, nproc: 1 };
		const dv = new DataView(r.data.buffer, r.data.byteOffset, 28);
		return {
			err: 0,
			totalram: Number(dv.getBigUint64(0, true)),
			freeram: Number(dv.getBigUint64(8, true)),
			uptime: Number(dv.getBigUint64(16, true)),
			nproc: dv.getUint32(24, true),
		};
	}

	// ---- Async epoll watcher + signal hooks ----
	watchCtl(op: number, fd: number, events: number): number {
		return this.call(R_WATCH_CTL, new JsEnc().u32(op).u32(fd).u32(events)).err;
	}
	sigSet(sig: number, catchIt: boolean): number {
		return this.call(R_SIG_SET, new JsEnc().u32(sig).u32(catchIt ? 1 : 0)).err;
	}

	// ---- Host-local fast ops (WebCrypto / CompressionStream over SAB) ----
	hostCryptoDigest(algId: number, data: Uint8Array): SyscallReply {
		return this.call(H_CRYPTO, new JsEnc(16 + data.length).u32(0).u32(algId).bytes(data));
	}
	hostCryptoHmac(algId: number, key: Uint8Array, data: Uint8Array): SyscallReply {
		return this.call(H_CRYPTO, new JsEnc(24 + key.length + data.length).u32(1).u32(algId).u32(key.length).bytes(key).bytes(data));
	}
	hostZlib(mode: number, data: Uint8Array): SyscallReply {
		return this.call(H_ZLIB, new JsEnc(16 + data.length).u32(mode).bytes(data));
	}
}

/** What an event loop asks of the program that it runs. */
export interface LoopProgram {
	/** Nothing keeps the program alive. If this starts something that does, it is called again after that. */
	beforeExit(): void;
	exit(): never;
	/** Something that a handler of the program's threw. Returns if the program goes on. */
	uncaught(error: unknown): void;
}

/**
 * Coordinates guest epoll FD readiness events, caught POSIX signals, SIGCHLD
 * child reaping, and ref-counted handles so the Worker's native JS event loop
 * stays alive while servers/children/timers/watchers are active and exits
 * cleanly when idle.
 */
export class EventLoop {
	#sys: SyscallClient;
	#fdHandlers = new Map<number, { events: number; cb: (revents: number) => void }>();
	#sigHandlers = new Map<number, Set<() => void>>();
	#childHandlers = new Map<number, (status: number) => void>();
	#childReaperInstalled = false;
	#refs = new Set<object>();
	#idleCheckScheduled = false;
	#started = false;
	#program: LoopProgram;
	/** beforeExit() was called, and nothing has kept the program alive since. */
	#leaving = false;
	#pendingAsync = 0;

	constructor(sys: SyscallClient, program: LoopProgram) {
		this.#sys = sys;
		this.#program = program;
	}

	/** Called after top-level entrypoint finishes executing. */
	markEntryDone(): void {
		this.#started = true;
		this.scheduleIdleCheck();
	}

	/** Keep process alive for a handle (server, socket, child, timer, watcher). */
	ref(handle: object): void {
		this.#refs.add(handle);
		this.#stay();
	}

	/** What keeps the program alive makes for another beforeExit(), but not a timer that is unref()'d where it is made. */
	#stay(): void {
		if (!this.#leaving) return;
		queueMicrotask(() => {
			if (this.refCount !== 0) this.#leaving = false;
		});
	}

	/** Release handle keep-alive; schedules idle exit check if zero remain. */
	unref(handle: object): void {
		if (this.#refs.delete(handle)) this.scheduleIdleCheck();
	}

	/** Track an in-flight async operation (e.g. fs.promises) so exit waits for it. Microtasks need no such care. */
	beginAsync(): void {
		this.#pendingAsync++;
		this.#stay();
	}

	endAsync(): void {
		if (this.#pendingAsync > 0) this.#pendingAsync--;
		this.scheduleIdleCheck();
	}

	get refCount(): number {
		return this.#refs.size + this.#pendingAsync;
	}

	scheduleIdleCheck(): void {
		if (!this.#started || this.#idleCheckScheduled) return;
		this.#idleCheckScheduled = true;
		const rawSetTimeout = (globalThis as { __kwRawSetTimeout?: typeof setTimeout }).__kwRawSetTimeout ?? setTimeout;
		// The first is after the microtasks of now. A browser then tells which promises they rejected: the second is after that.
		rawSetTimeout(() => rawSetTimeout(() => {
			this.#idleCheckScheduled = false;
			if (this.refCount !== 0) return;
			if (this.#leaving) this.#program.exit();
			this.#leaving = true;
			this.#run(() => this.#program.beforeExit());
			this.scheduleIdleCheck();
		}, 0), 0);
	}

	/** Calls `cb` with an outcome of `fn` in a microtask, as Node.js does. What `cb` throws is not an outcome. */
	callBack(fn: () => unknown[], cb: (err: Error | null, ...res: any[]) => void): void {
		this.beginAsync();
		queueMicrotask(() => {
			let outcome: [Error | null, ...unknown[]];
			try {
				outcome = [null, ...fn()];
			} catch (e) {
				outcome = [e as Error];
			}
			try {
				cb(...outcome);
			} finally {
				this.endAsync();
			}
		});
	}

	watchFd(fd: number, events: number, cb: (revents: number) => void): number {
		const had = this.#fdHandlers.has(fd);
		this.#fdHandlers.set(fd, { events, cb });
		return this.#sys.watchCtl(had ? WATCH_MOD : WATCH_ADD, fd, events);
	}

	rearmFd(fd: number, events: number): number {
		const watch = this.#fdHandlers.get(fd);
		if (!watch) return 0;
		watch.events = events;
		return this.#sys.watchCtl(WATCH_MOD, fd, events);
	}

	unwatchFd(fd: number): void {
		if (this.#fdHandlers.delete(fd)) {
			this.#sys.watchCtl(WATCH_DEL, fd, 0);
		}
	}

	addSignal(sig: number, cb: () => void): void {
		let set = this.#sigHandlers.get(sig);
		if (!set) {
			set = new Set();
			this.#sigHandlers.set(sig, set);
			this.#sys.sigSet(sig, true);
		}
		set.add(cb);
	}

	removeSignal(sig: number, cb: () => void): void {
		const set = this.#sigHandlers.get(sig);
		if (!set) return;
		set.delete(cb);
		if (set.size === 0) {
			this.#sigHandlers.delete(sig);
			this.#sys.sigSet(sig, false);
		}
	}

	/**
	 * Register a child PID with the shared SIGCHLD reaper so `child_process`
	 * and `node-pty` never steal each other's `waitpid(-1, WNOHANG)` exits.
	 */
	watchChild(pid: number, cb: (status: number) => void): void {
		if (!this.#childReaperInstalled) {
			this.#childReaperInstalled = true;
			this.addSignal(17 /* SIGCHLD */, () => this.reapChildren());
		}
		this.#childHandlers.set(pid, cb);
	}

	unwatchChild(pid: number): void {
		this.#childHandlers.delete(pid);
	}

	/** Runs a handler of the program's; false if it threw, and the program goes on all the same. */
	#run(handler: () => void): boolean {
		try {
			handler();
			return true;
		} catch (e) {
			this.#program.uncaught(e);
			return false;
		}
	}

	reapChildren(): void {
		for (;;) {
			const r = this.#sys.procWaitpid(-1, true);
			if (r.err || r.pid <= 0) break;
			const cb = this.#childHandlers.get(r.pid);
			if (cb) {
				this.#childHandlers.delete(r.pid);
				this.#run(() => cb(r.status));
			}
		}
	}

	/** Dispatch incoming OP_EVENTS batch from host postMessage. */
	dispatch(events: JsEvent[]): void {
		for (const ev of events) {
			if (ev.fd < 0) {
				for (const fn of [...(this.#sigHandlers.get(-ev.fd) ?? [])]) this.#run(fn);
			} else {
				const watch = this.#fdHandlers.get(ev.fd);
				// One that threw may not have come to ask for the next event (EPOLLONESHOT).
				if (watch && !this.#run(() => watch.cb(ev.events))) this.rearmFd(ev.fd, watch.events);
			}
		}
		this.scheduleIdleCheck();
	}
}
