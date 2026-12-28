// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Wire protocol, SharedArrayBuffer synchronous syscall channel, and host/worker
// message contracts for kwjs (guest/src/kwjs.c <-> js/core/js-exec.ts <->
// js/core/js-runtime.ts). Universal: zero node: imports, zero DOM globals.

/** Host vsock port kwjs connects to (guest/src/kwjs.c KWJS_PORT). */
export const JS_EXEC_PORT = 1023;
export const JS_PROTOCOL_VERSION = 1;
export const JS_TOKEN_BYTES = 16;
export const JS_MAX_FRAME = 64 << 20;

// Control / lifecycle frame ops
export const OP_START = 1;
export const OP_REPLY = 2;
export const OP_EXIT = 3;
export const OP_READY = 4;
export const OP_EVENT_CONN = 7;
export const OP_EVENTS = 8;

// FD I/O ops
export const R_READ = 16;
export const R_PREAD = 17;
export const R_WRITE = 18;
export const R_PWRITE = 19;
export const R_LSEEK = 20;
export const R_CLOSE = 21;
export const R_FSTAT = 22;
export const R_FTRUNCATE = 23;
export const R_FSYNC = 24;
export const R_FCNTL = 25;
export const R_DUP2 = 26;
export const R_PIPE2 = 27;
export const R_POLL = 28;

// Filesystem ops
export const R_OPENAT = 32;
export const R_STATAT = 33;
export const R_READFILE = 34;
export const R_WRITEFILE = 35;
export const R_READDIR = 36;
export const R_MKDIR = 37;
export const R_RM = 38;
export const R_RENAME = 39;
export const R_SYMLINK = 40;
export const R_LINK = 41;
export const R_READLINK = 42;
export const R_REALPATH = 43;
export const R_CHMOD = 44;
export const R_FCHMOD = 45;
export const R_CHOWN = 46;
export const R_UTIMENS = 47;
export const R_ACCESS = 48;
export const R_MKDTEMP = 49;
export const R_COPYFILE = 50;
export const R_TRUNCATE = 51;
export const R_STATFS = 52;

// File watching (inotify)
export const R_INOTIFY_INIT = 56;
export const R_INOTIFY_ADD = 57;
export const R_INOTIFY_RM = 58;

// Networking
export const R_SOCK_OPEN = 64;
export const R_SOCK_BIND = 65;
export const R_SOCK_LISTEN = 66;
export const R_SOCK_ACCEPT = 67;
export const R_SOCK_CONNECT = 68;
export const R_SOCK_NAME = 69;
export const R_SOCK_SETOPT = 70;
export const R_SOCK_GETOPT = 71;
export const R_SOCK_SEND = 72;
export const R_SOCK_RECV = 73;
export const R_SOCK_SHUTDOWN = 74;
export const R_DNS_LOOKUP = 75;

// Subprocesses
export const R_PROC_SPAWN = 80;
export const R_PROC_WAITPID = 81;
export const R_PROC_KILL = 82;

// Process / OS / TTY / PTY
export const R_GETCWD = 88;
export const R_CHDIR = 89;
export const R_GETIDS = 90;
export const R_UMASK = 91;
export const R_TTY_WINSIZE = 92;
export const R_TTY_RAW = 93;
export const R_ISATTY = 94;
export const R_OPENPTY = 95;
export const R_UNAME = 96;
export const R_SYSINFO = 97;
export const R_TTY_SETWINSZ = 98;

// Async epoll watcher + signal hooks
export const R_WATCH_CTL = 104;
export const R_SIG_SET = 105;

// Host-local fast ops (answered by owner over SAB without hitting guest)
export const H_CRYPTO = 257;
export const H_ZLIB = 258;

// SharedArrayBuffer synchronous syscall channel layout
export const JS_CH_REQ = 0;
export const JS_CH_REP = 1;
export const JS_CH_LEN = 2;
export const JS_CH_SLEEP = 3;
export const JS_CH_DATA = 64;
export const JS_CH_INITIAL = JS_CH_DATA + (256 << 10);
export const JS_CH_MAX = JS_CH_DATA + 8 + JS_MAX_FRAME;

export function jsChannelRoom(sab: SharedArrayBuffer, bytes: number): boolean {
	const need = JS_CH_DATA + bytes;
	if (need > JS_CH_MAX) return false;
	if (sab.byteLength < need) {
		let size = sab.byteLength;
		while (size < need) size *= 2;
		sab.grow(Math.min(size, JS_CH_MAX));
	}
	return true;
}

// Wire open flags (asm-generic Linux)
export const O_RDONLY = 0x0;
export const O_WRONLY = 0x1;
export const O_RDWR = 0x2;
export const O_CREAT = 0x40;
export const O_EXCL = 0x80;
export const O_TRUNC = 0x200;
export const O_APPEND = 0x400;
export const O_NONBLOCK = 0x800;
export const O_DSYNC = 0x1000;
export const O_DIRECTORY = 0x10000;
export const O_NOFOLLOW = 0x20000;
export const O_CLOEXEC = 0x80000;
export const O_SYNC = 0x101000;

export const AT_FDCWD = -100;
export const AT_SYMLINK_NOFOLLOW = 0x100;

// Linux epoll / poll flags
export const EPOLLIN = 0x001;
export const EPOLLPRI = 0x002;
export const EPOLLOUT = 0x004;
export const EPOLLERR = 0x008;
export const EPOLLHUP = 0x010;
export const EPOLLRDHUP = 0x2000;
export const EPOLLONESHOT = 0x40000000;

export const WATCH_ADD = 1;
export const WATCH_DEL = 2;
export const WATCH_MOD = 3;

// Linux signal numbers (asm-generic / arm64 / x86_64)
export const SIG_NUM: Record<string, number> = {
	SIGHUP: 1, SIGINT: 2, SIGQUIT: 3, SIGILL: 4, SIGTRAP: 5, SIGABRT: 6,
	SIGBUS: 7, SIGFPE: 8, SIGKILL: 9, SIGUSR1: 10, SIGSEGV: 11, SIGUSR2: 12,
	SIGPIPE: 13, SIGALRM: 14, SIGTERM: 15, SIGCHLD: 17, SIGCONT: 18, SIGSTOP: 19,
	SIGTSTP: 20, SIGTTIN: 21, SIGTTOU: 22, SIGURG: 23, SIGXCPU: 24, SIGXFSZ: 25,
	SIGVTALRM: 26, SIGPROF: 27, SIGWINCH: 28, SIGIO: 29, SIGPWR: 30, SIGSYS: 31,
};

export const NUM_TO_SIG: Record<number, string> = Object.fromEntries(
	Object.entries(SIG_NUM).map(([k, v]) => [v, k]),
);

// Linux errno -> POSIX code + message
export const ERRNO_MAP: Record<number, [string, string]> = {
	1: ["EPERM", "operation not permitted"],
	2: ["ENOENT", "no such file or directory"],
	3: ["ESRCH", "no such process"],
	4: ["EINTR", "interrupted system call"],
	5: ["EIO", "i/o error"],
	6: ["ENXIO", "no such device or address"],
	7: ["E2BIG", "argument list too long"],
	8: ["ENOEXEC", "exec format error"],
	9: ["EBADF", "bad file descriptor"],
	10: ["ECHILD", "no child processes"],
	11: ["EAGAIN", "resource temporarily unavailable"],
	12: ["ENOMEM", "not enough memory"],
	13: ["EACCES", "permission denied"],
	14: ["EFAULT", "bad address"],
	16: ["EBUSY", "resource busy or locked"],
	17: ["EEXIST", "file already exists"],
	18: ["EXDEV", "cross-device link not permitted"],
	19: ["ENODEV", "no such device"],
	20: ["ENOTDIR", "not a directory"],
	21: ["EISDIR", "illegal operation on a directory"],
	22: ["EINVAL", "invalid argument"],
	23: ["ENFILE", "file table overflow"],
	24: ["EMFILE", "too many open files"],
	25: ["ENOTTY", "inappropriate ioctl for device"],
	26: ["ETXTBSY", "text file is busy"],
	27: ["EFBIG", "file too large"],
	28: ["ENOSPC", "no space left on device"],
	29: ["ESPIPE", "invalid seek"],
	30: ["EROFS", "read-only file system"],
	31: ["EMLINK", "too many links"],
	32: ["EPIPE", "broken pipe"],
	34: ["ERANGE", "result too large"],
	36: ["ENAMETOOLONG", "name too long"],
	38: ["ENOSYS", "function not implemented"],
	39: ["ENOTEMPTY", "directory not empty"],
	40: ["ELOOP", "too many symbolic links encountered"],
	88: ["ENOTSOCK", "socket operation on non-socket"],
	90: ["EMSGSIZE", "message too long"],
	92: ["ENOPROTOOPT", "protocol not available"],
	93: ["EPROTONOSUPPORT", "protocol not supported"],
	95: ["EOPNOTSUPP", "operation not supported on socket"],
	97: ["EAFNOSUPPORT", "address family not supported"],
	98: ["EADDRINUSE", "address already in use"],
	99: ["EADDRNOTAVAIL", "address not available"],
	100: ["ENETDOWN", "network is down"],
	101: ["ENETUNREACH", "network is unreachable"],
	103: ["ECONNABORTED", "software caused connection abort"],
	104: ["ECONNRESET", "connection reset by peer"],
	105: ["ENOBUFS", "no buffer space available"],
	106: ["EISCONN", "socket is already connected"],
	107: ["ENOTCONN", "socket is not connected"],
	110: ["ETIMEDOUT", "connection timed out"],
	111: ["ECONNREFUSED", "connection refused"],
	112: ["EHOSTDOWN", "host is down"],
	113: ["EHOSTUNREACH", "host is unreachable"],
	114: ["EALREADY", "connection already in progress"],
	115: ["EINPROGRESS", "operation now in progress"],
};

const utf8Enc = new TextEncoder();

/** Little-endian binary frame encoder (reserves 8-byte header at offset 0). */
export class JsEnc {
	#buf: Uint8Array;
	#dv: DataView;
	#len = 8;

	constructor(initialCap = 128) {
		this.#buf = new Uint8Array(Math.max(16, initialCap));
		this.#dv = new DataView(this.#buf.buffer);
	}

	#grow(need: number): void {
		const total = this.#len + need;
		if (total <= this.#buf.length) return;
		let cap = this.#buf.length;
		while (cap < total) cap *= 2;
		const next = new Uint8Array(cap);
		next.set(this.#buf.subarray(0, this.#len));
		this.#buf = next;
		this.#dv = new DataView(next.buffer);
	}

	u8(v: number): this {
		this.#grow(1);
		this.#buf[this.#len++] = v & 0xff;
		return this;
	}

	u16(v: number): this {
		this.#grow(2);
		this.#dv.setUint16(this.#len, v & 0xffff, true);
		this.#len += 2;
		return this;
	}

	u32(v: number): this {
		this.#grow(4);
		this.#dv.setUint32(this.#len, v >>> 0, true);
		this.#len += 4;
		return this;
	}

	i32(v: number): this {
		this.#grow(4);
		this.#dv.setInt32(this.#len, v | 0, true);
		this.#len += 4;
		return this;
	}

	u64(v: bigint): this {
		this.#grow(8);
		this.#dv.setBigUint64(this.#len, v, true);
		this.#len += 8;
		return this;
	}

	i64(v: bigint): this {
		this.#grow(8);
		this.#dv.setBigInt64(this.#len, v, true);
		this.#len += 8;
		return this;
	}

	bytes(b: Uint8Array): this {
		if (!b.length) return this;
		this.#grow(b.length);
		this.#buf.set(b, this.#len);
		this.#len += b.length;
		return this;
	}

	utf8(s: string): this {
		return this.bytes(utf8Enc.encode(s));
	}

	str(s: string | Uint8Array): this {
		const b = typeof s === "string" ? utf8Enc.encode(s) : s;
		return this.u32(b.length).bytes(b);
	}

	/** Finalize frame with header [op, payloadLen] and return view. */
	frame(op: number): Uint8Array {
		this.#dv.setUint32(0, op >>> 0, true);
		this.#dv.setUint32(4, (this.#len - 8) >>> 0, true);
		return this.#buf.subarray(0, this.#len);
	}
}

export interface JsStartInfo {
	pid: number;
	ppid: number;
	uid: number;
	gid: number;
	euid: number;
	egid: number;
	ttyMask: number;
	rows: number;
	cols: number;
	clockRealOffsetNs: bigint;
	clockMonoOffsetNs: bigint;
	cwd: string;
	execPath: string;
	argv: string[];
	env: Record<string, string>;
}

/** One epoll FD event (fd >= 0) or caught signal event (fd < 0 => signal -fd). */
export interface JsEvent {
	fd: number;
	events: number;
}

export type JsToWorker =
	| { t: "start"; start: JsStartInfo; channel: SharedArrayBuffer; sqliteModule?: WebAssembly.Module; tlsModule?: WebAssembly.Module }
	| { t: "events"; events: JsEvent[] };

export type JsFromWorker =
	| { t: "exit"; code: number }
	| { t: "log"; msg: string };

/** Host-side handle to one JS execution worker. */
export interface JsProgramEndpoint {
	post(msg: JsToWorker, transfer?: Transferable[]): void;
	listen(h: { message(m: JsFromWorker): void; error(e: unknown): void; exit(): void }): void;
	terminate(): void;
}

/** Worker-side handle to its parent port. */
export interface JsProgramPort {
	post(msg: JsFromWorker, transfer?: Transferable[]): void;
	onMessage(fn: (m: JsToWorker) => void): void;
	/** Calls `fn` with what is thrown in this worker, or what a promise is `rejected` with, and nothing catches. The worker lives on. */
	onUncaught(fn: (error: unknown, rejected?: Promise<unknown>) => void): void;
}
