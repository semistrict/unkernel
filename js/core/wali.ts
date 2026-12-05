// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
// WALI (WebAssembly Linux Interface) syscall layer for wasm32/wasm64-wali-linux-musl
// programs (and Binaryen memory64-lowered wasm64->wasm32 builds) running inside
// unkernel's host Wasm worker (wasi-program.ts).
//
// Memory allocation (mmap/munmap/mremap/brk/madvise), futex, clocks, random
// and argv/env initialization are handled locally in the host worker with zero
// vsock round trips. File, socket, epoll, eventfd, timerfd, ioctl, fcntl and
// process syscalls proxy to the real guest Linux 7.3 kernel through kwwasi.c.
//
// Universal: no node: imports, no DOM.

import { Enc, type Maybe, type Reply, then } from "./wasi-program.ts";

/** @internal Size of the shared WALI allocator state buffer (16 KiB: lock, brk, free-list). */
export const WALI_MEM_BYTES = 16384;

// Shared kwwasi request opcodes (must match guest/src/kwwasi.c and js/core/wasi-program.ts).
const R_READ = 16;
const R_PREAD = 17;
const R_WRITE = 18;
const R_PWRITE = 19;
const R_SEEK = 20;
const R_CLOSE = 21;
const R_FTRUNCATE = 33;
const R_FSYNC = 34;
const R_POLL = 37;
const R_SHUTDOWN = 42;
const R_GETCWD = 48;
const R_CHDIR = 49;
const R_GETIDS = 50;
const R_SOCK_LISTEN = 70;
const R_PROC_KILL = 76;
const R_UNAME = 78;
// WALI-specific Linux proxy opcodes (guest/src/kwwasi.c).
const R_WALI_STAT = 80;
const R_WALI_STATFS = 81;
const R_WALI_OPENAT = 82;
const R_WALI_GETDENTS64 = 83;
const R_WALI_EPOLL_CREATE1 = 84;
const R_WALI_EPOLL_CTL = 85;
const R_WALI_EPOLL_PWAIT = 86;
const R_WALI_EVENTFD2 = 87;
const R_WALI_TIMERFD = 88;
const R_WALI_FCNTL = 89;
const R_WALI_IOCTL = 90;
const R_WALI_DUP = 91;
const R_WALI_SOCKPAIR = 92;
const R_WALI_SOCK_RAW = 93;
const R_WALI_FSAT = 94;
const R_WALI_SYS = 95;
const R_WALI_POSIX_SPAWN = 96;

const MAX_IO = 1 << 20;
const PAGE = 65536;
const AT_FDCWD = -100;
const AT_SYMLINK_NOFOLLOW = 0x100;
const AT_REMOVEDIR = 0x200;
const MAP_SHARED = 0x01;
const MAP_FIXED = 0x10;
const MAP_ANONYMOUS = 0x20;
const PROT_WRITE = 0x02;
const SOL_SOCKET = 1;
const SCM_RIGHTS = 1;
const MREMAP_MAYMOVE = 1;
const MADV_DONTNEED = 4;

// Virtual path and fd for wali-musl's init_env() so environment variables load with zero vsock round trips.
const utf8 = new TextEncoder();
const utf8d = new TextDecoder();
const ENV_PATH = "/__wali_env__";
const ENV_PATH_BYTES = utf8.encode(ENV_PATH);
const ENV_FD = 1073741820;

/** Pointer or size parameter from wasm32 (number) or wasm64/lowered-wasm64 (bigint). */
type WVal = number | bigint;
const u32 = (v: WVal): number => Number(v) >>> 0;
const i32 = (v: WVal): number => Number(v) | 0;
const i64 = (v: WVal): bigint => typeof v === "bigint" ? v : BigInt(v);

export interface WaliDylinkHost {
	dlopen(path: string | null, flags: number): Maybe<bigint>;
	dlsym(handle: bigint, name: string): bigint;
	dlclose(handle: bigint): number;
	dlerror(): string;
	runCtors(): void;
}

export interface WaliHost {
	readonly args: Uint8Array[];
	readonly env: Uint8Array[];
	readonly sharedChannel: boolean;
	readonly memory64?: boolean;
	readonly memState: ArrayBuffer | SharedArrayBuffer;
	readonly dylink?: WaliDylinkHost;
	memory(): WebAssembly.Memory;
	callRaw(op: number, req: Enc, tail?: Uint8Array[]): Maybe<Reply>;
	sleep(ms: number): Maybe<void>;
	clockNow(linuxClockId: number): bigint | undefined;
	clockRes(linuxClockId: number): bigint;
	exit(code: number): never;
	threadExit?: (code: number) => never;
	spawnThread(arg: number): number;
	log(msg: string): void;
}

/**
 * Thread-safe page allocator shared between WALI SYS_mmap/SYS_mremap and the
 * wasm64 dynamic linker (DSO .data/.bss, per-thread TLS, worker stacks).
 * Returns byte offset (>= 0) or negative Linux errno.
 */
export function waliAllocPages(
	memState: ArrayBuffer | SharedArrayBuffer,
	memory: WebAssembly.Memory,
	memory64: boolean,
	pages: number,
): number {
	if (pages <= 0) return -22;
	const memCtl = new Int32Array(memState, 0, 4);
	const memFree = new Uint32Array(memState, 16, (WALI_MEM_BYTES - 16) / 4);
	const isMemShared = typeof SharedArrayBuffer !== "undefined" && memState instanceof SharedArrayBuffer;
	const need = (pages * PAGE) >>> 0;
	if (isMemShared) {
		while (Atomics.compareExchange(memCtl, 0, 0, 1) !== 0) {
			Atomics.wait(memCtl, 0, 1, 1);
		}
	}
	try {
		if (!(memCtl[1]! >>> 0)) memCtl[1] = (memory.buffer.byteLength >>> 0) | 0;
		const n = memCtl[2]! | 0;
		for (let i = 0; i < n; i++) {
			const base = memFree[i * 2]!;
			const size = memFree[i * 2 + 1]!;
			if (size >= need) {
				if (size === need) {
					for (let j = i; j < n - 1; j++) {
						memFree[j * 2] = memFree[(j + 1) * 2]!;
						memFree[j * 2 + 1] = memFree[(j + 1) * 2 + 1]!;
					}
					memCtl[2] = n - 1;
				} else {
					memFree[i * 2] = (base + need) >>> 0;
					memFree[i * 2 + 1] = (size - need) >>> 0;
				}
				new Uint8Array(memory.buffer as ArrayBuffer).fill(0, base, base + need);
				return base;
			}
		}
		let prev: number;
		try {
			const grow = memory.grow as (delta: number | bigint) => number | bigint;
			prev = Number(grow.call(memory, memory64 ? BigInt(pages) : pages));
		} catch {
			return -12; // ENOMEM
		}
		if (prev < 0) return -12;
		return (prev * PAGE) >>> 0;
	} finally {
		if (isMemShared) {
			Atomics.store(memCtl, 0, 0);
			Atomics.notify(memCtl, 0, 1);
		}
	}
}

/**
 * Create the `wali` import object for a `wasm32-wali-linux-musl` or
 * `wasm64-wali-linux-musl` (including Binaryen memory64-lowered) module.
 * Every `SYS_*` function returns a 64-bit signed `bigint` (negative = `-errno`).
 */
export function createWaliImports(host: WaliHost, module: WebAssembly.Module): Record<string, unknown> {
	const memCtl = new Int32Array(host.memState, 0, 4);
	const memFree = new Uint32Array(host.memState, 16, (WALI_MEM_BYTES - 16) / 4);
	const MAX_FREE = (memFree.length >> 1) - 1;
	const isMemShared = typeof SharedArrayBuffer !== "undefined" && host.memState instanceof SharedArrayBuffer;
	const isMem64 = !!host.memory64;

	// Build newline-delimited env blob once for wali-musl's init_env().
	const envBlob = (() => {
		let total = 0;
		for (const e of host.env) total += e.length + 1;
		const b = new Uint8Array(total);
		let at = 0;
		for (const e of host.env) {
			b.set(e, at);
			b[at + e.length] = 10; // '\n'
			at += e.length + 1;
		}
		return b;
	})();

	let cachedIds: Int32Array | undefined;
	const u8 = () => new Uint8Array(host.memory().buffer as ArrayBuffer);
	const dv = () => new DataView(host.memory().buffer);
	const rU32 = (r: Reply, off = 0) => new DataView(r.data.buffer, r.data.byteOffset, r.data.byteLength).getUint32(off, true);
	const rI32 = (r: Reply, off = 0) => new DataView(r.data.buffer, r.data.byteOffset, r.data.byteLength).getInt32(off, true);
	const rI64 = (r: Reply, off = 0) => new DataView(r.data.buffer, r.data.byteOffset, r.data.byteLength).getBigInt64(off, true);

	const cstr = (ptr: WVal): Uint8Array => {
		const p = u32(ptr);
		if (!p) return new Uint8Array(0);
		const b = u8();
		let end = p;
		while (end < b.length && b[end] !== 0) end++;
		return b.slice(p, end);
	};
	const isEnvPath = (bytes: Uint8Array): boolean => {
		if (bytes.length !== ENV_PATH_BYTES.length) return false;
		for (let i = 0; i < bytes.length; i++) if (bytes[i] !== ENV_PATH_BYTES[i]) return false;
		return true;
	};

	const lockMem = () => {
		if (!isMemShared) return;
		while (Atomics.compareExchange(memCtl, 0, 0, 1) !== 0) {
			Atomics.wait(memCtl, 0, 1, 1);
		}
	};
	const unlockMem = () => {
		if (!isMemShared) return;
		Atomics.store(memCtl, 0, 0);
		Atomics.notify(memCtl, 0, 1);
	};

	const initBrkUnlocked = (): number => {
		let brk = memCtl[1]! >>> 0;
		if (!brk) {
			brk = host.memory().buffer.byteLength >>> 0;
			memCtl[1] = brk | 0;
		}
		return brk;
	};

	const allocPages = (pages: number): number => waliAllocPages(host.memState, host.memory(), isMem64, pages);

	const freePages = (addr: WVal, len: WVal): void => {
		const a = u32(addr), l = u32(len);
		const start = a & ~(PAGE - 1);
		const end = (a + l + PAGE - 1) & ~(PAGE - 1);
		const size = (end - start) >>> 0;
		if (!start || !size) return;
		lockMem();
		try {
			let n = memCtl[2]! | 0;
			let ins = 0;
			while (ins < n && memFree[ins * 2]! < start) ins++;
			// Coalesce with previous interval if contiguous.
			if (ins > 0 && memFree[(ins - 1) * 2]! + memFree[(ins - 1) * 2 + 1]! === start) {
				memFree[(ins - 1) * 2 + 1] = (memFree[(ins - 1) * 2 + 1]! + size) >>> 0;
				// Also coalesce with next if now contiguous.
				if (ins < n && memFree[(ins - 1) * 2]! + memFree[(ins - 1) * 2 + 1]! === memFree[ins * 2]!) {
					memFree[(ins - 1) * 2 + 1] = (memFree[(ins - 1) * 2 + 1]! + memFree[ins * 2 + 1]!) >>> 0;
					for (let j = ins; j < n - 1; j++) {
						memFree[j * 2] = memFree[(j + 1) * 2]!;
						memFree[j * 2 + 1] = memFree[(j + 1) * 2 + 1]!;
					}
					memCtl[2] = n - 1;
				}
				return;
			}
			// Coalesce with next interval if contiguous.
			if (ins < n && start + size === memFree[ins * 2]!) {
				memFree[ins * 2] = start;
				memFree[ins * 2 + 1] = (memFree[ins * 2 + 1]! + size) >>> 0;
				return;
			}
			if (n >= MAX_FREE) return;
			for (let j = n; j > ins; j--) {
				memFree[j * 2] = memFree[(j - 1) * 2]!;
				memFree[j * 2 + 1] = memFree[(j - 1) * 2 + 1]!;
			}
			memFree[ins * 2] = start;
			memFree[ins * 2 + 1] = size;
			memCtl[2] = n + 1;
		} finally {
			unlockMem();
		}
	};

	interface SharedMap {
		fd: number;
		ownedFd: boolean;
		ptr: number;
		len: number;
		off: bigint;
		writable: boolean;
	}
	const sharedMaps = new Map<number, SharedMap>();

	const writeFromSharedMap = (m: SharedMap): Maybe<void> => {
		if (!m.writable) return undefined;
		const step = (at: number): Maybe<void> => {
			if (at >= m.len) return undefined;
			const want = Math.min(m.len - at, MAX_IO);
			const slice = u8().subarray((m.ptr >>> 0) + at, (m.ptr >>> 0) + at + want);
			return then(host.callRaw(R_PWRITE, new Enc().u32(m.fd).u64(m.off + BigInt(at)), [slice]), (r) => {
				if (r.err) return undefined; // fd may already be closed
				const wrote = r.data.length >= 4 ? rU32(r) : want;
				if (wrote <= 0) return undefined;
				return step(at + wrote);
			});
		};
		return step(0);
	};

	const flushSharedMaps = (list: SharedMap[]): Maybe<void> => {
		const step = (i: number): Maybe<void> => {
			if (i >= list.length) return undefined;
			return then(writeFromSharedMap(list[i]!), () => step(i + 1));
		};
		return step(0);
	};

	const readIntoFileMap = (fd: number, dst: number, len: number, off: bigint): Maybe<bigint> => {
		const step = (at: number): Maybe<bigint> => {
			if (at >= len) return BigInt(dst >>> 0);
			const want = Math.min(len - at, MAX_IO);
			return then(host.callRaw(R_PREAD, new Enc().u32(fd).u32(want).u64(off + BigInt(at))), (r) => {
				if (r.err) return BigInt(-r.err);
				if (r.data.length === 0) return BigInt(dst >>> 0);
				u8().set(r.data, (dst >>> 0) + at);
				if (r.data.length < want) return BigInt(dst >>> 0);
				return step(at + r.data.length);
			});
		};
		return step(0);
	};

	const fetchIds = (): Maybe<Int32Array> => {
		if (cachedIds) return cachedIds;
		return then(host.callRaw(R_GETIDS, new Enc()), (r) => {
			const out = new Int32Array(6);
			if (!r.err && r.data.length >= 24) {
				const v = new DataView(r.data.buffer, r.data.byteOffset, 24);
				for (let i = 0; i < 6; i++) out[i] = v.getInt32(i * 4, true);
			}
			cachedIds = out;
			return out;
		});
	};

	const fillRandom = (ptr: WVal, len: number): void => {
		const b = u8();
		const p = u32(ptr);
		const shared = typeof SharedArrayBuffer !== "undefined" && b.buffer instanceof SharedArrayBuffer;
		for (let at = 0; at < len; at += 65536) {
			const part = b.subarray(p + at, p + Math.min(len, at + 65536));
			if (shared) part.set(crypto.getRandomValues(new Uint8Array(part.length)));
			else crypto.getRandomValues(part);
		}
	};

	// Local (always synchronous) WALI imports.
	const local: Record<string, (...a: any[]) => any> = {
		__init: () => 0,
		__deinit: () => 0,
		__proc_exit: (code: WVal) => host.exit(i32(code)),
		__cl_get_argc: () => host.args.length,
		__cl_get_argv_len: (idx: WVal) => host.args[i32(idx)]?.length ?? 0,
		__cl_copy_argv: (dst: WVal, idx: WVal) => {
			const arg = host.args[i32(idx)];
			if (!arg) return 0;
			const p = u32(dst);
			const b = u8();
			b.set(arg, p);
			b[p + arg.length] = 0;
			return arg.length;
		},
		__get_init_envfile: (dst: WVal, cap: WVal) => {
			if (host.env.length === 0 || u32(cap) < ENV_PATH_BYTES.length + 1) return 0;
			const p = u32(dst);
			const b = u8();
			b.set(ENV_PATH_BYTES, p);
			b[p + ENV_PATH_BYTES.length] = 0;
			return 1;
		},
		__wasm_thread_spawn: (_startFn: WVal, arg: WVal) => host.spawnThread(u32(arg)),
		__set_thread_area: () => 0,
		__wali_dlsym: (handle: WVal, symPtr: WVal): bigint => {
			if (!host.dylink) return 0n;
			const sym = utf8d.decode(cstr(symPtr));
			return host.dylink.dlsym(i64(handle), sym);
		},
		__wali_dlclose: (handle: WVal): number => (host.dylink ? host.dylink.dlclose(i64(handle)) : -1),
		__wali_run_ctors: (): void => { host.dylink?.runCtors(); },
		__wali_dlerror: (bufPtr: WVal, bufLen: WVal): number => {
			if (!host.dylink) return 0;
			const msg = host.dylink.dlerror();
			if (!msg) return 0;
			const cap = u32(bufLen);
			if (!cap) return 0;
			const enc = utf8.encode(msg);
			const n = Math.min(enc.length, cap - 1);
			const p = u32(bufPtr);
			const b = u8();
			b.set(enc.subarray(0, n), p);
			b[p + n] = 0;
			return n;
		},
		feclearexcept: () => 0,
		fegetexceptflag: () => 0,
		feraiseexcept: () => 0,
		fesetexceptflag: () => 0,
		fetestexcept: () => 0,
		fegetround: () => 0,
		fesetround: () => 0,
		fegetenv: () => 0,
		feholdexcept: () => 0,
		fesetenv: () => 0,
		feupdateenv: () => 0,
		SYS_brk: (_addr: WVal): bigint => {
			lockMem();
			try {
				return BigInt(initBrkUnlocked());
			} finally {
				unlockMem();
			}
		},
		SYS_mprotect: (): bigint => 0n,
		SYS_madvise: (addr: WVal, len: WVal, advice: WVal): bigint => {
			if (i32(advice) === MADV_DONTNEED) {
				const p = u32(addr), n = u32(len);
				const b = u8();
				if (p < b.length) b.fill(0, p, Math.min(b.length, p + n));
			}
			return 0n;
		},
		SYS_mremap: (oldAddr: WVal, oldLen: WVal, newLen: WVal, flags: WVal, _newAddr: WVal): bigint => {
			const oa = u32(oldAddr), ol = u32(oldLen), nl = u32(newLen), fl = i32(flags);
			const oldPages = (ol + PAGE - 1) >>> 16;
			const newPages = (nl + PAGE - 1) >>> 16;
			if (newPages <= oldPages) {
				if (newPages < oldPages) freePages(oa + newPages * PAGE, (oldPages - newPages) * PAGE);
				return BigInt(oa);
			}
			if (!(fl & MREMAP_MAYMOVE)) return -12n; // ENOMEM
			const na = allocPages(newPages);
			if (na < 0) return -12n;
			const b = u8();
			b.set(b.subarray(oa, oa + Math.min(ol, nl)), na);
			freePages(oa, ol);
			return BigInt(na >>> 0);
		},
		SYS_futex: (uaddr: WVal, op: WVal, val: WVal, timeoutPtr: WVal, uaddr2: WVal, _val3: WVal): bigint => {
			const buf = host.memory().buffer;
			const shared = typeof SharedArrayBuffer !== "undefined" && buf instanceof SharedArrayBuffer;
			const opN = i32(op), valN = i32(val);
			const cmd = opN & 0x7f;
			const idx = u32(uaddr) >>> 2;
			if (cmd === 0 || cmd === 9) { // FUTEX_WAIT / FUTEX_WAIT_BITSET
				const i32a = new Int32Array(buf);
				if (!shared) return i32a[idx] !== valN ? -11n : 0n;
				let timeoutMs = Infinity;
				const tp = u32(timeoutPtr);
				if (tp) {
					const v = dv();
					const sec = v.getBigInt64(tp, true);
					const nsec = v.getBigInt64(tp + 8, true);
					const ns = sec * 1_000_000_000n + nsec;
					if (cmd === 9) {
						const clk = (opN & 256) ? 0 : 1;
						const now = host.clockNow(clk) ?? 0n;
						timeoutMs = ns <= now ? 0 : Number(ns - now) / 1e6;
					} else {
						timeoutMs = ns <= 0n ? 0 : Number(ns) / 1e6;
					}
				}
				const res = Atomics.wait(i32a, idx, valN, timeoutMs);
				return res === "not-equal" ? -11n : res === "timed-out" ? -110n : 0n;
			}
			if (cmd === 1 || cmd === 10) { // FUTEX_WAKE / FUTEX_WAKE_BITSET
				if (!shared) return 0n;
				return BigInt(Atomics.notify(new Int32Array(buf), idx, u32(val)));
			}
			if (cmd === 3 || cmd === 4) { // FUTEX_REQUEUE / FUTEX_CMP_REQUEUE
				if (!shared) return 0n;
				const i32a = new Int32Array(buf);
				const w1 = Atomics.notify(i32a, idx, u32(val));
				const u2 = u32(uaddr2);
				const w2 = u2 ? Atomics.notify(i32a, u2 >>> 2, u32(timeoutPtr)) : 0;
				return BigInt(w1 + w2);
			}
			return -38n; // ENOSYS
		},
		SYS_clock_gettime: (clk: WVal, tsPtr: WVal): bigint => {
			const ns = host.clockNow(i32(clk));
			if (ns === undefined) return -22n; // EINVAL
			const p = u32(tsPtr);
			const v = dv();
			v.setBigInt64(p, ns / 1_000_000_000n, true);
			v.setBigInt64(p + 8, ns % 1_000_000_000n, true);
			return 0n;
		},
		SYS_clock_getres: (clk: WVal, tsPtr: WVal): bigint => {
			const res = host.clockRes(i32(clk));
			const p = u32(tsPtr);
			if (p) {
				const v = dv();
				v.setBigInt64(p, res / 1_000_000_000n, true);
				v.setBigInt64(p + 8, res % 1_000_000_000n, true);
			}
			return 0n;
		},
		SYS_gettimeofday: (tvPtr: WVal, tzPtr: WVal): bigint => {
			const ns = host.clockNow(0) ?? 0n;
			const p = u32(tvPtr);
			const v = dv();
			if (p) {
				v.setBigInt64(p, ns / 1_000_000_000n, true);
				v.setBigInt64(p + 8, (ns % 1_000_000_000n) / 1000n, true);
			}
			const tz = u32(tzPtr);
			if (tz) {
				v.setInt32(tz, 0, true);
				v.setInt32(tz + 4, 0, true);
			}
			return 0n;
		},
		SYS_getrandom: (buf: WVal, len: WVal, _flags: WVal): bigint => {
			const n = u32(len);
			fillRandom(buf, n);
			return BigInt(n);
		},
		SYS_sched_yield: (): bigint => 0n,
		SYS_rt_sigaction: (): bigint => 0n,
		SYS_rt_sigprocmask: (_how: WVal, _set: WVal, oldset: WVal, sigsetsize: WVal): bigint => {
			const p = u32(oldset);
			if (p) u8().fill(0, p, p + u32(sigsetsize));
			return 0n;
		},
		SYS_sigaltstack: (): bigint => 0n,
		SYS_set_tid_address: (): bigint => 1n,
		SYS_set_robust_list: (): bigint => 0n,
		SYS_prctl: (): bigint => 0n,
		SYS_fadvise: (): bigint => 0n,
		SYS_mlock: (): bigint => 0n,
		SYS_munlock: (): bigint => 0n,
		SYS_exit: (code: WVal): bigint => (host.threadExit ?? host.exit)(i32(code)),
		SYS_exit_group: (code: WVal): bigint => host.exit(i32(code)),
		// Initial setjmp/sigsetjmp call returns 0 so libpng/libjpeg/FreeType happy paths succeed.
		setjmp: (): number => 0,
		sigsetjmp: (): number => 0,
	};

	const readIovs = (iovPtr: WVal, iovCnt: WVal): Array<[number, number]> => {
		const p = u32(iovPtr), n = Math.min(i32(iovCnt), 1024);
		const v = dv();
		const out: Array<[number, number]> = [];
		// LP64 (native wasm64 AND Binaryen memory64-lowered wasm64) passes bigint pointers and uses 16-byte struct iovec.
		if (typeof iovPtr === "bigint") {
			for (let i = 0; i < n; i++) {
				out.push([
					Number(v.getBigUint64(p + i * 16, true)) >>> 0,
					Number(v.getBigUint64(p + i * 16 + 8, true)) >>> 0,
				]);
			}
		} else {
			for (let i = 0; i < n; i++) out.push([v.getUint32(p + i * 8, true), v.getUint32(p + i * 8 + 4, true)]);
		}
		return out;
	};

	const writeUts = (buf: WVal, data: Uint8Array): void => {
		const b = u8();
		const p = u32(buf);
		b.fill(0, p, p + 390);
		const rv = new DataView(data.buffer, data.byteOffset, data.byteLength);
		let at = 0;
		for (let i = 0; i < 5 && at + 4 <= data.length; i++) {
			const len = rv.getUint32(at, true);
			at += 4;
			const take = Math.min(len, 64);
			b.set(data.subarray(at, at + take), p + i * 65);
			at += len;
		}
	};

	// Remote (may proxy to kwwasi; sync on shared channel, JSPI Suspending otherwise).
	const remote: Record<string, (...a: any[]) => Maybe<bigint>> = {
		SYS_mmap: (addr: WVal, len: WVal, prot: WVal, flags: WVal, fd: WVal, off: WVal): Maybe<bigint> => {
			const uaddr = u32(addr), ulen = u32(len), fl = i32(flags), fdN = i32(fd);
			if (!ulen) return -22n;
			const pages = (ulen + PAGE - 1) >>> 16;
			let ptr: number;
			if ((fl & MAP_FIXED) !== 0 && uaddr !== 0 && uaddr + ulen <= host.memory().buffer.byteLength) {
				ptr = uaddr;
				if (fl & MAP_ANONYMOUS) u8().fill(0, ptr, ptr + ulen);
			} else {
				ptr = allocPages(pages);
				if (ptr < 0) return BigInt(ptr);
			}
			if ((fl & MAP_ANONYMOUS) !== 0 || fdN < 0) return BigInt(ptr >>> 0);
			const offB = i64(off);
			if (fdN === ENV_FD) {
				const start = Number(offB);
				const slice = envBlob.subarray(start, Math.min(envBlob.length, start + ulen));
				u8().set(slice, ptr);
				return BigInt(ptr >>> 0);
			}
			return then(readIntoFileMap(fdN, ptr, ulen, offB), (res) => {
				if (res >= 0n && (fl & MAP_SHARED) !== 0) {
					const writable = (i32(prot) & PROT_WRITE) !== 0;
					if (writable) {
						// Keep a private CLOEXEC dup so Wayland clients (e.g. GTK4 wl_shm_pool) that
						// close(fd) right after mmap() still flush painted pixels on sendmsg()/munmap().
						return then(host.callRaw(R_WALI_FCNTL, new Enc().u32(fdN).u32(1030).u64(128n)), (dr) => {
							const dupFd = !dr.err ? Number(rI64(dr)) : -1;
							sharedMaps.set(ptr >>> 0, {
								fd: dupFd >= 0 ? dupFd : fdN,
								ownedFd: dupFd >= 0,
								ptr: ptr >>> 0,
								len: ulen,
								off: offB,
								writable: true,
							});
							return res;
						});
					}
					sharedMaps.set(ptr >>> 0, {
						fd: fdN,
						ownedFd: false,
						ptr: ptr >>> 0,
						len: ulen,
						off: offB,
						writable: false,
					});
				}
				return res;
			});
		},
		SYS_munmap: (addr: WVal, len: WVal): Maybe<bigint> => {
			const p = u32(addr);
			const m = sharedMaps.get(p);
			if (m) {
				sharedMaps.delete(p);
				const finish = (): Maybe<bigint> => {
					freePages(addr, len);
					return m.ownedFd ? then(host.callRaw(R_CLOSE, new Enc().u32(m.fd)), () => 0n) : 0n;
				};
				return then(writeFromSharedMap(m), finish);
			}
			freePages(addr, len);
			return 0n;
		},
		SYS_msync: (addr: WVal, len: WVal, _flags: WVal): Maybe<bigint> => {
			const start = u32(addr), end = start + u32(len);
			const hits: SharedMap[] = [];
			for (const m of sharedMaps.values()) {
				if (m.writable && m.ptr < end && m.ptr + m.len > start) hits.push(m);
			}
			if (!hits.length) return 0n;
			return then(flushSharedMaps(hits), () => 0n);
		},
		SYS_read: (fd: WVal, buf: WVal, count: WVal): Maybe<bigint> => {
			const want = Math.min(u32(count), MAX_IO);
			if (!want) return 0n;
			const p = u32(buf);
			return then(host.callRaw(R_READ, new Enc().u32(i32(fd)).u32(want)), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data, p);
				return BigInt(r.data.length);
			});
		},
		SYS_pread64: (fd: WVal, buf: WVal, count: WVal, off: WVal): Maybe<bigint> => {
			const want = Math.min(u32(count), MAX_IO);
			if (!want) return 0n;
			const p = u32(buf);
			return then(host.callRaw(R_PREAD, new Enc().u32(i32(fd)).u32(want).u64(i64(off))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data, p);
				return BigInt(r.data.length);
			});
		},
		SYS_write: (fd: WVal, buf: WVal, count: WVal): Maybe<bigint> => {
			const n = Math.min(u32(count), MAX_IO);
			if (!n) return 0n;
			const p = u32(buf);
			return then(host.callRaw(R_WRITE, new Enc().u32(i32(fd)), [u8().subarray(p, p + n)]), (r) =>
				r.err ? BigInt(-r.err) : BigInt(rU32(r)));
		},
		SYS_pwrite64: (fd: WVal, buf: WVal, count: WVal, off: WVal): Maybe<bigint> => {
			const n = Math.min(u32(count), MAX_IO);
			if (!n) return 0n;
			const p = u32(buf);
			return then(host.callRaw(R_PWRITE, new Enc().u32(i32(fd)).u64(i64(off)), [u8().subarray(p, p + n)]), (r) =>
				r.err ? BigInt(-r.err) : BigInt(rU32(r)));
		},
		SYS_readv: (fd: WVal, iovPtr: WVal, iovCnt: WVal): Maybe<bigint> => {
			const iovs = readIovs(iovPtr, iovCnt);
			const total = Math.min(MAX_IO, iovs.reduce((s, [, l]) => s + l, 0));
			if (!total) return 0n;
			return then(host.callRaw(R_READ, new Enc().u32(i32(fd)).u32(total)), (r) => {
				if (r.err) return BigInt(-r.err);
				const b = u8();
				let at = 0;
				for (const [p, l] of iovs) {
					if (at >= r.data.length) break;
					const take = Math.min(l, r.data.length - at);
					b.set(r.data.subarray(at, at + take), p);
					at += take;
				}
				return BigInt(at);
			});
		},
		SYS_writev: (fd: WVal, iovPtr: WVal, iovCnt: WVal): Maybe<bigint> => {
			const iovs = readIovs(iovPtr, iovCnt);
			const b = u8();
			const chunks: Uint8Array[] = [];
			let total = 0;
			for (const [p, l] of iovs) {
				if (l === 0) continue;
				const take = Math.min(l, MAX_IO - total);
				if (take <= 0) break;
				chunks.push(b.subarray(p, p + take));
				total += take;
			}
			if (!total) return 0n;
			return then(host.callRaw(R_WRITE, new Enc().u32(i32(fd)), chunks), (r) =>
				r.err ? BigInt(-r.err) : BigInt(rU32(r)));
		},
		SYS_open: (pathPtr: WVal, flags: WVal, mode: WVal): Maybe<bigint> => {
			const path = cstr(pathPtr);
			if (isEnvPath(path)) return BigInt(ENV_FD);
			return then(host.callRaw(R_WALI_OPENAT, new Enc().u32(AT_FDCWD).u32(i32(flags)).u32(i32(mode)).bytes(path)), (r) =>
				r.err ? BigInt(-r.err) : BigInt(rU32(r)));
		},
		SYS_openat: (dirfd: WVal, pathPtr: WVal, flags: WVal, mode: WVal): Maybe<bigint> => {
			const path = cstr(pathPtr);
			if (isEnvPath(path)) return BigInt(ENV_FD);
			return then(host.callRaw(R_WALI_OPENAT, new Enc().u32(i32(dirfd)).u32(i32(flags)).u32(i32(mode)).bytes(path)), (r) =>
				r.err ? BigInt(-r.err) : BigInt(rU32(r)));
		},
		SYS_close: (fd: WVal): Maybe<bigint> => {
			const fdN = i32(fd);
			if (fdN === ENV_FD) return 0n;
			return then(host.callRaw(R_CLOSE, new Enc().u32(fdN)), (r) => BigInt(-r.err));
		},
		SYS_lseek: (fd: WVal, off: WVal, whence: WVal): Maybe<bigint> =>
			then(host.callRaw(R_SEEK, new Enc().u32(i32(fd)).u32(i32(whence)).u64(i64(off))), (r) =>
				r.err ? BigInt(-r.err) : rI64(r)),
		SYS_stat: (pathPtr: WVal, bufPtr: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr);
			return then(host.callRaw(R_WALI_STAT, new Enc().u32(AT_FDCWD).u32(0).bytes(cstr(pathPtr))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 144), bp);
				return 0n;
			});
		},
		SYS_lstat: (pathPtr: WVal, bufPtr: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr);
			return then(host.callRaw(R_WALI_STAT, new Enc().u32(AT_FDCWD).u32(AT_SYMLINK_NOFOLLOW).bytes(cstr(pathPtr))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 144), bp);
				return 0n;
			});
		},
		SYS_fstat: (fd: WVal, bufPtr: WVal): Maybe<bigint> => {
			const fdN = i32(fd), bp = u32(bufPtr);
			if (fdN === ENV_FD) {
				u8().fill(0, bp, bp + 144);
				const v = dv();
				v.setBigUint64(bp + 16, 1n, true); // st_nlink
				v.setUint32(bp + 24, 0o100444, true); // st_mode (S_IFREG | 0444)
				v.setBigInt64(bp + 48, BigInt(envBlob.length), true); // st_size
				v.setBigInt64(bp + 56, 4096n, true); // st_blksize
				return 0n;
			}
			return then(host.callRaw(R_WALI_STAT, new Enc().u32(fdN).u32(0xffffffff)), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 144), bp);
				return 0n;
			});
		},
		SYS_newfstatat: (dirfd: WVal, pathPtr: WVal, bufPtr: WVal, flags: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr);
			return then(host.callRaw(R_WALI_STAT, new Enc().u32(i32(dirfd)).u32(i32(flags)).bytes(cstr(pathPtr))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 144), bp);
				return 0n;
			});
		},
		SYS_statx: (dirfd: WVal, pathPtr: WVal, flags: WVal, _mask: WVal, bufPtr: WVal): Maybe<bigint> => {
			const p = u32(bufPtr);
			return then(host.callRaw(R_WALI_STAT, new Enc().u32(i32(dirfd)).u32(i32(flags)).bytes(cstr(pathPtr))), (r) => {
				if (r.err) return BigInt(-r.err);
				// Convert 144B kstat into 256B Linux struct statx.
				const src = new DataView(r.data.buffer, r.data.byteOffset, 144);
				u8().fill(0, p, p + 256);
				const dst = dv();
				dst.setUint32(p + 0, 0x7ff, true); // stx_mask (STATX_BASIC_STATS)
				dst.setUint32(p + 4, Number(src.getBigUint64(56, true)), true); // stx_blksize
				dst.setUint32(p + 16, Number(src.getBigUint64(16, true)), true); // stx_nlink
				dst.setUint32(p + 20, src.getUint32(28, true), true); // stx_uid
				dst.setUint32(p + 24, src.getUint32(32, true), true); // stx_gid
				dst.setUint16(p + 28, src.getUint32(24, true) & 0xffff, true); // stx_mode
				dst.setBigUint64(p + 32, src.getBigUint64(8, true), true); // stx_ino
				dst.setBigUint64(p + 40, src.getBigUint64(48, true), true); // stx_size
				dst.setBigUint64(p + 48, src.getBigUint64(64, true), true); // stx_blocks
				dst.setBigInt64(p + 64, src.getBigInt64(72, true), true); // atime.tv_sec
				dst.setUint32(p + 72, Number(src.getBigInt64(80, true)), true); // atime.tv_nsec
				dst.setBigInt64(p + 96, src.getBigInt64(104, true), true); // ctime.tv_sec
				dst.setUint32(p + 104, Number(src.getBigInt64(112, true)), true); // ctime.tv_nsec
				dst.setBigInt64(p + 112, src.getBigInt64(88, true), true); // mtime.tv_sec
				dst.setUint32(p + 120, Number(src.getBigInt64(96, true)), true); // mtime.tv_nsec
				const dev = src.getBigUint64(0, true);
				dst.setUint32(p + 136, Number((dev >> 8n) & 0xfffn), true); // stx_dev_major
				dst.setUint32(p + 140, Number(dev & 0xffn), true); // stx_dev_minor
				return 0n;
			});
		},
		SYS_statfs: (pathPtr: WVal, bufPtr: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr);
			return then(host.callRaw(R_WALI_STATFS, new Enc().u32(-1).bytes(cstr(pathPtr))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 120), bp);
				return 0n;
			});
		},
		SYS_fstatfs: (fd: WVal, bufPtr: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr);
			return then(host.callRaw(R_WALI_STATFS, new Enc().u32(i32(fd))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 120), bp);
				return 0n;
			});
		},
		SYS_getdents64: (fd: WVal, bufPtr: WVal, count: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr);
			return then(host.callRaw(R_WALI_GETDENTS64, new Enc().u32(i32(fd)).u32(Math.min(u32(count), MAX_IO))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data, bp);
				return BigInt(r.data.length);
			});
		},
		SYS_access: (pathPtr: WVal, mode: WVal): Maybe<bigint> => {
			const path = cstr(pathPtr);
			if (isEnvPath(path)) return 0n;
			return then(host.callRaw(R_WALI_FSAT, new Enc().u32(8).u32(AT_FDCWD).u32(i32(mode)).u32(0).bytes(path)), (r) => BigInt(-r.err));
		},
		SYS_faccessat: (dirfd: WVal, pathPtr: WVal, mode: WVal, flags: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(8).u32(i32(dirfd)).u32(i32(mode)).u32(i32(flags)).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_faccessat2: (dirfd: WVal, pathPtr: WVal, mode: WVal, flags: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(8).u32(i32(dirfd)).u32(i32(mode)).u32(i32(flags)).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_getcwd: (bufPtr: WVal, size: WVal): Maybe<bigint> => {
			const p = u32(bufPtr), cap = u32(size);
			return then(host.callRaw(R_GETCWD, new Enc()), (r) => {
				if (r.err) return BigInt(-r.err);
				if (r.data.length + 1 > cap) return -34n; // ERANGE
				const b = u8();
				b.set(r.data, p);
				b[p + r.data.length] = 0;
				return BigInt(r.data.length + 1);
			});
		},
		SYS_chdir: (pathPtr: WVal): Maybe<bigint> =>
			then(host.callRaw(R_CHDIR, new Enc().bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_fchdir: (fd: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(10).u32(i32(fd))), (r) => BigInt(-r.err)),
		SYS_mkdir: (pathPtr: WVal, mode: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(0).u32(AT_FDCWD).u32(i32(mode)).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_mkdirat: (dirfd: WVal, pathPtr: WVal, mode: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(0).u32(i32(dirfd)).u32(i32(mode)).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_rmdir: (pathPtr: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(1).u32(AT_FDCWD).u32(AT_REMOVEDIR).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_unlink: (pathPtr: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(1).u32(AT_FDCWD).u32(0).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_unlinkat: (dirfd: WVal, pathPtr: WVal, flags: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(1).u32(i32(dirfd)).u32(i32(flags)).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_rename: (o: WVal, n: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(2).u32(AT_FDCWD).u32(AT_FDCWD).u32(0).str(cstr(o)).str(cstr(n))), (r) => BigInt(-r.err)),
		SYS_renameat: (od: WVal, o: WVal, nd: WVal, n: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(2).u32(i32(od)).u32(i32(nd)).u32(0).str(cstr(o)).str(cstr(n))), (r) => BigInt(-r.err)),
		SYS_renameat2: (od: WVal, o: WVal, nd: WVal, n: WVal, fl: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(2).u32(i32(od)).u32(i32(nd)).u32(i32(fl)).str(cstr(o)).str(cstr(n))), (r) => BigInt(-r.err)),
		SYS_link: (o: WVal, n: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(3).u32(AT_FDCWD).u32(AT_FDCWD).u32(0).str(cstr(o)).str(cstr(n))), (r) => BigInt(-r.err)),
		SYS_linkat: (od: WVal, o: WVal, nd: WVal, n: WVal, fl: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(3).u32(i32(od)).u32(i32(nd)).u32(i32(fl)).str(cstr(o)).str(cstr(n))), (r) => BigInt(-r.err)),
		SYS_symlink: (t: WVal, l: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(4).u32(AT_FDCWD).str(cstr(t)).str(cstr(l))), (r) => BigInt(-r.err)),
		SYS_symlinkat: (t: WVal, fd: WVal, l: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(4).u32(i32(fd)).str(cstr(t)).str(cstr(l))), (r) => BigInt(-r.err)),
		SYS_readlink: (pathPtr: WVal, bufPtr: WVal, cap: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr), c = u32(cap);
			return then(host.callRaw(R_WALI_FSAT, new Enc().u32(5).u32(AT_FDCWD).bytes(cstr(pathPtr))), (r) => {
				if (r.err) return BigInt(-r.err);
				const take = Math.min(c, r.data.length);
				u8().set(r.data.subarray(0, take), bp);
				return BigInt(take);
			});
		},
		SYS_readlinkat: (dirfd: WVal, pathPtr: WVal, bufPtr: WVal, cap: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr), c = u32(cap);
			return then(host.callRaw(R_WALI_FSAT, new Enc().u32(5).u32(i32(dirfd)).bytes(cstr(pathPtr))), (r) => {
				if (r.err) return BigInt(-r.err);
				const take = Math.min(c, r.data.length);
				u8().set(r.data.subarray(0, take), bp);
				return BigInt(take);
			});
		},
		SYS_chmod: (pathPtr: WVal, mode: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(6).u32(AT_FDCWD).u32(i32(mode)).u32(0).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_fchmod: (fd: WVal, mode: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(6).u32(i32(fd)).u32(i32(mode)).u32(0)), (r) => BigInt(-r.err)),
		SYS_fchmodat: (dirfd: WVal, pathPtr: WVal, mode: WVal, fl: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(6).u32(i32(dirfd)).u32(i32(mode)).u32(i32(fl)).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_chown: (pathPtr: WVal, uid: WVal, gid: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(7).u32(AT_FDCWD).u32(i32(uid)).u32(i32(gid)).u32(0).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_fchown: (fd: WVal, uid: WVal, gid: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(7).u32(i32(fd)).u32(i32(uid)).u32(i32(gid)).u32(0)), (r) => BigInt(-r.err)),
		SYS_fchownat: (dirfd: WVal, pathPtr: WVal, uid: WVal, gid: WVal, fl: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(7).u32(i32(dirfd)).u32(i32(uid)).u32(i32(gid)).u32(i32(fl)).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_utimensat: (dirfd: WVal, pathPtr: WVal, tsPtr: WVal, fl: WVal): Maybe<bigint> => {
			const UTIME_NOW = 0x3fffffffn;
			let as = 0n, ans = UTIME_NOW, ms = 0n, mns = UTIME_NOW;
			const tp = u32(tsPtr);
			if (tp) {
				const v = dv();
				as = v.getBigInt64(tp, true);
				ans = v.getBigInt64(tp + 8, true);
				ms = v.getBigInt64(tp + 16, true);
				mns = v.getBigInt64(tp + 24, true);
			}
			const req = new Enc().u32(9).u32(i32(dirfd)).u32(i32(fl)).u64(as).u64(ans).u64(ms).u64(mns);
			if (u32(pathPtr)) req.bytes(cstr(pathPtr));
			return then(host.callRaw(R_WALI_FSAT, req), (r) => BigInt(-r.err));
		},
		SYS_umask: (mask: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(11).u32(i32(mask))), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_ftruncate: (fd: WVal, len: WVal): Maybe<bigint> =>
			then(host.callRaw(R_FTRUNCATE, new Enc().u32(i32(fd)).u64(i64(len))), (r) => BigInt(-r.err)),
		SYS_truncate: (pathPtr: WVal, len: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(12).u64(i64(len)).bytes(cstr(pathPtr))), (r) => BigInt(-r.err)),
		SYS_fsync: (fd: WVal): Maybe<bigint> =>
			then(host.callRaw(R_FSYNC, new Enc().u32(i32(fd)).u32(0)), (r) => BigInt(-r.err)),
		SYS_fdatasync: (fd: WVal): Maybe<bigint> =>
			then(host.callRaw(R_FSYNC, new Enc().u32(i32(fd)).u32(1)), (r) => BigInt(-r.err)),
		SYS_flock: (fd: WVal, op: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_FSAT, new Enc().u32(13).u32(i32(fd)).u32(i32(op))), (r) => BigInt(-r.err)),
		SYS_dup: (fd: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_DUP, new Enc().u32(0).u32(i32(fd)).u32(0).u32(0)), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_dup2: (o: WVal, n: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_DUP, new Enc().u32(1).u32(i32(o)).u32(i32(n)).u32(0)), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_dup3: (o: WVal, n: WVal, fl: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_DUP, new Enc().u32(2).u32(i32(o)).u32(i32(n)).u32(i32(fl))), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_pipe: (fdsPtr: WVal): Maybe<bigint> => {
			const fp = u32(fdsPtr);
			return then(host.callRaw(R_WALI_FSAT, new Enc().u32(16).u32(0)), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 8), fp);
				return 0n;
			});
		},
		SYS_pipe2: (fdsPtr: WVal, flags: WVal): Maybe<bigint> => {
			const fp = u32(fdsPtr);
			return then(host.callRaw(R_WALI_FSAT, new Enc().u32(16).u32(i32(flags))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 8), fp);
				return 0n;
			});
		},
		SYS_fcntl: (fd: WVal, cmd: WVal, arg: WVal): Maybe<bigint> => {
			const c = i32(cmd);
			const req = new Enc().u32(i32(fd)).u32(c).u64(i64(arg));
			const isFlock = c === 5 || c === 6 || c === 7 || c === 36 || c === 37 || c === 38;
			const p = isFlock ? u32(arg) : 0;
			if (isFlock && p) req.bytes(u8().subarray(p, p + 32));
			return then(host.callRaw(R_WALI_FCNTL, req), (r) => {
				if (r.err) return BigInt(-r.err);
				if ((c === 5 || c === 36) && p && r.data.length >= 40)
					u8().set(r.data.subarray(8, 40), p);
				return rI64(r);
			});
		},
		SYS_ioctl: (fd: WVal, reqId: WVal, argPtr: WVal): Maybe<bigint> => {
			const reqN = u32(reqId);
			const req = new Enc().u32(i32(fd)).u32(reqN);
			const p = u32(argPtr);
			// Pack input payload for write ioctls (TIOCSWINSZ=0x5414, TCSETS*=0x5402..0x5404, FIONBIO=0x5421).
			if (reqN === 0x5414 && p) req.bytes(u8().subarray(p, p + 8));
			else if ((reqN === 0x5402 || reqN === 0x5403 || reqN === 0x5404) && p) req.bytes(u8().subarray(p, p + 60));
			else if (reqN === 0x5421 && p) req.bytes(u8().subarray(p, p + 4));
			return then(host.callRaw(R_WALI_IOCTL, req), (r) => {
				if (r.err) return BigInt(-r.err);
				const res = rI32(r, 0);
				if (p && r.data.length > 4) u8().set(r.data.subarray(4), p);
				return BigInt(res);
			});
		},
		SYS_poll: (fdsPtr: WVal, nfds: WVal, timeout: WVal): Maybe<bigint> => {
			const n = Number(nfds), tmo = i32(timeout);
			if (n === 0) {
				if (tmo > 0) return then(host.sleep(tmo), () => 0n);
				return 0n;
			}
			const p = u32(fdsPtr), v = dv();
			const req = new Enc().u32(tmo).u32(n);
			for (let i = 0; i < n; i++) {
				req.u32(v.getInt32(p + i * 8, true));
				req.u32(v.getInt16(p + i * 8 + 4, true) & 0xffff);
			}
			return then(host.callRaw(R_POLL, req), (r) => {
				if (r.err) return BigInt(-r.err);
				const rv = new DataView(r.data.buffer, r.data.byteOffset, r.data.byteLength);
				const out = dv();
				let ready = 0;
				for (let i = 0; i < n; i++) {
					const ev = rv.getUint32(i * 4, true);
					out.setInt16(p + i * 8 + 6, ev & 0xffff, true);
					if (ev) ready++;
				}
				return BigInt(ready);
			});
		},
		SYS_ppoll: (fdsPtr: WVal, nfds: WVal, tsPtr: WVal, _sig: WVal, _sigsz: WVal): Maybe<bigint> => {
			let timeout = -1;
			const tp = u32(tsPtr);
			if (tp) {
				const v = dv();
				timeout = Number(v.getBigInt64(tp, true)) * 1000 + Math.ceil(Number(v.getBigInt64(tp + 8, true)) / 1e6);
			}
			return remote.SYS_poll!(fdsPtr, nfds, timeout);
		},
		SYS_nanosleep: (reqPtr: WVal, remPtr: WVal): Maybe<bigint> => {
			const p = u32(reqPtr), v = dv();
			const ms = Number(v.getBigInt64(p, true)) * 1000 + Number(v.getBigInt64(p + 8, true)) / 1e6;
			const rem = u32(remPtr);
			if (rem) { v.setBigInt64(rem, 0n, true); v.setBigInt64(rem + 8, 0n, true); }
			if (ms <= 0) return 0n;
			return then(host.sleep(ms), () => 0n);
		},
		SYS_clock_nanosleep: (clk: WVal, flags: WVal, reqPtr: WVal, remPtr: WVal): Maybe<bigint> => {
			const p = u32(reqPtr), v = dv();
			let ns = v.getBigInt64(p, true) * 1_000_000_000n + v.getBigInt64(p + 8, true);
			if (i32(flags) & 1) { // TIMER_ABSTIME
				const now = host.clockNow(i32(clk)) ?? 0n;
				ns = ns > now ? ns - now : 0n;
			}
			const rem = u32(remPtr);
			if (rem) { v.setBigInt64(rem, 0n, true); v.setBigInt64(rem + 8, 0n, true); }
			if (ns <= 0n) return 0n;
			return then(host.sleep(Number(ns) / 1e6), () => 0n);
		},
		SYS_epoll_create1: (flags: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_EPOLL_CREATE1, new Enc().u32(i32(flags))), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_epoll_create: (_size: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_EPOLL_CREATE1, new Enc().u32(0)), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_epoll_ctl: (epfd: WVal, op: WVal, fd: WVal, evPtr: WVal): Maybe<bigint> => {
			const p = u32(evPtr);
			const req = new Enc().u32(i32(epfd)).u32(i32(op)).u32(i32(fd)).u32(p ? 1 : 0);
			if (p) {
				const v = dv();
				req.u32(v.getUint32(p, true)).u64(v.getBigUint64(p + 4, true));
			} else {
				req.u32(0).u64(0n);
			}
			return then(host.callRaw(R_WALI_EPOLL_CTL, req), (r) => BigInt(-r.err));
		},
		SYS_epoll_pwait: (epfd: WVal, evsPtr: WVal, maxev: WVal, timeout: WVal, _sig: WVal, _sigsz: WVal): Maybe<bigint> => {
			const ep = u32(evsPtr);
			return then(host.callRaw(R_WALI_EPOLL_PWAIT, new Enc().u32(i32(epfd)).u32(i32(maxev)).u32(i32(timeout))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data, ep);
				return BigInt(Math.floor(r.data.length / 12));
			});
		},
		SYS_epoll_wait: (epfd: WVal, evsPtr: WVal, maxev: WVal, timeout: WVal): Maybe<bigint> =>
			remote.SYS_epoll_pwait!(epfd, evsPtr, maxev, timeout, 0, 0),
		SYS_eventfd: (initval: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_EVENTFD2, new Enc().u32(u32(initval)).u32(0)), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_eventfd2: (initval: WVal, flags: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_EVENTFD2, new Enc().u32(u32(initval)).u32(i32(flags))), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_timerfd_create: (clk: WVal, flags: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_TIMERFD, new Enc().u32(0).u32(i32(clk)).u32(i32(flags))), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_timerfd_settime: (fd: WVal, flags: WVal, newPtr: WVal, oldPtr: WVal): Maybe<bigint> => {
			const np = u32(newPtr), op = u32(oldPtr), v = dv();
			const req = new Enc().u32(1).u32(i32(fd)).u32(i32(flags))
				.u64(v.getBigInt64(np, true)).u64(v.getBigInt64(np + 8, true))
				.u64(v.getBigInt64(np + 16, true)).u64(v.getBigInt64(np + 24, true));
			return then(host.callRaw(R_WALI_TIMERFD, req), (r) => {
				if (r.err) return BigInt(-r.err);
				if (op) u8().set(r.data.subarray(0, 32), op);
				return 0n;
			});
		},
		SYS_timerfd_gettime: (fd: WVal, curPtr: WVal): Maybe<bigint> => {
			const cp = u32(curPtr);
			return then(host.callRaw(R_WALI_TIMERFD, new Enc().u32(2).u32(i32(fd))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 32), cp);
				return 0n;
			});
		},
		SYS_socket: (dom: WVal, typ: WVal, proto: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(9).u32(i32(dom)).u32(i32(typ)).u32(i32(proto))), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_socketpair: (dom: WVal, typ: WVal, proto: WVal, svPtr: WVal): Maybe<bigint> => {
			const sp = u32(svPtr);
			return then(host.callRaw(R_WALI_SOCKPAIR, new Enc().u32(i32(dom)).u32(i32(typ)).u32(i32(proto))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 8), sp);
				return 0n;
			});
		},
		SYS_connect: (fd: WVal, addrPtr: WVal, addrLen: WVal): Maybe<bigint> => {
			const p = u32(addrPtr), l = u32(addrLen);
			return then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(0).u32(i32(fd)), [u8().subarray(p, p + l)]), (r) => BigInt(-r.err));
		},
		SYS_bind: (fd: WVal, addrPtr: WVal, addrLen: WVal): Maybe<bigint> => {
			const p = u32(addrPtr), l = u32(addrLen);
			return then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(1).u32(i32(fd)), [u8().subarray(p, p + l)]), (r) => BigInt(-r.err));
		},
		SYS_listen: (fd: WVal, backlog: WVal): Maybe<bigint> =>
			then(host.callRaw(R_SOCK_LISTEN, new Enc().u32(i32(fd)).u32(i32(backlog))), (r) => BigInt(-r.err)),
		SYS_accept: (fd: WVal, addrPtr: WVal, lenPtr: WVal): Maybe<bigint> =>
			remote.SYS_accept4!(fd, addrPtr, lenPtr, 0),
		SYS_accept4: (fd: WVal, addrPtr: WVal, lenPtr: WVal, flags: WVal): Maybe<bigint> => {
			const ap = u32(addrPtr), lp = u32(lenPtr);
			return then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(2).u32(i32(fd)).u32(i32(flags))), (r) => {
				if (r.err) return BigInt(-r.err);
				const nfd = rU32(r, 0);
				const sa = r.data.subarray(4);
				if (ap && lp) {
					const cap = dv().getUint32(lp, true);
					u8().set(sa.subarray(0, Math.min(cap, sa.length)), ap);
					dv().setUint32(lp, sa.length, true);
				}
				return BigInt(nfd);
			});
		},
		SYS_getsockname: (fd: WVal, addrPtr: WVal, lenPtr: WVal): Maybe<bigint> => {
			const ap = u32(addrPtr), lp = u32(lenPtr);
			return then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(3).u32(i32(fd))), (r) => {
				if (r.err) return BigInt(-r.err);
				if (ap && lp) {
					const cap = dv().getUint32(lp, true);
					u8().set(r.data.subarray(0, Math.min(cap, r.data.length)), ap);
					dv().setUint32(lp, r.data.length, true);
				}
				return 0n;
			});
		},
		SYS_getpeername: (fd: WVal, addrPtr: WVal, lenPtr: WVal): Maybe<bigint> => {
			const ap = u32(addrPtr), lp = u32(lenPtr);
			return then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(4).u32(i32(fd))), (r) => {
				if (r.err) return BigInt(-r.err);
				if (ap && lp) {
					const cap = dv().getUint32(lp, true);
					u8().set(r.data.subarray(0, Math.min(cap, r.data.length)), ap);
					dv().setUint32(lp, r.data.length, true);
				}
				return 0n;
			});
		},
		SYS_setsockopt: (fd: WVal, lvl: WVal, opt: WVal, valPtr: WVal, valLen: WVal): Maybe<bigint> => {
			const p = u32(valPtr), l = u32(valLen);
			return then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(5).u32(i32(fd)).u32(i32(lvl)).u32(i32(opt)), [u8().subarray(p, p + l)]), (r) => BigInt(-r.err));
		},
		SYS_getsockopt: (fd: WVal, lvl: WVal, opt: WVal, valPtr: WVal, lenPtr: WVal): Maybe<bigint> => {
			const vp = u32(valPtr), lp = u32(lenPtr), cap = lp ? dv().getUint32(lp, true) : 0;
			return then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(6).u32(i32(fd)).u32(i32(lvl)).u32(i32(opt)).u32(cap)), (r) => {
				if (r.err) return BigInt(-r.err);
				if (vp) u8().set(r.data.subarray(0, Math.min(cap, r.data.length)), vp);
				if (lp) dv().setUint32(lp, r.data.length, true);
				return 0n;
			});
		},
		SYS_sendto: (fd: WVal, bufPtr: WVal, len: WVal, flags: WVal, addrPtr: WVal, addrLen: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr), bl = Math.min(u32(len), MAX_IO);
			const ap = u32(addrPtr), al = ap ? u32(addrLen) : 0;
			const tail = al ? [u8().subarray(ap, ap + al), u8().subarray(bp, bp + bl)] : [u8().subarray(bp, bp + bl)];
			return then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(7).u32(i32(fd)).u32(i32(flags)).u32(al), tail), (r) =>
				r.err ? BigInt(-r.err) : BigInt(rU32(r)));
		},
		SYS_recvfrom: (fd: WVal, bufPtr: WVal, len: WVal, flags: WVal, addrPtr: WVal, lenPtr: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr), ap = u32(addrPtr), lp = u32(lenPtr);
			return then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(8).u32(i32(fd)).u32(Math.min(u32(len), MAX_IO)).u32(i32(flags))), (r) => {
				if (r.err) return BigInt(-r.err);
				const salen = rU32(r, 0);
				const sa = r.data.subarray(4, 4 + salen);
				const data = r.data.subarray(4 + salen);
				if (ap && lp) {
					const cap = dv().getUint32(lp, true);
					u8().set(sa.subarray(0, Math.min(cap, salen)), ap);
					dv().setUint32(lp, salen, true);
				}
				u8().set(data, bp);
				return BigInt(data.length);
			});
		},
		SYS_sendmsg: (fd: WVal, msgPtr: WVal, flags: WVal): Maybe<bigint> => {
			const mp = u32(msgPtr);
			const lp64 = typeof msgPtr === "bigint";
			const v = dv();
			const namePtr = lp64 ? Number(v.getBigUint64(mp, true)) >>> 0 : v.getUint32(mp, true);
			const nameLen = lp64 ? v.getUint32(mp + 8, true) : v.getUint32(mp + 4, true);
			const iovPtr = lp64 ? v.getBigUint64(mp + 16, true) : v.getUint32(mp + 8, true);
			const iovLen = lp64 ? v.getInt32(mp + 24, true) : v.getInt32(mp + 12, true);
			const ctrlPtr = lp64 ? Number(v.getBigUint64(mp + 32, true)) >>> 0 : v.getUint32(mp + 16, true);
			const ctrlLen = lp64 ? v.getUint32(mp + 40, true) : v.getUint32(mp + 20, true);

			const iovs = iovLen > 0 ? readIovs(iovPtr, iovLen) : [];
			let total = 0;
			for (const [, l] of iovs) total += l;
			const data = new Uint8Array(Math.min(total, MAX_IO));
			const mem = u8();
			let off = 0;
			for (const [p, l] of iovs) {
				const take = Math.min(l, data.length - off);
				if (take > 0) {
					data.set(mem.subarray(p, p + take), off);
					off += take;
				}
			}
			const fds: number[] = [];
			if (ctrlPtr && ctrlLen > 0) {
				const align = lp64 ? 8 : 4;
				const hdrSz = lp64 ? 16 : 12;
				let at = 0;
				while (at + hdrSz <= ctrlLen) {
					const clen = v.getUint32(ctrlPtr + at, true);
					if (clen < hdrSz || at + clen > ctrlLen) break;
					const clevel = v.getInt32(ctrlPtr + at + (lp64 ? 8 : 4), true);
					const ctype = v.getInt32(ctrlPtr + at + (lp64 ? 12 : 8), true);
					if (clevel === SOL_SOCKET && ctype === SCM_RIGHTS) {
						for (let p = hdrSz; p + 4 <= clen && fds.length < 64; p += 4)
							fds.push(v.getInt32(ctrlPtr + at + p, true));
					}
					at += (clen + align - 1) & ~(align - 1);
				}
			}
			const sa = (namePtr && nameLen > 0) ? mem.slice(namePtr, namePtr + nameLen) : new Uint8Array(0);
			// Flush writable MAP_SHARED mappings so peer processes reading memfd/wl_shm see updates before IPC arrives.
			const toFlush: SharedMap[] = [];
			for (const m of sharedMaps.values()) if (m.writable) toFlush.push(m);
			const doSend = (): Maybe<bigint> => {
				const enc = new Enc().u32(10).u32(i32(fd)).u32(i32(flags)).u32(sa.length).u32(fds.length);
				for (const f of fds) enc.u32(f);
				const tail = sa.length ? [sa, data] : [data];
				return then(host.callRaw(R_WALI_SOCK_RAW, enc, tail), (r) =>
					r.err ? BigInt(-r.err) : BigInt(rU32(r)));
			};
			return toFlush.length ? then(flushSharedMaps(toFlush), doSend) : doSend();
		},
		SYS_recvmsg: (fd: WVal, msgPtr: WVal, flags: WVal): Maybe<bigint> => {
			const mp = u32(msgPtr);
			const lp64 = typeof msgPtr === "bigint";
			const v = dv();
			const namePtr = lp64 ? Number(v.getBigUint64(mp, true)) >>> 0 : v.getUint32(mp, true);
			const nameCap = lp64 ? v.getUint32(mp + 8, true) : v.getUint32(mp + 4, true);
			const iovPtr = lp64 ? v.getBigUint64(mp + 16, true) : v.getUint32(mp + 8, true);
			const iovLen = lp64 ? v.getInt32(mp + 24, true) : v.getInt32(mp + 12, true);
			const ctrlPtr = lp64 ? Number(v.getBigUint64(mp + 32, true)) >>> 0 : v.getUint32(mp + 16, true);
			const ctrlCap = lp64 ? v.getUint32(mp + 40, true) : v.getUint32(mp + 20, true);

			const iovs = iovLen > 0 ? readIovs(iovPtr, iovLen) : [];
			let cap = 0;
			for (const [, l] of iovs) cap += l;
			const maxData = Math.min(cap, MAX_IO);
			const hdrSz = lp64 ? 16 : 12;
			const maxFds = (ctrlPtr && ctrlCap > hdrSz) ? Math.min(64, Math.floor((ctrlCap - hdrSz) / 4)) : 0;

			return then(host.callRaw(R_WALI_SOCK_RAW, new Enc().u32(11).u32(i32(fd)).u32(maxData).u32(maxFds).u32(i32(flags))), (r) => {
				if (r.err) return BigInt(-r.err);
				const msgFlags = rU32(r, 0);
				const salen = rU32(r, 4);
				const nfds = rU32(r, 8);
				let off = 12;
				const rfds: number[] = [];
				for (let i = 0; i < nfds; i++) {
					rfds.push(rI32(r, off));
					off += 4;
				}
				const sa = r.data.subarray(off, off + salen);
				off += salen;
				const payload = r.data.subarray(off);

				const mem = u8();
				const dvNow = dv();
				if (namePtr && nameCap > 0) {
					mem.set(sa.subarray(0, Math.min(nameCap, salen)), namePtr);
					dvNow.setUint32(mp + (lp64 ? 8 : 4), salen, true);
				}
				let pos = 0;
				for (const [p, l] of iovs) {
					const take = Math.min(l, payload.length - pos);
					if (take > 0) {
						mem.set(payload.subarray(pos, pos + take), p);
						pos += take;
					}
				}
				if (ctrlPtr && nfds > 0 && ctrlCap >= hdrSz + nfds * 4) {
					const align = lp64 ? 8 : 4;
					const cmsgLen = hdrSz + nfds * 4;
					const cmsgSpace = (cmsgLen + align - 1) & ~(align - 1);
					mem.fill(0, ctrlPtr, ctrlPtr + Math.min(ctrlCap, cmsgSpace));
					dvNow.setUint32(ctrlPtr, cmsgLen, true);
					if (lp64) dvNow.setUint32(ctrlPtr + 4, 0, true);
					dvNow.setInt32(ctrlPtr + (lp64 ? 8 : 4), SOL_SOCKET, true);
					dvNow.setInt32(ctrlPtr + (lp64 ? 12 : 8), SCM_RIGHTS, true);
					for (let i = 0; i < nfds; i++)
						dvNow.setInt32(ctrlPtr + hdrSz + i * 4, rfds[i]!, true);
					dvNow.setUint32(mp + (lp64 ? 40 : 20), Math.min(ctrlCap, cmsgSpace), true);
				} else if (ctrlPtr) {
					dvNow.setUint32(mp + (lp64 ? 40 : 20), 0, true);
				}
				dvNow.setInt32(mp + (lp64 ? 48 : 24), msgFlags, true);
				return BigInt(payload.length);
			});
		},
		SYS_shutdown: (fd: WVal, how: WVal): Maybe<bigint> => {
			const h = i32(how);
			return then(host.callRaw(R_SHUTDOWN, new Enc().u32(i32(fd)).u32(h === 0 ? 1 : h === 1 ? 2 : 3)), (r) => BigInt(-r.err));
		},
		SYS_uname: (bufPtr: WVal): Maybe<bigint> =>
			then(host.callRaw(R_UNAME, new Enc()), (r) => {
				if (r.err) return BigInt(-r.err);
				writeUts(bufPtr, r.data);
				return 0n;
			}),
		SYS_getpid: (): Maybe<bigint> => then(fetchIds(), (ids) => BigInt(ids[0]!)),
		SYS_getppid: (): Maybe<bigint> => then(fetchIds(), (ids) => BigInt(ids[1]!)),
		SYS_getuid: (): Maybe<bigint> => then(fetchIds(), (ids) => BigInt(ids[2]!)),
		SYS_getgid: (): Maybe<bigint> => then(fetchIds(), (ids) => BigInt(ids[3]!)),
		SYS_geteuid: (): Maybe<bigint> => then(fetchIds(), (ids) => BigInt(ids[4]!)),
		SYS_getegid: (): Maybe<bigint> => then(fetchIds(), (ids) => BigInt(ids[5]!)),
		SYS_gettid: (): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(6)), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_kill: (pid: WVal, sig: WVal): Maybe<bigint> =>
			then(host.callRaw(R_PROC_KILL, new Enc().u32(i32(pid)).u32(i32(sig))), (r) => BigInt(-r.err)),
		SYS_tkill: (tid: WVal, sig: WVal): Maybe<bigint> =>
			then(host.callRaw(R_PROC_KILL, new Enc().u32(i32(tid)).u32(i32(sig))), (r) => BigInt(-r.err)),
		SYS_prlimit64: (pid: WVal, res: WVal, newPtr: WVal, oldPtr: WVal): Maybe<bigint> => {
			const np = u32(newPtr), op = u32(oldPtr);
			const req = new Enc().u32(0).u32(i32(pid)).u32(i32(res)).u32(np ? 1 : 0);
			if (np) req.u64(dv().getBigUint64(np, true)).u64(dv().getBigUint64(np + 8, true));
			else req.u64(0n).u64(0n);
			return then(host.callRaw(R_WALI_SYS, req), (r) => {
				if (r.err) return BigInt(-r.err);
				if (op) u8().set(r.data.subarray(0, 16), op);
				return 0n;
			});
		},
		SYS_getrlimit: (res: WVal, oldPtr: WVal): Maybe<bigint> => remote.SYS_prlimit64!(0, res, 0, oldPtr),
		SYS_setrlimit: (res: WVal, newPtr: WVal): Maybe<bigint> => remote.SYS_prlimit64!(0, res, newPtr, 0),
		SYS_sysinfo: (bufPtr: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr);
			return then(host.callRaw(R_WALI_SYS, new Enc().u32(1)), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 112), bp);
				return 0n;
			});
		},
		SYS_getrusage: (who: WVal, bufPtr: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr);
			return then(host.callRaw(R_WALI_SYS, new Enc().u32(2).u32(i32(who))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data.subarray(0, 144), bp);
				return 0n;
			});
		},
		SYS_sched_getaffinity: (pid: WVal, sz: WVal, bufPtr: WVal): Maybe<bigint> => {
			const bp = u32(bufPtr);
			return then(host.callRaw(R_WALI_SYS, new Enc().u32(3).u32(i32(pid)).u32(u32(sz))), (r) => {
				if (r.err) return BigInt(-r.err);
				u8().set(r.data, bp);
				return BigInt(r.data.length);
			});
		},
		SYS_getgroups: (sz: WVal, listPtr: WVal): Maybe<bigint> => {
			const s = i32(sz), lp = u32(listPtr);
			return then(host.callRaw(R_WALI_SYS, new Enc().u32(4).u32(s)), (r) => {
				if (r.err) return BigInt(-r.err);
				const n = rU32(r, 0);
				if (s > 0 && lp && r.data.length > 4) u8().set(r.data.subarray(4), lp);
				return BigInt(n);
			});
		},
		SYS_getpgid: (pid: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(5).u32(0).u32(i32(pid)).u32(0)), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_getpgrp: (): Maybe<bigint> => remote.SYS_getpgid!(0),
		SYS_getsid: (pid: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(5).u32(1).u32(i32(pid)).u32(0)), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_setsid: (): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(5).u32(2).u32(0).u32(0)), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_setpgid: (pid: WVal, pgid: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(5).u32(3).u32(i32(pid)).u32(i32(pgid))), (r) => BigInt(-r.err)),
		SYS_wait4: (pid: WVal, statusPtr: WVal, opts: WVal, ruPtr: WVal): Maybe<bigint> => {
			const sp = u32(statusPtr), rp = u32(ruPtr);
			return then(host.callRaw(R_WALI_SYS, new Enc().u32(7).u32(i32(pid)).u32(i32(opts))), (r) => {
				if (r.err) return BigInt(-r.err);
				const got = rI32(r, 0);
				if (sp) dv().setInt32(sp, rI32(r, 4), true);
				if (rp && r.data.length >= 152) u8().set(r.data.subarray(8, 152), rp);
				return BigInt(got);
			});
		},
		SYS_inotify_init1: (flags: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(8).u32(i32(flags))), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_inotify_init: (): Maybe<bigint> => remote.SYS_inotify_init1!(0),
		SYS_inotify_add_watch: (fd: WVal, pathPtr: WVal, mask: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(9).u32(i32(fd)).u32(u32(mask)).bytes(cstr(pathPtr))), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_inotify_rm_watch: (fd: WVal, wd: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(10).u32(i32(fd)).u32(i32(wd))), (r) => BigInt(-r.err)),
		SYS_setuid: (u: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(11).u32(0).u32(u32(u)).u32(0).u32(0)), (r) => { cachedIds = undefined; return BigInt(-r.err); }),
		SYS_setgid: (g: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(11).u32(1).u32(u32(g)).u32(0).u32(0)), (r) => { cachedIds = undefined; return BigInt(-r.err); }),
		SYS_setreuid: (r1: WVal, e1: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(11).u32(2).u32(u32(r1)).u32(u32(e1)).u32(0)), (r) => { cachedIds = undefined; return BigInt(-r.err); }),
		SYS_setregid: (r1: WVal, e1: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(11).u32(3).u32(u32(r1)).u32(u32(e1)).u32(0)), (r) => { cachedIds = undefined; return BigInt(-r.err); }),
		SYS_setresuid: (r1: WVal, e1: WVal, s1: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(11).u32(4).u32(u32(r1)).u32(u32(e1)).u32(u32(s1))), (r) => { cachedIds = undefined; return BigInt(-r.err); }),
		SYS_setresgid: (r1: WVal, e1: WVal, s1: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(11).u32(5).u32(u32(r1)).u32(u32(e1)).u32(u32(s1))), (r) => { cachedIds = undefined; return BigInt(-r.err); }),
		SYS_memfd_create: (namePtr: WVal, flags: WVal): Maybe<bigint> =>
			then(host.callRaw(R_WALI_SYS, new Enc().u32(12).u32(u32(flags)).bytes(cstr(namePtr))), (r) => r.err ? BigInt(-r.err) : BigInt(rU32(r))),
		SYS_posix_spawn: (resPtr: WVal, pathPtr: WVal, actionsHead: WVal, attrFlags: WVal, argvPtr: WVal, envpPtr: WVal, searchPath: WVal): Maybe<bigint> => {
			const lp64 = typeof pathPtr === "bigint";
			const ptrSz = lp64 ? 8 : 4;
			const v = dv();
			const readPtr = (p: number): number => lp64 ? Number(v.getBigUint64(p, true)) >>> 0 : v.getUint32(p, true);
			const readStrArray = (arrPtr: WVal): Uint8Array[] => {
				const base = u32(arrPtr);
				if (!base) return [];
				const out: Uint8Array[] = [];
				for (let i = 0; i < 1024; i++) {
					const sp = readPtr(base + i * ptrSz);
					if (!sp) break;
					out.push(cstr(sp));
				}
				return out;
			};
			const exe = cstr(pathPtr);
			const argv = readStrArray(argvPtr);
			const envp = readStrArray(envpPtr);
			// Traverse musl's doubly-linked fdop list from tail back to head (exact order of add* calls).
			const ops: Array<{ cmd: number; fd: number; srcfd: number; oflag: number; mode: number; path: Uint8Array }> = [];
			let cur = u32(actionsHead);
			if (cur) {
				let guard = 0;
				while (guard++ < 256) {
					const next = readPtr(cur);
					if (!next) break;
					cur = next;
				}
				guard = 0;
				while (cur && guard++ < 256) {
					const prev = readPtr(cur + ptrSz);
					const base = cur + ptrSz * 2;
					const cmd = v.getInt32(base, true);
					const fd = v.getInt32(base + 4, true);
					const srcfd = v.getInt32(base + 8, true);
					const oflag = v.getInt32(base + 12, true);
					const mode = v.getUint32(base + 16, true);
					const path = (cmd === 3 || cmd === 4) ? cstr(base + 20) : new Uint8Array(0);
					ops.push({ cmd, fd, srcfd, oflag, mode, path });
					cur = prev;
				}
			}
			const putStr = (b: Uint8Array) => enc.u32(b.length).bytes(b);
			const enc = new Enc()
				.u32(u32(searchPath))
				.u32(u32(attrFlags))
				.u32(argv.length)
				.u32(envp.length)
				.u32(ops.length);
			putStr(exe);
			for (const a of argv) putStr(a);
			for (const e of envp) putStr(e);
			for (const op of ops) {
				enc.u32(op.cmd).u32(op.fd).u32(op.srcfd).u32(op.oflag).u32(op.mode);
				putStr(op.path);
			}
			const rp = u32(resPtr);
			return then(host.callRaw(R_WALI_POSIX_SPAWN, enc), (r) => {
				if (r.err) return BigInt(r.err); // posix_spawn returns positive errno directly
				if (rp) dv().setInt32(rp, rI32(r, 0), true);
				return 0n;
			});
		},
		__wali_dlopen: (pathPtr: WVal, flags: WVal): Maybe<bigint> => {
			if (!host.dylink) return 0n;
			const p = u32(pathPtr);
			const path = p ? utf8d.decode(cstr(p)) : null;
			return host.dylink.dlopen(path, i32(flags));
		},
	};

	const seenMissing = new Set<string>();
	const out: Record<string, unknown> = {};
	for (const imp of WebAssembly.Module.imports(module)) {
		if (imp.module !== "wali" || imp.kind !== "function") continue;
		const r = remote[imp.name];
		const l = local[imp.name];
		if (r) {
			out[imp.name] = host.sharedChannel ? r : new WebAssembly.Suspending(r as (...a: any[]) => Promise<bigint>);
		} else if (l) {
			out[imp.name] = l;
		} else {
			const isSys = imp.name.startsWith("SYS_");
			out[imp.name] = (..._args: unknown[]) => {
				if (!seenMissing.has(imp.name)) {
					seenMissing.add(imp.name);
					host.log(`[wali] ${imp.name} is not implemented (ENOSYS)`);
				}
				return isSys ? -38n : -38;
			};
		}
	}
	return out;
}
