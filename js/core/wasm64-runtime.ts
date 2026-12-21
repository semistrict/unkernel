// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Worker runtime for pure-wasm64 Linux executables (kwwasm64).
// Executes standalone wasm64-unknown-linux-musl modules in isolated memory64
// Workers, handling memory/futex/clock/random locally at native V8 speed and
// forwarding real Linux syscalls synchronously over SharedArrayBuffer to the
// guest Linux 7.3 kernel.
// Universal: zero node: imports, zero DOM globals.

import {
	W64_ARG_IN, W64_ARG_INOUT, W64_ARG_INT, W64_ARG_OUT,
	W64_CH_DATA, W64_CH_LEN, W64_CH_REP, W64_CH_REQ,
	W64_FLAG_RET_LEN,
	w64ChannelRoom,
	type W64ProgramPort, type W64ToWorker,
} from "./wasm64-protocol.ts";

const PAGE = 65536;
const ENOSYS = -38n;
const EINVAL = -22n;
const ENOMEM = -12n;
const EFAULT = -14n;
const EAGAIN = -11n;
const ETIMEDOUT = -110n;

// Linux arm64/wasm64 syscall numbers used by env.kw_sys_*
const SYS_NAME_TO_NR: Record<string, number> = {
	io_setup: 0, io_destroy: 1, io_submit: 2, io_cancel: 3, io_getevents: 4,
	setxattr: 5, lsetxattr: 6, fsetxattr: 7, getxattr: 8, lgetxattr: 9, fgetxattr: 10,
	listxattr: 11, llistxattr: 12, flistxattr: 13, removexattr: 14, lremovexattr: 15, fremovexattr: 16,
	getcwd: 17, eventfd2: 19, epoll_create1: 20, epoll_ctl: 21, epoll_pwait: 22,
	dup: 23, dup3: 24, fcntl: 25, inotify_init1: 26, inotify_add_watch: 27, inotify_rm_watch: 28,
	ioctl: 29, ioprio_set: 30, ioprio_get: 31, flock: 32, mknodat: 33, mkdirat: 34, unlinkat: 35,
	symlinkat: 36, linkat: 37, renameat: 38, umount2: 39, mount: 40, pivot_root: 41,
	statfs: 43, fstatfs: 44, truncate: 45, ftruncate: 46, fallocate: 47, faccessat: 48,
	chdir: 49, fchdir: 50, chroot: 51, fchmod: 52, fchmodat: 53, fchownat: 54, fchown: 55,
	openat: 56, close: 57, vhangup: 58, pipe2: 59, quotactl: 60, getdents64: 61, lseek: 62,
	read: 63, write: 64, readv: 65, writev: 66, pread64: 67, pwrite64: 68, preadv: 69, pwritev: 70,
	sendfile: 71, pselect6: 72, ppoll: 73, signalfd4: 74, vmsplice: 75, splice: 76, tee: 77,
	readlinkat: 78, newfstatat: 79, fstat: 80, sync: 81, fsync: 82, fdatasync: 83,
	sync_file_range: 84, timerfd_create: 85, timerfd_settime: 86, timerfd_gettime: 87,
	utimensat: 88, acct: 89, capget: 90, capset: 91, personality: 92, exit: 93, exit_group: 94,
	waitid: 95, set_tid_address: 96, unshare: 97, futex: 98, set_robust_list: 99,
	get_robust_list: 100, nanosleep: 101, getitimer: 102, setitimer: 103,
	timer_create: 107, timer_gettime: 108, timer_getoverrun: 109, timer_settime: 110, timer_delete: 111,
	clock_settime: 112, clock_gettime: 113, clock_getres: 114, clock_nanosleep: 115,
	sched_setparam: 118, sched_setscheduler: 119, sched_getscheduler: 120, sched_getparam: 121,
	sched_setaffinity: 122, sched_getaffinity: 123, sched_yield: 124,
	kill: 129, tkill: 130, tgkill: 131, sigaltstack: 132, rt_sigsuspend: 133,
	rt_sigaction: 134, rt_sigprocmask: 135, rt_sigpending: 136, rt_sigtimedwait: 137,
	setpriority: 140, getpriority: 141, setregid: 143, setgid: 144, setreuid: 145, setuid: 146,
	setresuid: 147, getresuid: 148, setresgid: 149, getresgid: 150,
	times: 153, setpgid: 154, getpgid: 155, getsid: 156, setsid: 157,
	getgroups: 158, setgroups: 159, uname: 160, sethostname: 161,
	getrlimit: 163, setrlimit: 164, getrusage: 165, umask: 166, prctl: 167, getcpu: 168,
	gettimeofday: 169, getpid: 172, getppid: 173, getuid: 174, geteuid: 175,
	getgid: 176, getegid: 177, gettid: 178, sysinfo: 179,
	socket: 198, socketpair: 199, bind: 200, listen: 201, accept: 202, connect: 203,
	getsockname: 204, getpeername: 205, sendto: 206, recvfrom: 207, setsockopt: 208,
	getsockopt: 209, shutdown: 210, sendmsg: 211, recvmsg: 212,
	brk: 214, munmap: 215, mremap: 216, clone: 220, execve: 221, mmap: 222,
	fadvise64: 223, mprotect: 226, msync: 227, mlock: 228, munlock: 229, madvise: 233,
	accept4: 242, wait4: 260, prlimit64: 261, syncfs: 267, renameat2: 276,
	getrandom: 278, memfd_create: 279, execveat: 281, membarrier: 283,
	copy_file_range: 285, preadv2: 286, pwritev2: 287, statx: 291, rseq: 293,
	close_range: 436, openat2: 437, faccessat2: 439, epoll_pwait2: 441,
	fchmodat2: 452, futex_wake: 454, futex_wait: 455,
};

class W64Exit extends Error {
	code: number;
	group: boolean;
	constructor(code: number, group = false) {
		super(`exit(${code})`);
		this.code = code;
		this.group = group;
	}
}

/** Shared-memory bump+freelist allocator stored inside the first 64 bytes of an atomic header
 *  or in a dedicated atomic page at the top of the initial linear memory so cloned threads
 *  share brk/mmap safely without races. */
class MemAlloc {
	memory: WebAssembly.Memory;
	// Atomic bump cursor stored in a shared Int32Array[2] or BigUint64Array[1] at scratchOff
	// Wait: simpler — use memory.grow() protected by an atomic spinlock in a tiny 64-byte slot!
	private lockView: Int32Array;
	private stateView: BigUint64Array;
	// stateView[0] = mmap_next, stateView[1] = brk_cur, stateView[2] = brk_base, stateView[3] = next_tid

	constructor(memory: WebAssembly.Memory, metaOffset: number, init: boolean) {
		this.memory = memory;
		this.lockView = new Int32Array(memory.buffer, metaOffset, 1);
		this.stateView = new BigUint64Array(memory.buffer, metaOffset + 8, 4);
		if (init) {
			const curBytes = BigInt(memory.buffer.byteLength);
			// Reserve 2 MiB for brk heap initially, grow dynamically via mmap above
			Atomics.store(this.stateView, 2, curBytes);
			Atomics.store(this.stateView, 1, curBytes);
			Atomics.store(this.stateView, 0, curBytes);
			Atomics.store(this.stateView, 3, 2n);
		}
	}

	private lock(): void {
		while (Atomics.compareExchange(this.lockView, 0, 0, 1) !== 0) {
			Atomics.wait(this.lockView, 0, 1, 1);
		}
	}

	private unlock(): void {
		Atomics.store(this.lockView, 0, 0);
		Atomics.notify(this.lockView, 0, 1);
	}

	private ensureBytes(end: bigint): boolean {
		const cur = BigInt(this.memory.buffer.byteLength);
		if (end <= cur) return true;
		const needPages = (end - cur + BigInt(PAGE - 1)) / BigInt(PAGE);
		try {
			const prev = (this.memory.grow as (delta: bigint | number) => bigint | number)(needPages);
			return BigInt(prev) >= 0n;
		} catch {
			return false;
		}
	}

	allocPages(len: bigint): bigint {
		const aligned = (len + 4095n) & ~4095n;
		if (aligned === 0n) return 0n;
		this.lock();
		try {
			const base = Atomics.load(this.stateView, 0);
			const next = (base + aligned + 4095n) & ~4095n;
			if (!this.ensureBytes(next)) return ENOMEM;
			Atomics.store(this.stateView, 0, next);
			// Zero newly allocated pages
			new Uint8Array(this.memory.buffer, Number(base), Number(aligned)).fill(0);
			return base;
		} finally {
			this.unlock();
		}
	}

	brk(addr: bigint): bigint {
		this.lock();
		try {
			const cur = Atomics.load(this.stateView, 1);
			if (addr === 0n) return cur;
			const base = Atomics.load(this.stateView, 2);
			if (addr < base) return cur;
			const top = Atomics.load(this.stateView, 0);
			if (addr > top) {
				if (!this.ensureBytes(addr)) return cur;
				Atomics.store(this.stateView, 0, (addr + 4095n) & ~4095n);
			}
			Atomics.store(this.stateView, 1, addr);
			return addr;
		} finally {
			this.unlock();
		}
	}

	nextTid(): number {
		return Number(Atomics.add(this.stateView, 3, 1n));
	}
}

const td = new TextDecoder();
const te = new TextEncoder();

interface ArgSpec {
	kind: number;
	inBytes?: Uint8Array;
	outPtr?: number;
	outCap?: number;
}

export function serveWasm64Program(port: W64ProgramPort): void {
	port.onMessage((msg: W64ToWorker) => {
		if (msg.type === "stop") return;
		if (msg.type !== "run") return;

		try {
			runWasm64Thread(port, msg);
		} catch (e) {
			if (e instanceof W64Exit) {
				port.post({ type: "exit", id: msg.id, tid: msg.tid, code: e.code, group: e.group });
			} else {
				const text = e instanceof Error ? `${e.message}\n${e.stack ?? ""}` : String(e);
				port.post({ type: "error", id: msg.id, tid: msg.tid, message: text });
			}
		}
	});
}

function runWasm64Thread(port: W64ProgramPort, msg: Extract<W64ToWorker, { type: "run" }>): void {
	const { id, tid, pid, module, sab, argv, envp } = msg;
	const ctrl = new Int32Array(sab, 0, 16);
	let reqSeq = Atomics.load(ctrl, W64_CH_REQ);

	// Discover if module imports memory or exports its own memory
	const imports = WebAssembly.Module.imports(module);
	const memImp = imports.find((i) => i.kind === "memory");

	let memory: WebAssembly.Memory;
	const isMain = msg.threadFn === undefined;
	const traceOn = msg.envp.includes("W64_TRACE=1");
	const tr = (s: string) => { if (traceOn) port.post({ type: "log", id, tid, message: s }); };
	if (msg.memory) {
		memory = msg.memory;
	} else {
		// Allocate shared memory64 (initial 64 MiB = 1024 pages, max 2 GiB = 32768 pages)
		memory = new WebAssembly.Memory({ initial: 1024n, maximum: 32768n, shared: true, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
	}

	const u8 = () => new Uint8Array(memory.buffer);
	const dv = () => new DataView(memory.buffer);

	function readCString(ptr: bigint, maxLen = 65536): Uint8Array {
		const p = Number(ptr);
		if (p <= 0) return new Uint8Array([0]);
		const buf = u8();
		let end = p;
		const lim = Math.min(buf.length, p + maxLen);
		while (end < lim && buf[end] !== 0) end++;
		const out = new Uint8Array(end - p + 1);
		out.set(buf.subarray(p, end), 0);
		out[end - p] = 0;
		return out;
	}

	function readSlice(ptr: bigint, len: number): Uint8Array {
		const p = Number(ptr);
		if (p <= 0 || len <= 0) return new Uint8Array(0);
		const buf = u8();
		const n = Math.min(len, Math.max(0, buf.length - p));
		const out = new Uint8Array(n);
		out.set(buf.subarray(p, p + n));
		return out;
	}

	function writeSlice(ptr: bigint, data: Uint8Array): void {
		const p = Number(ptr);
		if (p <= 0 || data.length === 0) return;
		const buf = u8();
		const n = Math.min(data.length, Math.max(0, buf.length - p));
		buf.set(data.subarray(0, n), p);
	}

	/** Synchronous generic Linux syscall RPC over SAB to guest shadow process. */
	function remoteSyscall(
		nr: number,
		args: [bigint, bigint, bigint, bigint, bigint, bigint],
		specs: [ArgSpec, ArgSpec, ArgSpec, ArgSpec, ArgSpec, ArgSpec],
		flags = 0,
	): bigint {
		// Packet layout inside SAB[W64_CH_DATA..]:
		//   i64 nr (8) + i64 args[6] (48) + u8 kind[6] (6) + u8 flags (1) + u8 pad (1) = 64 bytes
		//   for each i in 0..5:
		//     if kind == IN:    u32 len + bytes[len]
		//     if kind == OUT:   u32 cap
		//     if kind == INOUT: u32 len + bytes[len]
		let bodyLen = 64;
		for (let i = 0; i < 6; i++) {
			const s = specs[i]!;
			if (s.kind === W64_ARG_IN || s.kind === W64_ARG_INOUT) {
				bodyLen += 4 + (s.inBytes?.byteLength ?? 0);
			} else if (s.kind === W64_ARG_OUT) {
				bodyLen += 4;
			}
		}
		if (!w64ChannelRoom(sab, bodyLen)) return ENOMEM;

		const sdv = new DataView(sab, W64_CH_DATA, bodyLen);
		const su8 = new Uint8Array(sab, W64_CH_DATA, bodyLen);
		sdv.setBigInt64(0, BigInt(nr), true);
		for (let i = 0; i < 6; i++) sdv.setBigInt64(8 + i * 8, args[i]!, true);
		for (let i = 0; i < 6; i++) su8[56 + i] = specs[i]!.kind;
		su8[62] = flags;
		su8[63] = 0;

		let off = 64;
		for (let i = 0; i < 6; i++) {
			const s = specs[i]!;
			if (s.kind === W64_ARG_IN || s.kind === W64_ARG_INOUT) {
				const b = s.inBytes ?? new Uint8Array(0);
				sdv.setUint32(off, b.byteLength, true);
				off += 4;
				su8.set(b, off);
				off += b.byteLength;
			} else if (s.kind === W64_ARG_OUT) {
				sdv.setUint32(off, s.outCap ?? 0, true);
				off += 4;
			}
		}

		Atomics.store(ctrl, W64_CH_LEN, bodyLen);
		reqSeq = (reqSeq + 1) | 0;
		Atomics.store(ctrl, W64_CH_REQ, reqSeq);
		Atomics.notify(ctrl, W64_CH_REQ, 1);

		while (Atomics.load(ctrl, W64_CH_REP) !== reqSeq) {
			Atomics.wait(ctrl, W64_CH_REP, Atomics.load(ctrl, W64_CH_REP));
		}

		const repLen = Atomics.load(ctrl, W64_CH_LEN);
		if (repLen < 8) return -5n; // EIO
		const rdv = new DataView(sab, W64_CH_DATA, repLen);
		const ru8 = new Uint8Array(sab, W64_CH_DATA, repLen);
		const ret = rdv.getBigInt64(0, true);
		let roff = 8;
		for (let i = 0; i < 6; i++) {
			const s = specs[i]!;
			if (s.kind === W64_ARG_OUT || s.kind === W64_ARG_INOUT) {
				if (roff + 4 > repLen) break;
				const n = rdv.getUint32(roff, true);
				roff += 4;
				if (n > 0 && s.outPtr && s.outPtr > 0 && roff + n <= repLen) {
					writeSlice(BigInt(s.outPtr), ru8.subarray(roff, roff + n));
				}
				roff += n;
			}
		}
		return ret;
	}

	const I: ArgSpec = { kind: W64_ARG_INT };
	const inCstr = (p: bigint): ArgSpec => (p === 0n ? I : { kind: W64_ARG_IN, inBytes: readCString(p) });
	const inBuf = (p: bigint, n: number): ArgSpec => (p === 0n ? I : { kind: W64_ARG_IN, inBytes: readSlice(p, Math.min(n, 8 << 20)) });
	const outBuf = (p: bigint, cap: number): ArgSpec => (p === 0n ? I : { kind: W64_ARG_OUT, outPtr: Number(p), outCap: Math.min(cap, 8 << 20) });
	const inoutBuf = (p: bigint, n: number): ArgSpec => (p === 0n ? I : { kind: W64_ARG_INOUT, inBytes: readSlice(p, Math.min(n, 8 << 20)), outPtr: Number(p) });

	// Placeholder until memory is finalized after instantiation
	let alloc!: MemAlloc;
	let metaOff = msg.metaOff ?? 0;
	let cloneReqId = 0;
	let myTid = tid === 0 ? pid : tid;
	let myCtid = msg.threadCtid ?? 0n;

	function doSyscall(nr: number, a0: bigint, a1: bigint, a2: bigint, a3: bigint, a4: bigint, a5: bigint): bigint {
		const args: [bigint, bigint, bigint, bigint, bigint, bigint] = [a0, a1, a2, a3, a4, a5];
		if (traceOn && nr !== 113) tr(`sys nr=${nr} a0=${a0} a1=${a1} a2=${a2} a3=${a3}`);
		switch (nr) {
			// --- Fast local syscalls (zero kernel round-trip!) ---
			case 93: // exit (thread exit)
				if (myCtid !== 0n) {
					const iv = new Int32Array(memory.buffer, Number(myCtid), 1);
					Atomics.store(iv, 0, 0);
					Atomics.notify(iv, 0, 1);
				}
				throw new W64Exit(Number(a0 & 0xffn));
			case 94: // exit_group
				throw new W64Exit(Number(a0 & 0xffn), true);
			case 96: // set_tid_address
				myCtid = a0;
				return BigInt(myTid);
			case 99: // set_robust_list
			case 283: // membarrier
			case 293: // rseq
			case 132: // sigaltstack
			case 134: // rt_sigaction
			case 135: // rt_sigprocmask
			case 119: // sched_setscheduler
			case 226: // mprotect
			case 233: // madvise
				return 0n;
			case 124: // sched_yield
				return 0n;
			case 178: // gettid
				return BigInt(myTid);
			case 123: { // sched_getaffinity
				const sz = Number(a1);
				if (sz < 8 || a2 === 0n) return EINVAL;
				const dst = new Uint8Array(memory.buffer, Number(a2), sz);
				dst.fill(0);
				dst[0] = 0x0f; // 4 vCPUs
				return 8n;
			}
			case 261: // prlimit64
			case 163: { // getrlimit
				const outPtr = nr === 261 ? a3 : a1;
				const res = Number(nr === 261 ? a1 : a0);
				if (outPtr !== 0n) {
					const lim = res === 3 ? 8n * 1024n * 1024n : res === 7 ? 4096n : 0xffffffffffffffffn;
					const d = dv();
					d.setBigUint64(Number(outPtr), lim, true);
					d.setBigUint64(Number(outPtr) + 8, lim, true);
				}
				return 0n;
			}
			case 164: // setrlimit
				return 0n;
			case 113: { // clock_gettime(clk_id, tp)
				if (a1 === 0n) return EFAULT;
				const clk = Number(a0);
				let sec: number;
				let nsec: number;
				if (clk === 0 || clk === 5) { // CLOCK_REALTIME
					const ms = Date.now();
					sec = Math.floor(ms / 1000);
					nsec = Math.floor((ms - sec * 1000) * 1_000_000);
				} else {
					// Unified monotonic clock across all Web Workers (same origin across threads!)
					const ms = (performance.timeOrigin - 1_700_000_000_000) + performance.now();
					sec = Math.floor(ms / 1000);
					nsec = Math.floor((ms - sec * 1000) * 1_000_000);
				}
				const d = dv();
				d.setBigInt64(Number(a1), BigInt(sec), true);
				d.setBigInt64(Number(a1) + 8, BigInt(nsec), true);
				return 0n;
			}
			case 114: { // clock_getres
				if (a1 !== 0n) {
					const d = dv();
					d.setBigInt64(Number(a1), 0n, true);
					d.setBigInt64(Number(a1) + 8, 1000n, true);
				}
				return 0n;
			}
			case 169: { // gettimeofday
				if (a0 !== 0n) {
					const ms = Date.now();
					const d = dv();
					d.setBigInt64(Number(a0), BigInt(Math.floor(ms / 1000)), true);
					d.setBigInt64(Number(a0) + 8, BigInt((ms % 1000) * 1000), true);
				}
				return 0n;
			}
			case 278: { // getrandom(buf, buflen, flags)
				const len = Number(a1);
				if (a0 === 0n) return EFAULT;
				const dst = new Uint8Array(memory.buffer, Number(a0), len);
				// crypto.getRandomValues caps at 65536 bytes per call and rejects SharedArrayBuffer views directly
				const tmp = new Uint8Array(Math.min(len, 65536));
				let off = 0;
				while (off < len) {
					const chunk = Math.min(len - off, tmp.length);
					const sub = tmp.subarray(0, chunk);
					crypto.getRandomValues(sub);
					dst.set(sub, off);
					off += chunk;
				}
				return BigInt(len);
			}
			case 214: // brk
				return alloc.brk(a0);
			case 222: { // mmap(addr, len, prot, flags, fd, off)
				const MAP_ANONYMOUS = 0x20;
				if ((Number(a3) & MAP_ANONYMOUS) !== 0 || Number(a4) < 0) {
					return alloc.allocPages(a1);
				}
				// File-backed mmap: allocate private pages and pread64 the file contents into them!
				const base = alloc.allocPages(a1);
				if (base < 0n) return base;
				const len = Number(a1);
				let got = 0;
				while (got < len) {
					const chunk = Math.min(len - got, 1 << 20);
					const n = remoteSyscall(67, [a4, base + BigInt(got), BigInt(chunk), a5 + BigInt(got), 0n, 0n], [I, outBuf(base + BigInt(got), chunk), I, I, I, I], W64_FLAG_RET_LEN);
					if (n <= 0n) break;
					got += Number(n);
				}
				return base;
			}
			case 215: // munmap (no-op for bump allocator)
				return 0n;
			case 216: { // mremap(old, old_len, new_len, flags)
				if (a2 <= a1) return a0;
				const next = alloc.allocPages(a2);
				if (next < 0n) return next;
				u8().copyWithin(Number(next), Number(a0), Number(a0 + a1));
				return next;
			}
			case 98: { // futex(uaddr, op, val, timeout, uaddr2, val3)
				const op = Number(a1) & 0x7f;
				const addr = Number(a0);
				if (addr <= 0 || (addr & 3) !== 0) return EFAULT;
				const iv = new Int32Array(memory.buffer, addr, 1);
				if (op === 0 || op === 9) { // FUTEX_WAIT / FUTEX_WAIT_BITSET
					const expected = Number(BigInt.asIntN(32, a2));
					let timeoutMs = Infinity;
					const tPtr = Number(a3);
					if (a3 !== 0n && tPtr > 0 && tPtr + 16 <= memory.buffer.byteLength) {
						const d = dv();
						const sec = Number(d.getBigInt64(tPtr, true));
						const nsec = Number(d.getBigInt64(tPtr + 8, true));
						if (op === 9) {
							// FUTEX_WAIT_BITSET timeout is absolute CLOCK_MONOTONIC/REALTIME
							const isRt = (Number(a1) & 256) !== 0;
							const nowMs = isRt ? Date.now() : ((performance.timeOrigin - 1_700_000_000_000) + performance.now());
							timeoutMs = Math.max(0, sec * 1000 + nsec / 1e6 - nowMs);
						} else {
							timeoutMs = Math.max(0, sec * 1000 + nsec / 1e6);
						}
					}
					tr(`futex WAIT op=${op} addr=0x${addr.toString(16)} exp=${expected} cur=${Atomics.load(iv, 0)} tmo=${timeoutMs}`);
					const r = Atomics.wait(iv, 0, expected, timeoutMs);
					tr(`futex WAIT done -> ${r}`);
					if (r === "not-equal") return EAGAIN;
					if (r === "timed-out") return ETIMEDOUT;
					return 0n;
				}
				if (op === 1 || op === 10) { // FUTEX_WAKE / FUTEX_WAKE_BITSET
					const count = Number(a2);
					const woke = Atomics.notify(iv, 0, count > 0 ? count : 1);
					tr(`futex WAKE op=${op} addr=0x${addr.toString(16)} cnt=${count} woke=${woke}`);
					return BigInt(woke);
				}
				if (op === 3 || op === 4) { // FUTEX_REQUEUE / CMP_REQUEUE
					const n1 = Atomics.notify(iv, 0, Number(a2));
					if (a4 !== 0n) {
						const iv2 = new Int32Array(memory.buffer, Number(a4), 1);
						Atomics.notify(iv2, 0, Number(a3));
					}
					return BigInt(n1);
				}
				tr(`futex UNHANDLED op=${op}`);
				return ENOSYS;
			}
			case 101: // nanosleep(req, rem)
			case 115: { // clock_nanosleep(clk, flags, req, rem)
				const reqPtr = Number(nr === 101 ? a0 : a2);
				if (reqPtr <= 0 || reqPtr + 16 > memory.buffer.byteLength) return 0n;
				const d = dv();
				const sec = Number(d.getBigInt64(reqPtr, true));
				const nsec = Number(d.getBigInt64(reqPtr + 8, true));
				let ms = sec * 1000 + nsec / 1e6;
				if (nr === 115 && (Number(a1) & 1) !== 0) {
					const now = Number(a0) === 0 ? Date.now() : ((performance.timeOrigin - 1_700_000_000_000) + performance.now());
					ms = Math.max(0, ms - now);
				}
				if (ms > 0) {
					const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
					Atomics.wait(sleepBuf, 0, 0, ms);
				}
				return 0n;
			}

			// --- Pattern 0: Pure integer syscalls (zero buffer copy) ---
			case 19: case 20: case 23: case 24: case 26: case 28: case 32:
			case 46: case 47: case 50: case 52: case 55: case 57: case 62:
			case 71: case 76: case 81: case 82: case 83: case 85: case 97:
			case 129: case 130: case 131: case 143: case 144: case 145: case 146:
			case 154: case 155: case 156: case 157: case 166: case 172: case 173:
			case 174: case 175: case 176: case 177: case 198: case 201: case 210:
			case 223: case 436:
				return remoteSyscall(nr, args, [I, I, I, I, I, I]);

			// --- fcntl (most commands are pure int; F_GETLK/SETLK use flock struct) ---
			case 25: {
				const cmd = Number(a1);
				if (cmd === 5 || cmd === 6 || cmd === 7) { // F_GETLK / F_SETLK / F_SETLKW
					return remoteSyscall(nr, args, [I, I, inoutBuf(a2, 32), I, I, I]);
				}
				return remoteSyscall(nr, args, [I, I, I, I, I, I]);
			}

			// --- Pattern 2: Filesystem path & buffer syscalls ---
			case 17: // getcwd(buf, size)
				return remoteSyscall(nr, args, [outBuf(a0, Number(a1)), I, I, I, I, I], W64_FLAG_RET_LEN);
			case 27: // inotify_add_watch(fd, path, mask)
			case 34: // mkdirat(dirfd, path, mode)
			case 35: // unlinkat(dirfd, path, flags)
			case 48: // faccessat(dirfd, path, mode)
			case 53: // fchmodat(dirfd, path, mode)
			case 54: // fchownat(dirfd, path, uid, gid, flags)
			case 56: // openat(dirfd, path, flags, mode)
			case 439: // faccessat2(dirfd, path, mode, flags)
			case 452: // fchmodat2
				return remoteSyscall(nr, args, [I, inCstr(a1), I, I, I, I]);
			case 39: // umount2(target, flags)
			case 49: // chdir(path)
			case 51: // chroot(path)
			case 45: // truncate(path, len)
				return remoteSyscall(nr, args, [inCstr(a0), I, I, I, I, I]);
			case 40: // mount(source, target, fstype, flags, data)
				return remoteSyscall(nr, args, [
					a0 ? inCstr(a0) : I,
					inCstr(a1),
					a2 ? inCstr(a2) : I,
					I,
					a4 ? inCstr(a4) : I,
					I,
				]);
			case 36: // symlinkat(target, newdirfd, linkpath)
				return remoteSyscall(nr, args, [inCstr(a0), I, inCstr(a2), I, I, I]);
			case 37: // linkat(olddirfd, oldpath, newdirfd, newpath, flags)
			case 38: // renameat(olddirfd, oldpath, newdirfd, newpath)
			case 276: // renameat2(olddirfd, oldpath, newdirfd, newpath, flags)
				return remoteSyscall(nr, args, [I, inCstr(a1), I, inCstr(a3), I, I]);
			case 43: // statfs(path, buf)
				return remoteSyscall(nr, args, [inCstr(a0), outBuf(a1, 120), I, I, I, I]);
			case 44: // fstatfs(fd, buf)
				return remoteSyscall(nr, args, [I, outBuf(a1, 120), I, I, I, I]);
			case 59: // pipe2(fds, flags)
				return remoteSyscall(nr, args, [outBuf(a0, 8), I, I, I, I, I]);
			case 61: // getdents64(fd, dirp, count)
			case 63: // read(fd, buf, count)
			case 67: // pread64(fd, buf, count, off)
				return remoteSyscall(nr, args, [I, outBuf(a1, Number(a2)), I, I, I, I], W64_FLAG_RET_LEN);
			case 64: // write(fd, buf, count)
			case 68: // pwrite64(fd, buf, count, off)
				return remoteSyscall(nr, args, [I, inBuf(a1, Number(a2)), I, I, I, I]);
			case 65: { // readv(fd, iov, iovcnt)
				const cnt = Number(a2);
				const d = dv();
				let total = 0n;
				for (let i = 0; i < cnt; i++) {
					const base = d.getBigUint64(Number(a1) + i * 16, true);
					const len = Number(d.getBigUint64(Number(a1) + i * 16 + 8, true));
					if (len === 0) continue;
					const n = doSyscall(63, a0, base, BigInt(len), 0n, 0n, 0n);
					if (n < 0n) return total > 0n ? total : n;
					total += n;
					if (Number(n) < len) break;
				}
				return total;
			}
			case 66: { // writev(fd, iov, iovcnt)
				const cnt = Number(a2);
				const d = dv();
				let totalLen = 0;
				const parts: Uint8Array[] = [];
				for (let i = 0; i < cnt; i++) {
					const base = d.getBigUint64(Number(a1) + i * 16, true);
					const len = Number(d.getBigUint64(Number(a1) + i * 16 + 8, true));
					if (len > 0) {
						parts.push(readSlice(base, len));
						totalLen += len;
					}
				}
				if (totalLen === 0) return 0n;
				const merged = new Uint8Array(totalLen);
				let off = 0;
				for (const p of parts) { merged.set(p, off); off += p.length; }
				return remoteSyscall(64, [a0, 0n, BigInt(totalLen), 0n, 0n, 0n], [I, { kind: W64_ARG_IN, inBytes: merged }, I, I, I, I]);
			}
			case 78: { // readlinkat(dirfd, path, buf, bufsiz)
				const pBytes = readCString(a1);
				const pStr = td.decode(pBytes.subarray(0, pBytes.length - 1));
				if (pStr === "/proc/self/exe" || pStr === `/proc/${pid}/exe`) {
					const exeBytes = te.encode(msg.path);
					const n = Math.min(exeBytes.length, Number(a3));
					writeSlice(a2, exeBytes.subarray(0, n));
					return BigInt(n);
				}
				return remoteSyscall(nr, args, [I, { kind: W64_ARG_IN, inBytes: pBytes }, outBuf(a2, Number(a3)), I, I, I], W64_FLAG_RET_LEN);
			}
			case 79: // newfstatat(dirfd, path, statbuf, flags)
				return remoteSyscall(nr, args, [I, inCstr(a1), outBuf(a2, 128), I, I, I]);
			case 80: // fstat(fd, statbuf)
				return remoteSyscall(nr, args, [I, outBuf(a1, 128), I, I, I, I]);
			case 291: // statx(dirfd, path, flags, mask, statxbuf)
				return remoteSyscall(nr, args, [I, inCstr(a1), I, I, outBuf(a4, 256), I]);
			case 86: // timerfd_settime(fd, flags, new, old)
				return remoteSyscall(nr, args, [I, I, inBuf(a2, 32), outBuf(a3, 32), I, I]);
			case 88: // utimensat(dirfd, path, times, flags)
				return remoteSyscall(nr, args, [I, inCstr(a1), inBuf(a2, 32), I, I, I]);
			case 160: // uname(buf)
				return remoteSyscall(nr, args, [outBuf(a0, 390), I, I, I, I, I]);
			case 179: // sysinfo(info)
				return remoteSyscall(nr, args, [outBuf(a0, 128), I, I, I, I, I]);
			case 159: // setgroups(size, list)
				return remoteSyscall(nr, args, [I, inBuf(a1, Number(a0) * 4), I, I, I, I]);
			case 167: { // prctl
				const opt = Number(a0);
				if (opt === 15) return remoteSyscall(nr, args, [I, inCstr(a1), I, I, I, I]); // PR_SET_NAME
				if (opt === 16) return remoteSyscall(nr, args, [I, outBuf(a1, 16), I, I, I, I]); // PR_GET_NAME
				return remoteSyscall(nr, args, [I, I, I, I, I, I]);
			}

			// --- Event multiplexing & ioctl ---
			case 21: // epoll_ctl(epfd, op, fd, event)
				return remoteSyscall(nr, args, [I, I, I, inBuf(a3, 16), I, I]);
			case 22: // epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)
				return remoteSyscall(nr, args, [I, outBuf(a1, Number(a2) * 16), I, I, inBuf(a4, Number(a5)), I]);
			case 72: { // pselect6(nfds, readfds, writefds, exceptfds, timeout, sigmask)
				const nfds = Math.max(0, Math.min(Number(a0), 65536));
				const fdBytes = Math.max(8, Math.ceil(nfds / 64) * 8);
				return remoteSyscall(
					nr,
					[a0, a1, a2, a3, a4, 0n],
					[
						I,
						inoutBuf(a1, fdBytes),
						inoutBuf(a2, fdBytes),
						inoutBuf(a3, fdBytes),
						inoutBuf(a4, 16),
						I,
					],
				);
			}
			case 73: // ppoll(fds, nfds, tmo, sigmask, sigsetsize)
				return remoteSyscall(nr, args, [inoutBuf(a0, Number(a1) * 8), I, inBuf(a2, 16), inBuf(a3, Number(a4)), I, I]);
			case 29: { // ioctl(fd, req, arg)
				const req = Number(a1) >>> 0;
				// Common TTY & socket ioctls
				if (req === 0x5401 || req === 0x5402 || req === 0x5403 || req === 0x5404) { // TCGETS / TCSETS*
					return remoteSyscall(nr, args, [I, I, inoutBuf(a2, 60), I, I, I]);
				}
				if (req === 0x5413 || req === 0x5414) { // TIOCGWINSZ / TIOCSWINSZ
					return remoteSyscall(nr, args, [I, I, inoutBuf(a2, 8), I, I, I]);
				}
				if (req === 0x5421 || req === 0x541b || req === 0x540f || req === 0x5410) { // FIONBIO / FIONREAD / TIOCGPGRP / TIOCSPGRP
					return remoteSyscall(nr, args, [I, I, inoutBuf(a2, 4), I, I, I]);
				}
				if (req === 0x5451 || req === 0x5450) { // FIOCLEX / FIONCLEX
					return remoteSyscall(nr, args, [I, I, I, I, I, I]);
				}
				const iocSize = (req >>> 16) & 0x3fff;
				if (iocSize > 0 && a2 !== 0n) {
					return remoteSyscall(nr, args, [I, I, inoutBuf(a2, iocSize), I, I, I]);
				}
				return remoteSyscall(nr, args, [I, I, I, I, I, I]);
			}

			// --- Networking ---
			case 199: // socketpair(dom, type, proto, sv)
				return remoteSyscall(nr, args, [I, I, I, outBuf(a3, 8), I, I]);
			case 200: // bind(fd, addr, addrlen)
			case 203: // connect(fd, addr, addrlen)
				return remoteSyscall(nr, args, [I, inBuf(a1, Number(a2)), I, I, I, I]);
			case 202: // accept(fd, addr, addrlen_ptr)
			case 242: // accept4(fd, addr, addrlen_ptr, flags)
			case 204: // getsockname(fd, addr, addrlen_ptr)
			case 205: { // getpeername(fd, addr, addrlen_ptr)
				const alen = a2 !== 0n ? dv().getUint32(Number(a2), true) : 0;
				return remoteSyscall(nr, args, [I, outBuf(a1, alen), inoutBuf(a2, 4), I, I, I]);
			}
			case 206: // sendto(fd, buf, len, flags, dest_addr, addrlen)
				return remoteSyscall(nr, args, [I, inBuf(a1, Number(a2)), I, I, inBuf(a4, Number(a5)), I]);
			case 207: { // recvfrom(fd, buf, len, flags, src_addr, addrlen_ptr)
				const alen = a5 !== 0n ? dv().getUint32(Number(a5), true) : 0;
				return remoteSyscall(nr, args, [I, outBuf(a1, Number(a2)), I, I, outBuf(a4, alen), inoutBuf(a5, 4)], W64_FLAG_RET_LEN);
			}
			case 208: // setsockopt(fd, level, optname, optval, optlen)
				return remoteSyscall(nr, args, [I, I, I, inBuf(a3, Number(a4)), I, I]);
			case 209: { // getsockopt(fd, level, optname, optval, optlen_ptr)
				const olen = a4 !== 0n ? dv().getUint32(Number(a4), true) : 0;
				return remoteSyscall(nr, args, [I, I, I, outBuf(a3, olen), inoutBuf(a4, 4), I]);
			}
			case 211: { // sendmsg(fd, msg, flags) — flatten iov + optional name via sendto
				if (a1 === 0n) return EFAULT;
				const d = dv();
				const base = Number(a1);
				const namePtr = d.getBigUint64(base, true);
				const nameLen = d.getUint32(base + 8, true);
				const iovPtr = d.getBigUint64(base + 16, true);
				const iovLen = Number(d.getBigUint64(base + 24, true));
				let total = 0;
				const chunks: Uint8Array[] = [];
				for (let i = 0; i < iovLen; i++) {
					const ib = d.getBigUint64(Number(iovPtr) + i * 16, true);
					const il = Number(d.getBigUint64(Number(iovPtr) + i * 16 + 8, true));
					if (il > 0) { chunks.push(readSlice(ib, il)); total += il; }
				}
				const merged = new Uint8Array(total);
				let off = 0;
				for (const c of chunks) { merged.set(c, off); off += c.length; }
				return remoteSyscall(206, [a0, 0n, BigInt(total), a2, namePtr, BigInt(nameLen)], [I, { kind: W64_ARG_IN, inBytes: merged }, I, I, inBuf(namePtr, nameLen), I]);
			}
			case 212: { // recvmsg(fd, msg, flags) — delegate via recvfrom into first iov
				if (a1 === 0n) return EFAULT;
				const d = dv();
				const base = Number(a1);
				const namePtr = d.getBigUint64(base, true);
				const nameLen = d.getUint32(base + 8, true);
				const iovPtr = d.getBigUint64(base + 16, true);
				const iovLen = Number(d.getBigUint64(base + 24, true));
				if (iovLen === 0) return 0n;
				const ib = d.getBigUint64(Number(iovPtr), true);
				const il = Number(d.getBigUint64(Number(iovPtr) + 8, true));
				d.setBigUint64(base + 40, 0n, true); // msg_controllen = 0
				d.setUint32(base + 48, 0, true);     // msg_flags = 0
				return remoteSyscall(207, [a0, ib, BigInt(il), a2, namePtr, namePtr !== 0n ? BigInt(base + 8) : 0n], [I, outBuf(ib, il), I, I, outBuf(namePtr, nameLen), namePtr !== 0n ? inoutBuf(BigInt(base + 8), 4) : I], W64_FLAG_RET_LEN);
			}

			// --- Execve (via W64_SYS_SPAWN + wait4 + exit_group for pure-wasm64 shells/scripts) ---
			case 221: { // execve(path, argv, envp)
				if (a0 === 0n) return EFAULT;
				const pathCstr = readCString(a0);
				const pathBytes = pathCstr.subarray(0, pathCstr.length - 1);
				const readStrArray = (arrPtr: bigint, maxItems: number): Uint8Array[] => {
					const items: Uint8Array[] = [];
					if (arrPtr === 0n) return items;
					const d = dv();
					const memLen = memory.buffer.byteLength;
					for (let i = 0; i < maxItems; i++) {
						const off = Number(arrPtr) + i * 8;
						if (off + 8 > memLen) break;
						const sp = d.getBigUint64(off, true);
						if (sp === 0n) break;
						const cs = readCString(sp);
						items.push(cs.subarray(0, cs.length - 1));
					}
					return items;
				};
				const argvArr = readStrArray(a1, 1024);
				const envpArr = readStrArray(a2, 2048);

				let pktLen = 4 + 4 + pathBytes.length + 4 + 4;
				for (const s of argvArr) pktLen += 4 + s.length;
				for (const s of envpArr) pktLen += 4 + s.length;
				const pkt = new Uint8Array(pktLen);
				const pdv = new DataView(pkt.buffer);
				let po = 0;
				pdv.setUint32(po, 0, true); po += 4; // fl = 0 (execve takes exact path)
				pdv.setUint32(po, pathBytes.length, true); po += 4;
				pkt.set(pathBytes, po); po += pathBytes.length;
				pdv.setUint32(po, argvArr.length, true); po += 4;
				for (const s of argvArr) { pdv.setUint32(po, s.length, true); po += 4; pkt.set(s, po); po += s.length; }
				pdv.setUint32(po, envpArr.length, true); po += 4;
				for (const s of envpArr) { pdv.setUint32(po, s.length, true); po += 4; pkt.set(s, po); po += s.length; }

				const childPid = remoteSyscall(9001, [0n, BigInt(pktLen), 0n, 0n, 0n, 0n], [{ kind: W64_ARG_IN, inBytes: pkt }, I, I, I, I, I]);
				if (childPid < 0n) return childPid;

				// Wait for the exec'd child on our inherited fds/PTY and exit with its status
				const stPtr = alloc.allocPages(4096n);
				if (stPtr > 0n) {
					dv().setInt32(Number(stPtr), 0, true);
					remoteSyscall(260, [childPid, stPtr, 0n, 0n, 0n, 0n], [I, outBuf(stPtr, 4), I, I, I, I]);
					const st = dv().getInt32(Number(stPtr), true);
					const code = (st & 0x7f) !== 0 ? (128 + (st & 0x7f)) : ((st >> 8) & 0xff);
					throw new W64Exit(code, true);
				}
				throw new W64Exit(0, true);
			}

			// --- Wait & resource usage ---
			case 95: { // waitid(idtype, id, infop, options, rusage)
				if (a2 !== 0n && Number(a2) > 0 && Number(a2) + 128 <= memory.buffer.byteLength) {
					u8().fill(0, Number(a2), Number(a2) + 128);
				}
				// WNOHANG (1): report no stopped/exited child waiting (si_pid == 0).
				if ((Number(a3) & 1) !== 0) return 0n;
				const pidArg = Number(a0) === 1 ? a1 : -1n;
				const stPtr = alloc.allocPages(4096n);
				if (stPtr < 0n) return stPtr;
				const wr = remoteSyscall(260, [pidArg, stPtr, a3 & ~1n, a4, 0n, 0n], [I, outBuf(stPtr, 4), I, outBuf(a4, 144), I, I]);
				if (wr < 0n) return wr;
				if (wr > 0n && a2 !== 0n && Number(a2) > 0 && Number(a2) + 32 <= memory.buffer.byteLength) {
					const st = dv().getInt32(Number(stPtr), true);
					const off = Number(a2);
					dv().setInt32(off + 0, 17, true); // si_signo = SIGCHLD
					dv().setInt32(off + 8, 1, true);  // si_code = CLD_EXITED
					dv().setInt32(off + 16, Number(wr), true); // si_pid
					dv().setInt32(off + 24, (st >> 8) & 0xff, true); // si_status
				}
				return 0n;
			}
			case 158: // getgroups(size, list)
				return 0n;
			case 140: // setpriority
			case 141: // getpriority
				return 0n;
			case 165: // getrusage(who, usage)
				return remoteSyscall(nr, args, [I, outBuf(a1, 144), I, I, I, I]);
			case 260: // wait4(pid, wstatus, options, rusage)
				return remoteSyscall(nr, args, [I, outBuf(a1, 4), I, outBuf(a3, 144), I, I]);

			// --- Pure-wasm64 browser subprocess spawn (W64_SYS_SPAWN = 9001) ---
			case 9001: // rk_w64_spawn(pkt_ptr, pkt_len) -> child pid or -errno
				return remoteSyscall(nr, args, [inBuf(a0, Number(a1)), I, I, I, I, I]);

			default:
				return ENOSYS;
		}
	}

	const tlsGlobal = new WebAssembly.Global({ value: "i64", mutable: true }, msg.threadTls ?? 0n);

	const env: Record<string, WebAssembly.ImportValue> = {
		kw_uk_tls: tlsGlobal,
		kw_uk_tls_set: (v: bigint) => { tlsGlobal.value = v; },
		kw_uk_tls_get: (): bigint => tlsGlobal.value as bigint,
		kw_uk_poll: () => {},
		kw_uk_unmap_exit: () => {
			if (myCtid !== 0n) {
				const iv = new Int32Array(memory.buffer, Number(myCtid), 1);
				Atomics.store(iv, 0, 0);
				Atomics.notify(iv, 0, 1);
			}
			throw new W64Exit(0);
		},
		kw_uk_syscall: (nr: bigint, a0: bigint, a1: bigint, a2: bigint, a3: bigint, a4: bigint, a5: bigint): bigint => {
			const n = Number(nr);
			// On wasm64 variadic ABI (Rust libc::syscall(SYS_futex, ptr, i32 op, u32 val, ...)),
			// two 32-bit ints (op, val) pack into one 8-byte va_arg(long) slot (a1), shifting
			// timeout -> a2, uaddr2 -> a3, val3 -> a4. Musl C code calls kw_sys_futex directly.
			if (n === 98) {
				const op = a1 & 0xffffffffn;
				const val = (a1 >> 32n) & 0xffffffffn;
				return doSyscall(98, a0, op, val, a2, a3, a4 & 0xffffffffn);
			}
			return doSyscall(n, a0, a1, a2, a3, a4, a5);
		},
		kw_uk_clone: (fn: bigint, stack: bigint, flags: bigint, arg: bigint, ptid: bigint, tls: bigint, ctid: bigint): bigint => {
			const childTid = alloc.nextTid();
			if (ptid !== 0n) dv().setInt32(Number(ptid), childTid, true);
			if (ctid !== 0n) dv().setInt32(Number(ctid), childTid, true);
			port.post({
				type: "clone",
				id,
				reqId: ++cloneReqId,
				childTid,
				fn: Number(fn),
				stack,
				flags: Number(flags),
				arg,
				tls,
				ctid,
				memory,
				metaOff,
			});
			return BigInt(childTid);
		},
	};

	if (memImp) {
		env[memImp.name] = memory;
	}

	// Register every env.kw_sys_* import required by the module
	for (const imp of imports) {
		if (imp.module !== "env" || imp.kind !== "function") continue;
		if (imp.name in env) continue;
		if (imp.name.startsWith("kw_sys_")) {
			const sysName = imp.name.slice("kw_sys_".length);
			const nr = SYS_NAME_TO_NR[sysName];
			if (nr !== undefined) {
				env[imp.name] = (a0 = 0n, a1 = 0n, a2 = 0n, a3 = 0n, a4 = 0n, a5 = 0n): bigint =>
					doSyscall(nr, a0, a1, a2, a3, a4, a5);
				continue;
			}
			tr(`MISSING SYS_NAME_TO_NR: ${imp.name}`);
		}
		env[imp.name] = () => { tr(`UNIMPL IMPORT ${imp.name}`); return ENOSYS; };
	}

	const importObj: WebAssembly.Imports = { env };
	const instance = new WebAssembly.Instance(module, importObj);
	const exports = instance.exports as Record<string, unknown>;

	if (exports.memory instanceof WebAssembly.Memory) {
		memory = exports.memory;
	}

	if (isMain) {
		const prevPages = Number((memory.grow as (delta: bigint | number) => bigint | number)(1n));
		metaOff = prevPages * PAGE;
	}
	alloc = new MemAlloc(memory, metaOff, isMain);

	if (!isMain) {
		// Cloned thread: switch __stack_pointer if exported, then call table[fn](arg)
		const sp = exports.__stack_pointer;
		if (sp instanceof WebAssembly.Global && msg.threadStack) {
			sp.value = msg.threadStack;
		}
		const tbl = exports.__indirect_function_table;
		if (!(tbl instanceof WebAssembly.Table)) throw new Error("kwwasm64: missing __indirect_function_table for clone");
		const fn = (tbl.get as (idx: bigint | number) => unknown)(BigInt(msg.threadFn!)) as ((arg: bigint) => number) | null;
		if (!fn) throw new Error(`kwwasm64: invalid thread fn index ${msg.threadFn}`);
		const rc = fn(msg.threadArg ?? 0n);
		if (myCtid !== 0n) {
			const iv = new Int32Array(memory.buffer, Number(myCtid), 1);
			Atomics.store(iv, 0, 0);
			Atomics.notify(iv, 0, 1);
		}
		port.post({ type: "exit", id, tid, code: rc | 0 });
		return;
	}

	// Main thread: pack argv & envp into allocated linear memory
	const strBytes: Uint8Array[] = [];
	let totalStr = 0;
	for (const a of argv) { const b = te.encode(a + "\0"); strBytes.push(b); totalStr += b.length; }
	const envStartIdx = strBytes.length;
	for (const e of envp) { const b = te.encode(e + "\0"); strBytes.push(b); totalStr += b.length; }
	const auxvCount = 6; // 3 pairs: AT_PAGESZ, AT_RANDOM, AT_NULL
	const ptrTableBytes = (argv.length + 1 + envp.length + 1 + auxvCount) * 8 + 16;
	const block = alloc.allocPages(BigInt(ptrTableBytes + totalStr + 256));
	if (block < 0n) throw new Error("kwwasm64: failed to allocate argv/envp");

	const d = dv();
	const b8 = u8();
	const argvPtr = block;
	const envpPtr = block + BigInt((argv.length + 1) * 8);
	const auxvPtr = envpPtr + BigInt((envp.length + 1) * 8);
	const randPtr = auxvPtr + BigInt(auxvCount * 8);
	let strCur = randPtr + 16n;
	for (let i = 0; i < argv.length; i++) {
		d.setBigUint64(Number(argvPtr) + i * 8, strCur, true);
		const sb = strBytes[i]!;
		b8.set(sb, Number(strCur));
		strCur += BigInt(sb.length);
	}
	d.setBigUint64(Number(argvPtr) + argv.length * 8, 0n, true);
	for (let i = 0; i < envp.length; i++) {
		d.setBigUint64(Number(envpPtr) + i * 8, strCur, true);
		const sb = strBytes[envStartIdx + i]!;
		b8.set(sb, Number(strCur));
		strCur += BigInt(sb.length);
	}
	d.setBigUint64(Number(envpPtr) + envp.length * 8, 0n, true);
	// ELF auxv right after envp NULL terminator (musl __init_libc reads AT_PAGESZ & AT_RANDOM)
	const rnd = new Uint8Array(16);
	crypto.getRandomValues(rnd);
	b8.set(rnd, Number(randPtr));
	d.setBigUint64(Number(auxvPtr) + 0, 6n, true);      // AT_PAGESZ
	d.setBigUint64(Number(auxvPtr) + 8, 4096n, true);
	d.setBigUint64(Number(auxvPtr) + 16, 25n, true);    // AT_RANDOM
	d.setBigUint64(Number(auxvPtr) + 24, randPtr, true);
	d.setBigUint64(Number(auxvPtr) + 32, 0n, true);     // AT_NULL
	d.setBigUint64(Number(auxvPtr) + 40, 0n, true);

	// Initialize musl libc + ctors via _rk_init(envp, argv0), then call main/__main_argc_argv, then _rk_exit(rc)
	const rkInit = exports._rk_init;
	const rkExit = exports._rk_exit;
	const mainFn = exports.main ?? exports.__main_argc_argv ?? exports.__main_void;
	const argv0Ptr = argv.length > 0 ? d.getBigUint64(Number(argvPtr), true) : 0n;
	if (typeof rkInit === "function") {
		(rkInit as (envp: bigint, pn: bigint) => void)(envpPtr, argv0Ptr);
	} else {
		const ctors = exports.__wasm_call_ctors;
		if (typeof ctors === "function") (ctors as () => void)();
	}
	if (typeof mainFn !== "function") throw new Error("kwwasm64: module does not export main");
	const exitCode = Number((mainFn as (argc: number, argv: bigint, envp: bigint) => number)(argv.length, argvPtr, envpPtr)) | 0;
	if (typeof rkExit === "function") {
		(rkExit as (rc: number) => void)(exitCode);
	}
	port.post({ type: "exit", id, tid, code: exitCode });
}
