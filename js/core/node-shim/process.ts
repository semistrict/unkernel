// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js `process` shim backed by real guest Linux syscalls,
// stdio/TTY streams, SIGWINCH resize events, and caught signal hooks.

import {
	EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLRDHUP,
	O_NONBLOCK, SIG_NUM, type JsStartInfo,
} from "../js-protocol.ts";
import { ShimBuffer } from "./buffer.ts";
import { checkErr } from "./errors.ts";
import { EventEmitter } from "./events.ts";
import { Readable, Writable } from "./stream.ts";
import type { EventLoop, SyscallClient } from "./syscall.ts";

export class ProcessExitSignal {
	readonly code: number;
	constructor(code: number) {
		this.code = code;
	}
}

export interface NodeProcess extends EventEmitter {
	argv: string[];
	argv0: string;
	execPath: string;
	execArgv: string[];
	env: Record<string, string>;
	pid: number;
	ppid: number;
	platform: string;
	arch: string;
	version: string;
	versions: Record<string, string>;
	release: Record<string, string>;
	exitCode: number | undefined;
	stdin: Readable & { fd: number; isTTY: boolean; isRaw: boolean; setRawMode(mode: boolean): unknown; ref(): unknown; unref(): unknown };
	stdout: Writable & { fd: number; isTTY: boolean; columns: number; rows: number; getWindowSize(): [number, number] };
	stderr: Writable & { fd: number; isTTY: boolean; columns: number; rows: number; getWindowSize(): [number, number] };
	cwd(): string;
	chdir(dir: string): void;
	getuid(): number;
	getgid(): number;
	geteuid(): number;
	getegid(): number;
	umask(mask?: number): number;
	hrtime: ((prev?: [number, number]) => [number, number]) & { bigint: () => bigint };
	uptime(): number;
	nextTick(fn: (...args: any[]) => void, ...args: any[]): void;
	exit(code?: number): never;
	kill(pid: number, signal?: string | number): boolean;
	memoryUsage: (() => { rss: number; heapTotal: number; heapUsed: number; external: number; arrayBuffers: number }) & { rss: () => number };
	cpuUsage(): { user: number; system: number };
	emitWarning(warning: string | Error): void;
	setUncaughtExceptionCaptureCallback(fn: ((err: Error) => void) | null): void;
	config: Record<string, unknown>;
	features: Record<string, boolean>;
	title: string;
	connected?: boolean;
	channel?: { ref(): void; unref(): void };
	send?: (msg: unknown, sendHandle?: unknown, options?: unknown, cb?: (err: Error | null) => void) => boolean;
	disconnect?: () => void;
}

const F_GETFL = 3;
const F_SETFL = 4;

export function createProcess(
	sys: SyscallClient,
	loop: EventLoop,
	start: JsStartInfo,
	onExit: (code: number) => void,
): NodeProcess {
	let currentCwd = start.cwd;
	const startTimeMs = performance.now();
	const proc = new EventEmitter() as NodeProcess;

	const makeOutStream = (fd: number, isTTY: boolean) => {
		const w = new Writable({
			write(chunk, enc, cb) {
				const buf = typeof chunk === "string" ? ShimBuffer.from(chunk, enc) : (chunk as Uint8Array);
				let off = 0;
				while (off < buf.length) {
					const r = sys.write(fd, buf.subarray(off));
					if (r.err) {
						if (r.err === 11) { // EAGAIN on non-blocking tty/pipe
							sys.sleepSync(1);
							continue;
						}
						cb(new Error(`write E${r.err}`));
						return;
					}
					if (r.n === 0) break;
					off += r.n;
				}
				cb();
			},
		}) as NodeProcess["stdout"];
		w.fd = fd;
		w.isTTY = isTTY;
		w.columns = start.cols || 80;
		w.rows = start.rows || 24;
		w.getWindowSize = () => {
			const ws = sys.ttyWinsize(fd);
			if (!ws.err && ws.cols > 0 && ws.rows > 0) {
				w.columns = ws.cols;
				w.rows = ws.rows;
			}
			return [w.columns, w.rows];
		};
		return w;
	};

	const stdout = makeOutStream(1, (start.ttyMask & 2) !== 0);
	const stderr = makeOutStream(2, (start.ttyMask & 4) !== 0);

	// Stdin: non-blocking epoll-watched readable stream on fd 0 (only activated when read/listened to!)
	let stdinWatching = false;
	let stdinEnded = false;
	let stdinRefd = false;
	const stdin = new Readable({
		read() {
			if (stdinEnded) return;
			if (!stdinWatching) startStdinWatch();
			drainStdin();
		},
	}) as NodeProcess["stdin"];
	stdin.fd = 0;
	stdin.isTTY = (start.ttyMask & 1) !== 0;
	stdin.isRaw = false;
	stdin.setRawMode = (mode: boolean) => {
		const err = sys.ttyRaw(0, mode);
		checkErr(err, "tcsetattr");
		stdin.isRaw = mode;
		return stdin;
	};
	stdin.ref = () => {
		if (!stdinRefd && !stdinEnded) {
			stdinRefd = true;
			loop.ref(stdin);
		}
		return stdin;
	};
	stdin.unref = () => {
		if (stdinRefd) {
			stdinRefd = false;
			loop.unref(stdin);
		}
		return stdin;
	};

	function stopStdinWatch(): void {
		if (stdinWatching) {
			stdinWatching = false;
			loop.unwatchFd(0);
		}
		if (stdinRefd) {
			stdinRefd = false;
			loop.unref(stdin);
		}
	}

	function drainStdin(): void {
		if (stdinEnded) return;
		for (;;) {
			const r = sys.read(0, 16384);
			if (r.err === 11) { // EAGAIN
				if (stdinWatching) loop.rearmFd(0, EPOLLIN | EPOLLRDHUP | EPOLLONESHOT);
				return;
			}
			if (r.err) {
				stdinEnded = true;
				stopStdinWatch();
				stdin.push(null);
				return;
			}
			if (r.data.length === 0) {
				stdinEnded = true;
				stopStdinWatch();
				stdin.push(null);
				return;
			}
			stdin.push(ShimBuffer.from(r.data));
		}
	}

	function startStdinWatch(): void {
		if (stdinWatching || stdinEnded) return;
		// Put fd 0 in O_NONBLOCK when streaming asynchronously
		const fl = sys.fcntl(0, F_GETFL, 0);
		if (!fl.err && !(fl.res & O_NONBLOCK)) {
			sys.fcntl(0, F_SETFL, fl.res | O_NONBLOCK);
		}
		stdinWatching = true;
		stdin.ref();
		const err = loop.watchFd(0, EPOLLIN | EPOLLRDHUP | EPOLLONESHOT, (revents) => {
			drainStdin();
			if (!stdinEnded && (revents & (EPOLLHUP | EPOLLERR | EPOLLRDHUP))) {
				stdinEnded = true;
				stopStdinWatch();
				stdin.push(null);
			}
		});
		if (err) {
			// Regular file on stdin (epoll returns EPERM for regular files on Linux): read immediately!
			stdinWatching = false;
			loop.unref(stdin);
			drainStdin();
		}
	}

	// Hook signal listeners on `process` directly into guest Linux signals via kwjs R_SIG_SET
	const signalCallbacks = new Map<string, () => void>();
	const origOn = proc.on.bind(proc);
	const origRemove = proc.removeListener.bind(proc);

	function ensureSignalHook(event: string | symbol): void {
		if (typeof event !== "string") return;
		const sig = SIG_NUM[event];
		if (!sig || signalCallbacks.has(event)) return;
		const cb = () => {
			if (event === "SIGWINCH") {
				stdout.getWindowSize();
				stdout.emit("resize");
				stderr.getWindowSize();
				stderr.emit("resize");
			}
			proc.emit(event, event, sig);
		};
		signalCallbacks.set(event, cb);
		loop.addSignal(sig, cb);
		// A SIGINT/SIGTERM listener in Node keeps the process alive unless unref'd;
		// wait: in Node, signal listeners themselves keep process alive while attached!
		if (event !== "SIGWINCH" && event !== "SIGCHLD") {
			loop.ref(cb);
		}
	}

	function maybeReleaseSignalHook(event: string | symbol): void {
		if (typeof event !== "string") return;
		const sig = SIG_NUM[event];
		if (!sig) return;
		if (proc.listenerCount(event) === 0) {
			const cb = signalCallbacks.get(event);
			if (cb) {
				signalCallbacks.delete(event);
				loop.removeSignal(sig, cb);
				loop.unref(cb);
			}
		}
	}

	proc.on = (event, listener) => {
		const r = origOn(event, listener);
		ensureSignalHook(event);
		return r;
	};
	proc.addListener = proc.on;
	proc.removeListener = (event, listener) => {
		const r = origRemove(event, listener);
		maybeReleaseSignalHook(event);
		return r;
	};
	proc.off = proc.removeListener;

	// If stdout is a TTY and user attaches 'resize', subscribe to SIGWINCH
	const origStdoutOn = stdout.on.bind(stdout);
	stdout.on = (event, listener) => {
		const r = origStdoutOn(event, listener);
		if (event === "resize" && stdout.isTTY) ensureSignalHook("SIGWINCH");
		return r;
	};

	const hrtime = ((prev?: [number, number]): [number, number] => {
		const ns = BigInt(Math.round(performance.now() * 1e6));
		let sec = Number(ns / 1_000_000_000n);
		let rem = Number(ns % 1_000_000_000n);
		if (prev) {
			sec -= prev[0];
			rem -= prev[1];
			if (rem < 0) { sec -= 1; rem += 1_000_000_000; }
		}
		return [sec, rem];
	}) as NodeProcess["hrtime"];
	hrtime.bigint = () => BigInt(Math.round(performance.now() * 1e6));

	const memoryUsage = (() => ({
		rss: 64 * 1024 * 1024,
		heapTotal: 32 * 1024 * 1024,
		heapUsed: 16 * 1024 * 1024,
		external: 1024 * 1024,
		arrayBuffers: 1024 * 1024,
	})) as NodeProcess["memoryUsage"];
	memoryUsage.rss = () => 64 * 1024 * 1024;

	proc.argv = [...start.argv];
	proc.argv0 = start.argv[0] ?? "node";
	proc.execPath = start.execPath;
	proc.execArgv = [];
	proc.env = { ...start.env };
	proc.pid = start.pid;
	proc.ppid = start.ppid;
	proc.platform = "linux";
	proc.arch = "arm64";
	proc.version = "v22.18.0";
	proc.versions = {
		node: "22.18.0",
		v8: "12.4.254.21",
		uv: "1.49.2",
		zlib: "1.3.1",
		webcontainer: "1.0.0",
		openssl: "3.0.15",
		modules: "127",
		kwjs: "1.0.0",
	};
	proc.release = { name: "node", lts: "Jod" };
	proc.exitCode = undefined;
	proc.stdin = stdin;
	proc.stdout = stdout;
	proc.stderr = stderr;
	proc.title = "node";
	proc.config = { variables: {} };
	proc.features = { inspector: false, debug: false, uv: true, ipv6: true, tls_alpn: true, tls_sni: true, tls: true, typescript: "strip" } as any;
	(proc as unknown as Record<string, unknown>).report = {
		excludeNetwork: false,
		getReport: () => ({
			header: {
				osName: "Linux",
				osMachine: "wasm64",
				glibcVersionRuntime: undefined,
			},
			sharedObjects: ["/lib/ld-musl-wasm64.so.1"],
		}),
	};
	(proc as unknown as Record<string, unknown>).binding = (name: string) => {
		if (name === "constants") {
			return { fs: { O_RDONLY: 0, O_WRONLY: 1, O_RDWR: 2, O_CREAT: 64, O_EXCL: 128, O_TRUNC: 512, O_APPEND: 1024 } };
		}
		return {};
	};

	proc.cwd = () => {
		const r = sys.getcwd();
		if (!r.err) currentCwd = r.cwd;
		return currentCwd;
	};
	proc.chdir = (dir: string) => {
		const err = sys.chdir(dir);
		checkErr(err, "chdir", dir);
		const r = sys.getcwd();
		if (!r.err) currentCwd = r.cwd;
	};
	proc.getuid = () => start.uid;
	proc.getgid = () => start.gid;
	proc.geteuid = () => start.euid;
	proc.getegid = () => start.egid;
	proc.umask = (mask?: number) => {
		const r = sys.umask(mask === undefined ? -1 : mask);
		checkErr(r.err, "umask");
		return r.old;
	};
	proc.hrtime = hrtime;
	proc.uptime = () => (performance.now() - startTimeMs) / 1000;
	proc.nextTick = (fn, ...args) => {
		loop.beginAsync();
		queueMicrotask(() => {
			try { fn(...args); } finally { loop.endAsync(); }
		});
	};
	proc.exit = ((code?: number) => {
		const exitCode = code !== undefined ? (code | 0) : (proc.exitCode ?? 0);
		proc.exitCode = exitCode;
		onExit(exitCode);
		throw new ProcessExitSignal(exitCode);
	}) as NodeProcess["exit"];
	proc.kill = (pid: number, signal: string | number = "SIGTERM") => {
		const sigNum = typeof signal === "number" ? signal : (SIG_NUM[signal] ?? SIG_NUM[`SIG${signal}`] ?? 15);
		const err = sys.procKill(pid, sigNum);
		checkErr(err, "kill");
		return true;
	};
	proc.memoryUsage = memoryUsage;
	proc.cpuUsage = (prev?: { user: number; system: number }) => {
		const u = Math.round((performance.now() - startTimeMs) * 1000);
		return { user: Math.max(0, u - (prev?.user ?? 0)), system: 0 };
	};
	(proc as unknown as Record<string, unknown>).resourceUsage = () => ({
		userCPUTime: Math.round((performance.now() - startTimeMs) * 1000),
		systemCPUTime: 0,
		maxRSS: 65536,
		sharedMemorySize: 0,
		unsharedDataSize: 0,
		unsharedStackSize: 0,
		minorPageFault: 0,
		majorPageFault: 0,
		swappedOut: 0,
		fsRead: 0,
		fsWrite: 0,
		ipcSent: 0,
		ipcReceived: 0,
		signalsCount: 0,
		voluntaryContextSwitches: 0,
		involuntaryContextSwitches: 0,
	});
	(proc as unknown as Record<string, unknown>).setSourceMapsEnabled = () => {};
	(proc as unknown as Record<string, unknown>).allowedNodeEnvironmentFlags = new Set<string>();
	proc.emitWarning = (w) => {
		stderr.write(`Warning: ${w instanceof Error ? w.message : String(w)}\n`);
	};
	proc.setUncaughtExceptionCaptureCallback = () => {};

	return proc;
}
