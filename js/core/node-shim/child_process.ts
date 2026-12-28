// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js `node:child_process` backed by real guest Linux
// posix_spawnp / pipe2 / waitpid / SIGCHLD / kill.

import {
	EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLRDHUP, NUM_TO_SIG, O_NONBLOCK, SIG_NUM,
} from "../js-protocol.ts";
import { ShimBuffer, type BufferEncoding } from "./buffer.ts";
import { makeErrnoError } from "./errors.ts";
import { EventEmitter } from "./events.ts";
import type { NodeProcess } from "./process.ts";
import { Readable, Writable } from "./stream.ts";
import type { EventLoop, SyscallClient } from "./syscall.ts";

function encodeIpcLine(value: unknown): string {
	const json = JSON.stringify(value, (_k, v) => {
		if (typeof v === "bigint") return { __kw_ipc: "bi", v: v.toString() };
		if (v instanceof Error) {
			const extra: Record<string, unknown> = {};
			for (const key of Object.keys(v)) extra[key] = (v as unknown as Record<string, unknown>)[key];
			return { __kw_ipc: "err", name: v.name, message: v.message, stack: v.stack, extra };
		}
		if (v instanceof Uint8Array) return { __kw_ipc: "u8", b64: ShimBuffer.from(v).toString("base64") };
		if (v instanceof RegExp) return { __kw_ipc: "re", source: v.source, flags: v.flags };
		if (v instanceof Map) return { __kw_ipc: "map", entries: [...v.entries()] };
		if (v instanceof Set) return { __kw_ipc: "set", values: [...v.values()] };
		return v;
	});
	return `${json === undefined ? "null" : json}\n`;
}

function decodeIpcLine(line: string): unknown {
	return JSON.parse(line, (_k, v) => {
		if (v && typeof v === "object" && "__kw_ipc" in v) {
			const tag = (v as Record<string, any>).__kw_ipc;
			if (tag === "bi") return BigInt(v.v);
			if (tag === "err") {
				const err = new Error(v.message);
				err.name = v.name || "Error";
				if (v.stack) err.stack = v.stack;
				if (v.extra) Object.assign(err, v.extra);
				return err;
			}
			if (tag === "u8") return ShimBuffer.from(v.b64, "base64");
			if (tag === "re") return new RegExp(v.source, v.flags);
			if (tag === "map") return new Map(v.entries);
			if (tag === "set") return new Set(v.values);
		}
		return v;
	});
}

function hasIpcStdio(stdio: unknown): boolean {
	return Array.isArray(stdio) && stdio.includes("ipc");
}

function parseWaitStatus(status: number): { exitCode: number | null; signalCode: string | null } {
	if ((status & 0x7f) === 0) {
		return { exitCode: (status >> 8) & 0xff, signalCode: null };
	}
	const sig = status & 0x7f;
	return { exitCode: null, signalCode: NUM_TO_SIG[sig] ?? `SIG${sig}` };
}

function parseStdioOption(stdio: unknown): { fds: [number, number, number]; error?: number } {
	let error: number | undefined;
	const mapOne = (v: unknown): number => {
		if (v === "inherit") return -1;
		if (v === "ignore") return -3;
		if (v === "pipe" || v === "overlapped" || v === "ipc" || v === undefined || v === null) return -2;
		if (typeof v === "number") return v;
		if (typeof v === "object") {
			const obj = v as { fd?: unknown; _handle?: { fd?: unknown } | null };
			if (typeof obj.fd === "number" && obj.fd >= 0) return obj.fd;
			if (obj._handle && typeof obj._handle.fd === "number" && obj._handle.fd >= 0) return obj._handle.fd;
			error = 9; // EBADF (closed or non-fd stream/socket)
			return -1;
		}
		return -2; // "pipe"
	};
	if (typeof stdio === "string") {
		const m = mapOne(stdio);
		return { fds: [m, m, m], error };
	}
	if (Array.isArray(stdio)) {
		return { fds: [mapOne(stdio[0]), mapOne(stdio[1]), mapOne(stdio[2])], error };
	}
	return { fds: [-2, -2, -2] };
}

function makeInheritedStdioBlocking(sys: SyscallClient, stdio: [number, number, number]): void {
	for (const fd of stdio) {
		if (fd < 0) continue;
		const fl = sys.fcntl(fd, 3 /* F_GETFL */);
		if (!fl.err && (fl.res & O_NONBLOCK)) {
			sys.fcntl(fd, 4 /* F_SETFL */, fl.res & ~O_NONBLOCK);
		}
	}
}

function envToList(env: Record<string, string | undefined>, sys?: SyscallClient): string[] {
	// When Tailscale exit node or Tailscale-only mode is active (/run/rekernel/direct_tls),
	// strip REKERNEL_FETCH_PROXY so native children (like codex) use direct rustls TLS
	// over WireGuard instead of timing out against the disabled 10.0.3.1:8080 Wisp proxy.
	const stripFetchProxy =
		env.REKERNEL_FORCE_HTTP_PROXY !== "1" &&
		env.REKERNEL_FETCH_PROXY !== undefined &&
		sys !== undefined &&
		sys.access("/run/rekernel/direct_tls", 0) === 0;
	const out: string[] = [];
	for (const [k, v] of Object.entries(env)) {
		if (stripFetchProxy && k === "REKERNEL_FETCH_PROXY") continue;
		if (v !== undefined) out.push(`${k}=${v}`);
	}
	return out;
}

export function setupChildIpc(proc: NodeProcess, netMod: Record<string, any>): void {
	const sockPath = proc.env.KWJS_IPC_SOCK;
	if (!sockPath) return;
	delete proc.env.KWJS_IPC_SOCK;

	const sock = netMod.createConnection(sockPath);
	// Start unref'd like Node.js so a forked script with no "message" listener exits cleanly.
	sock.unref?.();
	let closed = false;
	let closing = false;
	let buf = "";
	const decoder = new TextDecoder();
	const pendingIn: unknown[] = [];
	const pendingCallbacks = new Set<(err: Error | null) => void>();

	const deliver = (msg: unknown) => {
		if (proc.listenerCount("message") > 0) {
			proc.emit("message", msg);
		} else {
			pendingIn.push(msg);
		}
	};

	const onNewListener = (ev: string | symbol) => {
		if (ev !== "message") return;
		if (!closed && !closing) sock.ref?.();
		if (pendingIn.length > 0) {
			const items = pendingIn.splice(0, pendingIn.length);
			queueMicrotask(() => {
				for (const m of items) {
					if (!closed) proc.emit("message", m);
				}
			});
		}
	};
	const onRemoveListener = (ev: string | symbol) => {
		if (ev === "message" && proc.listenerCount("message") === 0) {
			sock.unref?.();
		}
	};
	proc.on("newListener", onNewListener);
	proc.on("removeListener", onRemoveListener);

	const drainLines = () => {
		let nl: number;
		while ((nl = buf.indexOf("\n")) >= 0) {
			const line = buf.slice(0, nl);
			buf = buf.slice(nl + 1);
			if (!line) continue;
			let parsed: unknown;
			try {
				parsed = decodeIpcLine(line);
			} catch {
				continue;
			}
			deliver(parsed);
		}
	};

	sock.on("data", (chunk: ShimBuffer | string) => {
		buf += typeof chunk === "string" ? chunk : decoder.decode(chunk, { stream: true });
		drainLines();
	});

	const closeIpc = () => {
		if (closed) return;
		closed = true;
		closing = true;
		proc.connected = false;
		proc.off("newListener", onNewListener);
		proc.off("removeListener", onRemoveListener);
		for (const cb of pendingCallbacks) {
			pendingCallbacks.delete(cb);
			queueMicrotask(() => cb(new Error("Channel closed")));
		}
		sock.unref?.();
		sock.destroy?.();
		proc.emit("disconnect");
	};

	sock.on("end", () => {
		buf += decoder.decode();
		drainLines();
		closeIpc();
	});
	sock.on("close", closeIpc);
	sock.on("error", closeIpc);

	proc.connected = true;
	proc.channel = {
		ref: () => { if (!closed && !closing) sock.ref?.(); },
		unref: () => { sock.unref?.(); },
	};
	proc.send = (msg: unknown, _sendHandle?: unknown, _options?: unknown, cb?: (err: Error | null) => void) => {
		const callback = typeof _sendHandle === "function" ? (_sendHandle as (err: Error | null) => void)
			: typeof _options === "function" ? (_options as (err: Error | null) => void)
				: cb;
		if (closed || closing || !proc.connected) {
			const err = new Error("Channel closed");
			if (callback) queueMicrotask(() => callback(err));
			return false;
		}
		const wrappedCb = callback
			? (err?: Error | null) => {
				if (pendingCallbacks.delete(callback)) callback(err ?? null);
			}
			: undefined;
		if (callback) pendingCallbacks.add(callback);
		sock.write(encodeIpcLine(msg), wrappedCb);
		return true;
	};
	proc.disconnect = () => {
		if (closed || closing) return;
		closing = true;
		proc.connected = false;
		sock.end?.(() => closeIpc());
	};
}

let ipcSeq = 0;

export function createChildProcessModule(
	sys: SyscallClient,
	loop: EventLoop,
	proc: NodeProcess,
	netMod?: Record<string, any>,
): Record<string, any> {
	class ChildProcess extends EventEmitter {
		pid: number | undefined;
		stdin: Writable | null = null;
		stdout: Readable | null = null;
		stderr: Readable | null = null;
		stdio: [Writable | null, Readable | null, Readable | null] = [null, null, null];
		exitCode: number | null = null;
		signalCode: string | null = null;
		killed = false;
		connected = false;
		channel: { ref(): void; unref(): void } | null = null;
		send?: (msg: unknown, sendHandle?: unknown, options?: unknown, cb?: (err: Error | null) => void) => boolean;
		disconnect?: () => void;
		#refd = false;
		#exited = false;
		#openPipes = 0;
		#ipcCleanup?: () => void;

		ref(): this {
			if (!this.#exited && !this.#refd) {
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

		kill(signal: string | number = "SIGTERM"): boolean {
			if (this.pid === undefined || this.#exited) return false;
			const sigNum = typeof signal === "number" ? signal : (SIG_NUM[signal] ?? SIG_NUM[`SIG${signal}`] ?? 15);
			const err = sys.procKill(this.pid, sigNum);
			if (!err) this.killed = true;
			return err === 0;
		}

		/** @internal */
		_start(command: string, args: string[], opts: Record<string, any>): void {
			let exe = command;
			let argv = [command, ...args];
			if (opts.shell) {
				const sh = typeof opts.shell === "string" ? opts.shell : "/bin/sh";
				const cmdStr = args.length ? `${command} ${args.join(" ")}` : command;
				exe = sh;
				argv = [sh, "-c", cmdStr];
			}
			const parsedStdio = parseStdioOption(opts.stdio);
			if (parsedStdio.error) {
				const errCode = parsedStdio.error;
				queueMicrotask(() => this.emit("error", makeErrnoError(errCode, "spawn", exe)));
				return;
			}
			const stdio = parsedStdio.fds;
			const wantIpc = Boolean(opts._ipc || hasIpcStdio(opts.stdio)) && Boolean(netMod);
			const envMap: Record<string, string | undefined> = opts.env ? { ...opts.env } : { ...proc.env };

			if (wantIpc && netMod) {
				const sockPath = `/tmp/.kwjs-ipc-${proc.pid}-${++ipcSeq}.sock`;
				sys.rm(sockPath, 0);
				const server = netMod.createServer();
				let peerSock: any = null;
				let ipcClosed = false;
				let ipcClosing = false;
				let inBuf = "";
				const inDecoder = new TextDecoder();
				const pendingOut: Array<{ line: string; cb?: (err: Error | null) => void }> = [];
				const inFlightCbs = new Set<(err: Error | null) => void>();

				const cleanupIpc = () => {
					if (ipcClosed) return;
					ipcClosed = true;
					ipcClosing = true;
					this.connected = false;
					try { server.close(); } catch {}
					try { peerSock?.destroy?.(); } catch {}
					sys.rm(sockPath, 0);
					for (const item of pendingOut.splice(0, pendingOut.length)) {
						if (item.cb) queueMicrotask(() => item.cb!(new Error("Channel closed")));
					}
					for (const cb of inFlightCbs) {
						inFlightCbs.delete(cb);
						queueMicrotask(() => cb(new Error("Channel closed")));
					}
					this.emit("disconnect");
				};
				this.#ipcCleanup = cleanupIpc;

				const drainParentLines = () => {
					let nl: number;
					while ((nl = inBuf.indexOf("\n")) >= 0) {
						const line = inBuf.slice(0, nl);
						inBuf = inBuf.slice(nl + 1);
						if (!line) continue;
						let parsed: unknown;
						try {
							parsed = decodeIpcLine(line);
						} catch {
							continue;
						}
						this.emit("message", parsed);
					}
				};

				server.on("connection", (sock: any) => {
					peerSock = sock;
					try { server.close(); } catch {}
					sys.rm(sockPath, 0);
					if (ipcClosed) {
						sock.destroy?.();
						return;
					}
					for (const item of pendingOut.splice(0, pendingOut.length)) {
						const cb = item.cb;
						const wrapped = cb
							? (err?: Error | null) => {
								if (inFlightCbs.delete(cb)) cb(err ?? null);
							}
							: undefined;
						if (cb) inFlightCbs.add(cb);
						sock.write(item.line, wrapped);
					}
					if (ipcClosing) {
						sock.end?.(() => cleanupIpc());
						return;
					}
					sock.on("data", (chunk: ShimBuffer | string) => {
						inBuf += typeof chunk === "string" ? chunk : inDecoder.decode(chunk, { stream: true });
						drainParentLines();
					});
					sock.on("end", () => {
						inBuf += inDecoder.decode();
						drainParentLines();
						cleanupIpc();
					});
					sock.on("close", cleanupIpc);
					sock.on("error", cleanupIpc);
				});
				server.on("error", () => {});
				server.listen(sockPath);
				// Unref server so child exit cleanly tears down even if child never connected
				server.unref?.();

				this.connected = true;
				this.channel = {
					ref: () => { if (!ipcClosed && !ipcClosing) peerSock?.ref?.(); },
					unref: () => { peerSock?.unref?.(); },
				};
				this.send = (msg: unknown, _sendHandle?: unknown, _options?: unknown, cb?: (err: Error | null) => void) => {
					const callback = typeof _sendHandle === "function" ? (_sendHandle as (err: Error | null) => void)
						: typeof _options === "function" ? (_options as (err: Error | null) => void)
							: cb;
					if (ipcClosed || ipcClosing || !this.connected) {
						const err = new Error("Channel closed");
						if (callback) queueMicrotask(() => callback(err));
						return false;
					}
					const line = encodeIpcLine(msg);
					if (peerSock) {
						const wrapped = callback
							? (err?: Error | null) => {
								if (inFlightCbs.delete(callback)) callback(err ?? null);
							}
							: undefined;
						if (callback) inFlightCbs.add(callback);
						peerSock.write(line, wrapped);
					} else {
						pendingOut.push({ line, cb: callback });
					}
					return true;
				};
				this.disconnect = () => {
					if (ipcClosed || ipcClosing) return;
					ipcClosing = true;
					this.connected = false;
					if (peerSock) {
						peerSock.end?.(() => cleanupIpc());
					} else {
						cleanupIpc();
					}
				};
				envMap.KWJS_IPC_SOCK = sockPath;
			}

			const env = envToList(envMap, sys);
			makeInheritedStdioBlocking(sys, stdio);

			const sp = sys.procSpawn({
				exe,
				argv,
				cwd: opts.cwd ? String(opts.cwd) : "",
				env,
				stdio,
				searchPath: true,
				inheritEnv: false,
				nonblockPipes: true,
			});
			if (sp.err || !sp.res) {
				this.#ipcCleanup?.();
				queueMicrotask(() => this.emit("error", makeErrnoError(sp.err || 2, "spawn", exe)));
				return;
			}
			const { pid, stdinFd, stdoutFd, stderrFd } = sp.res;
			this.pid = pid;
			this.ref();

			if (stdinFd >= 0) {
				let closed = false;
				this.stdin = new Writable({
					write(chunk, enc, cb) {
						if (closed) { cb(new Error("EPIPE")); return; }
						const buf = typeof chunk === "string" ? ShimBuffer.from(chunk, enc) : (chunk as Uint8Array);
						let off = 0;
						while (off < buf.length) {
							const r = sys.write(stdinFd, buf.subarray(off));
							if (r.err === 11) { sys.sleepSync(1); continue; }
							if (r.err) { cb(makeErrnoError(r.err, "write")); return; }
							off += r.n;
						}
						cb(null);
					},
					final(cb) {
						if (!closed) { closed = true; sys.close(stdinFd); }
						cb(null);
					},
				});
			}

			const attachReadablePipe = (fd: number): Readable => {
				this.#openPipes++;
				let closed = false;
				const stream = new Readable();
				const closePipe = () => {
					if (closed) return;
					closed = true;
					loop.unwatchFd(fd);
					sys.close(fd);
					try {
						stream.push(null);
					} finally {
						this.#openPipes--;
						this.#maybeEmitClose();
					}
				};
				const drain = () => {
					while (!closed) {
						const r = sys.read(fd, 65536);
						if (r.err === 11) { // EAGAIN
							loop.rearmFd(fd, EPOLLIN | EPOLLRDHUP | EPOLLONESHOT);
							return;
						}
						if (r.err || r.data.length === 0) {
							closePipe();
							return;
						}
						stream.push(ShimBuffer.from(r.data));
					}
				};
				loop.watchFd(fd, EPOLLIN | EPOLLRDHUP | EPOLLONESHOT, (revents) => {
					drain();
					if (!closed && (revents & (EPOLLHUP | EPOLLERR | EPOLLRDHUP))) {
						drain();
						if (!closed) closePipe();
					}
				});
				return stream;
			};

			if (stdoutFd >= 0) this.stdout = attachReadablePipe(stdoutFd);
			if (stderrFd >= 0) this.stderr = attachReadablePipe(stderrFd);
			this.stdio = [this.stdin, this.stdout, this.stderr];

			loop.watchChild(pid, (status) => {
				this.#exited = true;
				const parsed = parseWaitStatus(status);
				this.exitCode = parsed.exitCode;
				this.signalCode = parsed.signalCode;
				try {
					this.emit("exit", this.exitCode, this.signalCode);
				} finally {
					this.#maybeEmitClose();
				}
			});

			queueMicrotask(() => {
				this.emit("spawn");
				loop.reapChildren();
			});
		}

		#maybeEmitClose(): void {
			if (this.#exited && this.#openPipes === 0) {
				this.unref();
				try {
					this.#ipcCleanup?.();
				} finally {
					this.emit("close", this.exitCode, this.signalCode);
				}
			}
		}
	}

	function spawn(command: string, argsOrOpts?: string[] | Record<string, any>, maybeOpts?: Record<string, any>): ChildProcess {
		const args = Array.isArray(argsOrOpts) ? argsOrOpts : [];
		const opts = Array.isArray(argsOrOpts) ? (maybeOpts ?? {}) : (argsOrOpts ?? {});
		const cp = new ChildProcess();
		cp._start(command, args, opts);
		return cp;
	}

	function execFile(
		file: string,
		argsOrOptsOrCb?: string[] | Record<string, any> | ((err: Error | null, stdout: string | ShimBuffer, stderr: string | ShimBuffer) => void),
		optsOrCb?: Record<string, any> | ((err: Error | null, stdout: string | ShimBuffer, stderr: string | ShimBuffer) => void),
		maybeCb?: (err: Error | null, stdout: string | ShimBuffer, stderr: string | ShimBuffer) => void,
	): ChildProcess {
		let args: string[] = [];
		let opts: Record<string, any> = {};
		let cb: ((err: Error | null, stdout: string | ShimBuffer, stderr: string | ShimBuffer) => void) | undefined;
		if (Array.isArray(argsOrOptsOrCb)) {
			args = argsOrOptsOrCb;
			if (typeof optsOrCb === "function") cb = optsOrCb as typeof cb;
			else { opts = optsOrCb ?? {}; cb = maybeCb; }
		} else if (typeof argsOrOptsOrCb === "function") {
			cb = argsOrOptsOrCb as typeof cb;
		} else {
			opts = argsOrOptsOrCb ?? {};
			cb = typeof optsOrCb === "function" ? (optsOrCb as typeof cb) : maybeCb;
		}

		const cp = spawn(file, args, opts);
		const outChunks: ShimBuffer[] = [];
		const errChunks: ShimBuffer[] = [];
		cp.stdout?.on("data", (c: ShimBuffer) => outChunks.push(ShimBuffer.isBuffer(c) ? c : ShimBuffer.from(c)));
		cp.stderr?.on("data", (c: ShimBuffer) => errChunks.push(ShimBuffer.isBuffer(c) ? c : ShimBuffer.from(c)));
		let settled = false;
		const finish = (err: Error | null) => {
			if (settled) return;
			settled = true;
			const enc = opts.encoding === undefined ? "utf8" : opts.encoding;
			const outBuf = ShimBuffer.concat(outChunks);
			const errBuf = ShimBuffer.concat(errChunks);
			const stdout = enc && enc !== "buffer" ? outBuf.toString(enc as BufferEncoding) : outBuf;
			const stderr = enc && enc !== "buffer" ? errBuf.toString(enc as BufferEncoding) : errBuf;
			cb?.(err, stdout, stderr);
		};
		cp.on("error", (e: Error) => finish(e));
		cp.on("close", (code: number | null, signal: string | null) => {
			if (code === 0 && !signal) {
				finish(null);
			} else {
				const err = new Error(`Command failed: ${file} ${args.join(" ")}`) as Error & { code?: number | null; signal?: string | null };
				err.code = code;
				err.signal = signal;
				finish(err);
			}
		});
		return cp;
	}

	function exec(command: string, optsOrCb?: Record<string, any> | ((err: Error | null, stdout: string | ShimBuffer, stderr: string | ShimBuffer) => void), maybeCb?: (err: Error | null, stdout: string | ShimBuffer, stderr: string | ShimBuffer) => void): ChildProcess {
		const opts = typeof optsOrCb === "function" ? { shell: "/bin/sh" } : { shell: "/bin/sh", ...(optsOrCb ?? {}) };
		const cb = (typeof optsOrCb === "function" ? optsOrCb : maybeCb) as ((err: Error | null, stdout: string | ShimBuffer, stderr: string | ShimBuffer) => void) | undefined;
		return execFile(command, [], opts, cb);
	}

	function spawnSync(command: string, argsOrOpts?: string[] | Record<string, any>, maybeOpts?: Record<string, any>) {
		const args = Array.isArray(argsOrOpts) ? argsOrOpts : [];
		const opts = Array.isArray(argsOrOpts) ? (maybeOpts ?? {}) : (argsOrOpts ?? {});
		let exe = command;
		let argv = [command, ...args];
		if (opts.shell) {
			const sh = typeof opts.shell === "string" ? opts.shell : "/bin/sh";
			const cmdStr = args.length ? `${command} ${args.join(" ")}` : command;
			exe = sh;
			argv = [sh, "-c", cmdStr];
		}
		const parsedStdio = parseStdioOption(opts.stdio);
		if (parsedStdio.error) {
			const error = makeErrnoError(parsedStdio.error, "spawnSync", exe);
			return { pid: 0, output: [null, null, null], stdout: null, stderr: null, status: null, signal: null, error };
		}
		const stdio = parsedStdio.fds;
		const env = opts.env ? envToList(opts.env, sys) : envToList(proc.env, sys);
		makeInheritedStdioBlocking(sys, stdio);
		const sp = sys.procSpawn({
			exe,
			argv,
			cwd: opts.cwd ? String(opts.cwd) : "",
			env,
			stdio,
			searchPath: true,
			inheritEnv: false,
			nonblockPipes: true,
		});
		if (sp.err || !sp.res) {
			const error = makeErrnoError(sp.err || 2, "spawnSync", exe);
			return { pid: 0, output: [null, null, null], stdout: null, stderr: null, status: null, signal: null, error };
		}
		const { pid, stdinFd, stdoutFd, stderrFd } = sp.res;
		if (stdinFd >= 0) {
			if (opts.input !== undefined) {
				const buf = typeof opts.input === "string" ? ShimBuffer.from(opts.input) : (opts.input as Uint8Array);
				let off = 0;
				while (off < buf.length) {
					const w = sys.write(stdinFd, buf.subarray(off));
					if (w.err === 11) { sys.sleepSync(1); continue; }
					if (w.err) break;
					off += w.n;
				}
			}
			sys.close(stdinFd);
		}

		const outChunks: Uint8Array[] = [];
		const errChunks: Uint8Array[] = [];
		let outOpen = stdoutFd >= 0;
		let errOpen = stderrFd >= 0;
		const deadline = opts.timeout ? performance.now() + Number(opts.timeout) : Infinity;

		while (outOpen || errOpen) {
			const pfds: Array<{ fd: number; events: number }> = [];
			if (outOpen) pfds.push({ fd: stdoutFd, events: EPOLLIN });
			if (errOpen) pfds.push({ fd: stderrFd, events: EPOLLIN });
			const rem = deadline === Infinity ? 100 : Math.max(0, Math.min(100, Math.ceil(deadline - performance.now())));
			if (deadline !== Infinity && performance.now() >= deadline) {
				sys.procKill(pid, 9);
				break;
			}
			sys.poll(pfds, rem);
			if (outOpen) {
				for (;;) {
					const r = sys.read(stdoutFd, 65536);
					if (r.err === 11) break;
					if (r.err || r.data.length === 0) { sys.close(stdoutFd); outOpen = false; break; }
					outChunks.push(r.data);
				}
			}
			if (errOpen) {
				for (;;) {
					const r = sys.read(stderrFd, 65536);
					if (r.err === 11) break;
					if (r.err || r.data.length === 0) { sys.close(stderrFd); errOpen = false; break; }
					errChunks.push(r.data);
				}
			}
		}
		if (outOpen) sys.close(stdoutFd);
		if (errOpen) sys.close(stderrFd);

		const w = sys.procWaitpid(pid, false);
		const { exitCode, signalCode } = w.err ? { exitCode: null, signalCode: null } : parseWaitStatus(w.status);
		const outBuf = ShimBuffer.concat(outChunks);
		const errBuf = ShimBuffer.concat(errChunks);
		const enc = opts.encoding;
		const stdout = enc && enc !== "buffer" ? outBuf.toString(enc as BufferEncoding) : outBuf;
		const stderr = enc && enc !== "buffer" ? errBuf.toString(enc as BufferEncoding) : errBuf;
		return {
			pid,
			output: [null, stdout, stderr],
			stdout,
			stderr,
			status: exitCode,
			signal: signalCode,
			error: undefined,
		};
	}

	function execFileSync(file: string, argsOrOpts?: string[] | Record<string, any>, maybeOpts?: Record<string, any>): string | ShimBuffer {
		const res = spawnSync(file, argsOrOpts, maybeOpts);
		if (res.error) throw res.error;
		if (res.status !== 0) {
			const err = new Error(`Command failed: ${file}`) as Error & { status: number | null; stdout: unknown; stderr: unknown };
			err.status = res.status;
			err.stdout = res.stdout;
			err.stderr = res.stderr;
			throw err;
		}
		return res.stdout ?? ShimBuffer.alloc(0);
	}

	function execSync(command: string, opts?: Record<string, any>): string | ShimBuffer {
		return execFileSync(command, [], { shell: "/bin/sh", ...(opts ?? {}) });
	}

	function fork(modulePath: string, argsOrOpts?: string[] | Record<string, any>, maybeOpts?: Record<string, any>): ChildProcess {
		const args = Array.isArray(argsOrOpts) ? argsOrOpts : [];
		const opts = Array.isArray(argsOrOpts) ? (maybeOpts ?? {}) : (argsOrOpts ?? {});
		const execPath = typeof opts.execPath === "string" ? opts.execPath : proc.execPath;
		const execArgv = Array.isArray(opts.execArgv) ? (opts.execArgv as string[]) : [];
		return spawn(execPath, [...execArgv, modulePath, ...args], {
			stdio: opts.silent ? "pipe" : "inherit",
			...opts,
			_ipc: true,
		});
	}

	const mod = {
		ChildProcess,
		spawn,
		execFile,
		exec,
		spawnSync,
		execFileSync,
		execSync,
		fork,
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}
