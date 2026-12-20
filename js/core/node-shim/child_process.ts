// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js `node:child_process` backed by real guest Linux
// posix_spawnp / pipe2 / waitpid / SIGCHLD / kill.

import {
	EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLRDHUP, NUM_TO_SIG, SIG_NUM,
} from "../js-protocol.ts";
import { ShimBuffer, type BufferEncoding } from "./buffer.ts";
import { makeErrnoError } from "./errors.ts";
import { EventEmitter } from "./events.ts";
import type { NodeProcess } from "./process.ts";
import { Readable, Writable } from "./stream.ts";
import type { EventLoop, SyscallClient } from "./syscall.ts";

const SIGCHLD = 17;

function parseWaitStatus(status: number): { exitCode: number | null; signalCode: string | null } {
	if ((status & 0x7f) === 0) {
		return { exitCode: (status >> 8) & 0xff, signalCode: null };
	}
	const sig = status & 0x7f;
	return { exitCode: null, signalCode: NUM_TO_SIG[sig] ?? `SIG${sig}` };
}

function parseStdioOption(stdio: unknown): [number, number, number] {
	const mapOne = (v: unknown): number => {
		if (v === "inherit") return -1;
		if (v === "ignore") return -3;
		if (typeof v === "number") return v;
		return -2; // "pipe"
	};
	if (typeof stdio === "string") {
		const m = mapOne(stdio);
		return [m, m, m];
	}
	if (Array.isArray(stdio)) {
		return [mapOne(stdio[0]), mapOne(stdio[1]), mapOne(stdio[2])];
	}
	return [-2, -2, -2];
}

function envToList(env: Record<string, string | undefined>): string[] {
	const out: string[] = [];
	for (const [k, v] of Object.entries(env)) {
		if (v !== undefined) out.push(`${k}=${v}`);
	}
	return out;
}

export function createChildProcessModule(sys: SyscallClient, loop: EventLoop, proc: NodeProcess): Record<string, any> {
	const liveChildren = new Map<number, (status: number) => void>();
	let sigchldRegistered = false;

	function reapChildren(): void {
		for (;;) {
			const r = sys.procWaitpid(-1, true);
			if (r.err || r.pid <= 0) break;
			const cb = liveChildren.get(r.pid);
			if (cb) {
				liveChildren.delete(r.pid);
				cb(r.status);
			}
		}
	}

	function ensureSigchld(): void {
		if (sigchldRegistered) return;
		sigchldRegistered = true;
		loop.addSignal(SIGCHLD, reapChildren);
	}

	class ChildProcess extends EventEmitter {
		pid: number | undefined;
		stdin: Writable | null = null;
		stdout: Readable | null = null;
		stderr: Readable | null = null;
		stdio: [Writable | null, Readable | null, Readable | null] = [null, null, null];
		exitCode: number | null = null;
		signalCode: string | null = null;
		killed = false;
		#refd = false;
		#exited = false;
		#openPipes = 0;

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
			ensureSigchld();
			let exe = command;
			let argv = [command, ...args];
			if (opts.shell) {
				const sh = typeof opts.shell === "string" ? opts.shell : "/bin/sh";
				const cmdStr = args.length ? `${command} ${args.join(" ")}` : command;
				exe = sh;
				argv = [sh, "-c", cmdStr];
			}
			const stdio = parseStdioOption(opts.stdio);
			const env = opts.env ? envToList(opts.env) : envToList(proc.env);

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
					stream.push(null);
					this.#openPipes--;
					this.#maybeEmitClose();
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

			liveChildren.set(pid, (status) => {
				this.#exited = true;
				const parsed = parseWaitStatus(status);
				this.exitCode = parsed.exitCode;
				this.signalCode = parsed.signalCode;
				this.emit("exit", this.exitCode, this.signalCode);
				this.#maybeEmitClose();
			});

			queueMicrotask(() => {
				this.emit("spawn");
				reapChildren();
			});
		}

		#maybeEmitClose(): void {
			if (this.#exited && this.#openPipes === 0) {
				this.unref();
				this.emit("close", this.exitCode, this.signalCode);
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
		const stdio = parseStdioOption(opts.stdio);
		const env = opts.env ? envToList(opts.env) : envToList(proc.env);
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
		return spawn(proc.execPath, [modulePath, ...args], { stdio: opts.silent ? "pipe" : "inherit", ...opts });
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
