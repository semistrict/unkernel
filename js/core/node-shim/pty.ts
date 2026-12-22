// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// First-class `node-pty` shim backed by real guest Linux PTYs (`openpty` +
// `fork` + `setsid` + `TIOCSCTTY` + `TIOCSWINSZ` + epoll + SIGCHLD).
// Lets Node apps (e.g. T3 Code apps/server) spawn real interactive shells,
// bash, git, codex, claude, opencode in real Linux controlling terminals.

import {
	EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLRDHUP, SIG_NUM,
} from "../js-protocol.ts";
import { ShimBuffer } from "./buffer.ts";
import { checkErr, makeErrnoError } from "./errors.ts";
import { EventEmitter } from "./events.ts";
import type { NodeProcess } from "./process.ts";
import type { EventLoop, SyscallClient } from "./syscall.ts";

export interface IDisposable {
	dispose(): void;
}

export interface PtySpawnOptions {
	name?: string;
	cols?: number;
	rows?: number;
	cwd?: string;
	env?: Record<string, string | undefined>;
	encoding?: string | null;
}

export function createNodePtyModule(sys: SyscallClient, loop: EventLoop, proc: NodeProcess): Record<string, any> {
	class GuestPty extends EventEmitter {
		readonly pid: number;
		readonly ptsName: string;
		cols: number;
		rows: number;
		process: string;
		#masterFd: number;
		#exited = false;
		#closed = false;
		#refd = false;
		#encoding: string | null;
		#decoder: TextDecoder | null;

		constructor(
			file: string,
			args: string[],
			opts: PtySpawnOptions = {},
		) {
			super();
			this.cols = opts.cols ?? 80;
			this.rows = opts.rows ?? 24;
			this.process = file;
			this.#encoding = opts.encoding === undefined ? "utf8" : opts.encoding;
			this.#decoder = this.#encoding === null ? null : new TextDecoder("utf-8", { fatal: false });

			const opened = sys.openpty(this.rows, this.cols);
			checkErr(opened.err, "openpty");
			this.#masterFd = opened.masterFd;
			this.ptsName = opened.slavePath;
			const slaveFd = opened.slaveFd;

			const mergedEnv: Record<string, string | undefined> = opts.env
				? { ...opts.env }
				: { ...proc.env };
			if (!mergedEnv.TERM) mergedEnv.TERM = opts.name ?? "xterm-256color";
			const envList = Object.entries(mergedEnv)
				.filter(([, v]) => v !== undefined)
				.map(([k, v]) => `${k}=${v}`);

			const sp = sys.procSpawn({
				exe: file,
				argv: [file, ...args],
				cwd: opts.cwd ?? "",
				env: envList,
				stdio: [slaveFd, slaveFd, slaveFd],
				searchPath: true,
				inheritEnv: false,
				ptySession: true,
			});
			sys.close(slaveFd);
			if (sp.err || !sp.res) {
				sys.close(this.#masterFd);
				this.#masterFd = -1;
				throw makeErrnoError(sp.err || 2, "pty.spawn", file);
			}
			this.pid = sp.res.pid;
			this.#refd = true;
			loop.ref(this);

			const flushDecoder = () => {
				if (!this.#decoder) return;
				const tail = this.#decoder.decode();
				this.#decoder = null;
				if (tail.length > 0) this.emit("data", tail);
			};

			const closeMaster = () => {
				if (this.#closed) return;
				this.#closed = true;
				flushDecoder();
				if (this.#masterFd >= 0) {
					loop.unwatchFd(this.#masterFd);
					sys.close(this.#masterFd);
					this.#masterFd = -1;
				}
				if (this.#refd) {
					this.#refd = false;
					loop.unref(this);
				}
				if (!this.#exited) {
					// Child may have exited before SIGCHLD delivery reached JS.
					loop.reapChildren();
				}
			};

			const drain = () => {
				while (!this.#closed && this.#masterFd >= 0) {
					const r = sys.read(this.#masterFd, 65536);
					if (r.err === 11) { // EAGAIN
						loop.rearmFd(this.#masterFd, EPOLLIN | EPOLLRDHUP | EPOLLONESHOT);
						return;
					}
					if (r.err || r.data.length === 0) {
						closeMaster();
						return;
					}
					const payload = this.#decoder
						? this.#decoder.decode(r.data, { stream: true })
						: ShimBuffer.from(r.data);
					if (payload.length > 0) {
						this.emit("data", payload);
					}
				}
			};

			loop.watchChild(this.pid, (status) => {
				this.#exited = true;
				drain();
				closeMaster();
				const exitCode = (status & 0x7f) !== 0 ? 0 : (status >> 8) & 0xff; // node-pty's: 0 if a signal ended it
				const signal = (status & 0x7f) !== 0 ? (status & 0x7f) : 0;
				this.emit("exit", { exitCode, signal });
			});

			// Defer initial watch + reap by one microtask so callers can attach
			// term.onData() and term.onExit() synchronously after pty.spawn().
			queueMicrotask(() => {
				if (!this.#closed && this.#masterFd >= 0) {
					loop.watchFd(this.#masterFd, EPOLLIN | EPOLLRDHUP | EPOLLONESHOT, (revents) => {
						drain();
						if (!this.#closed && (revents & (EPOLLHUP | EPOLLERR | EPOLLRDHUP))) {
							drain();
							if (!this.#closed) closeMaster();
						}
					});
					drain();
				}
				loop.reapChildren();
			});
		}

		get fd(): number {
			return this.#masterFd;
		}

		onData(listener: (data: string) => void): IDisposable {
			this.on("data", listener);
			return { dispose: () => { this.off("data", listener); } };
		}

		onExit(listener: (e: { exitCode: number; signal?: number }) => void): IDisposable {
			this.on("exit", listener);
			return { dispose: () => { this.off("exit", listener); } };
		}

		write(data: string | Uint8Array): void {
			if (this.#closed || this.#masterFd < 0) return;
			const bytes = typeof data === "string" ? ShimBuffer.from(data, "utf8") : data;
			let off = 0;
			while (off < bytes.length) {
				const r = sys.write(this.#masterFd, bytes.subarray(off));
				if (r.err === 11) { sys.sleepSync(1); continue; }
				if (r.err) break;
				off += r.n;
			}
		}

		resize(cols: number, rows: number): void {
			this.cols = cols;
			this.rows = rows;
			if (this.#masterFd >= 0 && !this.#closed) {
				sys.ttySetWinsize(this.#masterFd, rows, cols);
			}
		}

		clear(): void {
			// No-op on Unix PTY (node-pty compatibility).
		}

		pause(): void {
			if (this.#masterFd >= 0 && !this.#closed) {
				loop.unwatchFd(this.#masterFd);
			}
		}

		resume(): void {
			if (this.#masterFd >= 0 && !this.#closed) {
				loop.rearmFd(this.#masterFd, EPOLLIN | EPOLLRDHUP | EPOLLONESHOT);
			}
		}

		kill(signal?: string | number): void {
			if (this.#exited) return;
			const sigNum = typeof signal === "number"
				? signal
				: signal
					? (SIG_NUM[signal] ?? SIG_NUM[`SIG${signal}`] ?? 1)
					: 1; // SIGHUP default like node-pty
			sys.procKill(-this.pid, sigNum); // kill process group
			sys.procKill(this.pid, sigNum);
		}
	}

	function spawn(file: string, args: string[] | string = [], opts: PtySpawnOptions = {}): GuestPty {
		const argv = typeof args === "string" ? [args] : args;
		return new GuestPty(file, argv, opts);
	}

	const mod = {
		spawn,
		fork: spawn,
		createTerminal: spawn,
		default: undefined as unknown,
	};
	mod.default = mod;
	return mod;
}
