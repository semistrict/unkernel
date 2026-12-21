// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Worker-side entrypoint for guest host-JS / Node.js processes (kwjs).
// Instantiates the synchronous SharedArrayBuffer syscall bridge, async epoll /
// signal EventLoop, WebContainers-style Node.js standard library shim (fs, net,
// http + WebSocket upgrade, child_process, node-pty, node:sqlite, crypto, zlib,
// path, stream, process, CJS + ESM loader), parses Node CLI flags, executes the
// guest script, and drives the event loop cleanly to exit.
//
// Universal: zero node: imports, zero DOM globals.

import type { JsProgramPort, JsStartInfo, JsToWorker } from "./js-protocol.ts";
import { ShimBuffer, createBufferModule } from "./node-shim/buffer.ts";
import {
	createAssertModule, createAsyncHooksModule, createConsole, createCryptoModule,
	createDiagnosticsChannelModule, createDnsModule, createFffNodeModule, createMiscNodeModules, createOsModule,
	createPerfHooksModule, createQuerystringModule, createReadlineModules, createSeaModule,
	createStreamExtraModules, createStringDecoderModule, createTimers, createTtyModule,
	createUndiciModule, createUrlModule, createUtilModule, createWorkerThreadsModule, createZlibModule,
} from "./node-shim/builtins.ts";
import { createChildProcessModule } from "./node-shim/child_process.ts";
import { createEventsModule } from "./node-shim/events.ts";
import { createFsModules } from "./node-shim/fs.ts";
import { createHttpModule } from "./node-shim/http.ts";
import { createModuleLoader } from "./node-shim/loader.ts";
import { createNetModule } from "./node-shim/net.ts";
import { createPathModule } from "./node-shim/path.ts";
import { ProcessExitSignal, createProcess } from "./node-shim/process.ts";
import { createNodePtyModule } from "./node-shim/pty.ts";
import { createSqliteModule, registerSqliteWasmBackend } from "./node-shim/sqlite.ts";
import { createSqliteWasmBackend } from "./node-shim/sqlite-wasm.ts";
import { createTlsModule, registerTlsWasmModule } from "./node-shim/tls.ts";
import { createStreamModule } from "./node-shim/stream.ts";
import { EventLoop, SyscallClient } from "./node-shim/syscall.ts";
import { createWasiModule } from "./node-shim/wasi.ts";

interface ParsedCli {
	version: boolean;
	evalCode: string | null;
	printCode: string | null;
	inputType: "module" | "commonjs" | null;
	preloads: string[];
	script: string | null;
	scriptArgs: string[];
	execArgv: string[];
}

function parseNodeCli(argv: string[]): ParsedCli {
	const out: ParsedCli = {
		version: false,
		evalCode: null,
		printCode: null,
		inputType: null,
		preloads: [],
		script: null,
		scriptArgs: [],
		execArgv: [],
	};
	// argv[0] is binary name ("node" / "kwjs")
	let i = 1;
	while (i < argv.length) {
		const a = argv[i]!;
		if (a === "--") {
			i++;
			if (i < argv.length) {
				out.script = argv[i++]!;
				out.scriptArgs = argv.slice(i);
			}
			break;
		}
		if (!a.startsWith("-") || a === "-") {
			out.script = a === "-" ? null : a;
			out.scriptArgs = argv.slice(i + 1);
			break;
		}
		if (a === "-v" || a === "--version") {
			out.version = true;
			out.execArgv.push(a);
			i++;
		} else if (a === "-e" || a === "--eval") {
			out.execArgv.push(a);
			out.evalCode = argv[++i] ?? "";
			out.scriptArgs = argv.slice(i + 1);
			break;
		} else if (a === "-p" || a === "--print") {
			out.execArgv.push(a);
			out.printCode = argv[++i] ?? "";
			out.scriptArgs = argv.slice(i + 1);
			break;
		} else if (a === "-r" || a === "--require") {
			out.execArgv.push(a);
			const mod = argv[++i];
			if (mod) out.preloads.push(mod);
			i++;
		} else if (a.startsWith("--input-type=")) {
			const v = a.slice("--input-type=".length);
			out.inputType = v === "module" ? "module" : "commonjs";
			out.execArgv.push(a);
			i++;
		} else if (a === "--input-type") {
			const v = argv[++i];
			out.inputType = v === "module" ? "module" : "commonjs";
			out.execArgv.push(a, v ?? "");
			i++;
		} else {
			// Pass through unknown Node flags (e.g. --experimental-*, --no-warnings)
			out.execArgv.push(a);
			i++;
		}
	}
	return out;
}

/** Main Worker loop for one guest host-JS process. */
export function serveJsProgram(port: JsProgramPort): void {
	let activeLoop: EventLoop | undefined;

	port.onMessage((msg: JsToWorker) => {
		if (msg.t === "events") {
			activeLoop?.dispatch(msg.events);
			return;
		}
		if (msg.t === "start") {
			if (msg.sqliteModule) {
				registerSqliteWasmBackend(createSqliteWasmBackend(msg.sqliteModule));
			}
			if (msg.tlsModule) {
				registerTlsWasmModule(msg.tlsModule);
			}
			activeLoop = runSession(port, msg.start, msg.channel);
		}
	});
}

function runSession(port: JsProgramPort, start: JsStartInfo, channel: SharedArrayBuffer): EventLoop {
	const sys = new SyscallClient(channel);
	let exited = false;

	const finish = (code: number, msg?: string) => {
		if (exited) return;
		exited = true;
		loop.markExited();
		try {
			proc.emit("exit", code);
		} catch {
			// ignore errors in exit handlers
		}
		try {
			sqliteMod._flushAll();
		} catch {
			// ignore flush errors on exit
		}
		port.post({ t: "exit", code: code & 0xff, msg });
	};

	const loop = new EventLoop(sys, () => {
		if (exited) return;
		try {
			proc.emit("beforeExit", proc.exitCode ?? 0);
		} catch (e) {
			if (e instanceof ProcessExitSignal) return;
			handleUncaught(e);
			return;
		}
		if (!exited && loop.refCount === 0) {
			finish(proc.exitCode ?? 0);
		}
	});

	const proc = createProcess(sys, loop, start, (code) => finish(code));
	const pathMod = createPathModule(() => proc.cwd());
	const bufferMod = createBufferModule();
	const eventsMod = createEventsModule();
	const streamMod = createStreamModule();
	const { fs, fsPromises } = createFsModules(sys, loop);
	const netMod = createNetModule(sys, loop);
	const tlsMod = createTlsModule(netMod);
	const httpMod = createHttpModule(netMod, tlsMod, () => sys.access("/run/rekernel/direct_tls", 0) === 0);
	const childProcessMod = createChildProcessModule(sys, loop, proc);
	const ptyMod = createNodePtyModule(sys, loop, proc);
	const sqliteMod = createSqliteModule(sys);
	const osMod = createOsModule(sys, proc);
	const utilMod = createUtilModule();
	const urlMod = createUrlModule();
	const cryptoMod = createCryptoModule(sys);
	const zlibMod = createZlibModule(sys);
	const ttyMod = createTtyModule(sys);
	const { timers, timersPromises } = createTimers(loop);
	const { dns, dnsPromises } = createDnsModule(sys, loop);
	const querystringMod = createQuerystringModule();
	const assertMod = createAssertModule();
	const stringDecoderMod = createStringDecoderModule();
	const workerThreadsMod = createWorkerThreadsModule(loop, {
		async runWorker(script, opts, childWorkerThreads) {
			const childBuiltins: Record<string, unknown> = { ...builtins, worker_threads: childWorkerThreads };
			const childLoader = createModuleLoader({
				sys,
				pathMod,
				builtins: childBuiltins,
				getCwd: () => proc.cwd(),
				globalEnv,
			});
			if (opts.eval) {
				await childLoader.runInlineCode(typeof script === "string" ? script : String(script));
			} else {
				const p = script instanceof URL
					? decodeURIComponent(script.pathname)
					: script.startsWith("file://")
						? decodeURIComponent(new URL(script).pathname)
						: script;
				await childLoader.runEntryFile(p);
			}
		},
	});
	const perfHooksMod = createPerfHooksModule();
	const diagnosticsChannelMod = createDiagnosticsChannelModule();
	const asyncHooksMod = createAsyncHooksModule();
	const seaMod = createSeaModule();
	const { readline: readlineMod, readlinePromises: readlinePromisesMod } = createReadlineModules();
	const { streamConsumers: streamConsumersMod, streamWeb: streamWebMod } = createStreamExtraModules();
	const { v8: v8Mod, vm: vmMod, dgram: dgramMod, http2: http2Mod, constants: constantsMod } = createMiscNodeModules(netMod);
	const undiciMod = createUndiciModule(httpMod, loop, tlsMod);
	const fffNodeMod = createFffNodeModule(fs, pathMod);
	const wasiMod = createWasiModule(sys, proc);
	const consoleObj = createConsole(proc, utilMod);

	const inspectorMod: Record<string, unknown> = {
		open: () => {},
		close: () => {},
		url: () => undefined,
		waitForDebugger: () => {},
		console: consoleObj,
		Session: class InspectorSession {
			connect() {}
			disconnect() {}
			post(_m: string, _p?: unknown, cb?: (err: Error | null) => void) { cb?.(null); }
			on() { return this; }
			off() { return this; }
		},
	};
	inspectorMod.default = inspectorMod;

	const builtins: Record<string, unknown> = {
		"@ff-labs/fff-node": fffNodeMod,
		assert: assertMod,
		"assert/strict": assertMod,
		async_hooks: asyncHooksMod,
		buffer: bufferMod,
		child_process: childProcessMod,
		console: consoleObj,
		constants: constantsMod,
		crypto: cryptoMod,
		dgram: dgramMod,
		diagnostics_channel: diagnosticsChannelMod,
		dns,
		"dns/promises": dnsPromises,
		events: eventsMod,
		ffi: { dlopen: () => { throw new Error("node:ffi is not supported in kwjs"); }, default: {} },
		fs,
		"fs/promises": fsPromises,
		http: httpMod,
		http2: http2Mod,
		https: httpMod.https,
		inspector: inspectorMod,
		"inspector/promises": inspectorMod,
		net: netMod,
		"node-pty": ptyMod,
		"@lydell/node-pty": ptyMod,
		os: osMod,
		path: pathMod,
		"path/posix": pathMod.posix,
		"path/win32": pathMod.win32 ?? pathMod.posix,
		perf_hooks: perfHooksMod,
		process: proc,
		querystring: querystringMod,
		readline: readlineMod,
		"readline/promises": readlinePromisesMod,
		sea: seaMod,
		sqlite: sqliteMod,
		stream: streamMod,
		"stream/consumers": streamConsumersMod,
		"stream/promises": streamMod.promises,
		"stream/web": streamWebMod,
		string_decoder: stringDecoderMod,
		test: { test: () => {}, describe: () => {}, it: () => {}, mock: {}, default: {} },
		"test/reporters": { spec: () => {}, tap: () => {}, dot: () => {}, default: {} },
		timers,
		"timers/promises": timersPromises,
		tls: tlsMod,
		tty: ttyMod,
		undici: undiciMod,
		url: urlMod,
		util: utilMod,
		"util/types": utilMod.types,
		v8: v8Mod,
		vm: vmMod,
		wasi: wasiMod,
		worker_threads: workerThreadsMod,
		zlib: zlibMod,
	};

	const globalEnv: Record<string, unknown> = {
		process: proc,
		Buffer: ShimBuffer,
		global: globalThis,
		console: consoleObj,
		setTimeout: timers.setTimeout,
		clearTimeout: timers.clearTimeout,
		setInterval: timers.setInterval,
		clearInterval: timers.clearInterval,
		setImmediate: timers.setImmediate,
		clearImmediate: timers.clearImmediate,
	};

	// Expose Node globals inside the isolated Worker realm
	const g = globalThis as Record<string, unknown>;
	g.process = proc;
	g.Buffer = ShimBuffer;
	g.global = globalThis;
	g.console = consoleObj;
	g.fetch = undiciMod.fetch;
	g.setTimeout = timers.setTimeout;
	g.clearTimeout = timers.clearTimeout;
	g.setInterval = timers.setInterval;
	g.clearInterval = timers.clearInterval;
	g.setImmediate = timers.setImmediate;
	g.clearImmediate = timers.clearImmediate;

	const loader = createModuleLoader({
		sys,
		pathMod,
		builtins,
		getCwd: () => proc.cwd(),
		globalEnv,
	});

	(proc as unknown as Record<string, unknown>).getBuiltinModule = (id: string) => {
		const bare = id.startsWith("node:") ? id.slice(5) : id;
		return bare in builtins ? builtins[bare] : undefined;
	};

	function handleUncaught(err: unknown): void {
		if (err instanceof ProcessExitSignal) return;
		if (proc.listenerCount("uncaughtException") > 0) {
			try {
				proc.emit("uncaughtException", err);
				return;
			} catch (e2) {
				err = e2;
			}
		}
		const text = err instanceof Error ? (err.stack || `${err.name}: ${err.message}`) : String(err);
		proc.stderr.write(`${text}\n`);
		finish(1);
	}

	if (typeof globalThis.addEventListener === "function") {
		globalThis.addEventListener("unhandledrejection", (ev: any) => {
			const reason = ev?.reason;
			if (reason instanceof ProcessExitSignal) {
				ev?.preventDefault?.();
				return;
			}
			if (proc.listenerCount("unhandledRejection") > 0) {
				ev?.preventDefault?.();
				proc.emit("unhandledRejection", reason, ev?.promise);
				return;
			}
			ev?.preventDefault?.();
			handleUncaught(reason);
		});
	}

	const cli = parseNodeCli(start.argv);
	proc.execArgv = cli.execArgv;

	void (async () => {
		try {
			if (cli.version) {
				proc.stdout.write(`${proc.version}\n`);
				finish(0);
				return;
			}
			for (const pre of cli.preloads) {
				loader.loadCjs(pre, proc.cwd(), null);
			}
			if (cli.evalCode !== null) {
				proc.argv = [start.execPath, ...cli.scriptArgs];
				await loader.runInlineCode(cli.evalCode, { isModule: cli.inputType === "module" });
			} else if (cli.printCode !== null) {
				proc.argv = [start.execPath, ...cli.scriptArgs];
				await loader.runInlineCode(cli.printCode, { isModule: cli.inputType === "module", print: true });
			} else if (cli.script !== null) {
				const abs = pathMod.resolve(proc.cwd(), cli.script);
				proc.argv = [start.execPath, abs, ...cli.scriptArgs];
				await loader.runEntryFile(abs);
			} else {
				// Read script from stdin when no file or -e is provided
				const chunks: Uint8Array[] = [];
				for (;;) {
					const r = sys.read(0, 65536);
					if (r.err || r.data.length === 0) break;
					chunks.push(r.data);
				}
				const src = ShimBuffer.concat(chunks).toString("utf8");
				if (src.trim().length > 0) {
					await loader.runInlineCode(src, { isModule: cli.inputType === "module" });
				}
			}
			loop.markEntryDone();
		} catch (e) {
			handleUncaught(e);
		}
	})();

	return loop;
}
