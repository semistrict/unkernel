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
import { createChildProcessModule, setupChildIpc } from "./node-shim/child_process.ts";
import { createEventsModule } from "./node-shim/events.ts";
import { createFsModules } from "./node-shim/fs.ts";
import { createHttpModule } from "./node-shim/http.ts";
import { createModuleLoader } from "./node-shim/loader.ts";
import { transformEsmSource } from "./node-shim/esm-transform.ts";
import { createNetModule } from "./node-shim/net.ts";
import { createPathModule } from "./node-shim/path.ts";
import { createProcess } from "./node-shim/process.ts";
import { createNodePtyModule } from "./node-shim/pty.ts";
import { createSqliteModule, registerSqliteWasmBackend } from "./node-shim/sqlite.ts";
import { createSqliteWasmBackend } from "./node-shim/sqlite-wasm.ts";
import { createTlsModule, registerTlsWasmModule } from "./node-shim/tls.ts";
import { createStreamModule } from "./node-shim/stream.ts";
import { EventLoop, SyscallClient } from "./node-shim/syscall.ts";
import { createTestModule } from "./node-shim/test-runner.ts";
import { createWasiModule } from "./node-shim/wasi.ts";

interface ParsedCli {
	version: boolean;
	testMode: boolean;
	testOnly: boolean;
	testNamePattern: RegExp | null;
	testTargets: string[];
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
		testMode: false,
		testOnly: false,
		testNamePattern: null,
		testTargets: [],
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
			if (out.testMode) {
				out.testTargets.push(...argv.slice(i));
			} else if (i < argv.length) {
				out.script = argv[i++]!;
				out.scriptArgs = argv.slice(i);
			}
			break;
		}
		if (!a.startsWith("-") || a === "-") {
			if (out.testMode) {
				out.testTargets.push(...argv.slice(i));
			} else {
				out.script = a === "-" ? null : a;
				out.scriptArgs = argv.slice(i + 1);
			}
			break;
		}
		if (a === "-v" || a === "--version") {
			out.version = true;
			out.execArgv.push(a);
			i++;
		} else if (a === "--test") {
			out.testMode = true;
			out.execArgv.push(a);
			i++;
		} else if (a === "--test-only") {
			out.testOnly = true;
			out.execArgv.push(a);
			i++;
		} else if (a.startsWith("--test-name-pattern=")) {
			out.testNamePattern = new RegExp(a.slice("--test-name-pattern=".length));
			out.execArgv.push(a);
			i++;
		} else if (a === "--test-name-pattern") {
			const pat = argv[++i] ?? "";
			if (pat) out.testNamePattern = new RegExp(pat);
			out.execArgv.push(a, pat);
			i++;
		} else if (a === "-e" || a === "--eval") {
			out.evalCode = argv[++i] ?? "";
			out.scriptArgs = argv.slice(i + 1);
			break;
		} else if (a === "-p" || a === "--print") {
			out.printCode = argv[++i] ?? "";
			out.scriptArgs = argv.slice(i + 1);
			break;
		} else if (a === "-r" || a === "--require") {
			const mod = argv[++i];
			if (mod) {
				out.execArgv.push(a, mod);
				out.preloads.push(mod);
			}
			i++;
		} else if (
			a === "-C" || a === "--conditions" || a === "--import" || a === "--loader" ||
			a === "--experimental-loader" || a === "--env-file" || a === "--title" ||
			a === "--redirect-warnings" || a === "--diagnostic-dir" || a === "--max-old-space-size"
		) {
			const val = argv[++i];
			out.execArgv.push(a);
			if (val !== undefined) out.execArgv.push(val);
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

/** What to print for `thrown`. That can be anything, so that to make a string of it can throw too. */
function thrownText(thrown: unknown): string {
	try {
		return thrown instanceof Error ? thrown.stack || `${thrown.name}: ${thrown.message}` : String(thrown);
	} catch {
		return "Uncaught: a value that cannot be printed";
	}
}

function runSession(port: JsProgramPort, start: JsStartInfo, channel: SharedArrayBuffer): EventLoop {
	const sys = new SyscallClient(channel);
	let exited = false;

	/** Ends the program: nothing of it runs once this has told the host its status. */
	const finish = (code: number): never => {
		if (!exited) {
			exited = true; // a handler can call process.exit() itself, which then decides
			try {
				proc.emit("exit", code);
			} catch (e) {
				try {
					proc.stderr.write(`${thrownText(e)}\n`);
				} catch {
					// stderr may already be closed
				}
				code = 1;
			}
		}
		try {
			sqliteMod._flushAll();
		} catch {
			// ignore flush errors on exit
		}
		port.post({ t: "exit", code: code & 0xff });
		return sys.halt();
	};

	const loop = new EventLoop(sys, {
		beforeExit: () => void proc.emit("beforeExit", proc.exitCode ?? 0),
		exit: () => finish(proc.exitCode ?? 0),
		uncaught: (e) => handleUncaught(e),
	});

	const proc = createProcess(sys, loop, start, finish);
	const pathMod = createPathModule(() => proc.cwd());
	const bufferMod = createBufferModule();
	const eventsMod = createEventsModule();
	const streamMod = createStreamModule();
	const { fs, fsPromises } = createFsModules(sys, loop);
	const netMod = createNetModule(sys, loop);
	const tlsMod = createTlsModule(netMod);
	const httpMod = createHttpModule(netMod, tlsMod, () => sys.access("/run/rekernel/direct_tls", 0) === 0);
	setupChildIpc(proc, netMod);
	const childProcessMod = createChildProcessModule(sys, loop, proc, netMod);
	const ptyMod = createNodePtyModule(sys, loop, proc);
	const sqliteMod = createSqliteModule(sys);
	const osMod = createOsModule(sys, proc);
	const utilMod = createUtilModule(proc);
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
	const cli = parseNodeCli(start.argv);
	const testMod = createTestModule(proc, {
		namePattern: cli.testNamePattern,
		only: cli.testOnly,
	});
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
		test: testMod,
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
		loop,
	});

	// Intercept `new Function("spec", "return import(spec)")` idioms (used by tinypool,
	// vitest, jiti, eslint, etc.) so dynamic import() routes through the guest loader
	// instead of trying to resolve guest paths on the host filesystem.
	// Also lock down Function / AsyncFunction / GeneratorFunction / AsyncGeneratorFunction
	// `.prototype.constructor` properties as defense-in-depth.
	// NOTE: JS constructor wrapping is NOT a security boundary; kwjs / `--js` executes
	// guest code in host Worker threads and is for trusted guests only.
	const NativeFunction = g.Function as FunctionConstructor;
	g.__kwjs_import__ = async (spec: string) => loader.loadEsm(spec, proc.cwd(), false);
	if (!(NativeFunction as unknown as { __kwjsWrapped?: boolean }).__kwjsWrapped) {
		const rewriteDynamicArgs = (argList: unknown[]): unknown[] => {
			if (argList.length > 0 && typeof argList[argList.length - 1] === "string") {
				const body = argList[argList.length - 1] as string;
				if (body.includes("import")) {
					const rewritten = transformEsmSource(body, true).replaceAll("__dynamic_import__", "globalThis.__kwjs_import__");
					if (rewritten !== body) {
						const copy = [...argList];
						copy[copy.length - 1] = rewritten;
						return copy;
					}
				}
			}
			return argList;
		};
		const wrappedCtors = new WeakSet<Function>();
		let WrappedFunction!: FunctionConstructor;
		const wrapCtor = <T extends Function>(nativeCtor: T): T => {
			const wrapped: T = new Proxy(nativeCtor, {
				apply(target, _thisArg, argList): unknown {
					return (target as unknown as (...a: unknown[]) => unknown)(...rewriteDynamicArgs(argList));
				},
				construct(target, argList, newTarget): object {
					return Reflect.construct(target, rewriteDynamicArgs(argList), newTarget === wrapped ? target : newTarget) as object;
				},
				get(target, prop, receiver): unknown {
					if (prop === "__kwjsWrapped") return true;
					return Reflect.get(target, prop, receiver === wrapped ? target : receiver);
				},
				getPrototypeOf(target): object | null {
					const p = Reflect.getPrototypeOf(target);
					return p === NativeFunction ? WrappedFunction : p;
				},
			});
			wrappedCtors.add(wrapped);
			const proto = (nativeCtor as { prototype?: object }).prototype;
			if (proto) {
				try {
					Object.defineProperty(proto, "constructor", { value: wrapped, writable: false, configurable: false });
				} catch {
					// Ignore if already locked down in this realm.
				}
			}
			return wrapped;
		};
		WrappedFunction = wrapCtor(NativeFunction);
		g.Function = WrappedFunction;
		for (const probe of [async function () {}, function* () {}, async function* () {}]) {
			const proto = Object.getPrototypeOf(probe) as { constructor?: Function } | null;
			const ctor = proto?.constructor;
			if (typeof ctor === "function" && ctor !== NativeFunction && !wrappedCtors.has(ctor)) {
				wrapCtor(ctor);
			}
		}
	}

	(proc as unknown as Record<string, unknown>).getBuiltinModule = (id: string) => {
		const bare = id.startsWith("node:") ? id.slice(5) : id;
		return bare in builtins ? builtins[bare] : undefined;
	};

	/**
	 * What the program threw, or what a promise of its was `rejected` with, and nothing of it caught.
	 * Returns if a handler of the program's takes it: the program goes on. Ends the program otherwise.
	 */
	function handleUncaught(err: unknown, rejected?: Promise<unknown>): void {
		try {
			if (rejected && proc.listenerCount("unhandledRejection") > 0) {
				proc.emit("unhandledRejection", err, rejected);
				return;
			}
			if (proc.listenerCount("uncaughtException") > 0) {
				proc.emit("uncaughtException", err);
				return;
			}
		} catch (e) {
			err = e;
		}
		try {
			proc.stderr.write(`${thrownText(err)}\n`);
		} finally {
			finish(1);
		}
	}

	port.onUncaught(handleUncaught);

	proc.execArgv = cli.execArgv;

	function discoverTestFiles(targets: string[]): string[] {
		const isJsTs = /\.[cm]?[jt]s$/;
		const isTestFile = (name: string) =>
			isJsTs.test(name) && (/^test-/.test(name) || /(?:^|[._-])test\.[cm]?[jt]s$/.test(name));
		const out: string[] = [];
		const walk = (dir: string, inTestDir: boolean) => {
			let entries: Array<{ name: string; isDirectory(): boolean; isFile(): boolean }>;
			try {
				entries = fs.readdirSync(dir, { withFileTypes: true }) as typeof entries;
			} catch {
				return;
			}
			entries.sort((a, b) => a.name.localeCompare(b.name));
			for (const ent of entries) {
				if (ent.name === "node_modules" || ent.name === ".git") continue;
				const full = pathMod.join(dir, ent.name);
				if (ent.isDirectory()) {
					walk(full, inTestDir || ent.name === "test");
				} else if (ent.isFile() && ((inTestDir && isJsTs.test(ent.name)) || isTestFile(ent.name))) {
					out.push(full);
				}
			}
		};
		const roots = targets.length > 0 ? targets : [proc.cwd()];
		for (const t of roots) {
			const abs = pathMod.resolve(proc.cwd(), t);
			try {
				const st = fs.statSync(abs);
				if (st?.isDirectory()) walk(abs, pathMod.basename(abs) === "test");
				else if (st?.isFile()) out.push(abs);
			} catch {
				throw new Error(`Cannot find test file '${t}'`);
			}
		}
		return out;
	}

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
			if (cli.testMode) {
				const files = discoverTestFiles(cli.testTargets);
				if (files.length === 0) {
					proc.stderr.write("Could not find test files\n");
					proc.exitCode = 1;
				} else {
					for (const file of files) {
						proc.argv = [start.execPath, file];
						try {
							await loader.runEntryFile(file);
							if (testMod._hasPending()) {
								await testMod._flush(pathMod.relative(proc.cwd(), file) || file);
							}
						} catch (e) {
							proc.stderr.write(`✖ ${file}\n${thrownText(e)}\n`);
							proc.exitCode = 1;
						}
					}
				}
			} else if (cli.evalCode !== null) {
				proc.argv = [start.execPath, ...cli.scriptArgs];
				await loader.runInlineCode(cli.evalCode, { isModule: cli.inputType === "module" });
				if (testMod._hasPending()) await testMod._flush();
			} else if (cli.printCode !== null) {
				proc.argv = [start.execPath, ...cli.scriptArgs];
				await loader.runInlineCode(cli.printCode, { isModule: cli.inputType === "module", print: true });
			} else if (cli.script !== null) {
				const abs = pathMod.resolve(proc.cwd(), cli.script);
				proc.argv = [start.execPath, abs, ...cli.scriptArgs];
				await loader.runEntryFile(abs);
				if (testMod._hasPending()) await testMod._flush();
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
					if (testMod._hasPending()) await testMod._flush();
				}
			}
		} catch (e) {
			handleUncaught(e);
		}
		loop.markEntryDone();
	})();

	return loop;
}
