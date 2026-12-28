// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// How a guest's JavaScript program (js/core/js-runtime.ts) ends: with process.exit(), or with an error that nothing of
// it catches, in every place that its code runs in; and how it goes on if a handler of its own takes the error. The
// worker that it runs in must report one status and must not die, because the end of a worker can overtake the status
// that it sent. No guest is needed: the test answers the program's system calls.

import assert from "node:assert/strict";
import { it } from "node:test";
import { spawnNodeJs } from "../js/node/js.ts";
import {
	EPOLLIN, EPOLLRDHUP, JS_CH_DATA, JS_CH_INITIAL, JS_CH_LEN, JS_CH_MAX, JS_CH_REP, JS_CH_REQ, R_PROC_SPAWN, R_PROC_WAITPID, R_READ,
	R_SIG_SET, R_SOCK_ACCEPT, R_SOCK_BIND, R_SOCK_CONNECT, R_SOCK_LISTEN, R_SOCK_OPEN, R_SOCK_RECV, R_SOCK_SHUTDOWN, R_WATCH_CTL,
	R_WRITE, WATCH_DEL, type JsEvent, type JsStartInfo,
} from "../js/core/js-protocol.ts";

const EAGAIN = 11;
const ECHILD = 10;
const ENOSYS = 38;
const SIGUSR1 = 10;
const SIGUSR2 = 12;

interface World {
	/** Sent all at once, when the program takes that many. */
	signals?: number[];
	/** What the program reads from its standard input, a piece at a time, before that ends. */
	input?: string[];
}

interface Ended {
	code: number;
	stderr: string;
}

/**
 * What answers the system calls of a program: a guest with a standard input, signals, children that end at once, and
 * connections whose other end has closed them.
 */
class Guest {
	stderr = "";
	#input: string[];
	#signals: number[];
	#children: number[] = [];
	#sockets = 0;
	#connected = new Set<number>();
	#send: (events: JsEvent[]) => void;

	constructor({ signals = [], input = [] }: World, send: (events: JsEvent[]) => void) {
		this.#signals = signals;
		this.#input = [...input];
		this.#send = send;
	}

	/** The result of a system call, or the number of an error. */
	answer(op: number, args: DataView): number | Uint8Array | Int32Array {
		const arg = (i: number) => args.getInt32(4 * i, true);
		switch (op) {
			case R_WRITE: {
				const text = new Uint8Array(args.buffer, args.byteOffset + 4, args.byteLength - 4).slice();
				if (arg(0) === 2) this.stderr += new TextDecoder().decode(text);
				return Int32Array.of(text.length);
			}
			case R_READ:
				return arg(0) === 0 ? new TextEncoder().encode(this.#input.shift() ?? "") : EAGAIN;
			case R_WATCH_CTL:
				// Its input always has something to read, if only its end.
				if (arg(0) !== WATCH_DEL && arg(1) === 0) this.#send([{ fd: 0, events: EPOLLIN }]);
				if (arg(0) !== WATCH_DEL && this.#connected.has(arg(1))) this.#send([{ fd: arg(1), events: EPOLLIN | EPOLLRDHUP }]);
				return new Uint8Array();
			case R_SOCK_OPEN:
				return Int32Array.of(100 + this.#sockets++);
			case R_SOCK_CONNECT:
				this.#connected.add(arg(0));
				return new Uint8Array();
			case R_SOCK_BIND:
			case R_SOCK_LISTEN:
			case R_SOCK_RECV:
			case R_SOCK_SHUTDOWN:
				return new Uint8Array();
			case R_SOCK_ACCEPT:
				return EAGAIN;
			case R_SIG_SET:
				if (this.#signals.includes(arg(0)) && arg(1) && arg(0) === this.#signals.at(-1)) {
					this.#send(this.#signals.map((signal) => ({ fd: -signal, events: 0 })));
				}
				return new Uint8Array();
			case R_PROC_SPAWN:
				this.#children.push(5);
				return Int32Array.of(5, -1, -1, -1);
			case R_PROC_WAITPID: {
				const pid = this.#children.shift();
				return pid ? Int32Array.of(pid, 0) : ECHILD;
			}
			default:
				return ENOSYS;
		}
	}

	async serve(channel: SharedArrayBuffer, stopped: () => boolean): Promise<void> {
		const ctl = new Int32Array(channel, 0, JS_CH_DATA / 4);
		for (let seen = 0; ;) {
			const wait = Atomics.waitAsync(ctl, JS_CH_REQ, seen);
			if (wait.async) await wait.value;
			if (stopped()) return;
			const seq = Atomics.load(ctl, JS_CH_REQ);
			if (seq === seen) continue;
			seen = seq;
			const call = new DataView(channel, JS_CH_DATA, Atomics.load(ctl, JS_CH_LEN));
			const result = this.answer(call.getUint32(0, true), new DataView(channel, JS_CH_DATA + 8, call.byteLength - 8));
			const data = typeof result === "number" ? new Uint8Array() : new Uint8Array(result.buffer);
			new Int32Array(channel, JS_CH_DATA, 1)[0] = typeof result === "number" ? result : 0;
			new Uint8Array(channel, JS_CH_DATA + 4, data.length).set(data);
			Atomics.store(ctl, JS_CH_LEN, 4 + data.length);
			Atomics.store(ctl, JS_CH_REP, seq);
			Atomics.notify(ctl, JS_CH_REP);
		}
	}
}

async function run(code: string, world: World = {}): Promise<Ended> {
	const channel = new SharedArrayBuffer(JS_CH_INITIAL, { maxByteLength: JS_CH_MAX });
	const start: JsStartInfo = {
		pid: 2, ppid: 1, uid: 0, gid: 0, euid: 0, egid: 0, ttyMask: 0, rows: 24, cols: 80,
		clockRealOffsetNs: 0n, clockMonoOffsetNs: 0n, cwd: "/", execPath: "/bin/node", argv: ["node", "-e", code], env: {},
	};
	const worker = spawnNodeJs();
	const guest = new Guest(world, (events) => worker.post({ t: "events", events }));
	let stopped = false;
	try {
		return await new Promise<Ended>((resolve, reject) => {
			let status: number | undefined;
			worker.listen({
				message(m) {
					if (m.t !== "exit") return;
					if (status !== undefined) reject(new Error("a second status"));
					status = m.code;
					// Time for the worker to go on in, or to die in, if it does.
					setTimeout(() => resolve({ code: m.code, stderr: guest.stderr }), 50);
				},
				error: (e) => reject(new Error("the worker died", { cause: e })),
				exit: () => reject(new Error("the worker ended")),
			});
			guest.serve(channel, () => stopped).catch(reject);
			worker.post({ t: "start", start, channel });
		});
	} finally {
		stopped = true;
		Atomics.notify(new Int32Array(channel), JS_CH_REQ);
		worker.terminate();
	}
}

/** Programs that run `what` in some place with nothing around it, and that then have nothing left to do. */
const places: Record<string, (what: string) => [code: string, world?: World]> = {
	"the program itself": (what) => [what],
	"a signal's handler": (what) => [`process.once("SIGUSR1", () => { ${what} })`, { signals: [SIGUSR1] }],
	"a timer": (what) => [`setTimeout(() => { ${what} }, 1)`],
	"nextTick()": (what) => [`process.nextTick(() => { ${what} })`],
	"a promise": (what) => [`Promise.resolve().then(() => { ${what} })`],
	"a callback of node:fs": (what) => [`require("node:fs").write(3, "written", () => { ${what} })`],
	"beforeExit": (what) => [`process.on("beforeExit", () => { ${what} })`],
	"a child's exit": (what) => [`require("node:child_process").spawn("true", { stdio: "ignore" }).on("exit", () => { ${what} })`],
	"a child's disconnect": (what) => [`
		require("node:child_process").spawn("true", { stdio: ["ignore", "ignore", "ignore", "ipc"] }).on("disconnect", () => { ${what} })`],
	"a worker's start": (what) => [`
		const { Worker } = require("node:worker_threads");
		new Worker("require('node:worker_threads').parentPort.close()", { eval: true }).on("online", () => { ${what} })`],
	"a worker's error": (what) => [`
		new (require("node:worker_threads").Worker)("throw 1", { eval: true }).on("error", () => { ${what} })`],
	"the end of a connection": (what) => [`require("node:net").connect(80, "127.0.0.1").on("end", () => { ${what} }).resume()`],
	"the end of its input": (what) => [`process.stdin.on("end", () => { ${what} }).resume()`],
};

for (const [place, code] of Object.entries(places)) {
	it(`process.exit() in ${place} ends a program with its status`, async () => {
		assert.deepEqual(await run(...code("process.exit(7)")), { code: 7, stderr: "" });
	});
	it(`an error in ${place} is printed, and ends a program with status 1`, async () => {
		const { code: status, stderr } = await run(...code(`throw new Error("nobody's")`));
		assert.equal(status, 1);
		assert.match(stderr, /^Error: nobody's\n/);
	});
	it(`an error in ${place} that the program handles does not keep it from ending`, async () => {
		const [program, world] = code(`throw new Error("handled")`);
		const own = `process.on("uncaughtException", (e) => process.stderr.write(e.message));`;
		assert.deepEqual(await run(own + program, world), { code: 0, stderr: "handled" });
	});
}

it("process.exit() in a program's own handler of errors ends it with that status", async () => {
	const ended = await run(`process.on("uncaughtException", () => process.exit(3)); setTimeout(() => { throw 1 }, 1)`);
	assert.deepEqual(ended, { code: 3, stderr: "" });
});

it("a rejection is given to the program's own handler, with its promise", async () => {
	const ended = await run(`
		const rejected = Promise.reject(new Error("rejected"));
		process.on("unhandledRejection", (e, promise) => process.stderr.write(e.message + (promise === rejected)));`);
	assert.deepEqual(ended, { code: 0, stderr: "rejectedtrue" });
});

it("what a handler of beforeExit does later still counts", async () => {
	assert.deepEqual(await run(`process.on("beforeExit", async () => { await null; process.exit(7); })`), { code: 7, stderr: "" });
	const { code, stderr } = await run(`process.on("beforeExit", async () => { throw new Error("late"); })`);
	assert.equal(code, 1);
	assert.match(stderr, /^Error: late\n/);
});

it("beforeExit comes again only after something that kept the program alive", async () => {
	const ended = await run(`
		let times = 0;
		process.on("beforeExit", () => {
			process.stderr.write("idle ");
			process.nextTick(() => {});
			setTimeout(() => {}, 1000).unref();
			if (++times < 3) setTimeout(() => {}, 1);
		});`);
	assert.deepEqual(ended, { code: 0, stderr: "idle idle idle " });
});

it("a program reads on after errors in the handler of its input", async () => {
	const ended = await run(`
		process.on("uncaughtException", (e) => process.stderr.write(e.message));
		process.stdin.on("data", (d) => { throw new Error(String(d)); });`, { input: ["one ", "two ", "three"] });
	assert.deepEqual(ended, { code: 0, stderr: "one two three" });
});

it("a value that cannot be printed ends a program with status 1", async () => {
	const { code, stderr } = await run(`setTimeout(() => { throw Object.create(null); }, 1)`);
	assert.equal(code, 1);
	assert.match(stderr, /cannot be printed/);
});

it("nothing of a program runs after process.exit()", async () => {
	const ended = await run(`
		const late = () => process.stderr.write("late");
		process.on("SIGUSR1", () => {
			process.nextTick(late);
			Promise.resolve().then(late);
			setTimeout(late, 0);
			try { process.exit(7); } catch { late(); } finally { late(); }
		});
		process.on("SIGUSR2", late);`, { signals: [SIGUSR1, SIGUSR2] });
	assert.deepEqual(ended, { code: 7, stderr: "" });
});

it("a program's handler of its exit runs once, and can choose another status", async () => {
	const ended = await run(`
		process.on("exit", (code) => { process.stderr.write("exit " + code); process.exit(9); });
		process.exit(7);`);
	assert.deepEqual(ended, { code: 9, stderr: "exit 7" });
});

it("an error in a program's exit handler is printed and fails with status 1 without re-emitting exit", async () => {
	const { code, stderr } = await run(`
		let count = 0;
		process.on("exit", () => {
			count++;
			process.stderr.write("runs=" + count + " ");
			throw new Error("exit check failed");
		});`);
	assert.equal(code, 1);
	assert.match(stderr, /^runs=1 .*exit check failed/s);
	assert.doesNotMatch(stderr, /runs=2/);
});

it("locks down Function/AsyncFunction/GeneratorFunction constructors and strips host env in worker", async () => {
	const orig = process.env.KWJS_HOST_SECRET_TEST;
	process.env.KWJS_HOST_SECRET_TEST = "super-secret-host-value";
	try {
		const ended = await run(`(async () => {
			const f = (function(){}).constructor;
			const af = (async function(){}).constructor;
			const gf = (function*(){}).constructor;
			const agf = (async function*(){}).constructor;
			if (!f.__kwjsWrapped || !af.__kwjsWrapped || !gf.__kwjsWrapped || !agf.__kwjsWrapped) {
				throw new Error("unwrapped dynamic constructor");
			}
			// Dynamic import via prototype constructor must route through __kwjs_import__, never host Node
			let routed = [];
			const origImport = globalThis.__kwjs_import__;
			globalThis.__kwjs_import__ = async (spec) => { routed.push(spec); return {}; };
			try {
				await f("/* __dynamic_import__ */ return import('node:child_process')")();
				await af("return await import('node:fs')")();
			} finally {
				globalThis.__kwjs_import__ = origImport;
			}
			if (routed.join(",") !== "node:child_process,node:fs") {
				throw new Error("unexpected routed imports: " + routed.join(","));
			}
			if (process.env.KWJS_HOST_SECRET_TEST !== undefined) {
				throw new Error("host env leaked into guest process");
			}
			process.stderr.write("ok");
		})()`);
		assert.deepEqual(ended, { code: 0, stderr: "ok" });
	} finally {
		if (orig === undefined) delete process.env.KWJS_HOST_SECRET_TEST;
		else process.env.KWJS_HOST_SECRET_TEST = orig;
	}
});
