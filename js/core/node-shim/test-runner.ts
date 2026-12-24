// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js `node:test` module + `node --test` runner for kwjs.
// Supports test/it/describe/suite, nested t.test() subtests, before/after/
// beforeEach/afterEach hooks, skip/todo/only, mock.fn/mock.method, async
// functions, TAP-compatible summary output, and non-zero exit on failure.

import type { NodeProcess } from "./process.ts";

export interface TestRunOptions {
	namePattern?: RegExp | null;
	only?: boolean;
}

interface TestOptions {
	skip?: boolean | string;
	todo?: boolean | string;
	only?: boolean;
	timeout?: number;
}

type HookFn = () => unknown | Promise<unknown>;
type TestFn = (t: TestContext, done?: (err?: unknown) => void) => unknown | Promise<unknown>;

interface TestNode {
	name: string;
	fn?: TestFn;
	opts: TestOptions;
	isSuite: boolean;
	children: TestNode[];
	beforeHooks: HookFn[];
	afterHooks: HookFn[];
	beforeEachHooks: HookFn[];
	afterEachHooks: HookFn[];
}

export interface TestContext {
	readonly name: string;
	readonly fullName: string;
	readonly signal: AbortSignal;
	diagnostic(msg: string): void;
	skip(msg?: string): void;
	todo(msg?: string): void;
	before(fn: HookFn): void;
	after(fn: HookFn): void;
	beforeEach(fn: HookFn): void;
	afterEach(fn: HookFn): void;
	test(name: string, optsOrFn?: TestOptions | TestFn, maybeFn?: TestFn): Promise<void>;
	readonly mock: MockTracker;
}

export interface MockCall {
	arguments: unknown[];
	result: unknown;
	error: unknown;
	this: unknown;
}

export interface MockFunction<T extends (...args: any[]) => any = (...args: any[]) => any> {
	(...args: Parameters<T>): ReturnType<T>;
	mock: {
		calls: MockCall[];
		callCount(): number;
		resetCalls(): void;
		restore(): void;
		mockImplementation(impl: T): void;
		mockImplementationOnce(impl: T, onCall?: number): void;
	};
}

export interface MockTracker {
	fn<T extends (...args: any[]) => any = (...args: any[]) => any>(original?: T, impl?: T): MockFunction<T>;
	method<T extends Record<string, any>, K extends keyof T>(
		obj: T,
		methodName: K,
		impl?: (...args: any[]) => any,
	): MockFunction;
	reset(): void;
	restoreAll(): void;
}

function createMockTracker(): MockTracker {
	const restorers: Array<() => void> = [];

	function makeMockFn<T extends (...args: any[]) => any>(original?: T, impl?: T, onRestore?: () => void): MockFunction<T> {
		let currentImpl: ((...args: any[]) => any) | undefined = impl ?? original;
		const onceImpls = new Map<number, (...args: any[]) => any>();
		const calls: MockCall[] = [];

		const wrapped = function (this: unknown, ...args: any[]): any {
			const callIdx = calls.length;
			const once = onceImpls.get(callIdx);
			if (once) onceImpls.delete(callIdx);
			const target = once ?? currentImpl;
			const record: MockCall = { arguments: args, result: undefined, error: undefined, this: this };
			calls.push(record);
			if (!target) return undefined;
			try {
				const res = target.apply(this, args);
				record.result = res;
				return res;
			} catch (err) {
				record.error = err;
				throw err;
			}
		} as MockFunction<T>;

		const restore = () => {
			currentImpl = original;
			onceImpls.clear();
			onRestore?.();
		};
		restorers.push(restore);

		wrapped.mock = {
			calls,
			callCount: () => calls.length,
			resetCalls: () => { calls.length = 0; },
			restore,
			mockImplementation: (next: T) => { currentImpl = next; },
			mockImplementationOnce: (next: T, onCall?: number) => {
				onceImpls.set(onCall ?? calls.length, next);
			},
		};
		return wrapped;
	}

	return {
		fn: (original, impl) => makeMockFn(original, impl),
		method: (obj, methodName, impl) => {
			const origDesc = Object.getOwnPropertyDescriptor(obj, methodName);
			const origFn = typeof obj[methodName] === "function" ? (obj[methodName] as (...a: any[]) => any) : undefined;
			const mocked = makeMockFn(origFn, impl, () => {
				if (origDesc) Object.defineProperty(obj, methodName, origDesc);
				else delete obj[methodName];
			});
			(obj as Record<string | symbol, unknown>)[methodName as string] = mocked;
			return mocked;
		},
		reset: () => {
			while (restorers.length > 0) restorers.pop()!();
		},
		restoreAll: () => {
			while (restorers.length > 0) restorers.pop()!();
		},
	};
}

function parseTestArgs(
	nameOrFn?: string | TestOptions | TestFn,
	optsOrFn?: TestOptions | TestFn,
	maybeFn?: TestFn,
): { name: string; opts: TestOptions; fn?: TestFn } {
	if (typeof nameOrFn === "function") {
		return { name: nameOrFn.name || "<anonymous>", opts: {}, fn: nameOrFn };
	}
	const name = typeof nameOrFn === "string" ? nameOrFn : "<anonymous>";
	if (typeof optsOrFn === "function") {
		return { name, opts: {}, fn: optsOrFn };
	}
	return { name, opts: (optsOrFn && typeof optsOrFn === "object") ? optsOrFn : {}, fn: maybeFn };
}

function makeNode(name: string, opts: TestOptions, isSuite: boolean, fn?: TestFn): TestNode {
	return {
		name,
		fn,
		opts,
		isSuite,
		children: [],
		beforeHooks: [],
		afterHooks: [],
		beforeEachHooks: [],
		afterEachHooks: [],
	};
}

export function createTestModule(proc: NodeProcess, runOpts: TestRunOptions = {}) {
	const root = makeNode("root", {}, true);
	const suiteStack: TestNode[] = [root];
	let registeredCount = 0;
	let flushed = false;
	const globalMock = createMockTracker();

	function currentSuite(): TestNode {
		return suiteStack[suiteStack.length - 1]!;
	}

	function register(
		isSuite: boolean,
		extraOpts: TestOptions,
		nameOrFn?: string | TestOptions | TestFn,
		optsOrFn?: TestOptions | TestFn,
		maybeFn?: TestFn,
	): Promise<void> {
		const parsed = parseTestArgs(nameOrFn, optsOrFn, maybeFn);
		const opts: TestOptions = { ...parsed.opts, ...extraOpts };
		const node = makeNode(parsed.name, opts, isSuite, parsed.fn);
		currentSuite().children.push(node);
		registeredCount++;
		flushed = false;
		if (isSuite && parsed.fn && !opts.skip && !opts.todo) {
			suiteStack.push(node);
			try {
				const ret = parsed.fn(makeContext(node, node.name), undefined);
				if (ret && typeof (ret as Promise<unknown>).then === "function") {
					// Async describe body: will also be awaited during execution if needed
					return (ret as Promise<void>).finally(() => {
						if (suiteStack[suiteStack.length - 1] === node) suiteStack.pop();
					});
				}
			} finally {
				if (suiteStack[suiteStack.length - 1] === node) suiteStack.pop();
			}
			node.fn = undefined;
		}
		return Promise.resolve();
	}

	function makeContext(node: TestNode, fullName: string): TestContext {
		const ac = new AbortController();
		const localMock = createMockTracker();
		return {
			name: node.name,
			fullName,
			signal: ac.signal,
			diagnostic: (msg: string) => {
				proc.stdout.write(`# ${msg}\n`);
			},
			skip: (msg?: string) => {
				node.opts = { ...node.opts, skip: msg ?? true };
			},
			todo: (msg?: string) => {
				node.opts = { ...node.opts, todo: msg ?? true };
			},
			before: (fn: HookFn) => { node.beforeHooks.push(fn); },
			after: (fn: HookFn) => { node.afterHooks.push(fn); },
			beforeEach: (fn: HookFn) => { node.beforeEachHooks.push(fn); },
			afterEach: (fn: HookFn) => { node.afterEachHooks.push(fn); },
			test: async (subName: string, o?: TestOptions | TestFn, f?: TestFn) => {
				const parsed = parseTestArgs(subName, o, f);
				const sub = makeNode(parsed.name, parsed.opts, false, parsed.fn);
				node.children.push(sub);
				registeredCount++;
			},
			mock: localMock,
		};
	}

	const testFn = Object.assign(
		(nameOrFn?: string | TestOptions | TestFn, optsOrFn?: TestOptions | TestFn, maybeFn?: TestFn) =>
			register(false, {}, nameOrFn, optsOrFn, maybeFn),
		{
			skip: (nameOrFn?: string | TestOptions | TestFn, optsOrFn?: TestOptions | TestFn, maybeFn?: TestFn) =>
				register(false, { skip: true }, nameOrFn, optsOrFn, maybeFn),
			todo: (nameOrFn?: string | TestOptions | TestFn, optsOrFn?: TestOptions | TestFn, maybeFn?: TestFn) =>
				register(false, { todo: true }, nameOrFn, optsOrFn, maybeFn),
			only: (nameOrFn?: string | TestOptions | TestFn, optsOrFn?: TestOptions | TestFn, maybeFn?: TestFn) =>
				register(false, { only: true }, nameOrFn, optsOrFn, maybeFn),
		},
	);

	const describeFn = Object.assign(
		(nameOrFn?: string | TestOptions | TestFn, optsOrFn?: TestOptions | TestFn, maybeFn?: TestFn) =>
			register(true, {}, nameOrFn, optsOrFn, maybeFn),
		{
			skip: (nameOrFn?: string | TestOptions | TestFn, optsOrFn?: TestOptions | TestFn, maybeFn?: TestFn) =>
				register(true, { skip: true }, nameOrFn, optsOrFn, maybeFn),
			todo: (nameOrFn?: string | TestOptions | TestFn, optsOrFn?: TestOptions | TestFn, maybeFn?: TestFn) =>
				register(true, { todo: true }, nameOrFn, optsOrFn, maybeFn),
			only: (nameOrFn?: string | TestOptions | TestFn, optsOrFn?: TestOptions | TestFn, maybeFn?: TestFn) =>
				register(true, { only: true }, nameOrFn, optsOrFn, maybeFn),
		},
	);

	const before = (fn: HookFn) => { currentSuite().beforeHooks.push(fn); };
	const after = (fn: HookFn) => { currentSuite().afterHooks.push(fn); };
	const beforeEach = (fn: HookFn) => { currentSuite().beforeEachHooks.push(fn); };
	const afterEach = (fn: HookFn) => { currentSuite().afterEachHooks.push(fn); };

	async function invokeTestFn(fn: TestFn, ctx: TestContext): Promise<void> {
		if (fn.length >= 2) {
			await new Promise<void>((resolve, reject) => {
				try {
					const ret = fn(ctx, (err?: unknown) => (err ? reject(err) : resolve()));
					if (ret && typeof (ret as Promise<unknown>).then === "function") {
						(ret as Promise<void>).then(() => resolve(), reject);
					}
				} catch (err) {
					reject(err);
				}
			});
			return;
		}
		await fn(ctx);
	}

	function hasOnly(node: TestNode): boolean {
		if (node.opts.only) return true;
		return node.children.some(hasOnly);
	}

	async function runRegisteredTests(label?: string): Promise<{ passed: number; failed: number; skipped: number; todo: number }> {
		const nodes = root.children.splice(0, root.children.length);
		const rootBefore = root.beforeHooks.splice(0, root.beforeHooks.length);
		const rootAfter = root.afterHooks.splice(0, root.afterHooks.length);
		const rootBeforeEach = root.beforeEachHooks.splice(0, root.beforeEachHooks.length);
		const rootAfterEach = root.afterEachHooks.splice(0, root.afterEachHooks.length);
		flushed = true;

		const stats = { passed: 0, failed: 0, skipped: 0, todo: 0 };
		if (nodes.length === 0) return stats;

		const filterOnly = Boolean(runOpts.only) && nodes.some(hasOnly);
		const namePat = runOpts.namePattern ?? null;
		const t0 = performance.now();

		if (label) {
			proc.stdout.write(`▶ ${label}\n`);
		}

		async function execNode(
			node: TestNode,
			depth: number,
			prefix: string,
			ancBeforeEach: HookFn[],
			ancAfterEach: HookFn[],
			inOnlyBranch: boolean,
		): Promise<void> {
			const indent = "  ".repeat(depth);
			const fullName = prefix ? `${prefix} > ${node.name}` : node.name;
			const nodeInOnly = inOnlyBranch || Boolean(node.opts.only);

			if (filterOnly && !nodeInOnly && !hasOnly(node)) {
				stats.skipped++;
				return;
			}
			if (!node.isSuite && namePat && !namePat.test(fullName)) {
				stats.skipped++;
				return;
			}
			if (node.opts.skip) {
				stats.skipped++;
				const reason = typeof node.opts.skip === "string" ? ` # SKIP ${node.opts.skip}` : " # SKIP";
				proc.stdout.write(`${indent}- ${node.name}${reason}\n`);
				return;
			}
			if (node.opts.todo) {
				stats.todo++;
				const reason = typeof node.opts.todo === "string" ? ` # TODO ${node.opts.todo}` : " # TODO";
				proc.stdout.write(`${indent}- ${node.name}${reason}\n`);
				return;
			}

			if (node.isSuite) {
				proc.stdout.write(`${indent}▶ ${node.name}\n`);
				const start = performance.now();
				let suiteErr: unknown = null;
				try {
					for (const h of node.beforeHooks) await h();
					const nextBeforeEach = [...ancBeforeEach, ...node.beforeEachHooks];
					const nextAfterEach = [...node.afterEachHooks, ...ancAfterEach];
					for (const child of node.children) {
						await execNode(child, depth + 1, fullName, nextBeforeEach, nextAfterEach, nodeInOnly);
					}
				} catch (err) {
					suiteErr = err;
				} finally {
					for (const h of node.afterHooks) {
						try {
							await h();
						} catch (err) {
							if (!suiteErr) suiteErr = err;
						}
					}
				}
				const ms = (performance.now() - start).toFixed(2);
				if (suiteErr) {
					stats.failed++;
					const msg = suiteErr instanceof Error ? (suiteErr.stack || suiteErr.message) : String(suiteErr);
					proc.stdout.write(`${indent}✖ ${node.name} (${ms}ms)\n${indent}  ${msg.replace(/\n/g, `\n${indent}  `)}\n`);
				} else {
					proc.stdout.write(`${indent}✔ ${node.name} (${ms}ms)\n`);
				}
				return;
			}

			const start = performance.now();
			const ctx = makeContext(node, fullName);
			let err: unknown = null;
			try {
				for (const h of ancBeforeEach) await h();
				if (node.fn) await invokeTestFn(node.fn, ctx);
				// Execute any nested t.test() subtests queued during the test body
				for (const sub of node.children) {
					await execNode(sub, depth + 1, fullName, [...ancBeforeEach, ...node.beforeEachHooks], [...node.afterEachHooks, ...ancAfterEach], nodeInOnly);
				}
			} catch (e) {
				err = e;
			} finally {
				ctx.mock.restoreAll();
				for (const h of node.afterHooks) {
					try { await h(); } catch (e) { if (!err) err = e; }
				}
				for (const h of ancAfterEach) {
					try { await h(); } catch (e) { if (!err) err = e; }
				}
			}
			const ms = (performance.now() - start).toFixed(2);
			if (err) {
				stats.failed++;
				const msg = err instanceof Error ? (err.stack || err.message) : String(err);
				proc.stdout.write(`${indent}✖ ${node.name} (${ms}ms)\n${indent}  ${msg.replace(/\n/g, `\n${indent}  `)}\n`);
			} else if (node.opts.skip) {
				stats.skipped++;
				proc.stdout.write(`${indent}- ${node.name} (${ms}ms) # SKIP\n`);
			} else if (node.opts.todo) {
				stats.todo++;
				proc.stdout.write(`${indent}- ${node.name} (${ms}ms) # TODO\n`);
			} else {
				stats.passed++;
				proc.stdout.write(`${indent}✔ ${node.name} (${ms}ms)\n`);
			}
		}

		try {
			for (const h of rootBefore) await h();
			for (const node of nodes) {
				await execNode(node, label ? 1 : 0, "", rootBeforeEach, rootAfterEach, false);
			}
		} catch (err) {
			stats.failed++;
			const msg = err instanceof Error ? (err.stack || err.message) : String(err);
			proc.stdout.write(`✖ hook failed: ${msg}\n`);
		} finally {
			for (const h of rootAfter) {
				try { await h(); } catch (err) {
					stats.failed++;
					proc.stdout.write(`✖ after hook failed: ${err instanceof Error ? (err.stack || err.message) : String(err)}\n`);
				}
			}
			globalMock.restoreAll();
		}

		const total = stats.passed + stats.failed + stats.skipped + stats.todo;
		const elapsed = (performance.now() - t0).toFixed(2);
		proc.stdout.write(
			`ℹ tests ${total}\nℹ pass ${stats.passed}\nℹ fail ${stats.failed}\nℹ skipped ${stats.skipped}\nℹ todo ${stats.todo}\nℹ duration_ms ${elapsed}\n`,
		);
		if (stats.failed > 0 && (proc.exitCode === undefined || proc.exitCode === 0)) {
			proc.exitCode = 1;
		}
		return stats;
	}

	const mod = {
		test: testFn,
		it: testFn,
		describe: describeFn,
		suite: describeFn,
		before,
		after,
		beforeEach,
		afterEach,
		mock: globalMock,
		run: () => runRegisteredTests(),
		_hasPending: () => !flushed && registeredCount > 0 && root.children.length > 0,
		_flush: (label?: string) => runRegisteredTests(label),
		default: testFn,
	};
	return mod;
}
