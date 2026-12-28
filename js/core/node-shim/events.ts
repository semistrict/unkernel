// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js EventEmitter implementation (supports both ES6 `extends EventEmitter`
// and ES5 `EventEmitter.call(this)` + `util.inherits` used by readable-stream/pnpm).

type Listener = (...args: any[]) => void;
interface WrappedListener extends Listener {
	listener?: Listener;
}

export const errorMonitor = Symbol("events.errorMonitor");
const EVENTS_MAP = Symbol("events.map");
const MAX_LISTENERS = Symbol("events.maxListeners");

export interface EventEmitter {
	setMaxListeners(n: number): this;
	getMaxListeners(): number;
	addListener(event: string | symbol, listener: Listener): this;
	on(event: string | symbol, listener: Listener): this;
	prependListener(event: string | symbol, listener: Listener): this;
	once(event: string | symbol, listener: Listener): this;
	prependOnceListener(event: string | symbol, listener: Listener): this;
	off(event: string | symbol, listener: Listener): this;
	removeListener(event: string | symbol, listener: Listener): this;
	removeAllListeners(event?: string | symbol): this;
	emit(event: string | symbol, ...args: any[]): boolean;
	listeners(event: string | symbol): Listener[];
	rawListeners(event: string | symbol): Listener[];
	listenerCount(event: string | symbol): number;
	eventNames(): Array<string | symbol>;
}

export interface EventEmitterConstructor {
	new (): EventEmitter;
	(this: any): void;
	readonly prototype: EventEmitter;
	defaultMaxListeners: number;
	errorMonitor: typeof errorMonitor;
	init(this: any): void;
	once(emitter: EventEmitter, name: string | symbol): Promise<any[]>;
	listenerCount(emitter: EventEmitter, event: string | symbol): number;
}

function getMap(self: any): Map<string | symbol, Listener[]> {
	let map = self[EVENTS_MAP] as Map<string | symbol, Listener[]> | undefined;
	if (!map) {
		map = new Map();
		self[EVENTS_MAP] = map;
	}
	return map;
}

function EventEmitterCtor(this: any): void {
	if (this && !this[EVENTS_MAP]) {
		this[EVENTS_MAP] = new Map<string | symbol, Listener[]>();
	}
}

const proto = EventEmitterCtor.prototype as any;

proto.setMaxListeners = function (this: any, n: number) {
	this[MAX_LISTENERS] = n;
	return this;
};

proto.getMaxListeners = function (this: any): number {
	return this[MAX_LISTENERS] ?? EventEmitter.defaultMaxListeners;
};

proto.addListener = function (this: any, event: string | symbol, listener: Listener) {
	return this.on(event, listener);
};

proto.on = function (this: any, event: string | symbol, listener: Listener) {
	const map = getMap(this);
	if (map.has("newListener")) {
		this.emit("newListener", event, (listener as WrappedListener).listener ?? listener);
	}
	let list = map.get(event);
	if (!list) {
		list = [];
		map.set(event, list);
	}
	list.push(listener);
	return this;
};

proto.prependListener = function (this: any, event: string | symbol, listener: Listener) {
	const map = getMap(this);
	if (map.has("newListener")) {
		this.emit("newListener", event, (listener as WrappedListener).listener ?? listener);
	}
	let list = map.get(event);
	if (!list) {
		list = [];
		map.set(event, list);
	}
	list.unshift(listener);
	return this;
};

proto.once = function (this: any, event: string | symbol, listener: Listener) {
	const wrapped: WrappedListener = (...args: any[]) => {
		this.removeListener(event, wrapped);
		listener.apply(this, args);
	};
	wrapped.listener = listener;
	return this.on(event, wrapped);
};

proto.prependOnceListener = function (this: any, event: string | symbol, listener: Listener) {
	const wrapped: WrappedListener = (...args: any[]) => {
		this.removeListener(event, wrapped);
		listener.apply(this, args);
	};
	wrapped.listener = listener;
	return this.prependListener(event, wrapped);
};

proto.off = function (this: any, event: string | symbol, listener: Listener) {
	return this.removeListener(event, listener);
};

proto.removeListener = function (this: any, event: string | symbol, listener: Listener) {
	const map = getMap(this);
	const list = map.get(event);
	if (!list) return this;
	for (let i = list.length - 1; i >= 0; i--) {
		const fn = list[i] as WrappedListener;
		if (fn === listener || fn.listener === listener) {
			list.splice(i, 1);
			if (list.length === 0) map.delete(event);
			if (map.has("removeListener")) {
				this.emit("removeListener", event, fn.listener ?? fn);
			}
			break;
		}
	}
	return this;
};

proto.removeAllListeners = function (this: any, event?: string | symbol) {
	const map = getMap(this);
	if (event === undefined) {
		for (const k of [...map.keys()]) {
			if (k !== "removeListener") this.removeAllListeners(k);
		}
		map.clear();
	} else {
		const list = map.get(event);
		if (list) {
			map.delete(event);
			if (map.has("removeListener")) {
				for (const fn of [...list].reverse()) {
					this.emit("removeListener", event, (fn as WrappedListener).listener ?? fn);
				}
			}
		}
	}
	return this;
};

proto.emit = function (this: any, event: string | symbol, ...args: any[]): boolean {
	const map = getMap(this);
	if (event === "error") {
		const monitors = map.get(errorMonitor);
		if (monitors) for (const m of [...monitors]) m.apply(this, args);
	}
	const list = map.get(event);
	if (!list || list.length === 0) {
		if (event === "error") {
			const err = args[0];
			throw err instanceof Error ? err : new Error(`Unhandled error.${err !== undefined ? ` (${String(err)})` : ""}`);
		}
		return false;
	}
	for (const fn of [...list]) {
		fn.apply(this, args);
	}
	return true;
};

proto.listeners = function (this: any, event: string | symbol): Listener[] {
	const list = getMap(this).get(event);
	return list ? list.map((fn) => (fn as WrappedListener).listener ?? fn) : [];
};

proto.rawListeners = function (this: any, event: string | symbol): Listener[] {
	const list = getMap(this).get(event);
	return list ? [...list] : [];
};

proto.listenerCount = function (this: any, event: string | symbol): number {
	return getMap(this).get(event)?.length ?? 0;
};

proto.eventNames = function (this: any): Array<string | symbol> {
	return [...getMap(this).keys()];
};

export const EventEmitter = EventEmitterCtor as unknown as EventEmitterConstructor;
EventEmitter.defaultMaxListeners = 10;
EventEmitter.errorMonitor = errorMonitor;
EventEmitter.init = EventEmitterCtor;
EventEmitter.listenerCount = (emitter: EventEmitter, event: string | symbol) => emitter.listenerCount(event);
EventEmitter.once = (emitter: EventEmitter, name: string | symbol): Promise<any[]> =>
	new Promise((resolve, reject) => {
		const remove = (ev: string | symbol, fn: (...a: any[]) => void) => {
			if (typeof emitter.removeListener === "function") emitter.removeListener(ev, fn);
			else if (typeof emitter.off === "function") emitter.off(ev, fn);
		};
		const onEvent = (...args: any[]) => {
			if (name !== "error") remove("error", onError);
			resolve(args);
		};
		const onError = (err: unknown) => {
			remove(name, onEvent);
			reject(err);
		};
		emitter.once(name, onEvent);
		if (name !== "error") emitter.once("error", onError);
	});

export class EventEmitterAsyncResource extends EventEmitter {
	asyncResource: {
		asyncId: () => number;
		triggerAsyncId: () => number;
		runInAsyncScope: <T>(fn: (...a: any[]) => T, thisArg?: unknown, ...args: any[]) => T;
		emitDestroy: () => void;
	};
	constructor(_options?: Record<string, unknown> | string) {
		super();
		this.asyncResource = {
			asyncId: () => 1,
			triggerAsyncId: () => 0,
			runInAsyncScope: (fn, thisArg, ...args) => fn.apply(thisArg, args),
			emitDestroy: () => {},
		};
	}
	asyncId(): number { return 1; }
	triggerAsyncId(): number { return 0; }
	emitDestroy(): void {}
}

export function createEventsModule() {
	const setMaxListeners = (n: number, ...targets: Array<{ setMaxListeners?: (n: number) => void }>) => {
		if (targets.length === 0) {
			EventEmitter.defaultMaxListeners = n;
			return;
		}
		for (const t of targets) t?.setMaxListeners?.(n);
	};
	const getEventListeners = (emitter: EventEmitter, name: string | symbol) =>
		typeof emitter?.listeners === "function" ? emitter.listeners(name) : [];
	const addAbortListener = (signal: AbortSignal, listener: () => void) => {
		if (signal.aborted) {
			queueMicrotask(listener);
			return { [Symbol.dispose]() {} };
		}
		signal.addEventListener("abort", listener, { once: true });
		return { [Symbol.dispose]() { signal.removeEventListener("abort", listener); } };
	};
	const mod = EventEmitter as unknown as Record<string, unknown>;
	mod.EventEmitter = EventEmitter;
	mod.EventEmitterAsyncResource = EventEmitterAsyncResource;
	mod.default = EventEmitter;
	mod.once = EventEmitter.once;
	mod.setMaxListeners = setMaxListeners;
	mod.getEventListeners = getEventListeners;
	mod.addAbortListener = addAbortListener;
	mod.errorMonitor = errorMonitor;
	return mod;
}
