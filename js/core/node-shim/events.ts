// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js EventEmitter implementation.

type Listener = (...args: any[]) => void;
interface WrappedListener extends Listener {
	listener?: Listener;
}

export const errorMonitor = Symbol("events.errorMonitor");

export class EventEmitter {
	static defaultMaxListeners = 10;
	static errorMonitor = errorMonitor;

	#events = new Map<string | symbol, Listener[]>();
	#maxListeners: number | undefined;

	setMaxListeners(n: number): this {
		this.#maxListeners = n;
		return this;
	}

	getMaxListeners(): number {
		return this.#maxListeners ?? EventEmitter.defaultMaxListeners;
	}

	addListener(event: string | symbol, listener: Listener): this {
		return this.on(event, listener);
	}

	on(event: string | symbol, listener: Listener): this {
		if (this.#events.has("newListener")) {
			this.emit("newListener", event, (listener as WrappedListener).listener ?? listener);
		}
		let list = this.#events.get(event);
		if (!list) {
			list = [];
			this.#events.set(event, list);
		}
		list.push(listener);
		return this;
	}

	prependListener(event: string | symbol, listener: Listener): this {
		if (this.#events.has("newListener")) {
			this.emit("newListener", event, (listener as WrappedListener).listener ?? listener);
		}
		let list = this.#events.get(event);
		if (!list) {
			list = [];
			this.#events.set(event, list);
		}
		list.unshift(listener);
		return this;
	}

	once(event: string | symbol, listener: Listener): this {
		const wrapped: WrappedListener = (...args: any[]) => {
			this.removeListener(event, wrapped);
			listener.apply(this, args);
		};
		wrapped.listener = listener;
		return this.on(event, wrapped);
	}

	prependOnceListener(event: string | symbol, listener: Listener): this {
		const wrapped: WrappedListener = (...args: any[]) => {
			this.removeListener(event, wrapped);
			listener.apply(this, args);
		};
		wrapped.listener = listener;
		return this.prependListener(event, wrapped);
	}

	off(event: string | symbol, listener: Listener): this {
		return this.removeListener(event, listener);
	}

	removeListener(event: string | symbol, listener: Listener): this {
		const list = this.#events.get(event);
		if (!list) return this;
		for (let i = list.length - 1; i >= 0; i--) {
			const fn = list[i] as WrappedListener;
			if (fn === listener || fn.listener === listener) {
				list.splice(i, 1);
				if (list.length === 0) this.#events.delete(event);
				if (this.#events.has("removeListener")) {
					this.emit("removeListener", event, fn.listener ?? fn);
				}
				break;
			}
		}
		return this;
	}

	removeAllListeners(event?: string | symbol): this {
		if (event === undefined) {
			for (const k of [...this.#events.keys()]) {
				if (k !== "removeListener") this.removeAllListeners(k);
			}
			this.#events.clear();
		} else {
			const list = this.#events.get(event);
			if (list) {
				this.#events.delete(event);
				if (this.#events.has("removeListener")) {
					for (const fn of [...list].reverse()) {
						this.emit("removeListener", event, (fn as WrappedListener).listener ?? fn);
					}
				}
			}
		}
		return this;
	}

	emit(event: string | symbol, ...args: any[]): boolean {
		if (event === "error") {
			const monitors = this.#events.get(errorMonitor);
			if (monitors) for (const m of [...monitors]) m.apply(this, args);
		}
		const list = this.#events.get(event);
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
	}

	listeners(event: string | symbol): Listener[] {
		const list = this.#events.get(event);
		return list ? list.map((fn) => (fn as WrappedListener).listener ?? fn) : [];
	}

	rawListeners(event: string | symbol): Listener[] {
		const list = this.#events.get(event);
		return list ? [...list] : [];
	}

	listenerCount(event: string | symbol): number {
		return this.#events.get(event)?.length ?? 0;
	}

	eventNames(): Array<string | symbol> {
		return [...this.#events.keys()];
	}

	static once(emitter: EventEmitter, name: string | symbol): Promise<any[]> {
		return new Promise((resolve, reject) => {
			const onEvent = (...args: any[]) => {
				if (name !== "error") emitter.removeListener("error", onError);
				resolve(args);
			};
			const onError = (err: unknown) => {
				emitter.removeListener(name, onEvent);
				reject(err);
			};
			emitter.once(name, onEvent);
			if (name !== "error") emitter.once("error", onError);
		});
	}
}

export function createEventsModule() {
	const setMaxListeners = (n: number, ...targets: Array<{ setMaxListeners?: (n: number) => void }>) => {
		if (targets.length === 0) {
			EventEmitter.defaultMaxListeners = n;
			return;
		}
		for (const t of targets) t?.setMaxListeners?.(n);
	};
	const mod = EventEmitter as unknown as Record<string, unknown>;
	mod.EventEmitter = EventEmitter;
	mod.default = EventEmitter;
	mod.once = EventEmitter.once;
	mod.setMaxListeners = setMaxListeners;
	mod.errorMonitor = errorMonitor;
	return mod;
}
