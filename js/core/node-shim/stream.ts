// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Universal Node.js stream implementation (Stream, Readable, Writable, Duplex,
// Transform, PassThrough, pipeline, finished).

import { EventEmitter } from "./events.ts";
import { ShimBuffer, type BufferEncoding } from "./buffer.ts";

export interface Stream extends EventEmitter {
	pipe<T extends Writable>(dest: T, options?: { end?: boolean }): T;
	unpipe(dest?: Writable): this;
}

export interface StreamConstructor {
	new (): Stream;
	(this: any): void;
	readonly prototype: Stream;
}

const pipeCleanups = new WeakMap<object, Map<Writable, () => void>>();

function StreamCtor(this: any): void {
	if (this) EventEmitter.call(this);
}
StreamCtor.prototype = Object.create(EventEmitter.prototype);
StreamCtor.prototype.constructor = StreamCtor;
StreamCtor.prototype.pipe = function <T extends Writable>(this: any, dest: T, options?: { end?: boolean }): T {
	const src = this as unknown as Readable;
	const endOnFinish = options?.end !== false;
	const onData = (chunk: unknown) => {
		const ok = dest.write(chunk);
		if (!ok && typeof src.pause === "function") src.pause();
	};
	const onDrain = () => {
		if (typeof src.resume === "function") src.resume();
	};
	const onEnd = () => {
		if (endOnFinish) dest.end();
	};
	const onClose = () => {
		cleanup();
	};
	const cleanup = () => {
		src.off("data", onData);
		dest.off("drain", onDrain);
		src.off("end", onEnd);
		dest.off("close", onClose);
		pipeCleanups.get(src)?.delete(dest);
	};
	let map = pipeCleanups.get(src);
	if (!map) {
		map = new Map();
		pipeCleanups.set(src, map);
	}
	map.set(dest, cleanup);
	src.on("data", onData);
	if (typeof src.resume === "function" && src.readableFlowing !== true) {
		src.resume();
	}
	dest.on("drain", onDrain);
	src.once("end", onEnd);
	dest.once("close", onClose);
	dest.emit("pipe", src);
	return dest;
};
StreamCtor.prototype.unpipe = function (this: any, dest?: Writable): any {
	const map = pipeCleanups.get(this);
	if (!map) return this;
	if (dest) {
		const cleanup = map.get(dest);
		if (cleanup) {
			cleanup();
			dest.emit("unpipe", this);
		}
	} else {
		for (const [d, cleanup] of [...map.entries()]) {
			cleanup();
			d.emit("unpipe", this);
		}
	}
	return this;
};

export const Stream = StreamCtor as unknown as StreamConstructor;

export class Readable extends Stream {
	readable = true;
	readableEnded = false;
	readableFlowing: boolean | null = null;
	destroyed = false;
	#encoding: BufferEncoding | undefined;
	#buffer: Array<ShimBuffer | string> = [];
	#reading = false;
	#pushedEnd = false;
	#objectMode = false;
	#customRead?: (size?: number) => void;

	constructor(opts?: { read?: (this: Readable, size?: number) => void; encoding?: BufferEncoding; objectMode?: boolean }) {
		super();
		if (opts?.read) this.#customRead = opts.read.bind(this);
		if (opts?.encoding) this.#encoding = opts.encoding;
		if (opts?.objectMode) this.#objectMode = true;
	}

	get readableLength(): number {
		let total = 0;
		for (const c of this.#buffer) total += typeof c === "string" || c instanceof Uint8Array ? c.length : 1;
		return total;
	}

	get readableObjectMode(): boolean {
		return this.#objectMode;
	}

	get _readableState() {
		const self = this;
		return {
			get endEmitted() { return self.readableEnded; },
			get length() { return self.readableLength; },
			get objectMode() { return self.#objectMode; },
		};
	}

	_read(_size?: number): void {
		if (this.#customRead) this.#customRead(_size);
	}

	setEncoding(enc: BufferEncoding): this {
		this.#encoding = enc;
		return this;
	}

	push(chunk: unknown, encoding?: BufferEncoding): boolean {
		if (this.destroyed) return false;
		if (chunk === null || chunk === undefined) {
			if (!this.#pushedEnd) {
				this.#pushedEnd = true;
				if (this.readableFlowing) {
					this.#drain();
				} else if (this.#buffer.length === 0) {
					if (this.listenerCount("readable") > 0) {
						queueMicrotask(() => {
							if (!this.destroyed && !this.readableEnded) {
								this.emit("readable");
							}
						});
					} else {
						queueMicrotask(() => {
							if (this.readableFlowing !== false && !this.readableEnded && this.listenerCount("end") > 0) {
								this.#finishEnd();
							}
						});
					}
				}
			}
			return false;
		}
		let item: ShimBuffer | string;
		if (typeof chunk === "string") {
			item = this.#encoding ? chunk : ShimBuffer.from(chunk, encoding ?? "utf8");
		} else if (chunk instanceof Uint8Array) {
			const b = ShimBuffer.isBuffer(chunk) ? chunk : ShimBuffer.from(chunk);
			item = this.#encoding ? b.toString(this.#encoding) : b;
		} else {
			item = chunk as never;
		}
		this.#buffer.push(item);
		if (this.readableFlowing) {
			this.#drain();
		} else {
			this.emit("readable");
		}
		return this.#buffer.length < 16;
	}

	read(size?: number): ShimBuffer | string | null {
		if (size === 0) {
			if (this.#buffer.length === 0 && !this.#pushedEnd && !this.#reading) {
				this.#reading = true;
				try { this._read(16384); } finally { this.#reading = false; }
			}
			return null;
		}
		if (this.#buffer.length === 0 && !this.#pushedEnd && !this.#reading) {
			this.#reading = true;
			try { this._read(size ?? 16384); } finally { this.#reading = false; }
		}
		if (this.#buffer.length === 0) {
			if (this.#pushedEnd && !this.readableEnded) this.#finishEnd();
			return null;
		}
		if (size === undefined) {
			if (this.#buffer.length === 1) {
				const c = this.#buffer.shift()!;
				if (this.#pushedEnd && !this.readableEnded) queueMicrotask(() => this.#finishEnd());
				return c;
			}
			const first = this.#buffer[0];
			if (typeof first === "string") {
				const s = this.#buffer.join("");
				this.#buffer.length = 0;
				if (this.#pushedEnd && !this.readableEnded) queueMicrotask(() => this.#finishEnd());
				return s;
			}
			const b = ShimBuffer.concat(this.#buffer as Uint8Array[]);
			this.#buffer.length = 0;
			if (this.#pushedEnd && !this.readableEnded) queueMicrotask(() => this.#finishEnd());
			return b;
		}
		if (this.#objectMode) {
			const c = this.#buffer.shift()!;
			if (this.#pushedEnd && this.#buffer.length === 0 && !this.readableEnded) queueMicrotask(() => this.#finishEnd());
			return c;
		}
		const total = this.readableLength;
		if (total < size && !this.#pushedEnd) {
			return null;
		}
		const want = Math.min(size, total);
		const first = this.#buffer[0];
		if (typeof first === "string") {
			let out = "";
			let rem = want;
			while (rem > 0 && this.#buffer.length > 0) {
				const head = this.#buffer[0] as string;
				if (head.length <= rem) {
					out += head;
					rem -= head.length;
					this.#buffer.shift();
				} else {
					out += head.slice(0, rem);
					this.#buffer[0] = head.slice(rem);
					rem = 0;
				}
			}
			if (this.#pushedEnd && this.#buffer.length === 0 && !this.readableEnded) queueMicrotask(() => this.#finishEnd());
			return out;
		}
		if (first instanceof Uint8Array && first.length === want) {
			const c = this.#buffer.shift()! as ShimBuffer;
			if (this.#pushedEnd && this.#buffer.length === 0 && !this.readableEnded) queueMicrotask(() => this.#finishEnd());
			return c;
		}
		if (first instanceof Uint8Array && first.length > want) {
			const out = ShimBuffer.from(first.subarray(0, want));
			this.#buffer[0] = ShimBuffer.from(first.subarray(want));
			return out;
		}
		const parts: Uint8Array[] = [];
		let rem = want;
		while (rem > 0 && this.#buffer.length > 0) {
			const head = this.#buffer[0] as Uint8Array;
			if (head.length <= rem) {
				parts.push(head);
				rem -= head.length;
				this.#buffer.shift();
			} else {
				parts.push(head.subarray(0, rem));
				this.#buffer[0] = ShimBuffer.from(head.subarray(rem));
				rem = 0;
			}
		}
		const out = ShimBuffer.concat(parts, want);
		if (this.#pushedEnd && this.#buffer.length === 0 && !this.readableEnded) queueMicrotask(() => this.#finishEnd());
		return out;
	}

	#finishEnd(): void {
		if (this.readableEnded) return;
		this.readableEnded = true;
		this.readable = false;
		this.emit("end");
	}

	#drain(): void {
		while (this.readableFlowing && this.#buffer.length > 0 && !this.destroyed) {
			const chunk = this.#buffer.shift()!;
			this.emit("data", chunk);
		}
		if (this.readableFlowing && !this.#pushedEnd && !this.#reading && !this.destroyed) {
			this.#reading = true;
			try { this._read(16384); } finally { this.#reading = false; }
		}
		if (this.readableFlowing && this.#pushedEnd && this.#buffer.length === 0 && !this.readableEnded) {
			this.#finishEnd();
		}
	}

	unshift(chunk: unknown): void {
		if (chunk === null || chunk === undefined) return;
		this.#buffer.unshift(chunk as ShimBuffer | string);
		if (this.readableFlowing) queueMicrotask(() => this.#drain());
	}

	resume(): this {
		this.readableFlowing = true;
		queueMicrotask(() => this.#drain());
		return this;
	}

	pause(): this {
		this.readableFlowing = false;
		this.emit("pause");
		return this;
	}

	isPaused(): boolean {
		return this.readableFlowing === false;
	}

	override on(event: string | symbol, listener: (...args: any[]) => void): this {
		super.on(event, listener);
		if (event === "data" && this.readableFlowing !== false) {
			this.resume();
		} else if (event === "readable") {
			this.readableFlowing = false;
			if (this.#buffer.length > 0 || (this.#pushedEnd && !this.readableEnded)) {
				queueMicrotask(() => {
					if (!this.destroyed && this.listenerCount("readable") > 0) {
						this.emit("readable");
					}
				});
			}
		}
		return this;
	}

	override removeListener(event: string | symbol, listener: (...args: any[]) => void): this {
		super.removeListener(event, listener);
		if (event === "readable" && this.listenerCount("readable") === 0 && this.readableFlowing === false) {
			if (this.listenerCount("data") > 0) this.resume();
			else this.readableFlowing = null;
		}
		return this;
	}

	destroy(err?: Error): this {
		if (this.destroyed) return this;
		this.destroyed = true;
		this.readable = false;
		if (err) queueMicrotask(() => this.emit("error", err));
		queueMicrotask(() => this.emit("close"));
		return this;
	}

	async *[Symbol.asyncIterator](): AsyncIterableIterator<ShimBuffer | string> {
		const queue: Array<ShimBuffer | string> = [];
		let done = false;
		let err: unknown;
		let wake: (() => void) | undefined;
		const notify = () => { const w = wake; wake = undefined; w?.(); };

		const onData = (c: ShimBuffer | string) => { queue.push(c); notify(); };
		const onEnd = () => { done = true; notify(); };
		const onErr = (e: unknown) => { err = e; done = true; notify(); };
		this.on("data", onData);
		this.once("end", onEnd);
		this.once("error", onErr);
		try {
			while (!done || queue.length > 0) {
				if (queue.length > 0) {
					yield queue.shift()!;
					continue;
				}
				await new Promise<void>((r) => { wake = r; });
			}
			if (err !== undefined) throw err;
		} finally {
			this.off("data", onData);
			this.off("end", onEnd);
			this.off("error", onErr);
		}
	}

	static from(iterable: Iterable<unknown> | AsyncIterable<unknown>): Readable {
		const r = new Readable();
		void (async () => {
			try {
				for await (const chunk of iterable as AsyncIterable<unknown>) {
					r.push(chunk);
				}
				r.push(null);
			} catch (e) {
				r.destroy(e as Error);
			}
		})();
		return r;
	}
}

export class Writable extends Stream {
	writable = true;
	writableEnded = false;
	writableFinished = false;
	writableNeedDrain = false;
	writableLength = 0;
	destroyed = false;
	#errorEmitted = false;
	#objectMode = false;
	#customWrite?: (chunk: unknown, enc: BufferEncoding, cb: (err?: Error | null) => void) => void;
	#customFinal?: (cb: (err?: Error | null) => void) => void;

	constructor(opts?: {
		write?: (this: Writable, chunk: unknown, enc: BufferEncoding, cb: (err?: Error | null) => void) => void;
		final?: (this: Writable, cb: (err?: Error | null) => void) => void;
		objectMode?: boolean;
	}) {
		super();
		if (opts?.write) this.#customWrite = opts.write.bind(this);
		if (opts?.final) this.#customFinal = opts.final.bind(this);
		if (opts?.objectMode) this.#objectMode = true;
	}

	get writableObjectMode(): boolean { return this.#objectMode; }

	get _writableState() {
		const self = this;
		return {
			get errorEmitted() { return self.#errorEmitted; },
			get finished() { return self.writableFinished; },
			get length() { return self.writableLength; },
			get needDrain() { return self.writableNeedDrain; },
			get objectMode() { return self.#objectMode; },
		};
	}

	override emit(event: string | symbol, ...args: any[]): boolean {
		if (event === "error") this.#errorEmitted = true;
		return super.emit(event, ...args);
	}

	_write(chunk: unknown, encoding: BufferEncoding, cb: (err?: Error | null) => void): void {
		if (this.#customWrite) this.#customWrite(chunk, encoding, cb);
		else cb();
	}

	_final(cb: (err?: Error | null) => void): void {
		if (this.#customFinal) this.#customFinal(cb);
		else cb();
	}

	write(chunk: unknown, encoding?: BufferEncoding | ((err?: Error | null) => void), cb?: (err?: Error | null) => void): boolean {
		let enc: BufferEncoding = "utf8";
		let callback: ((err?: Error | null) => void) | undefined = cb;
		if (typeof encoding === "function") {
			callback = encoding;
		} else if (encoding) {
			enc = encoding;
		}
		if (this.writableEnded || this.destroyed) {
			const err = new Error("write after end");
			callback?.(err);
			return false;
		}
		const buf = typeof chunk === "string"
			? ShimBuffer.from(chunk, enc)
			: chunk instanceof Uint8Array
				? (ShimBuffer.isBuffer(chunk) ? chunk : ShimBuffer.from(chunk))
				: chunk;
		let ok = true;
		this._write(buf, enc, (err) => {
			if (err) {
				ok = false;
				callback?.(err);
				this.emit("error", err);
			} else {
				callback?.(null);
			}
		});
		return ok;
	}

	end(chunk?: unknown, encoding?: BufferEncoding | (() => void), cb?: () => void): this {
		let callback: (() => void) | undefined = cb;
		let enc: BufferEncoding | undefined;
		if (typeof chunk === "function") {
			callback = chunk as () => void;
			chunk = undefined;
		} else if (typeof encoding === "function") {
			callback = encoding;
		} else {
			enc = encoding;
		}
		if (chunk !== undefined) this.write(chunk, enc);
		if (!this.writableEnded) {
			this.writableEnded = true;
			this._final((err) => {
				if (err) this.emit("error", err);
				this.writable = false;
				this.writableFinished = true;
				callback?.();
				this.emit("finish");
			});
		} else {
			callback?.();
		}
		return this;
	}

	cork(): void {}
	uncork(): void {}

	destroy(err?: Error): this {
		if (this.destroyed) return this;
		this.destroyed = true;
		this.writable = false;
		if (err) queueMicrotask(() => this.emit("error", err));
		queueMicrotask(() => this.emit("close"));
		return this;
	}
}

export class Duplex extends Readable {
	writable = true;
	writableEnded = false;
	writableFinished = false;
	writableNeedDrain = false;
	writableLength = 0;
	#errorEmitted = false;
	#writableObjectMode = false;
	#customWrite?: (chunk: unknown, enc: BufferEncoding, cb: (err?: Error | null) => void) => void;
	#customFinal?: (cb: (err?: Error | null) => void) => void;

	constructor(opts?: {
		read?: (this: Duplex, size?: number) => void;
		write?: (this: Duplex, chunk: unknown, enc: BufferEncoding, cb: (err?: Error | null) => void) => void;
		final?: (this: Duplex, cb: (err?: Error | null) => void) => void;
		encoding?: BufferEncoding;
		objectMode?: boolean;
		writableObjectMode?: boolean;
	}) {
		super(opts as { read?: (this: Readable, size?: number) => void; encoding?: BufferEncoding; objectMode?: boolean });
		if (opts?.write) this.#customWrite = opts.write.bind(this);
		if (opts?.final) this.#customFinal = opts.final.bind(this);
		if (opts?.objectMode || opts?.writableObjectMode) this.#writableObjectMode = true;
	}

	get writableObjectMode(): boolean { return this.#writableObjectMode; }

	get _writableState() {
		const self = this;
		return {
			get errorEmitted() { return self.#errorEmitted; },
			get finished() { return self.writableFinished; },
			get length() { return self.writableLength; },
			get needDrain() { return self.writableNeedDrain; },
			get objectMode() { return self.#writableObjectMode; },
		};
	}

	override emit(event: string | symbol, ...args: any[]): boolean {
		if (event === "error") this.#errorEmitted = true;
		return super.emit(event, ...args);
	}

	_write(chunk: unknown, encoding: BufferEncoding, cb: (err?: Error | null) => void): void {
		if (this.#customWrite) this.#customWrite(chunk, encoding, cb);
		else cb();
	}

	_final(cb: (err?: Error | null) => void): void {
		if (this.#customFinal) this.#customFinal(cb);
		else cb();
	}

	write(chunk: unknown, encoding?: BufferEncoding | ((err?: Error | null) => void), cb?: (err?: Error | null) => void): boolean {
		let enc: BufferEncoding = "utf8";
		let callback: ((err?: Error | null) => void) | undefined = cb;
		if (typeof encoding === "function") callback = encoding;
		else if (encoding) enc = encoding;
		if (this.writableEnded || this.destroyed) {
			callback?.(new Error("write after end"));
			return false;
		}
		const buf = typeof chunk === "string"
			? ShimBuffer.from(chunk, enc)
			: chunk instanceof Uint8Array
				? (ShimBuffer.isBuffer(chunk) ? chunk : ShimBuffer.from(chunk))
				: chunk;
		this._write(buf, enc, (err) => {
			if (err) {
				callback?.(err);
				this.emit("error", err);
			} else {
				callback?.(null);
			}
		});
		return true;
	}

	end(chunk?: unknown, encoding?: BufferEncoding | (() => void), cb?: () => void): this {
		let callback: (() => void) | undefined = cb;
		let enc: BufferEncoding | undefined;
		if (typeof chunk === "function") {
			callback = chunk as () => void;
			chunk = undefined;
		} else if (typeof encoding === "function") {
			callback = encoding;
		} else {
			enc = encoding;
		}
		if (chunk !== undefined) this.write(chunk, enc);
		if (!this.writableEnded) {
			this.writableEnded = true;
			this._final((err) => {
				if (err) this.emit("error", err);
				this.writable = false;
				this.writableFinished = true;
				callback?.();
				this.emit("finish");
			});
		} else {
			callback?.();
		}
		return this;
	}

	cork(): void {}
	uncork(): void {}
}

export class Transform extends Duplex {
	#customTransform?: (chunk: unknown, enc: BufferEncoding, cb: (err?: Error | null, data?: unknown) => void) => void;
	#customFlush?: (cb: (err?: Error | null, data?: unknown) => void) => void;

	constructor(opts?: {
		transform?: (this: Transform, chunk: unknown, enc: BufferEncoding, cb: (err?: Error | null, data?: unknown) => void) => void;
		flush?: (this: Transform, cb: (err?: Error | null, data?: unknown) => void) => void;
	}) {
		super();
		if (opts?.transform) this.#customTransform = opts.transform.bind(this);
		if (opts?.flush) this.#customFlush = opts.flush.bind(this);
	}

	_transform(chunk: unknown, encoding: BufferEncoding, cb: (err?: Error | null, data?: unknown) => void): void {
		if (this.#customTransform) this.#customTransform(chunk, encoding, cb);
		else cb(null, chunk);
	}

	_flush(cb: (err?: Error | null, data?: unknown) => void): void {
		if (this.#customFlush) this.#customFlush(cb);
		else cb();
	}

	override _write(chunk: unknown, encoding: BufferEncoding, cb: (err?: Error | null) => void): void {
		this._transform(chunk, encoding, (err, data) => {
			if (data !== undefined && data !== null) this.push(data);
			cb(err);
		});
	}

	override _final(cb: (err?: Error | null) => void): void {
		this._flush((err, data) => {
			if (data !== undefined && data !== null) this.push(data);
			this.push(null);
			cb(err);
		});
	}
}

export class PassThrough extends Transform {}

export function finished(stream: Stream, optsOrCb: unknown, maybeCb?: (err?: Error | null) => void): () => void {
	const opts = (typeof optsOrCb === "object" && optsOrCb !== null ? optsOrCb : {}) as {
		readable?: boolean;
		writable?: boolean;
	};
	const cb = typeof optsOrCb === "function" ? (optsOrCb as (err?: Error | null) => void) : maybeCb!;
	const s = stream as unknown as Record<string, unknown>;
	const watchReadable = opts.readable !== false && ("readable" in s || "readableEnded" in s);
	const watchWritable = opts.writable !== false && ("writable" in s || "writableFinished" in s);
	let settled = false;
	const done = (err?: Error | null) => {
		if (settled) return;
		settled = true;
		cleanup();
		cb(err);
	};
	const checkDone = () => {
		const rDone = !watchReadable || Boolean(s.readableEnded);
		const wDone = !watchWritable || Boolean(s.writableFinished);
		if (rDone && wDone) done();
	};
	const onEnd = () => { if (watchReadable) checkDone(); };
	const onFinish = () => { if (watchWritable) checkDone(); };
	const onClose = () => done();
	const onError = (e: Error) => done(e);
	const cleanup = () => {
		stream.off("end", onEnd);
		stream.off("finish", onFinish);
		stream.off("close", onClose);
		stream.off("error", onError);
	};
	if (s.destroyed || ((!watchReadable || s.readableEnded) && (!watchWritable || s.writableFinished))) {
		queueMicrotask(() => done());
		return cleanup;
	}
	if (watchReadable) stream.on("end", onEnd);
	if (watchWritable) stream.on("finish", onFinish);
	stream.once("close", onClose);
	stream.once("error", onError);
	return cleanup;
}

export function pipeline(...args: unknown[]): unknown {
	const cb = typeof args[args.length - 1] === "function" ? (args.pop() as (err?: Error | null) => void) : undefined;
	const streams = args as Stream[];
	let failed = false;
	const onError = (err: Error) => {
		if (failed) return;
		failed = true;
		for (const s of streams) (s as Readable).destroy?.();
		cb?.(err);
	};
	for (let i = 0; i < streams.length; i++) {
		streams[i]!.on("error", onError);
		if (i > 0) streams[i - 1]!.pipe(streams[i] as unknown as Writable);
	}
	const last = streams[streams.length - 1]!;
	if (cb) finished(last, (err?: Error | null) => { if (!failed) cb(err); });
	return last;
}

export function createStreamModule() {
	const promises = {
		finished: (stream: Stream) => new Promise<void>((res, rej) => { finished(stream, (e?: Error | null) => e ? rej(e) : res()); }),
		pipeline: (...streams: Stream[]) => new Promise<void>((res, rej) => { pipeline(...streams, (e?: Error | null) => e ? rej(e) : res()); }),
	};
	const mod = Stream as unknown as Record<string, unknown>;
	mod.Stream = Stream;
	mod.Readable = Readable;
	mod.Writable = Writable;
	mod.Duplex = Duplex;
	mod.Transform = Transform;
	mod.PassThrough = PassThrough;
	mod.pipeline = pipeline;
	mod.finished = finished;
	mod.promises = promises;
	mod.default = mod;
	return mod;
}
