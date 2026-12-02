// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// kwdax host side: DAX-backed block devices inside memory64 linear memory
// (drivers/block/kwdax.c).
//
// Each DAX device occupies a slice of the kernel's Wasm memory64 linear memory
// at physBase >= 4 GiB (guest RAM stays below 4 GiB so WASI preview-1 pointers
// stay 32-bit). The guest kernel maps the window with ZONE_DEVICE / FS_DAX so
// filesystems (e.g. XFS with -o dax=always) and user mmap() access the window
// directly without page-cache copies.
//
// Control operations (commit / unmap / resize) cross via non-suspending imports
// in module "unkernel" and complete either synchronously (return <= 0) or
// asynchronously (return 1, later reaped via wasm_driver_dax_reap() after
// WASM_IRQ_DAX).

import type { MaybePromise } from "./block.ts";
import type { Kernel } from "./kernel.ts";

export const IRQ_DAX = 15;
export const DAX_F_RO = 1;

/** Default starting physical address for DAX windows (4 GiB, above WASI 32-bit range). */
export const DAX_DEFAULT_BASE = 4 * 1024 * 1024 * 1024;
/** Linux SPARSEMEM section size on arch/wasm (128 MiB): each window aligns to it. */
export const DAX_SECTION_SIZE = 128 * 1024 * 1024;

const MAX_DEVS = 16;
const PAGE_SIZE = 4096;
const WASM_PAGE_SIZE = 65536;
const EIO = 5;
const ENODEV = 19;
const EINVAL = 22;
const EROFS = 30;

export interface DaxMemoryLayout {
	/** Byte length of guest RAM below the DAX window(s); backends with a PROT_NONE hole may guard [ramBytes, physBase). */
	ramBytes?: number;
	/** Byte offset where guest RAM ends and the DAX region begins (first device's physBase). */
	ramLimit: number;
	/** Physical base address of this device's window in Wasm linear memory. */
	physBase: number;
	/** Byte length of this device's DAX window. */
	windowLen: number;
	/** End byte offset of the DAX region (max of physBase + windowLen across attached devices). */
	totalBytes: number;
}

export interface DaxDevice {
	/** Physical base address in Wasm linear memory (default: auto-placed >= 4 GiB, 128 MiB aligned). */
	physBase?: number;
	/** Total DAX window size in bytes (ceiling for online resize; multiple of pageSize). */
	windowLen: number;
	/** Current logical disk size in bytes (<= windowLen, multiple of pageSize). */
	diskSize: number;
	/** Host page / discard alignment in bytes (default 4096, power of two >= 4096). */
	pageSize?: number;
	/** Attach read-only (writes/unmaps fail with EROFS). */
	readOnly?: boolean;
	/** Optionally supply an externally-backed memory64 WebAssembly.Memory (e.g. native DAX backend). */
	createMemory?(ramBytes: number, totalBytes: number, shared: boolean): WebAssembly.Memory | undefined;
	/** Called once after Wasm memory is created and instantiated (before kernel entry) to attach instrumentation. */
	attachMemory?(memory: WebAssembly.Memory, layout: DaxMemoryLayout): void;
	/** Called once after Wasm memory is allocated to populate initial bytes into `window`. */
	attach?(window: Uint8Array): void;
	/** Persist written bytes of `window.subarray(0, diskSize)` to durable backing storage. */
	commit?(window: Uint8Array, diskSize: number): MaybePromise<void>;
	/** Discard `[off, off + len)` in backing storage (device handles zeroing `window` as appropriate). */
	unmap?(window: Uint8Array, off: number, len: number): MaybePromise<void>;
	/** Grow the backing store to `newSize` bytes (<= windowLen). */
	resize?(newSize: number, window: Uint8Array): void;
	/** Release host resources when the kernel exits. */
	close?(): void;
}

export interface DaxStats {
	commits: number;
	unmaps: number;
	resizes: number;
	async: number;
}

/** Host-side geometry of one DAX device saved in a machine snapshot (snapshot.ts). */
export interface DaxDeviceSnapshot {
	physBase: number;
	windowLen: number;
	diskSize: number;
	pageSize: number;
	readOnly: boolean;
}

interface DaxEntry {
	device: DaxDevice;
	physBase: number;
	windowLen: number;
	pageSize: number;
	flags: number;
}

interface DaxDone {
	tag: bigint;
	status: number;
}

function alignUp(n: number, align: number): number {
	return Math.ceil(n / align) * align;
}

function isPowerOf2(n: number): boolean {
	return n > 0 && (n & (n - 1)) === 0;
}

/** In-memory DAX disk (optionally seeded from an initial byte image). */
export class MemoryDaxDisk implements DaxDevice {
	physBase?: number;
	windowLen: number;
	diskSize: number;
	pageSize: number;
	readOnly: boolean;
	#initial: Uint8Array | null;
	#window: Uint8Array | null = null;

	constructor(opts: {
		diskSize: number;
		windowLen?: number;
		physBase?: number;
		pageSize?: number;
		readOnly?: boolean;
		initial?: Uint8Array;
	}) {
		this.pageSize = opts.pageSize ?? PAGE_SIZE;
		this.diskSize = opts.diskSize;
		this.windowLen = opts.windowLen ?? Math.max(opts.diskSize, DAX_SECTION_SIZE);
		this.physBase = opts.physBase;
		this.readOnly = !!opts.readOnly;
		this.#initial = opts.initial ?? null;
	}

	attach(window: Uint8Array): void {
		this.#window = window;
		if (this.#initial) {
			window.set(this.#initial.subarray(0, Math.min(this.#initial.byteLength, this.diskSize)), 0);
			this.#initial = null;
		}
	}

	/** Current view of the live DAX window bytes (once attached). */
	view(): Uint8Array | null {
		return this.#window ? this.#window.subarray(0, this.diskSize) : null;
	}
}

export class DaxHost {
	k: Kernel;
	entries: DaxEntry[];
	done: DaxDone[] = [];
	inflight = 0;
	changedMask = 0;
	stats: DaxStats = { commits: 0, unmaps: 0, resizes: 0, async: 0 };
	#memory: WebAssembly.Memory | null = null;

	constructor(kernel: Kernel, devices: DaxDevice[] = []) {
		this.k = kernel;
		this.entries = [];
		let cursor = DAX_DEFAULT_BASE;
		for (const dev of devices.slice(0, MAX_DEVS)) {
			const pageSize = dev.pageSize ?? PAGE_SIZE;
			if (pageSize < PAGE_SIZE || !isPowerOf2(pageSize))
				throw new Error(`dax: pageSize ${pageSize} must be a power of two >= ${PAGE_SIZE}`);
			if (dev.windowLen <= 0 || dev.windowLen % pageSize !== 0)
				throw new Error(`dax: windowLen ${dev.windowLen} must be a positive multiple of ${pageSize}`);
			if (dev.diskSize <= 0 || dev.diskSize > dev.windowLen || dev.diskSize % pageSize !== 0)
				throw new Error(`dax: diskSize ${dev.diskSize} must be in (0, ${dev.windowLen}] and a multiple of ${pageSize}`);
			const physBase = dev.physBase ?? cursor;
			if (physBase < DAX_DEFAULT_BASE || physBase % PAGE_SIZE !== 0)
				throw new Error(`dax: physBase 0x${physBase.toString(16)} must be page-aligned and >= 4 GiB`);
			const flags = dev.readOnly ? DAX_F_RO : 0;
			this.entries.push({ device: dev, physBase, windowLen: dev.windowLen, pageSize, flags });
			cursor = Math.max(cursor, alignUp(physBase + dev.windowLen, DAX_SECTION_SIZE));
		}
	}

	get enabled(): boolean {
		return this.entries.length > 0;
	}

	/** Total Wasm linear memory bytes required to hold `ramBytes` plus all DAX windows. */
	requiredBytes(ramBytes: number): number {
		let end = ramBytes;
		for (const e of this.entries) {
			if (ramBytes > e.physBase)
				throw new Error(`dax: guest RAM (${ramBytes} bytes) overlaps DAX window at 0x${e.physBase.toString(16)}`);
			end = Math.max(end, e.physBase + e.windowLen);
		}
		return alignUp(end, WASM_PAGE_SIZE);
	}

	/** Allow a DAX device (e.g. a native backend) to supply the memory64 WebAssembly.Memory. */
	createMemory(ramBytes: number, totalBytes: number, shared: boolean): WebAssembly.Memory | undefined {
		let mem: WebAssembly.Memory | undefined;
		for (const e of this.entries) {
			const created = e.device.createMemory?.(ramBytes, totalBytes, shared);
			if (created) {
				if (mem) throw new Error("dax: multiple devices cannot each supply a WebAssembly.Memory");
				mem = created;
			}
		}
		return mem;
	}

	/** Bind the allocated Wasm memory and let each DAX device attach instrumentation / populate initial bytes. */
	attach(memory: WebAssembly.Memory, ramBytes?: number): void {
		this.#memory = memory;
		const ramLimit = this.entries.length ? Math.min(...this.entries.map((e) => e.physBase)) : 0;
		const totalBytes = this.entries.length
			? Math.max(...this.entries.map((e) => e.physBase + e.windowLen))
			: memory.buffer.byteLength;
		for (let i = 0; i < this.entries.length; i++) {
			const e = this.entries[i]!;
			e.device.attachMemory?.(memory, {
				...(ramBytes !== undefined ? { ramBytes } : {}),
				ramLimit,
				physBase: e.physBase,
				windowLen: e.windowLen,
				totalBytes,
			});
			if (e.device.attach) e.device.attach(this.window(i));
		}
	}

	/** Live Uint8Array view of DAX window `idx` (empty view when an attachMemory backend keeps DAX outside memory.buffer). */
	window(idx: number): Uint8Array {
		const e = this.entries[idx];
		if (!e || !this.#memory) throw new Error(`dax: device ${idx} is not attached`);
		const buf = this.#memory.buffer;
		if (e.physBase + e.windowLen > buf.byteLength) {
			if (e.device.attachMemory) return new Uint8Array(0);
			throw new RangeError(`dax: window [${e.physBase}, ${e.physBase + e.windowLen}) exceeds memory.buffer (${buf.byteLength})`);
		}
		return new Uint8Array(buf, e.physBase, e.windowLen);
	}

	/**
	 * Grow device `idx` online to `newSize` bytes (up to `windowLen`) and raise
	 * WASM_IRQ_DAX so the guest calls set_capacity_and_notify().
	 */
	resize(idx: number, newSize: number): void {
		const e = this.entries[idx];
		if (!e) throw new Error(`dax: no device ${idx}`);
		if (newSize <= e.device.diskSize || newSize > e.windowLen || newSize % e.pageSize !== 0)
			throw new Error(`dax: invalid resize ${newSize} for kwdax${idx} (current ${e.device.diskSize}, window ${e.windowLen}, page ${e.pageSize})`);
		const win = this.window(idx);
		const oldSize = e.device.diskSize;
		if (!e.device.resize && win.byteLength >= newSize) win.fill(0, oldSize, newSize);
		e.device.diskSize = newSize;
		e.device.resize?.(newSize, win);
		this.changedMask |= 1 << idx;
		this.stats.resizes++;
		this.raise();
	}

	/** Geometry of all configured DAX devices for machine snapshots (snapshot.ts). */
	saveState(): DaxDeviceSnapshot[] {
		return this.entries.map((e) => ({
			physBase: e.physBase,
			windowLen: e.windowLen,
			diskSize: e.device.diskSize,
			pageSize: e.pageSize,
			readOnly: (e.flags & DAX_F_RO) !== 0,
		}));
	}

	/** Commit all writable DAX devices synchronously or await async commits (e.g. for snapshots). */
	commitAll(): Promise<void> {
		if (!this.#memory) return Promise.resolve();
		const waits: Promise<void>[] = [];
		for (let i = 0; i < this.entries.length; i++) {
			const e = this.entries[i]!;
			if (e.device.readOnly || !e.device.commit) continue;
			try {
				const r = e.device.commit(this.window(i), e.device.diskSize);
				if (r instanceof Promise) waits.push(r);
			} catch (err) {
				return Promise.reject(err);
			}
		}
		return waits.length ? Promise.all(waits).then(() => {}) : Promise.resolve();
	}

	close(): void {
		for (const e of this.entries) {
			try { e.device.close?.(); } catch {}
		}
		this.#memory = null;
	}

	raise(): void {
		const k = this.k;
		if (k.irqAddr === undefined) return;
		k.setIrqBits(1 << IRQ_DAX);
		k.wake();
	}

	#finishAsync(tag: bigint, p: Promise<void>, label: string): number {
		this.stats.async++;
		this.inflight++;
		p.then(() => 0, (err) => {
			this.k.log(`[host] dax: ${label}: ${(err as Error)?.message ?? err}`);
			return -EIO;
		}).then((status) => {
			this.inflight--;
			this.done.push({ tag, status });
			this.raise();
		});
		return 1;
	}

	imports(): Record<string, unknown> {
		const h = this;
		return {
			wasm_driver_dax_info(idx: number, info: bigint): number {
				const e = h.entries[idx];
				if (!e) return -ENODEV;
				const dv = h.k.dv();
				const p = Number(info);
				dv.setBigUint64(p, BigInt(e.physBase), true);
				dv.setBigUint64(p + 8, BigInt(e.windowLen), true);
				dv.setBigUint64(p + 16, BigInt(e.device.diskSize), true);
				dv.setUint32(p + 24, e.pageSize, true);
				dv.setUint32(p + 28, e.flags, true);
				return 0;
			},
			wasm_driver_dax_commit(idx: number, tag: bigint): number {
				const e = h.entries[idx];
				if (!e) return -ENODEV;
				h.stats.commits++;
				if (e.device.readOnly || !e.device.commit) return 0;
				try {
					const r = e.device.commit(h.window(idx), e.device.diskSize);
					if (r instanceof Promise) return h.#finishAsync(tag, r, `kwdax${idx} commit`);
					return 0;
				} catch (err) {
					h.k.log(`[host] dax: kwdax${idx} commit: ${(err as Error)?.message ?? err}`);
					return -EIO;
				}
			},
			wasm_driver_dax_unmap(idx: number, off: bigint, len: bigint, tag: bigint): number {
				const e = h.entries[idx];
				if (!e) return -ENODEV;
				if (e.device.readOnly) return -EROFS;
				const o = Number(off), l = Number(len);
				if (o < 0 || l < 0 || o + l > e.device.diskSize) return -EINVAL;
				h.stats.unmaps++;
				const win = h.window(idx);
				if (!e.device.unmap) {
					if (win.byteLength >= o + l) win.fill(0, o, o + l);
					return 0;
				}
				try {
					const r = e.device.unmap(win, o, l);
					if (r instanceof Promise) return h.#finishAsync(tag, r, `kwdax${idx} unmap @${o}+${l}`);
					return 0;
				} catch (err) {
					h.k.log(`[host] dax: kwdax${idx} unmap @${o}+${l}: ${(err as Error)?.message ?? err}`);
					return -EIO;
				}
			},
			wasm_driver_dax_reap(donePtr: bigint): number {
				const item = h.done.shift();
				if (!item) return 0;
				const dv = h.k.dv();
				const p = Number(donePtr);
				dv.setBigUint64(p, item.tag, true);
				dv.setInt32(p + 8, item.status, true);
				dv.setUint32(p + 12, 0, true);
				return 1;
			},
			wasm_driver_dax_changed(): number {
				const mask = h.changedMask;
				h.changedMask = 0;
				return mask;
			},
		};
	}
}
