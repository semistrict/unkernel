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
/** Linux SPARSEMEM section size on arch/wasm (128 MiB): each window starts on a disjoint section. */
export const DAX_SECTION_SIZE = 128 * 1024 * 1024;
/** Linux SPARSEMEM subsection size on arch/wasm (2 MiB): minimum alignment for windowLen. */
export const DAX_SUBSECTION_SIZE = 2 * 1024 * 1024;

/** Required wasm imports in module "unkernel" for a CONFIG_WASM_DAX (kwdax) kernel. */
export const DAX_REQUIRED_IMPORTS: readonly string[] = [
	"wasm_driver_dax_info",
	"wasm_driver_dax_commit",
	"wasm_driver_dax_unmap",
	"wasm_driver_dax_reap",
	"wasm_driver_dax_changed",
];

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

/** Backing identity/version recorded in a machine snapshot and verified on restore. */
export interface DaxSnapshotIdentity {
	/** Stable content fingerprint or backend version identifier (e.g. "sha256:<hex>"). */
	identity: string;
	/** Optional monotonic generation within that identity (default 0). */
	gen?: number;
}

export interface DaxDevice {
	/** Physical base address in Wasm linear memory (default: auto-placed >= 4 GiB, 128 MiB aligned). */
	physBase?: number;
	/** Total DAX window size in bytes (ceiling for online resize; multiple of DAX_SUBSECTION_SIZE = 2 MiB). */
	windowLen: number;
	/** Current logical disk size in bytes (<= windowLen, multiple of pageSize). */
	diskSize: number;
	/** Host page / discard alignment in bytes (default 4096, power of two >= 4096). */
	pageSize?: number;
	/** Attach read-only (writes/unmaps/resizes fail). */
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
	/** Return a backing identity/content fingerprint for snapshot/restore validation. */
	snapshotState?(): DaxSnapshotIdentity;
	/** Release host resources when the kernel exits. */
	close?(): void;
}

export interface DaxStats {
	commits: number;
	unmaps: number;
	resizes: number;
	async: number;
}

/** Host-side geometry and backing identity of one DAX device saved in a machine snapshot (snapshot.ts). */
export interface DaxDeviceSnapshot {
	physBase: number;
	windowLen: number;
	diskSize: number;
	pageSize: number;
	readOnly: boolean;
	identity?: string;
	gen?: number;
}

interface DaxCommitWaiter {
	after: number;
	resolve: (ok: boolean) => void;
}

interface DaxEntry {
	device: DaxDevice;
	physBase: number;
	windowLen: number;
	pageSize: number;
	flags: number;
	attached: boolean;
	commitIssued: number;
	commitDone: number;
	commitWaiters: DaxCommitWaiter[];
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

function isThenable(v: unknown): v is PromiseLike<void> {
	return (typeof v === "object" || typeof v === "function") && v !== null && typeof (v as PromiseLike<unknown>).then === "function";
}

const SHA256_K = new Uint32Array([
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Universal FIPS 180-4 SHA-256 over a byte range padded with trailing zeros to `totalLen`. */
function sha256Hex(src: Uint8Array | null, totalLen: number): string {
	let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
	let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
	const w = new Uint32Array(64);
	const block = new Uint8Array(64);
	const bdv = new DataView(block.buffer);
	const compress = () => {
		for (let i = 0; i < 16; i++) w[i] = bdv.getUint32(i * 4, false);
		for (let i = 16; i < 64; i++) {
			const s0 = ((w[i - 15]! >>> 7) | (w[i - 15]! << 25)) ^ ((w[i - 15]! >>> 18) | (w[i - 15]! << 14)) ^ (w[i - 15]! >>> 3);
			const s1 = ((w[i - 2]! >>> 17) | (w[i - 2]! << 15)) ^ ((w[i - 2]! >>> 19) | (w[i - 2]! << 13)) ^ (w[i - 2]! >>> 10);
			w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
		}
		let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
		for (let i = 0; i < 64; i++) {
			const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
			const ch = (e & f) ^ (~e & g);
			const t1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
			const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
			const maj = (a & b) ^ (a & c) ^ (b & c);
			const t2 = (S0 + maj) >>> 0;
			h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
		}
		h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
		h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
	};
	const srcLen = src ? Math.min(src.byteLength, totalLen) : 0;
	let off = 0;
	while (off + 64 <= totalLen) {
		if (off + 64 <= srcLen) {
			block.set(src!.subarray(off, off + 64), 0);
		} else if (off < srcLen) {
			const n = srcLen - off;
			block.set(src!.subarray(off, srcLen), 0);
			block.fill(0, n, 64);
		} else {
			block.fill(0);
		}
		compress();
		off += 64;
	}
	const rem = totalLen - off;
	block.fill(0);
	if (rem > 0 && off < srcLen) {
		block.set(src!.subarray(off, Math.min(srcLen, off + rem)), 0);
	}
	block[rem] = 0x80;
	if (rem >= 56) {
		compress();
		block.fill(0);
	}
	const bitLen = BigInt(totalLen) * 8n;
	bdv.setUint32(56, Number(bitLen >> 32n), false);
	bdv.setUint32(60, Number(bitLen & 0xffffffffn), false);
	compress();
	return [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => v.toString(16).padStart(8, "0")).join("");
}

/** In-memory DAX disk (optionally seeded from an initial byte image). */
export class MemoryDaxDisk implements DaxDevice {
	physBase?: number;
	windowLen: number;
	diskSize: number;
	pageSize: number;
	readOnly: boolean;
	#initial: Uint8Array | null;
	#saved: Uint8Array | null = null;
	#window: Uint8Array | null = null;
	#attached = false;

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
		this.windowLen = opts.windowLen ?? Math.max(alignUp(opts.diskSize, DAX_SUBSECTION_SIZE), DAX_SECTION_SIZE);
		this.physBase = opts.physBase;
		this.readOnly = !!opts.readOnly;
		this.#initial = opts.initial ?? null;
	}

	attach(window: Uint8Array): void {
		if (this.#attached)
			throw new Error("dax: MemoryDaxDisk is already attached to a running VM");
		const src = this.#saved ?? this.#initial;
		if (src && src !== window) {
			window.set(src.subarray(0, Math.min(src.byteLength, this.diskSize)), 0);
		}
		this.#initial = null;
		this.#saved = null;
		this.#window = window;
		this.#attached = true;
	}

	close(): void {
		if (this.#attached && this.#window) {
			this.#saved = this.#window.slice(0, this.diskSize);
		}
		this.#window = null;
		this.#attached = false;
	}

	/** Current view of the live DAX window bytes (once attached). */
	view(): Uint8Array | null {
		return this.#window ? this.#window.subarray(0, this.diskSize) : null;
	}

	/** Content fingerprint of the current `[0, diskSize)` bytes for snapshot validation. */
	snapshotState(): DaxSnapshotIdentity {
		const src = this.#window ? this.#window.subarray(0, this.diskSize) : (this.#saved ?? this.#initial);
		return { identity: `sha256:${sha256Hex(src, this.diskSize)}`, gen: 0 };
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
		if (devices.length > MAX_DEVS)
			throw new Error(`dax: at most ${MAX_DEVS} DAX devices are supported (got ${devices.length})`);
		let cursor = DAX_DEFAULT_BASE;
		const spans: Array<{ idx: number; start: number; end: number }> = [];
		for (let i = 0; i < devices.length; i++) {
			const dev = devices[i]!;
			const pageSize = dev.pageSize ?? PAGE_SIZE;
			if (pageSize < PAGE_SIZE || !isPowerOf2(pageSize))
				throw new Error(`dax: pageSize ${pageSize} must be a power of two >= ${PAGE_SIZE}`);
			if (dev.windowLen < DAX_SUBSECTION_SIZE || dev.windowLen % DAX_SUBSECTION_SIZE !== 0 || dev.windowLen % pageSize !== 0)
				throw new Error(`dax: windowLen ${dev.windowLen} must be a positive multiple of ${DAX_SUBSECTION_SIZE} (2 MiB) and ${pageSize}`);
			if (dev.diskSize <= 0 || dev.diskSize > dev.windowLen || dev.diskSize % pageSize !== 0)
				throw new Error(`dax: diskSize ${dev.diskSize} must be in (0, ${dev.windowLen}] and a multiple of ${pageSize}`);
			const physBase = dev.physBase ?? cursor;
			if (physBase < DAX_DEFAULT_BASE || physBase % DAX_SECTION_SIZE !== 0)
				throw new Error(`dax: physBase 0x${physBase.toString(16)} must be 128 MiB section-aligned and >= 4 GiB`);
			const spanEnd = alignUp(physBase + dev.windowLen, DAX_SECTION_SIZE);
			for (const prev of spans) {
				if (physBase < prev.end && spanEnd > prev.start) {
					throw new Error(
						`dax: kwdax${i} section range [0x${physBase.toString(16)}, 0x${spanEnd.toString(16)}) ` +
						`overlaps kwdax${prev.idx} [0x${prev.start.toString(16)}, 0x${prev.end.toString(16)})`,
					);
				}
			}
			spans.push({ idx: i, start: physBase, end: spanEnd });
			const flags = dev.readOnly ? DAX_F_RO : 0;
			this.entries.push({ device: dev, physBase, windowLen: dev.windowLen, pageSize, flags, attached: false, commitIssued: 0, commitDone: 0, commitWaiters: [] });
			cursor = Math.max(cursor, spanEnd);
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
			if (e.device.attachMemory) {
				e.device.attachMemory(memory, {
					...(ramBytes !== undefined ? { ramBytes } : {}),
					ramLimit,
					physBase: e.physBase,
					windowLen: e.windowLen,
					totalBytes,
				});
				e.attached = true;
			}
			if (e.device.attach) {
				e.device.attach(this.window(i));
				e.attached = true;
			}
			if (!e.device.attachMemory && !e.device.attach) e.attached = true;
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
		if (this.k.snapshotHeld) throw new Error(`dax: cannot resize kwdax${idx} while a snapshot is in progress`);
		if (e.device.readOnly) throw new Error(`dax: cannot resize read-only device kwdax${idx}`);
		if (newSize <= e.device.diskSize || newSize > e.windowLen || newSize % e.pageSize !== 0)
			throw new Error(`dax: invalid resize ${newSize} for kwdax${idx} (current ${e.device.diskSize}, window ${e.windowLen}, page ${e.pageSize})`);
		const win = this.window(idx);
		const oldSize = e.device.diskSize;
		if (e.device.resize) {
			e.device.resize(newSize, win);
		} else {
			if (win.byteLength < newSize)
				throw new Error(`dax: cannot resize kwdax${idx} without a device.resize() hook when DAX window is outside memory.buffer`);
			win.fill(0, oldSize, newSize);
		}
		e.device.diskSize = newSize;
		this.changedMask |= 1 << idx;
		this.stats.resizes++;
		this.raise();
	}

	/** Check that every configured DAX device can report a backing identity for snapshots. */
	checkSnapshotSupport(): void {
		for (let i = 0; i < this.entries.length; i++) {
			if (typeof this.entries[i]!.device.snapshotState !== "function")
				throw new Error(`kwdax${i} cannot be snapshotted (no snapshotState)`);
		}
	}

	/** In-memory geometry of all configured DAX devices without touching backing I/O. */
	saveGeometry(): DaxDeviceSnapshot[] {
		return this.entries.map((e) => ({
			physBase: e.physBase,
			windowLen: e.windowLen,
			diskSize: e.device.diskSize,
			pageSize: e.pageSize,
			readOnly: (e.flags & DAX_F_RO) !== 0,
		}));
	}

	/** Geometry and backing identity of all configured DAX devices for machine snapshots (snapshot.ts). */
	saveState(requireIdentity = false): DaxDeviceSnapshot[] {
		return this.entries.map((e, i) => {
			if (requireIdentity && typeof e.device.snapshotState !== "function")
				throw new Error(`kwdax${i} cannot be snapshotted (no snapshotState)`);
			const id = typeof e.device.snapshotState === "function" ? e.device.snapshotState() : undefined;
			return {
				physBase: e.physBase,
				windowLen: e.windowLen,
				diskSize: e.device.diskSize,
				pageSize: e.pageSize,
				readOnly: (e.flags & DAX_F_RO) !== 0,
				...(id ? { identity: id.identity, gen: id.gen ?? 0 } : {}),
			};
		});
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
				if (isThenable(r)) waits.push(Promise.resolve(r));
			} catch (err) {
				waits.push(Promise.reject(err));
			}
		}
		if (!waits.length) return Promise.resolve();
		return Promise.allSettled(waits).then((results) => {
			const bad = results.find((r): r is PromiseRejectedResult => r.status === "rejected");
			if (bad) throw bad.reason;
		});
	}

	/** True if at least one attached writable DAX device implements commit(). */
	hasWritableCommit(): boolean {
		return this.entries.some((e) => !e.device.readOnly && typeof e.device.commit === "function");
	}

	/** Snapshot current per-device issued commit marks for requestSync(). */
	commitMarks(): Array<{ idx: number; after: number }> {
		const marks: Array<{ idx: number; after: number }> = [];
		for (let i = 0; i < this.entries.length; i++) {
			const e = this.entries[i]!;
			if (!e.device.readOnly && typeof e.device.commit === "function") {
				marks.push({ idx: i, after: e.commitIssued });
			}
		}
		return marks;
	}

	/**
	 * Wait until every device in `marks` completes a commit issued strictly
	 * after its mark. Resolves true only if every such commit succeeded, false
	 * if any failed or the host closed before completing.
	 */
	whenCommitted(marks: Array<{ idx: number; after: number }>): Promise<boolean> {
		if (!marks.length) return Promise.resolve(true);
		return Promise.all(marks.map(({ idx, after }) => {
			const e = this.entries[idx];
			if (!e) return Promise.resolve(false);
			if (e.commitDone > after) return Promise.resolve(true);
			return new Promise<boolean>((resolve) => {
				e.commitWaiters.push({ after, resolve });
			});
		})).then((results) => results.every(Boolean));
	}

	#recordCommitDone(e: DaxEntry, startSeq: number, ok: boolean): void {
		if (ok) e.commitDone = Math.max(e.commitDone, startSeq);
		const pending = e.commitWaiters;
		if (!pending.length) return;
		e.commitWaiters = [];
		for (const w of pending) {
			if (startSeq > w.after) w.resolve(ok);
			else e.commitWaiters.push(w);
		}
	}

	close(): void {
		for (let i = 0; i < this.entries.length; i++) {
			const e = this.entries[i]!;
			for (const w of e.commitWaiters.splice(0)) w.resolve(false);
			if (!e.attached) continue;
			e.attached = false;
			try {
				e.device.close?.();
			} catch (err) {
				this.k.log(`[host] dax: kwdax${i} close: ${(err as Error)?.message ?? err}`);
			}
		}
		this.#memory = null;
	}

	raise(): void {
		const k = this.k;
		if (k.irqAddr === undefined) return;
		k.setIrqBits(1 << IRQ_DAX);
		k.wake();
	}

	#finishAsync(tag: bigint, p: Promise<void>, label: string, onDone?: (ok: boolean) => void): number {
		this.stats.async++;
		this.inflight++;
		p.then(() => 0, (err) => {
			this.k.log(`[host] dax: ${label}: ${(err as Error)?.message ?? err}`);
			return -EIO;
		}).then((status) => {
			this.inflight--;
			onDone?.(status === 0);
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
				const seq = ++e.commitIssued;
				try {
					const r = e.device.commit(h.window(idx), e.device.diskSize);
					if (isThenable(r)) {
						return h.#finishAsync(tag, Promise.resolve(r), `kwdax${idx} commit`, (ok) => h.#recordCommitDone(e, seq, ok));
					}
					h.#recordCommitDone(e, seq, true);
					return 0;
				} catch (err) {
					h.#recordCommitDone(e, seq, false);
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
					if (isThenable(r)) return h.#finishAsync(tag, Promise.resolve(r), `kwdax${idx} unmap @${o}+${l}`);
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
