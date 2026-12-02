// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node file-backed DAX disk (core/dax.ts): when running on patched Node/V8 with
// v8.attachWasmDax(), demand-pages 4 KiB chunks lazily on missing faults and
// flushes only dirty pages via O(dirty) rearmDirty() with zero upfront read and
// zero shadow RAM buffer. On stock Node, falls back to eager load + shadow diff.

import fs from "node:fs";
import v8 from "node:v8";
import { DAX_SECTION_SIZE, type DaxDevice, type DaxMemoryLayout } from "../core/dax.ts";

const PAGE = 4096;
const DEFAULT_CHUNK = 64 * 1024;
const IO_CHUNK = 16 * 1024 * 1024;
const ZERO_CHUNK = new Uint8Array(64 * 1024);

interface V8WasmDaxHandle {
	ramLimit: bigint;
	totalSize: bigint;
	readonly dirtyCount: number;
	rearmDirty(): Uint32Array;
	detach(): void;
}

interface V8WasmDaxOptions {
	ramLimit: number | bigint;
	totalSize?: number | bigint;
	stateTable: Uint8Array;
	dirtyList?: Uint32Array;
	fastWpDirtyList?: boolean;
	onMissing?: (pfn: number, daxOffset: bigint, accessSize: number, isWrite: boolean) => void;
	onWriteProtect?: (pfn: number, daxOffset: bigint, accessSize: number) => void;
}

type AttachWasmDaxFn = (memory: WebAssembly.Memory, options: V8WasmDaxOptions) => V8WasmDaxHandle;

function getAttachWasmDax(): AttachWasmDaxFn | undefined {
	const fn = (v8 as unknown as { attachWasmDax?: unknown }).attachWasmDax;
	return typeof fn === "function" ? (fn as AttachWasmDaxFn) : undefined;
}

export interface FileDaxDiskOptions {
	/** Total DAX window size in bytes (ceiling for online resize; default max(fileSize, 512 MiB)). */
	windowLen?: number;
	/** Physical base address in Wasm linear memory (default: auto >= 4 GiB). */
	physBase?: number;
	/** Host page/discard alignment in bytes (default 4096). */
	pageSize?: number;
	/** Open read-only (guest writes fail with EROFS). */
	readOnly?: boolean;
	/**
	 * Use V8 memory64 DAX bounds-check instrumentation (`v8.attachWasmDax`) for lazy
	 * demand-paging and O(dirty) commits when available (default: true when available).
	 */
	instrument?: boolean;
	/** Demand-paging read chunk size in bytes when instrumented (default 64 KiB, multiple of 4 KiB). */
	chunkSize?: number;
}

export interface FileDaxDiskStats {
	/** Whether V8 DAX bounds-check instrumentation is active on this disk. */
	instrumented: boolean;
	/** Number of missing-page (state 0) demand-paging faults handled. */
	missingFaults: number;
	/** Total 4 KiB pages demand-loaded from the backing file. */
	pagesLoaded: number;
	/** Total 4 KiB dirty pages written back during commits. */
	dirtyPagesCommitted: number;
	/** Number of commit() calls processed. */
	commits: number;
	/** Number of unmap() discard calls processed. */
	unmaps: number;
}

function alignUp(n: number, align: number): number {
	return Math.ceil(n / align) * align;
}

/**
 * File-backed DAX disk for Node. Uses V8's memory64 DAX bounds-check
 * instrumentation (`v8.attachWasmDax`) when available for lazy demand-paging
 * and O(dirty) writeback; falls back to eager load + shadow diff on stock Node.
 * Supports online resize up to windowLen.
 */
export class FileDaxDisk implements DaxDevice {
	path: string;
	fd: number;
	physBase?: number;
	windowLen: number;
	diskSize: number;
	pageSize: number;
	readOnly: boolean;
	readonly stats: FileDaxDiskStats = {
		instrumented: false,
		missingFaults: 0,
		pagesLoaded: 0,
		dirtyPagesCommitted: 0,
		commits: 0,
		unmaps: 0,
	};
	#instrumentOpt: boolean | undefined;
	#chunkPages: number;
	#fileSize: number;
	#window: Uint8Array | null = null;
	#shadow: Uint8Array | null = null;
	#handle: V8WasmDaxHandle | null = null;
	#stateTable: Uint8Array | null = null;
	#dirtyList: Uint32Array | null = null;
	#shared = false;
	#needsSync = false;
	#closed = false;

	constructor(filePath: string, opts: FileDaxDiskOptions = {}) {
		this.path = filePath;
		this.readOnly = !!opts.readOnly;
		this.pageSize = opts.pageSize ?? PAGE;
		this.physBase = opts.physBase;
		this.#instrumentOpt = opts.instrument;
		const chunkSize = opts.chunkSize ?? DEFAULT_CHUNK;
		if (chunkSize < PAGE || chunkSize % PAGE !== 0) {
			throw new Error(`dax: chunkSize (${chunkSize}) must be a positive multiple of ${PAGE}`);
		}
		this.#chunkPages = chunkSize / PAGE;
		this.fd = fs.openSync(filePath, this.readOnly ? "r" : "r+");
		const st = fs.fstatSync(this.fd);
		const fileSize = Math.floor(st.size / this.pageSize) * this.pageSize;
		if (fileSize <= 0) {
			fs.closeSync(this.fd);
			throw new Error(`dax: ${filePath} is smaller than one ${this.pageSize}-byte page`);
		}
		this.diskSize = fileSize;
		this.#fileSize = fileSize;
		const defaultWin = Math.max(alignUp(fileSize, DAX_SECTION_SIZE), 512 * 1024 * 1024);
		this.windowLen = opts.windowLen ?? defaultWin;
		if (this.windowLen < this.diskSize) {
			fs.closeSync(this.fd);
			throw new Error(`dax: windowLen (${this.windowLen}) is smaller than ${filePath} (${this.diskSize})`);
		}
	}

	/** Whether V8 bounds-check instrumentation is currently attached. */
	get instrumented(): boolean {
		return this.#handle !== null;
	}

	/** Number of currently dirty pages pending commit (instrumented mode only). */
	get dirtyCount(): number {
		return this.#handle?.dirtyCount ?? 0;
	}

	/** Per-4 KiB-page DAX state table (0 = missing, 1 = clean RO, 2 = dirty RW) when instrumented. */
	get stateTable(): Uint8Array | null {
		return this.#stateTable;
	}

	attachMemory(memory: WebAssembly.Memory, layout: DaxMemoryLayout): void {
		if (this.#instrumentOpt === false) return;
		const attachWasmDax = getAttachWasmDax();
		if (!attachWasmDax) return;

		// V8 holds a single WasmDaxState per BackingStore covering [ramLimit, totalBytes).
		// Guard against attaching a single-device stateTable when multiple DAX devices share memory.
		if (layout.physBase !== layout.ramLimit || layout.physBase + layout.windowLen !== layout.totalBytes) {
			if (this.#instrumentOpt === true) {
				throw new Error("dax: instrumented FileDaxDisk currently supports a single DAX device per linear memory");
			}
			return;
		}

		const numPages = layout.windowLen / PAGE;
		const isShared = typeof SharedArrayBuffer !== "undefined" && memory.buffer instanceof SharedArrayBuffer;
		const stateTable = isShared ? new Uint8Array(new SharedArrayBuffer(numPages)) : new Uint8Array(numPages);
		const dirtyCap = Math.max(numPages, 1024);
		const dirtyList = this.readOnly
			? undefined
			: isShared
				? new Uint32Array(new SharedArrayBuffer(dirtyCap * 4))
				: new Uint32Array(dirtyCap);

		this.#window = new Uint8Array(memory.buffer, layout.physBase, layout.windowLen);
		this.#stateTable = stateTable;
		this.#dirtyList = dirtyList ?? null;
		this.#shared = isShared;

		this.#handle = attachWasmDax(memory, {
			ramLimit: layout.ramLimit,
			totalSize: layout.physBase + layout.windowLen,
			stateTable,
			dirtyList,
			fastWpDirtyList: true,
			onMissing: (pfn) => this.#onMissing(pfn),
		});
		this.stats.instrumented = true;
	}

	attach(window: Uint8Array): void {
		this.#window = window;
		if (this.#handle) return;

		// Stock Node / uninstrumented fallback: eagerly load file and keep shadow copy.
		let off = 0;
		while (off < this.diskSize) {
			const len = Math.min(IO_CHUNK, this.diskSize - off);
			let done = 0;
			while (done < len) {
				const n = fs.readSync(this.fd, window, off + done, len - done, off + done);
				if (n <= 0) {
					window.fill(0, off + done, off + len);
					break;
				}
				done += n;
			}
			off += len;
		}
		if (!this.readOnly) {
			this.#shadow = new Uint8Array(this.diskSize);
			this.#shadow.set(window.subarray(0, this.diskSize));
		}
	}

	#setState(stateTable: Uint8Array, pfn: number, value: number): void {
		if (this.#shared) Atomics.store(stateTable, pfn, value);
		else stateTable[pfn] = value;
	}

	#onMissing(pfn: number): void {
		const window = this.#window;
		const stateTable = this.#stateTable;
		if (!window || !stateTable || this.#closed) return;
		if (pfn < 0 || pfn >= stateTable.length) return;
		if (stateTable[pfn] !== 0) return;

		this.stats.missingFaults++;
		const chunkPages = this.#chunkPages;
		const chunkStart = Math.floor(pfn / chunkPages) * chunkPages;
		const chunkEnd = Math.min(chunkStart + chunkPages, stateTable.length);

		// Only load contiguous missing (state === 0) pages around pfn so we never
		// overwrite already-loaded (1) or dirty (2) pages in the same chunk.
		let startPfn = pfn;
		while (startPfn > chunkStart && stateTable[startPfn - 1] === 0) startPfn--;
		let endPfn = pfn + 1;
		while (endPfn < chunkEnd && stateTable[endPfn] === 0) endPfn++;

		const startByte = startPfn * PAGE;
		const endByte = endPfn * PAGE;
		const readEnd = Math.min(endByte, this.diskSize);
		let done = startByte;
		while (done < readEnd) {
			const n = fs.readSync(this.fd, window, done, readEnd - done, done);
			if (n <= 0) break;
			done += n;
		}
		if (done < endByte) {
			window.fill(0, done, endByte);
		}
		for (let p = startPfn; p < endPfn; p++) {
			this.#setState(stateTable, p, 1);
		}
		this.stats.pagesLoaded += endPfn - startPfn;
	}

	#writeRange(window: Uint8Array, start: number, len: number): void {
		let done = 0;
		while (done < len) {
			const chunk = Math.min(IO_CHUNK, len - done);
			done += fs.writeSync(this.fd, window, start + done, chunk, start + done);
		}
	}

	#writeZeroes(start: number, len: number): void {
		let done = 0;
		while (done < len) {
			const chunk = Math.min(ZERO_CHUNK.byteLength, len - done);
			done += fs.writeSync(this.fd, ZERO_CHUNK, 0, chunk, start + done);
		}
	}

	commit(window: Uint8Array, diskSize: number): void {
		if (this.readOnly || this.#closed) return;
		this.stats.commits++;

		if (this.#handle && this.#stateTable) {
			const rawDirty = this.#handle.rearmDirty();
			if (rawDirty.length === 0) {
				if (this.#needsSync) {
					fs.fdatasyncSync(this.fd);
					this.#needsSync = false;
				}
				return;
			}
			rawDirty.sort();
			const maxPfn = Math.floor(diskSize / PAGE);
			const stateTable = this.#stateTable;
			let runStart = -1;
			let runEnd = -1;
			let lastSeen = -1;
			let committed = 0;
			for (let i = 0; i < rawDirty.length; i++) {
				const pfn = rawDirty[i]!;
				if (pfn === lastSeen) continue;
				lastSeen = pfn;
				// Skip out-of-range PFNs or pages discarded via unmap() (left in state 0).
				if (pfn >= maxPfn || stateTable[pfn] === 0) continue;
				committed++;
				if (runStart < 0) {
					runStart = pfn;
					runEnd = pfn + 1;
				} else if (pfn === runEnd) {
					runEnd = pfn + 1;
				} else {
					this.#writeRange(window, runStart * PAGE, (runEnd - runStart) * PAGE);
					runStart = pfn;
					runEnd = pfn + 1;
				}
			}
			if (runStart >= 0) {
				this.#writeRange(window, runStart * PAGE, (runEnd - runStart) * PAGE);
			}
			this.stats.dirtyPagesCommitted += committed;
			if (committed > 0 || this.#needsSync) {
				fs.fdatasyncSync(this.fd);
				this.#needsSync = false;
			}
			return;
		}

		if (!this.#shadow || this.#shadow.byteLength < diskSize) {
			const next = new Uint8Array(diskSize);
			if (this.#shadow) next.set(this.#shadow);
			this.#shadow = next;
		}
		const shadow = this.#shadow;
		const w32 = new Int32Array(window.buffer, window.byteOffset, diskSize >> 2);
		const s32 = new Int32Array(shadow.buffer, shadow.byteOffset, diskSize >> 2);
		const pages = diskSize / PAGE;
		const wordsPerPage = PAGE >> 2;
		let runStart = -1;
		const flushRun = (endPage: number) => {
			if (runStart < 0) return;
			const start = runStart * PAGE;
			const len = (endPage - runStart) * PAGE;
			this.#writeRange(window, start, len);
			shadow.set(window.subarray(start, start + len), start);
			this.stats.dirtyPagesCommitted += endPage - runStart;
			runStart = -1;
		};
		for (let p = 0; p < pages; p++) {
			const base = p * wordsPerPage;
			let dirty = false;
			for (let i = 0; i < wordsPerPage; i++) {
				if (w32[base + i] !== s32[base + i]) {
					dirty = true;
					break;
				}
			}
			if (dirty) {
				if (runStart < 0) runStart = p;
			} else {
				flushRun(p);
			}
		}
		flushRun(pages);
		fs.fdatasyncSync(this.fd);
		this.#needsSync = false;
	}

	unmap(window: Uint8Array, off: number, len: number): void {
		if (this.readOnly || this.#closed || len <= 0) return;
		this.stats.unmaps++;

		if (this.#handle && this.#stateTable) {
			const stateTable = this.#stateTable;
			const end = off + len;
			const firstPfn = Math.floor(off / PAGE);
			const lastPfn = Math.floor((end - 1) / PAGE);

			// If resetting dirty pages could allow subsequent writes before commit() to
			// overflow dirtyList, drain dirty pages first.
			if (this.#dirtyList && this.#handle.dirtyCount + (lastPfn - firstPfn + 1) >= this.#dirtyList.length) {
				this.commit(window, this.diskSize);
			}

			this.#writeZeroes(off, len);
			this.#needsSync = true;

			for (let pfn = firstPfn; pfn <= lastPfn; pfn++) {
				const pageStart = pfn * PAGE;
				const pageEnd = pageStart + PAGE;
				const zStart = Math.max(off, pageStart);
				const zEnd = Math.min(end, pageEnd);
				const st = stateTable[pfn]!;
				if (zStart === pageStart && zEnd === pageEnd) {
					if (st !== 0) {
						window.fill(0, pageStart, pageEnd);
						this.#setState(stateTable, pfn, 0);
					}
				} else if (st !== 0) {
					window.fill(0, zStart, zEnd);
				}
			}
			return;
		}

		window.fill(0, off, off + len);
		this.#writeRange(window, off, len);
		this.#needsSync = true;
		if (this.#shadow && off + len <= this.#shadow.byteLength) {
			this.#shadow.fill(0, off, off + len);
		}
	}

	resize(newSize: number, window: Uint8Array): void {
		if (this.readOnly || this.#closed) return;
		const prevSize = this.#fileSize;
		fs.ftruncateSync(this.fd, newSize);
		this.#fileSize = newSize;
		this.#needsSync = true;

		if (this.#handle && this.#stateTable) {
			// Keep newly exposed pages in state 0 so first access zero-fills lazily.
			const oldPages = Math.floor(prevSize / PAGE);
			const newPages = Math.floor(newSize / PAGE);
			for (let p = oldPages; p < newPages; p++) {
				this.#setState(this.#stateTable, p, 0);
			}
			return;
		}

		if (newSize > prevSize) {
			window.fill(0, prevSize, newSize);
		}
		if (this.#shadow && this.#shadow.byteLength < newSize) {
			const next = new Uint8Array(newSize);
			next.set(this.#shadow);
			this.#shadow = next;
		}
	}

	close(): void {
		if (this.#closed) return;
		try {
			if (!this.readOnly && this.#window) this.commit(this.#window, this.diskSize);
		} finally {
			this.#closed = true;
			if (this.#handle) {
				try { this.#handle.detach(); } catch {}
				this.#handle = null;
			}
			this.#stateTable = null;
			this.#dirtyList = null;
			this.#window = null;
			fs.closeSync(this.fd);
		}
	}
}
