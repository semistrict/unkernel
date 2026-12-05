// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node file-backed DAX disk (core/dax.ts): maps a host file into the linear
// memory DAX window, writes back dirty 4 KiB pages on commit via a shadow
// buffer, zeroes discarded ranges on unmap, and supports online ftruncate grow.

import { createHash } from "node:crypto";
import fs from "node:fs";
import { DAX_SECTION_SIZE, DAX_SUBSECTION_SIZE, type DaxDevice, type DaxSnapshotIdentity } from "../core/dax.ts";

const PAGE = 4096;
const IO_CHUNK = 16 * 1024 * 1024;
const WORDS_PER_PAGE = PAGE / 4;

export interface FileDaxDiskOptions {
	/** Total DAX window size in bytes (ceiling for online resize; multiple of 2 MiB; default max(fileSize, 512 MiB)). */
	windowLen?: number;
	/** Physical base address in Wasm linear memory (default: auto >= 4 GiB, 128 MiB aligned). */
	physBase?: number;
	/** Host page/discard alignment in bytes (default 4096). */
	pageSize?: number;
	/** Open read-only (guest writes/unmaps/resizes fail). */
	readOnly?: boolean;
}

export interface FileDaxDiskStats {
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
 * File-backed DAX disk for Node. Loads the backing file into the linear memory
 * DAX window, tracks dirty 4 KiB pages against a shadow buffer for commit(),
 * and supports unmap() and online resize up to windowLen.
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
		dirtyPagesCommitted: 0,
		commits: 0,
		unmaps: 0,
	};
	#fileSize: number;
	#window: Uint8Array | null = null;
	#shadow: Uint8Array | null = null;
	/** Pages whose on-disk state may diverge from #shadow after a partial write/unmap/fdatasync failure. */
	#uncertainPages = new Set<number>();
	/** Pages written to fd since the last successful fdatasyncSync (moved to #uncertainPages on sync error). */
	#unsyncedPages = new Set<number>();
	/** SHA-256 of the exact bytes loaded into #window during attach(); cleared on first mutation. */
	#loadedIdentity: string | null = null;
	#closed = false;

	constructor(filePath: string, opts: FileDaxDiskOptions = {}) {
		this.path = filePath;
		this.readOnly = !!opts.readOnly;
		this.pageSize = opts.pageSize ?? PAGE;
		this.physBase = opts.physBase;
		this.fd = fs.openSync(filePath, this.readOnly ? "r" : "r+");
		const st = fs.fstatSync(this.fd);
		if (st.size < this.pageSize || st.size % this.pageSize !== 0) {
			fs.closeSync(this.fd);
			throw new Error(`dax: ${filePath} size (${st.size}) must be a positive multiple of ${this.pageSize}`);
		}
		const fileSize = st.size;
		this.diskSize = fileSize;
		this.#fileSize = fileSize;
		const defaultWin = Math.max(alignUp(fileSize, DAX_SECTION_SIZE), 512 * 1024 * 1024);
		this.windowLen = opts.windowLen ?? defaultWin;
		if (this.windowLen < this.diskSize) {
			fs.closeSync(this.fd);
			throw new Error(`dax: windowLen (${this.windowLen}) is smaller than ${filePath} (${this.diskSize})`);
		}
		if (this.windowLen < DAX_SUBSECTION_SIZE || this.windowLen % DAX_SUBSECTION_SIZE !== 0) {
			fs.closeSync(this.fd);
			throw new Error(`dax: windowLen (${this.windowLen}) must be a positive multiple of ${DAX_SUBSECTION_SIZE} (2 MiB)`);
		}
	}

	attach(window: Uint8Array): void {
		this.#window = window;
		this.#uncertainPages.clear();
		this.#unsyncedPages.clear();
		const hash = createHash("sha256");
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
			hash.update(window.subarray(off, off + len));
			off += len;
		}
		this.#loadedIdentity = `sha256:${hash.digest("hex")}`;
		if (!this.readOnly) {
			this.#shadow = new Uint8Array(this.diskSize);
			this.#shadow.set(window.subarray(0, this.diskSize));
		}
	}

	#markUncertainRange(startByte: number, lenBytes: number): void {
		if (lenBytes <= 0) return;
		const first = Math.floor(startByte / PAGE);
		const last = Math.floor((startByte + lenBytes - 1) / PAGE);
		for (let p = first; p <= last; p++) this.#uncertainPages.add(p);
	}

	#writeBuffer(buf: Uint8Array, fileOff: number): void {
		let done = 0;
		while (done < buf.byteLength) {
			const chunk = Math.min(IO_CHUNK, buf.byteLength - done);
			const n = fs.writeSync(this.fd, buf, done, chunk, fileOff + done);
			if (n <= 0) throw new Error(`dax: short write to ${this.path} at ${fileOff + done}`);
			done += n;
		}
	}

	commit(window: Uint8Array, diskSize: number): void {
		if (this.readOnly || this.#closed) return;
		this.stats.commits++;
		this.#loadedIdentity = null;
		if (!this.#shadow || this.#shadow.byteLength < diskSize) {
			const next = new Uint8Array(diskSize);
			if (this.#shadow) next.set(this.#shadow);
			this.#shadow = next;
		}
		const shadow = this.#shadow;
		// Scan in bounded chunks so byte offsets/lengths never suffer 32-bit shift
		// truncation on >= 2 GiB disks, snapshot each dirty run once before writing
		// so #shadow matches the exact persisted bytes, and retain #unsyncedPages
		// across failed runs/unmaps until fdatasyncSync succeeds.
		for (let chunkBase = 0; chunkBase < diskSize; chunkBase += IO_CHUNK) {
			const chunkLen = Math.min(IO_CHUNK, diskSize - chunkBase);
			const chunkPages = Math.floor(chunkLen / PAGE);
			const chunkPageBase = Math.floor(chunkBase / PAGE);
			const w32 = new Int32Array(window.buffer, window.byteOffset + chunkBase, chunkPages * WORDS_PER_PAGE);
			const s32 = new Int32Array(shadow.buffer, shadow.byteOffset + chunkBase, chunkPages * WORDS_PER_PAGE);
			let runStart = -1;
			const flushRun = (endPage: number) => {
				if (runStart < 0) return;
				const start = chunkBase + runStart * PAGE;
				const len = (endPage - runStart) * PAGE;
				const copy = window.slice(start, start + len);
				try {
					this.#writeBuffer(copy, start);
				} catch (err) {
					this.#markUncertainRange(start, len);
					throw err;
				}
				shadow.set(copy, start);
				for (let p = runStart; p < endPage; p++) {
					const absPage = chunkPageBase + p;
					this.#uncertainPages.delete(absPage);
					this.#unsyncedPages.add(absPage);
				}
				this.stats.dirtyPagesCommitted += endPage - runStart;
				runStart = -1;
			};
			for (let p = 0; p < chunkPages; p++) {
				const absPage = chunkPageBase + p;
				let dirty = this.#uncertainPages.has(absPage);
				if (!dirty) {
					const base = p * WORDS_PER_PAGE;
					for (let i = 0; i < WORDS_PER_PAGE; i++) {
						if (w32[base + i] !== s32[base + i]) {
							dirty = true;
							break;
						}
					}
				}
				if (dirty) {
					if (runStart < 0) runStart = p;
				} else {
					flushRun(p);
				}
			}
			flushRun(chunkPages);
		}
		try {
			fs.fdatasyncSync(this.fd);
			this.#unsyncedPages.clear();
		} catch (err) {
			for (const p of this.#unsyncedPages) this.#uncertainPages.add(p);
			this.#unsyncedPages.clear();
			throw err;
		}
	}

	/** Explicitly flush any dirty DAX window bytes to disk, surfacing I/O errors. */
	flush(): void {
		if (this.readOnly || this.#closed || !this.#window) return;
		this.commit(this.#window, this.diskSize);
	}

	unmap(window: Uint8Array, off: number, len: number): void {
		if (this.readOnly || this.#closed || len <= 0) return;
		this.stats.unmaps++;
		this.#loadedIdentity = null;
		window.fill(0, off, off + len);
		const zeros = new Uint8Array(Math.min(len, IO_CHUNK));
		let done = 0;
		try {
			while (done < len) {
				const chunk = Math.min(zeros.byteLength, len - done);
				this.#writeBuffer(chunk === zeros.byteLength ? zeros : zeros.subarray(0, chunk), off + done);
				done += chunk;
			}
		} catch (err) {
			this.#markUncertainRange(off, len);
			throw err;
		}
		if (this.#shadow && off + len <= this.#shadow.byteLength) {
			this.#shadow.fill(0, off, off + len);
		}
		const first = Math.floor(off / PAGE);
		const last = Math.floor((off + len - 1) / PAGE);
		for (let p = first; p <= last; p++) {
			this.#unsyncedPages.add(p);
			if (p * PAGE >= off && (p + 1) * PAGE <= off + len) {
				this.#uncertainPages.delete(p);
			}
		}
	}

	resize(newSize: number, window: Uint8Array): void {
		if (this.readOnly) throw new Error(`dax: cannot resize read-only disk ${this.path}`);
		if (this.#closed) throw new Error(`dax: cannot resize closed disk ${this.path}`);
		const prevSize = this.#fileSize;
		fs.ftruncateSync(this.fd, newSize);
		this.#fileSize = newSize;
		this.#loadedIdentity = null;
		if (newSize > prevSize) {
			window.fill(0, prevSize, newSize);
		}
		if (this.#shadow && this.#shadow.byteLength < newSize) {
			const next = new Uint8Array(newSize);
			next.set(this.#shadow);
			this.#shadow = next;
		}
	}

	/** Content SHA-256 of the backing bytes over `[0, diskSize)` for snapshot validation. */
	snapshotState(): DaxSnapshotIdentity {
		if (this.#closed) throw new Error(`dax: ${this.path} is closed`);
		// Right after attach() (before any commit/unmap/resize), return the exact
		// digest of the bytes loaded into linear memory (avoids TOCTOU on restore).
		if (this.#loadedIdentity !== null) {
			return { identity: this.#loadedIdentity, gen: 0 };
		}
		const hash = createHash("sha256");
		const buf = Buffer.allocUnsafe(Math.min(IO_CHUNK, this.diskSize));
		let off = 0;
		while (off < this.diskSize) {
			const len = Math.min(buf.byteLength, this.diskSize - off);
			let done = 0;
			while (done < len) {
				const n = fs.readSync(this.fd, buf, done, len - done, off + done);
				if (n <= 0) {
					buf.fill(0, done, len);
					break;
				}
				done += n;
			}
			hash.update(len === buf.byteLength ? buf : buf.subarray(0, len));
			off += len;
		}
		return { identity: `sha256:${hash.digest("hex")}`, gen: 0 };
	}

	/**
	 * Release the file descriptor without implicitly flushing uncommitted
	 * volatile pages (matching FileDisk.close() and power-loss semantics).
	 * Callers that want to persist host-side edits before closing should call
	 * flush() or commit() first.
	 */
	close(): void {
		if (this.#closed) return;
		this.#closed = true;
		this.#window = null;
		this.#shadow = null;
		this.#loadedIdentity = null;
		this.#uncertainPages.clear();
		this.#unsyncedPages.clear();
		fs.closeSync(this.fd);
	}
}
