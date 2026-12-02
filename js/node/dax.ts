// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node file-backed DAX disk (core/dax.ts): maps a host file into the linear
// memory DAX window, writes back dirty 4 KiB pages on commit via a shadow
// buffer, zeroes discarded ranges on unmap, and supports online ftruncate grow.

import fs from "node:fs";
import { DAX_SECTION_SIZE, type DaxDevice } from "../core/dax.ts";

const PAGE = 4096;
const IO_CHUNK = 16 * 1024 * 1024;

export interface FileDaxDiskOptions {
	/** Total DAX window size in bytes (ceiling for online resize; default max(fileSize, 512 MiB)). */
	windowLen?: number;
	/** Physical base address in Wasm linear memory (default: auto >= 4 GiB). */
	physBase?: number;
	/** Host page/discard alignment in bytes (default 4096). */
	pageSize?: number;
	/** Open read-only (guest writes fail with EROFS). */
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
	#closed = false;

	constructor(filePath: string, opts: FileDaxDiskOptions = {}) {
		this.path = filePath;
		this.readOnly = !!opts.readOnly;
		this.pageSize = opts.pageSize ?? PAGE;
		this.physBase = opts.physBase;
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

	attach(window: Uint8Array): void {
		this.#window = window;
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

	#writeRange(window: Uint8Array, start: number, len: number): void {
		let done = 0;
		while (done < len) {
			const chunk = Math.min(IO_CHUNK, len - done);
			done += fs.writeSync(this.fd, window, start + done, chunk, start + done);
		}
	}

	commit(window: Uint8Array, diskSize: number): void {
		if (this.readOnly || this.#closed) return;
		this.stats.commits++;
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
	}

	unmap(window: Uint8Array, off: number, len: number): void {
		if (this.readOnly || this.#closed || len <= 0) return;
		this.stats.unmaps++;
		window.fill(0, off, off + len);
		this.#writeRange(window, off, len);
		if (this.#shadow && off + len <= this.#shadow.byteLength) {
			this.#shadow.fill(0, off, off + len);
		}
	}

	resize(newSize: number, window: Uint8Array): void {
		if (this.readOnly || this.#closed) return;
		const prevSize = this.#fileSize;
		fs.ftruncateSync(this.fd, newSize);
		this.#fileSize = newSize;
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
			this.#window = null;
			this.#shadow = null;
			fs.closeSync(this.fd);
		}
	}
}
