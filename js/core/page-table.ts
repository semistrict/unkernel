// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
//
// The host's copy of the page table of a program's address space. The program's own code looks every address up in it
// (`mmu-verify.ts`), and the kernel says what is there (`wasm_mmu_*` in `programs.ts`).
//
// Universal: no node: imports, no DOM.

import { PT_ENTRY_SHIFT, PT_MAX_PAGES, PT_MIN_PAGES } from "./mmu-verify.ts";

const WASM_PAGE_SHIFT = 16;
/** A page of the memory has the entries of so many pages (log2): 32 MiB of addresses. */
const PART_SHIFT = WASM_PAGE_SHIFT - PT_ENTRY_SHIFT;

export class PageTable {
	/** `env.pt`. All of it may count as the host's memory, used or not, so it is no larger than it has to be. */
	readonly memory = new WebAssembly.Memory({ initial: PT_MIN_PAGES, maximum: PT_MAX_PAGES, shared: true });
	/** Two PFNs for each page: to read it, and to write to it. 0: neither. */
	#entries = new Int32Array(this.memory.buffer);
	/** Whether a part may have entries, and those to write: so nobody has to look at the others to empty them. */
	readonly #mapped = new Uint8Array(PT_MAX_PAGES);
	readonly #writable = new Uint8Array(PT_MAX_PAGES);

	/** How many pages it has entries for, from address 0 on. */
	get size(): number {
		return this.#entries.length / 2;
	}

	/** Has entries for `size` pages or more from now on. Throws a RangeError without the memory for it. */
	grow(size: number): void {
		const parts = Math.ceil(size / (1 << PART_SHIFT)) - (this.size >>> PART_SHIFT);
		if (parts <= 0) return;
		this.memory.grow(parts);
		this.#entries = new Int32Array(this.memory.buffer);
	}

	/** The `count` pages from `first` on are those from `pfn` on, to read, or to write to as well. */
	map(first: number, count: number, pfn: number, write: boolean): void {
		const entries = this.#entries, end = Math.min(first + count, this.size);
		if (first >= end) return;
		// Entry 0 stays empty, for whoever looks up something behind the end.
		for (let page = Math.max(first, 1); page < end; page++) {
			const entry = pfn + page - first;
			Atomics.store(entries, 2 * page, entry);
			Atomics.store(entries, 2 * page + 1, write ? entry : 0);
		}
		const part = first >>> PART_SHIFT, behind = ((end - 1) >>> PART_SHIFT) + 1;
		this.#mapped.fill(1, part, behind);
		if (write) this.#writable.fill(1, part, behind);
	}

	/** Nothing is at the `count` pages from `first` on, or nothing to write to. */
	clear(first: number, count: number, onlyWrites: boolean): void {
		const entries = this.#entries, end = Math.min(first + count, this.size);
		const used = onlyWrites ? this.#writable : this.#mapped;
		for (let from = first, to; from < end; from = to) {
			const part = from >>> PART_SHIFT;
			to = Math.min((part + 1) << PART_SHIFT, end);
			if (!used[part]) continue;
			if (onlyWrites) for (let i = 2 * from + 1; i < 2 * to; i += 2) entries[i] = 0;
			else entries.fill(0, 2 * from, 2 * to);
			if (to - from < 1 << PART_SHIFT) continue;
			this.#writable[part] = 0;
			if (!onlyWrites) this.#mapped[part] = 0;
		}
	}
}
