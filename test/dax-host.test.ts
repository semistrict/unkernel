// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for DaxHost, MemoryDaxDisk and FileDaxDisk.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import v8 from "node:v8";
import { DAX_DEFAULT_BASE, DAX_F_RO, DAX_SECTION_SIZE, DaxHost, IRQ_DAX, MemoryDaxDisk, type DaxDevice, type DaxDeviceSnapshot, type DaxMemoryLayout } from "../js/core/dax.ts";
import type { Kernel } from "../js/core/kernel.ts";
import { decodeSnapshot, encodeSnapshot, snapshotDaxMismatch, type KernelSnapshot } from "../js/core/snapshot.ts";
import { FileDaxDisk } from "../js/node/dax.ts";

const hasWasmDax = typeof (v8 as unknown as { attachWasmDax?: unknown }).attachWasmDax === "function";

function uleb(v: number | bigint): number[] {
	let x = BigInt(v);
	const out: number[] = [];
	do {
		let b = Number(x & 0x7fn);
		x >>= 7n;
		if (x !== 0n) b |= 0x80;
		out.push(b);
	} while (x !== 0n);
	return out;
}

function strBytes(s: string): number[] {
	const b = Buffer.from(s, "utf8");
	return [...uleb(b.length), ...b];
}

function wasmSec(id: number, body: number[]): number[] {
	return [id, ...uleb(body.length), ...body];
}

function wasmVec(items: number[][]): number[] {
	const out = [...uleb(items.length)];
	for (const it of items) out.push(...it);
	return out;
}

function funcBody(code: number[]): number[] {
	const b = [0x00, ...code, 0x0b];
	return [...uleb(b.length), ...b];
}

/** Minimal memory64 Wasm module importing env.memory with load32/store32/load8u/store8 exports. */
function buildMem64Probe(minPages: bigint, maxPages: bigint): Uint8Array<ArrayBuffer> {
	const I32 = 0x7f, I64 = 0x7e;
	const types = [
		[0x60, 1, I64, 1, I32],      // 0: (i64) -> i32
		[0x60, 2, I64, I32, 0],      // 1: (i64, i32) -> ()
	];
	// Memory flags: 0x04 = memory64, 0x01 = has_max
	const imports = [
		[...strBytes("env"), ...strBytes("memory"), 0x02, 0x05, ...uleb(minPages), ...uleb(maxPages)],
	];
	const funcTypes = [[0], [1], [0], [1]];
	const exports = [
		[...strBytes("load32"), 0x00, 0],
		[...strBytes("store32"), 0x00, 1],
		[...strBytes("load8u"), 0x00, 2],
		[...strBytes("store8"), 0x00, 3],
	];
	const bodies = [
		funcBody([0x20, 0, 0x28, 0, 0]),          // local.get 0; i32.load align=0 offset=0
		funcBody([0x20, 0, 0x20, 1, 0x36, 0, 0]), // local.get 0; local.get 1; i32.store align=0 offset=0
		funcBody([0x20, 0, 0x2d, 0, 0]),          // local.get 0; i32.load8_u align=0 offset=0
		funcBody([0x20, 0, 0x20, 1, 0x3a, 0, 0]), // local.get 0; local.get 1; i32.store8 align=0 offset=0
	];
	return new Uint8Array([
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		...wasmSec(1, wasmVec(types)),
		...wasmSec(2, wasmVec(imports)),
		...wasmSec(3, wasmVec(funcTypes)),
		...wasmSec(7, wasmVec(exports)),
		...wasmSec(10, wasmVec(bodies)),
	]);
}

function fakeKernel(memory: WebAssembly.Memory) {
	const irqs: number[] = [];
	const logs: string[] = [];
	const k = {
		memory,
		irqAddr: 0,
		u8: () => new Uint8Array(memory.buffer),
		dv: () => new DataView(memory.buffer),
		setIrqBits(bits: number) { irqs.push(bits); },
		wake() {},
		log(m: string) { logs.push(m); },
	} as unknown as Kernel;
	return { k, irqs, logs };
}

describe("DaxHost", () => {
	it("places windows at >= 4 GiB, reports info, commits, unmaps, and resizes", async () => {
		const seed = new Uint8Array(4096 * 4);
		seed.fill(0x5a, 0, 4096);
		seed.fill(0xa5, 4096, 8192);
		const dev = new MemoryDaxDisk({
			diskSize: 4096 * 4,
			windowLen: 4096 * 8,
			initial: seed,
		});
		const totalPages = BigInt((DAX_DEFAULT_BASE + 512 * 1024) / 65536);
		const mem64 = new WebAssembly.Memory({ initial: totalPages, maximum: totalPages, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const { k, irqs } = fakeKernel(mem64);
		const host = new DaxHost(k, [dev]);

		assert.equal(host.requiredBytes(512 * 1024 * 1024), DAX_DEFAULT_BASE + 65536);
		host.attach(mem64);

		const imps = host.imports() as {
			wasm_driver_dax_info: (idx: number, info: bigint) => number;
			wasm_driver_dax_commit: (idx: number, tag: bigint) => number;
			wasm_driver_dax_unmap: (idx: number, off: bigint, len: bigint, tag: bigint) => number;
			wasm_driver_dax_reap: (done: bigint) => number;
			wasm_driver_dax_changed: () => number;
		};

		assert.equal(imps.wasm_driver_dax_info(0, 64n), 0);
		assert.equal(imps.wasm_driver_dax_info(1, 64n), -19);

		const dv = new DataView(mem64.buffer);
		assert.equal(dv.getBigUint64(64, true), BigInt(DAX_DEFAULT_BASE));
		assert.equal(dv.getBigUint64(72, true), BigInt(4096 * 8));
		assert.equal(dv.getBigUint64(80, true), BigInt(4096 * 4));
		assert.equal(dv.getUint32(88, true), 4096);
		assert.equal(dv.getUint32(92, true), 0);

		const win = host.window(0);
		assert.equal(win[0], 0x5a);
		assert.equal(win[4096], 0xa5);

		assert.equal(imps.wasm_driver_dax_commit(0, 1n), 0);
		assert.equal(imps.wasm_driver_dax_unmap(0, 0n, 4096n, 2n), 0);
		assert.equal(win[0], 0);
		assert.equal(win[4096], 0xa5);

		// Online resize raises IRQ_DAX and updates disk_size in info.
		host.resize(0, 4096 * 8);
		assert.equal(irqs.at(-1), 1 << IRQ_DAX);
		assert.equal(imps.wasm_driver_dax_changed(), 1);
		assert.equal(imps.wasm_driver_dax_changed(), 0);
		assert.equal(imps.wasm_driver_dax_info(0, 64n), 0);
		assert.equal(dv.getBigUint64(80, true), BigInt(4096 * 8));
	});

	it("invokes optional createMemory and attachMemory hooks", () => {
		const totalPages = BigInt((DAX_DEFAULT_BASE + 65536) / 65536);
		const customMem = new WebAssembly.Memory({ initial: totalPages, maximum: totalPages, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		let createdArgs: [number, number, boolean] | null = null;
		let attachedLayout: DaxMemoryLayout | null = null;
		let closed = false;
		const order: string[] = [];

		const dev: DaxDevice = {
			windowLen: 4096 * 8,
			diskSize: 4096 * 4,
			createMemory(ramBytes, totalBytes, shared) {
				createdArgs = [ramBytes, totalBytes, shared];
				order.push("createMemory");
				return customMem;
			},
			attachMemory(memory, layout) {
				assert.equal(memory, customMem);
				attachedLayout = layout;
				order.push("attachMemory");
			},
			attach(window) {
				assert.equal(window.byteOffset, DAX_DEFAULT_BASE);
				assert.equal(window.byteLength, 4096 * 8);
				order.push("attach");
			},
			close() {
				closed = true;
				order.push("close");
			},
		};

		const { k } = fakeKernel(customMem);
		const host = new DaxHost(k, [dev]);
		const req = host.requiredBytes(512 * 1024 * 1024);
		const mem = host.createMemory(512 * 1024 * 1024, req, false);
		assert.equal(mem, customMem);
		assert.deepEqual(createdArgs, [512 * 1024 * 1024, req, false]);

		host.attach(customMem);
		assert.deepEqual(attachedLayout, {
			ramLimit: DAX_DEFAULT_BASE,
			physBase: DAX_DEFAULT_BASE,
			windowLen: 4096 * 8,
			totalBytes: DAX_DEFAULT_BASE + 4096 * 8,
		});

		host.close();
		assert.equal(closed, true);
		assert.deepEqual(order, ["createMemory", "attachMemory", "attach", "close"]);
	});

	it("handles async commit completions via reap and IRQ_DAX", async () => {
		let resolveCommit!: () => void;
		const dev = {
			windowLen: 4096 * 4,
			diskSize: 4096 * 4,
			commit: () => new Promise<void>((r) => { resolveCommit = r; }),
		};
		const totalPages = BigInt((DAX_DEFAULT_BASE + 65536) / 65536);
		const mem64 = new WebAssembly.Memory({ initial: totalPages, maximum: totalPages, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const { k, irqs } = fakeKernel(mem64);
		const host = new DaxHost(k, [dev]);
		host.attach(mem64);

		const imps = host.imports() as {
			wasm_driver_dax_commit: (idx: number, tag: bigint) => number;
			wasm_driver_dax_reap: (done: bigint) => number;
		};

		assert.equal(imps.wasm_driver_dax_commit(0, 0x12345678n), 1);
		assert.equal(host.inflight, 1);
		assert.equal(imps.wasm_driver_dax_reap(128n), 0);

		resolveCommit();
		await new Promise((r) => setTimeout(r, 0));

		assert.equal(host.inflight, 0);
		assert.equal(irqs.at(-1), 1 << IRQ_DAX);
		assert.equal(imps.wasm_driver_dax_reap(128n), 1);
		const dv = new DataView(mem64.buffer);
		assert.equal(dv.getBigUint64(128, true), 0x12345678n);
		assert.equal(dv.getInt32(136, true), 0);
		assert.equal(imps.wasm_driver_dax_reap(128n), 0);
	});

	it("FileDaxDisk fallback (instrument: false) loads, commits dirty pages, unmaps, and resizes", () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "unkernel-dax-test-"));
		try {
			const img = path.join(dir, "disk.img");
			const init = new Uint8Array(4096 * 4);
			init.fill(0x11, 0, 4096);
			init.fill(0x22, 4096, 8192);
			fs.writeFileSync(img, init);

			const disk = new FileDaxDisk(img, { windowLen: 4096 * 8, instrument: false });
			assert.equal(disk.diskSize, 4096 * 4);
			assert.equal(disk.windowLen, 4096 * 8);
			assert.equal(disk.readOnly, false);

			const totalPages = BigInt((DAX_DEFAULT_BASE + 65536) / 65536);
			const mem64 = new WebAssembly.Memory({ initial: totalPages, maximum: totalPages, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
			const { k } = fakeKernel(mem64);
			const host = new DaxHost(k, [disk]);
			host.attach(mem64);
			assert.equal(disk.instrumented, false);

			const win = host.window(0);
			assert.equal(win[0], 0x11);
			assert.equal(win[4096], 0x22);

			// Modify page 2 directly in the DAX window and commit.
			win.fill(0x33, 8192, 12288);
			disk.commit(win, disk.diskSize);

			const onDisk1 = fs.readFileSync(img);
			assert.equal(onDisk1[0], 0x11);
			assert.equal(onDisk1[4096], 0x22);
			assert.equal(onDisk1[8192], 0x33);

			// Unmap page 1 and verify zeros in window and on disk.
			const imps = host.imports() as {
				wasm_driver_dax_unmap: (idx: number, off: bigint, len: bigint, tag: bigint) => number;
			};
			assert.equal(imps.wasm_driver_dax_unmap(0, 4096n, 4096n, 1n), 0);
			assert.equal(win[4096], 0);
			assert.equal(fs.readFileSync(img)[4096], 0);

			// Resize up to 8 pages and write page 7.
			host.resize(0, 4096 * 8);
			win.fill(0x77, 4096 * 7, 4096 * 8);
			disk.close();

			const onDisk2 = fs.readFileSync(img);
			assert.equal(onDisk2.byteLength, 4096 * 8);
			assert.equal(onDisk2[4096 * 7], 0x77);

			// Read-only flag is exposed.
			const roDisk = new FileDaxDisk(img, { readOnly: true, windowLen: DAX_SECTION_SIZE, instrument: false });
			const hostRo = new DaxHost(k, [roDisk]);
			const roImps = hostRo.imports() as { wasm_driver_dax_info: (idx: number, info: bigint) => number };
			assert.equal(roImps.wasm_driver_dax_info(0, 64n), 0);
			assert.equal(new DataView(mem64.buffer).getUint32(92, true), DAX_F_RO);
			roDisk.close();
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});

	it("FileDaxDisk instrumented: lazy demand-paging, O(dirty) commits, unmap, and resize", { skip: !hasWasmDax && "requires patched Node with v8.attachWasmDax()" }, () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "unkernel-dax-v8-"));
		try {
			const PAGE = 4096;
			const CHUNK = 64 * 1024;
			const INIT_MIB = 16;
			const WIN_MIB = 20;
			const INIT_BYTES = INIT_MIB * 1024 * 1024;
			const WIN_BYTES = WIN_MIB * 1024 * 1024;
			const INIT_PAGES = INIT_BYTES / PAGE; // 4096 pages

			// Create a 16 MiB file with a unique signature on every 4 KiB page.
			const img = path.join(dir, "lazy16m.img");
			const seed = new Uint8Array(INIT_BYTES);
			const seedDv = new DataView(seed.buffer);
			for (let p = 0; p < INIT_PAGES; p++) {
				seedDv.setUint32(p * PAGE, (0xa0000000 | p) >>> 0, true);
				seedDv.setUint32(p * PAGE + PAGE - 4, (0xb0000000 | p) >>> 0, true);
			}
			fs.writeFileSync(img, seed);

			const disk = new FileDaxDisk(img, { windowLen: WIN_BYTES, chunkSize: CHUNK });
			const totalWasmPages = BigInt((DAX_DEFAULT_BASE + WIN_BYTES) / 65536);
			const mem64 = new WebAssembly.Memory({
				initial: totalWasmPages,
				maximum: totalWasmPages,
				address: "i64",
			} as unknown as WebAssembly.MemoryDescriptor);

			const mod = new WebAssembly.Module(buildMem64Probe(totalWasmPages, totalWasmPages));
			const inst = new WebAssembly.Instance(mod, { env: { memory: mem64 } });
			const ex = inst.exports as {
				load32: (addr: bigint) => number;
				store32: (addr: bigint, val: number) => void;
				load8u: (addr: bigint) => number;
				store8: (addr: bigint, val: number) => void;
			};

			const { k } = fakeKernel(mem64);
			const host = new DaxHost(k, [disk]);
			host.attach(mem64);

			const imps = host.imports() as {
				wasm_driver_dax_commit: (idx: number, tag: bigint) => number;
				wasm_driver_dax_unmap: (idx: number, off: bigint, len: bigint, tag: bigint) => number;
			};

			// 1. Zero upfront load!
			assert.equal(disk.instrumented, true);
			assert.equal(disk.stats.instrumented, true);
			assert.equal(disk.stats.missingFaults, 0);
			assert.equal(disk.stats.pagesLoaded, 0);
			assert.equal(disk.dirtyCount, 0);

			const daxAddr = (pfn: number, off = 0) => BigInt(DAX_DEFAULT_BASE) + BigInt(pfn * PAGE + off);

			// 2. Reading 1 page loads ONLY 1 chunk (64 KiB = 16 pages), NOT all 4096 pages!
			assert.equal(ex.load32(daxAddr(1234, 0)) >>> 0, (0xa0000000 | 1234) >>> 0);
			assert.equal(ex.load32(daxAddr(1234, PAGE - 4)) >>> 0, (0xb0000000 | 1234) >>> 0);
			assert.equal(disk.stats.missingFaults, 1);
			assert.equal(disk.stats.pagesLoaded, CHUNK / PAGE);
			assert.equal(disk.dirtyCount, 0);
			assert.equal(disk.stateTable![1234], 1);
			assert.equal(disk.stateTable![0], 0);

			// Reading another page in the same 64 KiB chunk triggers zero additional faults.
			assert.equal(ex.load32(daxAddr(1235, 0)) >>> 0, (0xa0000000 | 1235) >>> 0);
			assert.equal(disk.stats.missingFaults, 1);
			assert.equal(disk.stats.pagesLoaded, CHUNK / PAGE);

			// Reading page 0 loads chunk 0 (16 pages).
			assert.equal(ex.load32(daxAddr(0, 0)) >>> 0, 0xa0000000 >>> 0);
			assert.equal(disk.stats.missingFaults, 2);
			assert.equal(disk.stats.pagesLoaded, 2 * (CHUNK / PAGE));
			assert.equal(disk.dirtyCount, 0);

			// 3. Scattered writes dirty ONLY the 3 written pages via state 1 -> 2 WP path.
			ex.store32(daxAddr(0, 0), 0x11112222);       // already state 1 -> WP 1 -> 2
			ex.store32(daxAddr(100, 0), 0x33334444);     // missing -> onMissing + WP 1 -> 2
			ex.store32(daxAddr(3000, 0), 0x55556666);    // missing -> onMissing + WP 1 -> 2
			ex.store32(daxAddr(100, 4), 0x77778888);     // already dirty -> no duplicate
			assert.equal(disk.dirtyCount, 3);
			assert.equal(disk.stateTable![0], 2);
			assert.equal(disk.stateTable![1], 1);
			assert.equal(disk.stateTable![100], 2);
			assert.equal(disk.stateTable![3000], 2);

			// O(dirty) commit flushes ONLY those 3 pages and rearms 2 -> 1.
			assert.equal(imps.wasm_driver_dax_commit(0, 1n), 0);
			assert.equal(disk.dirtyCount, 0);
			assert.equal(disk.stats.dirtyPagesCommitted, 3);
			assert.equal(disk.stateTable![0], 1);
			assert.equal(disk.stateTable![100], 1);
			assert.equal(disk.stateTable![3000], 1);

			// Verify exact bytes on disk!
			const disk1 = new DataView(fs.readFileSync(img).buffer);
			assert.equal(disk1.getUint32(0 * PAGE, true), 0x11112222);
			assert.equal(disk1.getUint32(1 * PAGE, true), (0xa0000000 | 1) >>> 0);
			assert.equal(disk1.getUint32(100 * PAGE, true), 0x33334444);
			assert.equal(disk1.getUint32(100 * PAGE + 4, true), 0x77778888);
			assert.equal(disk1.getUint32(101 * PAGE, true), (0xa0000000 | 101) >>> 0);
			assert.equal(disk1.getUint32(3000 * PAGE, true), 0x55556666);
			assert.equal(disk1.getUint32(3001 * PAGE, true), (0xa0000000 | 3001) >>> 0);

			// Writing page 100 again after commit re-dirties ONLY page 100 (rearm worked).
			ex.store32(daxAddr(100, 0), 0x9999aaaa | 0);
			assert.equal(disk.dirtyCount, 1);
			assert.equal(imps.wasm_driver_dax_commit(0, 2n), 0);
			assert.equal(disk.stats.dirtyPagesCommitted, 4);
			assert.equal(new DataView(fs.readFileSync(img).buffer).getUint32(100 * PAGE, true), 0x9999aaaa);

			// 4. unmap (discard): clean loaded page (1), dirty page in dirtyList (5), and unloaded page (2000).
			ex.store32(daxAddr(5, 0), 0xdeadbeef | 0);
			assert.equal(disk.stateTable![5], 2);
			assert.equal(disk.dirtyCount, 1);
			assert.equal(disk.stateTable![1], 1);
			assert.equal(disk.stateTable![2000], 0);

			assert.equal(imps.wasm_driver_dax_unmap(0, BigInt(1 * PAGE), BigInt(PAGE), 3n), 0);
			assert.equal(imps.wasm_driver_dax_unmap(0, BigInt(5 * PAGE), BigInt(PAGE), 4n), 0);
			assert.equal(imps.wasm_driver_dax_unmap(0, BigInt(2000 * PAGE), BigInt(PAGE), 5n), 0);
			assert.equal(disk.stateTable![1], 0);
			assert.equal(disk.stateTable![5], 0);
			assert.equal(disk.stateTable![2000], 0);

			// Commit after unmap must NOT overwrite zeroed page 5 with stale data.
			assert.equal(imps.wasm_driver_dax_commit(0, 6n), 0);
			const disk2 = new DataView(fs.readFileSync(img).buffer);
			assert.equal(disk2.getUint32(1 * PAGE, true), 0);
			assert.equal(disk2.getUint32(5 * PAGE, true), 0);
			assert.equal(disk2.getUint32(2000 * PAGE, true), 0);

			// Reading discarded pages via Wasm returns 0 (lazy zero reload) without clobbering neighbor page 0!
			assert.equal(ex.load32(daxAddr(1, 0)), 0);
			assert.equal(ex.load32(daxAddr(5, 0)), 0);
			assert.equal(ex.load32(daxAddr(2000, 0)), 0);
			assert.equal(ex.load32(daxAddr(0, 0)) >>> 0, 0x11112222);

			// Re-writing previously discarded page 5 and committing persists the new bytes.
			ex.store32(daxAddr(5, 0), 0xfeedface | 0);
			assert.equal(imps.wasm_driver_dax_commit(0, 7n), 0);
			assert.equal(new DataView(fs.readFileSync(img).buffer).getUint32(5 * PAGE, true), 0xfeedface);

			// 5. Online resize: 16 MiB -> 20 MiB keeps new pages state = 0 (no eager load).
			const loadedBeforeResize = disk.stats.pagesLoaded;
			host.resize(0, WIN_BYTES);
			assert.equal(disk.stats.pagesLoaded, loadedBeforeResize);
			assert.equal(disk.stateTable![INIT_PAGES], 0);
			assert.equal(disk.stateTable![WIN_BYTES / PAGE - 1], 0);

			// First read of grown page faults lazily, reads 0, marks state = 1.
			const lastPfn = WIN_BYTES / PAGE - 1;
			assert.equal(ex.load32(daxAddr(lastPfn, 0)), 0);
			assert.equal(disk.stateTable![lastPfn], 1);
			assert.equal(disk.dirtyCount, 0);

			// Write grown page and close host (flushes dirty pages and detaches V8 DAX).
			ex.store32(daxAddr(lastPfn, 0), 0xcafebabe | 0);
			assert.equal(disk.stateTable![lastPfn], 2);
			assert.equal(disk.dirtyCount, 1);
			host.close();
			assert.equal(disk.instrumented, false);

			const diskFinal = fs.readFileSync(img);
			assert.equal(diskFinal.byteLength, WIN_BYTES);
			assert.equal(new DataView(diskFinal.buffer, diskFinal.byteOffset, diskFinal.byteLength).getUint32(lastPfn * PAGE, true), 0xcafebabe);
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});

	it("guards multi-device linear memory sharing for instrumented FileDaxDisk", { skip: !hasWasmDax && "requires patched Node with v8.attachWasmDax()" }, () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "unkernel-dax-multi-"));
		try {
			const imgA = path.join(dir, "a.img");
			const imgB = path.join(dir, "b.img");
			fs.writeFileSync(imgA, new Uint8Array(4096 * 4).fill(0x41));
			fs.writeFileSync(imgB, new Uint8Array(4096 * 4).fill(0x42));

			const winBytes = 4096 * 4;
			// Explicit instrument: true with multiple devices must throw cleanly.
			const d1 = new FileDaxDisk(imgA, { windowLen: winBytes, instrument: true });
			const d2 = new FileDaxDisk(imgB, { windowLen: winBytes, instrument: true });
			const totalBytes = DAX_DEFAULT_BASE + DAX_SECTION_SIZE + 65536;
			const mem64 = new WebAssembly.Memory({
				initial: BigInt(totalBytes / 65536),
				maximum: BigInt(totalBytes / 65536),
				address: "i64",
			} as unknown as WebAssembly.MemoryDescriptor);
			const { k } = fakeKernel(mem64);
			const hostStrict = new DaxHost(k, [d1, d2]);
			assert.throws(() => hostStrict.attach(mem64), /single DAX device/);
			hostStrict.close();

			// Auto mode falls back cleanly to non-instrumented mode so both devices work.
			const a1 = new FileDaxDisk(imgA, { windowLen: winBytes });
			const a2 = new FileDaxDisk(imgB, { windowLen: winBytes });
			const hostAuto = new DaxHost(k, [a1, a2]);
			hostAuto.attach(mem64);
			assert.equal(a1.instrumented, false);
			assert.equal(a2.instrumented, false);
			assert.equal(hostAuto.window(0)[0], 0x41);
			assert.equal(hostAuto.window(1)[0], 0x42);
			hostAuto.close();
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});

	it("validates DAX snapshot geometry and round-trips it through encodeSnapshot/decodeSnapshot", () => {
		const saved: DaxDeviceSnapshot[] = [{
			physBase: DAX_DEFAULT_BASE,
			windowLen: 768 * 1024 * 1024,
			diskSize: 640 * 1024 * 1024,
			pageSize: 4096,
			readOnly: false,
		}];
		assert.equal(snapshotDaxMismatch(undefined, []), null);
		assert.equal(snapshotDaxMismatch([], []), null);
		assert.equal(snapshotDaxMismatch(saved, [{ ...saved[0]! }]), null);

		assert.match(snapshotDaxMismatch(saved, []) ?? "", /1 DAX device\(s\), which this machine is not given/);
		assert.match(snapshotDaxMismatch(undefined, saved) ?? "", /no DAX devices, but this machine is given 1/);
		assert.match(snapshotDaxMismatch(saved, [{ ...saved[0]!, physBase: DAX_DEFAULT_BASE + DAX_SECTION_SIZE }]) ?? "", /kwdax0 physBase/);
		assert.match(snapshotDaxMismatch(saved, [{ ...saved[0]!, windowLen: 512 * 1024 * 1024 }]) ?? "", /kwdax0 windowLen/);
		assert.match(snapshotDaxMismatch(saved, [{ ...saved[0]!, diskSize: 320 * 1024 * 1024 }]) ?? "", /kwdax0 diskSize/);
		assert.match(snapshotDaxMismatch(saved, [{ ...saved[0]!, pageSize: 8192 }]) ?? "", /kwdax0 pageSize/);
		assert.match(snapshotDaxMismatch(saved, [{ ...saved[0]!, readOnly: true }]) ?? "", /kwdax0 readOnly/);

		const snap: KernelSnapshot = {
			version: 1,
			fingerprint: "test-kernel",
			cpus: 1,
			memory64: true,
			memory: new Uint8Array(65536),
			freeBytes: 0,
			monotonicMs: 123,
			consoleSize: 0,
			input: new Uint8Array(0),
			disks: [],
			devices: { dax: saved },
		};
		const decoded = decodeSnapshot(encodeSnapshot(snap));
		assert.deepEqual(decoded.devices.dax, saved);
	});
});
