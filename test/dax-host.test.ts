// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for DaxHost, MemoryDaxDisk and FileDaxDisk.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { DAX_DEFAULT_BASE, DAX_F_RO, DAX_SECTION_SIZE, DaxHost, IRQ_DAX, MemoryDaxDisk, type DaxDevice, type DaxDeviceSnapshot, type DaxMemoryLayout } from "../js/core/dax.ts";
import type { Kernel } from "../js/core/kernel.ts";
import { decodeSnapshot, encodeSnapshot, snapshotDaxMismatch, type KernelSnapshot } from "../js/core/snapshot.ts";
import { FileDaxDisk } from "../js/node/dax.ts";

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

		host.attach(customMem, 512 * 1024 * 1024);
		assert.deepEqual(attachedLayout, {
			ramLimit: DAX_DEFAULT_BASE,
			ramBytes: 512 * 1024 * 1024,
			physBase: DAX_DEFAULT_BASE,
			windowLen: 4096 * 8,
			totalBytes: DAX_DEFAULT_BASE + 4096 * 8,
		});

		host.close();
		assert.equal(closed, true);
		assert.deepEqual(order, ["createMemory", "attachMemory", "attach", "close"]);
	});

	it("supports attachMemory backends whose memory.buffer exposes only guest RAM", async () => {
		const ramBytes = 65536 * 4;
		const ramOnlyMem = new WebAssembly.Memory({ initial: 4n, maximum: 4n, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const calls: string[] = [];
		const dev: DaxDevice = {
			windowLen: 4096 * 8,
			diskSize: 4096 * 4,
			attachMemory(_mem, layout) {
				assert.equal(layout.ramBytes, ramBytes);
				assert.equal(layout.physBase, DAX_DEFAULT_BASE);
				assert.equal(layout.windowLen, 4096 * 8);
				calls.push("attachMemory");
			},
			commit(win, diskSize) {
				assert.equal(win.byteLength, 0);
				calls.push(`commit:${diskSize}`);
			},
			unmap(win, off, len) {
				assert.equal(win.byteLength, 0);
				calls.push(`unmap:${off}+${len}`);
			},
			resize(newSize, win) {
				assert.equal(win.byteLength, 0);
				calls.push(`resize:${newSize}`);
			},
		};
		const { k } = fakeKernel(ramOnlyMem);
		const host = new DaxHost(k, [dev]);
		host.attach(ramOnlyMem, ramBytes);

		assert.equal(host.window(0).byteLength, 0);
		const imps = host.imports() as {
			wasm_driver_dax_commit: (idx: number, tag: bigint) => number;
			wasm_driver_dax_unmap: (idx: number, off: bigint, len: bigint, tag: bigint) => number;
		};
		assert.equal(imps.wasm_driver_dax_commit(0, 1n), 0);
		assert.equal(imps.wasm_driver_dax_unmap(0, 4096n, 4096n, 2n), 0);
		await host.commitAll();
		host.resize(0, 4096 * 8);
		assert.deepEqual(calls, [
			"attachMemory",
			"commit:16384",
			"unmap:4096+4096",
			"commit:16384",
			"resize:32768",
		]);

		// Without attachMemory, window() must still reject a buffer that does not cover the DAX window.
		const plain = new MemoryDaxDisk({ diskSize: 4096 * 4, windowLen: 4096 * 8 });
		const plainHost = new DaxHost(k, [plain]);
		assert.throws(() => plainHost.attach(ramOnlyMem, ramBytes), RangeError);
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

	it("FileDaxDisk loads, commits dirty pages, unmaps, and resizes", () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "unkernel-dax-test-"));
		try {
			const img = path.join(dir, "disk.img");
			const init = new Uint8Array(4096 * 4);
			init.fill(0x11, 0, 4096);
			init.fill(0x22, 4096, 8192);
			fs.writeFileSync(img, init);

			const disk = new FileDaxDisk(img, { windowLen: 4096 * 8 });
			assert.equal(disk.diskSize, 4096 * 4);
			assert.equal(disk.windowLen, 4096 * 8);
			assert.equal(disk.readOnly, false);

			const totalPages = BigInt((DAX_DEFAULT_BASE + 65536) / 65536);
			const mem64 = new WebAssembly.Memory({ initial: totalPages, maximum: totalPages, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
			const { k } = fakeKernel(mem64);
			const host = new DaxHost(k, [disk]);
			host.attach(mem64);

			const win = host.window(0);
			assert.equal(win[0], 0x11);
			assert.equal(win[4096], 0x22);

			// Modify page 2 directly in the DAX window and commit.
			win.fill(0x33, 8192, 12288);
			disk.commit(win, disk.diskSize);
			assert.equal(disk.stats.commits, 1);
			assert.equal(disk.stats.dirtyPagesCommitted, 1);

			const onDisk1 = fs.readFileSync(img);
			assert.equal(onDisk1[0], 0x11);
			assert.equal(onDisk1[4096], 0x22);
			assert.equal(onDisk1[8192], 0x33);

			// Unmap page 1 and verify zeros in window and on disk.
			const imps = host.imports() as {
				wasm_driver_dax_unmap: (idx: number, off: bigint, len: bigint, tag: bigint) => number;
			};
			assert.equal(imps.wasm_driver_dax_unmap(0, 4096n, 4096n, 1n), 0);
			assert.equal(disk.stats.unmaps, 1);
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
			const roDisk = new FileDaxDisk(img, { readOnly: true, windowLen: DAX_SECTION_SIZE });
			const hostRo = new DaxHost(k, [roDisk]);
			const roImps = hostRo.imports() as { wasm_driver_dax_info: (idx: number, info: bigint) => number };
			assert.equal(roImps.wasm_driver_dax_info(0, 64n), 0);
			assert.equal(new DataView(mem64.buffer).getUint32(92, true), DAX_F_RO);
			roDisk.close();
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
