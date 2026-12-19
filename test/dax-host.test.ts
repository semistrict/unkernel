// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for DaxHost, MemoryDaxDisk and FileDaxDisk.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { DAX_DEFAULT_BASE, DAX_F_RO, DAX_SECTION_SIZE, DAX_SUBSECTION_SIZE, DaxHost, IRQ_DAX, MemoryDaxDisk, type DaxDevice, type DaxDeviceSnapshot, type DaxMemoryLayout } from "../js/core/dax.ts";
import { applyDaxMemLimit, type Kernel } from "../js/core/kernel.ts";
import type { Platform } from "../js/core/instance.ts";
import { decodeSnapshot, encodeSnapshot, snapshotDaxMismatch, type KernelSnapshot } from "../js/core/snapshot.ts";
import { checkWorkerOptions } from "../js/core/worker-host.ts";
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
			windowLen: DAX_SUBSECTION_SIZE,
			initial: seed,
		});
		const totalPages = BigInt((DAX_DEFAULT_BASE + DAX_SUBSECTION_SIZE) / 65536);
		const mem64 = new WebAssembly.Memory({ initial: totalPages, maximum: totalPages, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const { k, irqs } = fakeKernel(mem64);
		const host = new DaxHost(k, [dev]);

		assert.equal(host.requiredBytes(512 * 1024 * 1024), DAX_DEFAULT_BASE + DAX_SUBSECTION_SIZE);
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
		assert.equal(dv.getBigUint64(72, true), BigInt(DAX_SUBSECTION_SIZE));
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

	it("rejects overlapping windows, shared sections, and unaligned geometry", () => {
		const dummyMem = new WebAssembly.Memory({ initial: 1n, maximum: 1n, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const { k } = fakeKernel(dummyMem);

		// Unaligned physBase (not 128 MiB section-aligned).
		assert.throws(
			() => new DaxHost(k, [new MemoryDaxDisk({ diskSize: 4096, windowLen: DAX_SUBSECTION_SIZE, physBase: DAX_DEFAULT_BASE + 4096 })]),
			/section-aligned/,
		);
		// Sub-2 MiB windowLen.
		assert.throws(
			() => new DaxHost(k, [new MemoryDaxDisk({ diskSize: 4096, windowLen: 4096 * 8 })]),
			/multiple of 2097152/,
		);
		// Identical / overlapping explicit physBase.
		assert.throws(
			() => new DaxHost(k, [
				new MemoryDaxDisk({ diskSize: 4096, windowLen: DAX_SUBSECTION_SIZE, physBase: DAX_DEFAULT_BASE }),
				new MemoryDaxDisk({ diskSize: 4096, windowLen: DAX_SUBSECTION_SIZE, physBase: DAX_DEFAULT_BASE }),
			]),
			/overlaps/,
		);
		// Multi-section first device overlapping second device's explicit physBase.
		assert.throws(
			() => new DaxHost(k, [
				new MemoryDaxDisk({ diskSize: 4096, windowLen: DAX_SECTION_SIZE + DAX_SUBSECTION_SIZE, physBase: DAX_DEFAULT_BASE }),
				new MemoryDaxDisk({ diskSize: 4096, windowLen: DAX_SUBSECTION_SIZE, physBase: DAX_DEFAULT_BASE + DAX_SECTION_SIZE }),
			]),
			/overlaps/,
		);
		// Disjoint 128 MiB sections succeed.
		const ok = new DaxHost(k, [
			new MemoryDaxDisk({ diskSize: 4096, windowLen: DAX_SUBSECTION_SIZE, physBase: DAX_DEFAULT_BASE }),
			new MemoryDaxDisk({ diskSize: 4096, windowLen: DAX_SUBSECTION_SIZE, physBase: DAX_DEFAULT_BASE + DAX_SECTION_SIZE }),
		]);
		assert.equal(ok.entries.length, 2);
	});

	it("invokes optional createMemory and attachMemory hooks", () => {
		const totalPages = BigInt((DAX_DEFAULT_BASE + DAX_SUBSECTION_SIZE) / 65536);
		const customMem = new WebAssembly.Memory({ initial: totalPages, maximum: totalPages, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		let createdArgs: [number, number, boolean] | null = null;
		let attachedLayout: DaxMemoryLayout | null = null;
		let closed = false;
		const order: string[] = [];

		const dev: DaxDevice = {
			windowLen: DAX_SUBSECTION_SIZE,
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
				assert.equal(window.byteLength, DAX_SUBSECTION_SIZE);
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
			windowLen: DAX_SUBSECTION_SIZE,
			totalBytes: DAX_DEFAULT_BASE + DAX_SUBSECTION_SIZE,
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
			windowLen: DAX_SUBSECTION_SIZE,
			diskSize: 4096 * 4,
			attachMemory(_mem, layout) {
				assert.equal(layout.ramBytes, ramBytes);
				assert.equal(layout.physBase, DAX_DEFAULT_BASE);
				assert.equal(layout.windowLen, DAX_SUBSECTION_SIZE);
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

		// RAM-only attachMemory backend WITHOUT a resize() hook must reject resize.
		const noResizeDev: DaxDevice = {
			windowLen: DAX_SUBSECTION_SIZE,
			diskSize: 4096 * 4,
			attachMemory() {},
		};
		const noResizeHost = new DaxHost(k, [noResizeDev]);
		noResizeHost.attach(ramOnlyMem, ramBytes);
		assert.throws(() => noResizeHost.resize(0, 4096 * 8), /without a device\.resize\(\) hook/);
		assert.equal(noResizeDev.diskSize, 4096 * 4);

		// Resize is frozen while snapshotHeld is true.
		(k as unknown as { snapshotHeld: boolean }).snapshotHeld = true;
		assert.throws(() => host.resize(0, 4096 * 12), /while a snapshot is in progress/);
		(k as unknown as { snapshotHeld: boolean }).snapshotHeld = false;

		// Without attachMemory, window() must still reject a buffer that does not cover the DAX window.
		const plain = new MemoryDaxDisk({ diskSize: 4096 * 4, windowLen: DAX_SUBSECTION_SIZE });
		const plainHost = new DaxHost(k, [plain]);
		assert.throws(() => plainHost.attach(ramOnlyMem, ramBytes), RangeError);
	});

	it("handles async commit completions, failing resize rollback, and sibling sync throw in commitAll", async () => {
		let resolveCommit!: () => void;
		let rejectCommit0!: (e: Error) => void;
		const dev0: DaxDevice = {
			windowLen: DAX_SUBSECTION_SIZE,
			diskSize: 4096 * 4,
			commit: () => new Promise<void>((r) => { resolveCommit = r; }),
			resize: () => { throw new Error("ftruncate failed"); },
		};
		const totalPages = BigInt((DAX_DEFAULT_BASE + DAX_SUBSECTION_SIZE) / 65536);
		const mem64 = new WebAssembly.Memory({ initial: totalPages, maximum: totalPages, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const { k, irqs } = fakeKernel(mem64);
		const host = new DaxHost(k, [dev0]);
		host.attach(mem64);

		// Failing resize must NOT update diskSize or raise IRQ_DAX.
		assert.throws(() => host.resize(0, 4096 * 8), /ftruncate failed/);
		assert.equal(dev0.diskSize, 4096 * 4);
		assert.equal(host.changedMask, 0);
		assert.equal(irqs.length, 0);

		const imps = host.imports() as {
			wasm_driver_dax_commit: (idx: number, tag: bigint) => number;
			wasm_driver_dax_reap: (done: bigint) => number;
		};

		assert.equal(imps.wasm_driver_dax_commit(0, 0x12345678n), 1);
		assert.equal(host.inflight, 1);
		assert.equal(imps.wasm_driver_dax_reap(128n), 0);

		// A sync mark taken while an older async commit is already in flight must NOT
		// resolve when that older commit completes — only a commit issued AFTER the mark qualifies.
		const syncMarks = host.commitMarks();
		let syncResolved = false;
		const syncWait = host.whenCommitted(syncMarks).then((ok) => { syncResolved = ok; });

		resolveCommit();
		await new Promise((r) => setTimeout(r, 0));
		assert.equal(syncResolved, false);

		assert.equal(host.inflight, 0);
		assert.equal(irqs.at(-1), 1 << IRQ_DAX);
		assert.equal(imps.wasm_driver_dax_reap(128n), 1);
		const dv = new DataView(mem64.buffer);
		assert.equal(dv.getBigUint64(128, true), 0x12345678n);
		assert.equal(dv.getInt32(136, true), 0);
		assert.equal(imps.wasm_driver_dax_reap(128n), 0);

		// Now issue a commit AFTER syncMarks and verify syncWait resolves true.
		assert.equal(imps.wasm_driver_dax_commit(0, 0x2222n), 1);
		resolveCommit();
		await syncWait;
		assert.equal(syncResolved, true);
		assert.equal(imps.wasm_driver_dax_reap(128n), 1);

		// commitAll() must still observe an async commit when a sibling throws synchronously.
		const ramMem = new WebAssembly.Memory({ initial: 4n, maximum: 4n, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const asyncDev: DaxDevice = {
			windowLen: DAX_SUBSECTION_SIZE,
			diskSize: 4096 * 4,
			attachMemory() {},
			commit: () => new Promise<void>((_, rej) => { rejectCommit0 = rej; }),
		};
		const throwDev: DaxDevice = {
			windowLen: DAX_SUBSECTION_SIZE,
			diskSize: 4096 * 4,
			attachMemory() {},
			commit: () => { throw new Error("sync boom"); },
		};
		const multi = new DaxHost(fakeKernel(ramMem).k, [asyncDev, throwDev]);
		multi.attach(ramMem, 65536 * 4);
		const p = multi.commitAll();
		rejectCommit0(new Error("async boom"));
		await assert.rejects(p, /async boom|sync boom/);

		// Cross-realm thenable (not `instanceof Promise`) must be awaited by commitAll and wasm imports.
		let resolveThenable!: () => void;
		const thenable = { then: (res: () => void) => { resolveThenable = res; } };
		const thenableDev: DaxDevice = {
			windowLen: DAX_SUBSECTION_SIZE,
			diskSize: 4096 * 4,
			attachMemory() {},
			commit: () => thenable as unknown as Promise<void>,
		};
		const thenableHost = new DaxHost(fakeKernel(ramMem).k, [thenableDev]);
		thenableHost.attach(ramMem, 65536 * 4);
		let commitSettled = false;
		const cp = thenableHost.commitAll().then(() => { commitSettled = true; });
		await new Promise((r) => setTimeout(r, 0));
		assert.equal(commitSettled, false);
		resolveThenable();
		await cp;
		assert.equal(commitSettled, true);
		const tImps = thenableHost.imports() as { wasm_driver_dax_commit: (idx: number, tag: bigint) => number };
		assert.equal(tImps.wasm_driver_dax_commit(0, 99n), 1);
		assert.equal(thenableHost.inflight, 1);
		await new Promise((r) => setTimeout(r, 0));
		resolveThenable();
		await new Promise((r) => setTimeout(r, 0));
		assert.equal(thenableHost.inflight, 0);
	});

	it("FileDaxDisk loads, commits dirty pages, unmaps, resizes, hashes, and drops uncommitted writes on close", () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "unkernel-dax-test-"));
		try {
			const img = path.join(dir, "disk.img");
			const init = new Uint8Array(4096 * 4);
			init.fill(0x11, 0, 4096);
			init.fill(0x22, 4096, 8192);
			fs.writeFileSync(img, init);

			const disk = new FileDaxDisk(img, { windowLen: DAX_SUBSECTION_SIZE });
			assert.equal(disk.diskSize, 4096 * 4);
			assert.equal(disk.windowLen, DAX_SUBSECTION_SIZE);
			assert.equal(disk.readOnly, false);

			// FileDaxDisk and MemoryDaxDisk produce the exact same SHA-256 identity for identical bytes.
			const memCopy = new MemoryDaxDisk({ diskSize: 4096 * 4, windowLen: DAX_SUBSECTION_SIZE, initial: init });
			assert.deepEqual(disk.snapshotState(), memCopy.snapshotState());

			const totalPages = BigInt((DAX_DEFAULT_BASE + DAX_SUBSECTION_SIZE) / 65536);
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

			// Resize up to 8 pages, write page 7, explicitly flush, then write page 6 WITHOUT flushing before close.
			host.resize(0, 4096 * 8);
			win.fill(0x77, 4096 * 7, 4096 * 8);
			disk.flush();
			win.fill(0x99, 4096 * 6, 4096 * 7);
			disk.close();

			const onDisk2 = fs.readFileSync(img);
			assert.equal(onDisk2.byteLength, 4096 * 8);
			assert.equal(onDisk2[4096 * 7], 0x77);
			// Uncommitted write on page 6 must NOT be flushed implicitly by close().
			assert.equal(onDisk2[4096 * 6], 0);

			// Unaligned file size must be rejected so online growth cannot expose a trailing fragment.
			const unaligned = path.join(dir, "unaligned.img");
			fs.writeFileSync(unaligned, new Uint8Array(4096 * 2 + 123));
			assert.throws(() => new FileDaxDisk(unaligned, { windowLen: DAX_SUBSECTION_SIZE }), /must be a positive multiple of 4096/);

			// Read-only flag is exposed and resize is rejected.
			const roDisk = new FileDaxDisk(img, { readOnly: true, windowLen: DAX_SECTION_SIZE });
			const hostRo = new DaxHost(k, [roDisk]);
			const roImps = hostRo.imports() as { wasm_driver_dax_info: (idx: number, info: bigint) => number };
			assert.equal(roImps.wasm_driver_dax_info(0, 64n), 0);
			assert.equal(new DataView(mem64.buffer).getUint32(92, true), DAX_F_RO);
			assert.throws(() => hostRo.resize(0, 4096 * 16), /read-only/);
			roDisk.close();
		} finally {
			fs.rmSync(dir, { recursive: true, force: true });
		}
	});

	it("validates DAX snapshot geometry and backing identity, cmdline mem limit, and worker-mode rejection", () => {
		const saved: DaxDeviceSnapshot[] = [{
			physBase: DAX_DEFAULT_BASE,
			windowLen: 768 * 1024 * 1024,
			diskSize: 640 * 1024 * 1024,
			pageSize: 4096,
			readOnly: false,
			identity: "sha256:aaaa",
			gen: 0,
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
		assert.match(snapshotDaxMismatch(saved, [{ ...saved[0]!, identity: "sha256:bbbb" }]) ?? "", /backing contents\/identity/);
		assert.match(snapshotDaxMismatch(saved, [{ ...saved[0]!, identity: undefined }]) ?? "", /no snapshotState/);
		assert.match(snapshotDaxMismatch([{ ...saved[0]!, identity: undefined }], saved) ?? "", /no backing identity/);
		assert.match(snapshotDaxMismatch(saved, [{ ...saved[0]!, gen: 1 }]) ?? "", /generation/);

		// Live double-attach of a MemoryDaxDisk is rejected, and closing the failed
		// second DaxHost must NOT detach or overwrite the first VM's live MemoryDaxDisk.
		const memSeed = new Uint8Array(4096 * 2).fill(0xab);
		const mDisk = new MemoryDaxDisk({ diskSize: 4096 * 2, windowLen: DAX_SUBSECTION_SIZE, initial: memSeed });
		const totalPages = BigInt((DAX_DEFAULT_BASE + DAX_SUBSECTION_SIZE) / 65536);
		const vmMem1 = new WebAssembly.Memory({ initial: totalPages, maximum: totalPages, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const vmMem2 = new WebAssembly.Memory({ initial: totalPages, maximum: totalPages, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const hostA = new DaxHost(fakeKernel(vmMem1).k, [mDisk]);
		hostA.attach(vmMem1);
		hostA.window(0).fill(0xcd, 0, 4096);
		const hostB = new DaxHost(fakeKernel(vmMem2).k, [mDisk]);
		assert.throws(() => hostB.attach(vmMem2), /already attached/);
		hostB.close(); // Failed VM B cleanup must NOT release VM A's attachment!
		// VM A writes again after B's failed attach + close; snapshotState must still reflect A's live window!
		hostA.window(0).fill(0xef, 4096, 8192);
		const idAfterEdit = mDisk.snapshotState();
		hostA.close();
		assert.deepEqual(mDisk.snapshotState(), idAfterEdit);
		// Now that VM A closed cleanly, VM C can attach and receives A's final bytes.
		const hostC = new DaxHost(fakeKernel(vmMem2).k, [mDisk]);
		hostC.attach(vmMem2);
		assert.equal(hostC.window(0)[0], 0xcd);
		assert.equal(hostC.window(0)[4096], 0xef);
		assert.deepEqual(mDisk.snapshotState(), idAfterEdit);
		hostC.close();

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

		// applyDaxMemLimit handles Linux quoting rules, places mem= before `--`, allows smaller mem=, and rejects larger/tiny/invalid/truncated cmdlines.
		const ram = 512 * 1024 * 1024;
		assert.equal(applyDaxMemLimit("console=hvc0 rdinit=/init", ram), "mem=524288K console=hvc0 rdinit=/init");
		assert.equal(applyDaxMemLimit("console=hvc0 -- mem=2G", ram), "mem=524288K console=hvc0 -- mem=2G");
		assert.equal(applyDaxMemLimit("console=hvc0 mem=256M", ram), "mem=524288K console=hvc0 mem=256M");
		assert.throws(() => applyDaxMemLimit("console=hvc0 mem=1G", ram), /exceeds allocated guest RAM/);
		assert.throws(() => applyDaxMemLimit('console=hvc0 "mem=1G"', ram), /quoted mem=/);
		assert.throws(() => applyDaxMemLimit('console=hvc0 mem="1G"', ram), /quoted mem=/);
		assert.throws(() => applyDaxMemLimit('console=hvc0 mem=16"M"', ram), /quoted mem=/);
		assert.throws(() => applyDaxMemLimit("console=hvc0 mem=4K", ram), /below minimum guest RAM/);
		assert.throws(() => applyDaxMemLimit("console=hvc0 mem=0", ram), /exceeds allocated guest RAM/);
		assert.throws(() => applyDaxMemLimit("console=hvc0 mem=bogus", ram), /exceeds allocated guest RAM/);
		assert.throws(() => applyDaxMemLimit("x".repeat(505), ram), /COMMAND_LINE_SIZE/);

		// Worker mode must reject dax upfront.
		const fakePlatform = { spawnWorker: () => { throw new Error("unused"); } } as unknown as Platform;
		assert.throws(
			() => checkWorkerOptions(fakePlatform, { dax: [new MemoryDaxDisk({ diskSize: 4096, windowLen: DAX_SUBSECTION_SIZE })] }),
			/dax is inline only/,
		);
	});
});
