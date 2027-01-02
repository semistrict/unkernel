// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Comprehensive adversarial & positive test suite for load-time MMU SFI
// verification (`js/core/mmu-verify.ts`) and `ProgramHost` untrusted-guest
// enforcement (`js/core/programs.ts`).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MmuVerifyError, PROGRAM_EXPORTS, verifyMmuModule } from "../js/core/mmu-verify.ts";
import { PageTable } from "../js/core/page-table.ts";
import { ProgramHost } from "../js/core/programs.ts";
import {
	G_EPOCH,
	G_TLS,
	PT_WRITE_OFFSET,
	VAL_F32,
	VAL_F64,
	VAL_FUNCREF,
	VAL_I32,
	VAL_I64,
	VAL_V128,
	buildMmuModule,
	emitValidLoad32,
	emitValidPbInit,
	memarg,
	sleb,
	str,
	uleb,
} from "./mmu-wasm-builder.ts";

/** Assert `bytes` is a valid WebAssembly module (when `wasmValid` is true) AND rejected by `verifyMmuModule`. */
function assertRejected(bytes: Uint8Array<ArrayBuffer>, pattern: RegExp, wasmValid = true): void {
	if (wasmValid) {
		assert.doesNotThrow(() => new WebAssembly.Module(bytes), "attack fixture should be valid Wasm so verifier (not V8) is what rejects it");
	}
	assert.throws(() => verifyMmuModule(bytes), (err: unknown) => {
		assert.ok(err instanceof MmuVerifyError, `expected MmuVerifyError, got ${String(err)}`);
		assert.match(err.message, pattern);
		return true;
	});
}

/** Assert `bytes` passes BOTH `verifyMmuModule` AND `new WebAssembly.Module`. */
function assertAccepted(bytes: Uint8Array<ArrayBuffer>): void {
	assert.doesNotThrow(() => verifyMmuModule(bytes));
	assert.doesNotThrow(() => new WebAssembly.Module(bytes));
}

/** A load from a constant address, `pageOff` of which is its place in its page. Local 1 is for the page's number. */
function loadConstant(address: number[], pageOff: number, tee: number[] = []): number[] {
	return [
		...address, ...tee,
		0xa7, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
		0x04, 0x40, 0x05,
		0x20, 1, 0xad, 0x42, 12, 0x86, 0x28, ...memarg(2, 0, pageOff), 0x1a,
		0x0b,
	];
}

describe("MMU load-time verifier: valid instrumented patterns", () => {
	it("accepts minimal valid MMU v2 module, and says how large its data is", () => {
		const mod = buildMmuModule({ memSize: 0x1234 });
		assertAccepted(mod);
		assert.equal(verifyMmuModule(mod).memSize, 0x1234);
	});

	it("accepts valid single-page load, wrap-safe base+offset, and grouped RW PB", () => {
		const mod = buildMmuModule({
			targetLocals: [
				[4, VAL_I32], // 1: p, 2: va32, 3: off, 4: tmp
				[4, VAL_I64], // 5: a, 6: pb, 7: saved_epoch, 8: base
			],
			targetCode: [
				// Save epoch at entry: loc 7 = g_mmu_epoch 
				0x23, G_EPOCH, 0x21, 7,

				// 1. Valid single-page i32.load on param 0
				...emitValidLoad32(0, 1, 2, 3), 0x1a,

				// 2. Wrap-safe base + offset (`va = base + 16`, check `(base | va) >> 32`)
				0x20, 0, 0x22, 8, 0x42, 16, 0x7c, 0x21, 5,
				0x20, 5, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 5, 0x20, 8, 0x84, 0x42, 32, 0x88, 0xa7, 0x72,
				0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0x22, 3, 0x41, 3, 0x6a, 0x41, 12, 0x76, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 3, 0xad, 0x84, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x0b,

				// 3. Grouped RW PB (span = 64) + read + write + non-leaf call with epoch check + reuse
				...emitValidPbInit(0, 1, 2, 3, 6, true, 64),
				0x20, 6, 0x50, 0x04, 0x40, 0x05,
				0x20, 6, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x20, 6, 0x41, 7, 0x36, ...memarg(2, 0, 60),
				0x0b,
				// Call f_nonleaf (func 8) + epoch check
				0x10, 8,
				0x23, G_EPOCH, 0x20, 7, 0x52, 0x04, 0x40,
				...emitValidPbInit(0, 1, 2, 3, 6, true, 64),
				0x23, G_EPOCH, 0x21, 7,
				0x0b,
				// Reuse PB after verified epoch check!
				0x20, 6, 0x50, 0x04, 0x40, 0x05,
				0x20, 6, 0x41, 9, 0x36, ...memarg(2, 0, 8),
				0x0b,

				0x42, 0,
			],
		});
		assertAccepted(mod);
	});

	it("accepts constant addresses, of a program that is linked for the address that it has", () => {
		assertAccepted(buildMmuModule({
			targetLocals: [[1, VAL_I32], [1, VAL_I64]], // 1: p, 2: va
			targetCode: [
				...loadConstant([0x42, ...sleb(0x10_0010)], 0x10),
				// The offset of the instruction, and a local for the slow path
				...loadConstant([0x42, ...sleb(0x10_0000), 0x42, ...sleb(0xffc), 0x7c], 0xffc, [0x22, 2]),
				...loadConstant([0x42, ...sleb(0xffff_f000n)], 0),
				0x42, 0,
			],
		}));
	});

	it("goes on after an `if` whose condition is a constant, with what its branch leaves", () => {
		const targetLocals: [number, number][] = [[3, VAL_I32], [1, VAL_I64]];
		const init = emitValidPbInit(0, 1, 2, 3, 4, false, 16);
		const use = [0x20, 4, 0x50, 0x04, 0x40, 0x05, 0x20, 4, 0x28, ...memarg(2, 0, 0), 0x1a, 0x0b];
		const module = (condition: number, branch: number[], after: number[]) =>
			buildMmuModule({ targetLocals, targetCode: [...init, 0x41, condition, 0x04, 0x40, ...branch, 0x0b, ...after, 0x42, 0] });
		for (const condition of [0, 1]) {
			assertAccepted(module(condition, [], use));
			assertAccepted(module(condition, init, use));
		}
		assertAccepted(module(0, [0x20, 0, 0x21, 4], use));
		assertRejected(module(1, [0x20, 0, 0x21, 4], use), /unverified memory 0/);
	});

	it("accepts valid SIMD128, atomic, and page-chunked memory.fill / memory.copy / memory.init", () => {
		const mod = buildMmuModule({
			dataSegments: [{ mode: 1, bytes: [1, 2, 3, 4] }],
			targetLocals: [
				[4, VAL_I32], // 1: p_dst, 2: p_src, 3: va32, 4: off
				[3, VAL_I64], // 5: chunk, 6: len, 7: tmp
			],
			targetCode: [
				// Valid v128.load (16 bytes -> addend = 15)
				0x20, 0, 0xa7, 0x22, 3, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x20, 3, 0x41, ...sleb(0xfff), 0x71, 0x22, 4, 0x41, 15, 0x6a, 0x41, 12, 0x76, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 4, 0xad, 0x84, 0xfd, 0, ...memarg(4, 0, 0), 0x1a,
				0x0b,

				// Valid atomic i32.atomic.rmw.add (pt_write, offset=0)
				0x20, 0, 0xa7, 0x22, 3, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, PT_WRITE_OFFSET), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 3, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x41, 1, 0xfe, 0x1e, ...memarg(2, 0, 0), 0x1a,
				0x0b,

				// Valid page-chunked memory.fill with clamped chunk
				0x42, ...sleb(4096), 0x20, 0, 0x42, ...sleb(0xfff), 0x83, 0x7d, 0x22, 5,
				0x20, 6, 0x56, 0x04, 0x40, 0x20, 6, 0x21, 5, 0x0b,
				0x20, 0, 0xa7, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, PT_WRITE_OFFSET), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x20, 0, 0x41, 1, 0x10, 7, 0x21, 1, 0x0b,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 0, 0xa7, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x41, ...sleb(0xaa), 0x20, 5, 0xfc, 11, 0,

				0x42, 0,
			],
		});
		assertAccepted(mod);
	});
});

describe("MMU load-time verifier: Attack Class 1 — raw uninstrumented memory 0 accesses", () => {
	it("rejects raw i32.load on memory 0", () => {
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0x28, ...memarg(2, 0, 0), 0x1a, 0x42, 0],
		}), /unverified memory 0/);
	});

	it("rejects raw i64.store on memory 0", () => {
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0x42, 123, 0x37, ...memarg(3, 0, 0), 0x42, 0],
		}), /unverified memory 0/);
	});

	it("rejects raw v128.load and v128.store on memory 0", () => {
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0xfd, 0, ...memarg(4, 0, 0), 0x1a, 0x42, 0],
		}), /unverified memory 0 simd/);
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0xfd, 12, ...new Array(16).fill(0), 0xfd, 11, ...memarg(4, 0, 0), 0x42, 0],
		}), /unverified memory 0 simd/);
	});

	it("rejects raw atomic load and RMW on memory 0", () => {
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0xfe, 0x10, ...memarg(2, 0, 0), 0x1a, 0x42, 0],
		}), /unverified memory 0 atomic/);
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0x41, 1, 0xfe, 0x1e, ...memarg(2, 0, 0), 0x1a, 0x42, 0],
		}), /unverified memory 0 atomic/);
	});

	it("rejects raw memory.fill, memory.copy, and memory.init on memory 0", () => {
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0x41, 0, 0x42, 16, 0xfc, 11, 0, 0x42, 0],
		}), /unverified PA on memory\.fill/);
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0x20, 0, 0x42, 16, 0xfc, 10, 0, 0, 0x42, 0],
		}), /unverified PA on memory\.copy/);
		assertRejected(buildMmuModule({
			dataSegments: [{ mode: 1, bytes: [1, 2, 3, 4] }],
			targetCode: [0x20, 0, 0x41, 0, 0x41, 4, 0xfc, 8, 0, 0, 0x42, 0],
		}), /unverified PA on memory\.init/);
	});
});

describe("MMU load-time verifier: Attack Class 2 — forged addresses, wraparound & static offset tricks", () => {
	it("rejects missing va < 4 GiB check", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[2, VAL_I32]], // 1: p, 2: va32
			targetCode: [
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				// Only checks p == 0, omits (va >> 32)!
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x2d, ...memarg(0, 0, 0), 0x1a,
				0x0b, 0x42, 0,
			],
		}), /unchecked va < 4 GiB/);
	});

	it("rejects non-zero memarg offset on dynamic PA", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[2, VAL_I32]],
			targetCode: [
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x2d, ...memarg(0, 0, 4096), 0x1a, // OOB into next physical page!
				0x0b, 0x42, 0,
			],
		}), /non-zero memarg offset/);
	});

	it("rejects a constant address that is >= 4 GiB, negative, or at another place of the page", () => {
		const load = (address: number[], pageOff: number) => buildMmuModule({
			targetLocals: [[1, VAL_I32]],
			targetCode: [
				...address,
				0xa7, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x28, ...memarg(2, 0, pageOff), 0x1a,
				0x0b, 0x42, 0,
			],
		});
		assertAccepted(load([0x42, ...sleb(0x10_0010)], 0x10));
		assertRejected(load([0x42, ...sleb(0x1_0000_0010n)], 0x10), /unverified memory 0/);
		assertRejected(load([0x42, ...sleb(-0xff0)], 0x10), /unverified memory 0/);
		// The sum wraps around: 2^63 + 2^63 + 16
		assertAccepted(load([0x42, ...sleb(-(1n << 63n)), 0x42, ...sleb(-(1n << 63n) + 16n), 0x7c], 0x10));
		assertRejected(load([0x42, ...sleb(0xffff_fff0n), 0x42, ...sleb(0x20), 0x7c], 0x10), /unverified memory 0/);
		assertRejected(load([0x42, ...sleb(0x10_0ffe)], 0xffe), /static PA offset .* exceeds page/);
		assertRejected(load([0x42, ...sleb(0x10_0010)], 0xffe), /unverified memory 0/);
	});

	it("rejects an address that was made of what is zero, a constant, on another way to it", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64]], // 4: pb, 5: a copy of it, where it is 0
			targetCode: [
				...emitValidPbInit(0, 1, 2, 3, 4, false, 16),
				0x20, 4, 0x50, 0x04, 0x40, 0x20, 4, 0x21, 5, 0x0b,
				0x10, 8, // may change the page table: local 4 is any number from here on
				...loadConstant([0x20, 4], 0),
				0x42, 0,
			],
		}), /unverified memory 0/);
	});

	it("rejects double-counted static offset: ((pfn << 12) | 4092) + memarg.offset=4092", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32]],
			targetCode: [
				0x42, ...sleb(0x10_0000 + 4092),
				0xa7, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x04, 0x40, 0x05,
				// Bakes 4092 into PA AND ALSO passes 4092 in memarg.offset -> 8184 (next physical page!)
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x42, ...sleb(4092), 0x84,
				0x28, ...memarg(2, 0, 4092), 0x1a,
				0x0b, 0x42, 0,
			],
		}), /static PA offset .* exceeds page/);
	});
});

describe("MMU load-time verifier: Attack Class 3 — write-to-RO / CoW bypass", () => {
	it("rejects scalar store using pt_read instead of pt_write", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[2, VAL_I32]],
			targetCode: [
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 3, 0x74,
				0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45, // pt_read!
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x41, 1, 0x3a, ...memarg(0, 0, 0), // i32.store8!
				0x0b, 0x42, 0,
			],
		}), /write using read-only pt_read/);
	});

	it("rejects a translation by another entry than that of the address, or the empty one", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [1, VAL_I64]],
			targetCode: [...emitValidPbInit(0, 1, 2, 3, 4, true, 64, 8), 0x20, 4, 0x50, 0x04, 0x40, 0x05, 0x20, 4, 0x41, 1, 0x36, ...memarg(2, 0, 0), 0x0b, 0x42, 0],
		}), /unverified memory 0/);
	});

	it("rejects writing through a read-only PB", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [1, VAL_I64]], // 1:p, 2:va32, 3:off, 4:pb
			targetCode: [
				...emitValidPbInit(0, 1, 2, 3, 4, false, 64), // read-only!
				0x20, 4, 0x50, 0x04, 0x40, 0x05,
				0x20, 4, 0x41, 1, 0x36, ...memarg(2, 0, 0), // write through RO PB!
				0x0b, 0x42, 0,
			],
		}), /write through read-only PB/);
	});

	it("rejects atomic write using pt_read", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[2, VAL_I32]],
			targetCode: [
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 3, 0x74,
				0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45, // pt_read!
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x41, 1, 0xfe, 0x1e, ...memarg(2, 0, 0), 0x1a,
				0x0b, 0x42, 0,
			],
		}), /write using read-only pt_read on atomic/);
	});

	it("rejects memory.fill using pt_read", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32], [1, VAL_I64]], // 1:p, 2:chunk
			targetCode: [
				0x42, ...sleb(4096), 0x20, 0, 0x42, ...sleb(0xfff), 0x83, 0x7d, 0x21, 2,
				0x20, 0, 0xa7, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x20, 0, 0x41, 0, 0x10, 7, 0x21, 1, 0x0b,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 0, 0xa7, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x41, 0, 0x20, 2, 0xfc, 11, 0,
				0x42, 0,
			],
		}), /write using read-only pt_read on memory\.fill/);
	});
});

describe("MMU load-time verifier: Attack Class 4 — cross-page OOB & chunk-clamp hijack", () => {
	it("rejects multi-byte i32.load without cross-page guard", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[2, VAL_I32]],
			targetCode: [
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x28, ...memarg(2, 0, 0), 0x1a, // 4-byte load with only 1-byte proof!
				0x0b, 0x42, 0,
			],
		}), /unguarded cross-page access/);
	});

	it("rejects i64.load guarded only for 4 bytes", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32]],
			targetCode: [
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0x22, 3, 0x41, 3, 0x6a, 0x41, 12, 0x76, 0x72, // only 4 bytes!
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 3, 0xad, 0x84,
				0x29, ...memarg(3, 0, 0), 0x1a, // 8-byte load!
				0x0b, 0x42, 0,
			],
		}), /unguarded cross-page access \(size=8, proven=4\)/);
	});

	it("rejects PB access exceeding proven span", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [1, VAL_I64]],
			targetCode: [
				...emitValidPbInit(0, 1, 2, 3, 4, false, 16), // span = 16
				0x20, 4, 0x50, 0x04, 0x40, 0x05,
				0x20, 4, 0x28, ...memarg(2, 0, 14), 0x1a, // 14 + 4 = 18 > 16!
				0x0b, 0x42, 0,
			],
		}), /PB offset 14\+4 exceeds span 16/);
	});

	it("knows of a kept address what all ways to a place say of it: the fewest bytes, and no writing if one may only read", () => {
		// 1..3: i32, 4: pb, 5: flag
		const targetLocals: [number, number][] = [[3, VAL_I32], [1, VAL_I64], [1, VAL_I32]];
		const init = (write: boolean, span: number) => emitValidPbInit(0, 1, 2, 3, 4, write, span);
		const flag = [0x20, 0, 0xa7, 0x21, 5];
		const load = (at: number) => [0x20, 4, 0x50, 0x04, 0x40, 0x05, 0x20, 4, 0x28, ...memarg(2, 0, at), 0x1a, 0x0b];
		const store = [0x20, 4, 0x50, 0x04, 0x40, 0x05, 0x20, 4, 0x41, 7, 0x36, ...memarg(2, 0, 0), 0x0b];
		type Kept = [write: boolean, span: number];
		const ways: ((a: Kept, b: Kept, use: number[]) => number[])[] = [
			// Two branches, a loop, and a loop in a loop
			(a, b, use) => [...flag, 0x20, 5, 0x04, 0x40, ...init(...a), 0x05, ...init(...b), 0x0b, ...use],
			(a, b, use) => [...flag, ...init(...a), 0x03, 0x40, ...use, ...init(...b), 0x20, 5, 0x0d, 0, 0x0b],
			(a, b, use) => [
				...flag, ...init(...a), 0x03, 0x40, 0x03, 0x40, ...use, 0x20, 5, 0x0d, 0, 0x0b, ...init(...b), 0x20, 5, 0x0d, 0, 0x0b,
			],
		];
		for (const way of ways) {
			const module = (a: Kept, b: Kept, use: number[]) => buildMmuModule({ targetLocals, targetCode: [...way(a, b, use), 0x42, 0] });
			for (const [a, b] of [[[true, 64], [false, 16]], [[false, 16], [true, 64]], [[true, 16], [false, 64]]] as [Kept, Kept][]) {
				assertAccepted(module(a, b, load(12)));
				assertRejected(module(a, b, load(16)), /PB offset 16\+4 exceeds span 16/);
				assertRejected(module(a, b, store), /write through read-only PB/);
			}
			assertAccepted(module([true, 64], [true, 16], store));
		}
	});

	it("rejects ifClamp hijack (`if (len < chunk) { chunk = 0x10000000; }`) before memory.fill", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32], [2, VAL_I64]], // 1: p, 2: chunk, 3: len
			targetCode: [
				0x42, ...sleb(4096), 0x20, 0, 0x42, ...sleb(0xfff), 0x83, 0x7d, 0x22, 2,
				// if (len < chunk) { chunk = 0x10000000; } <-- hijack!
				0x20, 3, 0x56, 0x04, 0x40, 0x42, ...sleb(0x1000_0000), 0x21, 2, 0x0b,
				0x20, 0, 0xa7, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, PT_WRITE_OFFSET), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x20, 0, 0x41, 1, 0x10, 7, 0x21, 1, 0x0b,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 0, 0xa7, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x41, 0x41, 0x20, 2, 0xfc, 11, 0,
				0x42, 0,
			],
		}), /unverified single-page chunk bound/);
	});

	it("rejects stale pa_dst across faulting src translation in memory.copy", () => {
		assertRejected(buildMmuModule({
			targetType: 8, // (i64 dst, i64 src, i64 len) -> ()
			targetLocals: [[1, VAL_I32], [1, VAL_I64]], // 3: p, 4: chunk
			targetCode: [
				// chunk = 4096 - (dst & 0xfff); tmp = 4096 - (src & 0xfff)
				0x42, ...sleb(4096), 0x20, 0, 0x42, ...sleb(0xfff), 0x83, 0x7d, 0x21, 4,
				// Translate dst -> pushes pa_dst onto stack!
				0x20, 0, 0xa7, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, PT_WRITE_OFFSET), 0x22, 3, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x20, 0, 0x41, 1, 0x10, 7, 0x21, 3, 0x0b,
				0x20, 3, 0xad, 0x42, 12, 0x86, 0x20, 0, 0xa7, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				// Translate src (CAN FAULT, invalidating pa_dst!)
				0x20, 1, 0xa7, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 3, 0x45,
				0x20, 1, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x20, 1, 0x41, 0, 0x10, 7, 0x21, 3, 0x0b,
				0x20, 3, 0xad, 0x42, 12, 0x86, 0x20, 1, 0xa7, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x20, 4, 0xfc, 10, 0, 0,
			],
		}), /(stale|unverified) PA on memory\.copy dst/);
	});
});

describe("MMU load-time verifier: Attack Class 5 — stale translations, epochs, loops & EH bypass", () => {
	it("rejects PB use without null check or with inverted branch polarity", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [1, VAL_I64]],
			targetCode: [
				...emitValidPbInit(0, 1, 2, 3, 4, false, 16),
				0x20, 4, 0x28, ...memarg(2, 0, 0), 0x1a, // no if (pb == 0)!
				0x42, 0,
			],
		}), /unchecked PB == 0/);

		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [1, VAL_I64]],
			targetCode: [
				...emitValidPbInit(0, 1, 2, 3, 4, false, 16),
				0x20, 4, 0x50, 0x04, 0x40,
				// Dereference inside `then` (where pb == 0!)
				0x20, 4, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x0b, 0x42, 0,
			],
		}), /unverified memory 0/);
	});

	it("rejects stale PB after imported call, non-leaf call, or call_indirect without epoch check", () => {
		// After kw_uk_preempt (imported call)
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [1, VAL_I64]],
			targetCode: [
				...emitValidPbInit(0, 1, 2, 3, 4, false, 16),
				0x10, 1, 0x23, G_EPOCH, 0x42, 1, 0x7c, 0x24, G_EPOCH, 0x1a,
				0x20, 4, 0x50, 0x04, 0x40, 0x05, 0x20, 4, 0x28, ...memarg(2, 0, 0), 0x1a, 0x0b,
				0x42, 0,
			],
		}), /unverified memory 0/);

		// After non-leaf call without epoch check
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64]], // 4: pb, 5: saved_epoch
			targetCode: [
				0x23, G_EPOCH, 0x21, 5,
				...emitValidPbInit(0, 1, 2, 3, 4, false, 16),
				0x10, 8, // f_nonleaf
				0x20, 4, 0x50, 0x04, 0x40, 0x05, 0x20, 4, 0x28, ...memarg(2, 0, 0), 0x1a, 0x0b,
				0x42, 0,
			],
		}), /stale\/epoch-pending PB/);

		// After call_indirect without epoch check
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64]],
			targetCode: [
				0x23, G_EPOCH, 0x21, 5,
				...emitValidPbInit(0, 1, 2, 3, 4, false, 16),
				0x42, 0, 0x41, 1, 0x11, 2, 0, 0x1a, // call_indirect type 2 table 0
				0x20, 4, 0x50, 0x04, 0x40, 0x05, 0x20, 4, 0x28, ...memarg(2, 0, 0), 0x1a, 0x0b,
				0x42, 0,
			],
		}), /stale\/epoch-pending PB/);
	});

	it("rejects missing $g_mmu_epoch bump after imported call, before imported return_call, or tampering with $g_mmu_epoch", () => {
		assertRejected(buildMmuModule({
			targetCode: [0x10, 1, 0x1a, 0x42, 0], // call kw_uk_preempt without bump!
		}), /imported call not immediately followed by g_mmu_epoch \+= 1/);

		assertRejected(buildMmuModule({
			targetType: 1, // () -> (i64) matching kw_uk_preempt
			targetCode: [0x12, 1], // return_call kw_uk_preempt without prior bump!
		}), /return_call to import .* not preceded by g_mmu_epoch \+= 1/);

		assertRejected(buildMmuModule({
			targetCode: [0x42, 0, 0x24, G_EPOCH, 0x42, 0], // global.set $g_mmu_epoch 0!
		}), /forbidden non-increment global\.set on g_mmu_epoch/);
	});

	it("rejects loop backedge mutation of a local with a constant address", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32], [1, VAL_I64]], // 1: p, 2: va
			targetCode: [
				0x42, ...sleb(0x10_0000), 0x21, 2,
				0x03, 0x40, // loop
				0x20, 2, 0xa7, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x0b,
				0x20, 0, 0x21, 2,
				0x0c, 0,
				0x0b, 0x42, 0,
			],
		}), /unverified memory 0/);
	});

	it("rejects stale PB across loop backedge", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64]], // 1..3: i32, 4: pb, 5: se
			targetCode: [
				0x23, G_EPOCH, 0x21, 5,
				...emitValidPbInit(0, 1, 2, 3, 4, false, 16),
				0x03, 0x40, // loop
				0x20, 4, 0x50, 0x04, 0x40, 0x05,
				0x20, 4, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x0b,
				// Call f_nonleaf without re-checking epoch before looping back!
				0x10, 8,
				0x0c, 0,
				0x0b, 0x42, 0,
			],
		}), /unverified memory 0/);
	});

	it("rejects try_table catch-target unreachable-fallthrough raw memory access & stale PB after catch", () => {
		// Unreachable-fallthrough trick: block ends unreachable, but catch_all jumps to block end!
		assertRejected(buildMmuModule({
			tags: [3], // tag 0: () -> ()
			targetCode: [
				0x02, 0x40, // block $catch
				0x1f, 0x40, 1, 2, 0, // try_table (catch_all 0 -> $catch)
				0x08, 0, // throw 0
				0x0b, // end try_table
				0x00, // unreachable!
				0x0b, // end $catch (reachable via catch_all!)
				// Raw uninstrumented store after catch target!
				0x20, 0, 0x41, 1, 0x36, ...memarg(2, 0, 0),
				0x42, 0,
			],
		}), /unverified memory 0/);

		// Stale PB surviving try_table catch target
		assertRejected(buildMmuModule({
			tags: [3],
			targetLocals: [[3, VAL_I32], [1, VAL_I64]], // 4: pb
			targetCode: [
				...emitValidPbInit(0, 1, 2, 3, 4, false, 16),
				0x02, 0x40,
				0x1f, 0x40, 1, 2, 0,
				0x10, 8, // f_nonleaf (may fault & throw!)
				0x0b,
				0x0b, // end $catch
				0x20, 4, 0x50, 0x04, 0x40, 0x05,
				0x20, 4, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x0b, 0x42, 0,
			],
		}), /unverified memory 0/);
	});
});

describe("MMU load-time verifier: Attack Class 6 — indirect call isolation", () => {
	it("rejects importing env.__indirect_function_table", () => {
		assertRejected(buildMmuModule({
			extraImports: [[...str("env"), ...str("__indirect_function_table"), 0x01, VAL_FUNCREF, 0x00, 1]],
		}), /forbidden table import/);
	});

	it("rejects unbounded or resizable table 0", () => {
		assertRejected(buildMmuModule({ tableLimits: { min: 4 } }), /table 0 must have a maximum bound/);
		assertRejected(buildMmuModule({ tableLimits: { min: 4, max: 8 } }), /table 0 limits must be fixed/);
	});

	it("rejects exporting table 0 or using table.grow", () => {
		assertRejected(buildMmuModule({ tableLimits: { min: 4, max: 4, exportTable: true } }), /forbidden table export/);
		assertRejected(buildMmuModule({
			targetCode: [0xd0, VAL_FUNCREF, 0x41, 1, 0xfc, 15, 0, 0x1a, 0x42, 0],
		}), /forbidden table\.grow/);
	});

	it("rejects placing imported kernel function in element section (funcidx vector OR ref.func expr)", () => {
		// Active funcidx vector referencing func 0 (env.kw_uk_mmu_fault)
		assertRejected(buildMmuModule({
			elemSection: [1, 0, 0x41, 1, 0x0b, 1, 0],
		}), /contains imported\/invalid func/);

		// Active expr vector (flags = 4) with `ref.func 1` (env.kw_uk_preempt)
		assertRejected(buildMmuModule({
			elemSection: [1, 4, 0x41, 1, 0x0b, 1, 0xd2, 1, 0x0b],
		}), /const expr ref\.func .* references imported/);
	});

	it("rejects ref.func targeting an imported function in code or global init", () => {
		// Bare ref.func 0 in code (without declarative elem, V8 would also reject undeclared ref; verifier rejects before V8!)
		assertRejected(buildMmuModule({
			targetCode: [0xd2, 0, 0x1a, 0x42, 0],
		}), /ref\.func 0 targets imported/, false);

		// Valid Wasm with declarative elem segment (flags = 3) referencing func 0 + ref.func 0 in code!
		assertRejected(buildMmuModule({
			elemSection: [1, 3, 0x00, 1, 0],
			targetCode: [0xd2, 0, 0x1a, 0x42, 0],
		}), /contains imported\/invalid func/);

		assertRejected(buildMmuModule({
			extraDefinedGlobals: [[VAL_FUNCREF, 0, 0xd2, 0, 0x0b]],
		}), /const expr ref\.func 0 references imported/);
	});

	it("rejects re-exporting an imported kernel function as _rk_start", () => {
		assertRejected(buildMmuModule({ exportImportedStart: true }), /targets imported or invalid function/);
	});
});

describe("MMU load-time verifier: Attack Class 7 — unauthorized imports, PT/TLS tampering & structure", () => {
	it("rejects unauthorized imports, and those of kernel internals", () => {
		for (const name of ["_start", "kw_resume", "kw_uk_trap", "kw_uk_usp", "kw_uk_mmu_fault_pfn", "evil_host_fn"]) {
			assertRejected(buildMmuModule({
				extraImports: [[...str("env"), ...str(name), 0x00, 3]],
				extraImpFuncCount: 1,
			}), /(forbidden kernel internal|unauthorized function) import/);
		}
		// Non-env import module
		assertRejected(buildMmuModule({
			extraImports: [[...str("wasi_snapshot_preview1"), ...str("proc_exit"), 0x00, 3]],
			extraImpFuncCount: 1,
		}), /forbidden function import module/);
		// What a program that is not linked for its address has
		for (const [module, name] of [["env", "__memory_base"], ["env", "__table_base"], ["GOT.mem", "environ"], ["GOT.func", "main"]] as const) {
			assertRejected(buildMmuModule({
				extraImports: [[...str(module), ...str(name), 0x03, VAL_I64, module === "env" ? 0 : 1]],
				extraImpGlobalCount: 1,
			}), /unauthorized global import/);
		}
	});

	it("rejects writing, bulk-writing, SIMD, or atomics on memory 1 (env.pt)", () => {
		assertRejected(buildMmuModule({
			targetCode: [0x41, 0, 0x41, 0x1234, 0x36, ...memarg(2, 1, 0), 0x42, 0],
		}), /forbidden opcode 0x36 on memory 1/);

		assertRejected(buildMmuModule({
			targetCode: [0x41, 0, 0x41, 1, 0x41, 4, 0xfc, 11, 1, 0x42, 0],
		}), /forbidden memory\.fill into memory 1/);

		assertRejected(buildMmuModule({
			targetCode: [0x41, 0, 0x41, 0, 0x41, 4, 0xfc, 10, 1, 1, 0x42, 0],
		}), /forbidden memory\.copy dst=1 src=1/);

		assertRejected(buildMmuModule({
			targetCode: [0x41, 0, 0xfd, 0, ...memarg(4, 1, 0), 0x1a, 0x42, 0],
		}), /forbidden SIMD access to memory 1/);

		assertRejected(buildMmuModule({
			targetCode: [0x41, 0, 0xfe, 0x10, ...memarg(2, 1, 0), 0x1a, 0x42, 0],
		}), /forbidden atomic on memory 1/);
	});

	it("rejects global.set on env.kw_uk_tls, memory.grow, and memory.size but that of env.pt", () => {
		assertRejected(buildMmuModule({
			targetCode: [0x42, 0, 0x24, G_TLS, 0x42, 0],
		}), /forbidden global\.set on env\.kw_uk_tls/);

		for (const [memory, pages] of [[0, [0x42, 1]], [1, [0x41, 1]]] as const) {
			assertRejected(buildMmuModule({
				targetCode: [...pages, 0x40, memory, 0x1a, 0x42, 0], // memory.grow
			}), /forbidden memory\.grow/);
		}
		const memorySize = (memory: number) => buildMmuModule({ targetCode: [0x3f, memory, 0x1a, 0x42, 0] });
		assertRejected(memorySize(0), /forbidden memory\.size/);
		verifyMmuModule(memorySize(1));
	});

	it("rejects structural violations (extra memory, active data, start, exported memory/epoch, bad exports/version)", () => {
		assertRejected(buildMmuModule({ defineExtraMemory: true }), /may not define extra linear memories/);
		assertRejected(buildMmuModule({
			dataSegments: [{ mode: 0, bytes: [1, 2, 3, 4], offsetExpr: [0x42, 0, 0x0b] }],
		}), /forbidden active data segment/);
		assertRejected(buildMmuModule({ startSectionFunc: 3 }), /forbidden start section/);
		assertRejected(buildMmuModule({ exportMemory: 0 }), /forbidden memory export/);
		assertRejected(buildMmuModule({ exportMemory: 1 }), /forbidden memory export/);
		assertRejected(buildMmuModule({ exportEpoch: true }), /forbidden export of internal \$g_mmu_epoch/);
		assertRejected(buildMmuModule({ omitInitDataExport: true }), /missing required export __rk_init_data/);
		assertRejected(buildMmuModule({ badCloneSig: true }), /_rk_call_clone has invalid signature/);
		assertRejected(buildMmuModule({ mmuVersion: 2 }), /unsupported MMU ABI version 2/);
		assertRejected(buildMmuModule({ ptMin: 2 }), /memory 1 must be env\.pt/);
		assertRejected(buildMmuModule({ omitMmuSection: true }), /missing rekernel\.mmu v3/);
		assertRejected(buildMmuModule({ omitDylink: true }), /missing dylink\.0/);
		assertRejected(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00]), /invalid wasm magic/, false);
	});
});

describe("MMU load-time verifier: Attack Class 8 — abstract-domain, stack-desync & control-flow escapes", () => {
	const RAW_STORE = [0x20, 0, 0x41, 42, 0x36, ...memarg(2, 0, 0)];
	const V128_ZERO = [0xfd, 12, ...new Array(16).fill(0)];

	it("rejects block result merge spoofing const 0 via br_if", () => {
		assertRejected(buildMmuModule({
			targetCode: [
				0x02, VAL_I32,
				0x41, 1, 0x20, 0, 0xa7, 0x0d, 0, // br_if 0 carries i32(1)!
				0x1a, 0x41, 0, // fallthrough carries i32(0)
				0x0b,
				0x04, 0x40, ...RAW_STORE, 0x0b,
				0x42, 0,
			],
		}), /unverified memory 0/);
	});

	it("rejects SIMD stack-desync attempts (replace_lane 23, i8x16.min_s 118, f64x2.nearest 148, relaxed_madd 261)", () => {
		const after = [0x1a, 0x1a, 0x04, 0x40, ...RAW_STORE, 0x0b, 0x42, 0];
		// i8x16.replace_lane (sub 23, pops 2)
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0xa7, 0x41, 0, ...V128_ZERO, 0x41, 0, 0xfd, 23, 0, ...after],
		}), /unverified memory 0/);
		// i8x16.min_s (sub 118, binary)
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0xa7, 0x41, 0, ...V128_ZERO, ...V128_ZERO, 0xfd, 118, 0x01, ...after],
		}), /unverified memory 0/);
		// f64x2.nearest (sub 148 = 0x94 0x01, unary)
		assertRejected(buildMmuModule({
			targetCode: [0x41, 0, 0x20, 0, 0xa7, ...V128_ZERO, 0xfd, 0x94, 0x01, 0x1a, 0x04, 0x40, ...RAW_STORE, 0x0b, 0x1a, 0x42, 0],
		}), /unverified memory 0/);
		// f32x4.relaxed_madd (sub 261 = 0x85 0x02, ternary)
		assertRejected(buildMmuModule({
			targetCode: [0x20, 0, 0xa7, 0x41, 0, ...V128_ZERO, ...V128_ZERO, ...V128_ZERO, 0xfd, 0x85, 0x02, ...after],
		}), /unverified memory 0/);
	});

	it("rejects stale loc-keyed pb_zero and pb_nz facts after local.set between compare and branch", () => {
		// Stale pb_zero
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [1, VAL_I64]],
			targetCode: [
				0x20, 0, 0xa7, 0x04, 0x40, ...emitValidPbInit(0, 1, 2, 3, 4, false, 16), 0x0b,
				0x20, 4, 0x50, // pushes cond referencing loc 4
				0x42, 1, 0x21, 4, // overwrites loc 4 with 1!
				0x04, 0x40, 0x20, 4, 0x50, 0x45, 0x04, 0x40, ...RAW_STORE, 0x0b, 0x0b,
				0x42, 0,
			],
		}), /unverified memory 0/);

		// Stale pb_nz
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64]],
			targetCode: [
				...emitValidPbInit(0, 1, 2, 3, 4, true, 16),
				0x20, 0, 0xa7, 0x04, 0x40, ...emitValidPbInit(0, 1, 2, 3, 5, true, 16), 0x0b,
				0x20, 4, 0x50,
				0x20, 5, 0x21, 4, // overwrites loc 4 with possibly-zero loc 5!
				0x04, 0x40, 0x05, 0x20, 4, 0x41, 7, 0x36, ...memarg(2, 0, 0), 0x0b,
				0x42, 0,
			],
		}), /unchecked PB == 0/);
	});

	it("rejects vaId aliasing across unrelated locals merged at if/else", () => {
		const ptW = (loc: number) => [0x20, loc, 0xa7, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, PT_WRITE_OFFSET)];
		assertRejected(buildMmuModule({
			targetLocals: [[2, VAL_I64]], // 1: X, 2: Y
			targetCode: [
				0x20, 0, 0xa7, 0x04, 0x40,
				0x20, 0, 0x21, 1, 0x20, 0, 0x42, 8, 0x7c, 0x21, 2,
				0x05,
				0x20, 0, 0x42, 1, 0x7c, 0x21, 1, 0x20, 0, 0x42, 2, 0x7c, 0x21, 2,
				0x0b,
				// Prove checks on X (loc 1) only
				...ptW(1), 0x45, 0x04, 0x40, 0x00, 0x0b,
				0x20, 1, 0x42, 32, 0x88, 0xa7, 0x04, 0x40, 0x00, 0x0b,
				0x20, 1, 0xa7, 0x41, ...sleb(0xfff), 0x71, 0x41, 7, 0x6a, 0x41, 12, 0x76, 0x04, 0x40, 0x00, 0x0b,
				// Try to dereference unchecked Y (loc 2)!
				...ptW(2), 0xad, 0x42, 12, 0x86, 0x20, 2, 0x42, ...sleb(0xfff), 0x83, 0x84, 0x42, 5, 0x37, ...memarg(3, 0, 0),
				0x42, 0,
			],
		}), /unchecked pfn == 0/);
	});

	it("rejects stale epoch or PB held on the operand stack across calls", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64]], // 4: pb, 5: saved_epoch
			targetCode: [
				0x23, G_EPOCH, 0x21, 5,
				...emitValidPbInit(0, 1, 2, 3, 4, true, 16),
				// Read $g_mmu_epoch BEFORE call, hold on stack across f_nonleaf!
				0x23, G_EPOCH, 0x10, 8, 0x20, 5, 0x52, 0x04, 0x40, 0x00, 0x0b,
				0x20, 4, 0x50, 0x04, 0x40, 0x00, 0x0b,
				0x20, 4, 0x41, 1, 0x36, ...memarg(2, 0, 0),
				0x42, 0,
			],
		}), /stale\/epoch-pending PB/);
	});

	it("rejects catch landing restoring an overwritten saved_epoch local", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64]], // 4: pb, 5: saved_epoch
			targetCode: [
				0x23, G_EPOCH, 0x21, 5,
				0x02, 0x40,
				0x1f, 0x40, 1, 0x02, 0,
				0x20, 0, 0x21, 5, // overwrite saved_epoch with attacker param!
				0x10, 8,
				0x0b,
				0x0b,
				...emitValidPbInit(0, 1, 2, 3, 4, true, 16),
				0x10, 8,
				0x23, G_EPOCH, 0x20, 5, 0x52, 0x04, 0x40, 0x00, 0x0b,
				0x20, 4, 0x50, 0x04, 0x40, 0x00, 0x0b,
				0x20, 4, 0x41, 1, 0x36, ...memarg(2, 0, 0),
				0x42, 0,
			],
		}), /unverified memory 0|stale\/epoch-pending PB/);
	});

	it("rejects duplicate env.kw_uk_tls imports", () => {
		assertRejected(buildMmuModule({
			extraImports: [[...str("env"), ...str("kw_uk_tls"), 0x03, VAL_I64, 1]],
			extraImpGlobalCount: 1,
			targetCode: [0x42, 7, 0x24, 0, 0x42, 0],
		}), /duplicate import env\.kw_uk_tls/);
	});

	it("rejects saved_epoch merge laundering a stale PB via conditional re-save after a call", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64]], // 4: pb, 5: saved_epoch
			targetCode: [
				0x23, G_EPOCH, 0x21, 5,
				...emitValidPbInit(0, 1, 2, 3, 4, true, 16),
				0x20, 0, 0xa7, 0x04, 0x40,
				0x10, 8,         // call f_nonleaf -> PB becomes epoch_pending
				0x23, G_EPOCH, 0x21, 5, // re-save S = epoch AFTER call on one branch only
				0x0b,
				0x23, G_EPOCH, 0x20, 5, 0x52, 0x04, 0x40, 0x00, 0x0b,
				0x20, 4, 0x50, 0x04, 0x40, 0x00, 0x0b,
				0x20, 4, 0x41, 99, 0x36, ...memarg(2, 0, 0),
				0x42, 0,
			],
		}), /stale\/epoch-pending PB/);
	});

	it("rejects try_table catch to loop header keeping an overwritten saved_epoch", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64], [1, VAL_I32]], // 4: pb, 5: saved_epoch, 6: flag
			tags: [3],
			targetCode: [
				0x23, G_EPOCH, 0x21, 5,
				0x20, 0, 0xa7, 0x21, 6,
				0x03, 0x40, // loop $L
				0x20, 6, 0x04, 0x40,
				0x41, 0, 0x21, 6,
				0x1f, 0x40, 1, 0x02, 1, // try_table (catch_all -> $L)
				0x23, G_EPOCH, 0x42, 1, 0x7c, 0x21, 5, // forge S = epoch + 1
				0x08, 0, // throw 0 -> lands at $L
				0x0b,
				0x0b,
				...emitValidPbInit(0, 1, 2, 3, 4, true, 16),
				0x10, 8,
				0x23, G_EPOCH, 0x20, 5, 0x52, 0x04, 0x40, 0x00, 0x0b,
				0x20, 4, 0x50, 0x04, 0x40, 0x00, 0x0b,
				0x20, 4, 0x41, 99, 0x36, ...memarg(2, 0, 0),
				0x0b,
				0x42, 0,
			],
		}), /unverified memory 0|stale\/epoch-pending PB/);
	});

	it("rejects stale pre-loop pb_nz cond when loop backedge zeroes the PB local", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64], [1, VAL_I32]], // 4: pb, 5: unused, 6: flag
			targetCode: [
				...emitValidPbInit(0, 1, 2, 3, 4, true, 16),
				0x20, 4, 0x50, // C = (pb == 0) left on stack across loop
				0x20, 0, 0xa7, 0x21, 6,
				0x03, 0x40,
				0x20, 6, 0x04, 0x40,
				0x42, 0, 0x21, 4, 0x41, 0, 0x21, 6, 0x0c, 1, // zero pb on backedge
				0x0b,
				0x0b,
				0x04, 0x40, 0x00, 0x05,
				0x20, 4, 0x41, 99, 0x36, ...memarg(2, 0, 0),
				0x0b,
				0x42, 0,
			],
		}), /unchecked PB == 0/);
	});

	it("verifies deeply nested degrading loops in polynomial time (no exponential DoS)", () => {
		const depth = 30;
		let code: number[] = [];
		for (let k = depth; k >= 1; k--) {
			code = [
				0x03, 0x40,
				...code,
				0x20, 0, 0x21, k,
				0x20, 0, 0xa7, 0x0d, 0,
				0x42, 0, 0x21, k,
				0x0b,
			];
		}
		const mod = buildMmuModule({ targetLocals: [[depth, VAL_I64]], targetCode: [...code, 0x42, 0] });
		const t0 = performance.now();
		verifyMmuModule(mod);
		const elapsed = performance.now() - t0;
		assert.ok(elapsed < 200, `depth-${depth} nested loops took too long: ${elapsed.toFixed(1)} ms`);
	});

	it("takes time that grows with a function's length, whatever it proves", () => {
		const load = [...emitValidLoad32(0, 1, 2, 3), 0x1a];
		const isZero = [0x20, 1, 0x45]; // of a page's number: one more fact
		const functions = [
			Array.from({ length: 14_000 }, (_, i) => [0x42, ...sleb(i + 65), 0x21, 4]),
			Array.from({ length: 9_000 }, (_, i) => [0x42, ...sleb(i + 65), 0x21, 4, 0x20, 1, 0x04, 0x40, 0x0b]),
			[isZero, ...Array.from({ length: 20_000 }, () => [...isZero, 0x72]), [0x1a]],
			Array.from({ length: 1_800 }, () => load),
		];
		for (const code of functions) {
			const module = buildMmuModule({ targetLocals: [[3, VAL_I32], [1, VAL_I64]], targetCode: [...load, ...code.flat(), 0x42, 0] });
			const start = performance.now();
			try {
				verifyMmuModule(module);
			} catch (error) {
				assert.match(String(error), /work budget/);
			}
			assert.ok(performance.now() - start < 1000, `took ${performance.now() - start} ms`);
		}
	});

	it("rejects O(nLocals * body) CPU DoS and O(nLocals * depth) OOM DoS quickly", () => {
		// CPU DoS: 49,000 locals × 20,000 empty loops (~60 KB)
		// Each with an access to memory, for which values have to be followed
		const load = emitValidLoad32(0, 1, 2, 3);
		const loopCode: number[] = [...load, 0x1a];
		for (let i = 0; i < 20_000; i++) loopCode.push(0x03, 0x40, 0x0b);
		loopCode.push(0x42, 0);
		const t0 = performance.now();
		assertRejected(buildMmuModule({ targetLocals: [[49_000, VAL_I32]], targetCode: loopCode }), /work budget/);
		assert.ok(performance.now() - t0 < 2000, "CPU DoS took too long to reject");

		// Memory OOM DoS: 49,000 locals × 20,000 nested ifs (~100 KB)
		const nestCode: number[] = [...load, 0x1a];
		for (let i = 0; i < 20_000; i++) nestCode.push(0x20, 1, 0x04, 0x40);
		for (let i = 0; i < 20_000; i++) nestCode.push(0x0b);
		nestCode.push(0x42, 0);
		const t1 = performance.now();
		assertRejected(buildMmuModule({ targetLocals: [[49_000, VAL_I32]], targetCode: nestCode }), /snapshot memory budget|work budget/);
		assert.ok(performance.now() - t1 < 2000, "OOM DoS took too long to reject");
	});
});

describe("MMU load-time verifier: Attack Class 9 — bytes that the engine reads as other instructions", () => {
	const rawStore = [0x20, 0, 0x41, 1, 0x36, ...memarg(2, 0, 0)];
	/** Types or tags, so that the number of one, 65, takes two bytes, or is that of `i32.const`. */
	const MANY = 66;

	it("rejects references to a type of the module, whose number would hide what follows it", () => {
		assertRejected(buildMmuModule({
			extraTypes: Array.from({ length: MANY }, () => ({ params: [], results: [] })),
			// ref.null 65, which looks like ref.null with a type of one byte, and `unreachable`
			targetCode: [0xd0, 0xc1, 0x00, 0x1a, ...rawStore, 0x42, 0],
		}), /reference to a type of the module/);
		assertRejected(buildMmuModule({
			// select (ref null 0), whose type looks like one of one byte, and `unreachable`
			targetCode: [0xd0, 0x00, 0xd0, 0x00, 0x41, 0, 0x1c, 1, 0x63, 0x00, 0x1a, ...rawStore, 0x42, 0],
		}), /reference to a type of the module/);
		assertRejected(buildMmuModule({
			extraTypes: Array.from({ length: MANY }, () => ({ params: [], results: [] })),
			extraDefinedGlobals: [[VAL_FUNCREF, 0, 0xd0, 0xc1, 0x00, 0x0b]],
		}), /reference to a type of the module/);
	});

	it("does not take the number of a block's type for a type", () => {
		// Type 64, whose number in one byte would be that of no type, leaves an i64
		assertRejected(buildMmuModule({
			extraTypes: Array.from({ length: 64 - 9 + 1 }, () => ({ params: [], results: [VAL_I64] })),
			targetLocals: [[3, VAL_I32]], // 1: p, 2: va32, 3: off
			targetCode: [
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0x22, 3, 0x41, 3, 0x6a, 0x41, 12, 0x76, 0x72,
				0x04, VAL_I64, 0x42, 0, 0x05,
				0x42, 0, // so that there are enough values for a verifier that misses one
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 3, 0xad, 0x84, // a good address
				0x02, 0xc0, 0x00, 0x20, 0, 0x0b, // block (type 64): any address
				0x28, ...memarg(2, 0, 0), 0x1a, 0x1a,
				0x0b,
			],
		}), /unverified memory 0/);
	});

	it("rejects flags of a memory operand that mean nothing", () => {
		for (const flags of [5, 0x20, 0x80, 0x80000002, 0xffffffff]) {
			assertRejected(buildMmuModule({
				targetCode: [0x20, 0, 0x28, ...uleb(flags), 0, 0x1a, 0x42, 0],
			}), /invalid memarg flags/, false);
		}
	});

	it("counts the operands of each instruction as the engine does", () => {
		const constants = new Map<number, number[]>([
			[VAL_I32, [0x41, 0]],
			[VAL_I64, [0x42, 0]],
			[VAL_F32, [0x43, 0, 0, 0, 0]],
			[VAL_F64, [0x44, 0, 0, 0, 0, 0, 0, 0, 0]],
			[VAL_V128, [0xfd, 12, ...new Array<number>(16).fill(0)]],
		]);
		const scalars = [VAL_I32, VAL_I64, VAL_F32, VAL_F64];
		const operands = [
			...scalars.flatMap((t) => [[t], [t, t], [VAL_V128, t]]),
			[VAL_V128], [VAL_V128, VAL_V128], [VAL_V128, VAL_V128, VAL_V128],
		];
		// The address of the load is no good, which the verifier only says if it is what it takes for the address
		const probe = (op: number[], types: number[]) => buildMmuModule({
			targetCode: [0x20, 0, ...types.flatMap((t) => constants.get(t)!), ...op, 0x1a, 0x28, ...memarg(2, 0, 0), 0x1a, 0x42, 0],
		});
		const check = (op: number[]): boolean => {
			const types = operands.find((types) => WebAssembly.validate(probe(op, types)));
			if (types) assertRejected(probe(op, types), /unverified memory 0 .*addr kind=va_sum/);
			return types !== undefined;
		};
		let known = 0;
		for (let c = 0x45; c <= 0xc4; c++) if (check([c])) known++;
		assert.equal(known, 0xc4 - 0x45 + 1);
		for (let sub = 0; sub <= 7; sub++) assert.ok(check([0xfc, sub]));
		known = 0;
		const isAccess = (sub: number) => sub <= 11 || (sub >= 84 && sub <= 93);
		const immediates = (sub: number) => sub === 13 ? new Array<number>(16).fill(0) : sub >= 21 && sub <= 34 ? [0] : [];
		for (let sub = 13; sub < 0x114; sub++) if (!isAccess(sub) && check([0xfd, ...uleb(sub), ...immediates(sub)])) known++;
		assert.equal(known, 213 + 20); // but for v128.const and accesses to memory; and those of relaxed SIMD
	});

	it("sees that a function calls the kernel after a catch whose tag looks like an instruction", () => {
		assertRejected(buildMmuModule({
			tags: Array.from({ length: MANY }, () => 3),
			targetLocals: [[3, VAL_I32], [1, VAL_I64]], // 4: pb
			targetCode: [
				...emitValidPbInit(0, 1, 2, 3, 4, false, 16),
				0x10, 10,
				0x20, 4, 0x50, 0x04, 0x40, 0x05,
				0x20, 4, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x0b, 0x42, 0,
			],
			extraDefFuncs: [{
				typeIdx: 3,
				locals: [],
				code: [
					0x06, 0x40, 0x08, 0, // try, throw 0
					0x07, 65, // catch 65, which looks like i32.const
					0x10, 1, 0x23, G_EPOCH, 0x42, 1, 0x7c, 0x24, G_EPOCH, 0x1a, // kw_uk_preempt
					0x0b,
				],
			}],
		}), /stale\/epoch-pending PB|unverified memory 0/);
	});
});

/** Tiny Wasm module exporting a real WebAssembly function `(param i32)` for `WebAssembly.promising(kw_uk_trap)`. */
function makeDummyWasmTrap(): WebAssembly.ExportValue {
	const wasm = new Uint8Array([
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		1, 5, 1, 0x60, 1, 0x7f, 0,
		3, 2, 1, 0,
		7, 5, 1, 1, 116, 0, 0,
		10, 4, 1, 2, 0, 0x0b,
	]);
	return new WebAssembly.Instance(new WebAssembly.Module(wasm)).exports.t!;
}

/** `f` as Wasm calls it, in a stack that `f` can suspend; `params` and the result are of these types. */
function promisingCall(f: unknown, params: number[]): (...args: unknown[]) => Promise<number> {
	const type = [0x60, params.length, ...params, 1, VAL_I32];
	const code = [0, ...params.flatMap((_, i) => [0x20, i]), 0x10, 0, 0x0b];
	const wasm = new Uint8Array([
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		1, 1 + type.length, 1, ...type,
		2, 7, 1, 1, 104, 1, 99, 0, 0,
		3, 2, 1, 0,
		7, 5, 1, 1, 99, 0, 1,
		10, 2 + code.length, 1, code.length, ...code,
	]);
	const { exports } = new WebAssembly.Instance(new WebAssembly.Module(wasm), { h: { c: f as WebAssembly.ImportValue } });
	return WebAssembly.promising(exports.c as (...args: unknown[]) => number) as (...args: unknown[]) => Promise<number>;
}

describe("PageTable", () => {
	const PART = 8192; // pages, for each 64 KiB of the table
	/** What a program finds for a page: whence it reads it, and where it writes to it. */
	const entry = (table: PageTable, page: number) => Array.from(new Uint32Array(table.memory.buffer, 8 * page, 2));

	it("has the pages of the program, and grows with it", () => {
		const table = new PageTable();
		assert.equal(table.size, PART);
		assert.equal(table.memory.buffer.byteLength, 65536);
		table.map(7, 2, 300, true);
		table.map(PART - 1, 3, 0xffff_fff0, false); // the end of it is not there yet
		table.grow(PART);
		assert.equal(table.size, PART);
		table.grow(2 * PART + 1);
		assert.equal(table.size, 3 * PART);
		assert.deepEqual([6, 7, 8, 9].map((page) => entry(table, page)), [[0, 0], [300, 300], [301, 301], [0, 0]]);
		assert.deepEqual([PART - 1, PART].map((page) => entry(table, page)), [[0xffff_fff0, 0], [0, 0]]);
		table.map(3 * PART - 1, 1, 9, true);
		assert.deepEqual(entry(table, 3 * PART - 1), [9, 9]);
		table.grow(4 * 2 ** 30 / 4096);
		assert.equal(table.memory.buffer.byteLength, 8 << 20);
		assert.throws(() => table.grow(table.size + 1), RangeError);
	});

	it("has nothing for page 0, whose entry stands for all behind its end", () => {
		const table = new PageTable();
		table.map(0, 2, 300, true);
		assert.deepEqual([0, 1].map((page) => entry(table, page)), [[0, 0], [301, 301]]);
	});

	it("loses pages, or only that the program can write to them", () => {
		const table = new PageTable();
		table.grow(3 * PART);
		const pages = [1, PART - 1, PART, 2 * PART + 5, 3 * PART - 1];
		const all = () => pages.map((page) => entry(table, page));
		for (const page of pages) table.map(page, 1, 5, true);
		table.clear(PART - 1, 2, true);
		assert.deepEqual(all(), [[5, 5], [5, 0], [5, 0], [5, 5], [5, 5]]);
		table.clear(0, Infinity, true);
		assert.deepEqual(all(), pages.map(() => [5, 0]));
		table.map(PART, 1, 6, true);
		table.clear(PART, PART, false);
		assert.deepEqual(all(), [[5, 0], [5, 0], [0, 0], [5, 0], [5, 0]]);
		table.map(PART, 1, 6, true);
		table.clear(0, Infinity, false);
		assert.ok(new Uint8Array(table.memory.buffer).every((byte) => byte === 0));
	});
});

describe("ProgramHost", () => {
	const ENOEXEC = -8, EAGAIN = -11, ENOMEM = -12, EINVAL = -22, ENOSYS = -38;
	const KEY = 1024n, INFO = 2048n, EXPORTS = 3072n, FILE = 4096n;
	const global = () => new WebAssembly.Global({ value: "i64", mutable: true }, 0n);

	/** A host for a kernel with `exports` too, and what the kernel does to run the program `bytes`. */
	function setUp(exports: WebAssembly.Exports = { kw_uk_mmu_fault_pfn: () => 1 }) {
		const memory = new WebAssembly.Memory({ initial: 16n, maximum: 65536n, shared: true, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const table = new WebAssembly.Table({ element: "anyfunc", initial: 16n, address: "i64" } as unknown as WebAssembly.TableDescriptor);
		const logs: string[] = [];
		const host = new ProgramHost({ memory: () => memory, log: (m) => logs.push(m) });
		host.attach({
			__indirect_function_table: table,
			_start: () => {},
			kw_resume: () => {},
			kw_uk_trap: makeDummyWasmTrap(),
			kw_uk_preempt: () => 0n,
			kw_uk_tls: global(),
			kw_uk_usp: global(),
			...exports,
		});
		const imports = host.imports();
		const call = (name: string) => imports[name] as (...args: unknown[]) => number;
		const compile = promisingCall(imports.wasm_program_compile, [VAL_I32, VAL_I64]);
		const start = promisingCall(imports.wasm_program_start, [VAL_I32, VAL_I32, VAL_I64]);
		let files = 0;
		return {
			logs, call, start,
			info: () => new DataView(memory.buffer, Number(INFO), 16),
			/** The functions that a start said it has. */
			functions: () => PROGRAM_EXPORTS.map((_, i) => {
				const slot = new DataView(memory.buffer, Number(EXPORTS)).getBigUint64(8 * i, true);
				return (table as unknown as { get(slot: bigint): unknown }).get(slot);
			}),
			slots: () => Number(table.length),
			open(bytes: Uint8Array): number {
				const u8 = new Uint8Array(memory.buffer);
				u8.set(new TextEncoder().encode(`k${files++ % 10}`), Number(KEY));
				u8.set(bytes, Number(FILE));
				return call("wasm_program_open")(KEY, 2n, BigInt(bytes.length), INFO);
			},
			async compile(handle: number, size: number): Promise<number> {
				assert.equal(call("wasm_program_write")(handle, 0n, FILE, BigInt(size)), 0);
				for (;;) {
					const status = await compile(handle, INFO);
					if (status !== EAGAIN) return status;
				}
			},
		};
	}

	it("runs no programs on a kernel that cannot translate their addresses", () => {
		assert.equal(setUp({}).open(buildMmuModule()), ENOSYS);
	});

	it("refuses programs that are not isolated, may leave their memory, or need what the kernel has not", async () => {
		const evil = buildMmuModule({ targetCode: [0x20, 0, 0x28, ...memarg(2, 0, 0), 0x1a, 0x42, 0] });
		const unknown = buildMmuModule({ extraImports: [[...str("env"), ...str("kw_sys_new"), 0x00, 3]], extraImpFuncCount: 1 });
		for (const [bytes, why] of [
			[buildMmuModule({ omitMmuSection: true }), /missing rekernel\.mmu/],
			[evil, /unverified memory 0/],
			[unknown, /this kernel has no kw_sys_new/],
		] as const) {
			const host = setUp();
			assert.equal(await host.compile(host.open(bytes), bytes.length), ENOEXEC);
			assert.match(host.logs.join("\n"), why);
		}
	});

	it("gives an instance the kernel's calls that programs may use, and the kernel its functions", async () => {
		const host = setUp();
		const program = buildMmuModule({ memSize: 0x5_4321 });
		const handle = host.open(program);
		assert.equal(host.info().getUint32(8, true), 0, "not loaded yet");
		assert.equal(await host.compile(handle, program.length), 0, host.logs.join("\n"));
		assert.equal(host.info().getBigUint64(0, true), 0x5_4321n);
		assert.equal(host.info().getUint32(8, true), 1);

		const pt = host.call("wasm_mmu_create")();
		assert.ok(pt > 0);
		const grow = host.call("wasm_mmu_grow");
		assert.ok(grow(pt, 0) < grow(pt, 20_000));
		assert.equal(grow(pt, 2 ** 20 + 1), ENOMEM);
		assert.equal(grow(pt + 1, 0), EINVAL);
		assert.equal(await host.start(handle, pt + 1, EXPORTS), EINVAL, "without its page table");
		assert.equal(await host.start(handle, pt, EXPORTS), 0, host.logs.join("\n"));
		assert.ok(host.functions().every((f) => typeof f === "function"));
		assert.equal(await host.start(handle, pt, EXPORTS), EINVAL, "it has an instance");

		// Its slots are for the next one, and keep nothing alive meanwhile.
		const slots = host.slots();
		host.call("wasm_program_close")(handle);
		assert.ok(host.functions().every((f) => f === null));
		for (let i = 0; i < 2000; i++) {
			const again = host.call("wasm_program_open")(KEY, 2n, BigInt(program.length), INFO);
			assert.equal(await host.start(again, pt, EXPORTS), 0);
			host.call("wasm_program_close")(again);
		}
		assert.equal(host.slots(), slots);
	});
});
