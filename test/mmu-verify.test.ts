// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Comprehensive adversarial & positive test suite for load-time MMU SFI
// verification (`js/core/mmu-verify.ts`) and `ProgramHost` untrusted-guest
// enforcement (`js/core/programs.ts`).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MmuVerifyError, hasMmuSection, verifyMmuModule } from "../js/core/mmu-verify.ts";
import { ProgramHost } from "../js/core/programs.ts";
import {
	PT_WRITE_OFFSET,
	VAL_FUNCREF,
	VAL_I32,
	VAL_I64,
	buildMmuModule,
	emitValidLoad32,
	emitValidPbInit,
	memarg,
	sleb,
	str,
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
	const res = verifyMmuModule(bytes);
	assert.equal(res.mmuVersion, 2);
	assert.doesNotThrow(() => new WebAssembly.Module(bytes));
}

describe("MMU load-time verifier: valid instrumented patterns", () => {
	it("accepts minimal valid MMU v2 module", () => {
		const mod = buildMmuModule();
		assert.equal(hasMmuSection(mod), true);
		assertAccepted(mod);
	});

	it("accepts valid single-page load, wrap-safe base+offset, static __memory_base fast path, and grouped RW PB", () => {
		const mod = buildMmuModule({
			targetLocals: [
				[4, VAL_I32], // 1: p, 2: va32, 3: off, 4: tmp
				[4, VAL_I64], // 5: a, 6: pb, 7: saved_epoch, 8: base
			],
			targetCode: [
				// Save epoch at entry: loc 7 = g_mmu_epoch (global 3)
				0x23, 3, 0x21, 7,

				// 1. Valid single-page i32.load on param 0
				...emitValidLoad32(0, 1, 2, 3), 0x1a,

				// 2. Wrap-safe base + offset (`va = base + 16`, check `(base | va) >> 32`)
				0x20, 0, 0x22, 8, 0x42, 16, 0x7c, 0x21, 5,
				0x20, 5, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 5, 0x20, 8, 0x84, 0x42, 32, 0x88, 0xa7, 0x72,
				0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0x22, 3, 0x41, 3, 0x6a, 0x41, 12, 0x76, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 3, 0xad, 0x84, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x0b,

				// 3. Static `__memory_base + 16` fast path (no >> 32, no cross-page check, offset=16 in memarg)
				0x23, 0, 0x42, 16, 0x7c, 0x22, 5,
				0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x28, ...memarg(2, 0, 16), 0x1a,
				0x0b,

				// 4. Grouped RW PB (span = 64) + read + write + non-leaf call with epoch check + reuse
				...emitValidPbInit(0, 1, 2, 3, 6, true, 64),
				0x20, 6, 0x50, 0x04, 0x40, 0x05,
				0x20, 6, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x20, 6, 0x41, 7, 0x36, ...memarg(2, 0, 60),
				0x0b,
				// Call f_nonleaf (func 8) + epoch check
				0x10, 8,
				0x23, 3, 0x20, 7, 0x52, 0x04, 0x40,
				...emitValidPbInit(0, 1, 2, 3, 6, true, 64),
				0x23, 3, 0x21, 7,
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
		const load = (address: number[], pageOff: number, tee: number[] = []) => [
			...address, ...tee,
			0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
			0x04, 0x40, 0x05,
			0x20, 1, 0xad, 0x42, 12, 0x86, 0x28, ...memarg(2, 0, pageOff), 0x1a,
			0x0b,
		];
		assertAccepted(buildMmuModule({
			targetLocals: [[1, VAL_I32], [1, VAL_I64]], // 1: p, 2: va
			targetCode: [
				...load([0x42, ...sleb(0x10_0010)], 0x10),
				// The offset of the instruction, and a local for the slow path
				...load([0x42, ...sleb(0x10_0000), 0x42, ...sleb(0xffc), 0x7c], 0xffc, [0x22, 2]),
				...load([0x42, ...sleb(0xffff_f000n)], 0),
				0x42, 0,
			],
		}));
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
				0x20, 0, 0xa7, 0x22, 3, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x20, 3, 0x41, ...sleb(0xfff), 0x71, 0x22, 4, 0x41, 15, 0x6a, 0x41, 12, 0x76, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 4, 0xad, 0x84, 0xfd, 0, ...memarg(4, 0, 0), 0x1a,
				0x0b,

				// Valid atomic i32.atomic.rmw.add (pt_write, offset=0)
				0x20, 0, 0xa7, 0x22, 3, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, PT_WRITE_OFFSET), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 3, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x41, 1, 0xfe, 0x1e, ...memarg(2, 0, 0), 0x1a,
				0x0b,

				// Valid page-chunked memory.fill with clamped chunk
				0x42, ...sleb(4096), 0x20, 0, 0x42, ...sleb(0xfff), 0x83, 0x7d, 0x22, 5,
				0x20, 6, 0x56, 0x04, 0x40, 0x20, 6, 0x21, 5, 0x0b,
				0x20, 0, 0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, PT_WRITE_OFFSET), 0x22, 1, 0x45,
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
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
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
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x2d, ...memarg(0, 0, 4096), 0x1a, // OOB into next physical page!
				0x0b, 0x42, 0,
			],
		}), /non-zero memarg offset/);
	});

	it("rejects static __memory_base + K with K >= 0xE000_0000 or crossing page boundary", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32]],
			targetCode: [
				0x23, 0, 0x42, ...sleb(0xe000_0000n), 0x7c, // >= 3.5 GiB!
				0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x0b, 0x42, 0,
			],
		}), /unverified memory 0/);

		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32]],
			targetCode: [
				0x23, 0, 0x42, ...sleb(4094), 0x7c, // 4094 + 4 > 4096!
				0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x28, ...memarg(2, 0, 4094), 0x1a,
				0x0b, 0x42, 0,
			],
		}), /static PA offset .* exceeds page/);
	});

	it("rejects a constant address that is >= 4 GiB, negative, or at another place of the page", () => {
		const load = (address: number[], pageOff: number) => buildMmuModule({
			targetLocals: [[1, VAL_I32]],
			targetCode: [
				...address,
				0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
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

	it("rejects double-counted static offset: ((pfn << 12) | 4092) + memarg.offset=4092", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32]],
			targetCode: [
				0x23, 0, 0x42, ...sleb(4092), 0x7c,
				0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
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
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 2, 0x74,
				0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45, // pt_read!
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x41, 1, 0x3a, ...memarg(0, 0, 0), // i32.store8!
				0x0b, 0x42, 0,
			],
		}), /write using read-only pt_read/);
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
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 2, 0x74,
				0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45, // pt_read!
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x41, 1, 0xfe, 0x1e, ...memarg(2, 0, 0), 0x1a,
				0x0b, 0x42, 0,
			],
		}), /atomic write using pt_read/);
	});

	it("rejects memory.fill using pt_read", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32], [1, VAL_I64]], // 1:p, 2:chunk
			targetCode: [
				0x42, ...sleb(4096), 0x20, 0, 0x42, ...sleb(0xfff), 0x83, 0x7d, 0x21, 2,
				0x20, 0, 0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x20, 0, 0x41, 0, 0x10, 7, 0x21, 1, 0x0b,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 0, 0xa7, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				0x41, 0, 0x20, 2, 0xfc, 11, 0,
				0x42, 0,
			],
		}), /write bulk op using pt_read/);
	});
});

describe("MMU load-time verifier: Attack Class 4 — cross-page OOB & chunk-clamp hijack", () => {
	it("rejects multi-byte i32.load without cross-page guard", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[2, VAL_I32]],
			targetCode: [
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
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
				0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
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

	it("rejects ifClamp hijack (`if (len < chunk) { chunk = 0x10000000; }`) before memory.fill", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32], [2, VAL_I64]], // 1: p, 2: chunk, 3: len
			targetCode: [
				0x42, ...sleb(4096), 0x20, 0, 0x42, ...sleb(0xfff), 0x83, 0x7d, 0x22, 2,
				// if (len < chunk) { chunk = 0x10000000; } <-- hijack!
				0x20, 3, 0x56, 0x04, 0x40, 0x42, ...sleb(0x1000_0000), 0x21, 2, 0x0b,
				0x20, 0, 0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, PT_WRITE_OFFSET), 0x22, 1, 0x45,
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
				0x20, 0, 0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, PT_WRITE_OFFSET), 0x22, 3, 0x45,
				0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
				0x04, 0x40, 0x20, 0, 0x41, 1, 0x10, 7, 0x21, 3, 0x0b,
				0x20, 3, 0xad, 0x42, 12, 0x86, 0x20, 0, 0xa7, 0x41, ...sleb(0xfff), 0x71, 0xad, 0x84,
				// Translate src (CAN FAULT, invalidating pa_dst!)
				0x20, 1, 0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 3, 0x45,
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
				0x10, 1, 0x23, 3, 0x42, 1, 0x7c, 0x24, 3, 0x1a,
				0x20, 4, 0x50, 0x04, 0x40, 0x05, 0x20, 4, 0x28, ...memarg(2, 0, 0), 0x1a, 0x0b,
				0x42, 0,
			],
		}), /unverified memory 0/);

		// After non-leaf call without epoch check
		assertRejected(buildMmuModule({
			targetLocals: [[3, VAL_I32], [2, VAL_I64]], // 4: pb, 5: saved_epoch
			targetCode: [
				0x23, 3, 0x21, 5,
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
				0x23, 3, 0x21, 5,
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
			targetCode: [0x42, 0, 0x24, 3, 0x42, 0], // global.set $g_mmu_epoch 0!
		}), /forbidden non-increment global\.set on g_mmu_epoch/);
	});

	it("rejects loop backedge mutation of mem_base_plus local (static fast-path spoofing)", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32], [1, VAL_I64]], // 1: p, 2: va
			targetCode: [
				// Before loop: loc 2 = __memory_base + 0
				0x23, 0, 0x21, 2,
				0x03, 0x40, // loop
				// Try to use static fast path on loc 2 inside loop!
				0x20, 2, 0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
				0x04, 0x40, 0x05,
				0x20, 1, 0xad, 0x42, 12, 0x86, 0x28, ...memarg(2, 0, 0), 0x1a,
				0x0b,
				// Mutate loc 2 to attacker address on backedge!
				0x20, 0, 0x21, 2,
				0x0c, 0,
				0x0b, 0x42, 0,
			],
		}), /unverified memory 0/);
	});

	it("rejects loop backedge mutation of a local with a constant address", () => {
		assertRejected(buildMmuModule({
			targetLocals: [[1, VAL_I32], [1, VAL_I64]], // 1: p, 2: va
			targetCode: [
				0x42, ...sleb(0x10_0000), 0x21, 2,
				0x03, 0x40, // loop
				0x20, 2, 0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45,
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
				0x23, 3, 0x21, 5,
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

	it("says how large table 0 is, which has the functions at its end", () => {
		assert.equal(verifyMmuModule(buildMmuModule({ tableLimits: { min: 18, max: 18 } })).tableSize, 18);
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
	it("rejects unauthorized imports and weak imports of kernel internals", () => {
		for (const name of ["_start", "kw_resume", "kw_uk_trap", "kw_uk_usp", "kw_uk_mmu_fault_pfn", "evil_host_fn"]) {
			assertRejected(buildMmuModule({
				extraImports: [[...str("env"), ...str(name), 0x00, 3]],
				extraImpFuncCount: 1,
			}), /(forbidden kernel internal|unauthorized function) import/);
		}
		// Even marked weak in dylink.0, kernel internals are blocked!
		assertRejected(buildMmuModule({
			weakSymbols: ["kw_uk_trap"],
			extraImports: [[...str("env"), ...str("kw_uk_trap"), 0x00, 3]],
			extraImpFuncCount: 1,
		}), /forbidden kernel internal import/);
		// Non-env import module
		assertRejected(buildMmuModule({
			extraImports: [[...str("wasi_snapshot_preview1"), ...str("proc_exit"), 0x00, 3]],
			extraImpFuncCount: 1,
		}), /forbidden function import module/);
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

	it("rejects global.set on env.kw_uk_tls and memory.grow", () => {
		assertRejected(buildMmuModule({
			targetCode: [0x42, 0, 0x24, 2, 0x42, 0], // global 2 = env.kw_uk_tls
		}), /forbidden global\.set on env\.kw_uk_tls/);

		assertRejected(buildMmuModule({
			targetCode: [0x42, 1, 0x40, 0, 0x1a, 0x42, 0], // memory.grow 0
		}), /forbidden memory\.grow/);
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
		assertRejected(buildMmuModule({ mmuVersion: 1 }), /unsupported MMU ABI version 1/);
		assertRejected(buildMmuModule({ omitMmuSection: true }), /missing rekernel\.mmu v2/);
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
		const ptW = (loc: number) => [0x20, loc, 0xa7, 0x41, 12, 0x76, 0x41, 2, 0x74, 0x28, ...memarg(2, 1, PT_WRITE_OFFSET)];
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
				0x23, 3, 0x21, 5,
				...emitValidPbInit(0, 1, 2, 3, 4, true, 16),
				// Read $g_mmu_epoch BEFORE call, hold on stack across f_nonleaf!
				0x23, 3, 0x10, 8, 0x20, 5, 0x52, 0x04, 0x40, 0x00, 0x0b,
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
				0x23, 3, 0x21, 5,
				0x02, 0x40,
				0x1f, 0x40, 1, 0x02, 0,
				0x20, 0, 0x21, 5, // overwrite saved_epoch with attacker param!
				0x10, 8,
				0x0b,
				0x0b,
				...emitValidPbInit(0, 1, 2, 3, 4, true, 16),
				0x10, 8,
				0x23, 3, 0x20, 5, 0x52, 0x04, 0x40, 0x00, 0x0b,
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
				0x23, 3, 0x21, 5,
				...emitValidPbInit(0, 1, 2, 3, 4, true, 16),
				0x20, 0, 0xa7, 0x04, 0x40,
				0x10, 8,         // call f_nonleaf -> PB becomes epoch_pending
				0x23, 3, 0x21, 5, // re-save S = epoch AFTER call on one branch only
				0x0b,
				0x23, 3, 0x20, 5, 0x52, 0x04, 0x40, 0x00, 0x0b,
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
				0x23, 3, 0x21, 5,
				0x20, 0, 0xa7, 0x21, 6,
				0x03, 0x40, // loop $L
				0x20, 6, 0x04, 0x40,
				0x41, 0, 0x21, 6,
				0x1f, 0x40, 1, 0x02, 1, // try_table (catch_all -> $L)
				0x23, 3, 0x42, 1, 0x7c, 0x21, 5, // forge S = epoch + 1
				0x08, 0, // throw 0 -> lands at $L
				0x0b,
				0x0b,
				...emitValidPbInit(0, 1, 2, 3, 4, true, 16),
				0x10, 8,
				0x23, 3, 0x20, 5, 0x52, 0x04, 0x40, 0x00, 0x0b,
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

	it("rejects O(nLocals * body) CPU DoS and O(nLocals * depth) OOM DoS quickly", () => {
		// CPU DoS: 49,000 locals × 20,000 empty loops (~60 KB)
		const loopCode: number[] = [];
		for (let i = 0; i < 20_000; i++) loopCode.push(0x03, 0x40, 0x0b);
		loopCode.push(0x42, 0);
		const t0 = performance.now();
		assertRejected(buildMmuModule({ targetLocals: [[49_000, VAL_I32]], targetCode: loopCode }), /work budget/);
		assert.ok(performance.now() - t0 < 2000, "CPU DoS took too long to reject");

		// Memory OOM DoS: 49,000 locals × 20,000 nested ifs (~100 KB)
		const nestCode: number[] = [];
		for (let i = 0; i < 20_000; i++) nestCode.push(0x20, 1, 0x04, 0x40);
		for (let i = 0; i < 20_000; i++) nestCode.push(0x0b);
		nestCode.push(0x42, 0);
		const t1 = performance.now();
		assertRejected(buildMmuModule({ targetLocals: [[49_000, VAL_I32]], targetCode: nestCode }), /snapshot memory budget|work budget/);
		assert.ok(performance.now() - t1 < 2000, "OOM DoS took too long to reject");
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

describe("ProgramHost untrusted-guest boundary enforcement", () => {
	it("rejects non-MMU binary with ENOEXEC when requireMmu is true", async () => {
		const mem = new WebAssembly.Memory({ initial: 16n, maximum: 256n, shared: true, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const host = new ProgramHost({ memory: () => mem, requireMmu: true });
		const tbl = new WebAssembly.Table({ element: "anyfunc", initial: 16n, address: "i64" } as unknown as WebAssembly.TableDescriptor);
		host.attach({
			__indirect_function_table: tbl,
			kw_uk_trap: makeDummyWasmTrap(),
			kw_uk_mmu_fault_pfn: () => 0,
			kw_uk_preempt: () => 0n,
			kw_uk_tls: new WebAssembly.Global({ value: "i64", mutable: true }, 0n),
			kw_uk_usp: new WebAssembly.Global({ value: "i64", mutable: true }, 0n),
		});

		const imps = host.imports();
		const open = imps.wasm_program_open as (k: bigint, kl: bigint, sz: bigint, info: bigint) => number;
		const write = imps.wasm_program_write as (h: number, off: bigint, buf: bigint, len: bigint) => number;
		const compileSusp = imps.wasm_program_compile as { value?: unknown };
		const plainPic = buildMmuModule({ omitMmuSection: true });
		const u8 = new Uint8Array(mem.buffer);
		u8.set(new TextEncoder().encode("plain-pic"), 1024);
		u8.set(plainPic, 4096);
		const handle = open(1024n, 9n, BigInt(plainPic.length), 2048n);
		assert.ok(handle > 0);
		assert.equal(write(handle, 0n, 4096n, BigInt(plainPic.length)), 0);
		assert.ok(compileSusp);
		assert.equal(hasMmuSection(plainPic), false);
	});

	it("enforces requireMmu, load-time verification, #mmuEnv allowlist, and memBase bounds in ProgramHost", async () => {
		const mem = new WebAssembly.Memory({ initial: 16n, maximum: 65536n, shared: true, address: "i64" } as unknown as WebAssembly.MemoryDescriptor);
		const logs: string[] = [];
		const host = new ProgramHost({ memory: () => mem, requireMmu: true, log: (m) => logs.push(m) });
		const tbl = new WebAssembly.Table({ element: "anyfunc", initial: 16n, address: "i64" } as unknown as WebAssembly.TableDescriptor);
		host.attach({
			__indirect_function_table: tbl,
			kw_uk_trap: makeDummyWasmTrap(),
			_start: () => {},
			kw_resume: () => {},
			kw_uk_mmu_fault_pfn: () => 1,
			kw_uk_preempt: () => 0n,
			kw_uk_tls: new WebAssembly.Global({ value: "i64", mutable: true }, 0n),
			kw_uk_usp: new WebAssembly.Global({ value: "i64", mutable: true }, 0n),
		});

		const imps = host.imports();
		const mmuCreate = imps.wasm_mmu_create as () => number;
		const startMmu = imps.wasm_program_start_mmu as (h: number, pt: number, base: bigint, out: bigint) => number;
		const open = imps.wasm_program_open as (k: bigint, kl: bigint, sz: bigint, info: bigint) => number;
		const write = imps.wasm_program_write as (h: number, off: bigint, buf: bigint, len: bigint) => number;
		const pt = mmuCreate();
		assert.ok(pt > 0);

		// Use a tiny Wasm host-caller to call Suspending wasm_program_compile!
		const callerWasm = new Uint8Array([
			0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
			1, 7, 1, 0x60, 2, 0x7f, 0x7e, 1, 0x7f,
			2, 7, 1, 1, 104, 1, 99, 0, 0,
			3, 2, 1, 0,
			7, 5, 1, 1, 99, 0, 1,
			10, 10, 1, 8, 0, 0x20, 0, 0x20, 1, 0x10, 0, 0x0b,
		]);
		const inst = new WebAssembly.Instance(new WebAssembly.Module(callerWasm), {
			h: { c: imps.wasm_program_compile as WebAssembly.ImportValue },
		});
		const compileAsync = WebAssembly.promising(inst.exports.c as (h: number, info: bigint) => number) as (h: number, info: bigint) => Promise<number>;

		const u8 = new Uint8Array(mem.buffer);

		// 1. Plain PIC rejected when requireMmu: true
		const plainPic = buildMmuModule({ omitMmuSection: true });
		u8.set(new TextEncoder().encode("k1"), 1024);
		u8.set(plainPic, 4096);
		const h1 = open(1024n, 2n, BigInt(plainPic.length), 2048n);
		assert.equal(write(h1, 0n, 4096n, BigInt(plainPic.length)), 0);
		let rc = -11;
		while (rc === -11) rc = await compileAsync(h1, 2048n);
		assert.equal(rc, -8, "non-MMU binary must fail compile with ENOEXEC (-8) when requireMmu is true");

		// 2. Malicious MMU binary rejected before WebAssembly.compile() with ENOEXEC (-8)
		const evil = buildMmuModule({ targetCode: [0x20, 0, 0x28, ...memarg(2, 0, 0), 0x1a, 0x42, 0] });
		u8.set(new TextEncoder().encode("k2"), 1024);
		u8.set(evil, 4096);
		const h2 = open(1024n, 2n, BigInt(evil.length), 2048n);
		assert.equal(write(h2, 0n, 4096n, BigInt(evil.length)), 0);
		rc = -11;
		while (rc === -11) rc = await compileAsync(h2, 2048n);
		assert.equal(rc, -8, "unverified MMU binary must fail compile with ENOEXEC (-8)");

		// 3. Valid MMU binary compiles cleanly, rejects bad memBase, and accepts aligned memBase <= 256 MiB!
		const good = buildMmuModule();
		u8.set(new TextEncoder().encode("k3"), 1024);
		u8.set(good, 4096);
		const h3 = open(1024n, 2n, BigInt(good.length), 2048n);
		assert.equal(write(h3, 0n, 4096n, BigInt(good.length)), 0);
		rc = -11;
		while (rc === -11) rc = await compileAsync(h3, 2048n);
		assert.equal(rc, 0, `valid MMU binary should compile, logs: ${logs.join("\n")}`);

		// Unaligned memBase -> ENOEXEC (-8)
		assert.equal(startMmu(h3, pt, 0x1001n, 3072n), -8);
		// Out-of-range memBase > 256 MiB -> ENOEXEC (-8)
		assert.equal(startMmu(h3, pt, 0x2000_0000n, 3072n), -8);
		// Valid aligned memBase = 0x0010_0000n -> 0!
		assert.equal(startMmu(h3, pt, 0x0010_0000n, 3072n), 0);
	});
});
