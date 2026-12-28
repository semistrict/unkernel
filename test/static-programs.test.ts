// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ProgramHost, parseProgramStub, writeProgramStub } from "../js/core/programs.ts";

// Minimal Wasm module that imports `env.compile(i32, i64) -> i32` and exports:
//   - `call_compile(i32, i64) -> i32`
//   - `kw_uk_trap(i32) -> i32`
//   - `kw_uk_mmu_fault_pfn(i64, i32) -> i32`
// Built by hand to keep the test dependency-free.
function sec(id: number, body: number[]): number[] {
	return [id, body.length, ...body];
}

function makeBridgeModule(): WebAssembly.Module {
	const enc = (s: string) => {
		const b = [...new TextEncoder().encode(s)];
		return [b.length, ...b];
	};
	const bytes = new Uint8Array([
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		// Type section: 0:(i32,i64)->i32, 1:(i32)->i32, 2:(i64,i32)->i32
		...sec(1, [
			3,
			0x60, 2, 0x7f, 0x7e, 1, 0x7f,
			0x60, 1, 0x7f, 1, 0x7f,
			0x60, 2, 0x7e, 0x7f, 1, 0x7f,
		]),
		// Import section: env.compile : type 0 (func 0)
		...sec(2, [1, ...enc("env"), ...enc("compile"), 0x00, 0x00]),
		// Function section: func 1=type 0, func 2=type 1, func 3=type 2
		...sec(3, [3, 0, 1, 2]),
		// Export section
		...sec(7, [
			3,
			...enc("call_compile"), 0x00, 1,
			...enc("kw_uk_trap"), 0x00, 2,
			...enc("kw_uk_mmu_fault_pfn"), 0x00, 3,
		]),
		// Code section
		...sec(10, [
			3,
			8, 0, 0x20, 0, 0x20, 1, 0x10, 0, 0x0b,
			4, 0, 0x41, 0, 0x0b,
			4, 0, 0x41, 0, 0x0b,
		]),
	]);
	return new WebAssembly.Module(bytes);
}

describe("rekernel.program static stub wire format", () => {
	it("matches runtime/host_wire.zig writeProgramFile byte-for-byte", () => {
		const file = writeProgramStub("clang", 5 << 20);
		// Exact prefix from runtime/host_wire.zig test "a program's file has its name"
		const expectedPrefix = new Uint8Array([
			0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
			0x00, 0x12, 0x08,
			0x64, 0x79, 0x6c, 0x69, 0x6e, 0x6b, 0x2e, 0x30,
			0x01, 0x07, 0x80, 0x80, 0xc0, 0x02, 0x00, 0x00, 0x00,
		]);
		assert.deepEqual(file.subarray(0, expectedPrefix.length), expectedPrefix);
		const parsed = parseProgramStub(file);
		assert.deepEqual(parsed, { name: "clang", memSize: 5 << 20 });
	});

	it("rejects truncated stubs and real wasm modules", () => {
		const file = writeProgramStub("/opt/w64/bin/bash", 65536);
		for (let len = 0; len < file.length; len++) {
			const parsed = parseProgramStub(file.subarray(0, len));
			assert.equal(parsed, null, `truncated length ${len} must not parse as valid stub`);
		}
		// Module with a non-custom type section (id=1) must be rejected
		const realMod = new Uint8Array([
			0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
			0x00, 0x0a, 0x08, 0x64, 0x79, 0x6c, 0x69, 0x6e, 0x6b, 0x2e, 0x30, 0x00,
			0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
		]);
		assert.equal(parseProgramStub(realMod), null);
	});
});

describe("ProgramHost staticPrograms (Cloudflare Workers mode)", () => {
	it("resolves registered static stubs without WebAssembly.compile and trusts host memSize", async () => {
		const mem = new WebAssembly.Memory({ initial: 2 });
		const emptyMod = new WebAssembly.Module(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
		const bridgeMod = makeBridgeModule();
		const logs: string[] = [];
		const host = new ProgramHost({
			memory: () => mem,
			log: (m) => logs.push(m),
			staticPrograms: {
				"/opt/w64/bin/bash": { module: emptyMod, memSize: 131072 },
			},
			allowDynamicCompile: false,
		});
		const imp = host.imports() as Record<string, any>;
		const bridge = new WebAssembly.Instance(bridgeMod, { env: { compile: imp.wasm_program_compile } });
		const callCompile = WebAssembly.promising(bridge.exports.call_compile as (h: number, info: bigint) => number) as unknown as (h: number, info: bigint) => Promise<number>;

		host.attach({
			__indirect_function_table: new WebAssembly.Table({
				element: "anyfunc",
				initial: 16n,
				address: "i64",
			} as unknown as WebAssembly.TableDescriptor),
			kw_uk_trap: bridge.exports.kw_uk_trap,
			kw_uk_mmu_fault_pfn: bridge.exports.kw_uk_mmu_fault_pfn,
			kw_uk_tls: new WebAssembly.Global({ value: "i64", mutable: true }, 0n),
			kw_uk_usp: new WebAssembly.Global({ value: "i64", mutable: true }, 0n),
			memory: mem,
		});

		const origCompile = WebAssembly.compile;
		(WebAssembly as any).compile = () => {
			throw new Error("WebAssembly.compile MUST NOT be called in static mode");
		};
		try {
			// Stub lies about memSize (999); host must report its trusted 131072
			const stub = writeProgramStub("/opt/w64/bin/bash", 999);
			const u8 = new Uint8Array(mem.buffer);
			const keyOff = 64;
			const infoOff = 128;
			const dataOff = 256;
			u8.set([1, 2, 3, 4], keyOff);
			u8.set(stub, dataOff);

			const handle = imp.wasm_program_open(BigInt(keyOff), 4n, BigInt(stub.length), BigInt(infoOff));
			assert.ok(handle > 0, `expected handle > 0, got ${handle}`);
			assert.equal(imp.wasm_program_write(handle, 0n, BigInt(dataOff), BigInt(stub.length)), 0);

			const rc = await callCompile(handle, BigInt(infoOff));
			assert.equal(rc, 0, `expected compile rc 0, got ${rc} (logs: ${logs.join("; ")})`);
			const infoView = new DataView(mem.buffer, infoOff, 16);
			assert.equal(infoView.getBigUint64(0, true), 131072n);
			imp.wasm_program_close(handle);

			// Unknown stub name must fail cleanly with ENOEXEC (-8) without calling WebAssembly.compile
			const unknownStub = writeProgramStub("/opt/w64/bin/nope", 4096);
			u8.set([5, 6, 7, 8], keyOff);
			u8.set(unknownStub, dataOff);
			const h2 = imp.wasm_program_open(BigInt(keyOff), 4n, BigInt(unknownStub.length), BigInt(infoOff));
			assert.ok(h2 > 0);
			assert.equal(imp.wasm_program_write(h2, 0n, BigInt(dataOff), BigInt(unknownStub.length)), 0);
			assert.equal(await callCompile(h2, BigInt(infoOff)), -8);
			imp.wasm_program_close(h2);

			// Raw Wasm bytes must be rejected when allowDynamicCompile is false
			const rawWasm = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
			u8.set([9, 10, 11, 12], keyOff);
			u8.set(rawWasm, dataOff);
			const h3 = imp.wasm_program_open(BigInt(keyOff), 4n, BigInt(rawWasm.length), BigInt(infoOff));
			assert.ok(h3 > 0);
			assert.equal(imp.wasm_program_write(h3, 0n, BigInt(dataOff), BigInt(rawWasm.length)), 0);
			assert.equal(await callCompile(h3, BigInt(infoOff)), -8);
			imp.wasm_program_close(h3);

			// Bounds / hostile guest checks
			assert.equal(imp.wasm_program_open(BigInt(keyOff), 4n, BigInt(1024 * 1024), BigInt(infoOff)), -8);
			assert.equal(imp.wasm_program_open(-1n, 4n, 16n, BigInt(infoOff)), -22);
			assert.equal(imp.wasm_program_write(handle, 0n, BigInt(mem.buffer.byteLength), 16n), -22);
		} finally {
			(WebAssembly as any).compile = origCompile;
		}
	});
});
