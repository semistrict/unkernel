// SPDX-License-Identifier: MIT
// Copyright (C) 2026 mizchi
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Framebuffer to RGBA conversion (js/core/display.ts, with js/core/simd.ts)
// without a kernel.
//
//   node --test test/display.test.ts
import assert from "node:assert/strict";
import { test } from "node:test";
import { DisplayHost, FOURCC_ARGB8888, FOURCC_XRGB8888, xrgbToRgba } from "../js/core/display.ts";

/** Packed XRGB8888 pixels with distinct channels, and their RGBA. */
function pattern(width: number, height: number, buffer?: ArrayBufferLike, offset = 0): { input: Uint8Array; expected: Uint8ClampedArray } {
	const n = width * height * 4;
	const input = new Uint8Array(buffer ?? new ArrayBuffer(n), offset, n);
	const expected = new Uint8ClampedArray(n);
	for (let i = 0; i < n; i += 4) {
		input[i] = (i >>> 2) & 255;
		input[i + 1] = (i >>> 6) & 255;
		input[i + 2] = (i >>> 12) & 255;
		input[i + 3] = (i >>> 3) & 255;
		expected[i] = input[i + 2]!;
		expected[i + 1] = input[i + 1]!;
		expected[i + 2] = input[i]!;
		expected[i + 3] = 255;
	}
	return { input, expected };
}

test("packed framebuffer conversion covers a scratch boundary, tail pixels and in-place output", () => {
	// 1025 x 257 pixels: several times the 64 KiB SIMD scratch, and not a multiple of 4.
	const width = 1025, height = 257;
	const { input, expected } = pattern(width, height);
	assert.deepEqual(xrgbToRgba(input, width, height), expected);
	const out = new Uint8ClampedArray(input.buffer);
	assert.equal(xrgbToRgba(input, width, height, out), out);
	assert.deepEqual(out, expected);
});

test("packed framebuffer conversion from a shared buffer at an offset, into a reused output at an offset", () => {
	const width = 1023, height = 515;
	const { input, expected } = pattern(width, height, new SharedArrayBuffer(width * height * 4 + 32), 12);
	const out = new Uint8ClampedArray(new ArrayBuffer(expected.length + 16), 8, expected.length).fill(7);
	assert.equal(xrgbToRgba(input, width, height, out), out);
	assert.deepEqual(out, expected);
	// Small frames take the scalar loop only.
	const small = pattern(31, 3);
	assert.deepEqual(xrgbToRgba(small.input, 31, 3), small.expected);
});

test("readRGBA() converts packed and padded rows in both pixel formats", () => {
	for (const format of [FOURCC_XRGB8888, FOURCC_ARGB8888]) for (const pad of [0, 12]) {
		const width = 1027, height = 300, stride = width * 4 + pad;
		const { input, expected } = pattern(width, height);
		if (format === FOURCC_ARGB8888) {
			for (let i = 3; i < expected.length; i += 4) expected[i] = input[i]!;
		}
		const px = new Uint8Array(stride * height - pad);
		for (let y = 0; y < height; y++) px.set(input.subarray(y * width * 4, (y + 1) * width * 4), y * stride);
		const display = new DisplayHost({ memory: () => new WebAssembly.Memory({ initial: 1 }) });
		display.setScanout({ mode: { width, height, stride, format }, pixels: () => px });
		const out = new Uint8ClampedArray(expected.length);
		const frame = display.readRGBA(out);
		assert.ok(frame, `pad ${pad}`);
		assert.equal(frame.data, out);
		assert.deepEqual([frame.width, frame.height], [width, height]);
		assert.deepEqual(frame.data, expected, `format ${format}, pad ${pad}`);
	}
});

test("wasm_driver_fb_attach and setScanout reject zero or oversized dimensions", () => {
	const mem = new WebAssembly.Memory({ initial: 16 }); // 1 MiB
	const logs: string[] = [];
	const display = new DisplayHost({ enabled: true, memory: () => mem, log: (m) => logs.push(m) });
	const attach = display.imports().wasm_driver_fb_attach as (p: bigint, w: number, h: number, s: number, f: number) => number;

	// Zero width / zero height must be refused
	assert.equal(attach(64n, 0, 100, 400, FOURCC_XRGB8888), 0);
	assert.equal(display.mode, null);
	assert.equal(attach(64n, 100, 0, 400, FOURCC_XRGB8888), 0);
	assert.equal(display.mode, null);
	// Oversized dimension (> 4096) must be refused
	assert.equal(attach(64n, 4097, 1, 4097 * 4, FOURCC_XRGB8888), 0);
	assert.equal(display.mode, null);
	// setScanout with zero or oversized dimension must be refused
	display.setScanout({ mode: { width: 0, height: 100, stride: 0, format: FOURCC_XRGB8888 }, pixels: () => new Uint8Array(0) });
	assert.equal(display.mode, null);
	display.setScanout({ mode: { width: 100, height: 0, stride: 400, format: FOURCC_XRGB8888 }, pixels: () => new Uint8Array(0) });
	assert.equal(display.mode, null);
	display.setScanout({ mode: { width: 5000, height: 1, stride: 20000, format: FOURCC_XRGB8888 }, pixels: () => new Uint8Array(20000) });
	assert.equal(display.mode, null);
	// Valid 64x64 attaches cleanly
	attach(64n, 64, 64, 64 * 4, FOURCC_XRGB8888);
	assert.deepEqual(display.mode, { width: 64, height: 64, stride: 256, format: FOURCC_XRGB8888 });
});
