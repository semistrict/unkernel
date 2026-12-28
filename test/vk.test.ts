// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Guest Vulkan without a browser (vk/PROTOCOL.md, .agents/vk.md): VkHost
// (js/core/vk.ts) on a fake vsock with a fake renderer module and device:
// nothing loads before the first connection, each connection gets its own
// renderer connection, bytes go both ways, a close reaches the renderer; and
// the vsock ports the host listens on do not collide; the SPIR-V translator (js/core/vk-shader.ts) on test/vk/guest/double.comp
// when $KW_BUILD/vk/kwvk-naga.wasm exists (vk/build.sh naga).
//
//   node --test test/vk.test.ts
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
	Conn,
	frame,
	pipelineVariant,
	readTexture,
	specValues,
	VK_MAX_BGL_CACHE,
	VK_MAX_FB_ATTACHMENTS,
	VK_MAX_HELPERS,
	VK_MAX_LAYOUT_BINDINGS,
	VK_MAX_LAYOUT_DESCRIPTORS,
	VK_MAX_PIPELINE_VARIANTS,
	VK_MAX_RP_ATTACHMENTS,
	VK_MAX_RP_DEPENDENCIES,
	VK_MAX_RP_SUBPASSES,
	VK_MAX_SHADER_BYTES,
	VkRenderer,
} from "../js/core/vk-host.ts";
import { VK_MAX_INDIRECT_DRAWS, VK_MAX_UPDATE_BUFFER } from "../js/core/vk-exec.ts";
import { loadVkShader, validateVkShaderInput, VK_MAX_ENTRY_POINT_LENGTH } from "../js/core/vk-shader.ts";
import { prepareVk, startVk, VK_MAX_QUEUED_MESSAGES, VK_PORT, type VkGpuDevice, type VkModules } from "../js/core/vk.ts";
import type { Vsock, VsockConnection } from "../js/core/vsock.ts";
import { P9_PORT } from "../js/core/9p.ts";
import { CMD_PORT } from "../js/core/commands.ts";
import { GL_PORT } from "../js/core/gl.ts";
import { TTY_PORT } from "../js/core/tty.ts";
import { WASI_EXEC_PORT } from "../js/core/wasi-exec.ts";
import { VA_PORT } from "../js/core/va.ts";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const build = process.env.KW_BUILD ? resolve(process.env.KW_BUILD) : join(root, "vendor/build");

/** A guest stream as the host sees it: `push` is what the guest sends, `sent` what the host wrote. */
function fakeConn() {
	let ctl!: ReadableStreamDefaultController<Uint8Array>;
	const sent: Uint8Array[] = [];
	let resetCalled = false;
	const conn = {
		localPort: VK_PORT,
		remotePort: 50000,
		readable: new ReadableStream<Uint8Array>({ start: (c) => void (ctl = c) }),
		writable: new WritableStream<Uint8Array | string>({ write: (b) => void sent.push(typeof b === "string" ? new TextEncoder().encode(b) : b) }),
		close() {},
		reset: () => void (resetCalled = true),
		closed: new Promise<"closed" | "reset">(() => {}),
	};
	return { conn: conn as unknown as VsockConnection, push: (b: Uint8Array) => ctl.enqueue(b), end: () => ctl.close(), sent, wasReset: () => resetCalled };
}

test("VkHost: lazy load, one renderer connection per stream, bytes both ways", async () => {
	let onConn: ((c: VsockConnection) => void) | undefined;
	let port = 0;
	const vsock = { listen: (p: number, h: (c: VsockConnection) => void) => ((port = p), (onConn = h), { close() {} }) } as unknown as Vsock;
	let loads = 0;
	const fed: string[] = [];
	let closes = 0;
	class FakeRenderer {
		opts: { device: unknown; shaders: unknown };
		constructor(opts: { device: unknown; shaders: unknown }) {
			this.opts = opts;
		}
		connect(send: (b: Uint8Array) => void) {
			return {
				feed: (b: Uint8Array) => {
					fed.push(new TextDecoder().decode(b));
					send(new TextEncoder().encode(`re:${new TextDecoder().decode(b)}`));
				},
				close: () => void closes++,
			};
		}
	}
	const modules: VkModules = { VkRenderer: FakeRenderer, loadVkShader: async () => ({ translate() {} }) };
	const device = { lost: new Promise(() => {}), features: [] } as unknown as VkGpuDevice;
	const logs: string[] = [];
	const prep = prepareVk({ device }, true, { shaderWasm: new URL("file:///none.wasm"), load: async () => (loads++, modules) }, (m) => logs.push(m));
	assert.ok(prep, logs.join("\n"));
	const host = startVk(prep, vsock, (m) => logs.push(m))!;
	assert.equal(port, VK_PORT);
	assert.match(await host.ready, new RegExp(`vsock port ${VK_PORT}`));
	assert.equal(host.status.state, "idle");
	assert.equal(loads, 0, "nothing loads before the first connection");

	const a = fakeConn(), b = fakeConn();
	onConn!(a.conn);
	onConn!(b.conn);
	a.push(new TextEncoder().encode("hello-a"));
	b.push(new TextEncoder().encode("hello-b"));
	assert.equal(await host.loaded, "WebGPU (vk.device)");
	for (let i = 0; i < 50 && fed.length < 2; i++) await new Promise((r) => setTimeout(r, 10));
	assert.equal(loads, 1, "one load for both connections");
	assert.deepEqual(fed.sort(), ["hello-a", "hello-b"]);
	assert.equal(new TextDecoder().decode(a.sent[0]), "re:hello-a");
	assert.equal(new TextDecoder().decode(b.sent[0]), "re:hello-b");
	assert.equal(host.stats.connections, 2);
	a.end();
	for (let i = 0; i < 50 && closes < 1; i++) await new Promise((r) => setTimeout(r, 10));
	assert.equal(closes, 1);
	assert.equal(host.stats.connections, 1);
	assert.equal(host.stats.opened, 2);
	assert.equal(host.status.state, "ready");
	host.shutdown();
	assert.ok(b.wasReset(), "shutdown resets the open connections");
});

test("VkHost: a stream the renderer ends is closed after its last frame (the reason) is written", async () => {
	let onConn: ((c: VsockConnection) => void) | undefined;
	const vsock = { listen: (_p: number, h: (c: VsockConnection) => void) => ((onConn = h), { close() {} }) } as unknown as Vsock;
	class FakeRenderer {
		connect(send: (b: Uint8Array) => void, close?: () => void) {
			return {
				// a lost device: the {"lost"} frame, then the close, at once
				feed: () => {
					send(new TextEncoder().encode('{"r":0,"lost":"why"}'));
					close?.();
				},
				close() {},
			};
		}
	}
	const modules: VkModules = { VkRenderer: FakeRenderer, loadVkShader: async () => ({ translate() {} }) };
	const device = { lost: new Promise(() => {}), features: [] } as unknown as VkGpuDevice;
	const prep = prepareVk({ device }, true, { shaderWasm: new URL("file:///none.wasm"), load: async () => modules }, () => {});
	const host = startVk(prep, vsock, () => {})!;
	const a = fakeConn();
	const order: string[] = [];
	// writes complete a tick late, as the vsock's do once the guest gives credit
	(a.conn as unknown as { writable: WritableStream }).writable = new WritableStream({ write: () => new Promise((r) => setTimeout(() => (order.push("written"), r(undefined)), 5)) });
	(a.conn as unknown as { close(): void }).close = () => void order.push("closed");
	onConn!(a.conn);
	a.push(new Uint8Array([1]));
	for (let i = 0; i < 50 && !order.includes("closed"); i++) await new Promise((r) => setTimeout(r, 10));
	assert.deepEqual(order, ["written", "closed"]);
	host.shutdown();
});

test("VkHost: a lost device cuts its programs off, the next one gets a new device and renderer", async () => {
	let onConn: ((c: VsockConnection) => void) | undefined;
	const vsock = { listen: (_p: number, h: (c: VsockConnection) => void) => ((onConn = h), { close() {} }) } as unknown as Vsock;
	const renderers: { onLost: (i: object) => void; closers: (() => void)[] }[] = [];
	class FakeRenderer {
		onLost: (i: object) => void;
		closers: (() => void)[] = [];
		stats = { presents: 0 };
		constructor(opts: { onLost: (i: object) => void }) {
			this.onLost = opts.onLost;
			renderers.push(this);
		}
		connect(_send: (b: Uint8Array) => void, close?: () => void) {
			this.closers.push(close!);
			return { feed: () => void this.stats.presents++, close() {} };
		}
	}
	let devices = 0;
	const adapter = { features: [], limits: { maxBindGroups: 4 }, info: { vendor: "fake" },
		requestDevice: async () => (devices++, { lost: new Promise(() => {}), features: [] }) };
	const nav = globalThis.navigator as unknown as Record<string, unknown>;
	Object.defineProperty(nav, "gpu", { value: { requestAdapter: async () => adapter }, configurable: true });
	try {
		const modules: VkModules = { VkRenderer: FakeRenderer, loadVkShader: async () => ({}) };
		const logs: string[] = [];
		const host = startVk(prepareVk(true, true, { shaderWasm: new URL("file:///x"), load: async () => modules }, (m) => logs.push(m)), vsock, (m) => logs.push(m))!;
		const a = fakeConn();
		let closedA = false;
		(a.conn as unknown as { close(): void }).close = () => void (closedA = true);
		onConn!(a.conn);
		a.push(new Uint8Array([1]));
		await host.loaded;
		for (let i = 0; i < 50 && !renderers[0]?.closers.length; i++) await new Promise((r) => setTimeout(r, 10));
		assert.equal(host.stats.renderer?.presents, 1, "the renderer's counters are in vm.vk.stats");
		// the renderer fails and closes its streams, then reports the loss
		renderers[0]!.closers[0]!();
		assert.ok(closedA, "a stream the renderer ended is closed towards the guest");
		renderers[0]!.onLost({ reason: "destroyed", message: "test" });
		assert.equal(host.status.state, "lost");
		assert.equal(host.stats.losses, 1);
		assert.equal(host.stats.renderer, null);
		assert.ok(logs.some((l) => /device was lost/.test(l)));
		const b = fakeConn();
		onConn!(b.conn);
		for (let i = 0; i < 50 && renderers.length < 2; i++) await new Promise((r) => setTimeout(r, 10));
		assert.equal(renderers.length, 2, "a new renderer for the next program");
		assert.equal(devices, 2, "on a new device");
		assert.equal(host.status.state, "ready");
		host.shutdown();
	} finally {
		delete nav.gpu;
	}
});

test("prepareVk: ignored with a log line without WebGPU or a renderer", () => {
	const logs: string[] = [];
	assert.equal(prepareVk(true, true, { shaderWasm: new URL("file:///x"), load: async () => ({}) as VkModules }, (m) => logs.push(m)), undefined);
	assert.match(logs.pop()!, /no WebGPU/);
	assert.equal(prepareVk({ device: {} as VkGpuDevice }, true, undefined, (m) => logs.push(m)), undefined);
	assert.match(logs.pop()!, /bundles no Vulkan renderer/);
	assert.equal(prepareVk(true, false, undefined, (m) => logs.push(m)), undefined);
	assert.match(logs.pop()!, /needs the vsock device/);
});

test("the host's vsock ports are distinct", () => {
	// the page's Wayland relay (web/src/wayland.ts) is read from its source: it imports browser-only modules
	const wayland = Number(/export const WAYLAND_PORT = (\d+)/.exec(readFileSync(join(root, "web/src/wayland.ts"), "utf8"))?.[1]);
	const ports: Record<string, number> = { P9_PORT, GL_PORT, CMD_PORT, WASI_EXEC_PORT, TTY_PORT, VK_PORT, VA_PORT, WAYLAND_PORT: wayland };
	assert.ok(wayland > 0, "WAYLAND_PORT in web/src/wayland.ts");
	const seen = new Map<number, string>();
	for (const [name, port] of Object.entries(ports)) {
		assert.ok(!seen.has(port), `${name} and ${seen.get(port)} are both vsock port ${port}`);
		seen.set(port, name);
	}
});

const wasm = join(build, "vk/kwvk-naga.wasm");
test("the translator: a compute shader to WGSL", { skip: !existsSync(wasm) && `no ${wasm} (vk/build.sh naga)` }, async () => {
	const words = [...readFileSync(join(root, "test/vk/guest/double_comp.h"), "utf8").matchAll(/0x[0-9a-f]{8}/gi)].map((m) => Number(m[0]));
	assert.equal(words[0], 0x07230203, "SPIR-V magic");
	const t = await loadVkShader(pathToFileURL(wasm));
	const r = t.translate(new Uint8Array(new Uint32Array(words).buffer), { stage: "compute", entryPoint: "main" });
	assert.match(r.wgsl, /@compute/);
	assert.match(r.wgsl, /@workgroup_size\(64/);
	const bnd = r.bindings.find((x) => x.set === 0 && x.binding === 0);
	assert.ok(bnd, JSON.stringify(r.bindings));
	assert.equal(bnd.kind, "storage");
	assert.throws(() => t.translate(new Uint8Array(16), { stage: "compute", entryPoint: "main" }));
});

test("readTexture: the staging buffer is destroyed when mapAsync fails, and rows are packed on a retry", async () => {
	const events: string[] = [];
	const error = new Error("map rejected");
	// 1x2 texels of 4 bytes: each row padded to 256 bytes in the staging buffer.
	const mapped = new Uint8Array(512);
	mapped.set([1, 2, 3, 4]);
	mapped.set([5, 6, 7, 8], 256);
	const texture = {};
	let fail = true;
	const dev = {
		createBuffer({ size }: { size: number }) {
			assert.equal(size, mapped.length);
			return {
				async mapAsync() {
					events.push("map");
					if (fail) throw error;
				},
				getMappedRange: () => mapped.buffer,
				unmap: () => events.push("unmap"),
				destroy: () => events.push("destroy"),
			};
		},
		createCommandEncoder: () => ({
			copyTextureToBuffer(src: { texture: object }, dst: { bytesPerRow: number }, extent: number[]) {
				assert.equal(src.texture, texture);
				assert.equal(dst.bytesPerRow, 256);
				assert.deepEqual(extent, [1, 2, 1]);
			},
			finish: () => ({}),
		}),
		queue: { submit: () => events.push("submit") },
	};
	const c = { dev } as unknown as Conn;
	const img = { tex: texture, info: { bpb: 4 } };
	await assert.rejects(readTexture(c, img, 0, 0, 1, 2), error);
	assert.deepEqual(events.splice(0), ["submit", "map", "destroy"]);
	fail = false;
	assert.deepEqual(await readTexture(c, img, 0, 0, 1, 2), Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8));
	assert.deepEqual(events, ["submit", "map", "unmap", "destroy"]);
});

/** Minimal mock GPUDevice for exercising VkRenderer / vk-host.ts / vk-exec.ts security bounds. */
function fakeGpuDevice() {
	const counters = { renderPipelines: 0, computePipelines: 0, shaders: 0, bgls: 0, draws: 0, indirectDraws: 0, renderPasses: 0, copies: 0 };
	const makePass = () => ({
		setPipeline() {},
		setBindGroup() {},
		setVertexBuffer() {},
		setIndexBuffer() {},
		setViewport() {},
		setScissorRect() {},
		setBlendConstant() {},
		setStencilReference() {},
		draw: () => void counters.draws++,
		drawIndexed: () => void counters.draws++,
		drawIndirect: () => void counters.indirectDraws++,
		drawIndexedIndirect: () => void counters.indirectDraws++,
		dispatchWorkgroups() {},
		dispatchWorkgroupsIndirect() {},
		end() {},
	});
	const dev = {
		features: new Set<string>(),
		limits: {
			maxBufferSize: 256 << 20,
			maxTextureDimension1D: 8192,
			maxTextureDimension2D: 8192,
			maxTextureDimension3D: 2048,
			maxTextureArrayLayers: 2048,
			minUniformBufferOffsetAlignment: 256,
			minStorageBufferOffsetAlignment: 256,
			maxStorageBufferBindingSize: 128 << 20,
			maxStorageBuffersPerShaderStage: 8,
			maxUniformBuffersPerShaderStage: 12,
			maxComputeWorkgroupSizeX: 256,
			maxComputeWorkgroupSizeY: 256,
			maxComputeWorkgroupSizeZ: 64,
			maxComputeInvocationsPerWorkgroup: 256,
		},
		lost: new Promise(() => {}),
		pushErrorScope() {},
		popErrorScope: async () => null,
		createBindGroupLayout: () => (counters.bgls++, {}),
		createBindGroup: () => ({}),
		createPipelineLayout: () => ({}),
		createSampler: () => ({}),
		createShaderModule: () => (counters.shaders++, { getCompilationInfo: async () => ({ messages: [] }) }),
		createRenderPipeline: () => (counters.renderPipelines++, {}),
		createComputePipeline: () => (counters.computePipelines++, {}),
		createBuffer: ({ size }: { size: number }) => {
			const buf = new ArrayBuffer(Math.min(size, 4 << 20));
			return { size, getMappedRange: () => buf, unmap() {}, destroy() {}, mapAsync: async () => {} };
		},
		createTexture: () => ({ createView: () => ({}), destroy() {} }),
		createCommandEncoder: () => ({
			beginRenderPass: () => (counters.renderPasses++, makePass()),
			beginComputePass: () => makePass(),
			copyBufferToBuffer: () => void counters.copies++,
			copyBufferToTexture: () => void counters.copies++,
			copyTextureToBuffer: () => void counters.copies++,
			copyTextureToTexture: () => void counters.copies++,
			clearBuffer() {},
			finish: () => ({}),
		}),
		queue: {
			writeBuffer() {},
			submit() {},
			onSubmittedWorkDone: async () => {},
		},
	};
	const shaders = {
		translate: (_spv: Uint8Array, opts: { entryPoint: string }) => ({
			wgsl: "@vertex fn main() -> @builtin(position) vec4f { return vec4f(0.0); }",
			entryPoint: opts.entryPoint,
			bindings: [],
		}),
	};
	return { dev, shaders, counters };
}

/** Drive a VkRenderer connection with framed JSON requests and collect replies. */
function makeVkClient() {
	const { dev, shaders, counters } = fakeGpuDevice();
	const renderer = new VkRenderer({ device: dev, shaders, external: false, log() {} });
	const replies: any[] = [];
	let closed = false;
	const conn = renderer.connect(
		(bytes) => {
			const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
			const jlen = dv.getUint32(4, true);
			replies.push(JSON.parse(new TextDecoder().decode(bytes.subarray(8, 8 + jlen))));
		},
		() => void (closed = true),
	) as Conn;
	let nextR = 1;
	const req = async (msg: Record<string, unknown>, bin?: Uint8Array) => {
		const r = nextR++;
		conn.feed(frame({ ...msg, r }, bin));
		await conn.chain;
		await new Promise((res) => setTimeout(res, 0));
		return replies.find((x) => x.r === r) ?? replies.find((x) => x.lost);
	};
	return { renderer, conn, req, replies, counters, isClosed: () => closed };
}

test("security #20373: descriptor binding validation rejects non-integers/duplicates and never hangs settle", async () => {
	const { req } = makeVkClient();
	// Mixing string/float binding keys with count 0 previously caused an infinite loop in settle()
	const badStr = await req({ op: "vkCreateDescriptorSetLayout", id: 1, bindings: [{ binding: "9", descriptorType: 6, descriptorCount: 0 }] });
	assert.match(badStr.err, /binding/);
	const badFloat = await req({ op: "vkCreateDescriptorSetLayout", id: 2, bindings: [{ binding: 9.5, descriptorType: 6, descriptorCount: 1 }] });
	assert.match(badFloat.err, /binding/);
	const badDup = await req({
		op: "vkCreateDescriptorSetLayout",
		id: 3,
		bindings: [
			{ binding: 0, descriptorType: 6, descriptorCount: 1 },
			{ binding: 0, descriptorType: 6, descriptorCount: 1 },
		],
	});
	assert.match(badDup.err, /duplicate/);
	const badNonArr = await req({ op: "vkCreateDescriptorSetLayout", id: 4, bindings: { length: 100 } });
	assert.match(badNonArr.err, /must be an array/);

	// Valid layout with count-0 binding followed by count-1 binding settles cleanly
	assert.equal((await req({
		op: "vkCreateDescriptorSetLayout",
		id: 10,
		bindings: [
			{ binding: 0, descriptorType: 6, descriptorCount: 0 },
			{ binding: 1, descriptorType: 6, descriptorCount: 1 },
		],
	})).err, undefined);
	assert.equal((await req({ op: "vkAllocateDescriptorSets", sets: [{ id: 11, layout: 10 }] })).err, undefined);
	// Array-like descriptorWrites or imageInfo rejected
	const badWrite = await req({
		op: "vkUpdateDescriptorSets",
		descriptorWrites: [{ dstSet: 11, dstBinding: 0, descriptorType: 6, descriptorCount: 5, bufferInfo: { length: 1e9 } }],
	});
	assert.match(badWrite.err, /must be an array/);
	// Overflow past last binding errors cleanly without hanging
	const pastEnd = await req({
		op: "vkUpdateDescriptorSets",
		descriptorWrites: [{ dstSet: 11, dstBinding: 0, descriptorType: 6, descriptorCount: 2, bufferInfo: [{ buffer: 1 }, { buffer: 1 }] }],
	});
	assert.match(pastEnd.err, /past the last binding/);
});

test("security #20408: array-like {length: 4e9} rejected in specValues and vkCmdUpdateBuffer (and 64 KiB cap enforced)", async () => {
	// Direct specValues check
	assert.throws(() => specValues({ mapEntries: [{ constantID: 0, offset: 0, size: 4 }], data: { length: 4_000_000_000 } }, new Map()), /must be an array/);
	assert.throws(() => specValues({ mapEntries: { length: 100 }, data: [0, 0, 0, 0] }, new Map()), /must be an array/);
	// Valid specValues works
	assert.deepEqual(specValues({ mapEntries: [{ constantID: 1, offset: 0, size: 4 }], data: [42, 0, 0, 0] }, new Map([[1, "u"]])), { 1: 42 });

	// vkCmdUpdateBuffer with array-like {length: 4e9}
	const c1 = makeVkClient();
	assert.equal((await c1.req({ op: "vkCreateBuffer", id: 1, size: 128, usage: 0x20 })).err, undefined);
	const r1 = await c1.req({ op: "vkQueueSubmit", cmds: [{ c: "vkCmdUpdateBuffer", dstBuffer: 1, dstOffset: 0, data: { length: 4_000_000_000 } }] });
	assert.match(r1.err || r1.lost, /must be an array/);

	// vkCmdUpdateBuffer > 65536 bytes
	const c2 = makeVkClient();
	assert.equal((await c2.req({ op: "vkCreateBuffer", id: 1, size: 131072, usage: 0x20 })).err, undefined);
	const r2 = await c2.req({ op: "vkQueueSubmit", cmds: [{ c: "vkCmdUpdateBuffer", dstBuffer: 1, dstOffset: 0, data: new Array(VK_MAX_UPDATE_BUFFER + 4).fill(0) }] });
	assert.match(r2.err || r2.lost, /exceeds 65536/);
});

test("security #20407: vkCreateImage validates extent/mipLevels/arrayLayers and clearImage caps passes", async () => {
	const { req } = makeVkClient();
	assert.match((await req({ op: "vkCreateImage", id: 1, format: 37, extent: { width: 4, height: 4, depth: 1 }, mipLevels: 1e9 })).err, /mipLevels/);
	assert.match((await req({ op: "vkCreateImage", id: 2, format: 37, extent: { width: 4, height: 4, depth: 1 }, arrayLayers: 1e9 })).err, /arrayLayers/);
	assert.match((await req({ op: "vkCreateImage", id: 3, format: 37, extent: { width: 4, height: 4, depth: 1 }, mipLevels: 5 })).err, /exceeds max/);
	assert.match((await req({ op: "vkCreateImage", id: 4, format: 37, extent: { width: 99999, height: 4, depth: 1 } })).err, /extent\.width/);

	// Valid layered image (512 layers), clearing all layers exceeds per-command clearImage cap (256)
	assert.equal((await req({ op: "vkCreateImage", id: 5, format: 37, extent: { width: 4, height: 4, depth: 1 }, mipLevels: 1, arrayLayers: 512 })).err, undefined);
	const clr = await req({ op: "vkQueueSubmit", cmds: [{ c: "vkCmdClearColorImage", image: 5, ranges: [{ baseMipLevel: 0, levelCount: 1, baseArrayLayer: 0, layerCount: 512 }] }] });
	assert.match(clr.err || clr.lost, /clearImage pass count/);
});

test("security #20376 & #20411: indirect draw, clearAttachments budgets, and clearPipeline aspectMask/cache cap", async () => {
	// Helper to set up a render pass + framebuffer + pipeline
	const setupPass = async () => {
		const cl = makeVkClient();
		assert.equal((await cl.req({ op: "vkCreateImage", id: 1, format: 37, extent: { width: 16, height: 16, depth: 1 } })).err, undefined);
		assert.equal((await cl.req({ op: "vkCreateImageView", id: 2, image: 1, format: 37 })).err, undefined);
		assert.equal((await cl.req({ op: "vkCreateRenderPass", id: 3, attachments: [{ format: 37, loadOp: 0, storeOp: 0 }], subpasses: [{ colorAttachments: [{ attachment: 0 }] }] })).err, undefined);
		assert.equal((await cl.req({ op: "vkCreateFramebuffer", id: 4, renderPass: 3, attachments: [2], width: 16, height: 16, layers: 1 })).err, undefined);
		assert.equal((await cl.req({ op: "vkCreateBuffer", id: 5, size: 1 << 20, usage: 0x100 })).err, undefined);
		assert.equal((await cl.req({ op: "vkCreateShaderModule", id: 6 }, new Uint8Array(20))).err, undefined);
		assert.equal((await cl.req({ op: "vkCreatePipelineLayout", id: 7, setLayouts: [] })).err, undefined);
		assert.equal((await cl.req({ op: "vkCreateGraphicsPipelines", id: 8, layout: 7, renderPass: 3, subpass: 0, stages: [{ stage: 1, module: 6, name: "main" }] })).err, undefined);
		return cl;
	};

	// Uncapped vkCmdDrawIndirect rejected
	const c1 = await setupPass();
	const r1 = await c1.req({
		op: "vkQueueSubmit",
		cmds: [
			{ c: "vkCmdBeginRenderPass", renderPass: 3, framebuffer: 4 },
			{ c: "vkCmdBindPipeline", pipeline: 8 },
			{ c: "vkCmdDrawIndirect", buffer: 5, offset: 0, drawCount: VK_MAX_INDIRECT_DRAWS + 1, stride: 16 },
			{ c: "vkCmdEndRenderPass" },
		],
	});
	assert.match(r1.err || r1.lost, /drawCount/);

	// clearAttachments attachments * rects cap
	const c2 = await setupPass();
	const rects = Array.from({ length: 500 }, () => ({ rect: { offset: { x: 0, y: 0 }, extent: { width: 4, height: 4 } } }));
	const atts = Array.from({ length: 10 }, () => ({ aspectMask: 1, colorAttachment: 0, clearValue: [0, 0, 0, 1] }));
	const r2 = await c2.req({
		op: "vkQueueSubmit",
		cmds: [
			{ c: "vkCmdBeginRenderPass", renderPass: 3, framebuffer: 4 },
			{ c: "vkCmdClearAttachments", attachments: atts, rects },
			{ c: "vkCmdEndRenderPass" },
		],
	});
	assert.match(r2.err || r2.lost, /quads/);

	// #20411: varying high garbage bits in aspectMask reuse a single cached clear pipeline
	const c3 = await setupPass();
	const before = c3.counters.renderPipelines;
	const cmds: any[] = [{ c: "vkCmdBeginRenderPass", renderPass: 3, framebuffer: 4 }];
	for (let i = 1; i <= 50; i++) {
		cmds.push({
			c: "vkCmdClearAttachments",
			attachments: [{ aspectMask: (i << 8) | 1, colorAttachment: 0, clearValue: [0, 0, 0, 1] }],
			rects: [{ rect: { offset: { x: 0, y: 0 }, extent: { width: 4, height: 4 } } }],
		});
	}
	cmds.push({ c: "vkCmdEndRenderPass" });
	assert.equal((await c3.req({ op: "vkQueueSubmit", cmds })).err, undefined);
	assert.equal(c3.counters.renderPipelines - before, 1, "high aspectMask bits must not multiply clearPipeline entries");
	// Invalid colorAttachment rejected
	const rBadAtt = await c3.req({
		op: "vkQueueSubmit",
		cmds: [
			{ c: "vkCmdBeginRenderPass", renderPass: 3, framebuffer: 4 },
			{ c: "vkCmdClearAttachments", attachments: [{ aspectMask: 1, colorAttachment: 99, clearValue: [0, 0, 0, 1] }], rects: [{ rect: { offset: { x: 0, y: 0 }, extent: { width: 4, height: 4 } } }] },
			{ c: "vkCmdEndRenderPass" },
		],
	});
	assert.match(rBadAtt.err || rBadAtt.lost, /colorAttachment/);
	// Helper cache bounded via setHelper
	for (let i = 0; i < VK_MAX_HELPERS + 50; i++) c3.renderer.setHelper(`k:${i}`, {});
	assert.ok(c3.renderer.helpers.size <= VK_MAX_HELPERS);
});

test("security #20430 & #20431: descriptor layout, framebuffer, and renderPass limits enforced", async () => {
	const { req } = makeVkClient();
	// > VK_MAX_LAYOUT_BINDINGS
	const manyBindings = Array.from({ length: VK_MAX_LAYOUT_BINDINGS + 1 }, (_, i) => ({ binding: i, descriptorType: 6, descriptorCount: 1 }));
	assert.match((await req({ op: "vkCreateDescriptorSetLayout", id: 1, bindings: manyBindings })).err, /exceeds limit/);
	// > VK_MAX_LAYOUT_DESCRIPTORS total
	const manyDescs = [
		{ binding: 0, descriptorType: 6, descriptorCount: VK_MAX_LAYOUT_DESCRIPTORS },
		{ binding: 1, descriptorType: 6, descriptorCount: 1 },
	];
	assert.match((await req({ op: "vkCreateDescriptorSetLayout", id: 2, bindings: manyDescs })).err, /total descriptors/);
	// > VK_MAX_FB_ATTACHMENTS
	assert.match((await req({ op: "vkCreateFramebuffer", id: 3, attachments: new Array(VK_MAX_FB_ATTACHMENTS + 1).fill(1), width: 16, height: 16 })).err, /exceeds limit/);
	// RenderPass caps (#20431)
	assert.match((await req({ op: "vkCreateRenderPass", id: 4, attachments: new Array(VK_MAX_RP_ATTACHMENTS + 1).fill({ format: 37 }) })).err, /exceeds limit/);
	assert.match((await req({ op: "vkCreateRenderPass", id: 5, attachments: [{ format: 37 }], subpasses: new Array(VK_MAX_RP_SUBPASSES + 1).fill({}) })).err, /exceeds limit/);
	assert.match((await req({ op: "vkCreateRenderPass", id: 6, attachments: [{ format: 37 }], dependencies: new Array(VK_MAX_RP_DEPENDENCIES + 1).fill({}) })).err, /exceeds limit/);
	assert.match((await req({ op: "vkCreateRenderPass", id: 7, attachments: { length: 100 } })).err, /must be an array/);
});

test("security #20436: pipeline variants cache and bglCache are bounded", async () => {
	const { renderer, conn, req } = makeVkClient();
	// bglCache cap
	for (let i = 0; i < VK_MAX_BGL_CACHE + 50; i++) {
		conn.bgl([{ binding: i, visibility: 4, buffer: { type: "storage" } }]);
	}
	assert.equal(renderer.bglCache.size, VK_MAX_BGL_CACHE);

	// pipeline variants cap
	assert.equal((await req({ op: "vkCreateShaderModule", id: 1 }, new Uint8Array(20))).err, undefined);
	assert.equal((await req({ op: "vkCreatePipelineLayout", id: 2, setLayouts: [] })).err, undefined);
	assert.equal((await req({ op: "vkCreateGraphicsPipelines", id: 3, layout: 2, stages: [{ stage: 1, module: 1, name: "main" }], dynamicState: { dynamicStates: [6] } })).err, undefined);
	const pipe = conn.get(3, "pipeline");
	const sp = { colorFormats: ["rgba8unorm"], depthFormat: "depth24plus-stencil8", samples: 1, key: "rgba8unorm|depth24plus-stencil8|1" };
	for (let i = 0; i < VK_MAX_PIPELINE_VARIANTS + 40; i++) {
		pipelineVariant(conn, pipe, sp, { readMask: i }, undefined);
	}
	assert.equal(pipe.variants.size, VK_MAX_PIPELINE_VARIANTS);
});

test("security #20543: vk-shader entry point control-char injection and oversized shader rejected", async () => {
	const spv = new Uint8Array(20);
	assert.throws(() => validateVkShaderInput(spv, { stage: "compute", entryPoint: "main\nflipY=1" }), /control characters/);
	assert.throws(() => validateVkShaderInput(spv, { stage: "compute", entryPoint: "main\r\nfeatures=shader-f16" }), /control characters/);
	assert.throws(() => validateVkShaderInput(spv, { stage: "compute", entryPoint: "a".repeat(VK_MAX_ENTRY_POINT_LENGTH + 1) }), /invalid shader entry point/);
	assert.throws(() => validateVkShaderInput(new Uint8Array(VK_MAX_SHADER_BYTES + 4), { stage: "compute", entryPoint: "main" }), /too large/);
	// Valid input passes
	validateVkShaderInput(spv, { stage: "compute", entryPoint: "main" });

	// vkCreateShaderModule rejects > VK_MAX_SHADER_BYTES
	const { req } = makeVkClient();
	const big = await req({ op: "vkCreateShaderModule", id: 1 }, new Uint8Array(VK_MAX_SHADER_BYTES + 4));
	assert.match(big.err, /too large/);
});

test("security #20154/#20176: VkHost caps queued outbound replies when guest stops reading", async () => {
	let onConn: ((c: VsockConnection) => void) | undefined;
	const vsock = { listen: (_p: number, h: (c: VsockConnection) => void) => ((onConn = h), { close() {} }) } as unknown as Vsock;
	let sendFn!: (b: Uint8Array) => void;
	class FakeRenderer {
		connect(send: (b: Uint8Array) => void) {
			sendFn = send;
			return { feed() {}, close() {} };
		}
	}
	const modules: VkModules = { VkRenderer: FakeRenderer, loadVkShader: async () => ({ translate() {} }) };
	const device = { lost: new Promise(() => {}), features: [] } as unknown as VkGpuDevice;
	const prep = prepareVk({ device }, true, { shaderWasm: new URL("file:///none.wasm"), load: async () => modules }, () => {});
	const host = startVk(prep, vsock, () => {})!;
	const a = fakeConn();
	// Writable stream that never resolves writes (stalled guest)
	(a.conn as unknown as { writable: WritableStream }).writable = new WritableStream({ write: () => new Promise(() => {}) });
	onConn!(a.conn);
	await host.loaded;
	for (let i = 0; i < 50 && !sendFn; i++) await new Promise((r) => setTimeout(r, 5));
	for (let i = 0; i <= VK_MAX_QUEUED_MESSAGES; i++) sendFn(new Uint8Array(16));
	assert.ok(a.wasReset(), "stalled outbound reply queue must reset the connection");
	host.shutdown();
});
