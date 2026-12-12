#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Repackage an already-linked wasm64 unikernel binary (e.g. produced by
// wasm64-unkernel-cc / Nixpkgs crossSystem) with custom rootfs, cmdline,
// env, memory/net metadata, and standalone Node 26+ (.mjs) / browser (.html) runners.

import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { buildCpioFromDir } from "./build.ts";
import { buildNativeUnikernel } from "./native.ts";
import { generateHtmlStandalone, generateNodeStandalone } from "./standalone.ts";

function uleb(n: number): Uint8Array {
	const out: number[] = [];
	do {
		let b = n & 0x7f;
		n = Math.floor(n / 128);
		if (n) b |= 0x80;
		out.push(b);
	} while (n);
	return Uint8Array.from(out);
}

function customSection(name: string, payload: Uint8Array): Uint8Array[] {
	const nm = new TextEncoder().encode(name);
	const body = [uleb(nm.length), nm, payload];
	const size = body.reduce((s, b) => s + b.length, 0);
	return [Uint8Array.of(0), uleb(size), ...body];
}

function stripUnkernelSections(wasm: Uint8Array): Uint8Array[] {
	if (wasm.length < 8 || wasm[0] !== 0 || wasm[1] !== 0x61 || wasm[2] !== 0x73 || wasm[3] !== 0x6d)
		throw new Error("not a WebAssembly module");
	const parts: Uint8Array[] = [wasm.subarray(0, 8)];
	let p = 8;
	const leb = () => {
		let v = 0, s = 1, c;
		do { c = wasm[p++]!; v += (c & 0x7f) * s; s *= 128; } while (c & 0x80);
		return v;
	};
	while (p < wasm.length) {
		const start = p, id = wasm[p++]!, size = leb(), body = p;
		let name: string | undefined;
		if (id === 0) {
			const n = leb();
			name = new TextDecoder().decode(wasm.subarray(p, p + n));
		}
		p = body + size;
		if (!(id === 0 && name?.startsWith("unkernel."))) parts.push(wasm.subarray(start, p));
	}
	return parts;
}

export interface WrapOptions {
	input: string;
	output: string;
	name?: string;
	rootfs?: string;
	cmdline?: string;
	env?: Record<string, string>;
	args?: string[];
	memoryMiB?: number;
	net?: boolean;
	wrapper?: "none" | "node" | "html" | "both";
	singleFile?: boolean;
}

export function wrapUnikernelBinary(opts: WrapOptions): { wasmPath: string; nodeWrapperPath?: string; htmlWrapperPath?: string } {
	const inBytes = new Uint8Array(readFileSync(opts.input));
	const parts = stripUnkernelSections(inBytes);
	const outPath = path.resolve(opts.output);
	const name = opts.name ?? path.basename(outPath, path.extname(outPath));
	const memoryMiB = opts.memoryMiB ?? 64;
	const net = opts.net ?? false;

	let cmdline = opts.cmdline ?? "console=hvc0 quiet";
	if (opts.env) {
		for (const [k, v] of Object.entries(opts.env)) {
			const pair = `${k}=${v}`;
			cmdline += ` kw.env.${/[\s"'\\]/.test(pair) ? JSON.stringify(pair) : pair}`;
		}
	}
	if (opts.args?.length) {
		const quoted = opts.args.map((a) => (/[\s"'\\]/.test(a) ? JSON.stringify(a) : a)).join(" ");
		cmdline += cmdline.includes(" -- ") ? ` ${quoted}` : ` -- ${quoted}`;
	}

	if (opts.rootfs) {
		const rootfsDir = path.resolve(opts.rootfs);
		if (!existsSync(rootfsDir)) throw new Error(`rootfs directory not found: ${rootfsDir}`);
		const gz = gzipSync(buildCpioFromDir(rootfsDir), { level: 9 });
		parts.push(...customSection("unkernel.initrd", gz));
	}

	parts.push(...customSection("unkernel.cmdline", new TextEncoder().encode(cmdline)));
	parts.push(...customSection("unkernel.unikernel", new TextEncoder().encode(JSON.stringify({
		version: 1, name, memoryMiB, net, cmdline,
	}))));

	const finalBytes = Buffer.concat(parts);
	mkdirSync(path.dirname(outPath), { recursive: true });
	writeFileSync(outPath + ".tmp", finalBytes);
	renameSync(outPath + ".tmp", outPath);

	const res: { wasmPath: string; nodeWrapperPath?: string; htmlWrapperPath?: string } = { wasmPath: outPath };
	const stem = outPath.endsWith(".wasm") ? outPath.slice(0, -5) : outPath;
	const inlineWasm = opts.singleFile ? finalBytes : undefined;
	const wrapper = opts.wrapper ?? "node";

	if (wrapper === "node" || wrapper === "both") {
		const mjsPath = `${stem}.mjs`;
		writeFileSync(mjsPath, generateNodeStandalone({
			wasmFile: path.basename(outPath),
			inlineWasm,
			name,
			memoryMiB,
		}));
		chmodSync(mjsPath, 0o755);
		res.nodeWrapperPath = mjsPath;
	}
	if (wrapper === "html" || wrapper === "both") {
		const htmlPath = `${stem}.html`;
		writeFileSync(htmlPath, generateHtmlStandalone({
			wasmFile: path.basename(outPath),
			inlineWasm,
			name,
			memoryMiB,
		}));
		res.htmlWrapperPath = htmlPath;
	}
	return res;
}

if (import.meta.url === `file://${process.argv[1]}`) {
	const argv = process.argv.slice(2);
	let input = "";
	let output = "";
	let name: string | undefined;
	let rootfs: string | undefined;
	let cmdline: string | undefined;
	let memoryMiB: number | undefined;
	let net = false;
	let wrapper: WrapOptions["wrapper"] = "node";
	let singleFile = false;
	let nativeTarget: boolean | string = false;
	let marchNative = false;
	const env: Record<string, string> = {};
	const args: string[] = [];

	for (let i = 0; i < argv.length; i++) {
		const a = argv[i]!;
		const next = () => argv[++i]!;
		if (a === "-o" || a === "--output") output = next();
		else if (a === "--name") name = next();
		else if (a === "--rootfs") rootfs = next();
		else if (a === "--cmdline") cmdline = next();
		else if (a === "--mem") memoryMiB = Number(next());
		else if (a === "--net") net = true;
		else if (a === "--wrapper") wrapper = next() as WrapOptions["wrapper"];
		else if (a === "--single-file") singleFile = true;
		else if (a === "--native") {
			if (i + 1 < argv.length && !argv[i + 1]!.startsWith("-")) nativeTarget = argv[++i]!;
			else nativeTarget = true;
		} else if (a === "--march-native") marchNative = true;
		else if (a === "--arg") args.push(next());
		else if (a === "--env") {
			const kv = next();
			const eq = kv.indexOf("=");
			if (eq <= 0) throw new Error(`invalid --env ${kv}`);
			env[kv.slice(0, eq)] = kv.slice(eq + 1);
		} else if (!a.startsWith("-")) {
			input = a;
		} else {
			throw new Error(`unknown option: ${a}`);
		}
	}
	if (!input || !output) {
		console.error("usage: wrap.ts <in.wasm> -o <out.wasm> [--rootfs DIR] [--cmdline STR] [--mem MiB] [--net] [--wrapper node|html|both|none] [--single-file] [--native [OUT]] [--march-native]");
		process.exit(2);
	}
	const wrapped = wrapUnikernelBinary({
		input, output, name, rootfs, cmdline,
		env: Object.keys(env).length ? env : undefined,
		args: args.length ? args : undefined,
		memoryMiB, net, wrapper, singleFile,
	});
	if (nativeTarget) {
		const nativeOut = typeof nativeTarget === "string"
			? nativeTarget
			: (wrapped.wasmPath.endsWith(".wasm") ? wrapped.wasmPath.slice(0, -5) : `${wrapped.wasmPath}.native`);
		await buildNativeUnikernel({ input: wrapped.wasmPath, output: nativeOut, marchNative });
	}
}
