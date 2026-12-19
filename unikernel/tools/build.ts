#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Build native wasm64 Linux unikernels (no kwemu) linked directly into arch/wasm.
//
// Usage:
//   unkernel build <input...> -o <out.wasm> [options]
//   unkernel build unikernel.json
//
// Inputs: .c, .cc/.cpp, .zig, prebuilt wasm64 .o/.a, or a unikernel.json manifest.
// Outputs: a single wasm64 .wasm unikernel, plus optional standalone Node (.mjs)
// and/or browser (.html) runner wrappers (--standalone / --wrapper node|html|both).

import { chmodSync, existsSync, lstatSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, readlinkSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { generateUserCtorsAsm, localizeWasmObject } from "./localize-wasm-obj.mjs";
import { buildNativeUnikernel } from "./native.ts";
import { generateHtmlStandalone, generateNodeStandalone } from "./standalone.ts";

export interface UnikernelMeta {
	version: 1;
	name: string;
	memoryMiB: number;
	net: boolean;
	cmdline: string;
}

export interface UnikernelManifest {
	name?: string;
	sources: string[];
	output?: string;
	rootfs?: string;
	cmdline?: string;
	env?: Record<string, string>;
	args?: string[];
	memoryMiB?: number;
	net?: boolean;
	nostdlib?: boolean;
	cflags?: string[];
	includeDirs?: string[];
	wrapper?: "none" | "node" | "html" | "both";
	singleFile?: boolean;
	/** Custom path to vendor/build/unikernel kit (default: auto-detected). */
	kitDir?: string;
}

export interface BuildResult {
	wasmPath: string;
	wasmBytes: number;
	nodeWrapperPath?: string;
	htmlWrapperPath?: string;
	initrdBytes: number;
	localizedSymbols: number;
	elapsedMs: number;
}

interface KernelLinkKit {
	version: number;
	lds: string;
	inputs: string[];
	flags: string[];
}

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../..");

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

/** Reproducible SVR4 newc cpio archive from a host directory (no external tools). */
export function buildCpioFromDir(dir: string): Uint8Array {
	const chunks: Uint8Array[] = [];
	const enc = new TextEncoder();
	let ino = 1;
	const pad4 = (n: number) => (4 - (n % 4)) % 4;
	const hex8 = (v: number) => (v >>> 0).toString(16).padStart(8, "0");
	const pushEntry = (relPath: string, mode: number, nlink: number, data: Uint8Array) => {
		const nameBytes = enc.encode(relPath + "\0");
		const hdr = "070701"
			+ hex8(ino++)
			+ hex8(mode)
			+ hex8(0) + hex8(0) // uid, gid = root
			+ hex8(nlink)
			+ hex8(0) // mtime = 0 (reproducible)
			+ hex8(data.length)
			+ hex8(0) + hex8(0) + hex8(0) + hex8(0) // dev/rdev
			+ hex8(nameBytes.length)
			+ hex8(0);
		chunks.push(enc.encode(hdr), nameBytes);
		const hp = pad4(110 + nameBytes.length);
		if (hp) chunks.push(new Uint8Array(hp));
		if (data.length) {
			chunks.push(data);
			const dp = pad4(data.length);
			if (dp) chunks.push(new Uint8Array(dp));
		}
	};

	const walk = (absDir: string, relPrefix: string) => {
		const names = readdirSync(absDir).sort();
		for (const name of names) {
			const full = path.join(absDir, name);
			const rel = relPrefix ? `${relPrefix}/${name}` : name;
			const st = lstatSync(full);
			if (st.isDirectory()) {
				pushEntry(rel, 0o040000 | (st.mode & 0o777), 2, new Uint8Array(0));
				walk(full, rel);
			} else if (st.isSymbolicLink()) {
				const target = enc.encode(readlinkSync(full));
				pushEntry(rel, 0o120777, 1, target);
			} else if (st.isFile()) {
				pushEntry(rel, 0o100000 | (st.mode & 0o777), 1, new Uint8Array(readFileSync(full)));
			}
		}
	};
	walk(dir, "");
	pushEntry("TRAILER!!!", 0, 1, new Uint8Array(0));
	return Buffer.concat(chunks);
}

function findTool(envVar: string, candidates: string[]): string {
	const fromEnv = process.env[envVar];
	if (fromEnv && existsSync(fromEnv)) return fromEnv;
	for (const c of candidates) {
		if (c.includes("/")) {
			if (existsSync(c)) return c;
		} else {
			try {
				const p = execFileSync("which", [c], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
				if (p && existsSync(p)) return p;
			} catch {}
		}
	}
	throw new Error(`could not find required tool (${envVar}); tried: ${candidates.join(", ")}`);
}

function buildCmdline(opts: UnikernelManifest): string {
	let base = opts.cmdline ?? "console=hvc0 quiet";
	if (opts.env) {
		for (const [k, v] of Object.entries(opts.env)) {
			const pair = `${k}=${v}`;
			base += ` kw.env.${/[\s"'\\]/.test(pair) ? JSON.stringify(pair) : pair}`;
		}
	}
	if (opts.args?.length) {
		const quoted = opts.args.map((a) => (/[\s"'\\]/.test(a) ? JSON.stringify(a) : a)).join(" ");
		base += base.includes(" -- ") ? ` ${quoted}` : ` -- ${quoted}`;
	}
	return base;
}

export function buildUnikernel(manifest: UnikernelManifest): BuildResult {
	const t0 = performance.now();
	if (!manifest.sources.length) throw new Error("no input source or object files provided");

	const kitDir = path.resolve(
		manifest.kitDir
			?? process.env.KW_UNIKERNEL_OUT
			?? path.join(process.env.KW_BUILD ?? path.join(repoRoot, "vendor/build"), "unikernel"),
	);
	const kernelDir = path.join(kitDir, "kernel");
	const sysrootDir = path.join(kitDir, "sysroot");
	const kitJsonPath = path.join(kernelDir, "link-kit.json");
	if (!existsSync(kitJsonPath)) {
		throw new Error(
			`unikernel kernel link kit not found at ${kitJsonPath}.\n` +
			`Build it once with: kernel/build.sh unikernel-base`,
		);
	}
	const kit = JSON.parse(readFileSync(kitJsonPath, "utf8")) as KernelLinkKit;

	const clang = findTool("CLANG", [
		path.join(repoRoot, "vendor/toolchain/bin/clang"),
		"/usr/lib/llvm-22/bin/clang",
		"clang-22",
		"clang",
	]);
	const wasmLd = findTool("WASM_LD", [
		path.join(repoRoot, "vendor/toolchain/bin/wasm-ld"),
		path.join(repoRoot, "vendor/build/lld22/bin/lld"),
	]);

	const outPath = path.resolve(manifest.output ?? `${manifest.name ?? "unikernel"}.wasm`);
	const name = manifest.name ?? path.basename(outPath, path.extname(outPath));
	const memoryMiB = manifest.memoryMiB ?? 64;
	const net = manifest.net ?? false;
	const wrapper = manifest.wrapper ?? "none";

	const work = mkdtempSync(path.join(tmpdir(), "unkernel-uk-"));
	try {
		const userObjs: string[] = [];
		let hasC = false;
		let hasZig = false;

		let clangResInclude: string | undefined;
		try {
			const rd = execFileSync(clang, ["--print-resource-dir"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
			if (rd && existsSync(path.join(rd, "include"))) clangResInclude = path.join(rd, "include");
		} catch {}

		const includeFlags = [
			"-isystem", path.join(sysrootDir, "include"),
			...(clangResInclude ? ["-isystem", clangResInclude] : []),
			...(manifest.includeDirs ?? []).flatMap((d) => ["-I", path.resolve(d)]),
		];

		for (let i = 0; i < manifest.sources.length; i++) {
			const src = path.resolve(manifest.sources[i]!);
			if (!existsSync(src)) throw new Error(`input not found: ${src}`);
			const ext = path.extname(src).toLowerCase();
			if (ext === ".o" || ext === ".a") {
				userObjs.push(src);
			} else if (ext === ".c" || ext === ".cc" || ext === ".cpp" || ext === ".cxx") {
				hasC = true;
				const obj = path.join(work, `u${i}_${path.basename(src, ext)}.o`);
				const isCpp = ext !== ".c";
				const compiler = isCpp ? clang.replace(/clang$/, "clang++") : clang;
				const args = [
					"--target=wasm64-unknown-unknown",
					"-O2",
					"-msimd128",
					"-mrelaxed-simd",
					"-mtail-call",
					"-mextended-const",
					"-mexception-handling",
					"-mllvm", "-wasm-enable-sjlj",
					"-mllvm", "-wasm-use-legacy-eh=false",
					"-nostdinc",
					...includeFlags,
					...(isCpp ? ["-fno-exceptions", "-fno-rtti"] : []),
					...(manifest.cflags ?? []),
					"-c", src,
					"-o", obj,
				];
				execFileSync(compiler, args, { stdio: "inherit" });
				userObjs.push(obj);
			} else if (ext === ".zig") {
				hasZig = true;
				const zig = findTool("ZIG", [
					path.join(repoRoot, "vendor/toolchain/zig/zig"),
					"zig",
				]);
				const obj = path.join(work, `u${i}_${path.basename(src, ext)}.o`);
				execFileSync(zig, [
					"build-obj",
					"-target", "wasm64-freestanding",
					"-mcpu", "mvp+bulk_memory+sign_ext+nontrapping_fptoint+mutable_globals",
					"-OReleaseSafe",
					`-femit-bin=${obj}`,
					src,
				], { stdio: "inherit" });
				userObjs.push(obj);
			} else {
				throw new Error(`unsupported input type: ${src}`);
			}
		}

		// Link user objects (+ crt0.o + musl libc.a unless nostdlib/pure freestanding Zig)
		const useStdlib = manifest.nostdlib === true ? false : (hasC || !hasZig);
		const relocInputs = [...userObjs];
		if (useStdlib) {
			const crt0 = path.join(sysrootDir, "lib/crt0.o");
			const libc = path.join(sysrootDir, "lib/libc.a");
			if (!existsSync(crt0) || !existsSync(libc)) {
				throw new Error(
					`unikernel musl sysroot not found at ${sysrootDir}.\n` +
					`Build it once with: kernel/build.sh unikernel-base`,
				);
			}
			relocInputs.unshift(crt0);
			relocInputs.push(libc);
			const compilerRt = path.join(sysrootDir, "lib/libcompiler_rt.a");
			if (existsSync(compilerRt)) relocInputs.push(compilerRt);
		}

		const appReloc = path.join(work, "app.o");
		execFileSync(wasmLd, ["-mwasm64", "-r", ...relocInputs, "-o", appReloc], { stdio: "inherit" });

		// Isolate all defined app/libc symbols so none collide with Linux vmlinux
		const localized = localizeWasmObject(readFileSync(appReloc), new Set(["kw_unikernel_entry"]));
		if (!localized.kept.includes("kw_unikernel_entry")) {
			throw new Error("application did not define kw_unikernel_entry (or main() with stdlib)");
		}
		const appLocal = path.join(work, "app_local.o");
		writeFileSync(appLocal, localized.bytes);

		const extraLinkObjs = [appLocal];
		if (localized.strongUndefinedSyms.includes("__uk_run_user_ctors") || localized.ctorNames.length > 0) {
			const ctorsAsm = path.join(work, "ctors.S");
			const ctorsObj = path.join(work, "ctors.o");
			writeFileSync(ctorsAsm, generateUserCtorsAsm(localized.ctorNames));
			execFileSync(clang, ["--target=wasm64-unknown-unknown", "-c", ctorsAsm, "-o", ctorsObj], { stdio: "inherit" });
			extraLinkObjs.push(ctorsObj);
		}

		// Final link with the prebuilt Linux arch/wasm unikernel kit
		const rawWasm = path.join(work, "raw.wasm");
		const kernelInputs = kit.inputs.map((p) => (p.startsWith("-") || path.isAbsolute(p) ? p : path.join(kernelDir, p)));
		const ldsPath = path.isAbsolute(kit.lds) ? kit.lds : path.join(kernelDir, kit.lds);
		execFileSync(wasmLd, [
			"-mwasm64",
			`--script=${ldsPath}`,
			...kit.flags,
			...kernelInputs,
			...extraLinkObjs,
			"-o", rawWasm,
		], { stdio: "inherit" });

		// Package custom sections (unkernel.initrd, unkernel.cmdline, unkernel.unikernel)
		const rawBytes = new Uint8Array(readFileSync(rawWasm));
		const parts = stripUnkernelSections(rawBytes);
		const cmdline = buildCmdline(manifest);
		let initrdBytes = 0;

		if (manifest.rootfs) {
			const rootfsDir = path.resolve(manifest.rootfs);
			if (!existsSync(rootfsDir)) throw new Error(`rootfs directory not found: ${rootfsDir}`);
			const cpio = buildCpioFromDir(rootfsDir);
			const gz = gzipSync(cpio, { level: 9 });
			initrdBytes = gz.length;
			parts.push(...customSection("unkernel.initrd", gz));
		}

		parts.push(...customSection("unkernel.cmdline", new TextEncoder().encode(cmdline)));
		const meta: UnikernelMeta = { version: 1, name, memoryMiB, net, cmdline };
		parts.push(...customSection("unkernel.unikernel", new TextEncoder().encode(JSON.stringify(meta))));

		const finalBytes = Buffer.concat(parts);
		mkdirSync(path.dirname(outPath), { recursive: true });
		writeFileSync(outPath + ".tmp", finalBytes);
		renameSync(outPath + ".tmp", outPath);

		const res: BuildResult = {
			wasmPath: outPath,
			wasmBytes: finalBytes.length,
			initrdBytes,
			localizedSymbols: localized.localizedCount,
			elapsedMs: Math.round(performance.now() - t0),
		};

		const stem = outPath.endsWith(".wasm") ? outPath.slice(0, -5) : outPath;
		const inlineWasm = manifest.singleFile ? finalBytes : undefined;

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
	} finally {
		rmSync(work, { recursive: true, force: true });
	}
}

const BUILD_USAGE = `Usage: unkernel build <input...> -o <out.wasm> [options]
       unkernel build <unikernel.json> [overrides...]

Build a native wasm64 Linux unikernel (no kwemu) linked directly into arch/wasm.

Inputs:
  file.c / file.cc / file.cpp   Compiled to wasm64 against musl libc + Linux syscalls
  file.zig                      Compiled with zig build-obj -target wasm64-freestanding
  file.o / file.a               Prebuilt wasm64 object or archive (Rust, CMake, Nix, etc.)
  unikernel.json                Declarative unikernel manifest

Options:
  -o, --output FILE             Output .wasm path (default: <name>.wasm)
  --name NAME                   Unikernel name
  --rootfs DIR                  Embed directory as initramfs root filesystem
  --cmdline STR                 Kernel command line (default: "console=hvc0 quiet")
  --env KEY=VAL                 Add environment variable (repeatable)
  --arg VAL                     Append default argv argument (repeatable)
  --mem MiB                     Default guest RAM in MiB (default: 64)
  --net                         Enable host networking by default in CLI
  --nostdlib                    Do not link crt0.o / musl libc.a (app defines kw_unikernel_entry)
  -I DIR                        Add C/C++ include directory (repeatable)
  --cflag FLAG                  Extra C/C++ compiler flag (repeatable)
  --standalone                  Emit a standalone Node 26+ runner (<out>.mjs)
  --wrapper node|html|both      Emit standalone Node (.mjs), browser (.html), or both
  --single-file                 Embed the .wasm inline inside the standalone wrapper
  --native [PATH]               Also compile a standalone native executable via wasm2c
  --native-opt O0|O1|O2|O3      Host C optimization level for --native (default: O3)
  --march-native                Pass -march=native when compiling --native
  --kit DIR                     Path to unikernel link kit (default: vendor/build/unikernel)`;

export async function runBuildCli(argv: string[]): Promise<void> {
	if (!argv.length || argv.includes("--help") || argv.includes("-h")) {
		process.stdout.write(`${BUILD_USAGE}\n`);
		process.exit(0);
	}

	let manifest: UnikernelManifest = { sources: [] };
	const sources: string[] = [];
	const env: Record<string, string> = {};
	const defaultArgs: string[] = [];
	const cflags: string[] = [];
	const includeDirs: string[] = [];
	let nativeTarget: boolean | string = false;
	let nativeOpt: "O0" | "O1" | "O2" | "O3" | undefined;
	let marchNative = false;

	for (let i = 0; i < argv.length; i++) {
		const a = argv[i]!;
		const next = () => {
			if (i + 1 >= argv.length) throw new Error(`missing argument for ${a}`);
			return argv[++i]!;
		};
		if (a === "-o" || a === "--output") manifest.output = next();
		else if (a === "--name") manifest.name = next();
		else if (a === "--rootfs") manifest.rootfs = next();
		else if (a === "--cmdline") manifest.cmdline = next();
		else if (a === "--mem") manifest.memoryMiB = Number(next());
		else if (a === "--net") manifest.net = true;
		else if (a === "--nostdlib") manifest.nostdlib = true;
		else if (a === "--standalone") manifest.wrapper = "node";
		else if (a === "--wrapper") manifest.wrapper = next() as UnikernelManifest["wrapper"];
		else if (a === "--single-file") manifest.singleFile = true;
		else if (a === "--native") {
			if (i + 1 < argv.length && !argv[i + 1]!.startsWith("-") && !/\.(c|cc|cpp|zig|o|a|json)$/.test(argv[i + 1]!)) {
				nativeTarget = argv[++i]!;
			} else {
				nativeTarget = true;
			}
		} else if (a === "--native-opt") nativeOpt = next() as "O0" | "O1" | "O2" | "O3";
		else if (a === "--march-native") marchNative = true;
		else if (a === "--kit") manifest.kitDir = next();
		else if (a === "-I") includeDirs.push(next());
		else if (a.startsWith("-I") && a.length > 2) includeDirs.push(a.slice(2));
		else if (a === "--cflag") cflags.push(next());
		else if (a === "--arg") defaultArgs.push(next());
		else if (a === "--env") {
			const kv = next();
			const eq = kv.indexOf("=");
			if (eq <= 0) throw new Error(`invalid --env ${kv} (expected KEY=VAL)`);
			env[kv.slice(0, eq)] = kv.slice(eq + 1);
		} else if (a.endsWith(".json") && !a.startsWith("-")) {
			const mpath = path.resolve(a);
			const mdir = path.dirname(mpath);
			const loaded = JSON.parse(readFileSync(mpath, "utf8")) as UnikernelManifest;
			manifest = {
				...loaded,
				...manifest,
				sources: (loaded.sources ?? []).map((s) => path.resolve(mdir, s)),
				rootfs: loaded.rootfs ? path.resolve(mdir, loaded.rootfs) : manifest.rootfs,
				output: manifest.output ?? (loaded.output ? path.resolve(mdir, loaded.output) : undefined),
				includeDirs: (loaded.includeDirs ?? []).map((d) => path.resolve(mdir, d)),
			};
		} else if (a.startsWith("-")) {
			throw new Error(`unknown option: ${a}`);
		} else {
			sources.push(a);
		}
	}

	manifest.sources = [...manifest.sources, ...sources];
	if (Object.keys(env).length) manifest.env = { ...(manifest.env ?? {}), ...env };
	if (defaultArgs.length) manifest.args = [...(manifest.args ?? []), ...defaultArgs];
	if (cflags.length) manifest.cflags = [...(manifest.cflags ?? []), ...cflags];
	if (includeDirs.length) manifest.includeDirs = [...(manifest.includeDirs ?? []), ...includeDirs];

	const r = buildUnikernel(manifest);
	const mib = (n: number) => `${(n / 1048576).toFixed(2)} MiB`;
	console.log(
		`unikernel: ${r.wasmPath} (${mib(r.wasmBytes)}` +
		`${r.initrdBytes ? `, initrd ${(r.initrdBytes / 1024).toFixed(1)} KiB` : ""}` +
		`, ${r.localizedSymbols} symbols isolated, ${r.elapsedMs} ms)`,
	);
	if (r.nodeWrapperPath) console.log(`  node runner: ${r.nodeWrapperPath}`);
	if (r.htmlWrapperPath) console.log(`  html runner: ${r.htmlWrapperPath}`);
	if (nativeTarget) {
		const nativeOut = typeof nativeTarget === "string"
			? nativeTarget
			: (r.wasmPath.endsWith(".wasm") ? r.wasmPath.slice(0, -5) : `${r.wasmPath}.native`);
		const nr = await buildNativeUnikernel({
			input: r.wasmPath,
			output: nativeOut,
			opt: nativeOpt,
			marchNative,
		});
		console.log(
			`  native bin:  ${nr.outputPath} (${mib(nr.binaryBytes)}, ` +
			`${nr.shards} shards${nr.segue ? ", segue" : ""}, ${nr.totalMs} ms)`,
		);
	}
}

if (import.meta.url === `file://${process.argv[1]}`) {
	runBuildCli(process.argv.slice(2)).catch((e: Error) => {
		console.error(`unkernel build: ${e.message}`);
		process.exit(1);
	});
}
