#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Compile a wasm64 Linux unikernel (.wasm) into a standalone native executable
// via our fixed/optimized wasm2c (unikernel/wabt) + C compiler + ucontext_t fibers.
//
// Usage:
//   unkernel native <in.wasm> -o <out-bin> [options]
//   node unikernel/tools/native.ts <in.wasm> -o <out-bin> [options]

import { execFileSync, spawn } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { cpus, tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface NativeBuildOptions {
	input: string;
	output: string;
	/** Optimization level (default: "O3"). */
	opt?: "O0" | "O1" | "O2" | "O3";
	/** Pass -march=native (default: false for portable binaries; set true for peak host perf). */
	marchNative?: boolean;
	/** Number of wasm2c C output shards for parallel compilation (default: auto based on wasm size). */
	shards?: number;
	/** Max parallel compiler jobs (default: os.cpus().length). */
	jobs?: number;
	/** Enable %gs Segue addressing on Linux x86_64 (default: true on linux-x64). */
	segue?: boolean;
	/** Enable ThinLTO across shards (-flto=thin + lld) for cross-shard inlining. */
	lto?: boolean;
	/** Instrument binary for PGO, writing raw profiles to this directory. */
	pgoGenerate?: string;
	/** Optimize binary using merged LLVM .profdata profile. */
	pgoUse?: string;
	/** Extra C compiler flags (e.g. -mllvm -enable-ipra). */
	extraCflags?: string[];
	/** Host C compiler (default: clang if available, else cc). */
	cc?: string;
	/** Path to wasm2c binary (default: auto-build unikernel/wabt into vendor/build/wabt/wasm2c). */
	wasm2c?: string;
	/** Optional extra SIMDe include directory. */
	simdeDir?: string;
	/** Build a reusable C static library (.a + unkernel_w2c.h) instead of an executable. */
	lib?: boolean;
	/** Enable host C hardening flags (-fstack-protector-strong, -ftrivial-auto-var-init=zero). */
	harden?: boolean;
	/** Enable zero-copy memory64 DAX instrumentation (-DWASM_RT_DAX=1) for kwdax. */
	dax?: boolean;
	/** Keep temporary C/object build directory for inspection. */
	keepTemp?: boolean;
}

export interface NativeBuildResult {
	outputPath: string;
	headerPath?: string;
	binaryBytes: number;
	shards: number;
	segue: boolean;
	lib: boolean;
	transpileMs: number;
	compileMs: number;
	totalMs: number;
	tempDir?: string;
}

interface CustomSections {
	initrd: Uint8Array;
	cmdline: string;
	memoryMiB: number;
}

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../..");
const wabtDir = path.join(repoRoot, "unikernel/wabt");
const wabtBuildDir = path.join(repoRoot, "vendor/build/wabt");
const hostSrc = path.join(here, "wasm2c-host.c");
const includeDir = path.join(repoRoot, "unikernel/include");
const publicHeader = path.join(includeDir, "unkernel_w2c.h");

function readCustomSections(wasm: Uint8Array): CustomSections {
	if (wasm.length < 8 || wasm[0] !== 0 || wasm[1] !== 0x61 || wasm[2] !== 0x73 || wasm[3] !== 0x6d)
		throw new Error("input is not a valid WebAssembly module");

	const dec = new TextDecoder();
	let p = 8;
	const leb = () => {
		let v = 0, shift = 1, c: number;
		do {
			if (p >= wasm.length) throw new Error("truncated LEB128 in wasm");
			c = wasm[p++]!;
			v += (c & 0x7f) * shift;
			shift *= 128;
		} while (c & 0x80);
		return v;
	};

	let initrd: Uint8Array = new Uint8Array(0);
	let cmdline = "";
	let memoryMiB = 64;

	while (p < wasm.length) {
		const id = wasm[p++]!;
		const size = leb();
		const bodyStart = p;
		const bodyEnd = p + size;
		if (id === 0) {
			const nameLen = leb();
			const name = dec.decode(wasm.subarray(p, p + nameLen));
			const payload = wasm.subarray(p + nameLen, bodyEnd);
			if (name === "unkernel.initrd") {
				initrd = payload;
			} else if (name === "unkernel.cmdline") {
				cmdline = dec.decode(payload);
			} else if (name === "unkernel.unikernel") {
				try {
					const meta = JSON.parse(dec.decode(payload)) as { memoryMiB?: number; cmdline?: string };
					if (typeof meta.memoryMiB === "number" && meta.memoryMiB > 0) memoryMiB = meta.memoryMiB;
					if (!cmdline && typeof meta.cmdline === "string") cmdline = meta.cmdline;
				} catch {
					// Ignore malformed metadata JSON
				}
			}
		}
		p = bodyEnd;
		if (bodyStart > wasm.length) break;
	}

	return {
		initrd,
		cmdline: cmdline || "console=hvc0 quiet",
		memoryMiB,
	};
}

function which(cmd: string): string | undefined {
	try {
		return execFileSync("which", [cmd], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim() || undefined;
	} catch {
		return undefined;
	}
}

function findCompiler(override?: string): string {
	if (override) return override;
	if (process.env.UNKERNEL_NATIVE_CC) return process.env.UNKERNEL_NATIVE_CC;
	for (const candidate of ["/usr/lib/llvm-22/bin/clang", "clang", "gcc", "cc"]) {
		if (candidate.startsWith("/") ? existsSync(candidate) : which(candidate)) return candidate;
	}
	throw new Error("no host C compiler found (install clang or gcc, or pass --cc PATH)");
}

function ensureWasm2c(override?: string): { wasm2cBin: string; runtimeDir: string; simdeDir?: string } {
	const runtimeDir = path.join(wabtDir, "wasm2c");
	const defaultSimde = path.join(wabtDir, "third_party/simde");

	if (override) {
		if (!existsSync(override)) throw new Error(`wasm2c not found at ${override}`);
		return {
			wasm2cBin: override,
			runtimeDir: existsSync(runtimeDir) ? runtimeDir : path.resolve(path.dirname(override), "../share/wabt/wasm2c"),
			simdeDir: existsSync(defaultSimde) ? defaultSimde : undefined,
		};
	}

	if (process.env.UNKERNEL_WASM2C && existsSync(process.env.UNKERNEL_WASM2C)) {
		return {
			wasm2cBin: process.env.UNKERNEL_WASM2C,
			runtimeDir,
			simdeDir: existsSync(defaultSimde) ? defaultSimde : undefined,
		};
	}

	const builtWasm2c = path.join(wabtBuildDir, "wasm2c");
	if (existsSync(path.join(wabtDir, "CMakeLists.txt"))) {
		const needsBuild = !existsSync(builtWasm2c) ||
			statSync(path.join(wabtDir, "src/c-writer.cc")).mtimeMs > statSync(builtWasm2c).mtimeMs ||
			statSync(path.join(wabtDir, "src/template/wasm2c.declarations.c")).mtimeMs > statSync(builtWasm2c).mtimeMs;
		if (needsBuild) {
			const picosha = path.join(wabtDir, "third_party/picosha2/picosha2.h");
			if (!existsSync(picosha) || !existsSync(path.join(defaultSimde, "simde"))) {
				try {
					execFileSync("git", ["-C", wabtDir, "submodule", "update", "--init", "third_party/picosha2", "third_party/simde"], {
						stdio: "inherit",
					});
				} catch {
					// Proceed; system OpenSSL / external SIMDe may still work
				}
			}
			const cmakeArgs = [
				"-S", wabtDir,
				"-B", wabtBuildDir,
				"-DCMAKE_BUILD_TYPE=Release",
				"-DBUILD_TESTS=OFF",
				"-DBUILD_LIBWASM=OFF",
			];
			if (existsSync(picosha)) cmakeArgs.push("-DUSE_INTERNAL_SHA256=ON");
			execFileSync("cmake", cmakeArgs, { stdio: "inherit" });
			execFileSync("cmake", ["--build", wabtBuildDir, `-j${Math.max(1, cpus().length)}`, "--target", "wasm2c"], {
				stdio: "inherit",
			});
		}
		return {
			wasm2cBin: builtWasm2c,
			runtimeDir,
			simdeDir: existsSync(path.join(defaultSimde, "simde")) ? defaultSimde : undefined,
		};
	}

	const pathWasm2c = which("wasm2c");
	if (pathWasm2c) {
		return {
			wasm2cBin: pathWasm2c,
			runtimeDir: existsSync(runtimeDir) ? runtimeDir : path.resolve(path.dirname(pathWasm2c), "../share/wabt/wasm2c"),
			simdeDir: existsSync(defaultSimde) ? defaultSimde : undefined,
		};
	}
	throw new Error("wasm2c not found: initialize submodule unikernel/wabt or pass --wasm2c PATH");
}

function escapeCString(s: string): string {
	return JSON.stringify(s);
}

function runCommandAsync(cmd: string, args: string[]): Promise<void> {
	return new Promise((resolve, reject) => {
		const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] });
		let stderr = "";
		child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString("utf8"); });
		child.on("error", reject);
		child.on("close", (code) => {
			if (code === 0) resolve();
			else reject(new Error(`${cmd} ${args.slice(-2).join(" ")} failed (exit ${code}):\n${stderr.trim()}`));
		});
	});
}

async function runPool<T>(items: T[], concurrency: number, fn: (item: T) => Promise<void>): Promise<void> {
	let idx = 0;
	const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
		while (idx < items.length) {
			const i = idx++;
			await fn(items[i]!);
		}
	});
	await Promise.all(workers);
}

export async function buildNativeUnikernel(opts: NativeBuildOptions): Promise<NativeBuildResult> {
	const tTotal = performance.now();
	const inputPath = path.resolve(opts.input);
	const outputPath = path.resolve(opts.output);
	if (!existsSync(inputPath)) throw new Error(`input wasm not found: ${inputPath}`);

	const wasmBytes = new Uint8Array(readFileSync(inputPath));
	const sections = readCustomSections(wasmBytes);

	const cc = findCompiler(opts.cc);
	const { wasm2cBin, runtimeDir, simdeDir: detectedSimde } = ensureWasm2c(opts.wasm2c);
	const simdeDir = opts.simdeDir ?? process.env.SIMDE_INCLUDE ?? detectedSimde;

	const defaultShards = wasmBytes.length >= 12 * 1024 * 1024 ? 32
		: wasmBytes.length >= 4 * 1024 * 1024 ? 16 : 8;
	const shards = Math.max(1, opts.shards ?? defaultShards);
	const jobs = Math.max(1, opts.jobs ?? cpus().length);
	const opt = opts.opt ?? "O3";
	const isLib = Boolean(opts.lib);
	const harden = opts.harden ?? isLib;
	const isClang = path.basename(cc).includes("clang");
	// In library mode, disable Segue by default so embedding into arbitrary host
	// binaries never clobbers %gs or requires host FSGSBASE setup.
	const useSegue = opts.segue ?? (!isLib && process.platform === "linux" && process.arch === "x64" && isClang);

	const tmp = mkdtempSync(path.join(tmpdir(), "unkernel-native-"));
	try {
		// 1. Transpile wasm64 -> sharded C via wasm2c
		const t0 = performance.now();
		const ukC = path.join(tmp, "uk.c");
		execFileSync(wasm2cBin, [
			inputPath,
			"--no-debug-names",
			"--module-name=uk",
			`--num-outputs=${shards}`,
			"-o", ukC,
		], { stdio: ["ignore", "pipe", "inherit"] });
		const transpileMs = Math.round(performance.now() - t0);

		// 2. Embed initrd, cmdline, and default memoryMiB directly in the binary
		const metaC = path.join(tmp, "uk_embedded_meta.c");
		const extraSources: string[] = [metaC];
		if (sections.initrd.length > 0) {
			const initrdBin = path.join(tmp, "initrd.bin");
			writeFileSync(initrdBin, sections.initrd);
			const initrdAsm = path.join(tmp, "uk_embedded_initrd.S");
			const asm = process.platform === "darwin"
				? [
					".section __TEXT,__const",
					".globl _uk_embedded_initrd",
					".p2align 4",
					"_uk_embedded_initrd:",
					`\t.incbin ${JSON.stringify(initrdBin)}`,
					"",
				].join("\n")
				: [
					".section .rodata",
					".globl uk_embedded_initrd",
					".p2align 4",
					"uk_embedded_initrd:",
					`\t.incbin ${JSON.stringify(initrdBin)}`,
					".section .note.GNU-stack,\"\",@progbits",
					"",
				].join("\n");
			writeFileSync(initrdAsm, asm);
			extraSources.push(initrdAsm);
			writeFileSync(metaC, [
				"#include <stddef.h>",
				`const size_t uk_embedded_initrd_len = ${sections.initrd.length}ULL;`,
				`const char uk_embedded_cmdline[] = ${escapeCString(sections.cmdline)};`,
				`const size_t uk_embedded_mem_mib = ${sections.memoryMiB}ULL;`,
				"",
			].join("\n"));
		} else {
			writeFileSync(metaC, [
				"#include <stddef.h>",
				"const unsigned char uk_embedded_initrd[1] = {0};",
				"const size_t uk_embedded_initrd_len = 0ULL;",
				`const char uk_embedded_cmdline[] = ${escapeCString(sections.cmdline)};`,
				`const size_t uk_embedded_mem_mib = ${sections.memoryMiB}ULL;`,
				"",
			].join("\n"));
		}

		// 3. Compile runtime, host, embedded assets, and generated C shards in parallel
		const t1 = performance.now();
		const baseFlags = [`-${opt}`];
		if (opts.marchNative) baseFlags.push("-march=native");
		if (harden) {
			baseFlags.push("-fstack-protector-strong", "-ftrivial-auto-var-init=zero");
			if (process.arch === "arm64" && process.platform === "linux") {
				baseFlags.push("-mbranch-protection=standard");
			}
		}
		if (isLib) {
			// Library mode: never install process-global signal handlers (safe for FSKit/Rust/Swift).
			baseFlags.push("-DKW_W2C_LIB=1", "-DWASM_RT_SKIP_SIGNAL_RECOVERY=1");
		}
		if (opts.dax) {
			baseFlags.push("-DWASM_RT_DAX=1");
		}
		if (useSegue) {
			baseFlags.push("-mfsgsbase", "-DWASM_RT_USE_SEGUE=1", "-DWASM_RT_SEGUE_FREE_SEGMENT=1");
		}
		if (opts.extraCflags?.length) baseFlags.push(...opts.extraCflags);

		const cOnlyFlags: string[] = [];
		const linkOnlyFlags: string[] = [];
		if (opts.lto) {
			cOnlyFlags.push("-flto=thin");
			linkOnlyFlags.push("-flto=thin");
			const ccDir = path.isAbsolute(cc) ? path.dirname(cc) : "";
			const matchingLld = ccDir && existsSync(path.join(ccDir, "ld.lld"))
				? path.join(ccDir, "ld.lld")
				: which("ld.lld");
			if (matchingLld && process.platform === "linux") {
				linkOnlyFlags.push(`-fuse-ld=${matchingLld}`, "-Wl,--lto-O3", `-Wl,--thinlto-jobs=${jobs}`, "-Wl,--icf=safe");
			}
		}
		if (opts.pgoGenerate) {
			const pgoDir = path.resolve(opts.pgoGenerate);
			mkdirSync(pgoDir, { recursive: true });
			cOnlyFlags.push(`-fprofile-generate=${pgoDir}`);
			linkOnlyFlags.push(`-fprofile-generate=${pgoDir}`);
		} else if (opts.pgoUse) {
			const pgoFile = path.resolve(opts.pgoUse);
			cOnlyFlags.push(`-fprofile-use=${pgoFile}`, "-Wno-profile-instr-out-of-date", "-Wno-profile-instr-unprofiled");
			linkOnlyFlags.push(`-fprofile-use=${pgoFile}`);
		}
		const incFlags = [`-I${runtimeDir}`, `-I${includeDir}`, `-I${tmp}`];
		if (simdeDir && existsSync(simdeDir)) incFlags.push(`-I${simdeDir}`);
		const darwinWarn = process.platform === "darwin" ? ["-Wno-deprecated-declarations"] : [];

		const shardFiles = readdirSync(tmp)
			.filter((f) => /^uk(_\d+)?\.c$/.test(f))
			.sort()
			.map((f) => path.join(tmp, f));

		const rtFiles = [
			path.join(runtimeDir, "wasm-rt-impl.c"),
			path.join(runtimeDir, "wasm-rt-mem-impl.c"),
			path.join(runtimeDir, "wasm-rt-exceptions-impl.c"),
		];

		interface CompileJob { src: string; obj: string; extra: string[] }
		const compileJobs: CompileJob[] = [
			...rtFiles.map((src, i) => ({
				src,
				obj: path.join(tmp, `rt_${i}.o`),
				extra: [...cOnlyFlags, ...darwinWarn],
			})),
			{
				src: hostSrc,
				obj: path.join(tmp, "host.o"),
				extra: [...cOnlyFlags, "-Wall", "-Wextra", ...darwinWarn],
			},
			...extraSources.map((src, i) => ({
				src,
				obj: path.join(tmp, `emb_${i}.o`),
				extra: src.endsWith(".c") ? [...cOnlyFlags] : [],
			})),
			...shardFiles.map((src, i) => ({
				src,
				obj: path.join(tmp, `shard_${i}.o`),
				extra: [...cOnlyFlags, "-Wno-everything"],
			})),
		];

		await runPool(compileJobs, jobs, async (job) => {
			await runCommandAsync(cc, [...baseFlags, ...incFlags, ...job.extra, "-c", job.src, "-o", job.obj]);
		});

		// 4. Archive static library (.a + unkernel_w2c.h) or link executable
		mkdirSync(path.dirname(outputPath), { recursive: true });
		let headerPath: string | undefined;
		if (isLib) {
			rmSync(outputPath, { force: true });
			const ar = which("ar") ?? "ar";
			await runCommandAsync(ar, ["rcs", outputPath, ...compileJobs.map((j) => j.obj)]);
			headerPath = path.join(path.dirname(outputPath), "unkernel_w2c.h");
			copyFileSync(publicHeader, headerPath);
		} else {
			const linkArgs = [
				...baseFlags,
				...linkOnlyFlags,
				...compileJobs.map((j) => j.obj),
				"-lm",
				"-lpthread",
				"-o", outputPath,
			];
			await runCommandAsync(cc, linkArgs);
			chmodSync(outputPath, 0o755);
		}

		const compileMs = Math.round(performance.now() - t1);
		const totalMs = Math.round(performance.now() - tTotal);
		const binaryBytes = statSync(outputPath).size;

		return {
			outputPath,
			headerPath,
			binaryBytes,
			shards: shardFiles.length,
			segue: useSegue,
			lib: isLib,
			transpileMs,
			compileMs,
			totalMs,
			tempDir: opts.keepTemp ? tmp : undefined,
		};
	} finally {
		if (!opts.keepTemp) {
			rmSync(tmp, { recursive: true, force: true });
		}
	}
}

export const NATIVE_USAGE = `Usage:
  unkernel native <in.wasm> -o <out-bin> [options]

Compile a wasm64 Linux unikernel into a standalone native executable via wasm2c.

Options:
  -o, --output PATH     Output path (executable, or .a archive with --lib)
  --lib                 Build a static C library (.a + unkernel_w2c.h) instead of a binary
  --harden              Enable host C hardening flags (default: on with --lib)
  --no-harden           Disable host C hardening flags
  --dax                 Enable zero-copy memory64 DAX instrumentation (-DWASM_RT_DAX=1)
  --opt O0|O1|O2|O3     Host C compiler optimization level (default: O3)
  --march-native        Enable -march=native for peak host performance
  --shards N            Number of wasm2c C shards for parallel compile (default: auto)
  -j, --jobs N          Parallel C compiler jobs (default: CPU count)
  --segue               Force enable %gs Segue addressing (default: on for linux-x64)
  --no-segue            Disable %gs Segue addressing
  --lto                 Enable ThinLTO (-flto=thin + lld) for cross-shard inlining
  --pgo-generate DIR    Instrument binary to write raw PGO profiles into DIR
  --pgo-use FILE        Optimize binary using merged LLVM .profdata file
  --cflag FLAG          Pass extra flag to host C compiler (repeatable)
  --cc PATH             Host C compiler (default: clang, else gcc/cc)
  --wasm2c PATH         Path to wasm2c binary (default: auto-build unikernel/wabt)
  --simde DIR           SIMDe include directory (default: unikernel/wabt/third_party/simde)
  --keep-temp           Keep intermediate C/object directory`;

export async function runNativeCli(argv: string[]): Promise<void> {
	if (!argv.length || argv.includes("--help") || argv.includes("-h")) {
		process.stdout.write(`${NATIVE_USAGE}\n`);
		process.exit(0);
	}

	let input = "";
	let output = "";
	let opt: NativeBuildOptions["opt"];
	let marchNative = false;
	let shards: number | undefined;
	let jobs: number | undefined;
	let segue: boolean | undefined;
	let lto = false;
	let pgoGenerate: string | undefined;
	let pgoUse: string | undefined;
	const extraCflags: string[] = [];
	let cc: string | undefined;
	let wasm2c: string | undefined;
	let simdeDir: string | undefined;
	let lib = false;
	let harden: boolean | undefined;
	let dax = false;
	let keepTemp = false;

	for (let i = 0; i < argv.length; i++) {
		const a = argv[i]!;
		const next = () => {
			if (i + 1 >= argv.length) throw new Error(`missing argument for ${a}`);
			return argv[++i]!;
		};
		if (a === "-o" || a === "--output") output = next();
		else if (a === "--lib") lib = true;
		else if (a === "--harden") harden = true;
		else if (a === "--no-harden") harden = false;
		else if (a === "--dax") dax = true;
		else if (a === "--opt") opt = next() as NativeBuildOptions["opt"];
		else if (a === "--march-native") marchNative = true;
		else if (a === "--shards") shards = Number(next());
		else if (a === "-j" || a === "--jobs") jobs = Number(next());
		else if (a === "--segue") segue = true;
		else if (a === "--no-segue") segue = false;
		else if (a === "--lto") lto = true;
		else if (a === "--pgo-generate") pgoGenerate = next();
		else if (a === "--pgo-use") pgoUse = next();
		else if (a === "--cflag") extraCflags.push(next());
		else if (a === "--cc") cc = next();
		else if (a === "--wasm2c") wasm2c = next();
		else if (a === "--simde") simdeDir = next();
		else if (a === "--keep-temp") keepTemp = true;
		else if (!a.startsWith("-")) input = a;
		else throw new Error(`unknown option: ${a}`);
	}

	if (!input) throw new Error("missing input .wasm file");
	if (!output) {
		const base = input.endsWith(".wasm") ? input.slice(0, -5) : input;
		output = lib ? `${base}.a` : `${base}.native`;
	}

	const res = await buildNativeUnikernel({
		input, output, opt, marchNative, shards, jobs, segue, lto, pgoGenerate, pgoUse, extraCflags, cc, wasm2c, simdeDir, lib, harden, dax, keepTemp,
	});
	const mib = (n: number) => `${(n / 1048576).toFixed(2)} MiB`;
	console.log(
		`native ${res.lib ? "library" : "unikernel"}: ${res.outputPath} (${mib(res.binaryBytes)}, ` +
		`${res.shards} shards${res.segue ? ", segue" : ""}, ` +
		`wasm2c ${res.transpileMs} ms + cc ${res.compileMs} ms = ${res.totalMs} ms)`,
	);
	if (res.headerPath) console.log(`  header: ${res.headerPath}`);
	if (res.tempDir) console.log(`  temp dir: ${res.tempDir}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
	runNativeCli(process.argv.slice(2)).catch((e: Error) => {
		console.error(`unkernel native: ${e.message}`);
		process.exit(1);
	});
}
