#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Drop-in cross-toolchain driver for wasm64-unkernel (wasm64-unknown-linux-musl).
//
// Makes Autotools, Make, CMake, Meson, Cargo, and Nixpkgs stdenv build static
// libraries (.a) and directly-bootable native wasm64 Linux unikernels without
// knowing anything about unkernel's two-stage localize + vmlinux.o link.
//
// Environment overrides (also auto-discovered relative to the repo):
//   KW_UK_KIT         Path to vendor/build/unikernel (contains kernel/ & sysroot/)
//   KW_UK_KERNEL_DIR  Path to kernel link kit dir (overrides $KW_UK_KIT/kernel)
//   KW_UK_SYSROOT     Path to musl sysroot dir (overrides $KW_UK_KIT/sysroot)
//   KW_UK_CLANG       Path to clang (>= 21) binary
//   KW_UK_WASM_LD     Path to patched wasm-ld binary
//   KW_UK_LLVM_BIN    Directory containing llvm-ar/llvm-ranlib/llvm-nm/llvm-objdump
//   KW_UK_CMDLINE     Default kernel command line embedded in linked executables
//   KW_UK_MEM         Default guest RAM in MiB (default: 64)
//   KW_UK_NET         "1" to mark network enabled in metadata
//   KW_UK_ROOTFS      Directory to embed as initramfs rootfs in linked executables

import { chmodSync, existsSync, mkdtempSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { generateUserCtorsAsm, localizeWasmObject } from "../tools/localize-wasm-obj.mjs";
import { buildCpioFromDir } from "../tools/build.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../..");

const TARGET_TRIPLE = "wasm64-unknown-linux-musl";
const CLANG_TARGET = "wasm64-unknown-unknown";

const WASM_FEATURE_FLAGS = [
	"-msimd128",
	"-mrelaxed-simd",
	"-mtail-call",
	"-mextended-const",
	"-mexception-handling",
	"-mllvm", "-wasm-enable-sjlj",
	"-mllvm", "-wasm-use-legacy-eh=false",
];

// Undefined symbols that Linux arch/wasm (vmlinux.o) or wasm-ld synthesizes at final link.
// Any other strong undefined symbol fails the link so configure/AC_CHECK_FUNCS probes work accurately.
const ALLOWED_KERNEL_UNDEFS = new Set([
	"kw_uk_syscall",
	"kw_uk_clone",
	"kw_uk_tls_set",
	"kw_uk_tls_get",
	"kw_uk_tls",
	"kw_uk_current_tls",
	"kw_uk_poll",
	"kw_uk_exit_on_kstack",
	"kw_uk_unmap_exit",
	"__stack_pointer",
	"__indirect_function_table",
	"__memory_base",
	"__table_base",
	"__tls_base",
	"__tls_size",
	"__tls_align",
	"__wasm_init_tls",
	"__uk_run_user_ctors",
	"memory",
]);

function findTool(envVars, candidates, required = true) {
	for (const v of envVars) {
		const p = process.env[v];
		if (p && existsSync(p)) return p;
	}
	for (const c of candidates) {
		if (!c) continue;
		if (c.includes("/")) {
			if (existsSync(c)) return c;
		} else {
			const r = spawnSync("which", [c], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
			const p = r.status === 0 ? r.stdout.trim() : "";
			if (p && existsSync(p)) return p;
		}
	}
	if (!required) return null;
	throw new Error(`could not find required tool (${envVars.join("/")}); tried: ${candidates.join(", ")}`);
}

function resolveEnv() {
	const kitDir = path.resolve(
		process.env.KW_UK_KIT
			?? process.env.KW_UNIKERNEL_OUT
			?? path.join(process.env.KW_BUILD ?? path.join(repoRoot, "vendor/build"), "unikernel"),
	);
	const kernelDir = path.resolve(process.env.KW_UK_KERNEL_DIR ?? path.join(kitDir, "kernel"));
	const sysrootDir = path.resolve(process.env.KW_UK_SYSROOT ?? path.join(kitDir, "sysroot"));
	const clang = findTool(["KW_UK_CLANG", "CLANG"], [
		path.join(repoRoot, "vendor/toolchain/bin/clang"),
		"/usr/lib/llvm-22/bin/clang",
		"clang-22",
		"clang",
	]);
	const clangDir = path.dirname(clang);
	const llvmBin = process.env.KW_UK_LLVM_BIN ?? clangDir;
	const wasmLd = findTool(["KW_UK_WASM_LD", "WASM_LD"], [
		path.join(repoRoot, "vendor/toolchain/bin/wasm-ld"),
		path.join(repoRoot, "vendor/build/lld22/bin/lld"),
		path.join(llvmBin, "wasm-ld"),
		"wasm-ld",
	]);
	return { kitDir, kernelDir, sysrootDir, clang, llvmBin, wasmLd };
}

function splitShellWords(str) {
	if (!str || !str.trim()) return [];
	const tokens = str.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
	return tokens.map((t) =>
		(t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))
			? t.slice(1, -1) : t,
	);
}

function expandResponseFiles(argv) {
	const out = [];
	for (const a of argv) {
		if (a.startsWith("@") && a.length > 1) {
			const p = a.slice(1);
			if (existsSync(p)) {
				out.push(...splitShellWords(readFileSync(p, "utf8")));
				continue;
			}
		}
		out.push(a);
	}
	return out;
}

function uleb(n) {
	const out = [];
	do {
		let b = n & 0x7f;
		n = Math.floor(n / 128);
		if (n) b |= 0x80;
		out.push(b);
	} while (n);
	return Uint8Array.from(out);
}

function customSection(name, payload) {
	const nm = new TextEncoder().encode(name);
	const body = [uleb(nm.length), nm, payload];
	const size = body.reduce((s, b) => s + b.length, 0);
	return [Uint8Array.of(0), uleb(size), ...body];
}

function stripUnkernelSections(wasm) {
	if (wasm.length < 8 || wasm[0] !== 0 || wasm[1] !== 0x61 || wasm[2] !== 0x73 || wasm[3] !== 0x6d)
		throw new Error("not a WebAssembly module");
	const parts = [wasm.subarray(0, 8)];
	let p = 8;
	const leb = () => {
		let v = 0, s = 1, c;
		do { c = wasm[p++]; v += (c & 0x7f) * s; s *= 128; } while (c & 0x80);
		return v;
	};
	while (p < wasm.length) {
		const start = p, id = wasm[p++], size = leb(), body = p;
		let name;
		if (id === 0) {
			const n = leb();
			name = new TextDecoder().decode(wasm.subarray(p, p + n));
		}
		p = body + size;
		if (!(id === 0 && name?.startsWith("unkernel."))) parts.push(wasm.subarray(start, p));
	}
	return parts;
}

function isWasmFile(filePath) {
	try {
		const buf = readFileSync(filePath);
		return buf.length >= 4 && buf[0] === 0 && buf[1] === 0x61 && buf[2] === 0x73 && buf[3] === 0x6d;
	} catch {
		return false;
	}
}

let cachedResourceDir = null;
function getClangResourceDir(clang) {
	if (cachedResourceDir !== null) return cachedResourceDir;
	try {
		cachedResourceDir = execFileSync(clang, ["--print-resource-dir"], {
			encoding: "utf8",
			stdio: ["ignore", "pipe", "ignore"],
		}).trim();
	} catch {
		cachedResourceDir = "";
	}
	return cachedResourceDir;
}

function runSubprocess(bin, args) {
	const r = spawnSync(bin, args, { stdio: "inherit" });
	if (r.error) throw r.error;
	return r.status ?? 1;
}

function filterLinkerFlags(rawFlags) {
	const out = [];
	let allowUndefined = false;
	for (let i = 0; i < rawFlags.length; i++) {
		const f = rawFlags[i];
		if (f === "--allow-undefined" || f === "--import-undefined") {
			allowUndefined = true;
			continue;
		}
		// Keep flags meaningful for wasm-ld -r
		if (f === "-r" || f === "--relocatable") {
			out.push("-r");
			continue;
		}
		if (f === "-L" || f === "-l" || f === "-u" || f === "--undefined") {
			if (i + 1 < rawFlags.length) out.push(f, rawFlags[++i]);
			continue;
		}
		if (f.startsWith("-L") || f.startsWith("-l") || f.startsWith("-u") ||
		    f.startsWith("--undefined=") || f.startsWith("--wrap=")) {
			out.push(f);
			continue;
		}
		if (f === "--wrap") {
			if (i + 1 < rawFlags.length) out.push(f, rawFlags[++i]);
			continue;
		}
		if (f === "--whole-archive" || f === "--no-whole-archive") {
			out.push(f);
			continue;
		}
		// Skip ELF-only two-argument flags
		if (f === "-z" || f === "-rpath" || f === "-rpath-link" || f === "-soname" ||
		    f === "-h" || f === "-Map" || f === "--version-script" || f === "--dynamic-list" ||
		    f === "--dynamic-linker" || f === "-dynamic-linker" || f === "-e" || f === "--entry" ||
		    f === "-T" || f === "--script" || f === "--auxiliary" || f === "-f" || f === "-m") {
			i++;
			continue;
		}
		// Skip ELF-only single-argument flags (--as-needed, --eh-frame-hdr, --build-id, etc.)
		if (f.startsWith("-")) continue;
		out.push(f);
	}
	return { flags: out, allowUndefined };
}

function linkUnikernel({ env, ldArgs, outPath, nostdlib, nostartfiles, nodefaultlibs, allowUndefined, relocatable }) {
	const { kernelDir, sysrootDir, wasmLd } = env;

	if (relocatable) {
		const code = runSubprocess(wasmLd, ["-mwasm64", "-r", ...ldArgs, "-o", outPath]);
		process.exit(code);
	}

	const kitJsonPath = path.join(kernelDir, "link-kit.json");
	if (!existsSync(kitJsonPath)) {
		console.error(`wasm64-unkernel-ld: unikernel link kit not found at ${kitJsonPath} (run: kernel/build.sh unikernel-base)`);
		process.exit(1);
	}
	const kit = JSON.parse(readFileSync(kitJsonPath, "utf8"));

	const relocInputs = [...ldArgs];
	if (!nostdlib) {
		if (!nostartfiles) {
			const crt0 = path.join(sysrootDir, "lib/crt0.o");
			if (!existsSync(crt0)) {
				console.error(`wasm64-unkernel-ld: crt0.o not found at ${crt0}`);
				process.exit(1);
			}
			relocInputs.unshift(crt0);
		}
		if (!nodefaultlibs) {
			relocInputs.push(`-L${path.join(sysrootDir, "lib")}`);
			relocInputs.push(path.join(sysrootDir, "lib/libc.a"));
			const compilerRt = path.join(sysrootDir, "lib/libcompiler_rt.a");
			if (existsSync(compilerRt)) relocInputs.push(compilerRt);
		}
	}

	const work = mkdtempSync(path.join(tmpdir(), "uk-ld-"));
	try {
		const appReloc = path.join(work, "app.o");
		const r1 = spawnSync(wasmLd, ["-mwasm64", "-r", ...relocInputs, "-o", appReloc], { stdio: "inherit" });
		if (r1.status !== 0) process.exit(r1.status ?? 1);

		const localized = localizeWasmObject(readFileSync(appReloc), new Set(["kw_unikernel_entry"]));

		if (!allowUndefined) {
			const missing = localized.strongUndefinedSyms.filter((s) => !ALLOWED_KERNEL_UNDEFS.has(s) && !s.startsWith("kw_sys_"));
			if (missing.length > 0) {
				for (const s of missing) {
					console.error(`wasm64-unkernel-ld: error: undefined symbol: ${s}`);
				}
				process.exit(1);
			}
		}

		if (!nostdlib && !nostartfiles && !localized.kept.includes("kw_unikernel_entry")) {
			console.error("wasm64-unkernel-ld: error: undefined symbol: kw_unikernel_entry (or main)");
			process.exit(1);
		}

		const appLocal = path.join(work, "app_local.o");
		writeFileSync(appLocal, localized.bytes);

		// Fast path for autoconf/cmake cross-compile link probes (`conftest`):
		// compilation, wasm-ld -r archive resolution, and strict undefined-symbol
		// checks already succeeded above. Write the validated wasm object (which
		// retains \0asm magic and all .rodata strings for AC_C_BIGENDIAN/etc.)
		// without repeating the 8 MiB vmlinux.o final link hundreds of times.
		const outBase = path.basename(outPath);
		const isConftestProbe = (outBase === "conftest" || outBase === "conftest.exe") &&
			process.env.KW_UK_FULL_CONFTEST !== "1";
		if (isConftestProbe) {
			mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
			writeFileSync(outPath, localized.bytes);
			try { chmodSync(outPath, 0o755); } catch {}
			return;
		}

		const extraLinkObjs = [appLocal];
		if (localized.strongUndefinedSyms.includes("__uk_run_user_ctors") || localized.ctorNames.length > 0) {
			const ctorsAsm = path.join(work, "ctors.S");
			const ctorsObj = path.join(work, "ctors.o");
			writeFileSync(ctorsAsm, generateUserCtorsAsm(localized.ctorNames));
			const rc = spawnSync(env.clang, ["--target=wasm64-unknown-unknown", "-c", ctorsAsm, "-o", ctorsObj], { stdio: "inherit" });
			if (rc.status !== 0) process.exit(rc.status ?? 1);
			extraLinkObjs.push(ctorsObj);
		}

		const rawWasm = path.join(work, "raw.wasm");
		const kernelInputs = kit.inputs.map((p) => (p.startsWith("-") || path.isAbsolute(p) ? p : path.join(kernelDir, p)));
		const ldsPath = path.isAbsolute(kit.lds) ? kit.lds : path.join(kernelDir, kit.lds);
		const r2 = spawnSync(wasmLd, [
			"-mwasm64",
			`--script=${ldsPath}`,
			...kit.flags,
			...kernelInputs,
			...extraLinkObjs,
			"-o", rawWasm,
		], { stdio: "inherit" });
		if (r2.status !== 0) process.exit(r2.status ?? 1);

		const rawBytes = new Uint8Array(readFileSync(rawWasm));
		const parts = stripUnkernelSections(rawBytes);
		const cmdline = process.env.KW_UK_CMDLINE ?? "console=hvc0 quiet";
		const memoryMiB = Number(process.env.KW_UK_MEM ?? "64") || 64;
		const net = process.env.KW_UK_NET === "1";
		const name = path.basename(outPath, path.extname(outPath)) || "unikernel";

		if (process.env.KW_UK_ROOTFS) {
			const rootfsDir = path.resolve(process.env.KW_UK_ROOTFS);
			const cpio = buildCpioFromDir(rootfsDir);
			parts.push(...customSection("unkernel.initrd", gzipSync(cpio, { level: 9 })));
		}

		parts.push(...customSection("unkernel.cmdline", new TextEncoder().encode(cmdline)));
		const meta = { version: 1, name, memoryMiB, net, cmdline };
		parts.push(...customSection("unkernel.unikernel", new TextEncoder().encode(JSON.stringify(meta))));

		const finalBytes = Buffer.concat(parts);
		mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
		const tmpOut = `${outPath}.uktmp.${process.pid}`;
		writeFileSync(tmpOut, finalBytes);
		renameSync(tmpOut, outPath);
		try { chmodSync(outPath, 0o755); } catch {}
	} finally {
		rmSync(work, { recursive: true, force: true });
	}
}

function handleCc(mode, rawArgv) {
	const env = resolveEnv();
	const argv = expandResponseFiles(rawArgv);
	const isCpp = mode === "c++";
	const compiler = isCpp ? env.clang.replace(/clang([^/]*)$/, "clang++$1") : env.clang;

	// Fast-path queries used by autoconf, CMake, Meson, and Nix cc-wrapper
	if (argv.includes("-dumpmachine")) {
		process.stdout.write(`${TARGET_TRIPLE}\n`);
		return;
	}
	if (argv.length === 1 && (argv[0] === "-v" || argv[0] === "--version" || argv[0] === "-dumpversion")) {
		process.exit(runSubprocess(compiler, argv));
	}
	if (argv.some((a) => a === "-print-search-dirs" || a === "--print-search-dirs" ||
		a === "-print-resource-dir" || a === "--print-resource-dir" ||
		a.startsWith("-print-prog-name=") || a.startsWith("--print-prog-name=") ||
		a.startsWith("-print-file-name=") || a.startsWith("--print-file-name="))) {
		process.exit(runSubprocess(compiler, [`--target=${CLANG_TARGET}`, ...argv]));
	}

	// Reject -shared so configure/libtool cleanly falls back to static libraries (.a)
	if (argv.includes("-shared")) {
		console.error("wasm64-unkernel-cc: error: shared libraries (-shared) are not supported; build static libraries");
		process.exit(1);
	}

	let compileOnly = false;
	let preprocessOnly = false;
	let relocatable = false;
	let nostdlib = false;
	let nostartfiles = false;
	let nodefaultlibs = false;
	let nostdinc = false;
	let outputPath = null;
	let explicitLang = null;
	let hasCustomExceptions = false;

	const compileFlags = [];
	const inputs = []; // { type: "src" | "obj" | "ldflag" | "wl", value, lang? }

	const TWO_ARG_COMPILE = new Set([
		"-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros",
		"-D", "-U", "-MT", "-MQ", "-MF", "-Xpreprocessor", "-Xclang", "-mllvm",
		"-target", "--target", "-isysroot", "--sysroot", "-B",
	]);
	const SKIP_SINGLE = new Set([
		"-fPIC", "-fpic", "-fPIE", "-fpie", "-pie", "-no-pie", "-nopie",
		"-rdynamic", "-export-dynamic", "-pthread", "-pthreads",
		"-static", "-static-libgcc", "-static-libstdc++", "-static-pie",
		"-m64", "-s", "-S_UNUSED", "-Bstatic", "-Bdynamic",
		"-Wl,--as-needed", "-Wl,--no-as-needed",
	]);

	for (let i = 0; i < argv.length; i++) {
		const a = argv[i];
		if (a === "-c" || a === "-S" || a === "-fsyntax-only") {
			compileOnly = true;
			compileFlags.push(a);
			continue;
		}
		if (a === "-E" || a === "-M" || a === "-MM") {
			compileOnly = true;
			preprocessOnly = true;
			compileFlags.push(a);
			continue;
		}
		if (a === "-r" || a === "--relocatable") {
			relocatable = true;
			continue;
		}
		if (a === "-o") {
			outputPath = argv[++i];
			continue;
		}
		if (a.startsWith("-o") && a.length > 2) {
			outputPath = a.slice(2);
			continue;
		}
		if (a === "-x") {
			explicitLang = argv[++i];
			compileFlags.push("-x", explicitLang);
			continue;
		}
		if (a === "-nostdlib") { nostdlib = true; continue; }
		if (a === "-nostartfiles") { nostartfiles = true; continue; }
		if (a === "-nodefaultlibs") { nodefaultlibs = true; continue; }
		if (a === "-nostdinc") { nostdinc = true; continue; }
		if (a === "-fwasm-exceptions" || a === "-fexceptions" || a === "-fno-exceptions") {
			hasCustomExceptions = true;
			compileFlags.push(a);
			continue;
		}
		if (SKIP_SINGLE.has(a) || a.startsWith("-fuse-ld=") || a.startsWith("-Wa,--noexecstack")) {
			continue;
		}
		if (a.startsWith("--target=")) continue;
		if (a === "-target" || a === "--target") { i++; continue; }
		if (a === "--sysroot" || a === "-isysroot") { i++; continue; }
		if (a.startsWith("--sysroot=")) continue;
		if (a.startsWith("-B") && a.length > 2) continue;
		if (a === "-B") { i++; continue; }
		if (a === "-L" || a === "-l" || a === "-u") {
			const val = argv[++i];
			inputs.push({ type: "ldflag", value: [a, val] });
			continue;
		}
		if (a.startsWith("-L") || a.startsWith("-l") || a.startsWith("-u")) {
			inputs.push({ type: "ldflag", value: [a] });
			continue;
		}
		if (a === "-Xlinker") {
			const val = argv[++i];
			if (val === "-r" || val === "--relocatable") relocatable = true;
			inputs.push({ type: "wl", value: [val] });
			continue;
		}
		if (a.startsWith("-Wl,")) {
			const parts = a.slice(4).split(",").filter(Boolean);
			if (parts.includes("-r") || parts.includes("--relocatable")) relocatable = true;
			inputs.push({ type: "wl", value: parts });
			continue;
		}
		if (a.startsWith("-Wp,")) {
			compileFlags.push(a);
			continue;
		}
		if (TWO_ARG_COMPILE.has(a)) {
			compileFlags.push(a, argv[++i]);
			continue;
		}
		if (a === "-" || !a.startsWith("-")) {
			const ext = a === "-" ? ".c" : path.extname(a).toLowerCase();
			if (a !== "-" && (ext === ".o" || ext === ".a" || ext === ".lo" || ext === ".obj")) {
				inputs.push({ type: "obj", value: a });
			} else {
				inputs.push({ type: "src", value: a, lang: explicitLang });
			}
			continue;
		}
		compileFlags.push(a);
	}

	const resDir = getClangResourceDir(compiler);
	// Honor Nix stdenv NIX_CFLAGS_COMPILE / NIX_LDFLAGS when invoked inside Nix builds
	const nixCflags = splitShellWords(
		`${process.env.NIX_CFLAGS_COMPILE ?? ""} ${process.env.NIX_CFLAGS_COMPILE_FOR_TARGET ?? ""}`,
	).filter((f) => !SKIP_SINGLE.has(f) && !f.startsWith("-fstack-protector") && !f.startsWith("-fzero-call-used-regs") && !f.startsWith("-fmacro-prefix-map="));
	const nixLdflagsRaw = splitShellWords(
		`${process.env.NIX_LDFLAGS ?? ""} ${process.env.NIX_LDFLAGS_FOR_TARGET ?? ""}`,
	);
	const nixLdFiltered = filterLinkerFlags(nixLdflagsRaw);

	const baseCompileFlags = [
		`--target=${CLANG_TARGET}`,
		...WASM_FEATURE_FLAGS,
		"-D__linux__=1",
		"-D__unix__=1",
		"-D__unkernel__=1",
		...(isCpp && !hasCustomExceptions ? ["-fno-exceptions"] : []),
		...nixCflags,
		...(!nostdinc ? [
			"-nostdinc",
			"-isystem", path.join(env.sysrootDir, "include"),
			...(resDir ? ["-isystem", path.join(resDir, "include")] : []),
		] : ["-nostdinc"]),
		"-Qunused-arguments",
	];

	if (compileOnly) {
		const args = [
			...baseCompileFlags,
			...compileFlags,
			...inputs.filter((x) => x.type === "src" || x.type === "obj").map((x) => x.value),
			...(outputPath ? ["-o", outputPath] : []),
		];
		process.exit(runSubprocess(compiler, args));
	}

	// No inputs at all (e.g. `cc -v` with extra flags)
	if (inputs.length === 0) {
		process.exit(runSubprocess(compiler, [...baseCompileFlags, ...compileFlags]));
	}

	// Compile any source files to temporary .o files, preserving exact input/library order
	const work = mkdtempSync(path.join(tmpdir(), "uk-cc-"));
	try {
		const ldArgs = [];
		let allowUndefined = nixLdFiltered.allowUndefined;
		let srcIdx = 0;
		let pendingWl = [];
		const flushWl = () => {
			if (!pendingWl.length) return;
			const filtered = filterLinkerFlags(pendingWl);
			if (filtered.allowUndefined) allowUndefined = true;
			ldArgs.push(...filtered.flags);
			pendingWl = [];
		};
		for (const item of inputs) {
			if (item.type === "wl") {
				pendingWl.push(...item.value);
				continue;
			}
			flushWl();
			if (item.type === "src") {
				const obj = path.join(work, `u${srcIdx++}.o`);
				const cArgs = [
					...baseCompileFlags,
					...compileFlags,
					"-c", item.value,
					"-o", obj,
				];
				const code = runSubprocess(compiler, cArgs);
				if (code !== 0) process.exit(code);
				ldArgs.push(obj);
			} else if (item.type === "obj") {
				ldArgs.push(item.value);
			} else if (item.type === "ldflag") {
				ldArgs.push(...item.value);
			}
		}
		flushWl();
		ldArgs.push(...nixLdFiltered.flags);

		const finalOut = outputPath ?? "a.out";
		linkUnikernel({
			env,
			ldArgs,
			outPath: finalOut,
			nostdlib,
			nostartfiles,
			nodefaultlibs,
			allowUndefined,
			relocatable,
		});
	} finally {
		rmSync(work, { recursive: true, force: true });
	}
}

function handleLd(rawArgv) {
	const env = resolveEnv();
	const argv = expandResponseFiles(rawArgv);
	if (argv.includes("-v") || argv.includes("--version")) {
		process.exit(runSubprocess(env.wasmLd, ["--version"]));
	}
	let outPath = "a.out";
	let relocatable = false;
	const rawFlags = [];
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i];
		if (a === "-o" || a === "--output") { outPath = argv[++i]; continue; }
		if (a.startsWith("--output=")) { outPath = a.slice(9); continue; }
		if (a === "-r" || a === "--relocatable") { relocatable = true; continue; }
		rawFlags.push(a);
	}
	const { flags, allowUndefined } = filterLinkerFlags(rawFlags);
	linkUnikernel({
		env,
		ldArgs: flags,
		outPath,
		nostdlib: true,
		nostartfiles: true,
		nodefaultlibs: true,
		allowUndefined,
		relocatable,
	});
}

function handleBinutil(toolName, rawArgv) {
	const env = resolveEnv();
	if (toolName === "strip") {
		// Never strip final .wasm unikernels (that would destroy unkernel.* custom sections).
		const args = expandResponseFiles(rawArgv);
		const files = args.filter((a) => !a.startsWith("-"));
		if (files.length && files.every((f) => isWasmFile(f))) return;
		const llvmStrip = findTool(["KW_UK_LLVM_STRIP"], [path.join(env.llvmBin, "llvm-strip"), "llvm-strip-22", "llvm-strip"], false);
		if (!llvmStrip) return;
		process.exit(runSubprocess(llvmStrip, args));
	}
	if (toolName === "pkg-config") {
		const pkgCfg = findTool(["KW_UK_PKG_CONFIG"], ["pkg-config", "pkgconf"]);
		const libdir = process.env.PKG_CONFIG_LIBDIR ?? path.join(env.sysrootDir, "lib/pkgconfig");
		const r = spawnSync(pkgCfg, ["--static", ...rawArgv], {
			stdio: "inherit",
			env: {
				...process.env,
				PKG_CONFIG_LIBDIR: libdir,
				PKG_CONFIG_PATH: process.env.PKG_CONFIG_PATH ?? "",
			},
		});
		process.exit(r.status ?? 1);
	}
	const llvmName = `llvm-${toolName}`;
	const bin = findTool(
		[`KW_UK_${toolName.toUpperCase()}`],
		[path.join(env.llvmBin, llvmName), `${llvmName}-22`, llvmName],
	);
	process.exit(runSubprocess(bin, rawArgv));
}

const mode = process.argv[2];
const rest = process.argv.slice(3);

try {
	if (mode === "cc" || mode === "c++") handleCc(mode, rest);
	else if (mode === "ld") handleLd(rest);
	else if (["ar", "ranlib", "nm", "strip", "objdump", "readelf", "pkg-config"].includes(mode)) {
		handleBinutil(mode, rest);
	} else {
		console.error("usage: driver.mjs <cc|c++|ld|ar|ranlib|nm|strip|objdump|readelf|pkg-config> [args...]");
		process.exit(2);
	}
} catch (e) {
	console.error(`wasm64-unkernel-${mode ?? "driver"}: ${e.message}`);
	process.exit(1);
}
