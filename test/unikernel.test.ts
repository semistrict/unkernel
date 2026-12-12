// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Tests for building and running native wasm64 Linux unikernels (no kwemu).

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { buildCpioFromDir, buildUnikernel } from "../unikernel/tools/build.ts";
import { buildNativeUnikernel } from "../unikernel/tools/native.ts";
import { generateHtmlStandalone, generateNodeStandalone } from "../unikernel/tools/standalone.ts";
import { wrapUnikernelBinary } from "../unikernel/tools/wrap.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const kitDir = path.resolve(
	process.env.KW_UNIKERNEL_OUT
		?? path.join(process.env.KW_BUILD ?? path.join(root, "vendor/build"), "unikernel"),
);
const hasKit = existsSync(path.join(kitDir, "kernel/link-kit.json"))
	&& existsSync(path.join(kitDir, "sysroot/lib/libc.a"));

describe("unikernel tooling", () => {
	it("buildCpioFromDir produces deterministic SVR4 newc archives", () => {
		const dir = mkdtempSync(path.join(tmpdir(), "uk-cpio-"));
		try {
			mkdirSync(path.join(dir, "app"), { recursive: true });
			writeFileSync(path.join(dir, "app/hello.txt"), "hello cpio\n");
			const a = buildCpioFromDir(dir);
			const b = buildCpioFromDir(dir);
			assert.deepEqual(a, b);
			const text = Buffer.from(a).toString("latin1");
			assert.match(text, /^070701/);
			assert.ok(text.includes("app/hello.txt"));
			assert.ok(text.includes("hello cpio\n"));
			assert.ok(text.includes("TRAILER!!!"));
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("generates valid standalone Node and HTML wrappers", () => {
		const mjs = generateNodeStandalone({ wasmFile: "app.wasm", name: "app", memoryMiB: 64 });
		assert.ok(mjs.startsWith("#!/usr/bin/env node\n"));
		assert.ok(mjs.includes('address: "i64"'));
		assert.ok(mjs.includes("./app.wasm"));

		const html = generateHtmlStandalone({ wasmFile: "app.wasm", name: "app", memoryMiB: 64 });
		assert.ok(html.includes("<!doctype html>"));
		assert.ok(html.includes("./app.wasm"));
	});
});

describe("native wasm64 unikernels (e2e)", { skip: !hasKit && "no unikernel-base kit (run kernel/build.sh unikernel-base)" }, () => {
	it("builds and runs C hello unikernel via unkernel CLI, standalone .mjs, and --single-file", () => {
		const out = mkdtempSync(path.join(tmpdir(), "uk-e2e-hello-"));
		try {
			const wasmPath = path.join(out, "hello.wasm");
			const r = buildUnikernel({
				name: "hello",
				sources: [path.join(root, "unikernel/examples/hello/hello.c")],
				env: { GREETING: "hi-wasm64" },
				output: wasmPath,
				wrapper: "both",
			});
			assert.ok(r.wasmBytes > 1_000_000);
			assert.ok(r.localizedSymbols > 50);
			assert.ok(r.nodeWrapperPath && existsSync(r.nodeWrapperPath));
			assert.ok(r.htmlWrapperPath && existsSync(r.htmlWrapperPath));

			// Run standalone .mjs with forwarded args
			const stdout = execFileSync(process.execPath, [r.nodeWrapperPath!, "--", "alpha", "beta"], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.match(stdout, /hello from wasm64 unikernel on Linux 7\.3\.\d+\+? \(wasm64\)/);
			assert.ok(stdout.includes("pid=1 argc=3 argv[0]=unikernel argv[1]=alpha argv[2]=beta"));
			assert.ok(stdout.includes("GREETING=hi-wasm64"));
			assert.ok(stdout.includes("heap_checksum=11796480"));

			// Verify exact exit code propagation via unkernel CLI
			let exitCode = 0;
			try {
				execFileSync(process.execPath, [path.join(root, "js/cli.ts"), wasmPath, "--", "--exit", "37"], {
					encoding: "utf8",
					timeout: 30_000,
				});
			} catch (e) {
				exitCode = (e as { status?: number }).status ?? -1;
			}
			assert.equal(exitCode, 37);

			// Single-file embedded runner works after deleting .wasm
			const sfWasm = path.join(out, "hello-sf.wasm");
			const sf = buildUnikernel({
				name: "hello-sf",
				sources: [path.join(root, "unikernel/examples/hello/hello.c")],
				output: sfWasm,
				wrapper: "node",
				singleFile: true,
			});
			rmSync(sfWasm);
			const sfOut = execFileSync(process.execPath, [sf.nodeWrapperPath!, "--", "sf-arg"], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.ok(sfOut.includes("argv[1]=sf-arg"));
		} finally {
			rmSync(out, { recursive: true, force: true });
		}
	});

	it("builds and runs from unikernel.json manifest via CLI", () => {
		const out = mkdtempSync(path.join(tmpdir(), "uk-e2e-manifest-"));
		try {
			const wasmPath = path.join(out, "manifest.wasm");
			execFileSync(process.execPath, [
				path.join(root, "js/cli.ts"),
				"build",
				path.join(root, "unikernel/examples/hello/unikernel.json"),
				"-o", wasmPath,
			], { encoding: "utf8", timeout: 30_000 });
			const mjsPath = path.join(out, "manifest.mjs");
			const stdout = execFileSync(process.execPath, [mjsPath], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.ok(stdout.includes("GREETING=from-manifest"));
			assert.ok(stdout.includes("argv[1]=manifest-arg"));
		} finally {
			rmSync(out, { recursive: true, force: true });
		}
	});

	it("builds and runs fs unikernel with embedded --rootfs, procfs, and tmpfs", () => {
		const out = mkdtempSync(path.join(tmpdir(), "uk-e2e-fs-"));
		try {
			const r = buildUnikernel({
				name: "fs",
				sources: [path.join(root, "unikernel/examples/fs/fs.c")],
				rootfs: path.join(root, "unikernel/examples/fs/rootfs"),
				output: path.join(out, "fs.wasm"),
				wrapper: "node",
			});
			assert.ok(r.initrdBytes > 0);
			const stdout = execFileSync(process.execPath, [r.nodeWrapperPath!], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.ok(stdout.includes("/proc/version=Linux version "));
			assert.ok(stdout.includes("/app/message.txt=hello from embedded initramfs rootfs!"));
			assert.ok(stdout.includes("/tmp/unikernel-test.txt=tmpfs works natively in wasm64"));
		} finally {
			rmSync(out, { recursive: true, force: true });
		}
	});

	it("builds and runs multi-threaded pthreads + mutex + condvar + futex unikernel", () => {
		const out = mkdtempSync(path.join(tmpdir(), "uk-e2e-threads-"));
		try {
			const r = buildUnikernel({
				name: "threads",
				sources: [path.join(root, "unikernel/examples/threads/threads.c")],
				output: path.join(out, "threads.wasm"),
				wrapper: "node",
			});
			const stdout = execFileSync(process.execPath, [r.nodeWrapperPath!], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.ok(stdout.includes("threads=4 counter=20000 expected=20000 ret_sum=60"));
		} finally {
			rmSync(out, { recursive: true, force: true });
		}
	});

	it("builds and runs Linux TCP/IP + epoll HTTP server/client unikernel", () => {
		const out = mkdtempSync(path.join(tmpdir(), "uk-e2e-http-"));
		try {
			const r = buildUnikernel({
				name: "http",
				sources: [path.join(root, "unikernel/examples/http/http.c")],
				net: true,
				output: path.join(out, "http.wasm"),
				wrapper: "node",
			});
			const stdout = execFileSync(process.execPath, [r.nodeWrapperPath!], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.ok(stdout.includes("http_body=hello from wasm64 linux tcp"));
		} finally {
			rmSync(out, { recursive: true, force: true });
		}
	});

	it("builds and runs freestanding Zig wasm64 unikernel", () => {
		const out = mkdtempSync(path.join(tmpdir(), "uk-e2e-zig-"));
		try {
			const r = buildUnikernel({
				name: "zig-hello",
				sources: [path.join(root, "unikernel/examples/zig-hello/main.zig")],
				output: path.join(out, "zig-hello.wasm"),
				wrapper: "node",
			});
			const stdout = execFileSync(process.execPath, [r.nodeWrapperPath!, "--", "z1", "z2"], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.ok(stdout.includes("hello from native Zig wasm64 unikernel!"));
			assert.ok(stdout.includes("arg: z1"));
			assert.ok(stdout.includes("arg: z2"));
		} finally {
			rmSync(out, { recursive: true, force: true });
		}
	});

	it("builds and runs Wasm 3.0 EH setjmp/longjmp/sigsetjmp across nested frames and pthreads", () => {
		const out = mkdtempSync(path.join(tmpdir(), "uk-e2e-sjlj-"));
		try {
			const r = buildUnikernel({
				name: "sjlj",
				sources: [path.join(root, "unikernel/examples/sjlj/sjlj.c")],
				output: path.join(out, "sjlj.wasm"),
				wrapper: "node",
			});
			const stdout = execFileSync(process.execPath, [r.nodeWrapperPath!], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.ok(stdout.includes("sjlj ok: nested=1 sigsetjmp=1 threads_total=560"));
		} finally {
			rmSync(out, { recursive: true, force: true });
		}
	});

	it("runs deferred __attribute__((constructor)), SIMD128, tail-call, and /dev devtmpfs", () => {
		const out = mkdtempSync(path.join(tmpdir(), "uk-e2e-features-"));
		try {
			const src = path.join(out, "features.c");
			writeFileSync(src, `
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/stat.h>
#include <wasm_simd128.h>

static int ctor_pid = -1;
static char *ctor_msg = NULL;
__attribute__((section(".CustomSection"))) static volatile uint64_t custom_sec_magic = 0x1122334455667788ULL;

__attribute__((constructor))
static void my_ctor(void) {
	ctor_pid = getpid();
	ctor_msg = malloc(32);
	snprintf(ctor_msg, 32, "ctor_pid=%d", ctor_pid);
}

__attribute__((noinline))
static int tail_sum(int n, int acc) {
	if (n == 0) return acc;
	__attribute__((musttail)) return tail_sum(n - 1, acc + n);
}

int main(void) {
	uint32_t a[8] = {1,2,3,4,5,6,7,8};
	v128_t v = wasm_i32x4_add(wasm_v128_load(&a[0]), wasm_v128_load(&a[4]));
	uint32_t s = wasm_i32x4_extract_lane(v, 0) + wasm_i32x4_extract_lane(v, 1)
		+ wasm_i32x4_extract_lane(v, 2) + wasm_i32x4_extract_lane(v, 3);
	struct stat st;
	int dev_ok = stat("/dev/urandom", &st) == 0 && stat("/dev/null", &st) == 0;
	int custom_ok = custom_sec_magic == 0x1122334455667788ULL;
	printf("%s simd=%u tail=%d dev=%d custom=%d\\n", ctor_msg ? ctor_msg : "null", s, tail_sum(50000, 0), dev_ok, custom_ok);
	return (ctor_pid == 1 && s == 36 && dev_ok && custom_ok) ? 0 : 1;
}
`);
			const r = buildUnikernel({
				name: "features",
				sources: [src],
				output: path.join(out, "features.wasm"),
				wrapper: "node",
			});
			const stdout = execFileSync(process.execPath, [r.nodeWrapperPath!], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.ok(stdout.includes("ctor_pid=1 simd=36 tail=1250025000 dev=1 custom=1"));
		} finally {
			rmSync(out, { recursive: true, force: true });
		}
	});

	it("drop-in wasm64-unkernel-cc toolchain builds static libs, 3-arg main, wraps rootfs, and rejects undefined symbols", () => {
		const out = mkdtempSync(path.join(tmpdir(), "uk-e2e-tc-"));
		const tcBin = path.join(root, "unikernel/toolchain/bin");
		const cc = path.join(tcBin, "wasm64-unkernel-cc");
		const ar = path.join(tcBin, "wasm64-unkernel-ar");
		const ranlib = path.join(tcBin, "wasm64-unkernel-ranlib");
		const strip = path.join(tcBin, "wasm64-unkernel-strip");
		try {
			const machine = execFileSync(cc, ["-dumpmachine"], { encoding: "utf8" }).trim();
			assert.equal(machine, "wasm64-unknown-linux-musl");

			const libSrc = path.join(out, "mylib.c");
			const mainSrc = path.join(out, "main.c");
			writeFileSync(libSrc, `
#include <linux/limits.h>
#include <stdatomic.h>
int mylib_val(int x) {
	_Atomic int v = x;
	atomic_fetch_add(&v, PATH_MAX / 1024);
	return atomic_load(&v);
}
`);
			writeFileSync(mainSrc, `
#include <stdio.h>
#include <stdlib.h>
#ifndef __linux__
#error "__linux__ must be defined"
#endif
extern int mylib_val(int x);
int main(int argc, char **argv, char **envp) {
	int nenv = 0;
	while (envp && envp[nenv]) nenv++;
	printf("val=%d argc=%d has_env=%d foo=%s\\n", mylib_val(38), argc, nenv > 0, getenv("FOO") ? getenv("FOO") : "none");
	return 0;
}
`);
			execFileSync(cc, ["-O2", "-fPIC", "-pthread", "-c", libSrc, "-o", path.join(out, "mylib.o")], { timeout: 15_000 });
			execFileSync(ar, ["rcs", path.join(out, "libmylib.a"), path.join(out, "mylib.o")], { timeout: 15_000 });
			execFileSync(ranlib, [path.join(out, "libmylib.a")], { timeout: 15_000 });

			const rawBin = path.join(out, "myapp");
			execFileSync(cc, [
				"-O2", "-Wl,--as-needed", "-Wl,-rpath", "-Wl,/nonexistent/lib",
				mainSrc, `-L${out}`, "-lmylib", "-lm", "-lpthread", "-o", rawBin,
			], { timeout: 15_000 });
			execFileSync(strip, [rawBin], { timeout: 15_000 });

			const wrapped = wrapUnikernelBinary({
				input: rawBin,
				output: path.join(out, "wrapped.wasm"),
				env: { FOO: "bar" },
				wrapper: "node",
			});
			const stdout = execFileSync(process.execPath, [wrapped.nodeWrapperPath!, "--", "x"], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.ok(stdout.includes("val=42 argc=2 has_env=1 foo=bar"));

			// Undefined symbol probe (configure AC_CHECK_FUNCS behavior) must fail cleanly
			const missSrc = path.join(out, "miss.c");
			writeFileSync(missSrc, "extern void nonexistent_probe_sym(void); int main(void) { nonexistent_probe_sym(); return 0; }\n");
			assert.throws(() => {
				execFileSync(cc, [missSrc, "-o", path.join(out, "miss")], { stdio: "pipe", timeout: 15_000 });
			});

			// -shared must fail cleanly so autotools falls back to static libs
			assert.throws(() => {
				execFileSync(cc, ["-shared", libSrc, "-o", path.join(out, "libmylib.so")], { stdio: "pipe", timeout: 15_000 });
			});
		} finally {
			rmSync(out, { recursive: true, force: true });
		}
	});

	it("compiles a wasm64 unikernel with pthreads, Wasm EH SJLJ, tail-call, and embedded rootfs into a standalone native binary via wasm2c", async () => {
		const out = mkdtempSync(path.join(tmpdir(), "uk-e2e-native-"));
		try {
			const rootfs = path.join(out, "rootfs");
			mkdirSync(path.join(rootfs, "etc"), { recursive: true });
			writeFileSync(path.join(rootfs, "etc/greeting"), "hello from embedded native initrd\n");

			const src = path.join(out, "app.c");
			writeFileSync(src, `
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>
#include <pthread.h>

static void *worker(void *arg) {
	int id = *(int *)arg;
	jmp_buf jb;
	volatile int jumped = 0;
	if (setjmp(jb) == 0) {
		longjmp(jb, id + 10);
	} else {
		jumped = id + 10;
	}
	return (void *)(long)jumped;
}

int main(int argc, char **argv) {
	FILE *f = fopen("/etc/greeting", "r");
	char buf[128] = {0};
	if (f) { fgets(buf, sizeof(buf), f); fclose(f); }
	pthread_t th[4];
	int ids[4] = {1, 2, 3, 4};
	long sum = 0;
	for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, worker, &ids[i]);
	for (int i = 0; i < 4; i++) { void *r = NULL; pthread_join(th[i], &r); sum += (long)r; }
	printf("native_ok sum=%ld env=%s arg1=%s msg=%s",
		sum, getenv("UK_TEST") ? getenv("UK_TEST") : "none",
		argc > 1 ? argv[1] : "none", buf);
	return 0;
}
`);
			const built = buildUnikernel({
				name: "native-test",
				sources: [src],
				rootfs,
				output: path.join(out, "app.wasm"),
				wrapper: "none",
			});
			const binPath = path.join(out, "app-native");
			const nr = await buildNativeUnikernel({
				input: built.wasmPath,
				output: binPath,
				opt: "O2",
			});
			assert.ok(nr.binaryBytes > 0);
			// Delete the .wasm before running to prove the binary is 100% self-contained
			rmSync(built.wasmPath);

			const stdout = execFileSync(binPath, ["--env", "UK_TEST=yes", "--", "ping"], {
				encoding: "utf8",
				timeout: 30_000,
			});
			assert.ok(stdout.includes("native_ok sum=50 env=yes arg1=ping msg=hello from embedded native initrd"),
				`unexpected stdout: ${stdout}`);
		} finally {
			rmSync(out, { recursive: true, force: true });
		}
	});
});
