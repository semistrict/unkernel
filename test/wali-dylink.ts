// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
// End-to-end verification of wasm64 dynamic linking (dylink.0) inside unkernel Linux:
//   - --pie executable linked against transitive --shared DSOs (app -> libmid.so -> libbase.so)
//   - Constructor ordering (leaves first, main last)
//   - Cross-DSO GOT.mem global data and __wasm_apply_data_relocs data relocations
//   - Cross-DSO GOT.func function pointer equality (&mid_add == mid_get_add())
//   - Both raw wasm64 AND Binaryen --fpcast-emu (including mismatched-signature cross-DSO indirect calls)
//   - Runtime dlopen("libplugin.so"), dlsym (func + data), dlopen(NULL), dlerror(), dlclose()
//   - Multi-threading on shared memory64 with independent per-thread __thread TLS in main + DSOs
//     and worker-thread inheritance of dlopen'd DSOs and table slots.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createKernel, nodeFs, serveWasiPrograms } from "../js/node.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distro = path.join(root, "vendor/build/distro/alpine.erofs");
const kwwasiBin = path.join(root, "vendor/build/kwwasi");
const clang = path.join(root, "vendor/toolchain/wasi-sdk/bin/clang");
const wasmLd = path.join(root, "vendor/toolchain/wasi-sdk/bin/wasm-ld");
const wasmOpt = path.join(root, "vendor/build/binaryen/bin/wasm-opt");
const outDir = path.join(root, "vendor/build/wali-dylink-test");
const rawDir = path.join(outDir, "raw");
const fpcastDir = path.join(outDir, "fpcast");

mkdirSync(rawDir, { recursive: true });
mkdirSync(fpcastDir, { recursive: true });

const libBaseSrc = `
int base_val = 40;
volatile int base_atomic = 0;
int ctor_log[16];
int ctor_count = 0;
__thread int base_tls = 100;

__attribute__((noinline))
void record_ctor(int id) {
	__asm__ volatile("" ::: "memory");
	if (ctor_count < 16) ctor_log[ctor_count++] = id;
}

__attribute__((constructor, noinline))
static void base_ctor(void) {
	__asm__ volatile("" ::: "memory");
	record_ctor(1);
	base_val += 2;
}

int base_fn(int x) { return x + base_val; }
int get_base_tls(void) { return base_tls; }
void set_base_tls(int v) { base_tls = v; }
int base_inc_atomic(void) { return __atomic_fetch_add(&base_atomic, 1, __ATOMIC_SEQ_CST); }
`;

const libMidSrc = `
extern int base_val;
extern void record_ctor(int id);
extern int base_fn(int x);
extern int app_callback(int x);

int *base_val_ptr = &base_val;

__attribute__((constructor))
static void mid_ctor(void) {
	record_ctor(2);
}

int mid_call_app(int x) {
	return app_callback(x) + 1;
}

int mid_add(int a, int b) {
	return base_fn(a) + b;
}

typedef int (*add_fn_t)(int, int);
add_fn_t mid_get_add(void) {
	return &mid_add;
}

int mid_read_via_reloc(void) {
	return *base_val_ptr;
}

double mid_fp(float f, double d) {
	return (double)f + d;
}
`;

const libPluginSrc = `
extern int base_val;
extern void record_ctor(int id);

int plugin_magic = 777;

__attribute__((constructor))
static void plugin_ctor(void) {
	record_ctor(4);
	plugin_magic = 888;
}

int plugin_mul(int a, int b) {
	return a * b + base_val;
}
`;

const appSrc = `
#include <stdint.h>
#include <stddef.h>

__attribute__((import_module("wali"), import_name("SYS_write")))
extern int64_t wali_write(int64_t fd, int64_t buf, int64_t len);
__attribute__((import_module("wali"), import_name("SYS_futex")))
extern int64_t wali_futex(int64_t uaddr, int64_t op, int64_t val, int64_t timeout, int64_t uaddr2, int64_t val3);
__attribute__((import_module("wali"), import_name("__proc_exit")))
extern void wali_exit(int32_t code);
__attribute__((import_module("wali"), import_name("__wasm_thread_spawn")))
extern int32_t wali_thread_spawn(int64_t fn, int64_t arg);
__attribute__((import_module("wali"), import_name("__wali_dlopen")))
extern int64_t wali_dlopen(int64_t path, int32_t flags);
__attribute__((import_module("wali"), import_name("__wali_dlsym")))
extern int64_t wali_dlsym(int64_t handle, int64_t sym);
__attribute__((import_module("wali"), import_name("__wali_dlclose")))
extern int32_t wali_dlclose(int64_t handle);
__attribute__((import_module("wali"), import_name("__wali_dlerror")))
extern int32_t wali_dlerror(int64_t buf, int32_t len);

extern int base_val;
extern volatile int base_atomic;
extern int ctor_log[16];
extern int ctor_count;
extern void record_ctor(int id);
extern int get_base_tls(void);
extern void set_base_tls(int v);
extern int base_inc_atomic(void);

extern int mid_add(int a, int b);
extern int mid_call_app(int x);
typedef int (*add_fn_t)(int, int);
extern add_fn_t mid_get_add(void);
extern int mid_read_via_reloc(void);
extern double mid_fp(float f, double d);

__thread int main_tls = 500;

__attribute__((visibility("default")))
int app_callback(int x) {
	return x * 3;
}

static void write_str(int fd, const char *s) {
	size_t n = 0;
	while (s[n]) n++;
	wali_write(fd, (int64_t)(uintptr_t)s, (int64_t)n);
}

static void fail(const char *msg) {
	write_str(2, "FAIL: ");
	write_str(2, msg);
	write_str(2, "\\n");
	wali_exit(1);
}

__attribute__((constructor))
static void app_ctor(void) {
	record_ctor(3);
}

typedef int (*plugin_mul_t)(int, int);
static plugin_mul_t g_plugin_mul = 0;

struct ThreadResult {
	int init_base_tls;
	int init_main_tls;
	int final_base_tls;
	int final_main_tls;
	int mid_res;
	int plugin_res;
	int backcall_res;
};

static struct ThreadResult g_results[3];
static volatile int g_done = 0;

__attribute__((visibility("default")))
void wasi_thread_start(int32_t tid, int64_t arg) {
	(void)tid;
	int idx = (int)arg;
	struct ThreadResult *r = &g_results[idx];
	r->init_base_tls = get_base_tls();
	r->init_main_tls = main_tls;
	set_base_tls(200 + idx);
	main_tls = 600 + idx;
	r->final_base_tls = get_base_tls();
	r->final_main_tls = main_tls;
	base_inc_atomic();
	r->mid_res = mid_add(idx, 1);
	r->plugin_res = g_plugin_mul(idx, 10);
	r->backcall_res = mid_call_app(idx);
	__atomic_fetch_add(&g_done, 1, __ATOMIC_SEQ_CST);
	wali_futex((int64_t)(uintptr_t)&g_done, 1 /* FUTEX_WAKE */, 1, 0, 0, 0);
}

__attribute__((visibility("default")))
void _start(void) {
	// 1. Constructor order: libbase (1) -> libmid (2) -> app (3)
	if (ctor_count != 3 || ctor_log[0] != 1 || ctor_log[1] != 2 || ctor_log[2] != 3) {
		fail("ctor order mismatch");
	}

	// 2. GOT.mem + cross-DSO data relocation
	if (base_val != 42) fail("base_val != 42");
	if (mid_read_via_reloc() != 42) fail("mid_read_via_reloc != 42");

	// 3. Direct cross-DSO call + circular back-call from libmid -> app
	if (mid_add(10, 5) != 57) fail("mid_add(10, 5) != 57");
	if (mid_call_app(7) != 22) fail("mid_call_app(7) != 22");

	// 4. Function pointer equality across DSOs (GOT.func)
	add_fn_t local_ptr = &mid_add;
	add_fn_t remote_ptr = mid_get_add();
	if (local_ptr == 0 || local_ptr != remote_ptr) fail("fn ptr equality failed");
	if (local_ptr(10, 5) != 57) fail("indirect local_ptr failed");
	if (remote_ptr(10, 5) != 57) fail("indirect remote_ptr failed");

	// 5. Float/double cross-DSO indirect call (tests fpcast thunk boxing)
	double (*fp_fn)(float, double) = &mid_fp;
	if (fp_fn(1.5f, 2.25) != 3.75) fail("mid_fp indirect failed");

#ifdef FPCAST_TEST
	// 6. Mismatched-signature indirect call across DSO (like GLib/GTK callbacks)
	typedef int (*extra_args_t)(int, int, int, int);
	extra_args_t wide = (extra_args_t)(uintptr_t)remote_ptr;
	if (wide(10, 5, 999, 888) != 57) fail("fpcast mismatched call failed");
#endif

	// 7. Runtime dlopen("libplugin.so") + constructor
	int64_t h = wali_dlopen((int64_t)(uintptr_t)"libplugin.so", 2 /* RTLD_NOW */);
	if (h <= 0) fail("dlopen libplugin.so failed");
	if (ctor_count != 4 || ctor_log[3] != 4) fail("plugin ctor did not run");

	// 8. dlsym data symbol
	int *magic_ptr = (int *)(uintptr_t)wali_dlsym(h, (int64_t)(uintptr_t)"plugin_magic");
	if (!magic_ptr || *magic_ptr != 888) fail("dlsym plugin_magic != 888");

	// 9. dlsym function symbol
	g_plugin_mul = (plugin_mul_t)(uintptr_t)wali_dlsym(h, (int64_t)(uintptr_t)"plugin_mul");
	if (!g_plugin_mul || g_plugin_mul(3, 4) != 54) fail("dlsym plugin_mul != 54");

#ifdef FPCAST_TEST
	typedef int (*plugin_wide_t)(int, int, int);
	plugin_wide_t pwide = (plugin_wide_t)(uintptr_t)g_plugin_mul;
	if (pwide(3, 4, 777) != 54) fail("fpcast dlsym mismatched call failed");
#endif

	// 10. dlopen(NULL) + global symbol lookup
	int64_t gh = wali_dlopen(0, 2);
	if (gh <= 0) fail("dlopen(NULL) failed");
	typedef int (*base_fn_t)(int);
	base_fn_t bf = (base_fn_t)(uintptr_t)wali_dlsym(gh, (int64_t)(uintptr_t)"base_fn");
	if (!bf || bf(8) != 50) fail("dlsym(NULL, base_fn) failed");

	// 11. Missing symbol + dlerror() clear semantics
	if (wali_dlsym(h, (int64_t)(uintptr_t)"no_such_symbol") != 0) fail("missing sym returned non-zero");
	char errbuf[128];
	if (wali_dlerror((int64_t)(uintptr_t)errbuf, sizeof(errbuf)) <= 0) fail("dlerror empty after failure");
	if (wali_dlerror((int64_t)(uintptr_t)errbuf, sizeof(errbuf)) != 0) fail("dlerror not cleared");

	// 12. dlclose
	if (wali_dlclose(h) != 0) fail("dlclose failed");

	// 13. Multi-threading + independent per-thread TLS across main + DSOs
	if (get_base_tls() != 100 || main_tls != 500) fail("main initial TLS wrong");
	set_base_tls(101);
	main_tls = 501;

	if (wali_thread_spawn(0, 1) < 0) fail("spawn thread 1 failed");
	if (wali_thread_spawn(0, 2) < 0) fail("spawn thread 2 failed");

	for (;;) {
		int cur = __atomic_load_n(&g_done, __ATOMIC_SEQ_CST);
		if (cur >= 2) break;
		wali_futex((int64_t)(uintptr_t)&g_done, 0 /* FUTEX_WAIT */, cur, 0, 0, 0);
	}

	if (get_base_tls() != 101 || main_tls != 501) fail("main TLS clobbered by worker");
	if (base_atomic != 2) fail("base_atomic != 2");
	for (int i = 1; i <= 2; i++) {
		if (g_results[i].init_base_tls != 100) fail("worker init_base_tls != 100");
		if (g_results[i].init_main_tls != 500) fail("worker init_main_tls != 500");
		if (g_results[i].final_base_tls != 200 + i) fail("worker final_base_tls wrong");
		if (g_results[i].final_main_tls != 600 + i) fail("worker final_main_tls wrong");
		if (g_results[i].mid_res != 42 + i + 1) fail("worker mid_res wrong");
		if (g_results[i].plugin_res != i * 10 + 42) fail("worker plugin_res wrong");
		if (g_results[i].backcall_res != i * 3 + 1) fail("worker backcall_res wrong");
	}

	write_str(1, "DYLINK_OK\\n");
	wali_exit(0);
}
`;

writeFileSync(path.join(outDir, "libbase.c"), libBaseSrc);
writeFileSync(path.join(outDir, "libmid.c"), libMidSrc);
writeFileSync(path.join(outDir, "libplugin.c"), libPluginSrc);
writeFileSync(path.join(outDir, "app.c"), appSrc);

const cflags = [
	"--target=wasm64-unknown-unknown",
	"-fPIC",
	"-fvisibility=default",
	"-matomics",
	"-mbulk-memory",
	"-msign-ext",
	"-mmutable-globals",
	"-mnontrapping-fptoint",
	"-msimd128",
	"-O2",
];

const tlsExports = [
	"--export-if-defined=__wasm_call_ctors",
	"--export-if-defined=__wasm_apply_data_relocs",
	"--export-if-defined=__wasm_init_tls",
	"--export-if-defined=__tls_size",
	"--export-if-defined=__tls_align",
];

const buildSuite = (dir: string, fpcast: boolean) => {
	const cc = (src: string, obj: string, extra: string[] = []) =>
		execFileSync(clang, [...cflags, ...extra, "-c", path.join(outDir, src), "-o", path.join(dir, obj)], { stdio: "inherit" });

	cc("libbase.c", "libbase.o");
	cc("libmid.c", "libmid.o");
	cc("libplugin.c", "libplugin.o");
	cc("app.c", "app.o", fpcast ? ["-DFPCAST_TEST"] : []);

	const sharedFlags = ["-mwasm64", "--experimental-pic", "--shared", "--shared-memory", "--import-memory", "--no-gc-sections", "--allow-undefined", ...tlsExports];
	execFileSync(wasmLd, [...sharedFlags, path.join(dir, "libbase.o"), "-o", path.join(dir, "libbase.so")], { stdio: "inherit" });
	execFileSync(wasmLd, [...sharedFlags, path.join(dir, "libmid.o"), path.join(dir, "libbase.so"), "-o", path.join(dir, "libmid.so")], { stdio: "inherit" });
	execFileSync(wasmLd, [...sharedFlags, path.join(dir, "libplugin.o"), path.join(dir, "libbase.so"), "-o", path.join(dir, "libplugin.so")], { stdio: "inherit" });
	execFileSync(wasmLd, [
		"-mwasm64",
		"--experimental-pic",
		"--pie",
		"--shared-memory",
		"--import-memory",
		"--export-dynamic",
		"--allow-undefined",
		"--entry=_start",
		...tlsExports,
		path.join(dir, "app.o"),
		path.join(dir, "libmid.so"),
		"-o",
		path.join(dir, "app.wasm"),
	], { stdio: "inherit" });

	if (fpcast) {
		for (const f of ["libbase.so", "libmid.so", "libplugin.so", "app.wasm"]) {
			const p = path.join(dir, f);
			execFileSync(wasmOpt, [
				"--fpcast-emu",
				"--pass-arg=max-func-params@40",
				"--enable-memory64",
				"--enable-threads",
				"--enable-bulk-memory",
				"--enable-sign-ext",
				"--enable-mutable-globals",
				"--enable-nontrapping-float-to-int",
				"--enable-simd",
				"--enable-reference-types",
				p,
				"-o",
				p,
			], { stdio: "inherit" });
		}
	}
	execFileSync("chmod", ["755", path.join(dir, "app.wasm")]);
};

buildSuite(rawDir, false);
buildSuite(fpcastDir, true);

if (!existsSync(distro)) throw new Error(`missing ${distro}`);
if (!existsSync(kwwasiBin)) throw new Error(`missing ${kwwasiBin}`);

const vm = await createKernel({
	distro,
	log: () => {},
	mounts: {
		"/mnt/dylink": { fs: nodeFs(outDir), readOnly: true },
		"/mnt/kw": { fs: nodeFs(path.dirname(kwwasiBin)), readOnly: true },
	},
});
const wasi = serveWasiPrograms(vm.vsock!, {
	log: (m) => process.stderr.write(`[wasi] ${m}\n`),
});

try {
	const r = await vm.exec("sh", ["-c", `
		set -e
		mkdir -p /usr/lib/kw
		cp /mnt/kw/kwwasi /usr/lib/kw/kwwasi
		chmod 755 /usr/lib/kw/kwwasi
		mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
		[ -e /proc/sys/fs/binfmt_misc/wasi ] || echo -n ':wasi:M::\\x00asm\\x01\\x00\\x00\\x00::/usr/lib/kw/kwwasi:P' > /proc/sys/fs/binfmt_misc/register

		OUT1=$(LD_LIBRARY_PATH=/mnt/dylink/raw /mnt/dylink/raw/app.wasm)
		OUT1B=$(LD_LIBRARY_PATH=/mnt/dylink/raw /mnt/dylink/raw/app.wasm)
		echo "RAW=$OUT1/$OUT1B"
		OUT2=$(LD_LIBRARY_PATH=/mnt/dylink/fpcast /mnt/dylink/fpcast/app.wasm)
		OUT2B=$(LD_LIBRARY_PATH=/mnt/dylink/fpcast /mnt/dylink/fpcast/app.wasm)
		echo "FPCAST=$OUT2/$OUT2B"
	`], { user: "root" });
	console.log(`exit=${r.exitCode} dsoCached=${wasi.stats.dsoCached} dsoHits=${wasi.stats.dsoHits}\nstdout:\n${r.stdout.trim()}\nstderr:\n${r.stderr.trim()}`);
	assert.equal(r.exitCode, 0, `dylink test failed: ${r.stderr}`);
	assert.equal(r.stdout.trim(), "RAW=DYLINK_OK/DYLINK_OK\nFPCAST=DYLINK_OK/DYLINK_OK");
	assert.ok(wasi.stats.dsoCached >= 6, `expected >= 6 cached DSOs, got ${wasi.stats.dsoCached}`);
	assert.ok(wasi.stats.dsoHits >= 4, `expected >= 4 cross-process DSO cache hits, got ${wasi.stats.dsoHits}`);
	console.log("WASM64 DYLINK.0 END-TO-END TEST PASSED (RAW + FPCAST-EMU + DLOPEN + THREADS/TLS + DSO CACHE)!");
} finally {
	wasi.close();
	await vm.stop();
}
