// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Native wasm64 programs run from files (js/core/programs.ts, kernel arch/wasm/kernel/uk_exec.c):
// boots a kernel whose init (test/programs/init.c) runs programs that test the kernel from the inside
// and print a line for each test: test/programs/prog.c (processes, threads, signals, faults and
// memory) and test/programs/forks.c (fork(), arch/wasm/kernel/uk_fork.c).
//
//   UNKERNEL_TEST_PROGRAMS_KERNEL=programs.wasm node --test test/programs.test.ts
//
// rekernel builds that kernel (scripts/build-program-test.sh there): the init is linked into it and
// the programs are in its initramfs.

import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { createKernel, FileDisk } from "../js/node.ts";
import { buildExecveAdversarialBinaries, buildMmuModule } from "./mmu-wasm-builder.ts";

const kernel = path.resolve(process.env.UNKERNEL_TEST_PROGRAMS_KERNEL ?? "vendor/build/programs.wasm");
const skip = !existsSync(kernel) && `no ${kernel}`;

/** Boot, run `command`, a program of /bin with its arguments, and return the console's output. `disk` is a file that is /dev/wda. */
async function boot(command: string, cpus: number, worker: boolean, disk?: string, requireMmu?: boolean): Promise<string> {
	const decoder = new TextDecoder();
	const logs: string[] = [];
	let output = "";
	const vm = await createKernel({
		kernel, cpus, worker, memoryMiB: 256, requireMmu,
		disks: disk ? [worker ? { kind: "file", path: disk } : new FileDisk(disk)] : [],
		cmdline: `console=hvc0 quiet${cpus > 1 ? " kw.smp=boot" : ""} run=${command}`,
		log: (m) => logs.push(m),
		onOutput: (bytes) => { output += decoder.decode(bytes, { stream: true }); },
	});
	const result = await vm.exited;
	assert.equal(result.kind, "halt", `${JSON.stringify(result)}\n${output}\n${logs.join("\n")}`);
	if (process.env.UNKERNEL_TEST_VERBOSE) console.log(output, logs.join("\n"));
	return output.replaceAll("\r", "");
}

describe("native wasm64 programs", { skip, concurrency: true }, () => {
	for (const { name, cpus, worker } of [
		{ name: "one CPU", cpus: 1, worker: false },
		{ name: "one CPU in a worker", cpus: 1, worker: true },
		{ name: "4 CPUs", cpus: 4, worker: true },
	]) {
		for (const { what, command, tests } of [
			{ what: "run, misbehave and end alone", command: "prog suite", tests: 23 },
			{ what: "fork()", command: "forks suite", tests: 15 },
			{ what: "software MMU and CoW fork()", command: `mmu suite ${cpus}`, tests: 17 },
			{ what: "fork() with addresses of their own", command: "mmu-forks suite", tests: 15 },
			{ what: "interrupts of loops", command: "interrupts suite", tests: 7 },
		]) {
			it(`${what} (${name})`, async () => {
				const output = await boot(command, cpus, worker);
				const lines = output.split("\n");
				assert.deepEqual(lines.filter((l) => l.startsWith("not ok")), [], output);
				assert.ok(lines.filter((l) => l.startsWith("ok ")).length >= tests, output);
				assert.match(output, /^init: status 0 signal 0$/m);
			});
		}
		it(`keep what a running one wrote to a mapped file when the machine halts (${name})`, async (t) => {
			const dir = mkdtempSync(path.join(tmpdir(), "programs-"));
			t.after(() => rmSync(dir, { recursive: true }));
			const disk = path.join(dir, "disk.img");
			writeFileSync(disk, new Uint8Array(1 << 20));
			assert.match(await boot("prog leave-mapped /dev/wda", cpus, worker, disk), /^init: status 0 signal 0$/m);
			assert.equal(readFileSync(disk).subarray(4096, 4121).toString(), "written through a mapping");
		});
		it(`reject untrusted malicious and non-MMU binaries at execve() time under requireMmu (${name})`, async (t) => {
			const dir = mkdtempSync(path.join(tmpdir(), "programs-mmu-reject-"));
			t.after(() => rmSync(dir, { recursive: true }));
			const disk = path.join(dir, "untrusted.img");
			const bins = [
				...buildExecveAdversarialBinaries(),
				{ name: "stripped_non_mmu", bytes: buildMmuModule({ omitMmuSection: true }) },
			];
			const total = 4 + bins.reduce((acc, b) => acc + 4 + b.bytes.length, 0);
			const buf = new Uint8Array(Math.max(1 << 20, ((total + 4095) & ~4095)));
			const dv = new DataView(buf.buffer);
			let off = 0;
			dv.setUint32(off, bins.length, true);
			off += 4;
			for (const b of bins) {
				dv.setUint32(off, b.bytes.length, true);
				off += 4;
				buf.set(b.bytes, off);
				off += b.bytes.length;
			}
			writeFileSync(disk, buf);
			const output = await boot("mmu exec-reject /dev/wda", cpus, worker, disk, true);
			const lines = output.split("\n");
			assert.deepEqual(lines.filter((l) => l.startsWith("not ok")), [], output);
			assert.equal(lines.filter((l) => l.startsWith("ok exec_reject_")).length, bins.length, output);
			assert.match(output, /^init: status 0 signal 0$/m);
		});
	}
});
