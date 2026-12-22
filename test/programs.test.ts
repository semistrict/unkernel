// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Native wasm64 programs run from files (js/core/programs.ts, kernel arch/wasm/kernel/uk_exec.c):
// boots a kernel whose init (test/programs/init.c) runs test/programs/prog.c, a program that tests
// processes, threads, signals, faults and memory from the inside and prints a line for each.
//
//   UNKERNEL_TEST_PROGRAMS_KERNEL=programs.wasm node --test test/programs.test.ts
//
// rekernel builds that kernel (scripts/build-program-test.sh there): the init is linked into it and
// the program is in its initramfs.

import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { createKernel } from "../js/node.ts";

const kernel = path.resolve(process.env.UNKERNEL_TEST_PROGRAMS_KERNEL ?? "vendor/build/programs.wasm");
const skip = !existsSync(kernel) && `no ${kernel}`;

/** Boot, run `prog ...args` and return the console's output. */
async function boot(args: string, cpus: number, worker: boolean): Promise<string> {
	const decoder = new TextDecoder();
	const logs: string[] = [];
	let output = "";
	const vm = await createKernel({
		kernel, cpus, worker, memoryMiB: 256,
		cmdline: `console=hvc0 quiet prog=${args}`,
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
		it(`run, misbehave and end alone (${name})`, async () => {
			const output = await boot("suite", cpus, worker);
			const lines = output.split("\n");
			assert.deepEqual(lines.filter((l) => l.startsWith("not ok")), [], output);
			assert.ok(lines.filter((l) => l.startsWith("ok ")).length >= 22, output);
			assert.match(output, /^init: status 0 signal 0$/m);
		});
	}
});
