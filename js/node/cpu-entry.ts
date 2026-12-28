// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// A secondary CPU's thread on Node (started by cpu.ts): run it
// (core/cpu.ts) with what the first message brings. It reads the disks
// that name a file descriptor itself (block.ts, F_ANY_CPU).

import { parentPort } from "node:worker_threads";
import { runCpu, type CpuInit } from "../core/cpu.ts";
import type { SharedProgMsg } from "../core/programs.ts";
import { readFd } from "./fd-read.ts";

const port = parentPort;
if (!port) throw new Error("unkernel: a CPU runs only in a worker thread (cpu.ts)");
port.once("message", (init: CpuInit) => {
	let progHandler: ((msg: SharedProgMsg) => void) | undefined;
	const queued: SharedProgMsg[] = [];
	port.on("message", (msg: SharedProgMsg) => {
		if (progHandler) progHandler(msg);
		else queued.push(msg);
	});
	const onProg = (fn: (msg: SharedProgMsg) => void) => {
		progHandler = fn;
		for (const msg of queued.splice(0)) fn(msg);
	};
	void runCpu(init, { post: (msg, transfer) => port.postMessage(msg, transfer), onProg }, {
		openDirectRead: (spec) => (spec.kind === "fd" ? (off, views) => readFd(spec.fd, off, views) : undefined),
	});
});
