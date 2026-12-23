// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// A secondary CPU's thread in browsers (started by cpu.ts): run it
// (core/cpu.ts) with what the first message brings. It finds nothing
// through import.meta.url: in the package it runs from a Blob URL. The
// build bundles it into a module that imports nothing.

import { runCpu, type CpuInit, type CpuMessage } from "../core/cpu.ts";
import type { SharedProgMsg } from "../core/programs.ts";
import { errorText } from "../core/output.ts";

/** The dedicated worker's global (the page's tsconfig has no webworker lib). */
const scope = globalThis as unknown as {
	postMessage(msg: CpuMessage, transfer?: ArrayBuffer[]): void;
	addEventListener(type: "message", fn: (e: MessageEvent<unknown>) => void, opts?: { once?: boolean }): void;
};
scope.addEventListener("message", (e) => {
	const init = e.data as CpuInit;
	const post = (msg: CpuMessage, transfer?: ArrayBuffer[]) => scope.postMessage(msg, transfer);
	let progHandler: ((msg: SharedProgMsg) => void) | undefined;
	const queued: SharedProgMsg[] = [];
	scope.addEventListener("message", (ev) => {
		const msg = ev.data as SharedProgMsg;
		if (progHandler) progHandler(msg);
		else queued.push(msg);
	});
	const onProg = (fn: (msg: SharedProgMsg) => void) => {
		progHandler = fn;
		for (const msg of queued.splice(0)) fn(msg);
	};
	// runCpu() reports its own failures; this catches anything it did not
	// (a browser's worker reports no unhandled rejection to its owner).
	runCpu(init, { post, onProg }).catch((err: unknown) => post({ t: "fatal", msg: `CPU ${init.cpu}: ${errorText(err)}` }));
}, { once: true });
