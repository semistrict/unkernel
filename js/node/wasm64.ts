// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Pure-wasm64 program workers on Node (core/wasm64-exec.ts).

import { Worker } from "node:worker_threads";
import type { Vsock } from "../core/vsock.ts";
import { serveWasm64ProgramsWith, type Wasm64ExecOptions, type Wasm64ExecServer } from "../core/wasm64-exec.ts";
import type { W64FromWorker, W64ProgramEndpoint } from "../core/wasm64-protocol.ts";

export function spawnNodeWasm64(): W64ProgramEndpoint {
	const w = new Worker(new URL("./wasm64-entry.ts", import.meta.url), { name: "unkernel-wasm64" });
	return {
		post: (msg, transfer) => w.postMessage(msg, transfer as never),
		listen(h) {
			w.on("message", (m: W64FromWorker) => h.message(m));
			w.on("error", h.error);
			w.on("exit", () => h.exit());
			w.unref();
		},
		terminate: () => void w.terminate(),
	};
}

/** Run guest pure-wasm64 Linux programs (kwwasm64, vsock port 1025) on this Node host. */
export function serveWasm64Programs(vsock: Vsock, opts: Wasm64ExecOptions = {}): Wasm64ExecServer {
	return serveWasm64ProgramsWith(vsock, { ...opts, spawn: spawnNodeWasm64 });
}
