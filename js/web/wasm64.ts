// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Pure-wasm64 program workers in browsers (core/wasm64-exec.ts).

import type { Vsock } from "../core/vsock.ts";
import { serveWasm64ProgramsWith, type Wasm64ExecOptions, type Wasm64ExecServer } from "../core/wasm64-exec.ts";
import type { W64FromWorker, W64ProgramEndpoint } from "../core/wasm64-protocol.ts";

let blobUrl: string | undefined;

/** @internal Dist worker code inlined by obuild as a Blob URL. */
export function inlineWasm64Url(code: string): URL {
	blobUrl = URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
	return new URL(blobUrl);
}

export function spawnWebWasm64(): W64ProgramEndpoint {
	blobUrl = undefined;
	const w = new Worker(new URL("./web-wasm64-entry.ts", import.meta.url), { type: "module", name: "unkernel-wasm64" });
	const url = blobUrl as string | undefined;
	const revoke = () => {
		if (url) URL.revokeObjectURL(url);
	};
	w.addEventListener("message", revoke, { once: true });
	w.addEventListener("error", revoke, { once: true });
	let onExit: (() => void) | undefined;
	return {
		post: (msg, transfer) => w.postMessage(msg, transfer ?? []),
		listen(h) {
			onExit = h.exit;
			w.addEventListener("message", (e: MessageEvent<W64FromWorker>) => h.message(e.data));
			w.addEventListener("messageerror", () => h.error(new Error("kwwasm64: worker message could not be read")));
			w.addEventListener("error", (e) => {
				e.preventDefault();
				h.error(new Error(e.message || "kwwasm64: worker failed to start"));
			});
		},
		terminate: () => {
			w.terminate();
			const exit = onExit;
			onExit = undefined;
			exit?.();
		},
	};
}

/** Run guest pure-wasm64 Linux programs (kwwasm64, vsock port 1025) in browser Web Workers. */
export function serveWasm64Programs(vsock: Vsock, opts: Wasm64ExecOptions = {}): Wasm64ExecServer {
	return serveWasm64ProgramsWith(vsock, { ...opts, spawn: spawnWebWasm64 });
}
