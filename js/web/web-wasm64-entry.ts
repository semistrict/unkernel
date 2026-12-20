// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Web Worker entrypoint for guest pure-wasm64 programs in browsers (js/web/wasm64.ts).

import { serveWasm64Program } from "../core/wasm64-runtime.ts";
import type { W64FromWorker, W64ToWorker } from "../core/wasm64-protocol.ts";

const workerSelf = globalThis as unknown as {
	postMessage(m: W64FromWorker, transfer?: Transferable[]): void;
	addEventListener(type: "message", fn: (e: MessageEvent<W64ToWorker>) => void): void;
};

serveWasm64Program({
	post: (m, transfer) => workerSelf.postMessage(m, transfer ?? []),
	onMessage: (fn) => workerSelf.addEventListener("message", (e) => fn(e.data)),
});
