// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Worker thread entrypoint for guest pure-wasm64 executables on Node (js/node/wasm64.ts).

import { parentPort } from "node:worker_threads";
import { serveWasm64Program } from "../core/wasm64-runtime.ts";
import type { W64FromWorker, W64ToWorker } from "../core/wasm64-protocol.ts";

const port = parentPort;
if (!port) throw new Error("unkernel: wasm64-entry runs only in a worker thread (js/node/wasm64.ts)");

serveWasm64Program({
	post: (m: W64FromWorker, transfer) => port.postMessage(m, transfer as never),
	onMessage: (fn) => port.on("message", (m: W64ToWorker) => fn(m)),
});
