// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Worker thread entrypoint for guest host-JS programs on Node (js/node/js.ts).

import process from "node:process";
import { parentPort } from "node:worker_threads";
import { serveJsProgram } from "../core/js-runtime.ts";
import type { JsFromWorker, JsToWorker } from "../core/js-protocol.ts";

const port = parentPort;
if (!port) throw new Error("unkernel: js-entry runs only in a worker thread (js/node/js.ts)");

serveJsProgram({
	post: (m: JsFromWorker, transfer) => port.postMessage(m, transfer as never),
	onMessage: (fn) => port.on("message", (m: JsToWorker) => fn(m)),
	onUncaught: (fn) => {
		process.on("uncaughtException", (error) => fn(error));
		process.on("unhandledRejection", fn);
	},
});
