// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Web Worker entrypoint for guest host-JS programs in browsers (js/web/js.ts).

import { serveJsProgram } from "../core/js-runtime.ts";
import type { JsFromWorker, JsToWorker } from "../core/js-protocol.ts";

const workerSelf = globalThis as unknown as {
	postMessage(m: JsFromWorker, transfer?: Transferable[]): void;
	addEventListener(type: "message", fn: (e: MessageEvent<JsToWorker>) => void): void;
};

serveJsProgram({
	post: (m, transfer) => workerSelf.postMessage(m, transfer ?? []),
	onMessage: (fn) => workerSelf.addEventListener("message", (e) => fn(e.data)),
});
