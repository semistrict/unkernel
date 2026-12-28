// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Host-JS program workers on Node (core/js-exec.ts): each guest JS process runs
// in an isolated worker_threads Worker executing js-entry.ts.

import { readFile } from "node:fs/promises";
import { Worker } from "node:worker_threads";
import type { Vsock } from "../core/vsock.ts";
import { serveJsProgramsWith, type JsExecOptions, type JsExecServer } from "../core/js-exec.ts";
import type { JsFromWorker, JsProgramEndpoint } from "../core/js-protocol.ts";

let sqliteModulePromise: Promise<WebAssembly.Module | undefined> | undefined;

async function loadNodeSqliteModule(): Promise<WebAssembly.Module | undefined> {
	return (sqliteModulePromise ??= (async () => {
		for (const candidate of [
			new URL("./sqlite3.wasm", import.meta.url),
			new URL("../sqlite3.wasm", import.meta.url),
			new URL("../core/node-shim/sqlite3.wasm", import.meta.url),
		]) {
			try {
				const bytes = await readFile(candidate);
				return await WebAssembly.compile(bytes);
			} catch {
				// try next location
			}
		}
		return undefined;
	})());
}

export function spawnNodeJs(): JsProgramEndpoint {
	// Pass an empty env so host process.env secrets/tokens are never inherited by guest JS workers.
	const w = new Worker(new URL("./js-entry.ts", import.meta.url), { name: "unkernel-js", env: {} });
	return {
		post: (msg, transfer) => w.postMessage(msg, transfer as never),
		listen(h) {
			w.on("message", (m: JsFromWorker) => h.message(m));
			w.on("error", h.error);
			w.on("exit", () => h.exit());
			w.unref();
		},
		terminate: () => void w.terminate(),
	};
}

let tlsModulePromise: Promise<WebAssembly.Module | undefined> | undefined;

async function loadNodeTlsModule(): Promise<WebAssembly.Module | undefined> {
	return (tlsModulePromise ??= (async () => {
		for (const candidate of [
			new URL("./kw_tls.wasm", import.meta.url),
			new URL("../kw_tls.wasm", import.meta.url),
			new URL("../core/node-shim/kw_tls.wasm", import.meta.url),
		]) {
			try {
				const bytes = await readFile(candidate);
				return await WebAssembly.compile(bytes);
			} catch {
				// try next location
			}
		}
		return undefined;
	})());
}

/**
 * Run guest JS/Node programs (kwjs, vsock port 1023) on this Node host, each in a worker thread.
 *
 * SECURITY: Host JS execution runs outside the guest sandbox (JS constructor wrapping is
 * defense-in-depth, not a security boundary). Enable for trusted guests only.
 */
export function serveJsPrograms(vsock: Vsock, opts: JsExecOptions = {}): JsExecServer {
	return serveJsProgramsWith(vsock, { ...opts, spawn: spawnNodeJs, loadSqliteModule: loadNodeSqliteModule, loadTlsModule: loadNodeTlsModule });
}
