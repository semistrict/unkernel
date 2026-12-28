// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Host-JS program workers in browsers (core/js-exec.ts): each guest JS process
// runs in a dedicated module Web Worker executing web-js-entry.ts.

import type { Vsock } from "../core/vsock.ts";
import { serveJsProgramsWith, type JsExecOptions, type JsExecServer } from "../core/js-exec.ts";
import type { JsFromWorker, JsProgramEndpoint } from "../core/js-protocol.ts";

let blobUrl: string | undefined;

/** @internal Dist worker code inlined by obuild as a Blob URL. */
export function inlineJsUrl(code: string): URL {
	blobUrl = URL.createObjectURL(new Blob([code], { type: "text/javascript" }));
	return new URL(blobUrl);
}

export function spawnWebJs(): JsProgramEndpoint {
	blobUrl = undefined;
	const w = new Worker(new URL("./web-js-entry.ts", import.meta.url), { type: "module", name: "unkernel-js" });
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
			w.addEventListener("message", (e: MessageEvent<JsFromWorker>) => h.message(e.data));
			w.addEventListener("messageerror", () => h.error(new Error("kwjs: worker message could not be read")));
			w.addEventListener("error", (e) => {
				e.preventDefault();
				h.error(new Error(e.message || "kwjs: worker failed to start"));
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

let webSqlitePromise: Promise<WebAssembly.Module | undefined> | undefined;

async function loadWebSqliteModule(): Promise<WebAssembly.Module | undefined> {
	return (webSqlitePromise ??= (async () => {
		for (const candidate of [
			new URL("./sqlite3.wasm", import.meta.url),
			new URL("../sqlite3.wasm", import.meta.url),
			new URL("../core/node-shim/sqlite3.wasm", import.meta.url),
		]) {
			try {
				const res = await fetch(candidate);
				if (!res.ok) continue;
				if (typeof WebAssembly.compileStreaming === "function") {
					try {
						return await WebAssembly.compileStreaming(res.clone());
					} catch {
						// fallback if server didn't set application/wasm MIME type
					}
				}
				return await WebAssembly.compile(await res.arrayBuffer());
			} catch {
				// try next candidate
			}
		}
		return undefined;
	})());
}

let webTlsPromise: Promise<WebAssembly.Module | undefined> | undefined;

async function loadWebTlsModule(): Promise<WebAssembly.Module | undefined> {
	return (webTlsPromise ??= (async () => {
		for (const candidate of [
			new URL("./kw_tls.wasm", import.meta.url),
			new URL("../kw_tls.wasm", import.meta.url),
			new URL("../core/node-shim/kw_tls.wasm", import.meta.url),
		]) {
			try {
				const res = await fetch(candidate);
				if (!res.ok) continue;
				if (typeof WebAssembly.compileStreaming === "function") {
					try {
						return await WebAssembly.compileStreaming(res.clone());
					} catch {
						// fallback if server didn't set application/wasm MIME type
					}
				}
				return await WebAssembly.compile(await res.arrayBuffer());
			} catch {
				// try next candidate
			}
		}
		return undefined;
	})());
}

/**
 * Run guest JS/Node programs (kwjs, vsock port 1023) in browsers, each in a Web Worker.
 *
 * SECURITY: Host JS execution runs in the page origin outside the guest sandbox (JS constructor
 * wrapping is defense-in-depth, not a security boundary). Enable for trusted guests only.
 */
export function serveJsPrograms(vsock: Vsock, opts: JsExecOptions = {}): JsExecServer {
	return serveJsProgramsWith(vsock, { ...opts, spawn: spawnWebJs, loadSqliteModule: loadWebSqliteModule, loadTlsModule: loadWebTlsModule });
}
