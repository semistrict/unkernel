// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Wire protocol and SharedArrayBuffer synchronous syscall channel for kwwasm64
// (pure-wasm64 standalone executables running in isolated memory64 Workers
// backed by real Linux 7.3 syscalls over AF_VSOCK port 1025).
// Universal: zero node: imports, zero DOM globals.

/** Host vsock port kwwasm64 connects to. */
export const WASM64_EXEC_PORT = 1025;
export const W64_PROTOCOL_VERSION = 1;
export const W64_MAX_FRAME = 64 << 20;

// Wire frame ops
export const W64_OP_START = 1;
export const W64_OP_NEED_BYTES = 2;
export const W64_OP_BYTES = 3;
export const W64_OP_SYSCALL = 4;
export const W64_OP_REPLY = 5;
export const W64_OP_EXIT = 6;
export const W64_OP_READY = 7;

// Argument marshaling kinds for generic syscall forwarding (up to 6 args)
export const W64_ARG_INT = 0;    // raw 64-bit integer
export const W64_ARG_IN = 1;     // input byte buffer copied to guest scratch
export const W64_ARG_OUT = 2;    // output byte buffer allocated on guest scratch, returned in reply
export const W64_ARG_INOUT = 3;  // input+output byte buffer initialized from worker, returned in reply

// Syscall flags
export const W64_FLAG_RET_LEN = 1; // For OUT arg, trim reply bytes to max(0, ret)

// SharedArrayBuffer channel layout (same Atomics.wait / Atomics.waitAsync pattern as kwjs)
export const W64_CH_REQ = 0;
export const W64_CH_REP = 1;
export const W64_CH_LEN = 2;
export const W64_CH_DATA = 64;
export const W64_CH_INITIAL = W64_CH_DATA + (256 << 10);
export const W64_CH_MAX = W64_CH_DATA + 8 + (16 << 20);

export function w64ChannelRoom(sab: SharedArrayBuffer, bytes: number): boolean {
	const need = W64_CH_DATA + bytes;
	if (need > W64_CH_MAX) return false;
	if (sab.byteLength < need) {
		let size = sab.byteLength;
		while (size < need) size *= 2;
		sab.grow(Math.min(size, W64_CH_MAX));
	}
	return sab.byteLength >= need;
}

export interface W64StartInfo {
	pid: number;
	path: string;
	fileSize: number;
	mtimeNs: bigint;
	argv: string[];
	envp: string[];
}

export type W64ToWorker =
	| {
		type: "run";
		id: number;
		tid: number;
		pid: number;
		path: string;
		module: WebAssembly.Module;
		memory?: WebAssembly.Memory;
		metaOff?: number;
		sab: SharedArrayBuffer;
		argv: string[];
		envp: string[];
		// Non-zero for cloned threads (kw_uk_clone):
		threadFn?: number;
		threadArg?: bigint;
		threadStack?: bigint;
		threadTls?: bigint;
		threadCtid?: bigint;
	}
	| { type: "stop" };

export type W64FromWorker =
	| { type: "exit"; id: number; tid: number; code: number; group?: boolean }
	| { type: "error"; id: number; tid: number; message: string }
	| {
		type: "clone";
		id: number;
		reqId: number;
		childTid: number;
		fn: number;
		stack: bigint;
		flags: number;
		arg: bigint;
		tls: bigint;
		ctid: bigint;
		memory: WebAssembly.Memory;
		metaOff: number;
	}
	| { type: "log"; id: number; tid: number; message: string };

export interface W64ProgramEndpoint {
	post(msg: W64ToWorker, transfer?: Transferable[]): void;
	listen(h: { message(m: W64FromWorker): void; error(e: unknown): void; exit(): void }): void;
	terminate(): void;
}

export interface W64ProgramPort {
	post(msg: W64FromWorker, transfer?: Transferable[]): void;
	onMessage(fn: (m: W64ToWorker) => void): void;
}
