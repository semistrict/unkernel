// SPDX-License-Identifier: MIT
// Copyright (C) 2026 rekernel contributors
// Authentic Node.js ErrnoException construction from Linux errno values.

import { ERRNO_MAP } from "../js-protocol.ts";

export interface NodeErrnoException extends Error {
	errno: number;
	code: string;
	syscall: string;
	path?: string;
	dest?: string;
	address?: string;
	port?: number;
}

export function makeErrnoError(
	linuxErrno: number,
	syscall: string,
	path?: string,
	dest?: string,
): NodeErrnoException {
	const [code, desc] = ERRNO_MAP[linuxErrno] ?? [`ERRNO_${linuxErrno}`, `errno ${linuxErrno}`];
	let msg = `${code}: ${desc}, ${syscall}`;
	if (path !== undefined) msg += ` '${path}'`;
	if (dest !== undefined) msg += ` -> '${dest}'`;
	const err = new Error(msg) as NodeErrnoException;
	err.errno = -linuxErrno;
	err.code = code;
	err.syscall = syscall;
	if (path !== undefined) err.path = path;
	if (dest !== undefined) err.dest = dest;
	return err;
}

export function checkErr(linuxErrno: number, syscall: string, path?: string, dest?: string): void {
	if (linuxErrno !== 0) throw makeErrnoError(linuxErrno, syscall, path, dest);
}
