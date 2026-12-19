// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors

export interface LocalizeResult {
	bytes: Buffer;
	localizedCount: number;
	kept: string[];
	undefinedSyms: string[];
	strongUndefinedSyms: string[];
	weakUndefinedSyms: string[];
	initFuncCount: number;
	ctorNames: string[];
}

export function localizeWasmObject(input: Uint8Array, keep?: Set<string>): LocalizeResult;
export function generateUserCtorsAsm(ctorNames: string[]): string;
