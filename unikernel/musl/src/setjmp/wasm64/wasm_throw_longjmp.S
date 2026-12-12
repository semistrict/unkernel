/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Define the WebAssembly Exception Handling tag `__c_longjmp` and the
 * helper that throws it with a 64-bit pointer to `{ void *env; int val; }`.
 */

	.tagtype	__c_longjmp i64
	.globl	__c_longjmp
__c_longjmp:

	.section	.text.__wasm_throw_longjmp,"",@
	.globl	__wasm_throw_longjmp
	.type	__wasm_throw_longjmp,@function
__wasm_throw_longjmp:
	.functype	__wasm_throw_longjmp (i64) -> ()
	local.get	0
	throw	__c_longjmp
	end_function
