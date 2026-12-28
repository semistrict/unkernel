/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Native WebAssembly Exception Handling (Wasm 3.0 try_table/throw) setjmp
 * runtime for wasm64-unkernel.
 *
 * Clang with `-mexception-handling -mllvm -wasm-enable-sjlj
 * -mllvm -wasm-use-legacy-eh=false` rewrites every setjmp/_setjmp call site
 * into __wasm_setjmp + try_table (catch __c_longjmp) + __wasm_setjmp_test,
 * and rewrites longjmp/_longjmp calls into __wasm_longjmp.
 *
 * The jmp_buf layout (first 32 bytes of aarch64's 22-u64 __jmp_buf):
 *   offset  0: void *func_id       (caller's unique stack-frame slot address)
 *   offset  8: uint32_t label      (1-based setjmp site index in caller)
 *   offset 12: uint32_t _pad
 *   offset 16: void *thrown_env    (payload word 0 read by catch __c_longjmp)
 *   offset 24: int thrown_val      (payload word 1 read by catch __c_longjmp)
 *
 * Storing the thrown payload inside jmp_buf itself makes longjmp 100%
 * thread-safe, reentrant, and allocation-free because the target jmp_buf
 * remains live on the catching frame's stack until catch completes.
 */

#include <setjmp.h>
#include <stdint.h>

struct __wasm_jmp_buf {
	void *func_id;
	uint32_t label;
	uint32_t _pad;
	void *thrown_env;
	int thrown_val;
};

void __wasm_setjmp(void *env, uint32_t label, void *func_id)
{
	struct __wasm_jmp_buf *jb = (struct __wasm_jmp_buf *)env;
	jb->func_id = func_id;
	jb->label = label;
}

uint32_t __wasm_setjmp_test(void *env, void *func_id)
{
	struct __wasm_jmp_buf *jb = (struct __wasm_jmp_buf *)env;
	return jb->func_id == func_id ? jb->label : 0;
}

/*
 * Retained as linkable symbols so autoconf/configure symbol probes
 * (AC_CHECK_FUNCS(setjmp _setjmp)) succeed; real callers are lowered by LLVM.
 */
#undef setjmp
int setjmp(jmp_buf env)
{
	(void)env;
	return 0;
}

int _setjmp(jmp_buf env)
{
	(void)env;
	return 0;
}
