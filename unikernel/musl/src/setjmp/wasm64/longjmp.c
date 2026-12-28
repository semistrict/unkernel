/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#include <setjmp.h>
#include <stdint.h>

struct __wasm_jmp_buf {
	void *func_id;
	uint32_t label;
	uint32_t _pad;
	void *thrown_env;
	int thrown_val;
};

extern _Noreturn void __wasm_throw_longjmp(void *payload);

_Noreturn void __wasm_longjmp(void *env, int val)
{
	struct __wasm_jmp_buf *jb = (struct __wasm_jmp_buf *)env;
	if (val == 0)
		val = 1;
	jb->thrown_env = env;
	jb->thrown_val = val;
	__wasm_throw_longjmp(&jb->thrown_env);
}

_Noreturn void longjmp(jmp_buf env, int val)
{
	__wasm_longjmp(env, val);
}

_Noreturn void _longjmp(jmp_buf env, int val)
{
	__wasm_longjmp(env, val);
}
