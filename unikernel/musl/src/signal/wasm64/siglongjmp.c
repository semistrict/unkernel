/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#include <setjmp.h>
#include <signal.h>
#include "syscall.h"

extern _Noreturn void __wasm_longjmp(void *env, int val);

_Noreturn void siglongjmp(sigjmp_buf buf, int ret)
{
	if (buf[0].__fl)
		__syscall(SYS_rt_sigprocmask, SIG_SETMASK, buf[0].__ss, 0, _NSIG / 8);
	__wasm_longjmp(buf, ret);
}
