/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#include <setjmp.h>
#include <signal.h>
#include "syscall.h"

/*
 * Called by the sigsetjmp(buf, savemask) macro in <setjmp.h> immediately
 * before invoking setjmp(buf) in the caller's frame (so LLVM lowers setjmp
 * to Wasm EH try_table).
 */
void __sigsetjmp_save(sigjmp_buf buf, int save)
{
	buf[0].__fl = save ? 1UL : 0UL;
	if (save)
		__syscall(SYS_rt_sigprocmask, SIG_SETMASK, 0, buf[0].__ss, _NSIG / 8);
}

/* Linkable symbol for autoconf/configure AC_CHECK_FUNCS(sigsetjmp). */
#undef sigsetjmp
int sigsetjmp(sigjmp_buf buf, int save)
{
	__sigsetjmp_save(buf, save);
	return 0;
}
