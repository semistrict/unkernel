/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#define _GNU_SOURCE
#include <sched.h>
#include <stdarg.h>

extern long kw_uk_clone(int (*fn)(void *), void *stack, int flags, void *arg,
			int *ptid, void *tls, int *ctid);
extern int __uk_clone_fork_wrap(int (*fn)(void *), void *stack, int flags, void *arg,
				int *ptid, void *tls, int *ctid) __attribute__((__weak__));

int __clone(int (*func)(void *), void *stack, int flags, void *arg, ...)
{
	va_list ap;
	int *ptid = 0;
	void *tls = 0;
	int *ctid = 0;

	/*
	 * Callers such as posix_spawn() and vfork_call() pass only four
	 * arguments. On wasm64, a variadic call with zero varargs passes a
	 * NULL varargs pointer, so only read optional arguments when the
	 * CLONE_* flags say the caller supplied them.
	 */
	if (flags & (CLONE_PARENT_SETTID | CLONE_PIDFD | CLONE_SETTLS |
		     CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)) {
		va_start(ap, arg);
		if (ap) {
			ptid = va_arg(ap, int *);
			if (flags & (CLONE_SETTLS | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID))
				tls = va_arg(ap, void *);
			if (flags & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID))
				ctid = va_arg(ap, int *);
		}
		va_end(ap);
	}

	if ((flags & CLONE_THREAD) && func && stack && __uk_clone_fork_wrap)
		return __uk_clone_fork_wrap(func, stack, flags, arg, ptid, tls, ctid);
	return (int)kw_uk_clone(func, stack, flags, arg, ptid, tls, ctid);
}
