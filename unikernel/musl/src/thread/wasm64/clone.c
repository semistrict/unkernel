/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#include <stdarg.h>

extern long kw_uk_clone(int (*fn)(void *), void *stack, int flags, void *arg,
			int *ptid, void *tls, int *ctid);

int __clone(int (*func)(void *), void *stack, int flags, void *arg, ...)
{
	va_list ap;
	int *ptid = 0;
	void *tls = 0;
	int *ctid = 0;

	va_start(ap, arg);
	ptid = va_arg(ap, int *);
	tls = va_arg(ap, void *);
	ctid = va_arg(ap, int *);
	va_end(ap);

	return (int)kw_uk_clone(func, stack, flags, arg, ptid, tls, ctid);
}
