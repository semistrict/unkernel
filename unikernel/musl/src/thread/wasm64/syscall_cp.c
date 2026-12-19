/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#include "pthread_impl.h"

extern long __cancel(void);
extern long kw_uk_syscall(long nr, long a0, long a1, long a2,
			  long a3, long a4, long a5);

long __syscall_cp_asm(volatile void *cancel, syscall_arg_t nr,
		      syscall_arg_t u, syscall_arg_t v, syscall_arg_t w,
		      syscall_arg_t x, syscall_arg_t y, syscall_arg_t z)
{
	if (*(volatile int *)cancel)
		return __cancel();
	return kw_uk_syscall(nr, u, v, w, x, y, z);
}
