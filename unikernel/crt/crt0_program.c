/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Where a program starts that the kernel runs from a file (run_program.c). crt0_fork.c is for one that uses fork(). */

extern void __uk_run_program(long *sp);

__attribute__((export_name("_rk_start")))
long _rk_start(long *sp)
{
	__uk_run_program(sp);
	return 0;
}
