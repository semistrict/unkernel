/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * The kernel has the time of most clocks for kw_sys_clock_ns(), which returns
 * it. For clock_gettime() it would have to find the memory that @ts is in,
 * which takes longer than the rest if the program has an address space of its
 * own. That is left for the other clocks.
 */

#include <time.h>
#include "syscall.h"

extern long kw_sys_clock_ns(long clock);

int __clock_gettime(clockid_t clock, struct timespec *ts)
{
	long ns = kw_sys_clock_ns(clock);

	if (ns < 0)
		return syscall(SYS_clock_gettime, clock, ts);
	ts->tv_sec = ns / 1000000000;
	ts->tv_nsec = ns % 1000000000;
	return 0;
}

weak_alias(__clock_gettime, clock_gettime);
