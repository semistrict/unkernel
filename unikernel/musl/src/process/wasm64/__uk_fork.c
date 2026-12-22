/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* The system call of _Fork(). A program from a file that is linked for fork() has its own (crt/crt0_fork.c). */
#include <signal.h>
#include "syscall.h"

long __uk_fork(void);

long __uk_fork(void)
{
	return __syscall(SYS_clone, SIGCHLD, 0);
}
