/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * fork() of a program that can do without it, and is linked with --wrap=fork.
 *
 * Whatever can get to fork() has each function that it may be behind twice
 * (rekernel's src/wasm_fork.zig). A large program often names it in a library
 * for something that it never does, or tries posix_spawn() first.
 */
#include <errno.h>
#include <unistd.h>

pid_t __wrap_fork(void)
{
	errno = ENOSYS;
	return -1;
}
