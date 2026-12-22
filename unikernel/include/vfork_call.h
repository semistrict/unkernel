/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
#ifndef VFORK_CALL_H
#define VFORK_CALL_H

#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * vfork(), which cannot return twice on Wasm, for a child that is a function:
 *
 *	pid = fork();                          pid = vfork_call(child, &arg);
 *	if (pid == 0) { ...; exec...; }  ->    static int child(void *arg) { ...; exec...; }
 *
 * The child runs `child(arg)` on a stack of its own (64 KiB) and in the memory
 * of its parent, whose calling thread waits until the child has replaced its
 * program or ended. It ends with what `child` returns. As a copy of the
 * parent, it has descriptors, a working directory and signal dispositions of
 * its own; the handlers of its parent are reset first, as exec would.
 *
 * Returns the child's process ID, or -1 with errno.
 */
pid_t vfork_call(int (*child)(void *), void *arg);

#ifdef __cplusplus
}
#endif

#endif
