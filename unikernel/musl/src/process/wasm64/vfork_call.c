/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* vfork_call.h. As posix_spawn(), with a function of the caller's for what it does before exec. */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#include "syscall.h"
#include "pthread_impl.h"

pid_t vfork_call(int (*)(void *), void *);

#define STACK_SIZE 65536

struct call {
	int (*child)(void *);
	void *arg;
	sigset_t mask;
};

static int start(void *p)
{
	struct call *call = p;
	struct sigaction sa;
	sigset_t handled;
	int i;

	/* A handler would run in the memory of the parent. */
	__get_handler_set(&handled);
	for (i=1; i<_NSIG; i++) {
		if (!sigismember(&handled, i)) continue;
		__libc_sigaction(i, 0, &sa);
		if (sa.sa_handler == SIG_IGN) continue;
		/* musl's own signals, which it never leaves to the default. */
		sa.sa_handler = i-32<3U ? SIG_IGN : SIG_DFL;
		sa.sa_flags = 0;
		__libc_sigaction(i, &sa, 0);
	}
	pthread_sigmask(SIG_SETMASK, &call->mask, 0);
	_exit(call->child(call->arg));
}

pid_t vfork_call(int (*child)(void *), void *arg)
{
	struct call call = { child, arg };
	char *stack = malloc(STACK_SIZE);
	int cs, pid;

	if (!stack) return -1;
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cs);
	pthread_sigmask(SIG_BLOCK, SIGALL_SET, &call.mask);
	pid = __clone(start, stack+STACK_SIZE, CLONE_VM|CLONE_VFORK|SIGCHLD, &call);
	pthread_sigmask(SIG_SETMASK, &call.mask, 0);
	pthread_setcancelstate(cs, 0);
	free(stack);
	return __syscall_ret(pid);
}
