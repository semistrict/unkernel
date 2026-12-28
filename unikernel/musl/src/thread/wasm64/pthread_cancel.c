/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Thread cancellation, in place of src/thread/pthread_cancel.c, which tells
 * by the program counter in a signal's frame whether the signal came before
 * a system call took effect, and changes it to cancel there. Wasm has none.
 *
 * It also needs none: the kernel runs a handler only as a system call
 * returns or at a poll (arch/wasm/kernel/unikernel.c), never between the test
 * of self->cancel and the call that follows it. So a signal that comes
 * before a call has done something makes it return -EINTR, SIGCANCEL's
 * handler not being SA_RESTART, and the thread is cancelled after the call; a
 * call that did something returns that, and the next one is cancelled.
 */

#define _GNU_SOURCE
#include <string.h>
#include "pthread_impl.h"
#include "syscall.h"

hidden long __cancel(void), __syscall_cp_c();

/* kw_cp_fast.c: what cancellation points call once a program has cancelled a thread. */
extern long (*__kw_cp_pre_fn)(long nr);
extern long (*__kw_cp_post_fn)(long nr, long r);

long __cancel(void)
{
	pthread_t self = __pthread_self();

	if (self->canceldisable == PTHREAD_CANCEL_ENABLE || self->cancelasync)
		pthread_exit(PTHREAD_CANCELED);
	self->canceldisable = PTHREAD_CANCEL_DISABLE;
	return -ECANCELED;
}

/* Before system call @nr: 0 to make it. */
static long before_call(long nr)
{
	pthread_t self = __pthread_self();
	int state = self->canceldisable;

	if (!self->cancel || state == PTHREAD_CANCEL_DISABLE || (state && nr == SYS_close))
		return 0;
	return __cancel();
}

/* It was interrupted. */
static long after_call(long nr, long r)
{
	pthread_t self = __pthread_self();

	if (nr == SYS_close || !self->cancel || self->canceldisable == PTHREAD_CANCEL_DISABLE)
		return r;
	return __cancel();
}

long __syscall_cp_c(syscall_arg_t nr,
		    syscall_arg_t u, syscall_arg_t v, syscall_arg_t w,
		    syscall_arg_t x, syscall_arg_t y, syscall_arg_t z)
{
	long r = before_call(nr);

	if (!r) {
		r = __syscall(nr, u, v, w, x, y, z);
		if (r == -EINTR)
			r = after_call(nr, r);
	}
	return r;
}

static void cancel_handler(int sig, siginfo_t *info, void *context)
{
	pthread_t self = __pthread_self();
	ucontext_t *uc = context;

	a_barrier();
	if (!self->cancel || self->canceldisable == PTHREAD_CANCEL_DISABLE || !self->cancelasync)
		return;
	/* Not again while it is being cancelled. */
	sigaddset(&uc->uc_sigmask, SIGCANCEL);
	__syscall(SYS_rt_sigprocmask, SIG_SETMASK, &uc->uc_sigmask, 0, _NSIG / 8);
	__cancel();
}

void __testcancel()
{
	pthread_t self = __pthread_self();

	if (self->cancel && !self->canceldisable)
		__cancel();
}

static void init_cancellation(void)
{
	struct sigaction sa = {
		.sa_flags = SA_SIGINFO | SA_ONSTACK,
		.sa_sigaction = cancel_handler,
	};

	memset(&sa.sa_mask, -1, _NSIG / 8);
	__libc_sigaction(SIGCANCEL, &sa, 0);
	__kw_cp_post_fn = after_call;
	__kw_cp_pre_fn = before_call;
}

int pthread_cancel(pthread_t t)
{
	static int init;

	if (!init) {
		init_cancellation();
		init = 1;
	}
	a_store(&t->cancel, 1);
	if (t == pthread_self()) {
		if (t->canceldisable == PTHREAD_CANCEL_ENABLE && t->cancelasync)
			pthread_exit(PTHREAD_CANCELED);
		return 0;
	}
	/* One that has it disabled is not disturbed: it finds t->cancel once it enables it. */
	a_barrier();
	if (t->canceldisable == PTHREAD_CANCEL_DISABLE)
		return 0;
	return pthread_kill(t, SIGCANCEL);
}
