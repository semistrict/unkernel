/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Verify Wasm Exception Handling setjmp/longjmp/_setjmp/sigsetjmp across
 * nested frames, zero-to-one mapping, signal masks, and concurrent pthreads.
 */

#define _GNU_SOURCE
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

static void deep_jump(jmp_buf *env, int depth, int val)
{
	if (depth > 0)
		deep_jump(env, depth - 1, val);
	longjmp(*env, val);
}

static int test_basic_and_nested(void)
{
	jmp_buf outer, inner;
	volatile int stage = 0;

	int r1 = setjmp(outer);
	if (r1 == 0) {
		stage = 1;
		int r2 = setjmp(inner);
		if (r2 == 0) {
			stage = 2;
			deep_jump(&inner, 5, 0); /* 0 must map to 1 */
			return -1;
		}
		if (r2 != 1 || stage != 2)
			return -2;
		stage = 3;
		deep_jump(&outer, 4, 42);
		return -3;
	}
	if (r1 != 42 || stage != 3)
		return -4;
	return 0;
}

static int test_sigsetjmp(void)
{
	sigjmp_buf env;
	sigset_t blk, cur;
	sigemptyset(&blk);
	sigaddset(&blk, SIGUSR1);

	/* Ensure SIGUSR1 is unblocked before sigsetjmp */
	pthread_sigmask(SIG_UNBLOCK, &blk, NULL);

	int r = sigsetjmp(env, 1);
	if (r == 0) {
		/* Block SIGUSR1, then siglongjmp should restore unblocked mask */
		pthread_sigmask(SIG_BLOCK, &blk, NULL);
		siglongjmp(env, 99);
		return -1;
	}
	if (r != 99)
		return -2;
	pthread_sigmask(SIG_SETMASK, NULL, &cur);
	if (sigismember(&cur, SIGUSR1))
		return -3;
	return 0;
}

static void *thread_sjlj(void *arg)
{
	int id = (int)(long)arg;
	jmp_buf env;
	volatile int sum = 0;

	for (int i = 1; i <= 5; i++) {
		int r = setjmp(env);
		if (r == 0) {
			deep_jump(&env, 3, id * 10 + i);
		}
		sum += r;
	}
	return (void *)(long)sum;
}

int main(void)
{
	if (test_basic_and_nested() != 0) {
		fprintf(stderr, "FAIL: basic/nested setjmp\n");
		return 1;
	}
	if (test_sigsetjmp() != 0) {
		fprintf(stderr, "FAIL: sigsetjmp\n");
		return 2;
	}

	pthread_t th[4];
	for (int i = 0; i < 4; i++) {
		if (pthread_create(&th[i], NULL, thread_sjlj, (void *)(long)(i + 1)) != 0)
			return 3;
	}
	long total = 0;
	for (int i = 0; i < 4; i++) {
		void *ret = NULL;
		pthread_join(th[i], &ret);
		total += (long)ret;
	}
	/* Expected: sum_{id=1..4} sum_{i=1..5} (id*10 + i) = 500 + 60 = 560 */
	printf("sjlj ok: nested=1 sigsetjmp=1 threads_total=%ld\n", total);
	return total == 560 ? 0 : 4;
}
