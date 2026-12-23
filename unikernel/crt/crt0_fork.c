/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Where a program starts that the kernel runs from a file (run_program.c) and
 * that uses fork(). Such a program went through Binaryen's Asyncify pass.
 *
 * The kernel copies the memory of a process, but nothing can copy its call
 * stack, which only the Wasm engine sees. So fork() unwinds it: each function
 * that is active saves its locals and returns, back to here. The child is a
 * clone() without CLONE_VM, whose function is resume() below. Then both wind
 * the call stack up again from what was saved, down to __uk_fork(), which
 * returns to each what fork() returns there.
 *
 * Meanwhile __stack_pointer stays as it was at fork(): neither a function that
 * unwinds nor one that is wound up again moves it. So the functions here that
 * call the program must have nothing on that stack themselves. The saved
 * locals are at its far end, which is free.
 */

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>

/* The program's own: Asyncify puts them in the place of these imports. */
#define ASYNCIFY(name) __attribute__((import_module("asyncify"), import_name(name)))
struct call_stack {
	char *pos;
	char *end;
};
ASYNCIFY("start_unwind") extern void asyncify_start_unwind(struct call_stack *to);
ASYNCIFY("stop_unwind") extern void asyncify_stop_unwind(void);
ASYNCIFY("start_rewind") extern void asyncify_start_rewind(struct call_stack *from);
ASYNCIFY("stop_rewind") extern void asyncify_stop_rewind(void);

extern long kw_uk_fork_stack(void);
extern long kw_uk_clone(int (*fn)(void *), void *stack, int flags, void *arg,
			int *ptid, void *tls, int *ctid);
extern long kw_sys_sched_yield(void);
extern void __uk_run_program(long *sp);

/* Dedicated private unwind buffer so fork() never clobbers thread stacks or shared VMAs. */
#define FORK_UNWIND_BYTES	65536
static unsigned char fork_unwind_buf[FORK_UNWIND_BYTES] __attribute__((aligned(16)));

struct thread_ctx {
	int (*fn)(void *);
	void *arg;
};

static volatile int fork_lock;
static void *fork_owner_sp;
static struct call_stack saved;
static bool unwinding;
static bool rewinding;
static long pid;

static int resume(void *);
static int thread_resume(void *);

__asm__(".globaltype __stack_pointer, i64");

static inline void *stack_pointer(void)
{
	void *sp;

	__asm__ volatile("global.get __stack_pointer\n\tlocal.set %0" : "=r"(sp));
	return sp;
}

/*
 * Pre-fault every page of fork_unwind_buf (and saved) before entering
 * unwind/rewind so a multi-threaded parent can never sleep in handle_mm_fault()
 * while the shared Wasm unwind/rewind state is active.
 */
static inline void prefault_unwind_buf(bool for_write)
{
	volatile unsigned char *p = fork_unwind_buf;

	for (size_t off = 0; off < FORK_UNWIND_BYTES; off += 4096) {
		if (for_write)
			p[off] = 0;
		else
			(void)p[off];
	}
	if (!for_write)
		saved.pos = saved.pos;
}

/* The program unwound to its caller here. */
static inline void clone_program(void)
{
	unwinding = false;
	asyncify_stop_unwind();
	pid = kw_uk_clone(resume, stack_pointer(), SIGCHLD, NULL, NULL, NULL, NULL);
}

static inline __attribute__((always_inline)) void go_on(void)
{
	for (;;) {
		if (pid != 0)
			prefault_unwind_buf(false);
		rewinding = true;
		asyncify_start_rewind(&saved);
		__uk_run_program(NULL);
		clone_program();
	}
}

/* The child begins here (main thread fork). */
static int resume(void *unused)
{
	(void)unused;
	pid = 0;
	go_on();
	return 0;
}

__attribute__((export_name("_rk_start")))
long _rk_start(long *sp)
{
	__uk_run_program(sp);
	clone_program();
	go_on();
	return 0;
}

static inline __attribute__((always_inline)) int thread_go_on(struct thread_ctx *tctx)
{
	int r;

	for (;;) {
		if (pid != 0)
			prefault_unwind_buf(false);
		rewinding = true;
		asyncify_start_rewind(&saved);
		r = tctx->fn(tctx->arg);
		if (!unwinding)
			return r;
		unwinding = false;
		asyncify_stop_unwind();
		pid = kw_uk_clone(thread_resume, stack_pointer(), SIGCHLD, tctx, NULL, NULL, NULL);
	}
}

/* The child begins here (pthread fork). */
static int thread_resume(void *p)
{
	pid = 0;
	return thread_go_on((struct thread_ctx *)p);
}

/* Entry trampoline for CLONE_THREAD threads so pthreads can call fork(). */
static int thread_start(void *p)
{
	struct thread_ctx *tctx = (struct thread_ctx *)p;
	int r;

	r = tctx->fn(tctx->arg);
	if (!unwinding)
		return r;
	unwinding = false;
	asyncify_stop_unwind();
	pid = kw_uk_clone(thread_resume, stack_pointer(), SIGCHLD, tctx, NULL, NULL, NULL);
	return thread_go_on(tctx);
}

/* Called from musl's __clone() (weak hook) for CLONE_THREAD threads. */
int __uk_clone_fork_wrap(int (*fn)(void *), void *stack, int flags, void *arg,
			 int *ptid, void *tls, int *ctid)
{
	unsigned long top = ((unsigned long)stack - sizeof(struct thread_ctx)) & ~15UL;
	struct thread_ctx *tctx = (struct thread_ctx *)top;

	tctx->fn = fn;
	tctx->arg = arg;
	return (int)kw_uk_clone(thread_start, (void *)top, flags, tctx, ptid, tls, ctid);
}

/* What _Fork() calls, with all signals blocked, in the place of libc.a's. */
long __uk_fork(void)
{
	void *sp = stack_pointer();
	long ok;

	if (rewinding && sp == fork_owner_sp) {
		long ret = pid;

		rewinding = false;
		fork_owner_sp = NULL;
		asyncify_stop_rewind();
		__sync_lock_release(&fork_lock);
		return ret;
	}
	while (__sync_lock_test_and_set(&fork_lock, 1))
		kw_sys_sched_yield();
	ok = kw_uk_fork_stack();
	if (ok < 0) {
		__sync_lock_release(&fork_lock);
		return ok;
	}
	prefault_unwind_buf(true);
	saved.pos = (char *)fork_unwind_buf;
	saved.end = (char *)fork_unwind_buf + FORK_UNWIND_BYTES;
	fork_owner_sp = sp;
	unwinding = true;
	asyncify_start_unwind(&saved);
	return 0;
}
