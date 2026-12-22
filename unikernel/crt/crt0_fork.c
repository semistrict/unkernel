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
extern void __uk_run_program(long *sp);

/* Of the stack: at least so much for the saved locals, and so much between them and what is in use. */
#define MIN_SAVED	65536
#define GAP		4096

static struct call_stack saved;
static bool rewinding;
static long pid;

static int resume(void *);

__asm__(".globaltype __stack_pointer, i64");

static inline void *stack_pointer(void)
{
	void *sp;

	__asm__ volatile("global.get __stack_pointer\n\tlocal.set %0" : "=r"(sp));
	return sp;
}

/* The program unwound to its caller here. */
static inline void clone_program(void)
{
	asyncify_stop_unwind();
	pid = kw_uk_clone(resume, stack_pointer(), SIGCHLD, NULL, NULL, NULL, NULL);
}

static void go_on(void)
{
	for (;;) {
		rewinding = true;
		asyncify_start_rewind(&saved);
		__uk_run_program(NULL);
		clone_program();
	}
}

/* The child begins here. */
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

/* What _Fork() calls, with all signals blocked, in the place of libc.a's. */
long __uk_fork(void)
{
	long stack;

	if (rewinding) {
		rewinding = false;
		asyncify_stop_rewind();
		return pid;
	}
	stack = kw_uk_fork_stack();
	if (stack < 0)
		return stack;
	saved.pos = (char *)stack;
	saved.end = (char *)stack_pointer() - GAP;
	if (saved.end - saved.pos < MIN_SAVED)
		return -ENOMEM;
	asyncify_start_unwind(&saved);
	return 0;
}
