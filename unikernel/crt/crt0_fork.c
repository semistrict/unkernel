/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Where a program starts that the kernel runs from a file (run_program.c) and
 * that uses fork(). Such a program went through rekernel's wasm_fork pass.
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

#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/mman.h>

/* The program's own: the pass puts them in the place of these imports, which have the names of Binaryen's Asyncify. */
#define ASYNCIFY(name) __attribute__((import_module("asyncify"), import_name(name)))
struct call_stack {
	char *pos;
	char *end;
};
ASYNCIFY("start_unwind") extern void asyncify_start_unwind(struct call_stack *to);
ASYNCIFY("stop_unwind") extern void asyncify_stop_unwind(void);
ASYNCIFY("start_rewind") extern void asyncify_start_rewind(struct call_stack *from);
ASYNCIFY("stop_rewind") extern void asyncify_stop_rewind(void);
/* Of the running task, whatever others of the process do. */
ASYNCIFY("get_state") extern int asyncify_get_state(void);
enum { RUNNING, UNWINDING, REWINDING };

extern long kw_uk_fork_stack(void);
extern long kw_uk_clone(int (*fn)(void *), void *stack, int flags, void *arg,
			int *ptid, void *tls, int *ctid);
extern long kw_sys_mmap(long addr, long len, long prot, long flags, long fd, long off);
extern long kw_sys_munmap(long addr, long len);
extern long kw_sys_sched_yield(void);
extern void __uk_run_program(long *sp);

/*
 * Dedicated page-aligned private unwind buffer (1 MiB, lazily mmap'd for
 * pthreads, multithreaded processes, or when the main stack is nearly full)
 * so fork() never clobbers thread stacks or shared VMAs and supports deep call
 * chains up to 1 MiB. Single-threaded main-thread fork() reuses the free bottom
 * of its kernel-allocated main stack [ok, sp - 4096) directly with zero mmap
 * overhead and full ~1 MiB spill capacity.
 */
#define FORK_UNWIND_BYTES	(1024 * 1024)
#define FORK_STACK_MIN_ROOM	(65536 + 4096)
static unsigned char *fork_unwind_buf;
static size_t fork_unwind_len;
static bool fork_unwind_mapped;

struct thread_ctx {
	int (*fn)(void *);
	void *arg;
};

static volatile int fork_lock;
static volatile bool ever_threaded;
static void *fork_owner_sp;
static struct call_stack saved;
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
 * In a multi-threaded process, pre-fault every page that unwind/rewind will
 * touch so the forking thread can never sleep in handle_mm_fault() while the
 * shared Wasm unwind/rewind state is active. Single-threaded processes skip
 * full-buffer write pre-faulting so normal fork() only dirties the pages used.
 */
static inline void prefault_unwind_buf(bool for_write)
{
	if (!ever_threaded)
		return;

	volatile unsigned char *p = fork_unwind_buf;
	size_t len = fork_unwind_len;
	if (for_write) {
		for (size_t off = 0; off < len; off += 4096)
			p[off] = 0;
		if (len > 0)
			p[len - 1] = 0;
		fork_unwind_buf = fork_unwind_buf;
		fork_unwind_len = fork_unwind_len;
		fork_unwind_mapped = fork_unwind_mapped;
		saved.pos = saved.pos;
		saved.end = saved.end;
		fork_owner_sp = fork_owner_sp;
		pid = pid;
	} else {
		size_t used = 0;
		if (saved.pos > (char *)fork_unwind_buf)
			used = (size_t)(saved.pos - (char *)fork_unwind_buf);
		if (used > len)
			used = len;
		for (size_t off = 0; off < used; off += 4096)
			(void)p[off];
		if (used > 0)
			(void)p[used - 1];
		/* Rewind decrements saved.pos in memory and reads fork_owner_sp/pid. */
		saved.pos = saved.pos;
		(void)*(volatile void *const *)&fork_owner_sp;
		(void)*(const volatile long *)&pid;
		(void)*(volatile unsigned char *const *)&fork_unwind_buf;
		(void)*(const volatile size_t *)&fork_unwind_len;
		(void)*(const volatile bool *)&fork_unwind_mapped;
	}
}

/* The program unwound to its caller here. */
static inline void clone_program(void)
{
	asyncify_stop_unwind();
	pid = kw_uk_clone(resume, stack_pointer(), SIGCHLD, NULL, NULL, NULL, NULL);
}

static inline __attribute__((always_inline)) void go_on(void)
{
	for (;;) {
		if (pid != 0)
			prefault_unwind_buf(false);
		asyncify_start_rewind(&saved);
		__uk_run_program(NULL);
		clone_program();
	}
}

/* The child begins here (main thread fork). */
static int resume(void *unused)
{
	(void)unused;
	ever_threaded = false;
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

/* The function of @tctx returned: because it ended, or unwound to its caller here? */
static inline __attribute__((always_inline)) bool clone_thread(struct thread_ctx *tctx)
{
	if (asyncify_get_state() != UNWINDING)
		return false;
	asyncify_stop_unwind();
	pid = kw_uk_clone(thread_resume, stack_pointer(), SIGCHLD, tctx, NULL, NULL, NULL);
	return true;
}

static inline __attribute__((always_inline)) int thread_go_on(struct thread_ctx *tctx)
{
	int (*fn)(void *) = tctx->fn;
	void *arg = tctx->arg;
	int r;

	do {
		if (pid != 0)
			prefault_unwind_buf(false);
		asyncify_start_rewind(&saved);
		r = fn(arg);
	} while (clone_thread(tctx));
	return r;
}

/* The child begins here (fork in a thread, or in a child of clone()). */
static int thread_resume(void *p)
{
	ever_threaded = false;
	pid = 0;
	return thread_go_on((struct thread_ctx *)p);
}

/* Where what clone() starts begins, so that it can call fork(). */
static int thread_start(void *p)
{
	struct thread_ctx *tctx = (struct thread_ctx *)p;
	int r = tctx->fn(tctx->arg);

	return clone_thread(tctx) ? thread_go_on(tctx) : r;
}

/* Called from musl's __clone() (weak hook) for all that has a function. */
int __uk_clone_fork_wrap(int (*fn)(void *), void *stack, int flags, void *arg,
			 int *ptid, void *tls, int *ctid)
{
	unsigned long top = ((unsigned long)stack - sizeof(struct thread_ctx)) & ~15UL;
	struct thread_ctx *tctx = (struct thread_ctx *)top;

	/* A vfork() child runs instead of its caller. */
	if ((flags & CLONE_VM) && !(flags & CLONE_VFORK))
		ever_threaded = true;
	tctx->fn = fn;
	tctx->arg = arg;
	return (int)kw_uk_clone(thread_start, (void *)top, flags, tctx, ptid, tls, ctid);
}

/* What _Fork() calls, with all signals blocked, in the place of libc.a's. */
long __uk_fork(void)
{
	void *sp = stack_pointer();
	long ok;

	if (asyncify_get_state() == REWINDING && sp == fork_owner_sp) {
		long ret = pid;
		void *buf = fork_unwind_mapped ? fork_unwind_buf : NULL;
		size_t len = fork_unwind_len;

		asyncify_stop_rewind();
		fork_unwind_buf = NULL;
		fork_unwind_len = 0;
		fork_unwind_mapped = false;
		fork_owner_sp = NULL;
		__sync_lock_release(&fork_lock);
		if (buf)
			kw_sys_munmap((long)buf, (long)len);
		return ret;
	}
	while (__sync_lock_test_and_set(&fork_lock, 1))
		kw_sys_sched_yield();
	ok = kw_uk_fork_stack();
	if (ok < 0) {
		__sync_lock_release(&fork_lock);
		return ok;
	}
	if (ok > 0 && (unsigned long)sp > (unsigned long)ok + FORK_STACK_MIN_ROOM) {
		fork_unwind_buf = (unsigned char *)(unsigned long)ok;
		fork_unwind_len = (size_t)((unsigned long)sp - 4096 - (unsigned long)ok);
		fork_unwind_mapped = false;
		prefault_unwind_buf(true);
		saved.pos = (char *)fork_unwind_buf;
		saved.end = (char *)fork_unwind_buf + fork_unwind_len;
	} else {
		long map = kw_sys_mmap(0, FORK_UNWIND_BYTES,
				       PROT_READ | PROT_WRITE,
				       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if ((unsigned long)map >= (unsigned long)-4095L) {
			__sync_lock_release(&fork_lock);
			return map;
		}
		fork_unwind_buf = (unsigned char *)map;
		fork_unwind_len = FORK_UNWIND_BYTES;
		fork_unwind_mapped = true;
		prefault_unwind_buf(true);
		saved.pos = (char *)fork_unwind_buf;
		saved.end = (char *)fork_unwind_buf + FORK_UNWIND_BYTES;
	}
	fork_owner_sp = sp;
	asyncify_start_unwind(&saved);
	return 0;
}
