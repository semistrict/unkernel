// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// A wasm64 program that uses fork() (crt/crt0_fork.c, arch/wasm/kernel/uk_fork.c). `forks suite` runs
// every test below and prints "ok NAME" or "not ok NAME: why" for each; `forks bench` measures.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vfork_call.h>
#include "anywhere.h"
#include "suite.h"

/* Where the program is, for exec. */
static const char *self;

/* Built for a mode in which each process has addresses of its own. Otherwise all share the kernel's, and take turns
 * at them (arch/wasm/kernel/uk_fork.c). */
#ifdef OWN_ADDRESSES
enum { own_addresses = 1 };
#else
enum { own_addresses = 0 };
#endif

static int data = 1;
static int zeroed[1000];
static _Thread_local int tls = 5;

/* Both go on where they were, each with its own data, heap, stack and TLS. */
static int test_memory(void)
{
	int local = 10, to_parent[2], to_child[2];
	char *heap = malloc(100000), *mapped, c;

	mapped = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(heap && mapped != MAP_FAILED && !pipe(to_parent) && !pipe(to_child));
	memset(heap, 'p', 100000);
	memset(mapped, 'p', 1 << 20);

	pid_t parent = getpid(), pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		CHILD_CHECK(getpid() != parent && getppid() == parent);
		CHILD_CHECK(local == 10 && data == 1 && tls == 5 && heap[99999] == 'p' && mapped[1 << 19] == 'p');
		local = 20, data = 2, tls = 6, zeroed[999] = 1;
		memset(heap, 'c', 100000);
		memset(mapped, 'c', 1 << 20);
		CHILD_CHECK(write(to_parent[1], "x", 1) == 1);
		/* The parent writes to all of it now. */
		CHILD_CHECK(read(to_child[0], &c, 1) == 1);
		CHILD_CHECK(local == 20 && data == 2 && tls == 6 && zeroed[999] == 1);
		for (int i = 0; i < 100000; i++)
			CHILD_CHECK(heap[i] == 'c');
		for (int i = 0; i < 1 << 20; i++)
			CHILD_CHECK(mapped[i] == 'c');
		_exit(0);
	}
	CHECK(read(to_parent[0], &c, 1) == 1);
	CHECK(local == 10 && data == 1 && tls == 5 && !zeroed[999]);
	for (int i = 0; i < 100000; i++)
		CHECK(heap[i] == 'p');
	for (int i = 0; i < 1 << 20; i++)
		CHECK(mapped[i] == 'p');
	local = 11, data = 3, tls = 7;
	memset(heap, 'q', 100000);
	memset(mapped, 'q', 1 << 20);
	CHECK(write(to_child[1], "x", 1) == 1);
	CHECK(!failed(pid));
	CHECK(local == 11 && data == 3 && tls == 7 && heap[0] == 'q' && mapped[(1 << 20) - 1] == 'q');
	data = 1, tls = 5;
	free(heap);
	munmap(mapped, 1 << 20);
	close(to_parent[0]), close(to_parent[1]), close(to_child[0]), close(to_child[1]);
	return 0;
}

/* They take turns many times, over a pipe too small for what they send. */
static int test_turns(void)
{
	enum { TURNS = 200 };
	int a[2], b[2];
	long sum = 0, n;

	CHECK(!pipe(a) && !pipe(b));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		for (long i = 0; i < TURNS; i++) {
			CHILD_CHECK(read(a[0], &n, sizeof(n)) == sizeof(n) && n == i);
			sum += n * 2;
			CHILD_CHECK(write(b[1], &sum, sizeof(sum)) == sizeof(sum));
		}
		_exit(0);
	}
	for (long i = 0; i < TURNS; i++) {
		CHECK(write(a[1], &i, sizeof(i)) == sizeof(i));
		sum += i;
		CHECK(read(b[0], &n, sizeof(n)) == sizeof(n) && n == 2 * sum);
	}
	CHECK(!failed(pid));
	close(a[0]), close(a[1]), close(b[0]), close(b[1]);

	/* More than a pipe holds. */
	CHECK(!pipe(a));
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		static char block[10000];
		close(a[0]);
		for (int i = 0; i < 50; i++) {
			memset(block, 'a' + i % 26, sizeof(block));
			for (size_t at = 0; at < sizeof(block);)
				at += write(a[1], block + at, sizeof(block) - at);
		}
		_exit(0);
	}
	close(a[1]);
	char buf[3000];
	size_t total = 0;
	while ((n = read(a[0], buf, sizeof(buf))) > 0)
		for (int i = 0; i < n; i++, total++)
			CHECK(buf[i] == (char)('a' + total / 10000 % 26));
	close(a[0]);
	CHECK(total == 500000 && !failed(pid));
	return 0;
}

/* What was unwound and wound up again: frames with arguments, locals, floats and calls by pointer. */
static double deep(int depth, double x, const char *s, int (*check)(int));

static int check_exit(int code)
{
	return code == 7;
}

static double deep(int depth, double x, const char *s, int (*check)(int))
{
	volatile int guard[16];
	double (*volatile next)(int, double, const char *, int (*)(int)) = deep;
	double r;

	for (int i = 0; i < 16; i++)
		guard[i] = depth * i;
	if (depth) {
		r = next(depth - 1, x * 1.5, s + 1, check) + x;
	} else {
		pid_t pid = fork();
		if (!pid) {
			r = strcmp(s, "end") ? -1 : x;
		} else {
			if (!check(WEXITSTATUS(status_of(pid))))
				return -1e300;
			r = x;
		}
	}
	for (int i = 0; i < 16; i++)
		if (guard[i] != depth * i)
			return -1e300;
	return r;
}

static int test_deep(void)
{
	static char s[204];
	double want = 0, x = 1;
	pid_t self = getpid();

	memset(s, 'x', 200);
	strcpy(s + 200, "end");
	for (int i = 0; i <= 200; i++, x *= 1.5)
		want += x;
	double got = deep(200, 1, s, check_exit);
	if (getpid() != self)
		_exit(got > want * 0.999 && got < want * 1.001 ? 7 : 98);
	CHECK(got > want * 0.999 && got < want * 1.001);
	return 0;
}

/* Children of children, and many of one. */
static int test_generations(void)
{
	int p[2], n;

	CHECK(!pipe(p));
	for (n = 0; n < 5; n++) {
		pid_t pid = fork();
		CHECK(pid >= 0);
		if (pid) {
			int ok = !failed(pid);
			CHILD_CHECK(ok || n);
			if (n)
				_exit(ok && write(p[1], &n, sizeof(n)) == sizeof(n) ? 0 : 97);
			CHECK(ok);
			break;
		}
	}
	if (n == 5)
		_exit(write(p[1], &n, sizeof(n)) == sizeof(n) ? 0 : 97);
	for (int want = 5; want; want--)
		CHECK(read(p[0], &n, sizeof(n)) == sizeof(n) && n == want);

	/* All at once, and they end in another order. */
	pid_t pids[20];
	for (int i = 0; i < 20; i++) {
		pids[i] = fork();
		CHECK(pids[i] >= 0);
		if (!pids[i]) {
			data = i;
			usleep((i * 7 % 20) * 1000);
			_exit(data == i ? i : 96);
		}
	}
	for (int i = 0; i < 20; i++)
		CHECK(status_of(pids[i]) == i << 8);
	CHECK(data == 1);
	close(p[0]), close(p[1]);
	return 0;
}

/* The child outlives its parent, whose memory it then has for itself. */
static int test_orphan(void)
{
	int p[2], n = 0;
	char *heap = malloc(50000);

	CHECK(!pipe(p));
	memset(heap, 'h', 50000);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		if (fork())
			_exit(0);
		while (getppid() != 1 && n++ < 1000)
			usleep(1000);
		for (int i = 0; i < 50000; i++)
			CHILD_CHECK(heap[i] == 'h');
		heap = realloc(heap, 200000);
		CHILD_CHECK(heap && heap[49999] == 'h');
		CHILD_CHECK(write(p[1], "o", 1) == 1);
		_exit(0);
	}
	CHECK(!failed(pid));
	char c;
	CHECK(read(p[0], &c, 1) == 1 && c == 'o');
	free(heap);
	close(p[0]), close(p[1]);
	return 0;
}

/* exec in the child, exit handlers, and what stdio had not written. */
static int test_exec(void)
{
	int p[2];
	char buf[64];

	CHECK(!pipe(p));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		dup2(p[1], 1);
		close(p[0]), close(p[1]);
		execl(self, "forks", "hello", "from the child", NULL);
		_exit(95);
	}
	close(p[1]);
	ssize_t n = read(p[0], buf, sizeof(buf) - 1);
	CHECK(n > 0);
	buf[n] = 0;
	CHECK(!strcmp(buf, "hello from the child\n") && !failed(pid));
	close(p[0]);

	CHECK(!pipe(p));
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		dup2(p[1], 1);
		printf("buffered");
		exit(0);
	}
	close(p[1]);
	n = read(p[0], buf, sizeof(buf) - 1);
	CHECK(n == 8 && !memcmp(buf, "buffered", 8) && !failed(pid));
	close(p[0]);
	/* vfork() is a fork() here. */
	pid = vfork();
	CHECK(pid >= 0);
	if (!pid)
		_exit(3);
	CHECK(status_of(pid) == 3 << 8);
	/* And what does not copy anything still works in such a program. */
	CHECK(!posix_spawn(&pid, self, NULL, NULL, (char *[]){ "forks", "exit", "4", NULL }, environ));
	CHECK(status_of(pid) == 4 << 8);
	return 0;
}

static jmp_buf jump;

static __attribute__((noinline)) void jump_back(int n)
{
	longjmp(jump, n);
}

/* fork() and then longjmp() inside a callee without returning to the setjmp() frame. */
static __attribute__((noinline)) void fork_and_jump(volatile pid_t *out_pid, int val)
{
	*out_pid = fork();
	longjmp(jump, val);
}

/* Indirect call returning pointer/i64 (aliases table index spill slot) that forks. */
static __attribute__((noinline)) long indirect_fork_callee(int tag)
{
	pid_t pid = fork();
	if (pid < 0)
		return -1;
	if (!pid)
		_exit(tag == 42 ? 0 : 96);
	return failed(pid) ? -1 : (long)tag + 100;
}

/* fork() between setjmp() and longjmp(). */
static int test_setjmp(void)
{
	/* Verify call_indirect returning i64 preserves callee index across fork() rewind! */
	long (*volatile fn)(int) = indirect_fork_callee;
	CHECK(fn(42) == 142);

	volatile int turns = 0;
	volatile pid_t pid = -1;
	int n = setjmp(jump);

	if (n < 3) {
		turns++;
		if (n == 1) {
			pid = fork();
			CHECK(pid >= 0);
		}
		jump_back(n + 1);
	}
	if (!pid)
		_exit(turns == 3 ? 0 : 94);
	CHECK(turns == 3 && !failed(pid));

	/* Also verify longjmp() thrown directly from a callee that forked! */
	volatile pid_t cpid = -1;
	volatile int landed = 0;
	int m = setjmp(jump);
	if (m == 0) {
		fork_and_jump(&cpid, 77);
		return 1;
	}
	landed = m;
	if (!cpid)
		_exit(landed == 77 ? 0 : 95);
	CHECK(cpid > 0 && landed == 77 && !failed(cpid));
	return 0;
}

/* fork() at any of the steps of a computation, and again soon after. */
static long steps, next_fork;
static int forks_left;
static pid_t children[2];

static KEPT long step(long v)
{
	if (++steps == next_fork && forks_left) {
		int i = --forks_left;
		/* Next where some of the functions that called this one have returned, and some have not. */
		next_fork += 1 + steps % 7;
		children[i] = fork();
		if (!children[i])
			children[0] = children[1] = 0;
	}
	return (long)(((uint64_t)(v ^ steps) * 1103515245 + 12345) & 0x7fffffff);
}

static int test_anywhere(void)
{
	pid_t parent = getpid();
	uint64_t want = compute();
	long all = steps;

	CHECK(all > 100);
	for (long at = 1; at <= all; at++) {
		steps = 0, next_fork = at, forks_left = 2;
		children[0] = children[1] = 0;
		uint64_t got = compute();
		int is_wrong = got != want || steps != all;
		for (int i = 0; i < 2; i++)
			if (children[i] < 0 || (children[i] && failed(children[i])))
				is_wrong |= 2;
		if (getpid() != parent)
			_exit(is_wrong);
		if (is_wrong)
			return fail("fork() at step %ld of %ld: %s", at, all, is_wrong & 1 ? "parent" : "child");
	}
	return 0;
}

static volatile sig_atomic_t signals, fork_in_handler, fork_errno;
static sigjmp_buf out;

static void count(int sig)
{
	(void)sig;
	signals++;
}

static void fork_there(int sig)
{
	(void)sig;
	fork_in_handler = fork();
	fork_errno = errno;
}

static void leave(int sig)
{
	(void)sig;
	siglongjmp(out, 1);
}

/* fork() far from the start of the stack, below where a handler ran. */
static __attribute__((noinline)) pid_t fork_below(void)
{
	char used[128 << 10];

	__asm__ volatile("" : : "r"(used) : "memory");
	pid_t pid = fork();
	__asm__ volatile("" : : "r"(used) : "memory");
	return pid;
}

static void exec_fork(int sig)
{
	(void)sig;
	execl(self, "forks", "fork", NULL);
	_exit(94);
}

static int test_signals(void)
{
	int p[2];

	signal(SIGUSR1, count);
	signals = 0;
	pid_t parent = getpid(), pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		/* The handler is the child's too, and its count its own. */
		raise(SIGUSR1);
		CHILD_CHECK(signals == 1);
		kill(parent, SIGUSR1);
		pause();
		_exit(93);
	}
	while (!signals)
		usleep(1000);
	CHECK(signals == 1);
	kill(pid, SIGTERM);
	CHECK(status_of(pid) == SIGTERM);

	/* A handler is called by the kernel, which cannot unwind. */
	signal(SIGUSR2, fork_there);
	fork_in_handler = 0;
	raise(SIGUSR2);
	CHECK(fork_in_handler == -1 && fork_errno == ENOSYS);
	/* Once it is left, also by a jump, fork() works, with the signal still blocked, too. */
	signal(SIGUSR2, leave);
	for (int save = 1; save >= 0; save--) {
		if (!sigsetjmp(out, save))
			raise(SIGUSR2);
		pid = fork_below();
		CHECK(pid >= 0);
		if (!pid)
			_exit(0);
		CHECK(!failed(pid));
	}
	sigset_t usr2;
	sigemptyset(&usr2);
	sigaddset(&usr2, SIGUSR2);
	CHECK(!sigprocmask(SIG_UNBLOCK, &usr2, NULL));
	/* And in a program that a handler ran in the place of its own. */
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		signal(SIGUSR2, exec_fork);
		raise(SIGUSR2);
		_exit(95);
	}
	CHECK(!failed(pid));

	/* SIGCHLD interrupts a read(), whose handler reaps. */
	signal(SIGCHLD, count);
	signals = 0;
	CHECK(!pipe(p));
	pid = fork();
	CHECK(pid >= 0);
	if (!pid)
		_exit(0);
	while (!signals)
		usleep(1000);
	CHECK(!failed(pid));
	signal(SIGCHLD, SIG_DFL);
	close(p[0]), close(p[1]);
	return 0;
}

/* MAP_SHARED memory is one for both, and so are the futexes in it. */
static int test_shared(void)
{
	struct { sem_t a, b; int n; } *shared;

	shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	CHECK(shared != MAP_FAILED && !sem_init(&shared->a, 1, 0) && !sem_init(&shared->b, 1, 0));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		for (int i = 0; i < 50; i++) {
			sem_wait(&shared->a);
			shared->n++;
			sem_post(&shared->b);
		}
		_exit(0);
	}
	for (int i = 0; i < 50; i++) {
		sem_post(&shared->a);
		sem_wait(&shared->b);
		CHECK(shared->n == i + 1);
	}
	CHECK(!failed(pid));
	munmap(shared, sizeof(*shared));
	return 0;
}

static void *add(void *arg)
{
	for (int i = 0; i < 100; i++) {
		__atomic_add_fetch((int *)arg, 1, __ATOMIC_RELAXED);
		sched_yield();
	}
	return arg;
}

static void *fork_in_thread(void *arg)
{
	pid_t pid = fork();

	if (!pid)
		_exit(0);
	*(int *)arg = pid < 0 ? errno : failed(pid);
	return NULL;
}

/* Threads run on in the parent while a child does, and a child can have threads. */
static int test_threads(void)
{
	pthread_t t[4];
	int n = 0, error = 0;

	for (int i = 0; i < 4; i++)
		CHECK(!pthread_create(&t[i], NULL, add, &n));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		int m = 0;
		for (int i = 0; i < 4; i++)
			CHILD_CHECK(!pthread_create(&t[i], NULL, add, &m));
		for (int i = 0; i < 4; i++)
			CHILD_CHECK(!pthread_join(t[i], NULL));
		_exit(m == 400 ? 0 : 92);
	}
	for (int i = 0; i < 4; i++)
		CHECK(!pthread_join(t[i], NULL));
	CHECK(n == 400 && !failed(pid));
	/* Where they take turns, not from another thread, whose return would be to the kernel. */
	CHECK(!pthread_create(&t[0], NULL, fork_in_thread, &error) && !pthread_join(t[0], NULL));
	CHECK(error == (own_addresses ? 0 : ENOSYS));
	return 0;
}

enum { NEIGHBOURS = 64, FORKS = 150 };
struct neighbours {
	char pages[NEIGHBOURS][65536];
	_Atomic int *turn; /* counts through them, fork() after fork() */
};

static void *write_to_neighbours(void *arg)
{
	struct neighbours *n = arg;

	for (int i = 0; i < FORKS * NEIGHBOURS; i++) {
		while (atomic_load(n->turn) <= i)
			sched_yield();
		n->pages[i % NEIGHBOURS][5000] = 1;
	}
	return NULL;
}

/*
 * After a fork(), two threads are the first to write to the same page, or to one near it: one itself, the other
 * through the kernel, at times before the first is done. It finds what the kernel wrote.
 */
static int test_neighbours(void)
{
	struct neighbours *n = mmap(NULL, sizeof(*n), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	_Atomic int *turn = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	uid_t me = getuid();
	pthread_t t;
	int p[2], lost = 0;
	char c;

	CHECK(n != MAP_FAILED && turn != MAP_FAILED && !pipe(p));
	n->turn = turn;
	CHECK(!pthread_create(&t, NULL, write_to_neighbours, n));
	for (int i = 0; i < FORKS * NEIGHBOURS; i += NEIGHBOURS) {
		for (int k = 0; k < NEIGHBOURS; k++)
			*(uid_t *)n->pages[k] = *(uid_t *)&n->pages[k][4096] = me + 1;
		pid_t pid = fork();
		CHECK(pid >= 0);
		if (!pid)
			_exit(read(p[0], &c, 1) != 1);
		for (int k = 0; k < NEIGHBOURS; k++) {
			volatile uid_t *id = (uid_t *)&n->pages[k][k % 2 * 4096];
			uid_t others[2];
			double until = now() + (i / NEIGHBOURS * 7 + k) % 240 / 4e6; /* up to 60 us */

			CHECK(*id == me + 1); /* it sees the page that the child has, too */
			atomic_store(turn, i + k + 1);
			while (now() < until)
				;
			CHECK(!getresuid((uid_t *)id, &others[0], &others[1]));
			lost += *id != me;
		}
		CHECK(write(p[1], "g", 1) == 1 && !failed(pid));
	}
	CHECK(!pthread_join(t, NULL));
	close(p[0]), close(p[1]);
	munmap(n, sizeof(*n)), munmap(turn, 4096);
	return lost ? fail("lost %d of %d", lost, FORKS * NEIGHBOURS) : 0;
}

static int wait_for_go(void *arg)
{
	char c;

	return read(*(int *)arg, &c, 1) == 1 ? 0 : 1;
}

/* Its function returns in two processes. */
static int fork_in_child(void *arg)
{
	pid_t pid = fork();

	(void)arg;
	if (pid < 0)
		return errno;
	return pid ? WEXITSTATUS(status_of(pid)) + 1 : 3;
}

static void *vfork_in_thread(void *arg)
{
	for (int i = 0; i < 20; i++) {
		pid_t pid = vfork_call(fork_in_child, NULL);

		if (pid < 0 || WEXITSTATUS(status_of(pid)) != 4)
			*(int *)arg = 1;
	}
	return NULL;
}

/* A vfork() child runs in its parent's memory, while a fork() of that has its turns. */
static int test_vfork_call(void)
{
	pthread_t t[3];
	int p[2], wrong = 0;

	CHECK(!pipe(p));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		for (int i = 0; i < 20; i++) {
			data = 1000 + i;
			usleep(500);
			CHILD_CHECK(data == 1000 + i);
		}
		_exit(write(p[1], "g", 1) == 1 ? 0 : 91);
	}
	pid_t child = vfork_call(wait_for_go, &p[0]);
	CHECK(child > 0 && !failed(child) && !failed(pid) && data == 1);
	close(p[0]), close(p[1]);

	/* It can fork() itself where one can from a thread, while others do. */
	if (own_addresses) {
		for (int i = 0; i < 3; i++)
			CHECK(!pthread_create(&t[i], NULL, vfork_in_thread, &wrong));
		vfork_in_thread(&wrong);
		for (int i = 0; i < 3; i++)
			CHECK(!pthread_join(t[i], NULL));
		CHECK(!wrong);
	} else {
		child = vfork_call(fork_in_child, NULL);
		CHECK(child > 0 && WEXITSTATUS(status_of(child)) == ENOSYS);
	}
	return 0;
}

/* What each maps and unmaps after the fork() is its own. */
static int test_unmap(void)
{
	enum { SIZE = 300000 };
	int p[2], q[2];
	char c;
	char *a = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	char *b = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	CHECK(a != MAP_FAILED && b != MAP_FAILED && !pipe(p) && !pipe(q));
	memset(a, 'a', SIZE);
	memset(b, 'b', SIZE);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		munmap(a, SIZE);
		CHILD_CHECK(write(p[1], "1", 1) == 1 && read(q[0], &c, 1) == 1);
		/* The parent unmapped b, and mapped as much again. */
		for (int i = 0; i < SIZE; i++)
			CHILD_CHECK(b[i] == 'b');
		_exit(0);
	}
	CHECK(read(p[0], &c, 1) == 1);
	for (int i = 0; i < SIZE; i++)
		CHECK(a[i] == 'a');
	munmap(b, SIZE);
	char *d = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(d != MAP_FAILED && (own_addresses || d != b));
	memset(d, 'd', SIZE);
	CHECK(write(q[1], "2", 1) == 1 && !failed(pid));
	munmap(a, SIZE), munmap(d, SIZE);
	close(p[0]), close(p[1]), close(q[0]), close(q[1]);
	return 0;
}

/* A child that crashes takes nothing with it. */
static int test_crash(void)
{
	pid_t pid = fork();

	CHECK(pid >= 0);
	if (!pid) {
		data = 77;
		*(volatile int *)(1L << 40) = 1;
	}
	CHECK(status_of(pid) == SIGSEGV && data == 1);
	return 0;
}

/* Free pages, with those that each CPU keeps at hand, more and more of them the more it uses. */
static long pages_free(void)
{
	long pages = sysconf(_SC_AVPHYS_PAGES), count;
	char line[128];
	FILE *f = fopen("/proc/zoneinfo", "r");

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f))
		if (sscanf(line, " count: %ld", &count) == 1)
			pages += count;
	fclose(f);
	return pages;
}

static long free_after_children(void)
{
	long most = 0;

	for (int i = 0; i < 200; i++) {
		pid_t pid = fork();

		if (pid < 0)
			return -1;
		if (!pid) {
			if (i % 2)
				execl(self, "forks", "exit", "0", NULL);
			_exit(0);
		}
		if (failed(pid))
			return -1;
	}
	/* The pages of a child that has ended are free a little later (RCU). */
	for (int i = 0; i < 20; i++) {
		long now = pages_free();

		if (now > most)
			most = now;
		usleep(5000);
	}
	return most;
}

/* Memory comes back: 600 children cost nothing, once every CPU has its fill of the kernel's caches. */
static int test_leaks(void)
{
	enum { AT_ONCE = 3, ROUNDS = 16 };
	long left[ROUNDS], lost = 0;

	for (int i = 0; i < ROUNDS; i++) {
		left[i] = free_after_children();
		CHECK(left[i] > 0);
		if (i < AT_ONCE)
			continue;
		lost = left[i - AT_ONCE] - left[i];
		if (lost <= 300)
			return 0;
	}
	return fail("%ld pages are gone after each 600 children", lost);
}

static const struct test tests[] = {
	{ "memory", test_memory },
	{ "turns", test_turns },
	{ "deep", test_deep },
	{ "generations", test_generations },
	{ "orphan", test_orphan },
	{ "exec", test_exec },
	{ "setjmp", test_setjmp },
	{ "anywhere", test_anywhere },
	{ "signals", test_signals },
	{ "shared", test_shared },
	{ "threads", test_threads },
	{ "neighbours", test_neighbours },
	{ "vfork_call", test_vfork_call },
	{ "unmap", test_unmap },
	{ "crash", test_crash },
	{ "leaks", test_leaks },
};

static void measure(const char *what, int n, int exec)
{
	double t = now();

	for (int i = 0; i < n; i++) {
		pid_t pid = fork();
		if (!pid) {
			if (exec)
				execl(self, "forks", "exit", "0", NULL);
			_exit(0);
		}
		status_of(pid);
	}
	printf("%s: %.0f us\n", what, (now() - t) / n * 1e6);
}

static int bench(void)
{
	measure("fork, exit, wait", 500, 0);
	measure("fork, exec, exit, wait", 200, 1);
	double t = now();
	for (int i = 0; i < 200; i++) {
		pid_t pid;
		posix_spawn(&pid, self, NULL, NULL, (char *[]){ "forks", "exit", "0", NULL }, environ);
		status_of(pid);
	}
	printf("posix_spawn, exit, wait: %.0f us\n", (now() - t) / 200 * 1e6);
	char *heap = malloc(16 << 20);
	memset(heap, 1, 16 << 20);
	measure("fork, exit, wait with a heap of 16 MiB", 50, 0);
	free(heap);
	return 0;
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "suite";

	self = "/proc/self/exe";
	if (!strcmp(mode, "hello"))
		return printf("hello %s\n", argv[2]) < 0;
	if (!strcmp(mode, "exit"))
		return atoi(argv[2]);
	if (!strcmp(mode, "fork")) {
		pid_t pid = fork_below();
		if (!pid)
			_exit(0);
		return pid < 0 || failed(pid);
	}
	if (!strcmp(mode, "bench"))
		return bench();
	return RUN_TESTS(tests, "fork ", argc > 2 ? argv[2] : NULL);
}
