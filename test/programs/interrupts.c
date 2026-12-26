// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// A wasm64 program that never asks for interrupts, and has to take them: `interrupts suite` runs every
// test below and prints "ok NAME" or "not ok NAME: why" for each. A host that stops programs
// wherever they are runs it with a short interval too (rekernel's REKERNEL_TICK_US=50), for many more places.

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char why[256];

static int fail(const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	vsnprintf(why, sizeof(why), format, ap);
	va_end(ap);
	return 1;
}

#define CHECK(cond) do { if (!(cond)) return fail("line %d: %s (errno %d)", __LINE__, #cond, errno); } while (0)

static double now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static int status_of(pid_t pid)
{
	int status;

	while (waitpid(pid, &status, 0) != pid)
		if (errno != EINTR)
			return -1;
	return status;
}

/* Uses the stack, floating point, a system call and errno. */
static volatile sig_atomic_t alarms;

static void on_alarm(int sig)
{
	static double scratch[64];
	volatile char frame[4096];

	memset((void *)frame, sig, sizeof(frame));
	for (int i = 0; i < 64; i++)
		scratch[i] = scratch[i] * 0.5 + alarms;
	(void)getppid();
	errno = EDOM;
	alarms++;
}

/* One SIGALRM each @us microseconds, or none more. */
static void alarm_each(long us)
{
	setitimer(ITIMER_REAL, &(struct itimerval){ { 0, us }, { 0, us } }, NULL);
}

/* A leaf function, whose locals may be below the stack pointer, with all registers in use. */
static __attribute__((noinline)) uint64_t mix(uint64_t x, int n)
{
	volatile uint64_t s[12];
	double a = 1.0, b = 0.5;

	for (int i = 0; i < 12; i++)
		s[i] = x + (uint64_t)i;
	for (int i = 0; i < n; i++) {
		x ^= x << 13, x ^= x >> 7, x ^= x << 17;
		s[i % 12] += x;
		a = a * 0.999 + b, b = b * 0.5 + (double)(x & 7);
	}
	for (int i = 0; i < 12; i++)
		x += s[i];
	return x + (uint64_t)(a * 1000) + (uint64_t)(b * 1000);
}

/* A computation has the same result with signal handlers in between. */
static int test_registers(void)
{
	const uint64_t want = mix(88172645463325252ull, 1000000);
	int before = alarms;

	alarm_each(200);
	for (int i = 0; i < 80; i++)
		CHECK(mix(88172645463325252ull, 1000000) == want);
	alarm_each(0);
	CHECK(alarms > before + 10);
	return 0;
}

static __attribute__((noinline)) int fork_below(int n, int *depth)
{
	int local[4] = { n, n + 1, n + 2, n + 3 }, ok;

	if (n) {
		ok = fork_below(n - 1, depth);
	} else {
		pid_t pid = fork();

		if (!pid)
			_exit(7);
		ok = pid > 0 && WEXITSTATUS(status_of(pid)) == 7;
	}
	++*depth;
	return ok && local[0] == n && local[3] == n + 3;
}

/* fork() winds the whole call stack up and down again: no handler may run meanwhile. */
static int test_fork(void)
{
	int before = alarms;

	alarm_each(100);
	for (int i = 0; i < 200; i++) {
		int depth = 0;

		CHECK(fork_below(200, &depth) && depth == 201);
	}
	alarm_each(0);
	CHECK(alarms > before);
	return 0;
}

static sigjmp_buf out;

static void on_leave(int sig)
{
	siglongjmp(out, sig);
}

/* A handler leaves an endless loop, which makes no system call. */
static int test_leave(void)
{
	volatile int in_loop = 0, before = 0;

	signal(SIGALRM, on_leave);
	for (volatile int i = 0; i < 200; i++) {
		volatile uint64_t spins = 0;
		int sig = sigsetjmp(out, 1);

		if (!sig) {
			ualarm(300, 0);
			for (;;)
				spins++;
		}
		CHECK(sig == SIGALRM);
		if (spins)
			in_loop++;
		else
			before++; /* on the way out of ualarm() */
	}
	CHECK(in_loop > before);
	return 0;
}

static __attribute__((noinline)) void jump(jmp_buf env, int value)
{
	longjmp(env, value);
}

static void *jump_often(void *arg)
{
	const int base = (int)(intptr_t)arg;

	for (volatile int i = 1; i < 100000; i++) {
		jmp_buf env;
		volatile int got = setjmp(env);

		if (!got)
			jump(env, base + i);
		if (got != base + i)
			return arg;
	}
	return NULL;
}

/* longjmp() is an exception of Wasm. Another thread's may come between its throw and its catch. */
static int test_exceptions(void)
{
	pthread_t t[8];
	void *wrong;

	alarm_each(200);
	for (int i = 0; i < 8; i++)
		CHECK(!pthread_create(&t[i], NULL, jump_often, (void *)((intptr_t)(i + 1) << 20)));
	for (int i = 0; i < 8; i++)
		CHECK(!pthread_join(t[i], &wrong) && !wrong);
	alarm_each(0);
	return 0;
}

static atomic_int turn;

static void *await_turn(void *arg)
{
	while (atomic_load_explicit(&turn, memory_order_relaxed) != (int)(intptr_t)arg)
		;
	atomic_fetch_add(&turn, 1);
	return NULL;
}

/* Of more threads than there are CPUs, each waits for the one after, without a system call. */
static int test_spin(void)
{
	enum { N = 9 };
	pthread_t t[N];

	for (int i = 0; i < N; i++)
		CHECK(!pthread_create(&t[i], NULL, await_turn, (void *)(intptr_t)(N - 1 - i)));
	for (int i = 0; i < N; i++)
		CHECK(!pthread_join(t[i], NULL));
	CHECK(turn == N);
	return 0;
}

/* A signal ends a process in an endless loop, and soon. */
static int test_kill(void)
{
	atomic_int *looping = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	double worst = 0;

	CHECK(looping != MAP_FAILED);
	for (int i = 0; i < 20; i++) {
		const int sig = i & 1 ? SIGKILL : SIGTERM;
		pid_t pid;
		int status;

		*looping = 0;
		pid = fork();
		CHECK(pid >= 0);
		if (!pid)
			for (*looping = 1;;)
				;
		while (!*looping)
			usleep(100);
		double from = now();
		kill(pid, sig);
		status = status_of(pid);
		CHECK(WIFSIGNALED(status) && WTERMSIG(status) == sig);
		if (now() - from > worst)
			worst = now() - from;
	}
	munmap(looping, 4096);
	printf("a process in an endless loop was gone %.1f ms after kill(), at worst\n", worst * 1e3);
	return 0;
}

static const struct {
	const char *name;
	int (*run)(void);
} tests[] = {
	{ "registers", test_registers },
	{ "fork", test_fork },
	{ "leave", test_leave },
	{ "exceptions", test_exceptions },
	{ "spin", test_spin },
	{ "kill", test_kill },
};

int main(int argc, char **argv)
{
	const char *only = argc > 2 ? argv[2] : NULL;
	int bad = 0;

	for (size_t i = 0; i < sizeof(tests) / sizeof(*tests); i++) {
		if (only && strcmp(only, tests[i].name))
			continue;
		fflush(stdout);
		sigaction(SIGALRM, &(struct sigaction){ .sa_handler = on_alarm, .sa_flags = SA_RESTART }, NULL);
		if (tests[i].run()) {
			alarm_each(0);
			printf("not ok interrupt %s: %s\n", tests[i].name, why);
			bad++;
		} else {
			printf("ok interrupt %s\n", tests[i].name);
		}
	}
	fflush(stdout);
	return bad != 0;
}
