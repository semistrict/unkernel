// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// A wasm64 program whose tasks change CPUs, where they can (programs in windows, arch/wasm/kernel/uk_mmu.c):
// `cpus suite COUNT` runs every test below in a guest of COUNT CPUs.

#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include "suite.h"

static int cpus;

static cpu_set_t all_cpus(void)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	for (int cpu = 0; cpu < cpus; cpu++)
		CPU_SET(cpu, &set);
	return set;
}

/* 0 if @task (0: the caller) may run on @cpu only from now on. */
static int pin(pid_t task, int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return sched_setaffinity(task, sizeof(set), &set);
}

static int unpin(void)
{
	cpu_set_t set = all_cpus();

	return sched_setaffinity(0, sizeof(set), &set);
}

/* 0 if the caller is on @cpu, and on no other, when this returns. */
static int go_to(int cpu)
{
	return pin(0, cpu) || sched_getcpu() != cpu;
}

static void *shared_page(void)
{
	void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);

	return page == MAP_FAILED ? NULL : page;
}

/* Programs may use all of the guest's CPUs, and see how many those are. */
static int test_affinity(void)
{
	cpu_set_t set, all = all_cpus();

	CHECK(!sched_getaffinity(0, sizeof(set), &set));
	CHECK(CPU_EQUAL(&set, &all));
	CHECK(sysconf(_SC_NPROCESSORS_ONLN) == cpus);
	return 0;
}

static _Thread_local int tls = 5;

/* Changes CPUs at each of @n calls down the stack, and has what it had before after it. */
static __attribute__((noinline)) double moving(int n, double x, int *bad)
{
	const int local[4] = { n, n + 1, n + 2, n + 3 };
	const double y = x * 0.75 + n;

	if (go_to(n % cpus))
		++*bad;
	const double below = n ? moving(n - 1, y, bad) : 1;

	if (go_to((n + 1) % cpus) || local[0] != n || local[3] != n + 3)
		++*bad;
	return below * 0.5 + y;
}

static double expected(int n, double x)
{
	const double y = x * 0.75 + n;

	return (n ? expected(n - 1, y) : 1) * 0.5 + y;
}

/* sched_setaffinity() of the task itself. */
static int test_moves(void)
{
	const int *const at = &tls;
	int bad = 0;

	tls = 6;
	for (int i = 0; i < 10; i++)
		CHECK(moving(100, i, &bad) == expected(100, i) && !bad);
	CHECK(at == &tls && tls == 6);
	CHECK(!unpin());
	return 0;
}

static uint64_t mix(uint64_t x, int n)
{
	double a = 1.0;

	for (int i = 0; i < n; i++) {
		x ^= x << 13, x ^= x >> 7, x ^= x << 17;
		a = a * 0.999 + (double)(x & 7);
	}
	return x + (uint64_t)(a * 1000);
}

/* A process that computes, and makes no system call of its own accord, is sent from CPU to CPU. */
static int test_sent(void)
{
	struct { atomic_int rounds, bad, stop; } *shared = shared_page();
	const uint64_t want = mix(88172645463325252ull, 100000);
	pid_t pid;

	CHECK(shared);
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		while (!shared->stop) {
			if (mix(88172645463325252ull, 100000) != want)
				shared->bad++;
			shared->rounds++;
		}
		_exit(0);
	}
	for (int i = 0; i < 100; i++) {
		const int before = shared->rounds;

		CHECK(!pin(pid, i % cpus));
		while (shared->rounds < before + 2)
			usleep(100);
	}
	shared->stop = 1;
	CHECK(!failed(pid) && !shared->bad);
	munmap(shared, 4096);
	return 0;
}

static volatile sig_atomic_t handled, target;
static sigjmp_buf out;

static void on_signal(int sig)
{
	(void)sig;
	pin(0, target);
	handled++;
}

static void on_leave(int sig)
{
	pin(0, target);
	siglongjmp(out, sig);
}

/* A handler sends the task elsewhere, where that goes on once the handler is done: the way that it was called goes
 * through the kernel, so it may not move before. */
static int test_handlers(void)
{
	signal(SIGUSR1, on_signal);
	signal(SIGUSR2, on_leave);
	for (volatile int i = 0; i < 200; i++) {
		target = i % cpus;
		raise(SIGUSR1);
		sched_yield();
		CHECK(handled == i + 1 && sched_getcpu() == target);

		target = (i + 1) % cpus;
		if (!sigsetjmp(out, 1))
			raise(SIGUSR2);
		sched_yield();
		CHECK(sched_getcpu() == target);
	}
	CHECK(!unpin());
	return 0;
}

static __attribute__((noinline)) void leave(jmp_buf env, int n, int value)
{
	if (go_to(n % cpus))
		value = -1;
	if (!n)
		longjmp(env, value);
	leave(env, n - 1, value);
	__asm__ volatile("" : : : "memory");
}

/* longjmp(), an exception of Wasm, to where another CPU called setjmp(). */
static int test_exceptions(void)
{
	for (volatile int i = 1; i < 200; i++) {
		jmp_buf env;
		volatile int got = 0;

		CHECK(!go_to(i % cpus));
		if ((got = setjmp(env)) == 0)
			leave(env, 5, i);
		CHECK(got == i);
	}
	CHECK(!unpin());
	return 0;
}

static pthread_barrier_t barrier;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static int counted;

static void *thread(void *arg)
{
	const int id = (int)(intptr_t)arg;
	const int *const at = &tls;

	tls = id;
	pthread_barrier_wait(&barrier);
	for (int i = 0; i < 200; i++) {
		if (go_to((id + i) % cpus) || at != &tls || tls != id)
			return arg;
		pthread_mutex_lock(&mutex);
		counted++;
		pthread_mutex_unlock(&mutex);
	}
	return NULL;
}

/* Threads that all change CPUs, and share a lock. */
static int test_threads(void)
{
	enum { N = 8 };
	pthread_t threads[N];
	void *wrong;

	counted = 0;
	pthread_barrier_init(&barrier, NULL, N);
	for (int i = 0; i < N; i++)
		CHECK(!pthread_create(&threads[i], NULL, thread, (void *)(intptr_t)(i + 1)));
	for (int i = 0; i < N; i++)
		CHECK(!pthread_join(threads[i], &wrong) && !wrong);
	CHECK(counted == N * 200);
	return 0;
}

/* fork() on another CPU than the program started on, and an exec on another than the fork(). */
static int test_fork(void)
{
	for (int i = 0; i < 100; i++) {
		CHECK(!go_to(i % cpus));
		pid_t pid = fork();

		CHECK(pid >= 0);
		if (!pid) {
			CHILD_CHECK(sched_getcpu() == i % cpus);
			CHILD_CHECK(!go_to((i + 1) % cpus));
			if (i % 2)
				_exit(0);
			execl("/proc/self/exe", "cpus", "on", (char[]){ (char)('0' + (i + 1) % cpus % 10), 0 }, NULL);
			_exit(98);
		}
		CHECK(!failed(pid));
	}
	CHECK(!unpin());
	return 0;
}

/* As many processes as CPUs, which start on one, end up with one each. */
static int test_spread(void)
{
	const int n = cpus < 8 ? cpus : 8;
	struct { atomic_int go, stop, cpu[8]; } *shared = shared_page();
	const double start = now();
	pid_t pids[8];
	cpu_set_t seen;

	CHECK(shared);
	CHECK(!pin(0, 0));
	for (int i = 0; i < n; i++) {
		CHECK((pids[i] = fork()) >= 0);
		if (pids[i])
			continue;
		CHILD_CHECK(sched_getcpu() == 0);
		while (!shared->go)
			sched_yield();
		CHILD_CHECK(!unpin());
		while (!shared->stop) {
			mix(1, 100000);
			shared->cpu[i] = sched_getcpu();
		}
		_exit(0);
	}
	CHECK(!unpin());
	shared->go = 1;
	do {
		usleep(1000);
		CPU_ZERO(&seen);
		for (int i = 0; i < n; i++)
			CPU_SET(shared->cpu[i], &seen);
	} while (CPU_COUNT(&seen) < n && now() - start < 20);
	shared->stop = 1;
	for (int i = 0; i < n; i++)
		CHECK(!failed(pids[i]));
	if (CPU_COUNT(&seen) < n)
		return fail("%d processes were on %d CPUs still, after %.0f s", n, CPU_COUNT(&seen), now() - start);
	printf("%d processes had a CPU each after %.0f ms\n", n, (now() - start) * 1e3);
	munmap(shared, 4096);
	return 0;
}

static long faults(void)
{
	struct rusage usage;

	getrusage(RUSAGE_SELF, &usage);
	return usage.ru_minflt;
}

static size_t differs(const char *memory, char from, size_t len)
{
	size_t n = 0;

	for (size_t i = 0; i < len; i++)
		n += memory[i] != from;
	return n;
}

/* A fault costs a program in a window much more than the memory does that it gets, so there have to be few. */
static int test_faults(void)
{
	enum { BLOCKS = 32, BLOCK = 128 << 10, HEAP = 4 << 20, LEAST = 64 << 10 };
	char *blocks[BLOCKS], *heap, byte;
	int parent_wrote[2];
	long before = faults(), taken;
	pid_t pid;

	/* As malloc() has them for its larger blocks. */
	for (int i = 0; i < BLOCKS; i++) {
		blocks[i] = mmap(NULL, BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		CHECK(blocks[i] != MAP_FAILED);
		memset(blocks[i], 1, BLOCK);
	}
	taken = faults() - before;
	if (taken > BLOCKS * (BLOCK / LEAST + 1))
		return fail("%ld faults in %d new mappings of 128 KiB", taken, BLOCKS);
	for (int i = 0; i < BLOCKS; i++)
		CHECK(!munmap(blocks[i], BLOCK));

	heap = mmap(NULL, HEAP, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(heap != MAP_FAILED);
	memset(heap, 1, HEAP);

	/* The memory is the parent's alone again once the child is gone, */
	CHECK((pid = fork()) >= 0);
	if (!pid)
		_exit(differs(heap, 1, HEAP) != 0);
	CHECK(!failed(pid));
	before = faults();
	memset(heap, 2, HEAP);
	taken = faults() - before;
	if (taken > HEAP / LEAST + 16)
		return fail("%ld faults in 4 MiB after a fork()", taken);

	/* and not before that. */
	CHECK(!pipe(parent_wrote));
	CHECK((pid = fork()) >= 0);
	if (!pid) {
		CHILD_CHECK(read(parent_wrote[0], &byte, 1) == 1);
		CHILD_CHECK(!differs(heap, 2, HEAP));
		_exit(0);
	}
	for (size_t i = 0; i < HEAP; i += 5000)
		heap[i] = 3;
	CHECK(write(parent_wrote[1], "", 1) == 1);
	CHECK(!failed(pid));
	CHECK(differs(heap, 2, HEAP) == (HEAP + 4999) / 5000);
	memset(heap, 4, HEAP);
	CHECK(!differs(heap, 4, HEAP));
	close(parent_wrote[0]);
	close(parent_wrote[1]);
	munmap(heap, HEAP);
	return 0;
}

static const struct test tests[] = {
	{ "affinity", test_affinity },
	{ "moves", test_moves },
	{ "sent", test_sent },
	{ "handlers", test_handlers },
	{ "exceptions", test_exceptions },
	{ "threads", test_threads },
	{ "fork", test_fork },
	{ "spread", test_spread },
	{ "faults", test_faults },
};

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "on"))
		return sched_getcpu() % 10 != atoi(argv[2]);
	cpus = argc > 2 ? atoi(argv[2]) : (int)sysconf(_SC_NPROCESSORS_ONLN);
	return RUN_TESTS(tests, "cpus ", argc > 3 ? argv[3] : NULL);
}
