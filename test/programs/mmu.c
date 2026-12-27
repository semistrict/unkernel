// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// Software-MMU isolated wasm64 program (pic-fork-mmu) testing memory
// protection, demand paging, mprotect/munmap, MAP_SHARED, unaligned cross-page
// accesses across non-contiguous CoW physical pages, signals/siglongjmp,
// pthreads, and Copy-on-Write fork().

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "suite.h"

/* The kernel's: 4 KiB, or 16 KiB for hosts whose MMU has no smaller ones. */
static size_t page_size;

static int global_data = 0x12345678;
static int global_bss[1024];
static _Thread_local int tls_var = 77;
/* Aligned to more than a page, and of more than one. */
#define TLS_WIDE_ALIGN 32768
static _Thread_local _Alignas(TLS_WIDE_ALIGN) struct {
	int first;
	char middle[2 * TLS_WIDE_ALIGN];
	int last;
} tls_wide = { .first = 1, .last = 2 };
static int ctor_ran;

__attribute__((constructor)) static void init_ctor(void)
{
	ctor_ran = 1;
	page_size = (size_t)sysconf(_SC_PAGESIZE);
}

static int expect_segv(void (*fn)(void))
{
	pid_t pid = fork();

	CHECK(pid >= 0);
	if (!pid) {
		fn();
		_exit(0);
	}
	int st = status_of(pid);
	CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
	return 0;
}

/* That the thread finds its own as linked; it is not afterwards. */
static int tls_wide_is_new(void)
{
	int is_new = !((uintptr_t)&tls_wide % TLS_WIDE_ALIGN) &&
		     tls_wide.first == 1 && tls_wide.last == 2;

	for (size_t i = 0; i < sizeof(tls_wide.middle); i++)
		is_new &= !tls_wide.middle[i];
	memset(&tls_wide, 0xaa, sizeof(tls_wide));
	return is_new;
}

/* 1. Virtual address layout, constructors, TLS, brk/malloc, mmap < 4 GiB. */
static int test_layout(void)
{
	int local = 42;
	uintptr_t data_va = (uintptr_t)&global_data;
	uintptr_t stack_va = (uintptr_t)&local;
	void *p = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	char *h = malloc(128 * 1024);

	CHECK(ctor_ran == 1 && global_data == 0x12345678 && global_bss[1023] == 0 && tls_var == 77);
	CHECK(tls_wide_is_new());
	CHECK(data_va >= 0x00100000UL && data_va < 0x10000000UL);
	CHECK(stack_va > 0xE0000000UL && stack_va < 0xF0000000UL);
	CHECK(p != MAP_FAILED && (uintptr_t)p < (1ULL << 32));
	CHECK(h && (uintptr_t)h < (1ULL << 32));
	memset(p, 0x5a, 65536);
	memset(h, 0x3c, 128 * 1024);
	CHECK(((unsigned char *)p)[65535] == 0x5a && h[128 * 1024 - 1] == 0x3c);
	free(h);
	CHECK(munmap(p, 65536) == 0);
	return 0;
}

/* 2. Fault isolation: NULL, unmapped, high >= 4 GiB, and low kernel addresses. */
static void deref_null_read(void)
{
	volatile int *p = NULL;
	(void)*p;
}

static void deref_null_write(void)
{
	volatile int *p = NULL;
	*p = 1;
}

static void deref_unmapped(void)
{
	volatile int *p = (volatile int *)0x50000000UL;
	(void)*p;
}

static void deref_above_4g(void)
{
	volatile int *p = (volatile int *)0x100100000ULL;
	(void)*p;
}

static void deref_neg_one(void)
{
	volatile char *p = (volatile char *)MAP_FAILED;
	(void)*p;
}

static void deref_kernel_low(void)
{
	volatile int *p = (volatile int *)0x10000UL;
	*p = 0xdeadbeef;
}

static int test_fault_isolation(void)
{
	CHECK(expect_segv(deref_null_read) == 0);
	CHECK(expect_segv(deref_null_write) == 0);
	CHECK(expect_segv(deref_unmapped) == 0);
	CHECK(expect_segv(deref_above_4g) == 0);
	CHECK(expect_segv(deref_neg_one) == 0);
	CHECK(expect_segv(deref_kernel_low) == 0);
	/* Parent state is completely intact after 6 child crashes. */
	CHECK(global_data == 0x12345678);
	return 0;
}

/* 3. mprotect(PROT_READ / PROT_NONE / PROT_READ|PROT_WRITE) & munmap enforcement
 *    in the SAME address space with pre-warmed host page table entries. */
static volatile char *g_prot_page;

static void warm_and_mprotect_ro_write(void)
{
	/* Populate both pt_read and pt_write for page 0 in this child's own mm. */
	g_prot_page[123] = 77;
	if (g_prot_page[123] != 77)
		_exit(91);
	if (mprotect((void *)g_prot_page, page_size, PROT_READ) != 0)
		_exit(92);
	/* Read must still succeed; write must trap via invalidated pt_write! */
	if (g_prot_page[123] != 77)
		_exit(93);
	g_prot_page[123] = 9;
}

static void warm_and_mprotect_none_read(void)
{
	g_prot_page[123] = 77;
	if (g_prot_page[123] != 77)
		_exit(91);
	if (mprotect((void *)g_prot_page, page_size, PROT_NONE) != 0)
		_exit(92);
	/* Read must trap via invalidated pt_read! */
	(void)g_prot_page[123];
}

static void warm_and_munmap_read(void)
{
	g_prot_page[123] = 77;
	if (g_prot_page[123] != 77)
		_exit(91);
	if (munmap((void *)g_prot_page, page_size) != 0)
		_exit(92);
	/* Read must trap via invalidated pt_read! */
	(void)g_prot_page[123];
}

static int test_mprotect_munmap(void)
{
	char *p = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	CHECK(p != MAP_FAILED);
	p[123] = 77;
	p[page_size + 123] = 88;
	g_prot_page = p;

	/* Same-mm invalidation: each child warms its own host PT before mprotect/munmap. */
	CHECK(expect_segv(warm_and_mprotect_ro_write) == 0);
	CHECK(expect_segv(warm_and_mprotect_none_read) == 0);
	CHECK(expect_segv(warm_and_munmap_read) == 0);

	/* Also check parent mprotect transitions & restore RW preserves contents. */
	CHECK(mprotect(p, page_size, PROT_READ) == 0);
	CHECK(p[123] == 77);
	p[page_size + 123] = 89;
	CHECK(mprotect(p, page_size, PROT_NONE) == 0);
	CHECK(mprotect(p, page_size, PROT_READ | PROT_WRITE) == 0);
	CHECK(p[123] == 77);
	p[123] = 78;
	CHECK(p[123] == 78 && p[page_size + 123] == 89);

	CHECK(munmap(p, page_size) == 0);
	CHECK(p[page_size + 123] == 89);
	CHECK(munmap(p + page_size, page_size) == 0);
	return 0;
}

/* 4. Real Copy-on-Write fork() over 16 MiB private mapping. */
static int test_cow_fork(void)
{
	const size_t n_pages = (16 << 20) / page_size;
	const size_t total = n_pages * page_size;
	unsigned char *buf = mmap(NULL, total, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	int to_parent[2], to_child[2];
	char c;

	CHECK(buf != MAP_FAILED && !pipe(to_parent) && !pipe(to_child));
	for (size_t i = 0; i < n_pages; i++)
		buf[i * page_size] = (unsigned char)((i * 31 + 7) & 0xff);

	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		/* Read all 16 MiB without breaking CoW. */
		for (size_t i = 0; i < n_pages; i++)
			CHILD_CHECK(buf[i * page_size] == (unsigned char)((i * 31 + 7) & 0xff));
		/* Write only 2 pages (CoW copies only those 2 pages). */
		buf[0] = 0xAA;
		buf[(n_pages - 1) * page_size] = 0xBB;
		global_data = 0xCAFEBABE;
		CHILD_CHECK(write(to_parent[1], "1", 1) == 1);
		CHILD_CHECK(read(to_child[0], &c, 1) == 1);
		/* Parent mutated page 100 and global_data; child must not see parent's writes. */
		CHILD_CHECK(buf[0] == 0xAA);
		CHILD_CHECK(buf[100 * page_size] == (unsigned char)((100 * 31 + 7) & 0xff));
		CHILD_CHECK(buf[(n_pages - 1) * page_size] == 0xBB);
		CHILD_CHECK(global_data == (int)0xCAFEBABE);
		_exit(0);
	}

	CHECK(read(to_parent[0], &c, 1) == 1);
	/* Parent must still see original bytes everywhere. */
	for (size_t i = 0; i < n_pages; i++)
		CHECK(buf[i * page_size] == (unsigned char)((i * 31 + 7) & 0xff));
	CHECK(global_data == 0x12345678);
	/* Mutate page 100 in parent. */
	buf[100 * page_size] = 0xCC;
	CHECK(write(to_child[1], "2", 1) == 1);
	CHECK(status_of(pid) == 0);
	CHECK(buf[0] == (unsigned char)7 && buf[100 * page_size] == 0xCC);
	close(to_parent[0]), close(to_parent[1]), close(to_child[0]), close(to_child[1]);
	CHECK(munmap(buf, total) == 0);
	return 0;
}

/* 5. MAP_SHARED across fork(). */
static int test_map_shared(void)
{
	volatile uint32_t *sh = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
				     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	int p1[2], p2[2];
	char c;

	CHECK(sh != MAP_FAILED && !pipe(p1) && !pipe(p2));
	sh[0] = 111;
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		CHILD_CHECK(sh[0] == 111);
		sh[0] = 222;
		sh[1] = 333;
		CHILD_CHECK(write(p1[1], "a", 1) == 1);
		CHILD_CHECK(read(p2[0], &c, 1) == 1);
		CHILD_CHECK(sh[0] == 444 && sh[1] == 333);
		_exit(0);
	}
	CHECK(read(p1[0], &c, 1) == 1);
	CHECK(sh[0] == 222 && sh[1] == 333);
	sh[0] = 444;
	CHECK(write(p2[1], "b", 1) == 1);
	CHECK(status_of(pid) == 0);
	close(p1[0]), close(p1[1]), close(p2[0]), close(p2[1]);
	CHECK(munmap((void *)sh, page_size) == 0);
	return 0;
}

/* 6. File-backed mmap (demand-paged reads, MAP_SHARED writeback, MAP_PRIVATE CoW). */
static int test_file_mmap(void)
{
	const char *path = "/tmp/mmu-file-test";
	int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
	const size_t size = 2 * page_size;
	char *init = malloc(size);

	CHECK(fd >= 0 && init);
	for (size_t i = 0; i < size; i++)
		init[i] = (char)((i * 13 + 3) & 0xff);
	CHECK(write(fd, init, size) == (ssize_t)size);

	/* MAP_PRIVATE: reads file, writes do not modify file. */
	char *priv = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	CHECK(priv != MAP_FAILED);
	CHECK(memcmp(priv, init, size) == 0);
	priv[page_size] ^= 0xff;
	CHECK(munmap(priv, size) == 0);

	/* MAP_SHARED: reads original file, writes persist to file. */
	char *sh = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(sh != MAP_FAILED);
	CHECK(sh[page_size] == init[page_size]);
	memcpy(sh + page_size - 6, "MMU_SHARED_OK!", 14);
	CHECK(msync(sh, size, MS_SYNC) == 0);
	CHECK(munmap(sh, size) == 0);

	char verify[14] = { 0 };
	CHECK(pread(fd, verify, 14, page_size - 6) == 14);
	CHECK(memcmp(verify, "MMU_SHARED_OK!", 14) == 0);
	close(fd);
	unlink(path);
	free(init);
	return 0;
}

/* 7. Unaligned loads/stores & overlapping memcpy/memmove across non-contiguous CoW pages. */
static int test_cross_page(void)
{
	unsigned char *p = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(p != MAP_FAILED);
	for (size_t i = 0; i < 2 * page_size; i++)
		p[i] = (unsigned char)(i & 0xff);

	/* Fork and break CoW on page 1 ONLY in child, so page 0 and page 1 have non-contiguous PAs! */
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		/* Break CoW on page 1 only (page 0 stays shared read-only initially, then break CoW on page 0 too -> two different newly allocated physical pages). */
		p[page_size + 100] = 0x77;
		/* Unaligned u16/u32/u64 reads across the boundary! */
		uint16_t v16;
		uint32_t v32;
		uint64_t v64;
		memcpy(&v16, p + page_size - 1, 2);
		CHILD_CHECK(v16 == (uint16_t)(0xff | (0x00 << 8)));
		memcpy(&v32, p + page_size - 2, 4);
		CHILD_CHECK(v32 == 0x0100fffeU);
		memcpy(&v64, p + page_size - 4, 8);
		CHILD_CHECK(v64 == 0x03020100fffefdfcULL);

		/* Unaligned stores across the boundary (also triggers CoW on page 0!). */
		uint64_t w64 = 0x1122334455667788ULL;
		memcpy(p + page_size - 3, &w64, 8);
		uint64_t r64 = 0;
		memcpy(&r64, p + page_size - 3, 8);
		CHILD_CHECK(r64 == w64);
		CHILD_CHECK(p[page_size - 3] == 0x88 && p[page_size] == 0x55 && p[page_size + 4] == 0x11);

		/* Overlapping memmove forward & backward across page boundary. */
		for (size_t i = 0; i < 2 * page_size; i++)
			p[i] = (unsigned char)((i * 7 + 1) & 0xff);
		memmove(p + page_size - 96, p + page_size - 196, 300); /* dst > src, crosses it */
		for (int i = 0; i < 300; i++)
			CHILD_CHECK(p[page_size - 96 + i] == (unsigned char)(((page_size - 196 + i) * 7 + 1) & 0xff));
		memmove(p + page_size - 146, p + page_size - 96, 300); /* dst < src, crosses it */
		for (int i = 0; i < 300; i++)
			CHILD_CHECK(p[page_size - 146 + i] == (unsigned char)(((page_size - 196 + i) * 7 + 1) & 0xff));
		_exit(0);
	}
	CHECK(status_of(pid) == 0);
	/* Parent untouched! */
	CHECK(p[page_size - 3] == ((page_size - 3) & 0xff) && p[page_size + 100] == ((page_size + 100) & 0xff));
	CHECK(munmap(p, 2 * page_size) == 0);
	return 0;
}

/* 8. Signals, SA_SIGINFO, siglongjmp (100x to verify zero kernel stack leak), and fork() after siglongjmp. */
static sigjmp_buf g_jmp;
static volatile int g_sig_got;
static volatile int g_sig_si_signo;

static void siginfo_handler(int sig, siginfo_t *si, void *uc)
{
	(void)uc;
	g_sig_got = sig;
	g_sig_si_signo = si ? si->si_signo : -1;
	siglongjmp(g_jmp, 1);
}

static int test_signals_and_longjmp(void)
{
	struct sigaction sa = { 0 };
	sa.sa_sigaction = siginfo_handler;
	sa.sa_flags = SA_SIGINFO;
	CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);

	for (int i = 0; i < 100; i++) {
		g_sig_got = 0;
		g_sig_si_signo = 0;
		if (sigsetjmp(g_jmp, 1) == 0) {
			raise(SIGUSR1);
			return fail("siglongjmp did not jump on iter %d", i);
		}
		CHECK(g_sig_got == SIGUSR1 && g_sig_si_signo == SIGUSR1);
	}
	/* Sustained dynamic syscall() + siglongjmp() must leak 0 bytes of kernel stack. */
	pid_t me = getpid();
	for (int i = 0; i < 1024; i++) {
		g_sig_got = 0;
		if (sigsetjmp(g_jmp, 1) == 0) {
			syscall(SYS_tgkill, me, me, SIGUSR1);
			return fail("dynamic syscall siglongjmp did not jump on iter %d", i);
		}
		CHECK(g_sig_got == SIGUSR1);
	}
	signal(SIGUSR1, SIG_DFL);

	/* fork() must still work after siglongjmp()! */
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid)
		_exit(42);
	CHECK(status_of(pid) == (42 << 8));
	return 0;
}

/* 9. Multithreading (pthreads + real Linux futex + per-thread kw_uk_usp and kw_uk_tls). */
static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_shared_sum;

static void *worker_fn(void *arg)
{
	int id = (int)(intptr_t)arg;
	volatile int stack_buf[64];

	if (!tls_wide_is_new())
		return (void *)(intptr_t)-3;
	tls_var = 1000 + id;
	for (int i = 0; i < 64; i++)
		stack_buf[i] = id * 100 + i;
	for (int i = 0; i < 500; i++) {
		pthread_mutex_lock(&g_mtx);
		g_shared_sum += id;
		pthread_mutex_unlock(&g_mtx);
	}
	for (int i = 0; i < 64; i++)
		if (stack_buf[i] != id * 100 + i)
			return (void *)(intptr_t)-1;
	if (tls_var != 1000 + id)
		return (void *)(intptr_t)-2;
	return (void *)(intptr_t)(id * 10);
}

static int test_threads(void)
{
	pthread_t th[4];
	void *ret;

	g_shared_sum = 0;
	for (int i = 0; i < 4; i++)
		CHECK(pthread_create(&th[i], NULL, worker_fn, (void *)(intptr_t)(i + 1)) == 0);
	for (int i = 0; i < 4; i++) {
		CHECK(pthread_join(th[i], &ret) == 0);
		CHECK((intptr_t)ret == (i + 1) * 10);
	}
	CHECK(g_shared_sum == (1 + 2 + 3 + 4) * 500);
	CHECK(tls_var == 77);
	return 0;
}

/* What the machine has for programs that is not in use yet. */
static size_t free_memory(void)
{
	return (size_t)sysconf(_SC_AVPHYS_PAGES) * page_size;
}

/* The blocks have up to 32 << heap_scales bytes. */
static int heap_scales;

/* Blocks of all sizes around those from which malloc() takes them from another place, in many threads. */
static void *use_heap(void *arg)
{
	enum { BLOCKS = 24, ROUNDS = 1500 };
	struct { unsigned char *at; size_t size; } block[BLOCKS] = { 0 };
	unsigned seed = (unsigned)(intptr_t)arg;

	for (int round = 0; round < ROUNDS; round++) {
		int i = rand_r(&seed) % BLOCKS, how = rand_r(&seed) % 4;
		size_t size = 1 + rand_r(&seed) % (64 << rand_r(&seed) % heap_scales), kept = 0;
		unsigned char *at = block[i].at, mark = (unsigned char)(i + 1);

		if (block[i].size && (at[0] != mark || at[block[i].size / 2] != mark || at[block[i].size - 1] != mark))
			return "a block changed";
		if (how == 0) {
			at = realloc(at, size);
			kept = block[i].size < size ? block[i].size : size;
		} else {
			free(at);
			at = how == 1 ? calloc(1, size) : malloc(size);
		}
		if (!at)
			return "no memory";
		for (size_t n = 0; how == 1 && n < size; n++)
			if (at[n])
				return "calloc() gave memory that was not zero";
		if (kept && (at[0] != mark || at[kept - 1] != mark))
			return "realloc() lost what was there";
		memset(at, mark, size);
		block[i].at = at;
		block[i].size = size;
	}
	for (int i = 0; i < BLOCKS; i++)
		free(block[i].at);
	return NULL;
}

/* What is freed is there for the next malloc(), without a fault for each piece of it, however much is free next to it. */
static int same_block_again(size_t free_pieces)
{
	enum { LARGE = 600 << 10, PIECE = 256 << 10, ROUNDS = 10 };
	void *piece[free_pieces + 1];
	struct rusage first, last;

	for (size_t i = 0; i < free_pieces; i++)
		CHECK((piece[i] = malloc(PIECE)));
	for (size_t i = 0; i < free_pieces; i++)
		free(piece[i]);
	for (int round = 0; round < ROUNDS; round++) {
		volatile char *large = malloc(LARGE);

		CHECK(large);
		for (size_t n = 0; n < LARGE; n += 1024)
			large[n] = (char)round;
		free((void *)large);
		/* The second can begin elsewhere than the first, for which the heap had to grow. */
		if (round == 1)
			getrusage(RUSAGE_SELF, &first);
	}
	getrusage(RUSAGE_SELF, &last);
	if (last.ru_minflt - first.ru_minflt >= ROUNDS)
		return fail("%ld faults for the same block again, with %zu free pieces", last.ru_minflt - first.ru_minflt, free_pieces);
	return 0;
}

static int test_heap(void)
{
	enum { THREADS = 4 };
	pthread_t threads[THREADS];
	void *problem;

	for (size_t free_pieces = 0; free_pieces <= 16; free_pieces++)
		if (same_block_again(free_pieces))
			return 1;

	heap_scales = free_memory() < 256 << 20 ? 14 : 16;
	for (int i = 0; i < THREADS; i++)
		CHECK(!pthread_create(&threads[i], NULL, use_heap, (void *)(intptr_t)(i + 1)));
	for (int i = 0; i < THREADS; i++) {
		CHECK(!pthread_join(threads[i], &problem));
		if (problem)
			return fail("%s", (const char *)problem);
	}
	return 0;
}

/* Memory whose pages each have a mark at both ends, or zeros. */
struct marked {
	unsigned char *at, *marks;
	size_t pages;
};

static void mark(struct marked *m, size_t page, unsigned char value)
{
	m->at[page * page_size] = m->at[(page + 1) * page_size - 1] = value;
	m->marks[page] = value;
}

static int is_as_marked(const struct marked *m)
{
	for (size_t i = 0; i < m->pages; i++) {
		unsigned char first = m->at[i * page_size], last = m->at[(i + 1) * page_size - 1];

		if (first != m->marks[i] || last != m->marks[i])
			return fail("page %zu of %zu has %d and %d, not %d", i, m->pages, first, last, m->marks[i]);
	}
	return 0;
}

/*
 * A program that has much memory gets more in pieces of up to 2 MiB. Each page
 * of those is still one of its own, to take away, to protect and to copy.
 */
static int test_large_pieces(void)
{
	enum { COLLAPSE = 25 /* MADV_COLLAPSE */ };
	size_t len = 64 << 20;
	struct marked m;
	void *moved;

	if (free_memory() < 4 * len)
		len = 4 << 20;
	m.pages = len / page_size;
	m.marks = calloc(1, m.pages);
	m.at = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(m.marks && m.at != MAP_FAILED);
	for (size_t i = 0; i < m.pages; i++)
		mark(&m, i, (unsigned char)(i % 255 + 1));
	/* The kernel can refuse to make larger ones of them, but nothing else. */
	madvise(m.at, len, COLLAPSE);
	CHECK(!is_as_marked(&m));

	/* Where the pieces are largest. */
	size_t page = m.pages * 3 / 4 + 3;
	CHECK(!madvise(m.at + page * page_size, page_size, MADV_DONTNEED));
	m.marks[page] = 0;
	page += 5;
	CHECK(!mprotect(m.at + page * page_size, page_size, PROT_READ));
	CHECK(!is_as_marked(&m));
	CHECK(!mprotect(m.at + page * page_size, page_size, PROT_READ | PROT_WRITE));
	mark(&m, page, 200);
	page += 5;
	moved = mmap(NULL, page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(moved != MAP_FAILED);
	CHECK(mremap(m.at + page * page_size, page_size, page_size, MREMAP_MAYMOVE | MREMAP_FIXED, moved) == moved);
	CHECK(*(unsigned char *)moved == m.marks[page]);
	CHECK(mmap(m.at + page * page_size, page_size, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == m.at + page * page_size);
	m.marks[page] = 0;
	CHECK(!munmap(moved, page_size));
	CHECK(!is_as_marked(&m));

	/* Both write to pages next to each other's. */
	pid_t pid = fork();
	CHECK(pid >= 0);
	for (size_t i = pid ? 1 : 0; i < m.pages; i += 7)
		mark(&m, i, pid ? 201 : 202);
	if (!pid)
		_exit(is_as_marked(&m) ? 1 : 42);
	CHECK(!is_as_marked(&m));
	int st = status_of(pid);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 42);
	for (size_t i = 0; i < m.pages; i += 3)
		mark(&m, i, 203);
	CHECK(!is_as_marked(&m));

	/* The next to have this memory finds nothing in it. */
	CHECK(!munmap(m.at, len));
	m.at = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(m.at != MAP_FAILED);
	memset(m.marks, 0, m.pages);
	CHECK(!is_as_marked(&m));
	CHECK(!munmap(m.at, len));
	free(m.marks);
	return 0;
}

/* 10. Multi-generation fork() + orphan outliving parent. */
static int test_generations_and_orphan(void)
{
	int p[2];
	char c;

	CHECK(!pipe(p));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		/* Child forks grandchild, then exits immediately so grandchild is orphaned. */
		pid_t gc = fork();
		CHILD_CHECK(gc >= 0);
		if (gc)
			_exit(0);
		for (int n = 0; n < 500 && getppid() != 1; n++)
			usleep(1000);
		CHILD_CHECK(global_data == 0x12345678);
		global_data = 999;
		CHILD_CHECK(write(p[1], "G", 1) == 1);
		_exit(0);
	}
	CHECK(status_of(pid) == 0);
	CHECK(read(p[0], &c, 1) == 1 && c == 'G');
	CHECK(global_data == 0x12345678);
	close(p[0]), close(p[1]);
	return 0;
}

/* Read -> CoW write via alias -> read in one non-inlined function (no stale read group!). */
__attribute__((noinline))
static uint32_t cow_read_write_read(volatile uint32_t *r, volatile uint32_t *w, uint32_t val)
{
	uint32_t before = r[0] + r[1];
	w[0] = val;
	uint32_t after = r[0] + r[1];
	return before ^ after;
}

/* Unaligned access through naturally-aligned pointer types (align=4/8 hints in Wasm!). */
__attribute__((noinline))
static uint32_t load_u32_nat(const void *p)
{
	return *(const volatile uint32_t *)p;
}

__attribute__((noinline))
static void store_u32_nat(void *p, uint32_t v)
{
	*(volatile uint32_t *)p = v;
}

static int test_cow_cache_and_nat_unaligned(void)
{
	unsigned char *p = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(p != MAP_FAILED);
	uint32_t *u = (uint32_t *)p;
	u[0] = 0x1000;
	u[1] = 0x0023;
	p[page_size - 2] = 0x11;
	p[page_size - 1] = 0x22;
	p[page_size] = 0x33;
	p[page_size + 1] = 0x44;

	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		/* Break CoW on page 1 first so page 0 and page 1 have non-contiguous PAs. */
		p[page_size + 100] = 0x99;
		/* Read -> CoW store -> read on page 0 in one basic block. */
		uint32_t x = cow_read_write_read(u, u, 0x5000);
		CHILD_CHECK(x == ((0x1023U) ^ (0x5023U)));
		CHILD_CHECK(u[0] == 0x5000);
		/* Cross-page access through a naturally-aligned uint32_t* 2 bytes before the end of one. */
		CHILD_CHECK(load_u32_nat(p + page_size - 2) == 0x44332211U);
		store_u32_nat(p + page_size - 2, 0xdeadbeefU);
		CHILD_CHECK(load_u32_nat(p + page_size - 2) == 0xdeadbeefU);
		CHILD_CHECK(p[page_size - 2] == 0xef && p[page_size - 1] == 0xbe && p[page_size] == 0xad && p[page_size + 1] == 0xde);
		_exit(0);
	}
	CHECK(status_of(pid) == 0);
	CHECK(u[0] == 0x1000 && p[page_size - 2] == 0x11 && p[page_size] == 0x33);
	CHECK(munmap(p, 2 * page_size) == 0);
	return 0;
}

static volatile int g_restart_sig;
static void restart_handler(int sig)
{
	g_restart_sig = sig;
}

/* Restarted blocking read() must restore uk_in_user so a later NULL deref traps as SIGSEGV. */
static int test_restart_then_trap(void)
{
	int fds[2], ready[2];
	char c;

	CHECK(!pipe(fds) && !pipe(ready));
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		close(fds[1]);
		close(ready[0]);
		struct sigaction sa = { 0 };
		sa.sa_handler = restart_handler;
		sa.sa_flags = SA_RESTART;
		CHILD_CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
		CHILD_CHECK(write(ready[1], "R", 1) == 1);
		char ch = 0;
		ssize_t n = read(fds[0], &ch, 1);
		CHILD_CHECK(n == 1 && ch == 'X' && g_restart_sig == SIGUSR1);
		/* Now trap via Wasm `unreachable` -> __kw_uk_trap(SIGILL, sp), which checks uk_in_user == 1! */
		__builtin_trap();
		_exit(0);
	}
	close(fds[0]);
	close(ready[1]);
	CHECK(read(ready[0], &c, 1) == 1);
	usleep(10000);
	CHECK(kill(pid, SIGUSR1) == 0);
	usleep(10000);
	CHECK(write(fds[1], "X", 1) == 1);
	int st = status_of(pid);
	CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGILL);
	close(fds[1]);
	close(ready[0]);
	return 0;
}

static int expected_cpus = 1;

/* 13. True SMP fork(): direct children spread across online CPUs and a secondary CPU forks a grandchild. */
static int test_smp_fork(void)
{
	const int nchildren = 8;
	int pipes[8][2];
	pid_t pids[8];
	unsigned int main_cpu = 0;

	CHECK(syscall(SYS_getcpu, &main_cpu, NULL, NULL) == 0);
	CHECK(sysconf(_SC_NPROCESSORS_ONLN) == expected_cpus);
	for (int i = 0; i < nchildren; i++)
		CHECK(!pipe(pipes[i]));

	for (int i = 0; i < nchildren; i++) {
		pids[i] = fork();
		CHECK(pids[i] >= 0);
		if (!pids[i]) {
			/* Close all unrelated pipes and our own read end so parent never hangs on failure. */
			for (int j = 0; j < nchildren; j++) {
				close(pipes[j][0]);
				if (j != i)
					close(pipes[j][1]);
			}
			unsigned int cpu = 0, node = 0;
			int gc_cpu = -1;

			/* Burn a little CPU so multiple children run concurrently across vCPUs. */
			volatile unsigned long acc = 0;
			for (unsigned long k = 0; k < 200000; k++)
				acc += k ^ (unsigned long)i;
			CHILD_CHECK(syscall(SYS_getcpu, &cpu, &node, NULL) == 0);

			/* Fork a grandchild from this child (including from secondary CPUs!). */
			int gp[2];
			CHILD_CHECK(!pipe(gp));
			pid_t gc = fork();
			CHILD_CHECK(gc >= 0);
			if (!gc) {
				close(gp[0]);
				close(pipes[i][1]);
				unsigned int gcpu = 0;
				CHILD_CHECK(syscall(SYS_getcpu, &gcpu, NULL, NULL) == 0);
				int v = (int)gcpu;
				CHILD_CHECK(write(gp[1], &v, sizeof(v)) == (ssize_t)sizeof(v));
				close(gp[1]);
				_exit(0);
			}
			close(gp[1]);
			ssize_t gn = read(gp[0], &gc_cpu, sizeof(gc_cpu));
			close(gp[0]);
			CHILD_CHECK(status_of(gc) == 0 && gn == (ssize_t)sizeof(gc_cpu) && gc_cpu >= 0);

			int out[2] = { (int)cpu, gc_cpu };
			CHILD_CHECK(write(pipes[i][1], out, sizeof(out)) == (ssize_t)sizeof(out));
			close(pipes[i][1]);
			_exit((int)(acc & 0));
		}
		close(pipes[i][1]);
	}

	unsigned int child_mask = 0;
	int secondary_forked = 0;
	for (int i = 0; i < nchildren; i++) {
		int out[2] = { -1, -1 };
		ssize_t n = read(pipes[i][0], out, sizeof(out));
		close(pipes[i][0]);
		CHECK(status_of(pids[i]) == 0);
		CHECK(n == (ssize_t)sizeof(out));
		CHECK(out[0] >= 0 && out[0] < 32 && out[1] >= 0 && out[1] < 32);
		child_mask |= (1U << out[0]);
		if ((unsigned int)out[0] != main_cpu)
			secondary_forked = 1;
	}
	if (expected_cpus >= 2) {
		CHECK(__builtin_popcount(child_mask) >= 2);
		CHECK(secondary_forked);
	}
	return 0;
}

/* 14. fork() from pthreads (concurrent pthread fork, child re-forking, and custom stack VMA safety). */
static void *pthread_fork_worker(void *arg)
{
	int id = (int)(intptr_t)arg;
	volatile int local_val = 700 + id;
	int p[2];

	if (pipe(p) != 0)
		return (void *)(intptr_t)-1;
	tls_var = 5000 + id;

	pid_t pid = fork();
	if (pid < 0) {
		close(p[0]);
		close(p[1]);
		return (void *)(intptr_t)-2;
	}
	if (!pid) {
		close(p[0]);
		/* Verify thread-local and stack isolation in forked child. */
		if (local_val != 700 + id || tls_var != 5000 + id)
			_exit(11);
		local_val = 9999;
		/* Fork a second time from the child that was forked from a pthread! */
		pid_t gc = fork();
		if (gc < 0)
			_exit(12);
		if (!gc) {
			close(p[1]);
			if (local_val != 9999)
				_exit(13);
			_exit(30 + id);
		}
		int gst = status_of(gc);
		if (gst != ((30 + id) << 8))
			_exit(14);
		int msg = 400 + id;
		if (write(p[1], &msg, sizeof(msg)) != (ssize_t)sizeof(msg))
			_exit(15);
		close(p[1]);
		_exit(20 + id);
	}

	close(p[1]);
	int got = 0;
	ssize_t n = read(p[0], &got, sizeof(got));
	close(p[0]);
	int st = status_of(pid);
	if (n != (ssize_t)sizeof(got))
		return (void *)(intptr_t)-3;
	if (st != ((20 + id) << 8) || got != 400 + id)
		return (void *)(intptr_t)-4;
	if (local_val != 700 + id || tls_var != 5000 + id)
		return (void *)(intptr_t)-5;
	return (void *)(intptr_t)(100 + id);
}

static int test_pthread_fork(void)
{
	pthread_t th[2];
	void *ret;

	for (int i = 0; i < 2; i++)
		CHECK(pthread_create(&th[i], NULL, pthread_fork_worker, (void *)(intptr_t)(i + 1)) == 0);
	for (int i = 0; i < 2; i++) {
		CHECK(pthread_join(th[i], &ret) == 0);
		CHECK((intptr_t)ret == 100 + i + 1);
	}

	/* Regression test: pthread_attr_setstack inside a larger writable VMA with a canary at vm_start. */
	size_t map_sz = 256 * 1024;
	unsigned char *region = mmap(NULL, map_sz, PROT_READ | PROT_WRITE,
				     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(region != MAP_FAILED);
	memset(region, 0xA5, 65536);
	pthread_attr_t attr;
	CHECK(pthread_attr_init(&attr) == 0);
	CHECK(pthread_attr_setstack(&attr, region + 128 * 1024, 128 * 1024) == 0);
	pthread_t custom_th;
	CHECK(pthread_create(&custom_th, &attr, pthread_fork_worker, (void *)(intptr_t)3) == 0);
	pthread_attr_destroy(&attr);
	CHECK(pthread_join(custom_th, &ret) == 0);
	CHECK((intptr_t)ret == 103);
	for (size_t i = 0; i < 65536; i++)
		CHECK(region[i] == 0xA5);
	CHECK(munmap(region, map_sz) == 0);

	CHECK(tls_var == 77);
	return 0;
}

/* 15. Deep call-stack fork() requiring >512 KiB of asyncify spill across parent & child. */
static volatile uint64_t g_deep_seed = 0x123456789abcdef0ULL;

#define PIN64(x) __asm__ volatile("" : "+r"(x))

__attribute__((noinline))
static uint64_t deep_fork_recurse(int depth, int *is_child_out)
{
	uint64_t s = g_deep_seed + (uint64_t)depth * 0x9e3779b97f4a7c15ULL;
	/* 64 pinned i64 locals per frame * 1200 frames => >600 KiB of Wasm local spill (>512 KiB). */
	uint64_t v00 = s ^ 1, v01 = s ^ 2, v02 = s ^ 3, v03 = s ^ 4;
	uint64_t v04 = s ^ 5, v05 = s ^ 6, v06 = s ^ 7, v07 = s ^ 8;
	uint64_t v08 = s ^ 9, v09 = s ^ 10, v10 = s ^ 11, v11 = s ^ 12;
	uint64_t v12 = s ^ 13, v13 = s ^ 14, v14 = s ^ 15, v15 = s ^ 16;
	uint64_t v16 = s + 17, v17 = s + 18, v18 = s + 19, v19 = s + 20;
	uint64_t v20 = s + 21, v21 = s + 22, v22 = s + 23, v23 = s + 24;
	uint64_t v24 = s + 25, v25 = s + 26, v26 = s + 27, v27 = s + 28;
	uint64_t v28 = s + 29, v29 = s + 30, v30 = s + 31, v31 = s + 32;
	uint64_t v32 = s * 3 + 1, v33 = s * 3 + 2, v34 = s * 3 + 3, v35 = s * 3 + 4;
	uint64_t v36 = s * 3 + 5, v37 = s * 3 + 6, v38 = s * 3 + 7, v39 = s * 3 + 8;
	uint64_t v40 = s * 5 + 1, v41 = s * 5 + 2, v42 = s * 5 + 3, v43 = s * 5 + 4;
	uint64_t v44 = s * 5 + 5, v45 = s * 5 + 6, v46 = s * 5 + 7, v47 = s * 5 + 8;
	uint64_t v48 = s * 7 + 1, v49 = s * 7 + 2, v50 = s * 7 + 3, v51 = s * 7 + 4;
	uint64_t v52 = s * 7 + 5, v53 = s * 7 + 6, v54 = s * 7 + 7, v55 = s * 7 + 8;
	uint64_t v56 = s * 11 + 1, v57 = s * 11 + 2, v58 = s * 11 + 3, v59 = s * 11 + 4;
	uint64_t v60 = s * 11 + 5, v61 = s * 11 + 6, v62 = s * 11 + 7, v63 = s * 11 + 8;
	PIN64(v00); PIN64(v01); PIN64(v02); PIN64(v03);
	PIN64(v04); PIN64(v05); PIN64(v06); PIN64(v07);
	PIN64(v08); PIN64(v09); PIN64(v10); PIN64(v11);
	PIN64(v12); PIN64(v13); PIN64(v14); PIN64(v15);
	PIN64(v16); PIN64(v17); PIN64(v18); PIN64(v19);
	PIN64(v20); PIN64(v21); PIN64(v22); PIN64(v23);
	PIN64(v24); PIN64(v25); PIN64(v26); PIN64(v27);
	PIN64(v28); PIN64(v29); PIN64(v30); PIN64(v31);
	PIN64(v32); PIN64(v33); PIN64(v34); PIN64(v35);
	PIN64(v36); PIN64(v37); PIN64(v38); PIN64(v39);
	PIN64(v40); PIN64(v41); PIN64(v42); PIN64(v43);
	PIN64(v44); PIN64(v45); PIN64(v46); PIN64(v47);
	PIN64(v48); PIN64(v49); PIN64(v50); PIN64(v51);
	PIN64(v52); PIN64(v53); PIN64(v54); PIN64(v55);
	PIN64(v56); PIN64(v57); PIN64(v58); PIN64(v59);
	PIN64(v60); PIN64(v61); PIN64(v62); PIN64(v63);

	uint64_t sub;
	if (depth > 0) {
		sub = deep_fork_recurse(depth - 1, is_child_out);
	} else {
		pid_t pid = fork();
		if (pid < 0)
			return 0xdeadbeefULL;
		if (!pid) {
			*is_child_out = 1;
			sub = 0xc0ffee00ULL;
		} else {
			*is_child_out = 0;
			int st = status_of(pid);
			sub = (st == (42 << 8)) ? 0xfeedfaceULL : 0xbad00000ULL;
		}
	}

	uint64_t acc = sub;
	acc = (acc * 1315423911ULL) ^ (v00 + v01 + v02 + v03 + v04 + v05 + v06 + v07);
	acc = (acc * 1315423911ULL) ^ (v08 + v09 + v10 + v11 + v12 + v13 + v14 + v15);
	acc = (acc * 1315423911ULL) ^ (v16 + v17 + v18 + v19 + v20 + v21 + v22 + v23);
	acc = (acc * 1315423911ULL) ^ (v24 + v25 + v26 + v27 + v28 + v29 + v30 + v31);
	acc = (acc * 1315423911ULL) ^ (v32 + v33 + v34 + v35 + v36 + v37 + v38 + v39);
	acc = (acc * 1315423911ULL) ^ (v40 + v41 + v42 + v43 + v44 + v45 + v46 + v47);
	acc = (acc * 1315423911ULL) ^ (v48 + v49 + v50 + v51 + v52 + v53 + v54 + v55);
	acc = (acc * 1315423911ULL) ^ (v56 + v57 + v58 + v59 + v60 + v61 + v62 + v63);
	return acc;
}

static uint64_t deep_fork_expected(int depth, uint64_t leaf)
{
	uint64_t acc = leaf;
	for (int d = 0; d <= depth; d++) {
		uint64_t s = g_deep_seed + (uint64_t)d * 0x9e3779b97f4a7c15ULL;
		uint64_t g0 = (s ^ 1) + (s ^ 2) + (s ^ 3) + (s ^ 4) + (s ^ 5) + (s ^ 6) + (s ^ 7) + (s ^ 8);
		uint64_t g1 = (s ^ 9) + (s ^ 10) + (s ^ 11) + (s ^ 12) + (s ^ 13) + (s ^ 14) + (s ^ 15) + (s ^ 16);
		uint64_t g2 = (s + 17) + (s + 18) + (s + 19) + (s + 20) + (s + 21) + (s + 22) + (s + 23) + (s + 24);
		uint64_t g3 = (s + 25) + (s + 26) + (s + 27) + (s + 28) + (s + 29) + (s + 30) + (s + 31) + (s + 32);
		uint64_t g4 = (s * 3 + 1) + (s * 3 + 2) + (s * 3 + 3) + (s * 3 + 4) + (s * 3 + 5) + (s * 3 + 6) + (s * 3 + 7) + (s * 3 + 8);
		uint64_t g5 = (s * 5 + 1) + (s * 5 + 2) + (s * 5 + 3) + (s * 5 + 4) + (s * 5 + 5) + (s * 5 + 6) + (s * 5 + 7) + (s * 5 + 8);
		uint64_t g6 = (s * 7 + 1) + (s * 7 + 2) + (s * 7 + 3) + (s * 7 + 4) + (s * 7 + 5) + (s * 7 + 6) + (s * 7 + 7) + (s * 7 + 8);
		uint64_t g7 = (s * 11 + 1) + (s * 11 + 2) + (s * 11 + 3) + (s * 11 + 4) + (s * 11 + 5) + (s * 11 + 6) + (s * 11 + 7) + (s * 11 + 8);
		acc = (acc * 1315423911ULL) ^ g0;
		acc = (acc * 1315423911ULL) ^ g1;
		acc = (acc * 1315423911ULL) ^ g2;
		acc = (acc * 1315423911ULL) ^ g3;
		acc = (acc * 1315423911ULL) ^ g4;
		acc = (acc * 1315423911ULL) ^ g5;
		acc = (acc * 1315423911ULL) ^ g6;
		acc = (acc * 1315423911ULL) ^ g7;
	}
	return acc;
}

static int test_deep_fork(void)
{
	int is_child = -1;
	uint64_t got = deep_fork_recurse(1200, &is_child);
	if (is_child == 1) {
		uint64_t want = deep_fork_expected(1200, 0xc0ffee00ULL);
		_exit(got == want ? 42 : 99);
	}
	CHECK(is_child == 0);
	CHECK(got == deep_fork_expected(1200, 0xfeedfaceULL));
	return 0;
}

static const struct test tests[] = {
	{ "layout", test_layout },
	{ "fault_isolation", test_fault_isolation },
	{ "mprotect_munmap", test_mprotect_munmap },
	{ "cow_fork", test_cow_fork },
	{ "map_shared", test_map_shared },
	{ "file_mmap", test_file_mmap },
	{ "cross_page", test_cross_page },
	{ "cow_cache_and_nat_unaligned", test_cow_cache_and_nat_unaligned },
	{ "signals_and_longjmp", test_signals_and_longjmp },
	{ "restart_then_trap", test_restart_then_trap },
	{ "threads", test_threads },
	{ "heap", test_heap },
	{ "large_pieces", test_large_pieces },
	{ "generations_and_orphan", test_generations_and_orphan },
	{ "smp_fork", test_smp_fork },
	{ "pthread_fork", test_pthread_fork },
	{ "deep_fork", test_deep_fork },
};

static int run_exec_reject(const char *disk_path)
{
	int dfd = open(disk_path, O_RDONLY);
	if (dfd < 0) {
		printf("not ok exec_reject: open %s failed (errno %d)\n", disk_path, errno);
		return 1;
	}
	uint32_t count = 0;
	if (read(dfd, &count, 4) != 4 || count == 0 || count > 64) {
		printf("not ok exec_reject: bad count %u\n", count);
		close(dfd);
		return 1;
	}
	int failed = 0;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t len = 0;
		if (read(dfd, &len, 4) != 4 || len == 0 || len > 4 * 1024 * 1024) {
			printf("not ok exec_reject_%u: bad len %u\n", i, len);
			failed++;
			break;
		}
		unsigned char *buf = malloc(len);
		if (!buf) {
			printf("not ok exec_reject_%u: oom\n", i);
			failed++;
			break;
		}
		size_t got = 0;
		while (got < len) {
			ssize_t n = read(dfd, buf + got, len - got);
			if (n <= 0) break;
			got += (size_t)n;
		}
		if (got != len) {
			printf("not ok exec_reject_%u: short read %zu/%u\n", i, got, len);
			free(buf);
			failed++;
			break;
		}
		char path[64];
		snprintf(path, sizeof(path), "/tmp/untrusted_%u", i);
		int wfd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0755);
		if (wfd < 0 || write(wfd, buf, len) != (ssize_t)len) {
			printf("not ok exec_reject_%u: write %s failed (errno %d)\n", i, path, errno);
			if (wfd >= 0) close(wfd);
			free(buf);
			failed++;
			continue;
		}
		close(wfd);
		free(buf);
		chmod(path, 0755);

		int pfd[2];
		if (pipe2(pfd, O_CLOEXEC) != 0) {
			printf("not ok exec_reject_%u: pipe2 failed (errno %d)\n", i, errno);
			unlink(path);
			failed++;
			continue;
		}
		pid_t pid = fork();
		if (pid < 0) {
			printf("not ok exec_reject_%u: fork failed (errno %d)\n", i, errno);
			close(pfd[0]), close(pfd[1]);
			unlink(path);
			failed++;
			continue;
		}
		if (!pid) {
			close(pfd[0]);
			char *eargv[] = { path, NULL };
			char *eenvp[] = { NULL };
			execve(path, eargv, eenvp);
			/* O_CLOEXEC pipe is only still open if execve() genuinely failed! */
			int err = errno;
			(void)write(pfd[1], &err, sizeof(err));
			close(pfd[1]);
			_exit(err == ENOEXEC ? 77 : 99);
		}
		close(pfd[1]);
		int child_err = 0;
		ssize_t rn = read(pfd[0], &child_err, sizeof(child_err));
		close(pfd[0]);
		int st = status_of(pid);
		unlink(path);
		if (rn == (ssize_t)sizeof(child_err) && child_err == ENOEXEC &&
		    WIFEXITED(st) && WEXITSTATUS(st) == 77) {
			printf("ok exec_reject_%u\n", i);
		} else {
			printf("not ok exec_reject_%u: rn=%zd child_err=%d status=0x%x\n", i, rn, child_err, st);
			failed++;
		}
		fflush(stdout);
	}
	close(dfd);
	return failed ? 1 : 0;
}

int main(int argc, char **argv)
{
	if (argc >= 3 && strcmp(argv[1], "exec-reject") == 0)
		return run_exec_reject(argv[2]);

	if (argc >= 3) {
		int n = atoi(argv[2]);
		if (n > 0)
			expected_cpus = n;
	}
	return RUN_TESTS(tests, "", argc > 3 ? argv[3] : NULL);
}
