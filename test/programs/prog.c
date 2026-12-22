// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// A position-independent wasm64 program that the kernel runs from a file (arch/wasm/kernel/
// uk_exec.c). `prog suite` runs every test below, most of which spawn `prog <mode>` as a process of
// its own, and prints "ok NAME" or "not ok NAME: why" for each; `prog bench [SPAWNS]` measures.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vfork_call.h>

extern char **environ;

#define SELF "/bin/prog"

/* Why the test failed. */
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

/* Start `prog args...`; its stdout is *out if given. */
static pid_t start(int *out, char *const args[])
{
	posix_spawn_file_actions_t fa;
	int p[2] = { -1, -1 }, error;
	pid_t pid;

	posix_spawn_file_actions_init(&fa);
	if (out) {
		if (pipe2(p, O_CLOEXEC))
			return -1;
		posix_spawn_file_actions_adddup2(&fa, p[1], 1);
	}
	error = posix_spawn(&pid, SELF, &fa, NULL, args, environ);
	posix_spawn_file_actions_destroy(&fa);
	if (out) {
		close(p[1]);
		*out = p[0];
	}
	if (error) {
		if (out)
			close(p[0]);
		errno = error;
		return -1;
	}
	return pid;
}

#define ARGS(...) ((char *const[]){ "prog", __VA_ARGS__, NULL })

/* The wait status of `prog args...`, and what it printed. */
static int run(char *buf, size_t size, char *const args[])
{
	int out, status;
	size_t len = 0;
	ssize_t n;
	pid_t pid = start(&out, args);

	if (pid < 0)
		return -1;
	while (len < size - 1 && (n = read(out, buf + len, size - 1 - len)) > 0)
		len += n;
	buf[len] = 0;
	close(out);
	return waitpid(pid, &status, 0) == pid ? status : -1;
}

/* Data, TLS and libc state of a process. */

static const char *names[] = { "relocated", "data" };
static const char **pointer = names;
static int zeroed[1000];
static int (*function)(const char *) = puts;
static _Thread_local int tls_value = 42;
static _Thread_local char tls_string[100] = "tls";
static _Thread_local _Alignas(64) int tls_aligned = 7;
static _Thread_local const char **tls_pointer = names;
static int constructed;

__attribute__((constructor)) static void construct(void)
{
	constructed = 1;
}

static int check_state(void)
{
	return constructed && !strcmp(pointer[1], "data") && !zeroed[999] && function == puts &&
	       tls_value == 42 && !strcmp(tls_string, "tls") && tls_aligned == 7 &&
	       !((uintptr_t)&tls_aligned & 63) && !strcmp(tls_pointer[0], "relocated");
}

static int test_state(void)
{
	char buf[64];

	CHECK(check_state());
	/* Another process of the same file has its own. */
	zeroed[999] = 1;
	tls_value = 43;
	int status = run(buf, sizeof(buf), ARGS("state"));
	zeroed[999] = 0;
	tls_value = 42;
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(!strcmp(buf, "state 1\n"));
	return 0;
}

static int test_exit_status(void)
{
	char buf[64];

	for (int i = 0; i < 256; i += 85) {
		char code[8];

		snprintf(code, sizeof(code), "%d", i);
		int status = run(buf, sizeof(buf), ARGS("exit", code));
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == i);
	}
	return 0;
}

/*
 * ints passed to variadic functions that read longs: they are packed, two to a long, and followed
 * by whatever is there.
 */
static int test_variadic(void)
{
	struct timespec soon = { 0, 1000 };
	int word = 2, sig = 0, fd, flags;

	/* FUTEX_WAIT_PRIVATE */
	CHECK(syscall(SYS_futex, &word, 128, 2, &soon, NULL, 0) == -1 && errno == ETIMEDOUT);
	CHECK(!prctl(PR_SET_PDEATHSIG, SIGTERM));
	CHECK(!prctl(PR_GET_PDEATHSIG, &sig) && sig == SIGTERM);
	CHECK(!prctl(PR_SET_PDEATHSIG, 0));
	/* Through a pointer, so that nothing about the call is known here. */
	int (*volatile control)(int, int, ...) = fcntl;
	fd = control(1, F_DUPFD, 40, -1);
	CHECK(fd >= 40);
	CHECK(!control(fd, F_SETFD, FD_CLOEXEC, -1));
	flags = control(fd, F_GETFD);
	CHECK(flags == FD_CLOEXEC);
	close(fd);
	return 0;
}

static int counter;

static void not_in_the_child(int sig)
{
	counter = -sig;
}

/* What it does to its descriptors, directory and signals is its own; what it writes is not. */
static int vfork_child(void *arg)
{
	int *fds = arg;
	struct sigaction sa;

	if (sigaction(SIGUSR1, NULL, &sa) || sa.sa_handler != SIG_DFL)
		return 1;
	if (sigaction(SIGUSR2, NULL, &sa) || sa.sa_handler != SIG_IGN)
		return 2;
	if (chdir("/proc") || dup2(fds[1], 1) != 1 || close(fds[0]) || close(fds[1]))
		return 3;
	counter = getpid();
	char pid[16];
	snprintf(pid, sizeof(pid), "%d", counter);
	execl("/bin/prog", "prog", "pid", pid, NULL);
	return 4;
}

static int return_code(void *arg)
{
	return *(int *)arg;
}

static int other_user(void *arg)
{
	(void)arg;
	return setgid(100) || setuid(100) || getuid() != 100 || getgid() != 100;
}

static int test_vfork_call(void)
{
	char buf[64] = "", before[256], after[256];
	int fds[2], status, code = 7;
	pid_t pid;

	signal(SIGUSR1, not_in_the_child);
	signal(SIGUSR2, SIG_IGN);
	CHECK(getcwd(before, sizeof(before)));
	CHECK(!pipe(fds));
	pid = vfork_call(vfork_child, fds);
	CHECK(pid > 0 && counter == pid);
	close(fds[1]);
	CHECK(read(fds[0], buf, sizeof(buf) - 1) > 0 && !strcmp(buf, "same pid\n"));
	close(fds[0]);
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 9);
	CHECK(getcwd(after, sizeof(after)) && !strcmp(before, after));
	pid = vfork_call(return_code, &code);
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 7);
	raise(SIGUSR1);
	CHECK(counter == -SIGUSR1);
	signal(SIGUSR1, SIG_DFL);
	signal(SIGUSR2, SIG_DFL);
	return 0;
}

/* Symbols that neither the program nor the kernel has are null. */
extern int no_such_function(void) __attribute__((weak));
extern int no_such_data __attribute__((weak));

static int test_weak(void)
{
	int (*volatile function)(void) = no_such_function;
	int *volatile data = &no_such_data;

	CHECK(!function && !data);
	CHECK(!no_such_function);
	return 0;
}

static int test_args(void)
{
	char buf[256], *big = malloc(200001);

	setenv("GREETING", "hello world", 1);
	int status = run(buf, sizeof(buf), ARGS("args", "", "two words"));
	unsetenv("GREETING");
	CHECK(status == 0);
	CHECK(!strcmp(buf, "[prog][args][][two words] hello world prog\n"));
	/* More than a stack of 1 MiB would leave room for is refused by the kernel, less is not. */
	memset(big, 'x', 100000);
	big[100000] = 0;
	status = run(buf, sizeof(buf), ARGS("length", big, big, big));
	CHECK(status == 0 && atoi(buf) == 300000);
	free(big);
	return 0;
}

static int test_proc(void)
{
	char path[64], buf[256];
	pid_t pid = start(NULL, ARGS("sleep"));
	int fd;
	ssize_t n;

	CHECK(pid > 0);
	snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
	fd = open(path, O_RDONLY);
	CHECK(fd >= 0);
	n = read(fd, buf, sizeof(buf));
	close(fd);
	CHECK(n == 11 && !memcmp(buf, "prog\0sleep\0", 11));
	CHECK(!kill(pid, SIGKILL) && waitpid(pid, &fd, 0) == pid && WTERMSIG(fd) == SIGKILL);
	return 0;
}

static int test_missing(void)
{
	pid_t pid;
	int fd = open("/tmp/garbage", O_CREAT | O_WRONLY, 0755);

	CHECK(posix_spawn(&pid, "/bin/none", NULL, NULL, ARGS("x"), environ) == ENOENT);
	/* A module that claims to be a program, and is broken. */
	CHECK(write(fd, "\0asm\1\0\0\0\0\x0f\x08" "dylink.0\1\4\0\0\0\0garbage", 32) > 0);
	close(fd);
	CHECK(posix_spawn(&pid, "/tmp/garbage", NULL, NULL, ARGS("x"), environ) == ENOEXEC);
	return 0;
}

static int test_shebang(void)
{
	static const char script[] = "#!" SELF " args\n";
	int fd = open("/tmp/script", O_CREAT | O_WRONLY | O_TRUNC, 0755), out[2], status;
	posix_spawn_file_actions_t fa;
	char buf[128] = "";
	pid_t pid;

	CHECK(fd >= 0 && write(fd, script, sizeof(script) - 1) > 0);
	close(fd);
	CHECK(!pipe2(out, O_CLOEXEC));
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_adddup2(&fa, out[1], 1);
	CHECK(!posix_spawn(&pid, "/tmp/script", &fa, NULL, ARGS("a", "b"), environ));
	close(out[1]);
	CHECK(read(out[0], buf, sizeof(buf) - 1) > 0);
	close(out[0]);
	CHECK(waitpid(pid, &status, 0) == pid && status == 0);
	CHECK(!strncmp(buf, "[" SELF "][args][/tmp/script][a][b]", 34));
	return 0;
}

static int test_exec(void)
{
	char buf[64];

	/* The new program replaces the old one in the same process. */
	int status = run(buf, sizeof(buf), ARGS("exec"));
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 9);
	CHECK(!strcmp(buf, "same pid\n"));
	return 0;
}

static int test_pipeline(void)
{
	/* producer | cat | cat, 1 MiB through 64 KiB pipes */
	posix_spawn_file_actions_t fa;
	int a[2], b[2], c[2], status;
	pid_t pid[3];
	static char buf[65536];
	size_t total = 0;
	ssize_t n;

	CHECK(!pipe2(a, O_CLOEXEC) && !pipe2(b, O_CLOEXEC) && !pipe2(c, O_CLOEXEC));
	int in[3] = { -1, a[0], b[0] }, out[3] = { a[1], b[1], c[1] };
	for (int i = 0; i < 3; i++) {
		posix_spawn_file_actions_init(&fa);
		if (in[i] >= 0)
			posix_spawn_file_actions_adddup2(&fa, in[i], 0);
		posix_spawn_file_actions_adddup2(&fa, out[i], 1);
		CHECK(!posix_spawn(&pid[i], SELF, &fa, NULL, i ? ARGS("cat") : ARGS("produce"), environ));
		posix_spawn_file_actions_destroy(&fa);
	}
	close(a[0]); close(a[1]); close(b[0]); close(b[1]); close(c[1]);
	while ((n = read(c[0], buf, sizeof(buf))) > 0) {
		for (ssize_t i = 0; i < n; i++)
			if (buf[i] != (char)((total + i) * 7))
				return fail("byte %zu differs", total + i);
		total += n;
	}
	close(c[0]);
	for (int i = 0; i < 3; i++)
		CHECK(waitpid(pid[i], &status, 0) == pid[i] && status == 0);
	CHECK(total == 1 << 20);
	return 0;
}

static int test_descriptors(void)
{
	char buf[64];
	int fd = open("/proc/version", O_RDONLY), secret = open("/proc/version", O_RDONLY | O_CLOEXEC);

	char a[8], b[8];
	snprintf(a, sizeof(a), "%d", fd);
	snprintf(b, sizeof(b), "%d", secret);
	int status = run(buf, sizeof(buf), ARGS("fds", a, b));
	CHECK(status == 0 && !strcmp(buf, "open closed\n"));
	/* The child closed its own copy only. */
	CHECK(fcntl(fd, F_GETFD) >= 0);
	close(fd);
	close(secret);
	return 0;
}

/* Threads */

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;

static void *count_thread(void *arg)
{
	if (tls_value != 42 || strcmp(tls_string, "tls") || (uintptr_t)&tls_aligned & 63)
		return (void *)-1;
	tls_value += (int)(intptr_t)arg;
	for (int i = 0; i < 1000; i++) {
		pthread_mutex_lock(&mutex);
		counter++;
		pthread_mutex_unlock(&mutex);
		if (i % 100 == 0)
			sched_yield();
	}
	pthread_mutex_lock(&mutex);
	pthread_cond_broadcast(&cond);
	pthread_mutex_unlock(&mutex);
	return (void *)(intptr_t)tls_value;
}

static int test_threads(void)
{
	pthread_t t[8];
	void *ret;

	counter = 0;
	for (int i = 0; i < 8; i++)
		CHECK(!pthread_create(&t[i], NULL, count_thread, (void *)(intptr_t)i));
	pthread_mutex_lock(&mutex);
	while (counter < 8000)
		pthread_cond_wait(&cond, &mutex);
	pthread_mutex_unlock(&mutex);
	for (int i = 0; i < 8; i++) {
		CHECK(!pthread_join(t[i], &ret));
		CHECK((intptr_t)ret == 42 + i);
	}
	CHECK(tls_value == 42);
	return 0;
}

static void cancelled(void *arg)
{
	*(int *)arg = 1;
}

static void *cancel_thread(void *arg)
{
	pthread_cleanup_push(cancelled, arg);
	for (;;)
		pause();
	pthread_cleanup_pop(0);
	return NULL;
}

static int test_cancel(void)
{
	pthread_t t;
	void *ret;
	int cleaned = 0;

	CHECK(!pthread_create(&t, NULL, cancel_thread, &cleaned));
	usleep(20000);
	/* With threads, whose IDs change with those of the process, but not for a child. */
	pid_t pid = vfork_call(other_user, NULL);
	int status;
	CHECK(waitpid(pid, &status, 0) == pid && status == 0 && getuid() == 0 && getgid() == 0);
	CHECK(!pthread_cancel(t));
	CHECK(!pthread_join(t, &ret) && ret == PTHREAD_CANCELED && cleaned);
	return 0;
}

static int test_thread_exits(void)
{
	char buf[64];

	/* exit() by a thread ends the others, and the main thread's pthread_exit() does not. */
	int status = run(buf, sizeof(buf), ARGS("thread-exit"));
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 5);
	status = run(buf, sizeof(buf), ARGS("main-exits-first"));
	CHECK(status == 0 && !strcmp(buf, "still here\n"));
	return 0;
}

static jmp_buf jump;

static __attribute__((noinline)) void jumper(int depth)
{
	if (!depth)
		longjmp(jump, 5);
	jumper(depth - 1);
}

static int test_longjmp(void)
{
	volatile int before = 1;
	int got = setjmp(jump);

	if (!got) {
		before = 2;
		jumper(10);
	}
	CHECK(got == 5 && before == 2);
	return 0;
}

/* Signals */

static volatile sig_atomic_t seen, seen_value, seen_pid;

static void handler(int sig)
{
	seen = sig;
}

static void info_handler(int sig, siginfo_t *info, void *context)
{
	(void)context;
	seen = sig;
	seen_value = info->si_code;
	seen_pid = info->si_pid;
}

/* A handler that makes system calls, which must not disturb the one it interrupted. */
static int calls_pipe[2];

static void calling_handler(int sig)
{
	int saved = errno;
	struct stat st;
	char byte = (char)sig;

	seen++;
	if (sig == SIGUSR1)
		raise(SIGUSR2);
	while (waitpid(-1, NULL, WNOHANG) > 0)
		;
	stat("/proc/self/status", &st);
	if (write(calls_pipe[1], &byte, 1) != 1)
		seen = -1000;
	errno = saved;
}

static sigjmp_buf outside, inside;

static void leaving_handler(int sig)
{
	struct stat st;

	seen++;
	if (sig == SIGUSR2)
		siglongjmp(inside, 1);
	if (!sigsetjmp(inside, 1))
		raise(SIGUSR2);
	stat("/", &st);
	siglongjmp(outside, 1);
}

/* So that the system calls after a jump start as deep in the stack as those before it. */
static __attribute__((noinline)) int raise_deep(int depth)
{
	volatile char frame[256];

	frame[depth] = (char)depth;
	return depth ? raise_deep(depth - 1) + frame[depth] - depth : raise(SIGUSR1);
}

static int test_handlers(void)
{
	struct sigaction sa = { .sa_handler = calling_handler, .sa_flags = SA_RESTART };
	struct itimerval timer = { .it_value.tv_usec = 20000 };
	static char buf[8192];
	int data[2], status;

	CHECK(!pipe(calls_pipe) && !pipe(data));
	CHECK(!sigaction(SIGUSR1, &sa, NULL) && !sigaction(SIGUSR2, &sa, NULL));
	CHECK(!sigaction(SIGALRM, &sa, NULL) && !sigaction(SIGCHLD, &sa, NULL));

	/* What the interrupted call returns stays, and one handler interrupts another. */
	seen = 0;
	for (int i = 1; i <= 100; i++)
		CHECK(raise(SIGUSR1) == 0 && seen == 2 * i);
	CHECK(syscall(SYS_kill, getpid(), SIGUSR2) == 0 && seen == 201);
	CHECK(read(calls_pipe[0], buf, sizeof(buf)) == 201);

	/* A read that waits goes on after the handler, with the arguments it had. */
	seen = 0;
	pid_t pid = start(NULL, ARGS("late-write", (char[4]){ (char)('0' + data[1] / 10), (char)('0' + data[1] % 10) }));
	CHECK(pid > 0 && !setitimer(ITIMER_REAL, &timer, NULL));
	CHECK(read(data[0], buf, sizeof(buf)) == 5 && !memcmp(buf, "late\n", 5) && seen >= 1);
	while (waitpid(pid, &status, 0) > 0)
		;
	signal(SIGCHLD, SIG_DFL);

	/* Without SA_RESTART it ends. */
	sa.sa_flags = 0;
	CHECK(!sigaction(SIGALRM, &sa, NULL) && !setitimer(ITIMER_REAL, &timer, NULL));
	CHECK(read(data[0], buf, sizeof(buf)) == -1 && errno == EINTR);

	/* Handlers that never return, more often than the kernel's stack could bear if it kept them. */
	sa.sa_handler = leaving_handler;
	CHECK(!sigaction(SIGUSR1, &sa, NULL) && !sigaction(SIGUSR2, &sa, NULL));
	seen = 0;
	sigsetjmp(outside, 1);
	if (seen < 2000)
		raise_deep(3);
	CHECK(seen == 2000);
	signal(SIGUSR1, SIG_DFL);
	signal(SIGUSR2, SIG_DFL);
	signal(SIGALRM, SIG_DFL);
	close(data[0]);
	close(data[1]);
	return 0;
}

static int test_signals(void)
{
	struct sigaction sa = { .sa_handler = handler };
	struct itimerval timer = { .it_value.tv_usec = 20000 };
	sigset_t block, old;
	int status;

	CHECK(!sigaction(SIGUSR1, &sa, NULL));
	seen = 0;
	raise(SIGUSR1);
	CHECK(seen == SIGUSR1);

	/* One that interrupts a sleep, from the kernel's timer. */
	CHECK(!sigaction(SIGALRM, &sa, NULL));
	seen = 0;
	CHECK(!setitimer(ITIMER_REAL, &timer, NULL));
	CHECK(poll(NULL, 0, 2000) == -1 && errno == EINTR && seen == SIGALRM);

	/* One that comes while the program calls nothing. */
	seen = 0;
	CHECK(!setitimer(ITIMER_REAL, &timer, NULL));
	for (double end = now() + 2; !seen;)
		if (now() > end)
			break;
	CHECK(seen == SIGALRM);

	/* Blocked, then let in by sigsuspend. */
	sigemptyset(&block);
	sigaddset(&block, SIGUSR1);
	CHECK(!sigprocmask(SIG_BLOCK, &block, &old));
	seen = 0;
	raise(SIGUSR1);
	CHECK(!seen);
	CHECK(sigsuspend(&old) == -1 && errno == EINTR && seen == SIGUSR1);
	CHECK(!sigprocmask(SIG_SETMASK, &old, &block) && sigismember(&block, SIGUSR1));

	/* SIGCHLD with its details. */
	sa.sa_sigaction = info_handler;
	sa.sa_flags = SA_SIGINFO | SA_RESTART;
	CHECK(!sigaction(SIGCHLD, &sa, NULL));
	seen = 0;
	pid_t pid = start(NULL, ARGS("exit", "3"));
	CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WEXITSTATUS(status) == 3);
	CHECK(seen == SIGCHLD && seen_value == CLD_EXITED && seen_pid == pid);
	signal(SIGCHLD, SIG_DFL);

	/* Handlers are the process's own: another one dies of the same signal. */
	pid = start(NULL, ARGS("sleep"));
	CHECK(pid > 0 && !kill(pid, SIGUSR1));
	CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGUSR1);
	return 0;
}

static int test_groups(void)
{
	posix_spawnattr_t attr;
	pid_t pid;
	int status;

	posix_spawnattr_init(&attr);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
	posix_spawnattr_setpgroup(&attr, 0);
	CHECK(!posix_spawn(&pid, SELF, NULL, &attr, ARGS("sleep"), environ));
	CHECK(getpgid(pid) == pid && getpgid(0) != pid);
	CHECK(!kill(-pid, SIGTERM) && waitpid(pid, &status, 0) == pid && WTERMSIG(status) == SIGTERM);
	/* Stop and continue. */
	pid = start(NULL, ARGS("sleep"));
	CHECK(!kill(pid, SIGSTOP) && waitpid(pid, &status, WUNTRACED) == pid && WIFSTOPPED(status));
	CHECK(!kill(pid, SIGCONT) && waitpid(pid, &status, WCONTINUED) == pid && WIFCONTINUED(status));
	CHECK(!kill(pid, SIGKILL) && waitpid(pid, &status, 0) == pid);
	return 0;
}

/* Programs that misbehave end alone */

static int dies(char *mode, int sig)
{
	char buf[64];
	int status = run(buf, sizeof(buf), ARGS(mode));

	if (!WIFSIGNALED(status) || WTERMSIG(status) != sig)
		return fail("%s: status %#x, not signal %d", mode, status, sig);
	return 0;
}

static int test_faults(void)
{
	return dies("unreachable", SIGILL) || dies("wild-pointer", SIGSEGV) || dies("divide", SIGFPE) ||
	       dies("abort", SIGABRT) || dies("bad-call", SIGSEGV) || dies("thread-fault", SIGSEGV);
}

static int test_recursion(void)
{
	return dies("recurse", SIGSEGV);
}

static int test_runaway(void)
{
	char *modes[] = { "spin", "spin-calls", "spin-recurse" };
	int status;

	for (int i = 0; i < 3; i++) {
		pid_t pid = start(NULL, ARGS(modes[i]));
		double begin = now();

		CHECK(pid > 0);
		/* We still run, and can end it. */
		usleep(50000);
		if (now() - begin > 1)
			return fail("%s: 50 ms took %.2f s", modes[i], now() - begin);
		CHECK(!kill(pid, SIGKILL) && waitpid(pid, &status, 0) == pid && WTERMSIG(status) == SIGKILL);
	}
	return 0;
}

/* Memory */

static long free_kib(void)
{
	char line[128];
	long kib = -1;
	FILE *f = fopen("/proc/meminfo", "r");

	while (f && fgets(line, sizeof(line), f))
		if (sscanf(line, "MemAvailable: %ld", &kib) == 1)
			break;
	if (f)
		fclose(f);
	return kib;
}

static int test_memory(void)
{
	char buf[64];
	long before;

	void *p = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(p != MAP_FAILED && !((char *)p)[12345]);
	CHECK(!munmap(p, 1 << 20));
	for (int i = 0; i < 10; i++)
		run(buf, sizeof(buf), ARGS("leak"));
	before = free_kib();
	for (int i = 0; i < 40; i++) {
		int status = run(buf, sizeof(buf), ARGS("leak"));
		CHECK(status == 0);
	}
	/* 40 processes left 8 MiB each. */
	if (before - free_kib() > 8192)
		return fail("%ld KiB lost", before - free_kib());
	return 0;
}

static const struct {
	const char *name;
	int (*run)(void);
} tests[] = {
	{ "state", test_state },
	{ "exit-status", test_exit_status },
	{ "args", test_args },
	{ "weak", test_weak },
	{ "variadic", test_variadic },
	{ "vfork-call", test_vfork_call },
	{ "proc", test_proc },
	{ "missing", test_missing },
	{ "shebang", test_shebang },
	{ "exec", test_exec },
	{ "pipeline", test_pipeline },
	{ "descriptors", test_descriptors },
	{ "threads", test_threads },
	{ "cancel", test_cancel },
	{ "thread-exits", test_thread_exits },
	{ "longjmp", test_longjmp },
	{ "signals", test_signals },
	{ "handlers", test_handlers },
	{ "groups", test_groups },
	{ "faults", test_faults },
	{ "recursion", test_recursion },
	{ "runaway", test_runaway },
	{ "memory", test_memory },
};

static int suite(const char *only)
{
	int failed = 0;

	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		if (only && strcmp(only, tests[i].name))
			continue;
		why[0] = 0;
		if (tests[i].run()) {
			failed++;
			printf("not ok %s: %s\n", tests[i].name, why);
		} else {
			printf("ok %s\n", tests[i].name);
		}
		fflush(stdout);
	}
	return failed != 0;
}

static int bench(int spawns)
{
	enum { CALLS = 200000 };
	int p[2], status;
	char byte = 0;
	double t = now();

	for (int i = 0; i < CALLS; i++)
		syscall(SYS_getppid);
	printf("bench syscall %.3f us\n", (now() - t) / CALLS * 1e6);
	if (pipe(p))
		return 1;
	t = now();
	for (int i = 0; i < CALLS / 4; i++)
		if (write(p[1], &byte, 1) != 1 || read(p[0], &byte, 1) != 1)
			return 1;
	printf("bench pipe-byte %.3f us\n", (now() - t) / (CALLS / 4) * 1e6);
	t = now();
	for (int i = 0; i < spawns; i++)
		waitpid(start(NULL, ARGS("exit", "0")), &status, 0);
	printf("bench spawn %.3f ms\n", (now() - t) / spawns * 1e3);
	return 0;
}

static void *exit_thread(void *arg)
{
	(void)arg;
	exit(5);
}

static void *late_thread(void *arg)
{
	(void)arg;
	usleep(20000);
	puts("still here");
	return NULL;
}

static void *fault_thread(void *arg)
{
	(void)arg;
	*(volatile int *)0x7fffffffff0 = 1;
	return NULL;
}

#pragma clang diagnostic ignored "-Winfinite-recursion"
static __attribute__((noinline)) int recurse(int n)
{
	volatile char frame[16];

	frame[n & 15] = (char)n;
	return recurse(n + 1) + frame[n & 15];
}

static __attribute__((noinline)) long tree(long n)
{
	__asm__ volatile("" : : : "memory");
	return n < 2 ? 1 : tree(n - 1) + tree(n - 2);
}

static __attribute__((noinline)) void nothing(void)
{
	__asm__ volatile("" : : : "memory");
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "";
	static char buf[65536];
	pthread_t t;

	if (!strcmp(mode, "suite"))
		return suite(argc > 2 ? argv[2] : NULL);
	if (!strcmp(mode, "bench"))
		return bench(argc > 2 ? atoi(argv[2]) : 100);
	if (!strcmp(mode, "state")) {
		printf("state %d\n", check_state());
		return 0;
	}
	if (!strcmp(mode, "exit"))
		return atoi(argv[2]);
	if (!strcmp(mode, "args") || !strncmp(mode, "/tmp/", 5)) {
		for (int i = 0; i < argc; i++)
			printf("[%s]", argv[i]);
		printf(" %s %s\n", getenv("GREETING") ?: "-", program_invocation_short_name);
		return 0;
	}
	if (!strcmp(mode, "length")) {
		size_t len = 0;

		for (int i = 2; i < argc; i++)
			len += strlen(argv[i]);
		printf("%zu\n", len);
		return 0;
	}
	if (!strcmp(mode, "sleep"))
		for (;;)
			pause();
	if (!strcmp(mode, "late-write")) {
		usleep(60000);
		return write(atoi(argv[2]), "late\n", 5) != 5;
	}
	/* Leave a program behind that wrote to a file it maps, and only there. */
	if (!strcmp(mode, "leave-mapped")) {
		int out;

		return start(&out, ARGS("map", argv[2])) < 0 || read(out, buf, 1) != 1;
	}
	if (!strcmp(mode, "map")) {
		char *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, open(argv[2], O_RDWR), 0);

		if (p == MAP_FAILED)
			return 1;
		strcpy(p + 4096, "written through a mapping");
		if (write(1, "", 1) != 1)
			return 1;
		for (;;)
			pause();
	}
	if (!strcmp(mode, "exec")) {
		char pid[16];

		snprintf(pid, sizeof(pid), "%d", getpid());
		pthread_create(&t, NULL, late_thread, NULL);	/* ends with the old program */
		execv(SELF, ARGS("pid", pid));
		return 1;
	}
	if (!strcmp(mode, "pid")) {
		usleep(50000);
		puts(atoi(argv[2]) == getpid() ? "same pid" : "another pid");
		return 9;
	}
	if (!strcmp(mode, "produce")) {
		for (size_t at = 0; at < 1 << 20; at += sizeof(buf)) {
			for (size_t i = 0; i < sizeof(buf); i++)
				buf[i] = (char)((at + i) * 7);
			if (write(1, buf, sizeof(buf)) != sizeof(buf))
				return 1;
		}
		return 0;
	}
	if (!strcmp(mode, "cat")) {
		ssize_t n;

		while ((n = read(0, buf, sizeof(buf))) > 0)
			if (write(1, buf, n) != n)
				return 1;
		return n < 0;
	}
	if (!strcmp(mode, "fds")) {
		printf("%s %s\n", fcntl(atoi(argv[2]), F_GETFD) < 0 ? "closed" : "open",
		       fcntl(atoi(argv[3]), F_GETFD) < 0 ? "closed" : "open");
		close(atoi(argv[2]));
		return 0;
	}
	if (!strcmp(mode, "thread-exit")) {
		pthread_create(&t, NULL, exit_thread, NULL);
		for (;;)
			pause();
	}
	if (!strcmp(mode, "main-exits-first")) {
		pthread_create(&t, NULL, late_thread, NULL);
		pthread_exit(NULL);
	}
	if (!strcmp(mode, "leak")) {
		memset(malloc(4 << 20), 1, 4 << 20);
		memset(mmap(NULL, 4 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), 1, 4 << 20);
		return 0;
	}
	if (!strcmp(mode, "unreachable"))
		__builtin_trap();
	if (!strcmp(mode, "wild-pointer"))
		*(volatile int *)0x7fffffffff0 = 1;
	if (!strcmp(mode, "divide"))
		return argc / (int)strlen(argv[argc]  ?: "");
	if (!strcmp(mode, "abort"))
		abort();
	if (!strcmp(mode, "bad-call")) {
		void (*volatile wrong)(double, double) = (void (*)(double, double))(uintptr_t)puts;

		wrong(1, 2);
	}
	if (!strcmp(mode, "thread-fault")) {
		pthread_create(&t, NULL, fault_thread, NULL);
		for (;;)
			pause();
	}
	if (!strcmp(mode, "recurse"))
		return recurse(0);
	if (!strcmp(mode, "spin"))
		for (;;)
			__asm__ volatile("" : : : "memory");
	if (!strcmp(mode, "spin-calls"))
		for (;;)
			nothing();
	if (!strcmp(mode, "spin-recurse"))
		return (int)tree(60);
	fprintf(stderr, "prog: unknown mode %s\n", mode);
	return 127;
}
