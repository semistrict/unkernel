// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// What the test programs here have in common: each has a table of tests, and prints "ok NAME" or
// "not ok NAME: why" for each.
#pragma once

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Why the test failed. */
static _Thread_local char why[256];

__attribute__((format(printf, 1, 2))) static inline int fail(const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	vsnprintf(why, sizeof(why), format, ap);
	va_end(ap);
	return 1;
}

#define CHECK(cond) do { if (!(cond)) return fail("line %d: %s (errno %d)", __LINE__, #cond, errno); } while (0)
/* In a child, which tells its parent by its exit status. */
#define CHILD_CHECK(cond) do { if (!(cond)) { \
	fprintf(stderr, "child, line %d: %s (errno %d)\n", __LINE__, #cond, errno); _exit(99); } } while (0)

static inline double now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static inline int status_of(pid_t pid)
{
	int status;

	while (waitpid(pid, &status, 0) != pid)
		if (errno != EINTR)
			return -1;
	return status;
}

/* 0 if @pid exited with 0. */
static inline int failed(pid_t pid)
{
	return status_of(pid) != 0;
}

struct test {
	const char *name;
	int (*run)(void);
};

/* The one that @which names, all but that one if there is a "-" before it, or all if it is NULL. */
static inline int run_tests(const struct test *tests, size_t count, const char *kind, const char *which)
{
	int bad = 0, but = which && *which == '-';

	for (size_t i = 0; i < count; i++) {
		if (which && (strcmp(which + but, tests[i].name) == 0) == but)
			continue;
		fflush(stdout); /* or a child has it, too */
		if (tests[i].run()) {
			printf("not ok %s%s: %s\n", kind, tests[i].name, why);
			bad++;
		} else {
			printf("ok %s%s\n", kind, tests[i].name);
		}
		fflush(stdout);
	}
	return bad != 0;
}
#define RUN_TESTS(tests, kind, which) run_tests(tests, sizeof(tests) / sizeof(*(tests)), kind, which)
