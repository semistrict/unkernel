/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/utsname.h>

int main(int argc, char **argv)
{
	struct utsname uts;
	struct timespec ts;
	int exit_code = 0;

	if (uname(&uts) == 0) {
		printf("hello from wasm64 unikernel on %s %s (%s)\n",
		       uts.sysname, uts.release, uts.machine);
	} else {
		printf("hello from wasm64 unikernel\n");
	}

	printf("pid=%d argc=%d", (int)getpid(), argc);
	for (int i = 0; i < argc; i++) {
		printf(" argv[%d]=%s", i, argv[i]);
		if (strcmp(argv[i], "--exit") == 0 && i + 1 < argc)
			exit_code = atoi(argv[++i]);
	}
	printf("\n");

	const char *greeting = getenv("GREETING");
	if (greeting)
		printf("GREETING=%s\n", greeting);

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		printf("monotonic=%lld.%09ld\n", (long long)ts.tv_sec, ts.tv_nsec);

	/* Exercise heap allocation via musl malloc -> kw_uk_mmap/brk */
	char *buf = malloc(128 * 1024);
	if (!buf) {
		fprintf(stderr, "malloc failed\n");
		return 1;
	}
	memset(buf, 0x5a, 128 * 1024);
	unsigned long sum = 0;
	for (size_t i = 0; i < 128 * 1024; i++)
		sum += (unsigned char)buf[i];
	free(buf);
	printf("heap_checksum=%lu\n", sum);

	return exit_code;
}
