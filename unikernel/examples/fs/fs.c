/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int print_file(const char *path)
{
	FILE *f = fopen(path, "r");
	if (!f) {
		perror(path);
		return -1;
	}
	char buf[256];
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);
	buf[n] = '\0';
	fclose(f);
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
		buf[--n] = '\0';
	printf("%s=%s\n", path, buf);
	return 0;
}

int main(void)
{
	/* Read /proc/version from Linux procfs */
	if (print_file("/proc/version") != 0)
		return 1;

	/* Read an embedded asset from --rootfs (initramfs) if present */
	if (access("/app/message.txt", R_OK) == 0) {
		if (print_file("/app/message.txt") != 0)
			return 1;
	}

	/* Write, read back, and unlink a file in /tmp (tmpfs) */
	FILE *f = fopen("/tmp/unikernel-test.txt", "w");
	if (!f) {
		perror("/tmp/unikernel-test.txt");
		return 1;
	}
	fputs("tmpfs works natively in wasm64\n", f);
	fclose(f);

	if (print_file("/tmp/unikernel-test.txt") != 0)
		return 1;

	if (unlink("/tmp/unikernel-test.txt") != 0) {
		perror("unlink");
		return 1;
	}

	return 0;
}
