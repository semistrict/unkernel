// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// PID 1 of the kernel that test/programs.test.ts boots: runs the program of /bin, with its arguments,
// that the kernel's command line ends with, after "run=", and reports how it ended.

#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
	char *env[] = { "PATH=/bin", "HOME=/", NULL };
	char cmdline[2048] = "", path[64], *args, *argv[16] = { NULL };
	int argc = 0, status = 0, error, fd;
	pid_t pid, got;

	mkdir("/proc", 0755);
	mkdir("/tmp", 01777);
	mount("proc", "/proc", "proc", 0, NULL);
	mkdir("/dev", 0755);
	mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
	mount("tmpfs", "/tmp", "tmpfs", 0, NULL);

	fd = open("/proc/cmdline", O_RDONLY);
	if (read(fd, cmdline, sizeof(cmdline) - 1) < 0)
		perror("init: /proc/cmdline");
	close(fd);
	args = strstr(cmdline, "run=");
	for (char *a = strtok(args ? args + 4 : cmdline + strlen(cmdline), " \n"); a && argc < 15; a = strtok(NULL, " \n"))
		argv[argc++] = a;
	snprintf(path, sizeof(path), "/bin/%s", argv[0] ? argv[0] : "");
	error = posix_spawn(&pid, path, NULL, NULL, argv, env);
	if (error) {
		printf("init: cannot spawn %s: %s\n", path, strerror(error));
	} else {
		/* It also reaps the orphans of the tests. */
		while ((got = wait(&status)) != pid)
			if (got < 0 && errno != EINTR)
				break;
		printf("init: status %d signal %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1,
		       WIFSIGNALED(status) ? WTERMSIG(status) : 0);
	}
	fflush(stdout);
	return 0;
}
