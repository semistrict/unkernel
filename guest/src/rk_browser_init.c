// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 rekernel contributors
// PID 1 of the pure-wasm64 browser guest (no kwemu), linked into the kernel: mounts the disks, sets
// up loopback and eth0, puts the tools disk's programs on PATH, and keeps two programs of that disk
// running, as processes of their own (arch/wasm/kernel/uk_exec.c): kwexecd, which runs what the host
// asks for, and kwjs with the T3 Code server.

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

/* A program that is started again when it ends. */
struct service {
	const char *path;
	char *const *argv;
	pid_t pid;
	time_t started;
};

static void start_service(struct service *sv) {
	/* At once the first time, and after a run of some length. */
	if (sv->started && time(NULL) - sv->started < 2) sleep(1);
	sv->started = time(NULL);
	int err = posix_spawn(&sv->pid, sv->path, NULL, NULL, sv->argv, environ);
	if (err) {
		fprintf(stderr, "[init] %s: %s\n", sv->path, strerror(err));
		sv->pid = -1;
	}
}

/* Keep the services running and reap the orphans. */
static void supervise(struct service *sv, int n) {
	for (int i = 0; i < n; i++) start_service(&sv[i]);
	for (;;) {
		int status;
		pid_t pid = wait(&status);
		if (pid < 0 && errno != EINTR) sleep(1); /* nothing could be started */
		for (int i = 0; i < n; i++) {
			if (pid < 0 ? sv[i].pid >= 0 : sv[i].pid != pid) continue;
			if (pid > 0) {
				fprintf(stderr, "[init] %s ended (%s %d), restarting...\n", sv[i].path,
				        WIFSIGNALED(status) ? "signal" : "status",
				        WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
			}
			start_service(&sv[i]);
		}
	}
}

static void write_file_str(const char *path, const char *content) {
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		(void)write(fd, content, strlen(content));
		close(fd);
	}
}

static void setup_net(void) {
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0) return;

	/* Bring up lo 127.0.0.1/8 */
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, "lo");
	struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
	sin->sin_family = AF_INET;
	inet_pton(AF_INET, "127.0.0.1", &sin->sin_addr);
	(void)ioctl(s, SIOCSIFADDR, &ifr);
	inet_pton(AF_INET, "255.0.0.0", &sin->sin_addr);
	(void)ioctl(s, SIOCSIFNETMASK, &ifr);
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
		ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
		(void)ioctl(s, SIOCSIFFLAGS, &ifr);
	}

	/* Bring up eth0 10.0.2.15/24 + default gw 10.0.2.2 (unkernel Wisp NetStack) */
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, "eth0");
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
		sin->sin_family = AF_INET;
		inet_pton(AF_INET, "10.0.2.15", &sin->sin_addr);
		(void)ioctl(s, SIOCSIFADDR, &ifr);
		inet_pton(AF_INET, "255.255.255.0", &sin->sin_addr);
		(void)ioctl(s, SIOCSIFNETMASK, &ifr);
		ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
		(void)ioctl(s, SIOCSIFFLAGS, &ifr);

		struct rtentry rt;
		memset(&rt, 0, sizeof(rt));
		((struct sockaddr_in *)&rt.rt_dst)->sin_family = AF_INET;
		((struct sockaddr_in *)&rt.rt_genmask)->sin_family = AF_INET;
		((struct sockaddr_in *)&rt.rt_gateway)->sin_family = AF_INET;
		inet_pton(AF_INET, "10.0.2.2", &((struct sockaddr_in *)&rt.rt_gateway)->sin_addr);
		rt.rt_flags = RTF_UP | RTF_GATEWAY;
		rt.rt_dev = (char *)"eth0";
		(void)ioctl(s, SIOCADDRT, &rt);
	}
	close(s);

	mkdir("/etc", 0755);
	mkdir("/etc/t3code", 0755);
	write_file_str("/etc/t3code/policy.json", "{\"schemaVersion\":1,\"organization\":\"rekernel\",\"limits\":{\"connect\":false,\"telemetry\":false}}\n");
	write_file_str("/etc/resolv.conf", "nameserver 10.0.2.3\nnameserver 1.1.1.1\n");
	write_file_str("/etc/hosts", "127.0.0.1 localhost\n::1 localhost\n");
	write_file_str("/etc/passwd", "root:x:0:0:root:/data:/bin/sh\n");
	write_file_str("/etc/group", "root:x:0:\n");
}

/* Make `path` a link to `target`, if that is there. */
static void link_as(const char *target, const char *path) {
	if (access(target, F_OK) != 0) return;
	(void)unlink(path);
	(void)symlink(target, path);
}

/* Link everything in the directory `from` into the directory `to`. */
static void link_entries(const char *from, const char *to) {
	DIR *d = opendir(from);
	struct dirent *de;

	if (!d) return;
	mkdir(to, 0755);
	while ((de = readdir(d)) != NULL) {
		char target[PATH_MAX], path[PATH_MAX];

		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
		snprintf(target, sizeof(target), "%s/%s", from, de->d_name);
		snprintf(path, sizeof(path), "%s/%s", to, de->d_name);
		link_as(target, path);
	}
	closedir(d);
}

int main(void) {
	mkdir("/dev", 0755);
	mkdir("/dev/pts", 0755);
	mkdir("/proc", 0755);
	mkdir("/sys", 0755);
	mkdir("/tmp", 01777);
	mkdir("/run", 0755);
	mkdir("/bin", 0755);
	mkdir("/usr", 0755);
	mkdir("/usr/bin", 0755);
	mkdir("/usr/lib", 0755);
	mkdir("/usr/local", 0755);
	mkdir("/usr/local/bin", 0755);
	mkdir("/data", 0755);
	mkdir("/t3", 0755);
	mkdir("/opt", 0755);
	mkdir("/opt/w64", 0755);
	mkdir("/root", 0755);

	(void)mount("proc", "/proc", "proc", 0, NULL);
	(void)mount("sysfs", "/sys", "sysfs", 0, NULL);
	(void)mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777");
	(void)mount("devpts", "/dev/pts", "devpts", 0, "mode=0620,ptmxmode=0666");
	if (access("/dev/ptmx", F_OK) != 0) (void)symlink("/dev/pts/ptmx", "/dev/ptmx");
	/* What a program has open, by name: bash's <(...) and /dev/stdin. */
	(void)symlink("/proc/self/fd", "/dev/fd");
	(void)symlink("/proc/self/fd/0", "/dev/stdin");
	(void)symlink("/proc/self/fd/1", "/dev/stdout");
	(void)symlink("/proc/self/fd/2", "/dev/stderr");
	setup_net();

	/* Mount OPFS writable data disk (/dev/wda -> /data), T3 server (/dev/wdb -> /t3),
	 * pure-wasm64 tools (/dev/wdc -> /opt/w64) */
	if (mount("/dev/wda", "/data", "ext4", 0, NULL) != 0) {
		fprintf(stderr, "[init] /dev/wda mount (%s), using tmpfs /data\n", strerror(errno));
		(void)mount("tmpfs", "/data", "tmpfs", 0, NULL);
	}
	if (mount("/dev/wdb", "/t3", "ext4", MS_RDONLY, NULL) != 0) {
		fprintf(stderr, "[init] /dev/wdb (/t3) mount failed: %s\n", strerror(errno));
	}
	if (mount("/dev/wdc", "/opt/w64", "ext4", MS_RDONLY, NULL) != 0) {
		fprintf(stderr, "[init] /dev/wdc (/opt/w64) mount failed: %s\n", strerror(errno));
	}

	mkdir("/data/workspace", 0755);
	mkdir("/data/t3-home", 0755);
	mkdir("/data/.codex", 0755);
	if (access("/data/workspace/README.md", F_OK) != 0) {
		write_file_str("/data/workspace/README.md",
			"# Browser Workspace (Pure-Wasm64 GNU/Linux 7.4 + OPFS)\n\n"
			"Running 100% pure-wasm64 Linux 7.4 (zero ARM emulator) with:\n"
			"- Host-JS Node 22+ (kwjs) running T3 Code server & OpenCode\n"
			"- Pure-wasm64 GNU userland (coreutils, grep, sed, gawk, diffutils, patch, tar, gzip, findutils, make, jq, curl)\n"
			"- Pure-wasm64 GNU Bash, Python 3.14, Git, Codex CLI\n");
	}

	/* What the tools disk has is where programs look for it. */
	link_entries("/opt/w64/bin", "/usr/bin");
	link_entries("/opt/w64/bin", "/bin");
	link_entries("/opt/w64/lib", "/usr/lib");
	link_entries("/opt/w64/libexec", "/usr/libexec");
	link_entries("/opt/w64/share", "/usr/share");
	link_as("/opt/w64/bin/codex", "/usr/local/bin/codex");
	link_as("/opt/w64/bin/python3", "/usr/bin/python");
	link_as("/opt/w64/bin/kwjs", "/usr/bin/node");
	link_as("/opt/w64/bin/kwjs", "/bin/node");
	link_as("/opt/w64/bin/opencode", "/usr/bin/opencode2");
	mkdir("/etc/ssl", 0755);
	mkdir("/etc/ssl/certs", 0755);
	link_as("/opt/w64/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-certificates.crt");

	setenv("HOME", "/data", 1);
	setenv("PATH", "/usr/local/bin:/usr/bin:/bin:/opt/w64/bin", 1);
	if (access("/bin/bash", F_OK) == 0) {
		setenv("SHELL", "/bin/bash", 1);
		write_file_str("/etc/passwd", "root:x:0:0:root:/data:/bin/bash\n");
	} else {
		setenv("SHELL", "/bin/sh", 1);
	}
	setenv("TERM", "xterm-256color", 1);
	setenv("PYTHONHOME", "/usr", 1);
	setenv("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt", 1);
	setenv("CODEX_HOME", "/data/.codex", 1);
	setenv("REKERNEL_FETCH_PROXY", "http://10.0.3.1:8080", 1);
	(void)chdir("/data/workspace");

	fprintf(stderr, "[init] pure-wasm64 Linux 7.4 ready (ZERO kwemu) — starting T3 Code on host-JS V8...\n");
	fflush(stderr);

	/* The host may not serve kwjs's port yet. */
	setenv("KWJS_WAIT_FOR_HOST", "1", 1);
	struct service services[] = {
		{ .path = "/usr/bin/kwexecd", .argv = (char *const[]){ "kwexecd", NULL } },
		{ .path = "/usr/bin/node", .argv = (char *const[]){
			"/usr/bin/node", "/t3/dist/bin.mjs", "--port", "3773", "--host", "0.0.0.0",
			"--base-dir", "/data/t3-home", "--auto-bootstrap-project-from-cwd", "--no-browser",
			"/data/workspace", NULL } },
	};
	supervise(services, sizeof(services) / sizeof(services[0]));
}
