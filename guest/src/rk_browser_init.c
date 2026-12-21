// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 rekernel contributors
// Pure-wasm64 browser PID 1 init + thread-isolated subprocess supervisor
// (ZERO CONFIG_KW_EMU, ZERO host POSIX fork()).
//
// Boots inside rekernel's pure-wasm64 Linux 7.3 unikernel on Chrome/Firefox
// (memory64 + SharedArrayBuffer), mounts OPFS ext4 + T3 Code + pure-wasm64
// userland tools, configures loopback & Wisp eth0 networking, and runs
// kwjs (T3 Code apps/server) + kwwasm64 (codex, busybox/hush, git, python3).

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/vm_sockets.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern int kwjs_main(int argc, char **argv);
extern void kwjs_notify_sigchld(void);
extern int kwwasm64_exec_path_ex(const char *path, int argc, char *const argv[],
                                 char *const envp[], volatile int *vfd_out);
extern char **environ;

#define MAX_PROCS 128

struct rk_proc {
	int used;
	pid_t pid;
	int exited;
	int status;
	volatile int vfd;
};

static struct rk_proc proc_tab[MAX_PROCS];
static pthread_mutex_t proc_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t proc_cv = PTHREAD_COND_INITIALIZER;
static pid_t next_fake_pid = 100;

static char **dup_strv(char *const src[]) {
	int n = 0;
	if (src) while (src[n]) n++;
	char **out = (char **)calloc((size_t)n + 1, sizeof(char *));
	if (!out) return NULL;
	for (int i = 0; i < n; i++) out[i] = strdup(src[i]);
	return out;
}

static void free_strv(char **v) {
	if (!v) return;
	for (int i = 0; v[i]; i++) free(v[i]);
	free(v);
}

static int resolve_exe(const char *exe, int search_path, char *out, size_t out_sz) {
	if (!exe || !exe[0]) return ENOENT;
	if (strchr(exe, '/') || !search_path) {
		if (access(exe, F_OK) == 0) {
			snprintf(out, out_sz, "%s", exe);
			return 0;
		}
		return errno ? errno : ENOENT;
	}
	const char *path = getenv("PATH");
	if (!path || !path[0]) path = "/usr/local/bin:/usr/bin:/bin";
	const char *p = path;
	while (*p) {
		const char *c = strchr(p, ':');
		size_t dlen = c ? (size_t)(c - p) : strlen(p);
		if (dlen > 0 && dlen + 1 + strlen(exe) + 1 < out_sz) {
			memcpy(out, p, dlen);
			out[dlen] = '/';
			strcpy(out + dlen + 1, exe);
			if (access(out, F_OK) == 0) return 0;
		}
		if (!c) break;
		p = c + 1;
	}
	return ENOENT;
}

struct spawn_ctx {
	int slot;
	pid_t pid;
	uint32_t fl;
	int32_t smode[3];
	int pipes[3][2];
	int devnull;
	char exe[PATH_MAX];
	char cwd[PATH_MAX];
	char **argv;
	char **envp;
	volatile int unshared_done;
};

static void *spawn_child_thread(void *arg) {
	struct spawn_ctx *ctx = (struct spawn_ctx *)arg;
	int rc = unshare(CLONE_FILES | CLONE_FS);
	__atomic_store_n(&ctx->unshared_done, 1, __ATOMIC_RELEASE);
	if (rc != 0) {
		rc = 126;
		goto done;
	}

	if (ctx->cwd[0]) (void)chdir(ctx->cwd);

	/* Wire up stdin/stdout/stderr on this task's private files_struct */
	for (int i = 0; i < 3; i++) {
		if (ctx->smode[i] == -2) {
			int child_end = (i == 0) ? ctx->pipes[i][0] : ctx->pipes[i][1];
			dup2(child_end, i);
		} else if (ctx->smode[i] == -3 && ctx->devnull >= 0) {
			dup2(ctx->devnull, i);
		} else if (ctx->smode[i] >= 0) {
			dup2(ctx->smode[i], i);
		}
	}
	for (int i = 0; i < 3; i++) {
		if (ctx->pipes[i][0] > 2) close(ctx->pipes[i][0]);
		if (ctx->pipes[i][1] > 2) close(ctx->pipes[i][1]);
	}
	for (int i = 0; i < 3; i++) {
		int fd = ctx->smode[i];
		if (fd > 2) {
			int dup_seen = 0;
			for (int j = 0; j < i; j++) if (ctx->smode[j] == fd) dup_seen = 1;
			if (!dup_seen) close(fd);
		}
	}
	if (ctx->devnull > 2) close(ctx->devnull);
	/* Close inherited O_CLOEXEC descriptors (e.g. parent pipe ends) so pipes see EOF cleanly */
	for (int f = 3; f < 256; f++) {
		int fl = fcntl(f, F_GETFD);
		if (fl >= 0 && (fl & FD_CLOEXEC)) close(f);
	}

	/* Check magic bytes: \0asm -> run directly via kwwasm64; #! -> resolve interpreter */
	char run_path[PATH_MAX];
	snprintf(run_path, sizeof(run_path), "%s", ctx->exe);
	char **run_argv = ctx->argv;
	char **shebang_argv = NULL;

	int fd = open(run_path, O_RDONLY);
	if (fd >= 0) {
		char hdr[256];
		ssize_t n = read(fd, hdr, sizeof(hdr) - 1);
		close(fd);
		if (n >= 2 && hdr[0] == '#' && hdr[1] == '!') {
			hdr[n] = '\0';
			char *nl = strpbrk(hdr, "\r\n");
			if (nl) *nl = '\0';
			char *interp = hdr + 2;
			while (*interp == ' ' || *interp == '\t') interp++;
			char *iarg = NULL;
			char *sp = strpbrk(interp, " \t");
			if (sp) {
				*sp = '\0';
				iarg = sp + 1;
				while (*iarg == ' ' || *iarg == '\t') iarg++;
				if (!*iarg) iarg = NULL;
			}
			/* Handle #!/usr/bin/env <cmd> directly */
			if (iarg && strcmp(interp, "/usr/bin/env") == 0) {
				char resolved[PATH_MAX];
				if (resolve_exe(iarg, 1, resolved, sizeof(resolved)) == 0) {
					snprintf(run_path, sizeof(run_path), "%s", resolved);
					int orig_argc = 0;
					while (ctx->argv && ctx->argv[orig_argc]) orig_argc++;
					shebang_argv = (char **)calloc((size_t)orig_argc + 2, sizeof(char *));
					shebang_argv[0] = strdup(iarg);
					shebang_argv[1] = strdup(ctx->exe);
					for (int i = 1; i < orig_argc; i++) shebang_argv[i + 1] = strdup(ctx->argv[i]);
					run_argv = shebang_argv;
				}
			} else if (*interp) {
				snprintf(run_path, sizeof(run_path), "%s", interp);
				int orig_argc = 0;
				while (ctx->argv && ctx->argv[orig_argc]) orig_argc++;
				int extra = iarg ? 2 : 1;
				shebang_argv = (char **)calloc((size_t)orig_argc + (size_t)extra + 2, sizeof(char *));
				int k = 0;
				shebang_argv[k++] = strdup(interp);
				if (iarg) shebang_argv[k++] = strdup(iarg);
				shebang_argv[k++] = strdup(ctx->exe);
				for (int i = 1; i < orig_argc; i++) shebang_argv[k++] = strdup(ctx->argv[i]);
				run_argv = shebang_argv;
			}
		}
	}

	int argc = 0;
	while (run_argv && run_argv[argc]) argc++;
	rc = kwwasm64_exec_path_ex(run_path, argc, run_argv, ctx->envp, &proc_tab[ctx->slot].vfd);

	/* Close stdio fds so parent pipes receive immediate EOF! */
	close(0);
	close(1);
	close(2);
	free_strv(shebang_argv);

done:
	pthread_mutex_lock(&proc_mu);
	proc_tab[ctx->slot].status = (rc & 0xff) << 8;
	proc_tab[ctx->slot].exited = 1;
	proc_tab[ctx->slot].vfd = -1;
	pthread_cond_broadcast(&proc_cv);
	pthread_mutex_unlock(&proc_mu);

	kwjs_notify_sigchld();

	free_strv(ctx->argv);
	free_strv(ctx->envp);
	free(ctx);
	return NULL;
}

int rk_browser_spawn(uint32_t fl, const int32_t smode[3], int pipes[3][2], int devnull,
                     const char *exe, const char *cwd, char *const argv[], char *const envp[],
                     pid_t *pid_out) {
	char resolved[PATH_MAX];
	int err = resolve_exe(exe, (fl & 1) != 0, resolved, sizeof(resolved));
	if (err != 0) return err;

	pthread_mutex_lock(&proc_mu);
	int slot = -1;
	for (int i = 0; i < MAX_PROCS; i++) {
		if (!proc_tab[i].used) { slot = i; break; }
	}
	if (slot < 0) {
		pthread_mutex_unlock(&proc_mu);
		return EAGAIN;
	}
	pid_t pid = next_fake_pid++;
	proc_tab[slot].used = 1;
	proc_tab[slot].pid = pid;
	proc_tab[slot].exited = 0;
	proc_tab[slot].status = 0;
	proc_tab[slot].vfd = -1;
	pthread_mutex_unlock(&proc_mu);

	struct spawn_ctx *ctx = (struct spawn_ctx *)calloc(1, sizeof(*ctx));
	if (!ctx) {
		pthread_mutex_lock(&proc_mu);
		proc_tab[slot].used = 0;
		pthread_mutex_unlock(&proc_mu);
		return ENOMEM;
	}
	ctx->slot = slot;
	ctx->pid = pid;
	ctx->fl = fl;
	for (int i = 0; i < 3; i++) {
		ctx->smode[i] = smode[i];
		ctx->pipes[i][0] = pipes[i][0];
		ctx->pipes[i][1] = pipes[i][1];
	}
	ctx->devnull = devnull;
	snprintf(ctx->exe, sizeof(ctx->exe), "%s", resolved);
	if (cwd && cwd[0]) snprintf(ctx->cwd, sizeof(ctx->cwd), "%s", cwd);
	ctx->argv = dup_strv(argv);
	ctx->envp = dup_strv(envp);
	ctx->unshared_done = 0;

	pthread_t th;
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	int prc = pthread_create(&th, &attr, spawn_child_thread, ctx);
	pthread_attr_destroy(&attr);
	if (prc != 0) {
		free_strv(ctx->argv);
		free_strv(ctx->envp);
		free(ctx);
		pthread_mutex_lock(&proc_mu);
		proc_tab[slot].used = 0;
		pthread_mutex_unlock(&proc_mu);
		return prc;
	}

	/* Wait until child finishes unshare(CLONE_FILES|CLONE_FS) before parent closes pipe ends! */
	while (!__atomic_load_n(&ctx->unshared_done, __ATOMIC_ACQUIRE)) sched_yield();

	*pid_out = pid;
	return 0;
}

/* Called by kwwasm64.c for W64_SYS_SPAWN (nr=9001): spawns a child inheriting caller's stdio + cwd */
long rk_browser_handle_w64_spawn(const uint8_t *pkt, uint32_t len) {
	if (len < 16) return -EINVAL;
	uint32_t off = 0;
	uint32_t fl = 0, plen = 0;
	memcpy(&fl, pkt + off, 4); off += 4;
	memcpy(&plen, pkt + off, 4); off += 4;
	if (off + plen + 4 > len || plen >= PATH_MAX) return -EINVAL;
	char exe[PATH_MAX];
	memcpy(exe, pkt + off, plen); exe[plen] = '\0'; off += plen;

	uint32_t argc = 0;
	memcpy(&argc, pkt + off, 4); off += 4;
	if (argc > 1024) return -EINVAL;
	char **argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
	if (!argv) return -ENOMEM;
	for (uint32_t i = 0; i < argc; i++) {
		if (off + 4 > len) { free_strv(argv); return -EINVAL; }
		uint32_t l = 0;
		memcpy(&l, pkt + off, 4); off += 4;
		if (off + l > len) { free_strv(argv); return -EINVAL; }
		argv[i] = (char *)malloc(l + 1);
		memcpy(argv[i], pkt + off, l); argv[i][l] = '\0'; off += l;
	}
	if (off + 4 > len) { free_strv(argv); return -EINVAL; }
	uint32_t envc = 0;
	memcpy(&envc, pkt + off, 4); off += 4;
	if (envc > 2048) { free_strv(argv); return -EINVAL; }
	char **envp = (char **)calloc((size_t)envc + 1, sizeof(char *));
	if (!envp) { free_strv(argv); return -ENOMEM; }
	for (uint32_t i = 0; i < envc; i++) {
		if (off + 4 > len) { free_strv(argv); free_strv(envp); return -EINVAL; }
		uint32_t l = 0;
		memcpy(&l, pkt + off, 4); off += 4;
		if (off + l > len) { free_strv(argv); free_strv(envp); return -EINVAL; }
		envp[i] = (char *)malloc(l + 1);
		memcpy(envp[i], pkt + off, l); envp[i][l] = '\0'; off += l;
	}

	int32_t smode[3] = { -1, -1, -1 }; /* inherit current thread's 0, 1, 2 */
	int pipes[3][2] = { { -1, -1 }, { -1, -1 }, { -1, -1 } };
	char cwd[PATH_MAX] = { 0 };
	int devnull = -1;
	if ((fl & 2U) && off + 16 <= len) {
		memcpy(smode, pkt + off, 12); off += 12;
		uint32_t cwd_len = 0;
		memcpy(&cwd_len, pkt + off, 4); off += 4;
		if (cwd_len > 0 && cwd_len < PATH_MAX && off + cwd_len <= len) {
			memcpy(cwd, pkt + off, cwd_len);
			cwd[cwd_len] = '\0';
			off += cwd_len;
		}
		if (smode[0] == -3 || smode[1] == -3 || smode[2] == -3) {
			devnull = open("/dev/null", O_RDWR);
		}
	}
	if (!cwd[0]) (void)getcwd(cwd, sizeof(cwd));
	pid_t pid = -1;
	int err = rk_browser_spawn(fl, smode, pipes, devnull, exe, cwd, argv, envp, &pid);
	if (devnull >= 0) close(devnull);
	free_strv(argv);
	free_strv(envp);
	return err ? -err : (long)pid;
}

pid_t rk_browser_waitpid(pid_t pid, int *status, int options) {
	pthread_mutex_lock(&proc_mu);
	for (;;) {
		int found_any = 0;
		for (int i = 0; i < MAX_PROCS; i++) {
			if (!proc_tab[i].used) continue;
			if (pid > 0 && proc_tab[i].pid != pid) continue;
			found_any = 1;
			if (proc_tab[i].exited) {
				pid_t got = proc_tab[i].pid;
				if (status) *status = proc_tab[i].status;
				proc_tab[i].used = 0;
				pthread_mutex_unlock(&proc_mu);
				return got;
			}
		}
		if (!found_any) {
			pthread_mutex_unlock(&proc_mu);
			errno = ECHILD;
			return -1;
		}
		if (options & WNOHANG) {
			pthread_mutex_unlock(&proc_mu);
			return 0;
		}
		pthread_cond_wait(&proc_cv, &proc_mu);
	}
}

int rk_browser_kill(pid_t pid, int sig) {
	pthread_mutex_lock(&proc_mu);
	int idx = -1;
	for (int i = 0; i < MAX_PROCS; i++) {
		if (proc_tab[i].used && proc_tab[i].pid == pid) { idx = i; break; }
	}
	if (idx < 0) {
		pthread_mutex_unlock(&proc_mu);
		errno = ESRCH;
		return -1;
	}
	int vfd = __atomic_load_n(&proc_tab[idx].vfd, __ATOMIC_ACQUIRE);
	pthread_mutex_unlock(&proc_mu);
	if (sig != 0 && vfd >= 0) {
		shutdown(vfd, SHUT_RDWR);
	}
	return 0;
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

/* Minimal kwtty (AF_VSOCK port 1022) server for browser vm.fetch/vm.connect + vm.exec */
#define KWTTY_PORT    1022
#define KWTTY_T_OPEN  1
#define KWTTY_T_OPENED 1
#define KWTTY_T_DATA  2
#define KWTTY_T_EXIT  4
#define KWTTY_T_ERROR 5
#define KWTTY_T_EOF   7
#define KWTTY_T_STDERR 8
#define KWTTY_FEAT    0x03u /* PIPES | CONNECT */

static int rw_all(int fd, void *buf, size_t n, int is_write) {
	uint8_t *p = (uint8_t *)buf;
	while (n > 0) {
		ssize_t r = is_write ? send(fd, p, n, MSG_NOSIGNAL) : recv(fd, p, n, 0);
		if (r < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (r == 0) return -1;
		p += r;
		n -= (size_t)r;
	}
	return 0;
}

static void kwtty_send_frame(int s, uint8_t type, const void *payload, uint16_t len) {
	uint8_t h[4] = { type, 0, (uint8_t)(len & 0xff), (uint8_t)(len >> 8) };
	if (rw_all(s, h, 4, 1) == 0 && len > 0) {
		(void)rw_all(s, (void *)payload, len, 1);
	}
}

static void kwtty_send_error(int s, int err, const char *msg) {
	(void)err;
	size_t ml = strlen(msg);
	if (ml > 250) ml = 250;
	kwtty_send_frame(s, KWTTY_T_ERROR, msg, (uint16_t)ml);
}

static void kwtty_send_opened(int s, uint32_t pid) {
	uint8_t b[14];
	b[0] = 1; b[1] = 0; /* version 1 */
	b[2] = KWTTY_FEAT & 0xff; b[3] = 0; b[4] = 0; b[5] = 0;
	b[6] = (uint8_t)(pid & 0xff); b[7] = (uint8_t)((pid >> 8) & 0xff);
	b[8] = (uint8_t)((pid >> 16) & 0xff); b[9] = (uint8_t)((pid >> 24) & 0xff);
	b[10] = 0xff; b[11] = 0xff; b[12] = 0xff; b[13] = 0xff; /* NO_PTS */
	kwtty_send_frame(s, KWTTY_T_OPENED, b, 14);
}

static void kwtty_relay_raw(int s, int t) {
	uint8_t buf[16384];
	int s_eof = 0, t_eof = 0;
	while (!s_eof || !t_eof) {
		struct pollfd p[2] = {
			{ .fd = s_eof ? -1 : s, .events = POLLIN },
			{ .fd = t_eof ? -1 : t, .events = POLLIN },
		};
		int r = poll(p, 2, 1000);
		if (r < 0) { if (errno == EINTR) continue; break; }
		if (r == 0) continue;
		if (!s_eof && (p[0].revents & (POLLIN | POLLHUP | POLLERR))) {
			ssize_t n = recv(s, buf, sizeof(buf), 0);
			if (n <= 0) { s_eof = 1; shutdown(t, SHUT_WR); }
			else if (rw_all(t, buf, (size_t)n, 1) < 0) break;
		}
		if (!t_eof && (p[1].revents & (POLLIN | POLLHUP | POLLERR))) {
			ssize_t n = recv(t, buf, sizeof(buf), 0);
			if (n <= 0) { t_eof = 1; shutdown(s, SHUT_WR); }
			else if (rw_all(s, buf, (size_t)n, 1) < 0) break;
		}
	}
}

static void *kwtty_client_thread(void *arg) {
	int s = (int)(intptr_t)arg;
	uint8_t h[4];
	if (rw_all(s, h, 4, 0) < 0 || h[0] != KWTTY_T_OPEN) { close(s); return NULL; }
	uint16_t plen = (uint16_t)(h[2] | ((uint16_t)h[3] << 8));
	if (plen < 10) { close(s); return NULL; }
	uint8_t *pay = (uint8_t *)malloc(plen);
	if (!pay || rw_all(s, pay, plen, 0) < 0) { free(pay); close(s); return NULL; }

	int is_connect = 0, is_pipes = 0;
	uint16_t tcp_port = 0;
	char cwd[PATH_MAX] = { 0 };
	char *argv[128];
	int argc = 0;

	size_t off = 10;
	while (off + 3 <= plen) {
		uint8_t tag = pay[off] & 0x7f;
		uint16_t vlen = (uint16_t)(pay[off + 1] | ((uint16_t)pay[off + 2] << 8));
		off += 3;
		if (off + vlen > plen) break;
		const uint8_t *v = pay + off;
		off += vlen;
		if (tag == 6 && vlen == 2) {
			is_connect = 1;
			tcp_port = (uint16_t)(v[0] | ((uint16_t)v[1] << 8));
		} else if (tag == 5) {
			is_pipes = 1;
		} else if (tag == 3 && argc < 127) {
			argv[argc] = (char *)malloc(vlen + 1);
			if (argv[argc]) { memcpy(argv[argc], v, vlen); argv[argc][vlen] = '\0'; argc++; }
		} else if (tag == 4 && vlen < sizeof(cwd)) {
			memcpy(cwd, v, vlen); cwd[vlen] = '\0';
		}
	}
	argv[argc] = NULL;
	free(pay);

	if (is_connect) {
		int t = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in sa;
		memset(&sa, 0, sizeof(sa));
		sa.sin_family = AF_INET;
		sa.sin_port = htons(tcp_port);
		inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
		if (t < 0 || connect(t, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
			int err = errno ? errno : ECONNREFUSED;
			if (t >= 0) close(t);
			kwtty_send_error(s, err, strerror(err));
		} else {
			kwtty_send_opened(s, 0);
			kwtty_relay_raw(s, t);
			close(t);
		}
	} else if (is_pipes && argc > 0) {
		int pipes[3][2] = { { -1, -1 }, { -1, -1 }, { -1, -1 } };
		int32_t smode[3] = { -2, -2, -2 };
		if (pipe(pipes[0]) != 0 || pipe(pipes[1]) != 0 || pipe(pipes[2]) != 0) {
			kwtty_send_error(s, errno, "pipe failed");
		} else {
			pid_t pid = -1;
			int err = rk_browser_spawn(1, smode, pipes, -1, argv[0], cwd[0] ? cwd : "/data/workspace",
			                           argv, environ, &pid);
			close(pipes[0][0]); close(pipes[1][1]); close(pipes[2][1]);
			if (err != 0) {
				close(pipes[0][1]); close(pipes[1][0]); close(pipes[2][0]);
				kwtty_send_error(s, err, strerror(err));
			} else {
				kwtty_send_opened(s, (uint32_t)pid);
				int out_open = 1, err_open = 1, in_open = 1;
				uint8_t rbuf[16384];
				while (out_open || err_open) {
					struct pollfd pf[3] = {
						{ .fd = out_open ? pipes[1][0] : -1, .events = POLLIN },
						{ .fd = err_open ? pipes[2][0] : -1, .events = POLLIN },
						{ .fd = in_open ? s : -1, .events = POLLIN },
					};
					int r = poll(pf, 3, 200);
					if (r < 0) { if (errno == EINTR) continue; break; }
					if (out_open && (pf[0].revents & (POLLIN | POLLHUP | POLLERR))) {
						ssize_t n = read(pipes[1][0], rbuf, sizeof(rbuf));
						if (n <= 0) { out_open = 0; close(pipes[1][0]); }
						else kwtty_send_frame(s, KWTTY_T_DATA, rbuf, (uint16_t)n);
					}
					if (err_open && (pf[1].revents & (POLLIN | POLLHUP | POLLERR))) {
						ssize_t n = read(pipes[2][0], rbuf, sizeof(rbuf));
						if (n <= 0) { err_open = 0; close(pipes[2][0]); }
						else kwtty_send_frame(s, KWTTY_T_STDERR, rbuf, (uint16_t)n);
					}
					if (in_open && (pf[2].revents & (POLLIN | POLLHUP | POLLERR))) {
						uint8_t fh[4];
						if (rw_all(s, fh, 4, 0) < 0) { in_open = 0; close(pipes[0][1]); }
						else {
							uint16_t fl = (uint16_t)(fh[2] | ((uint16_t)fh[3] << 8));
							uint8_t *fp = fl ? (uint8_t *)malloc(fl) : NULL;
							if (fl && (!fp || rw_all(s, fp, fl, 0) < 0)) { free(fp); in_open = 0; close(pipes[0][1]); }
							else {
								if (fh[0] == KWTTY_T_DATA && fl > 0) (void)write(pipes[0][1], fp, fl);
								else if (fh[0] == KWTTY_T_EOF) { in_open = 0; close(pipes[0][1]); }
								free(fp);
							}
						}
					}
				}
				if (in_open) close(pipes[0][1]);
				int st = 0;
				rk_browser_waitpid(pid, &st, 0);
				uint8_t ex[4] = { 0, 0, (uint8_t)((st >> 8) & 0xff), 0 };
				kwtty_send_frame(s, KWTTY_T_EXIT, ex, 4);
			}
		}
	} else {
		kwtty_send_error(s, ENOSYS, "unsupported kwtty mode");
	}

	for (int i = 0; i < argc; i++) free(argv[i]);
	close(s);
	return NULL;
}

static void *kwtty_server_thread(void *arg) {
	(void)arg;
	int srv = socket(AF_VSOCK, SOCK_STREAM, 0);
	if (srv < 0) return NULL;
	struct sockaddr_vm sa;
	memset(&sa, 0, sizeof(sa));
	sa.svm_family = AF_VSOCK;
	sa.svm_cid = VMADDR_CID_ANY;
	sa.svm_port = KWTTY_PORT;
	if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(srv, 64) < 0) {
		close(srv);
		return NULL;
	}
	for (;;) {
		int c = accept(srv, NULL, NULL);
		if (c < 0) {
			if (errno == EINTR) continue;
			break;
		}
		pthread_t th;
		pthread_attr_t attr;
		pthread_attr_init(&attr);
		pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
		if (pthread_create(&th, &attr, kwtty_client_thread, (void *)(intptr_t)c) != 0) close(c);
		pthread_attr_destroy(&attr);
	}
	close(srv);
	return NULL;
}

static void link_busybox_applets(const char *bb) {
	static const char *const applets[] = {
		"sh", "ash", "bash", "hush", "ls", "cat", "echo", "mkdir", "rmdir", "rm",
		"cp", "mv", "ln", "chmod", "chown", "touch", "stat", "pwd", "dirname",
		"basename", "readlink", "realpath", "mktemp", "head", "tail", "wc", "cut",
		"tr", "sort", "uniq", "grep", "egrep", "fgrep", "sed", "awk", "find",
		"xargs", "diff", "cmp", "tar", "gzip", "gunzip", "zcat", "dd", "od",
		"hexdump", "strings", "env", "printenv", "id", "whoami", "uname", "date",
		"sleep", "true", "false", "test", "[", "expr", "seq", "tee", "yes",
		"clear", "reset", "stty", "tty", "which", "ps", "kill", "timeout",
		"nohup", "du", "sha256sum", "sync", "unlink", "printf", "vi", "mount", "umount", NULL
	};
	for (int i = 0; applets[i]; i++) {
		char dst[128];
		snprintf(dst, sizeof(dst), "/bin/%s", applets[i]);
		(void)unlink(dst);
		(void)symlink(bb, dst);
		snprintf(dst, sizeof(dst), "/usr/bin/%s", applets[i]);
		(void)unlink(dst);
		(void)symlink(bb, dst);
	}
}

int main(int argc, char **argv) {
	(void)argc; (void)argv;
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

	(void)mount("devpts", "/dev/pts", "devpts", 0, "mode=0620,ptmxmode=0666");
	if (access("/dev/ptmx", F_OK) != 0) (void)symlink("/dev/pts/ptmx", "/dev/ptmx");
	setup_net();

	{
		pthread_t kwtty_th;
		pthread_attr_t kwtty_attr;
		pthread_attr_init(&kwtty_attr);
		pthread_attr_setdetachstate(&kwtty_attr, PTHREAD_CREATE_DETACHED);
		(void)pthread_create(&kwtty_th, &kwtty_attr, kwtty_server_thread, NULL);
		pthread_attr_destroy(&kwtty_attr);
	}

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
			"# Browser Workspace (Pure-Wasm64 GNU/Linux 7.3 + OPFS)\n\n"
			"Running 100% pure-wasm64 Linux 7.3 (zero ARM emulator) with:\n"
			"- Host-JS Node 22+ (kwjs) running T3 Code server & OpenCode\n"
			"- Pure-wasm64 GNU userland (coreutils 9.5, grep, sed, gawk, diffutils, patch, tar, gzip, findutils, make, jq, curl)\n"
			"- Pure-wasm64 Bash 5.2-compatible shell (brush), Python 3.14, Git 2.49, Codex CLI\n");
	}

	/* Wire BusyBox fallback applets first, then let every real pure-wasm64 distro binary
	 * in /opt/w64/bin/ (GNU coreutils, grep, sed, gawk, diffutils, patch, tar, gzip,
	 * findutils, make, jq, curl, bash/brush, git, python3, codex, opencode, node, etc.)
	 * override them in both /usr/bin and /bin! */
	if (access("/opt/w64/bin/busybox", F_OK) == 0) {
		link_busybox_applets("/opt/w64/bin/busybox");
	}
	{
		DIR *d = opendir("/opt/w64/bin");
		if (d) {
			struct dirent *de;
			while ((de = readdir(d)) != NULL) {
				if (de->d_name[0] == '.' &&
				    (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
					continue;
				}
				char src[PATH_MAX], dst[PATH_MAX];
				snprintf(src, sizeof(src), "/opt/w64/bin/%s", de->d_name);
				snprintf(dst, sizeof(dst), "/usr/bin/%s", de->d_name);
				(void)unlink(dst);
				(void)symlink(src, dst);
				snprintf(dst, sizeof(dst), "/bin/%s", de->d_name);
				(void)unlink(dst);
				(void)symlink(src, dst);
			}
			closedir(d);
		}
	}
	if (access("/opt/w64/bin/codex", F_OK) == 0) {
		(void)unlink("/usr/local/bin/codex");
		(void)symlink("/opt/w64/bin/codex", "/usr/local/bin/codex");
	}
	if (access("/opt/w64/bin/python3", F_OK) == 0) {
		(void)unlink("/usr/bin/python");
		(void)symlink("/opt/w64/bin/python3", "/usr/bin/python");
	}
	if (access("/opt/w64/lib/python3.14", F_OK) == 0) {
		(void)symlink("/opt/w64/lib/python3.14", "/usr/lib/python3.14");
	}
	if (access("/opt/w64/bin/kwjs", F_OK) == 0) {
		(void)unlink("/usr/bin/node");
		(void)symlink("/opt/w64/bin/kwjs", "/usr/bin/node");
		(void)unlink("/bin/node");
		(void)symlink("/opt/w64/bin/kwjs", "/bin/node");
	}
	if (access("/opt/w64/bin/opencode", F_OK) == 0) {
		(void)unlink("/usr/bin/opencode2");
		(void)symlink("/opt/w64/bin/opencode", "/usr/bin/opencode2");
	}
	if (access("/opt/w64/etc/ssl/certs/ca-certificates.crt", F_OK) == 0) {
		mkdir("/etc/ssl", 0755);
		mkdir("/etc/ssl/certs", 0755);
		(void)symlink("/opt/w64/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-certificates.crt");
	}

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

	fprintf(stderr, "[init] pure-wasm64 Linux 7.3 ready (ZERO kwemu) — starting T3 Code on host-JS V8...\n");
	fflush(stderr);

	char *t3_argv[] = {
		(char *)"/usr/bin/node",
		(char *)"/t3/dist/bin.mjs",
		(char *)"--port", (char *)"3773",
		(char *)"--host", (char *)"0.0.0.0",
		(char *)"--base-dir", (char *)"/data/t3-home",
		(char *)"--auto-bootstrap-project-from-cwd",
		(char *)"--no-browser",
		(char *)"/data/workspace",
		NULL
	};
	for (;;) {
		int rc = kwjs_main(11, t3_argv);
		fprintf(stderr, "[init] T3 Code server exited (rc=%d), restarting...\n", rc);
		fflush(stderr);
		sleep(1);
	}
}
