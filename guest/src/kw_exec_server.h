/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 rekernel contributors */
/*
 * Runs programs for the host (vm.exec(), `rekernel exec`; AF_VSOCK port 1022)
 * and connects it to TCP ports of the guest (vm.fetch(), vm.connect()): the
 * part of kwtty's protocol (kwtty.c) that needs neither a terminal nor
 * accounts, for a guest of wasm64 programs. One thread per connection, and no
 * fork(). A program runs in a session of its own, with the environment and the
 * directory of who serves, unless OPEN has others.
 *
 * kwexecd does nothing else. A PID 1 that serves (rekernel's guest/init.c) has
 * a thread for it, and reaps the children of its own threads only.
 */
#ifndef KW_EXEC_SERVER_H
#define KW_EXEC_SERVER_H

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define KWTTY_PORT 1022
#define KWTTY_VERSION 1
#define FEATURES 3u	/* PIPES and CONNECT */
#define NO_PTS 0xffffffffu
#define VSOCK_ANY 0xffffffffu
#define VSOCK_HOST 2u

enum { T_OPEN = 1, T_DATA = 2, T_SIGNAL = 6, T_EOF = 7 };			/* host -> guest */
enum { T_OPENED = 1, T_EXIT = 4, T_ERROR = 5, T_STDERR = 8 };		/* guest -> host */
enum { OPT_ENV = 2, OPT_ARG = 3, OPT_CWD = 4, OPT_PIPES = 5, OPT_CONNECT = 6 };

extern char **environ;

/* struct sockaddr_vm, which is in no header of a C library. */
struct vsock_address {
	sa_family_t family;
	uint16_t reserved;
	uint32_t port, cid, zero;
};

struct frame {
	uint8_t type;
	uint16_t len;
	uint8_t data[65536];	/* and a NUL */
};

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)(p[0] | p[1] << 8);
}

static void put32(uint8_t *p, uint32_t v)
{
	for (int i = 0; i < 4; i++)
		p[i] = (uint8_t)(v >> 8 * i);
}

static int send_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = buf;

	while (len) {
		ssize_t n = send(fd, p, len, 0);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int recv_all(int fd, void *buf, size_t len)
{
	uint8_t *p = buf;

	while (len) {
		ssize_t n = recv(fd, p, len, 0);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int send_frame(int s, uint8_t type, const void *data, uint16_t len)
{
	const uint8_t head[4] = { type, 0, (uint8_t)len, (uint8_t)(len >> 8) };

	return send_all(s, head, sizeof(head)) || send_all(s, data, len) ? -1 : 0;
}

static int recv_frame(int s, struct frame *f)
{
	uint8_t head[4];

	if (recv_all(s, head, sizeof(head)))
		return -1;
	f->type = head[0];
	f->len = get16(head + 2);
	if (recv_all(s, f->data, f->len))
		return -1;
	f->data[f->len] = 0;
	return 0;
}

__attribute__((format(printf, 2, 3))) static void refuse(int s, const char *format, ...)
{
	char msg[512];
	va_list ap;
	int n;

	va_start(ap, format);
	n = vsnprintf(msg, sizeof(msg), format, ap);
	va_end(ap);
	send_frame(s, T_ERROR, msg, (uint16_t)(n < (int)sizeof(msg) ? n : (int)sizeof(msg) - 1));
}

static int send_opened(int s, uint32_t pid)
{
	uint8_t b[14] = { KWTTY_VERSION, 0 };

	put32(b + 2, FEATURES);
	put32(b + 6, pid);
	put32(b + 10, NO_PTS);
	return send_frame(s, T_OPENED, b, sizeof(b));
}

/* Both ways until both have ended, or one failed. */
static void relay(int a, int b)
{
	struct pollfd p[2] = { { .fd = a, .events = POLLIN }, { .fd = b, .events = POLLIN } };
	uint8_t buf[16384];

	while (p[0].fd >= 0 || p[1].fd >= 0) {
		if (poll(p, 2, -1) < 0 && errno != EINTR)
			return;
		for (int i = 0; i < 2; i++) {
			int to = i ? a : b;
			ssize_t n;

			if (p[i].fd < 0 || !p[i].revents)
				continue;
			n = recv(p[i].fd, buf, sizeof(buf), 0);
			if (n < 0 || (n && send_all(to, buf, (size_t)n)))
				return;
			if (!n) {
				shutdown(to, SHUT_WR);
				p[i].fd = -1;
			}
		}
	}
}

static void connect_port(int s, uint16_t port)
{
	struct sockaddr_in to = {
		.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	int t = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (t < 0 || connect(t, (struct sockaddr *)&to, sizeof(to)))
		refuse(s, "%s: connect to 127.0.0.1:%u: %s", errno == ECONNREFUSED ? "ECONNREFUSED" : "EOTHER",
		       port, strerror(errno));
	else if (!send_opened(s, 0))
		relay(s, t);
	if (t >= 0)
		close(t);
}

static int signal_number(const char *name)
{
	static const struct { const char *name; int number; } signals[] = {
		{ "HUP", SIGHUP }, { "INT", SIGINT }, { "QUIT", SIGQUIT }, { "KILL", SIGKILL },
		{ "TERM", SIGTERM }, { "USR1", SIGUSR1 }, { "USR2", SIGUSR2 }, { "STOP", SIGSTOP },
		{ "CONT", SIGCONT }, { "ALRM", SIGALRM }, { "WINCH", SIGWINCH },
	};

	for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); i++)
		if (!strcmp(signals[i].name, name))
			return signals[i].number;
	return 0;
}

static int start_program(pid_t *pid, char **argv, char **envp, const char *cwd, const int child[3])
{
	posix_spawn_file_actions_t fa;
	posix_spawnattr_t attr;
	sigset_t all, none;
	int e = 0;

	posix_spawnattr_init(&attr);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
	sigfillset(&all);
	posix_spawnattr_setsigdefault(&attr, &all);
	sigemptyset(&none);
	posix_spawnattr_setsigmask(&attr, &none);
	posix_spawn_file_actions_init(&fa);
	for (int i = 0; i < 3 && !e; i++)
		e = posix_spawn_file_actions_adddup2(&fa, child[i], i);
	if (cwd && !e)
		e = posix_spawn_file_actions_addchdir_np(&fa, cwd);
	if (!e)
		e = posix_spawnp(pid, argv[0], &fa, &attr, argv, envp);
	posix_spawn_file_actions_destroy(&fa);
	posix_spawnattr_destroy(&attr);
	return e;
}

/*
 * Between the host and the program's pipes, until the program has ended and
 * closed its output. It takes output while input is full: a program may read no
 * more until someone has read what it wrote.
 */
static void serve_program(int s, pid_t pid, int in, const int out[2], struct frame *f)
{
	enum { OUT, ERR, HOST, IN, CHILD };
	int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
	struct pollfd p[] = {
		[OUT] = { .fd = out[0], .events = POLLIN },
		[ERR] = { .fd = out[1], .events = POLLIN },
		[HOST] = { .fd = s, .events = POLLIN },
		[IN] = { .fd = -1, .events = POLLOUT },	/* while @f has input for it, from @done */
		[CHILD] = { .fd = pidfd, .events = POLLIN },
	};
	static const uint8_t types[] = { [OUT] = T_DATA, [ERR] = T_STDERR };
	uint8_t buf[16384];
	size_t done = 0;
	int hung_up = 0;
	int child_alive = 1;

	(void)fcntl(in, F_SETFL, O_NONBLOCK);
	while (p[OUT].fd >= 0 || p[ERR].fd >= 0 || child_alive) {
		int timeout = (child_alive && p[CHILD].fd < 0) ? 50 : -1;

		if (poll(p, sizeof(p) / sizeof(p[0]), timeout) < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		for (int i = OUT; i <= ERR; i++) {
			ssize_t n;

			if (p[i].fd < 0 || !p[i].revents)
				continue;
			n = read(p[i].fd, buf, sizeof(buf));
			if (n < 0 && errno == EINTR)
				continue;
			if (n <= 0)
				p[i].fd = -1;
			else if (!hung_up)
				hung_up = send_frame(s, types[i], buf, (uint16_t)n) < 0;
		}
		if (p[HOST].fd >= 0 && p[HOST].revents) {
			if (p[IN].fd >= 0 || recv_frame(s, f) < 0) {
				hung_up = 1;
			} else if (f->type == T_DATA && f->len && in >= 0) {
				done = 0;
				p[IN].fd = in;
				p[IN].revents = POLLOUT;
				p[HOST].events = POLLRDHUP;
			} else if (f->type == T_EOF && in >= 0) {
				close(in);
				in = -1;
			} else if (f->type == T_SIGNAL) {
				int sig = signal_number((char *)f->data);

				if (sig)
					kill(pid, sig);
			}
		}
		if (p[IN].fd >= 0 && p[IN].revents) {
			ssize_t n = write(in, f->data + done, f->len - done);

			if (n > 0)
				done += (size_t)n;
			/* That is all, or it does not read any more. */
			if (n < 0 && errno != EAGAIN && errno != EINTR) {
				close(in);
				in = -1;
				p[IN].fd = -1;
				p[HOST].events = POLLIN;
			} else if (done == f->len) {
				p[IN].fd = -1;
				p[HOST].events = POLLIN;
			}
		}
		if (p[CHILD].fd >= 0 && p[CHILD].revents) {
			close(p[CHILD].fd);
			p[CHILD].fd = -1;
			child_alive = 0;
		} else if (child_alive && p[CHILD].fd < 0) {
			siginfo_t info;

			memset(&info, 0, sizeof(info));
			int rc = waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT);

			if ((rc == 0 && info.si_pid == pid) || (rc < 0 && errno == ECHILD))
				child_alive = 0;
		}
		if (hung_up && p[HOST].fd >= 0) {
			p[HOST].fd = -1;
			kill(-pid, SIGHUP);
		}
		if (hung_up && p[IN].fd < 0 && in >= 0) {
			close(in);
			in = -1;
		}
	}
	if (p[CHILD].fd >= 0)
		close(p[CHILD].fd);
	if (in >= 0)
		close(in);
}

static void run_program(int s, char **argv, char **envp, const char *cwd, struct frame *f)
{
	int pipes[3][2] = { { -1, -1 }, { -1, -1 }, { -1, -1 } }, status = 0, e = 0;
	pid_t pid = -1;

	for (int i = 0; i < 3 && !e; i++)
		if (pipe2(pipes[i], O_CLOEXEC))
			e = errno;
	if (!e)
		e = start_program(&pid, argv, envp, cwd, (int[3]){ pipes[0][0], pipes[1][1], pipes[2][1] });
	for (int i = 0; i < 3; i++)
		if (pipes[i][0] >= 0)
			close(pipes[i][i ? 1 : 0]);
	if (e) {
		refuse(s, "exec %s: %s", argv[0], strerror(e));
		if (pipes[0][1] >= 0)
			close(pipes[0][1]);
	} else {
		send_opened(s, (uint32_t)pid);
		serve_program(s, pid, pipes[0][1], (int[2]){ pipes[1][0], pipes[2][0] }, f);
		while (waitpid(pid, &status, 0) < 0)
			if (errno != EINTR) {
				status = SIGKILL;	/* PID 1 ends, and has killed and reaped it */
				break;
			}
		send_frame(s, T_EXIT, (uint8_t[3]){
			(uint8_t)WIFSIGNALED(status),
			(uint8_t)(WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status)), 0 }, 3);
	}
	for (int i = 1; i < 3; i++)
		if (pipes[i][0] >= 0)
			close(pipes[i][0]);
}

/* @envp with KEY=VALUE @var, which it keeps, set in it. */
static void set_env(char **envp, char *var)
{
	size_t key = strcspn(var, "=") + 1;

	while (*envp && strncmp(*envp, var, key))
		envp++;
	*envp = var;
}

static void *serve_connection(void *arg)
{
	int s = (int)(intptr_t)arg, argc = 0, envc = 0, ntexts = 0, pipes = 0, port = -1;
	struct frame *f = malloc(sizeof(*f));
	char *cwd = NULL, **argv = NULL, **envp = NULL, **texts = NULL;

	if (!f || recv_frame(s, f) || f->type != T_OPEN || f->len < 10)
		goto out;
	while (environ[envc])
		envc++;
	/* No more of either than options fit in the frame. */
	argv = calloc(f->len / 3 + 1, sizeof(*argv));
	envp = calloc((size_t)envc + f->len / 3 + 1, sizeof(*envp));
	texts = calloc(f->len / 3 + 1, sizeof(*texts));
	if (!argv || !envp || !texts)
		goto out;
	memcpy(envp, environ, (size_t)envc * sizeof(*envp));
	for (size_t at = 10; at + 3 <= f->len;) {
		uint8_t tag = f->data[at] & 0x7f;
		uint16_t len = get16(f->data + at + 1);
		uint8_t *value = f->data + at + 3;
		char *text;

		at += 3u + len;
		if (at > f->len)
			break;
		if (tag == OPT_PIPES) {
			pipes = 1;
		} else if (tag == OPT_CONNECT && len == 2) {
			port = get16(value);
		} else if (tag == OPT_ARG || tag == OPT_ENV || tag == OPT_CWD) {
			text = texts[ntexts] = strndup((char *)value, len);
			if (!text)
				goto out;
			ntexts++;
			if (tag == OPT_ARG)
				argv[argc++] = text;
			else if (tag == OPT_ENV)
				set_env(envp, text);
			else
				cwd = text;
		}
	}
	if (port >= 0)
		connect_port(s, (uint16_t)port);
	else if (pipes && argc)
		run_program(s, argv, envp, cwd, f);
	else
		refuse(s, "ENOSYS: no terminals here, only programs on pipes");
out:
	close(s);
	while (ntexts)
		free(texts[--ntexts]);
	free(texts);
	free(argv);
	free(envp);
	free(f);
	return NULL;
}

/* A socket for kw_exec_serve(), or -1. */
static int kw_exec_listen(void)
{
	struct vsock_address addr = { .family = AF_VSOCK, .port = KWTTY_PORT, .cid = VSOCK_ANY };
	int l = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (l >= 0 && (bind(l, (struct sockaddr *)&addr, sizeof(addr)) || listen(l, 64))) {
		close(l);
		l = -1;
	}
	return l;
}

/* Does not return. The signals of the process are for its other threads: a write to who is gone just fails. */
static void kw_exec_serve(int l)
{
	pthread_attr_t detached;
	sigset_t all;

	sigfillset(&all);
	pthread_sigmask(SIG_BLOCK, &all, NULL);
	pthread_attr_init(&detached);
	pthread_attr_setdetachstate(&detached, PTHREAD_CREATE_DETACHED);
	for (;;) {
		struct vsock_address peer;
		socklen_t len = sizeof(peer);
		pthread_t t;
		int s = accept4(l, (struct sockaddr *)&peer, &len, SOCK_CLOEXEC);

		if (s < 0) {
			if (errno != EINTR && errno != ECONNABORTED)
				usleep(100000);	/* EMFILE, ENOMEM: do not spin */
			continue;
		}
		/* Only the host: there is no authentication. */
		if (peer.cid != VSOCK_HOST || pthread_create(&t, &detached, serve_connection, (void *)(intptr_t)s))
			close(s);
	}
}

#endif
