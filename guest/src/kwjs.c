// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 rekernel contributors
/*
 * kwjs: host-JS execution shadow process (static Linux musl, /usr/lib/kw/kwjs
 * or `kwbox js`). Keeps a real Linux process (PID, PPID, credentials, cwd,
 * inherited stdio/TTY, fd table, signals, exit status) while executing
 * JavaScript / Node.js on the host's JS engine over AF_VSOCK (CID 2, port
 * 1023).
 *
 * Dual-channel design:
 *   1. Primary vsock connection: sends OP_START, receives OP_READY (16-byte
 *      session token), then serves synchronous POSIX syscall requests (R_*)
 *      one at a time until OP_EXIT or connection close.
 *   2. On-demand event-watcher vsock connection (OP_EVENT_CONN + token):
 *      started lazily on first R_WATCH_CTL / R_SIG_SET / R_PROC_SPAWN.
 *      A lightweight pthread waits in epoll_wait() on watched non-blocking
 *      FDs (sockets, pipes, inotify, stdin) and a self-pipe fed by caught
 *      signal handlers (SIGCHLD, SIGINT, SIGTERM, SIGWINCH, ...), pushing
 *      OP_EVENTS frames asynchronously to wake the host JS Worker's native
 *      event loop without blocking synchronous syscalls or JS timers.
 *
 * Signals:
 *   - Uncaught fatal signals (SIGINT, SIGTERM, SIGKILL, ...) kill kwjs
 *     immediately; the kernel closes the vsock connections and the host
 *     terminates the JS Worker at once, even mid-infinite-loop.
 *   - Caught signals (registered via R_SIG_SET) install a self-pipe handler
 *     and deliver async (-sig, 0) events through OP_EVENTS.
 *   - SIGPIPE is ignored so socket/pipe writes return EPIPE to JS cleanly.
 *
 * Wire format: little-endian frames [u32 op][u32 len][payload...].
 * Strings are [u32 len][bytes] unless explicitly noted as "rest of payload".
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysinfo.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/inotify.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <linux/vm_sockets.h>

#define KWJS_PORT      1023
#define KWJS_VERSION   1
#define MAX_FRAME      (64u << 20)
#define HDR            8
#define TOKEN_BYTES    16
#define RX_MIN         (4u << 10)
#define KEEP_BUF       (4u << 20)
#define INTERNAL_FD_MIN 512

enum {
	OP_START      = 1,
	OP_REPLY      = 2,
	OP_EXIT       = 3,
	OP_READY      = 4,
	OP_EVENT_CONN = 7,
	OP_EVENTS     = 8,

	/* FD I/O */
	R_READ        = 16,
	R_PREAD       = 17,
	R_WRITE       = 18,
	R_PWRITE      = 19,
	R_LSEEK       = 20,
	R_CLOSE       = 21,
	R_FSTAT       = 22,
	R_FTRUNCATE   = 23,
	R_FSYNC       = 24,
	R_FCNTL       = 25,
	R_DUP2        = 26,
	R_PIPE2       = 27,
	R_POLL        = 28,

	/* Filesystem */
	R_OPENAT      = 32,
	R_STATAT      = 33,
	R_READFILE    = 34,
	R_WRITEFILE   = 35,
	R_READDIR     = 36,
	R_MKDIR       = 37,
	R_RM          = 38,
	R_RENAME      = 39,
	R_SYMLINK     = 40,
	R_LINK        = 41,
	R_READLINK    = 42,
	R_REALPATH    = 43,
	R_CHMOD       = 44,
	R_FCHMOD      = 45,
	R_CHOWN       = 46,
	R_UTIMENS     = 47,
	R_ACCESS      = 48,
	R_MKDTEMP     = 49,
	R_COPYFILE    = 50,
	R_TRUNCATE    = 51,
	R_STATFS      = 52,

	/* File watching (inotify) */
	R_INOTIFY_INIT = 56,
	R_INOTIFY_ADD  = 57,
	R_INOTIFY_RM   = 58,

	/* Networking */
	R_SOCK_OPEN     = 64,
	R_SOCK_BIND     = 65,
	R_SOCK_LISTEN   = 66,
	R_SOCK_ACCEPT   = 67,
	R_SOCK_CONNECT  = 68,
	R_SOCK_NAME     = 69,
	R_SOCK_SETOPT   = 70,
	R_SOCK_GETOPT   = 71,
	R_SOCK_SEND     = 72,
	R_SOCK_RECV     = 73,
	R_SOCK_SHUTDOWN = 74,
	R_DNS_LOOKUP    = 75,

	/* Subprocesses */
	R_PROC_SPAWN   = 80,
	R_PROC_WAITPID = 81,
	R_PROC_KILL    = 82,

	/* Process / OS / TTY / PTY */
	R_GETCWD      = 88,
	R_CHDIR       = 89,
	R_GETIDS      = 90,
	R_UMASK       = 91,
	R_TTY_WINSIZE = 92,
	R_TTY_RAW     = 93,
	R_ISATTY      = 94,
	R_OPENPTY     = 95,
	R_UNAME       = 96,
	R_SYSINFO     = 97,
	R_TTY_SETWINSZ = 98,

	/* Async epoll watcher + signal hooks */
	R_WATCH_CTL   = 104,
	R_SIG_SET     = 105,
};

/* Primary connection state */
static int sock = -1;
static uint8_t session_token[TOKEN_BYTES];
static int has_token = 0;

/* Async event watcher state */
static int epfd = -1;
static int sig_pipe[2] = { -1, -1 };
static int event_sock = -1;
static int watcher_started = 0;
static int sigchld_installed = 0;

/* Saved termios for raw-mode toggle on fd 0..2 */
static struct termios saved_termios[3];
static int has_saved_termios[3];

static _Noreturn void die(const char *what)
{
	fprintf(stderr, "kwjs: %s: %s\n", what, strerror(errno));
	exit(126);
}

/* ---- Growable buffer ---- */

struct buf {
	uint8_t *p;
	size_t len, cap;
};

static void breserve(struct buf *b, size_t size)
{
	if (size > b->cap) {
		size_t cap = b->cap ? b->cap : 256;

		while (cap < size)
			cap *= 2;
		b->p = realloc(b->p, cap);
		if (!b->p) {
			errno = ENOMEM;
			die("realloc");
		}
		b->cap = cap;
	}
}

static void *bspace(struct buf *b, size_t n)
{
	breserve(b, b->len + n);
	b->len += n;
	return b->p + b->len - n;
}

static void btrim(struct buf *b)
{
	if (b->cap > KEEP_BUF) {
		free(b->p);
		*b = (struct buf){ 0 };
	}
}

static void bput(struct buf *b, const void *p, size_t n)
{
	if (n)
		memcpy(bspace(b, n), p, n);
}

static void bu8(struct buf *b, uint8_t v)  { bput(b, &v, 1); }
static void bu16(struct buf *b, uint16_t v) { bput(b, &v, 2); }
static void bu32(struct buf *b, uint32_t v) { bput(b, &v, 4); }
static void bi32(struct buf *b, int32_t v)  { bput(b, &v, 4); }
static void bu64(struct buf *b, uint64_t v) { bput(b, &v, 8); }

static void bstr(struct buf *b, const char *s)
{
	size_t n = strlen(s);

	bu32(b, (uint32_t)n);
	bput(b, s, n);
}

static void bframe(struct buf *b)
{
	b->len = 0;
	bspace(b, HDR);
}

/* ---- Primary connection RX/TX ---- */

static struct buf rx;
static size_t rx_at;
static int host_spoke;

static _Noreturn void lost(int err)
{
	if (err)
		fprintf(stderr, "kwjs: lost connection to host (%s)\n", strerror(err));
	else
		fprintf(stderr, "kwjs: host closed connection\n");
	exit(126);
}

static _Noreturn void host_exit(const uint8_t *payload, uint32_t len)
{
	uint32_t code = 1;

	/* Restore any TTY left in raw mode */
	for (int i = 0; i < 3; i++) {
		if (has_saved_termios[i])
			tcsetattr(i, TCSANOW, &saved_termios[i]);
	}
	if (len >= 4)
		memcpy(&code, payload, 4);
	if (len > 4)
		fwrite(payload + 4, 1, len - 4, stderr);
	if (code & 0x100u) {
		int sig = (int)(code & 0xffu);

		signal(sig, SIG_DFL);
		raise(sig);
		_exit(128 + sig);
	}
	exit((int)(code & 0xffu));
}

static int rx_pending(void)
{
	return rx_at < rx.len;
}

static int rx_fill(size_t want)
{
	breserve(&rx, want > RX_MIN ? want : RX_MIN);
	while (rx.len < want) {
		ssize_t r = recv(sock, rx.p + rx.len, rx.cap - rx.len, 0);

		if (r < 0 && errno == EINTR)
			continue;
		if (r == 0)
			errno = 0;
		if (r <= 0)
			return -1;
		rx.len += (size_t)r;
	}
	return 0;
}

static uint8_t *recv_frame(uint32_t h[2])
{
	if (rx_at == rx.len) {
		btrim(&rx);
		rx.len = rx_at = 0;
	} else if (rx_at) {
		memmove(rx.p, rx.p + rx_at, rx.len - rx_at);
		rx.len -= rx_at;
		rx_at = 0;
	}
	if (rx_fill(HDR))
		lost(errno);
	memcpy(h, rx.p, HDR);
	if (h[1] > MAX_FRAME) {
		fprintf(stderr, "kwjs: oversized frame from host (%u)\n", h[1]);
		exit(126);
	}
	if (rx_fill(HDR + (size_t)h[1]))
		lost(errno);
	rx_at = HDR + (size_t)h[1];
	return rx.p + HDR;
}

static void send_failed(int err)
{
	for (;;) {
		ssize_t r;

		while (rx.len - rx_at >= HDR) {
			uint32_t h[2];

			memcpy(h, rx.p + rx_at, HDR);
			if (h[1] > MAX_FRAME)
				lost(err);
			if (h[1] > rx.len - rx_at - HDR)
				break;
			if (h[0] == OP_EXIT)
				host_exit(rx.p + rx_at + HDR, h[1]);
			rx_at += HDR + h[1];
		}
		breserve(&rx, rx.len + RX_MIN);
		r = recv(sock, rx.p + rx.len, rx.cap - rx.len, MSG_DONTWAIT);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			break;
		rx.len += (size_t)r;
	}
	lost(err);
}

static void send_all_fd(int fd, const void *p, size_t n, int is_primary)
{
	const uint8_t *c = p;

	while (n) {
		ssize_t w = send(fd, c, n, MSG_NOSIGNAL);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0) {
			if (is_primary)
				send_failed(w < 0 ? errno : 0);
			return;
		}
		c += w;
		n -= (size_t)w;
	}
}

static void send_frame(uint32_t op, struct buf *b)
{
	uint32_t h[2] = { op, (uint32_t)(b->len - HDR) };

	memcpy(b->p, h, HDR);
	send_all_fd(sock, b->p, b->len, 1);
}

/* ---- Request reader ---- */

struct req {
	const uint8_t *p, *end;
	int bad;
};

static uint16_t ru16(struct req *r)
{
	uint16_t v = 0;

	if (r->end - r->p < 2) { r->bad = 1; return 0; }
	memcpy(&v, r->p, 2);
	r->p += 2;
	return v;
}

static uint32_t ru32(struct req *r)
{
	uint32_t v = 0;

	if (r->end - r->p < 4) { r->bad = 1; return 0; }
	memcpy(&v, r->p, 4);
	r->p += 4;
	return v;
}

static uint64_t ru64(struct req *r)
{
	uint64_t v = 0;

	if (r->end - r->p < 8) { r->bad = 1; return 0; }
	memcpy(&v, r->p, 8);
	r->p += 8;
	return v;
}

static char *rstr_alloc(struct req *r)
{
	uint32_t n = ru32(r);
	char *s;

	if (r->bad || (size_t)(r->end - r->p) < n) {
		r->bad = 1;
		return NULL;
	}
	s = malloc((size_t)n + 1);
	if (!s) {
		r->bad = 1;
		return NULL;
	}
	if (n)
		memcpy(s, r->p, n);
	s[n] = 0;
	r->p += n;
	return s;
}

static char *rrest_alloc(struct req *r)
{
	size_t n = (size_t)(r->end - r->p);
	char *s = malloc(n + 1);

	if (!s) {
		r->bad = 1;
		return NULL;
	}
	if (n)
		memcpy(s, r->p, n);
	s[n] = 0;
	r->p = r->end;
	return s;
}

/* ---- FD helpers ---- */

static int high_fd(int fd, int at)
{
	int hi;

	if (fd < 0)
		return -1;
	hi = fcntl(fd, F_DUPFD_CLOEXEC, at);
	if (hi < 0) {
		int e = errno;

		close(fd);
		errno = e;
		return -1;
	}
	close(fd);
	return hi;
}

static int connect_host(int min_fd)
{
	struct sockaddr_vm addr = {
		.svm_family = AF_VSOCK,
		.svm_cid = VMADDR_CID_HOST,
		.svm_port = KWJS_PORT,
	};
#ifdef RK_BROWSER_WASM64
	for (int tries = 0; tries < 500; tries++) {
#endif
		int s = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);

		if (s < 0)
			return -1;
		if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0)
			return high_fd(s, min_fd);
		int e = errno;

		close(s);
#ifdef RK_BROWSER_WASM64
		if ((e == ECONNREFUSED || e == ECONNRESET || e == ETIMEDOUT || e == ENODEV) && tries + 1 < 500) {
			usleep(20000);
			continue;
		}
#endif
		errno = e;
		return -1;
#ifdef RK_BROWSER_WASM64
	}
	errno = ECONNREFUSED;
	return -1;
#endif
}

enum { KIND_UNKNOWN, KIND_NEVER, KIND_MAY, KIND_SOCK };
static uint8_t fd_kinds[INTERNAL_FD_MIN];

static void forget_kind(int fd)
{
	if (fd >= 0 && fd < INTERNAL_FD_MIN)
		fd_kinds[fd] = KIND_UNKNOWN;
}

static int get_fd_kind(int fd)
{
	struct stat st;
	struct statfs fs;
	int k = KIND_MAY;

	if (fd >= 0 && fd < INTERNAL_FD_MIN && fd_kinds[fd])
		return fd_kinds[fd];
	if (fstat(fd, &st) < 0)
		return KIND_MAY;
	if (S_ISSOCK(st.st_mode)) {
		k = KIND_SOCK;
	} else if (S_ISDIR(st.st_mode)) {
		k = KIND_NEVER;
	} else if (S_ISCHR(st.st_mode)) {
		unsigned int mi = minor(st.st_rdev);

		if (major(st.st_rdev) == 1 && (mi == 3 || mi == 5 || mi == 7 || mi == 9))
			k = KIND_NEVER;
	} else if (S_ISREG(st.st_mode) && fstatfs(fd, &fs) == 0) {
		switch ((unsigned long)fs.f_type) {
		case 0x01021994: /* tmpfs */
		case 0x858458f6: /* ramfs */
		case 0x0000ef53: /* ext2/3/4 */
		case 0x794c7630: /* overlayfs */
		case 0x01021997: /* 9p */
		case 0x73717368: /* squashfs */
		case 0xe0f5e1e2: /* erofs */
		case 0x00004d44: /* vfat */
		case 0x9123683e: /* btrfs */
		case 0x58465342: /* xfs */
			k = KIND_NEVER;
			break;
		}
	}
	if (fd >= 0 && fd < INTERNAL_FD_MIN)
		fd_kinds[fd] = (uint8_t)k;
	return k;
}

static int wait_ready(int fd, short events)
{
	struct pollfd p[2] = {
		{ .fd = fd, .events = events },
		{ .fd = sock, .events = POLLIN },
	};
	int fl = fcntl(fd, F_GETFL);

	if (fl < 0 || (fl & O_NONBLOCK))
		return 0;
	if (rx_pending()) {
		host_spoke = 1;
		return -1;
	}
	for (;;) {
		int n = poll(p, 2, -1);

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return 0;
		if (p[1].revents) {
			char c;
			ssize_t r = recv(sock, &c, 1, MSG_PEEK | MSG_DONTWAIT);

			if (r > 0) {
				host_spoke = 1;
				return -1;
			}
			if (r < 0 && (errno == EAGAIN || errno == EINTR))
				continue;
			lost(r < 0 ? errno : 0);
		}
		if (p[0].revents)
			return 0;
	}
}

/* ---- Signal self-pipe + epoll watcher thread ---- */

static void on_caught_signal(int sig)
{
	int saved = errno;
	uint8_t b = (uint8_t)(sig & 0xff);

	if (sig_pipe[1] >= 0) {
		ssize_t ignored = write(sig_pipe[1], &b, 1);
		(void)ignored;
	}
	errno = saved;
}

#ifdef RK_BROWSER_WASM64
void kwjs_notify_sigchld(void)
{
	on_caught_signal(SIGCHLD);
}
extern int rk_browser_spawn(uint32_t fl, const int32_t smode[3], int pipes[3][2], int devnull,
			    const char *exe, const char *cwd, char *const argv[], char *const envp[],
			    pid_t *pid_out);
extern pid_t rk_browser_waitpid(pid_t pid, int *status, int options);
extern int rk_browser_kill(pid_t pid, int sig);
#endif

static void install_signal_hook(int sig, int catch_it)
{
	if (sig <= 0 || sig >= 64 || sig == SIGKILL || sig == SIGSTOP)
		return;
	if (catch_it) {
		struct sigaction sa;

		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_caught_signal;
		sa.sa_flags = SA_RESTART | (sig == SIGCHLD ? SA_NOCLDSTOP : 0);
		sigemptyset(&sa.sa_mask);
		sigaction(sig, &sa, NULL);
	} else {
		signal(sig, SIG_DFL);
	}
}

struct watcher_init {
	int err;
	sem_t ready;
};

static void *watcher_main(void *arg)
{
	struct watcher_init *wi = arg;
	struct buf out = { 0 };
	struct epoll_event evs[64];
	int es = connect_host(540);

	if (es < 0) {
		wi->err = errno;
		sem_post(&wi->ready);
		return NULL;
	}
	event_sock = es;

	/* Send OP_EVENT_CONN [u32 version][16B token] */
	bframe(&out);
	bu32(&out, KWJS_VERSION);
	bput(&out, session_token, TOKEN_BYTES);
	{
		uint32_t h[2] = { OP_EVENT_CONN, (uint32_t)(out.len - HDR) };
		memcpy(out.p, h, HDR);
		for (size_t at = 0; at < out.len;) {
			ssize_t w = send(event_sock, out.p + at, out.len - at, MSG_NOSIGNAL);

			if (w < 0 && errno == EINTR)
				continue;
			if (w <= 0) {
				wi->err = w < 0 ? errno : EPIPE;
				close(event_sock);
				event_sock = -1;
				free(out.p);
				sem_post(&wi->ready);
				return NULL;
			}
			at += (size_t)w;
		}
	}

	/* Watch event_sock for remote close/reset so watcher exits cleanly */
	{
		struct epoll_event ev = { .events = EPOLLRDHUP | EPOLLHUP | EPOLLERR, .data.fd = event_sock };
		epoll_ctl(epfd, EPOLL_CTL_ADD, event_sock, &ev);
	}

	wi->err = 0;
	sem_post(&wi->ready);

	for (;;) {
		int n = epoll_wait(epfd, evs, 64, -1);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			continue;

		bframe(&out);
		size_t count_off = out.len;
		uint32_t count = 0;

		bu32(&out, 0);
		int stop = 0;

		for (int i = 0; i < n; i++) {
			int fd = evs[i].data.fd;
			uint32_t mask = evs[i].events;

			if (fd == event_sock) {
				stop = 1;
				continue;
			}
			if (fd == sig_pipe[0]) {
				uint8_t sbuf[64];
				ssize_t got;

				while ((got = read(sig_pipe[0], sbuf, sizeof(sbuf))) > 0) {
					for (ssize_t k = 0; k < got; k++) {
						bi32(&out, -(int32_t)sbuf[k]);
						bu32(&out, 0);
						count++;
					}
				}
				continue;
			}
			bi32(&out, (int32_t)fd);
			bu32(&out, mask);
			count++;
		}
		if (count > 0 && !stop) {
			uint32_t h[2] = { OP_EVENTS, (uint32_t)(out.len - HDR) };

			memcpy(out.p + count_off, &count, 4);
			memcpy(out.p, h, HDR);
			send_all_fd(event_sock, out.p, out.len, 0);
		}
		if (stop)
			break;
	}
	free(out.p);
	return NULL;
}

static int ensure_watcher(void)
{
	struct watcher_init wi = { 0 };
	pthread_attr_t a;
	pthread_t t;
	int e;

	if (watcher_started)
		return 0;
	if (!has_token)
		return EPROTO;

	epfd = high_fd(epoll_create1(EPOLL_CLOEXEC), 520);
	if (epfd < 0)
		return errno;
	if (pipe2(sig_pipe, O_NONBLOCK | O_CLOEXEC) < 0)
		return errno;
	sig_pipe[0] = high_fd(sig_pipe[0], 525);
	sig_pipe[1] = high_fd(sig_pipe[1], 526);
	if (sig_pipe[0] < 0 || sig_pipe[1] < 0)
		return errno;

	{
		struct epoll_event ev = { .events = EPOLLIN, .data.fd = sig_pipe[0] };
		if (epoll_ctl(epfd, EPOLL_CTL_ADD, sig_pipe[0], &ev) < 0)
			return errno;
	}

	if (sem_init(&wi.ready, 0, 0) < 0)
		return errno;
	pthread_attr_init(&a);
	pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
	pthread_attr_setstacksize(&a, 256 << 10);
	e = pthread_create(&t, &a, watcher_main, &wi);
	pthread_attr_destroy(&a);
	if (!e) {
		while (sem_wait(&wi.ready) && errno == EINTR)
			;
		e = wi.err;
	}
	sem_destroy(&wi.ready);
	if (!e)
		watcher_started = 1;
	return e;
}

/* ---- Flag / stat / sockaddr serialization helpers ---- */

static const struct { int wire, flag; } open_flags[] = {
	{ 0x40, O_CREAT },
	{ 0x80, O_EXCL },
	{ 0x200, O_TRUNC },
	{ 0x400, O_APPEND },
	{ 0x800, O_NONBLOCK },
	{ 0x1000, O_DSYNC },
	{ 0x10000, O_DIRECTORY },
	{ 0x20000, O_NOFOLLOW },
	{ 0x80000, O_CLOEXEC },
	{ 0x101000, O_SYNC },
};

static int flags_from_wire(int wire)
{
	int fl = wire & O_ACCMODE;

	for (size_t i = 0; i < sizeof(open_flags) / sizeof(*open_flags); i++)
		if ((wire & open_flags[i].wire) == open_flags[i].wire)
			fl |= open_flags[i].flag;
	return fl;
}

static int flags_to_wire(int fl)
{
	int wire = fl & O_ACCMODE;

	for (size_t i = 0; i < sizeof(open_flags) / sizeof(*open_flags); i++)
		if ((fl & open_flags[i].flag) == open_flags[i].flag)
			wire |= open_flags[i].wire;
	return wire;
}

static void put_stat_full(struct buf *b, const struct stat *st)
{
	bu64(b, (uint64_t)st->st_dev);
	bu64(b, (uint64_t)st->st_ino);
	bu64(b, (uint64_t)st->st_nlink);
	bu64(b, (uint64_t)st->st_size);
	bu64(b, (uint64_t)st->st_blksize);
	bu64(b, (uint64_t)st->st_blocks);
	bu64(b, (uint64_t)st->st_rdev);
	bu64(b, (uint64_t)st->st_atim.tv_sec * 1000000000ull + (uint64_t)st->st_atim.tv_nsec);
	bu64(b, (uint64_t)st->st_mtim.tv_sec * 1000000000ull + (uint64_t)st->st_mtim.tv_nsec);
	bu64(b, (uint64_t)st->st_ctim.tv_sec * 1000000000ull + (uint64_t)st->st_ctim.tv_nsec);
	bu32(b, (uint32_t)st->st_mode);
	bu32(b, (uint32_t)st->st_uid);
	bu32(b, (uint32_t)st->st_gid);
}

static int parse_sockaddr(uint16_t fam, uint16_t port, const char *addr, struct sockaddr_storage *ss, socklen_t *slen)
{
	memset(ss, 0, sizeof(*ss));
	if (fam == 1) { /* AF_UNIX */
		struct sockaddr_un *un = (struct sockaddr_un *)ss;
		size_t n = strlen(addr);

		if (n >= sizeof(un->sun_path))
			return ENAMETOOLONG;
		un->sun_family = AF_UNIX;
		memcpy(un->sun_path, addr, n + 1);
		*slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + 1);
		return 0;
	}
	if (fam == 10) { /* AF_INET6 */
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ss;

		in6->sin6_family = AF_INET6;
		in6->sin6_port = htons(port);
		if (!*addr || !strcmp(addr, "::"))
			in6->sin6_addr = in6addr_any;
		else if (inet_pton(AF_INET6, addr, &in6->sin6_addr) != 1)
			return EINVAL;
		*slen = sizeof(*in6);
		return 0;
	}
	{ /* AF_INET (2 or default) */
		struct sockaddr_in *in4 = (struct sockaddr_in *)ss;

		in4->sin_family = AF_INET;
		in4->sin_port = htons(port);
		if (!*addr || !strcmp(addr, "0.0.0.0"))
			in4->sin_addr.s_addr = htonl(INADDR_ANY);
		else if (inet_pton(AF_INET, addr, &in4->sin_addr) != 1)
			return EINVAL;
		*slen = sizeof(*in4);
		return 0;
	}
}

static void put_sockaddr(struct buf *b, const struct sockaddr_storage *ss)
{
	char ip[INET6_ADDRSTRLEN] = "";

	if (ss->ss_family == AF_INET) {
		const struct sockaddr_in *in4 = (const struct sockaddr_in *)ss;

		inet_ntop(AF_INET, &in4->sin_addr, ip, sizeof(ip));
		bu16(b, 2);
		bu16(b, ntohs(in4->sin_port));
		bstr(b, ip);
	} else if (ss->ss_family == AF_INET6) {
		const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)ss;

		inet_ntop(AF_INET6, &in6->sin6_addr, ip, sizeof(ip));
		bu16(b, 10);
		bu16(b, ntohs(in6->sin6_port));
		bstr(b, ip);
	} else if (ss->ss_family == AF_UNIX) {
		const struct sockaddr_un *un = (const struct sockaddr_un *)ss;

		bu16(b, 1);
		bu16(b, 0);
		bstr(b, un->sun_path);
	} else {
		bu16(b, 0);
		bu16(b, 0);
		bstr(b, "");
	}
}

static int mkdir_p(const char *path, mode_t mode)
{
	char *dup = strdup(path);
	int e = 0;

	if (!dup)
		return ENOMEM;
	for (char *p = dup + 1; *p; p++) {
		if (*p == '/') {
			*p = 0;
			if (mkdir(dup, mode) < 0 && errno != EEXIST) {
				e = errno;
				break;
			}
			*p = '/';
		}
	}
	if (!e && mkdir(dup, mode) < 0 && errno != EEXIST)
		e = errno;
	free(dup);
	return e;
}

static int rm_recursive(const char *path)
{
	struct stat st;

	if (lstat(path, &st) < 0)
		return errno;
	if (!S_ISDIR(st.st_mode))
		return unlink(path) < 0 ? errno : 0;

	DIR *d = opendir(path);
	if (!d)
		return errno;
	struct dirent *de;
	int e = 0;

	while ((de = readdir(d))) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		size_t plen = strlen(path), nlen = strlen(de->d_name);
		char *sub = malloc(plen + nlen + 2);

		if (!sub) { e = ENOMEM; break; }
		memcpy(sub, path, plen);
		sub[plen] = '/';
		memcpy(sub + plen + 1, de->d_name, nlen + 1);
		e = rm_recursive(sub);
		free(sub);
		if (e)
			break;
	}
	closedir(d);
	if (!e && rmdir(path) < 0)
		e = errno;
	return e;
}

static int map_sockopt(uint32_t wlevel, uint32_t wopt, int *level, int *opt)
{
	if (wlevel == 1) { /* SOL_SOCKET */
		*level = SOL_SOCKET;
		switch (wopt) {
		case 2:  *opt = SO_REUSEADDR; return 0;
		case 4:  *opt = SO_ERROR; return 0;
		case 7:  *opt = SO_SNDBUF; return 0;
		case 8:  *opt = SO_RCVBUF; return 0;
		case 9:  *opt = SO_KEEPALIVE; return 0;
		case 15: *opt = SO_REUSEPORT; return 0;
		default: return ENOPROTOOPT;
		}
	}
	if (wlevel == 6) { /* IPPROTO_TCP */
		*level = IPPROTO_TCP;
		switch (wopt) {
		case 1: *opt = TCP_NODELAY; return 0;
		case 4: *opt = TCP_KEEPIDLE; return 0;
		case 5: *opt = TCP_KEEPINTVL; return 0;
		case 6: *opt = TCP_KEEPCNT; return 0;
		default: return ENOPROTOOPT;
		}
	}
	if (wlevel == 41) { /* IPPROTO_IPV6 */
		*level = IPPROTO_IPV6;
		switch (wopt) {
		case 26: *opt = IPV6_V6ONLY; return 0;
		default: return ENOPROTOOPT;
		}
	}
	return ENOPROTOOPT;
}

/* ---- Syscall dispatcher ---- */

static int serve(uint32_t op, struct req *r, struct buf *out)
{
	int e = 0;

#define SYS(call) do { if ((call) < 0) e = errno; } while (0)

	switch (op) {
	/* ---- FD I/O ---- */
	case R_READ: {
		int fd = (int)ru32(r);
		uint32_t len = ru32(r);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		if (len > MAX_FRAME / 2) len = MAX_FRAME / 2;
		if (get_fd_kind(fd) != KIND_NEVER && wait_ready(fd, POLLIN))
			return 0;
		void *dst = bspace(out, len);
		ssize_t n;

		do
			n = read(fd, dst, len);
		while (n < 0 && errno == EINTR);
		if (n < 0) {
			out->len -= len;
			e = errno;
		} else {
			out->len -= len - (size_t)n;
		}
		break;
	}
	case R_PREAD: {
		int fd = (int)ru32(r);
		uint32_t len = ru32(r);
		int64_t off = (int64_t)ru64(r);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		if (len > MAX_FRAME / 2) len = MAX_FRAME / 2;
		void *dst = bspace(out, len);
		ssize_t n;

		do
			n = pread(fd, dst, len, (off_t)off);
		while (n < 0 && errno == EINTR);
		if (n < 0) {
			out->len -= len;
			e = errno;
		} else {
			out->len -= len - (size_t)n;
		}
		break;
	}
	case R_WRITE: {
		int fd = (int)ru32(r);
		size_t len = (size_t)(r->end - r->p);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		int k = get_fd_kind(fd);
		if (k != KIND_NEVER && wait_ready(fd, POLLOUT))
			return 0;
		ssize_t n;

		do
			n = (k == KIND_SOCK) ? send(fd, r->p, len, MSG_NOSIGNAL) : write(fd, r->p, len);
		while (n < 0 && errno == EINTR);
		if (n < 0)
			e = errno;
		else
			bu32(out, (uint32_t)n);
		break;
	}
	case R_PWRITE: {
		int fd = (int)ru32(r);
		int64_t off = (int64_t)ru64(r);
		size_t len = (size_t)(r->end - r->p);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		ssize_t n;

		do
			n = pwrite(fd, r->p, len, (off_t)off);
		while (n < 0 && errno == EINTR);
		if (n < 0)
			e = errno;
		else
			bu32(out, (uint32_t)n);
		break;
	}
	case R_LSEEK: {
		int fd = (int)ru32(r);
		int whence = (int)ru32(r);
		int64_t off = (int64_t)ru64(r);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		off_t pos = lseek(fd, (off_t)off, whence == 1 ? SEEK_CUR : whence == 2 ? SEEK_END : SEEK_SET);
		if (pos < 0)
			e = errno;
		else
			bu64(out, (uint64_t)pos);
		break;
	}
	case R_CLOSE: {
		int fd = (int)ru32(r);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		if (epfd >= 0)
			epoll_ctl(epfd, EPOLL_CTL_DEL, fd, NULL);
		forget_kind(fd);
		SYS(close(fd));
		break;
	}
	case R_FSTAT: {
		int fd = (int)ru32(r);
		struct stat st;

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		if (fstat(fd, &st) < 0)
			e = errno;
		else
			put_stat_full(out, &st);
		break;
	}
	case R_FTRUNCATE: {
		int fd = (int)ru32(r);
		uint64_t sz = ru64(r);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		SYS(ftruncate(fd, (off_t)sz));
		break;
	}
	case R_FSYNC: {
		int fd = (int)ru32(r);
		uint32_t ds = ru32(r);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		SYS(ds ? fdatasync(fd) : fsync(fd));
		break;
	}
	case R_FCNTL: {
		int fd = (int)ru32(r);
		uint32_t cmd = ru32(r);
		int32_t arg = (int32_t)ru32(r);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		int res = -1;
		if (cmd == 3) { /* F_GETFL */
			res = fcntl(fd, F_GETFL);
			if (res >= 0) res = flags_to_wire(res);
		} else if (cmd == 4) { /* F_SETFL */
			res = fcntl(fd, F_SETFL, flags_from_wire(arg));
		} else if (cmd == 1) { /* F_GETFD */
			res = fcntl(fd, F_GETFD);
		} else if (cmd == 2) { /* F_SETFD */
			res = fcntl(fd, F_SETFD, arg);
		} else if (cmd == 1030) { /* F_DUPFD_CLOEXEC */
			res = fcntl(fd, F_DUPFD_CLOEXEC, arg);
			if (res >= 0) forget_kind(res);
		} else {
			return ENOSYS;
		}
		if (res < 0) e = errno;
		else bi32(out, res);
		break;
	}
	case R_DUP2: {
		int a = (int)ru32(r), b = (int)ru32(r);

		if (r->bad) return EINVAL;
		if (a < 0 || a >= INTERNAL_FD_MIN || b < 0 || b >= INTERNAL_FD_MIN) return EBADF;
		int res = dup2(a, b);
		if (res < 0) e = errno;
		else { forget_kind(res); bu32(out, (uint32_t)res); }
		break;
	}
	case R_PIPE2: {
		int fl = flags_from_wire((int)ru32(r)) | O_CLOEXEC;
		int fds[2];

		if (pipe2(fds, fl & (O_NONBLOCK | O_CLOEXEC)) < 0) {
			e = errno;
		} else {
			forget_kind(fds[0]);
			forget_kind(fds[1]);
			bu32(out, (uint32_t)fds[0]);
			bu32(out, (uint32_t)fds[1]);
		}
		break;
	}
	case R_POLL: {
		int timeout = (int32_t)ru32(r);
		uint32_t nfds = ru32(r);

		if (r->bad || nfds > 1024) return EINVAL;
		struct pollfd *pf = calloc(nfds + 1, sizeof(*pf));
		if (!pf) return ENOMEM;
		for (uint32_t i = 0; i < nfds; i++) {
			pf[i].fd = (int32_t)ru32(r);
			pf[i].events = (short)ru32(r);
		}
		if (r->bad) { free(pf); return EINVAL; }
		pf[nfds].fd = sock;
		pf[nfds].events = POLLIN;
		int n;
		do
			n = poll(pf, nfds + 1, timeout);
		while (n < 0 && errno == EINTR);
		if (n < 0) {
			e = errno;
		} else if (pf[nfds].revents) {
			char c;
			ssize_t got = recv(sock, &c, 1, MSG_PEEK | MSG_DONTWAIT);
			if (got > 0) {
				host_spoke = 1;
				free(pf);
				return 0;
			}
			if (got == 0 || (got < 0 && errno != EAGAIN && errno != EINTR)) {
				free(pf);
				lost(got < 0 ? errno : 0);
			}
			for (uint32_t i = 0; i < nfds; i++)
				bu32(out, (uint32_t)(uint16_t)pf[i].revents);
		} else {
			for (uint32_t i = 0; i < nfds; i++)
				bu32(out, (uint32_t)(uint16_t)pf[i].revents);
		}
		free(pf);
		break;
	}

	/* ---- Filesystem ---- */
	case R_OPENAT: {
		int dirfd = (int32_t)ru32(r);
		int fl = flags_from_wire((int)ru32(r)) | O_CLOEXEC;
		mode_t mode = ru32(r);
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		if (dirfd == -100) dirfd = AT_FDCWD;
		int fd = openat(dirfd, path, fl, mode ? mode : 0666);
		free(path);
		if (fd < 0) e = errno;
		else { forget_kind(fd); bu32(out, (uint32_t)fd); }
		break;
	}
	case R_STATAT: {
		int dirfd = (int32_t)ru32(r);
		uint32_t wfl = ru32(r);
		char *path = rrest_alloc(r);
		struct stat st;

		if (r->bad || !path) { free(path); return EINVAL; }
		if (dirfd == -100) dirfd = AT_FDCWD;
		int fl = (wfl & 0x100) ? AT_SYMLINK_NOFOLLOW : 0;
		if (fstatat(dirfd, path, &st, fl) < 0) e = errno;
		else put_stat_full(out, &st);
		free(path);
		break;
	}
	case R_READFILE: {
		uint32_t max_len = ru32(r);
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		int fd = open(path, O_RDONLY | O_CLOEXEC);
		free(path);
		if (fd < 0) { e = errno; break; }
		struct stat st;
		size_t cap = max_len ? max_len : (MAX_FRAME / 2);
		if (cap > MAX_FRAME / 2) cap = MAX_FRAME / 2;
		size_t guess = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 && (uint64_t)st.st_size <= cap)
			? (size_t)st.st_size : 4096;
		if (guess == 0) guess = 4096;
		size_t start_len = out->len, got = 0;

		for (;;) {
			size_t chunk = guess > got ? guess - got : 4096;
			if (got + chunk > cap) chunk = cap - got;
			if (!chunk) break;
			void *dst = bspace(out, chunk);
			ssize_t n;
			do
				n = read(fd, dst, chunk);
			while (n < 0 && errno == EINTR);
			if (n < 0) {
				e = errno;
				out->len = start_len;
				break;
			}
			out->len -= chunk - (size_t)n;
			got += (size_t)n;
			if (n == 0) break;
		}
		close(fd);
		break;
	}
	case R_WRITEFILE: {
		int fl = flags_from_wire((int)ru32(r));
		mode_t mode = ru32(r);
		char *path = rstr_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC | fl, mode ? mode : 0666);
		free(path);
		if (fd < 0) { e = errno; break; }
		size_t total = (size_t)(r->end - r->p), sent = 0;
		while (sent < total) {
			ssize_t n = write(fd, r->p + sent, total - sent);
			if (n < 0 && errno == EINTR) continue;
			if (n < 0) { e = errno; break; }
			sent += (size_t)n;
		}
		close(fd);
		if (!e) bu32(out, (uint32_t)sent);
		break;
	}
	case R_READDIR: {
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		DIR *d = opendir(path);
		free(path);
		if (!d) { e = errno; break; }
		struct dirent *de;
		while ((de = readdir(d))) {
			if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
				continue;
			size_t nl = strlen(de->d_name);
			if (nl > 65535) nl = 65535;
			bu8(out, (uint8_t)de->d_type);
			bu16(out, (uint16_t)nl);
			bput(out, de->d_name, nl);
		}
		closedir(d);
		break;
	}
	case R_MKDIR: {
		mode_t mode = ru32(r);
		uint32_t rec = ru32(r);
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		if (rec) e = mkdir_p(path, mode ? mode : 0777);
		else SYS(mkdir(path, mode ? mode : 0777));
		free(path);
		break;
	}
	case R_RM: {
		uint32_t fl = ru32(r);
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		if (fl & 2) e = rm_recursive(path);
		else if (fl & 1) SYS(rmdir(path));
		else SYS(unlink(path));
		free(path);
		break;
	}
	case R_RENAME: {
		char *a = rstr_alloc(r), *b = rstr_alloc(r);

		if (!r->bad && a && b) SYS(rename(a, b));
		free(a); free(b);
		break;
	}
	case R_SYMLINK: {
		char *t = rstr_alloc(r), *lp = rstr_alloc(r);

		if (!r->bad && t && lp) SYS(symlink(t, lp));
		free(t); free(lp);
		break;
	}
	case R_LINK: {
		char *a = rstr_alloc(r), *b = rstr_alloc(r);

		if (!r->bad && a && b) SYS(link(a, b));
		free(a); free(b);
		break;
	}
	case R_READLINK: {
		char *path = rrest_alloc(r), tmp[PATH_MAX];

		if (r->bad || !path) { free(path); return EINVAL; }
		ssize_t n = readlink(path, tmp, sizeof(tmp));
		free(path);
		if (n < 0) e = errno;
		else bput(out, tmp, (size_t)n);
		break;
	}
	case R_REALPATH: {
		char *path = rrest_alloc(r), tmp[PATH_MAX];

		if (r->bad || !path) { free(path); return EINVAL; }
		if (!realpath(path, tmp)) e = errno;
		else bput(out, tmp, strlen(tmp));
		free(path);
		break;
	}
	case R_CHMOD: {
		mode_t mode = ru32(r);
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		SYS(chmod(path, mode));
		free(path);
		break;
	}
	case R_FCHMOD: {
		int fd = (int)ru32(r);
		mode_t mode = ru32(r);

		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		SYS(fchmod(fd, mode));
		break;
	}
	case R_CHOWN: {
		uid_t uid = (uid_t)(int32_t)ru32(r);
		gid_t gid = (gid_t)(int32_t)ru32(r);
		uint32_t nofollow = ru32(r);
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		SYS(nofollow ? lchown(path, uid, gid) : chown(path, uid, gid));
		free(path);
		break;
	}
	case R_UTIMENS: {
		int fd = (int32_t)ru32(r);
		uint32_t nofollow = ru32(r);
		int64_t at = (int64_t)ru64(r);
		int64_t mt = (int64_t)ru64(r);
		char *path = rrest_alloc(r);
		struct timespec ts[2];

		if (r->bad || !path) { free(path); return EINVAL; }
		for (int i = 0; i < 2; i++) {
			int64_t v = i == 0 ? at : mt;
			if (v == -1) { ts[i].tv_sec = 0; ts[i].tv_nsec = UTIME_NOW; }
			else if (v == -2) { ts[i].tv_sec = 0; ts[i].tv_nsec = UTIME_OMIT; }
			else { ts[i].tv_sec = (time_t)(v / 1000000000ll); ts[i].tv_nsec = (long)(v % 1000000000ll); }
		}
		if (fd >= 0) {
			if (fd >= INTERNAL_FD_MIN) { free(path); return EBADF; }
			SYS(futimens(fd, ts));
		} else {
			SYS(utimensat(AT_FDCWD, path, ts, nofollow ? AT_SYMLINK_NOFOLLOW : 0));
		}
		free(path);
		break;
	}
	case R_ACCESS: {
		int mode = (int)ru32(r);
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		SYS(access(path, mode));
		free(path);
		break;
	}
	case R_MKDTEMP: {
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		size_t plen = strlen(path);
		if (plen < 6 || strcmp(path + plen - 6, "XXXXXX") != 0) {
			free(path);
			return EINVAL;
		}
		static const char alpha[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
		static uint64_t seq = 0;
		int ok = 0;
		for (int attempt = 0; attempt < 64; attempt++) {
			uint8_t rnd[6];
			if (getrandom(rnd, sizeof(rnd), 0) != (ssize_t)sizeof(rnd)) {
				struct timespec ts;
				clock_gettime(CLOCK_MONOTONIC, &ts);
				uint64_t v = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 20) ^ (++seq * 0x9e3779b97f4a7c15ULL);
				for (int i = 0; i < 6; i++) { rnd[i] = (uint8_t)(v & 0xff); v >>= 8; }
			}
			for (int i = 0; i < 6; i++) path[plen - 6 + i] = alpha[rnd[i] % (sizeof(alpha) - 1)];
			if (mkdir(path, 0700) == 0) { ok = 1; break; }
			if (errno != EEXIST) { e = errno; break; }
		}
		if (ok) bput(out, path, plen);
		else if (!e) e = EEXIST;
		free(path);
		break;
	}
	case R_COPYFILE: {
		uint32_t fl = ru32(r);
		char *src = rstr_alloc(r), *dst = rstr_alloc(r);

		if (r->bad || !src || !dst) { free(src); free(dst); return EINVAL; }
		int sfd = open(src, O_RDONLY | O_CLOEXEC);
		if (sfd < 0) { e = errno; free(src); free(dst); break; }
		struct stat st;
		mode_t mode = (fstat(sfd, &st) == 0) ? (st.st_mode & 0777) : 0644;
		int ofl = O_WRONLY | O_CREAT | O_CLOEXEC | ((fl & 1) ? O_EXCL : O_TRUNC);
		int dfd = open(dst, ofl, mode);
		if (dfd < 0) { e = errno; close(sfd); free(src); free(dst); break; }
		uint8_t cbuf[32768];
		for (;;) {
			ssize_t nr = read(sfd, cbuf, sizeof(cbuf));
			if (nr < 0 && errno == EINTR) continue;
			if (nr < 0) { e = errno; break; }
			if (nr == 0) break;
			ssize_t off = 0;
			while (off < nr) {
				ssize_t nw = write(dfd, cbuf + off, (size_t)(nr - off));
				if (nw < 0 && errno == EINTR) continue;
				if (nw < 0) { e = errno; break; }
				off += nw;
			}
			if (e) break;
		}
		close(sfd);
		close(dfd);
		free(src);
		free(dst);
		break;
	}
	case R_TRUNCATE: {
		uint64_t sz = ru64(r);
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		SYS(truncate(path, (off_t)sz));
		free(path);
		break;
	}
	case R_STATFS: {
		char *path = rrest_alloc(r);
		struct statfs sf;

		if (r->bad || !path) { free(path); return EINVAL; }
		if (statfs(path, &sf) < 0) {
			e = errno;
		} else {
			bu64(out, (uint64_t)sf.f_type);
			bu64(out, (uint64_t)sf.f_bsize);
			bu64(out, (uint64_t)sf.f_blocks);
			bu64(out, (uint64_t)sf.f_bfree);
			bu64(out, (uint64_t)sf.f_bavail);
			bu64(out, (uint64_t)sf.f_files);
			bu64(out, (uint64_t)sf.f_ffree);
		}
		free(path);
		break;
	}

	/* ---- File watching (inotify) ---- */
	case R_INOTIFY_INIT: {
		uint32_t wfl = ru32(r);
		int fl = IN_CLOEXEC | ((wfl & 0x800) ? IN_NONBLOCK : 0);
		int fd = inotify_init1(fl);

		if (fd < 0) e = errno;
		else { forget_kind(fd); bu32(out, (uint32_t)fd); }
		break;
	}
	case R_INOTIFY_ADD: {
		int fd = (int)ru32(r);
		uint32_t mask = ru32(r);
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		if (fd < 0 || fd >= INTERNAL_FD_MIN) { free(path); return EBADF; }
		int wd = inotify_add_watch(fd, path, mask);
		free(path);
		if (wd < 0) e = errno;
		else bi32(out, wd);
		break;
	}
	case R_INOTIFY_RM: {
		int fd = (int)ru32(r);
		int wd = (int32_t)ru32(r);

		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		SYS(inotify_rm_watch(fd, wd));
		break;
	}

	/* ---- Networking ---- */
	case R_SOCK_OPEN: {
		uint32_t dom = ru32(r), typ = ru32(r), proto = ru32(r);
		int af = dom == 1 ? AF_UNIX : dom == 10 ? AF_INET6 : AF_INET;
		int st = ((typ & 0xff) == 2 ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC
			| ((typ & 0x800) ? SOCK_NONBLOCK : 0);
		int s = socket(af, st, (int)proto);

		if (s < 0) e = errno;
		else { forget_kind(s); bu32(out, (uint32_t)s); }
		break;
	}
	case R_SOCK_BIND: {
		int fd = (int)ru32(r);
		uint16_t fam = ru16(r), port = ru16(r);
		char *addr = rrest_alloc(r);
		struct sockaddr_storage ss;
		socklen_t slen = 0;

		if (r->bad || !addr) { free(addr); return EINVAL; }
		if (fd < 0 || fd >= INTERNAL_FD_MIN) { free(addr); return EBADF; }
		e = parse_sockaddr(fam, port, addr, &ss, &slen);
		free(addr);
		if (!e) SYS(bind(fd, (struct sockaddr *)&ss, slen));
		break;
	}
	case R_SOCK_LISTEN: {
		int fd = (int)ru32(r);
		int backlog = (int32_t)ru32(r);

		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		SYS(listen(fd, backlog > 0 ? backlog : 511));
		break;
	}
	case R_SOCK_ACCEPT: {
		int fd = (int)ru32(r);
		int fl = flags_from_wire((int)ru32(r));
		struct sockaddr_storage ss;
		socklen_t slen = sizeof(ss);
		int nfd;

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		if (wait_ready(fd, POLLIN))
			return 0;
		do
			nfd = accept4(fd, (struct sockaddr *)&ss, &slen,
				      SOCK_CLOEXEC | ((fl & O_NONBLOCK) ? SOCK_NONBLOCK : 0));
		while (nfd < 0 && errno == EINTR);
		if (nfd < 0) {
			e = errno;
		} else {
			forget_kind(nfd);
			bu32(out, (uint32_t)nfd);
			put_sockaddr(out, &ss);
		}
		break;
	}
	case R_SOCK_CONNECT: {
		int fd = (int)ru32(r);
		uint16_t fam = ru16(r), port = ru16(r);
		char *addr = rrest_alloc(r);
		struct sockaddr_storage ss;
		socklen_t slen = 0;

		if (r->bad || !addr) { free(addr); return EINVAL; }
		if (fd < 0 || fd >= INTERNAL_FD_MIN) { free(addr); return EBADF; }
		e = parse_sockaddr(fam, port, addr, &ss, &slen);
		free(addr);
		if (!e) {
			int rc;
			do
				rc = connect(fd, (struct sockaddr *)&ss, slen);
			while (rc < 0 && errno == EINTR);
			if (rc < 0) e = errno;
		}
		break;
	}
	case R_SOCK_NAME: {
		int fd = (int)ru32(r);
		uint32_t peer = ru32(r);
		struct sockaddr_storage ss;
		socklen_t slen = sizeof(ss);

		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		if ((peer ? getpeername(fd, (struct sockaddr *)&ss, &slen)
			  : getsockname(fd, (struct sockaddr *)&ss, &slen)) < 0)
			e = errno;
		else
			put_sockaddr(out, &ss);
		break;
	}
	case R_SOCK_SETOPT: {
		int fd = (int)ru32(r);
		uint32_t wl = ru32(r), wo = ru32(r);
		int32_t val = (int32_t)ru32(r);
		int lvl, opt;

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		e = map_sockopt(wl, wo, &lvl, &opt);
		if (!e) SYS(setsockopt(fd, lvl, opt, &val, sizeof(val)));
		break;
	}
	case R_SOCK_GETOPT: {
		int fd = (int)ru32(r);
		uint32_t wl = ru32(r), wo = ru32(r);
		int lvl, opt, val = 0;
		socklen_t vlen = sizeof(val);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		e = map_sockopt(wl, wo, &lvl, &opt);
		if (!e) {
			if (getsockopt(fd, lvl, opt, &val, &vlen) < 0) e = errno;
			else bi32(out, val);
		}
		break;
	}
	case R_SOCK_SEND: {
		int fd = (int)ru32(r);
		uint32_t fl = ru32(r);
		size_t len = (size_t)(r->end - r->p);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		if (wait_ready(fd, POLLOUT)) return 0;
		ssize_t n;
		do
			n = send(fd, r->p, len, MSG_NOSIGNAL | ((fl & 1) ? MSG_DONTWAIT : 0));
		while (n < 0 && errno == EINTR);
		if (n < 0) e = errno;
		else bu32(out, (uint32_t)n);
		break;
	}
	case R_SOCK_RECV: {
		int fd = (int)ru32(r);
		uint32_t len = ru32(r);
		uint32_t fl = ru32(r);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		if (len > MAX_FRAME / 2) len = MAX_FRAME / 2;
		if (!(fl & 1) && wait_ready(fd, POLLIN)) return 0;
		void *dst = bspace(out, len);
		int mfl = ((fl & 1) ? MSG_DONTWAIT : 0) | ((fl & 2) ? MSG_PEEK : 0);
		ssize_t n;
		do
			n = recv(fd, dst, len, mfl);
		while (n < 0 && errno == EINTR);
		if (n < 0) {
			out->len -= len;
			e = errno;
		} else {
			out->len -= len - (size_t)n;
		}
		break;
	}
	case R_SOCK_SHUTDOWN: {
		int fd = (int)ru32(r);
		uint32_t how = ru32(r); /* 0=RD, 1=WR, 2=RDWR */

		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		SYS(shutdown(fd, how == 0 ? SHUT_RD : how == 1 ? SHUT_WR : SHUT_RDWR));
		break;
	}
	case R_DNS_LOOKUP: {
		uint32_t fam = ru32(r);
		char *host = rrest_alloc(r);
		struct addrinfo hints = { 0 }, *res = NULL;

		if (r->bad || !host) { free(host); return EINVAL; }
		hints.ai_family = fam == 4 ? AF_INET : fam == 6 ? AF_INET6 : AF_UNSPEC;
		hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) {
			e = ENOENT;
		} else {
			size_t at = out->len;
			uint32_t count = 0;

			bu32(out, 0);
			for (struct addrinfo *ai = res; ai && count < 32; ai = ai->ai_next) {
				char ip[INET6_ADDRSTRLEN];

				if (ai->ai_family == AF_INET) {
					inet_ntop(AF_INET, &((struct sockaddr_in *)ai->ai_addr)->sin_addr, ip, sizeof(ip));
					bu16(out, 4);
					bstr(out, ip);
					count++;
				} else if (ai->ai_family == AF_INET6) {
					inet_ntop(AF_INET6, &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr, ip, sizeof(ip));
					bu16(out, 6);
					bstr(out, ip);
					count++;
				}
			}
			memcpy(out->p + at, &count, 4);
			freeaddrinfo(res);
		}
		free(host);
		break;
	}

	/* ---- Subprocesses ---- */
	case R_PROC_SPAWN: {
		/*
		 * Request layout:
		 *   u32 flags (bit 0: search_path, bit 1: inherit_env, bit 2: nonblock_pipes)
		 *   i32 stdio_mode[3] (-1 inherit, -2 pipe, -3 ignore /dev/null, >=0 dup2 fd)
		 *   str exe, str cwd
		 *   u32 argc, argc * str
		 *   u32 envc, envc * str
		 * Reply:
		 *   u32 pid, i32 stdin_fd, i32 stdout_fd, i32 stderr_fd
		 */
		uint32_t fl = ru32(r);
		int32_t smode[3];
		smode[0] = (int32_t)ru32(r);
		smode[1] = (int32_t)ru32(r);
		smode[2] = (int32_t)ru32(r);
		char *exe = rstr_alloc(r), *cwd = rstr_alloc(r);
		uint32_t argc = ru32(r);
		char **cargv = NULL, **cenvp = NULL;
		uint32_t envc = 0;
		extern char **environ;
		int pipes[3][2] = { { -1, -1 }, { -1, -1 }, { -1, -1 } };
		int devnull = -1;
		pid_t pid = -1;
		char saved_cwd[PATH_MAX];
		int chd = 0;

		if (r->bad || !exe || !cwd || argc == 0 || argc > 4096) {
			free(exe); free(cwd);
			return EINVAL;
		}
		cargv = calloc(argc + 1, sizeof(*cargv));
		if (!cargv) { free(exe); free(cwd); return ENOMEM; }
		for (uint32_t i = 0; i < argc; i++)
			cargv[i] = rstr_alloc(r);
		envc = ru32(r);
		if (envc > 4096) { e = EINVAL; goto spawn_done; }
		if (envc > 0) {
			cenvp = calloc(envc + 1, sizeof(*cenvp));
			if (!cenvp) { e = ENOMEM; goto spawn_done; }
			for (uint32_t i = 0; i < envc; i++)
				cenvp[i] = rstr_alloc(r);
		}
		if (r->bad) { e = EINVAL; goto spawn_done; }

		/* Ensure SIGCHLD is hooked so watcher notifies JS when children exit */
		if (!sigchld_installed && watcher_started) {
			install_signal_hook(SIGCHLD, 1);
			sigchld_installed = 1;
		}

		for (int i = 0; i < 3; i++) {
			if (smode[i] == -2) {
				if (pipe2(pipes[i], O_CLOEXEC) < 0) { e = errno; goto spawn_done; }
			} else if (smode[i] == -3 && devnull < 0) {
				devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
				if (devnull < 0) { e = errno; goto spawn_done; }
			}
		}

		posix_spawn_file_actions_t fa;
		posix_spawn_file_actions_init(&fa);
		for (int i = 0; i < 3; i++) {
			if (smode[i] == -2) {
				int child_end = (i == 0) ? pipes[i][0] : pipes[i][1];
				posix_spawn_file_actions_adddup2(&fa, child_end, i);
				posix_spawn_file_actions_addclose(&fa, pipes[i][0]);
				posix_spawn_file_actions_addclose(&fa, pipes[i][1]);
			} else if (smode[i] == -3) {
				posix_spawn_file_actions_adddup2(&fa, devnull, i);
			} else if (smode[i] >= 0) {
				if (smode[i] >= INTERNAL_FD_MIN) {
					e = EBADF;
					posix_spawn_file_actions_destroy(&fa);
					goto spawn_done;
				}
				posix_spawn_file_actions_adddup2(&fa, smode[i], i);
			}
		}

		if (cwd[0]) {
			if (getcwd(saved_cwd, sizeof(saved_cwd)) && chdir(cwd) == 0) {
				chd = 1;
			} else {
				e = errno;
				posix_spawn_file_actions_destroy(&fa);
				goto spawn_done;
			}
		}

		char **use_env = (fl & 2) ? environ : (cenvp ? cenvp : (char *[]){ NULL });
#ifdef RK_BROWSER_WASM64
		posix_spawn_file_actions_destroy(&fa);
		e = rk_browser_spawn(fl, smode, pipes, devnull, exe, cwd, cargv, use_env, &pid);
#else
		if (fl & 8) {
			/* PTY / new-session spawn: fork + setsid + TIOCSCTTY on stdio_mode[0] if >= 0 */
			posix_spawn_file_actions_destroy(&fa);
			pid = fork();
			if (pid < 0) {
				e = errno;
			} else if (pid == 0) {
				setsid();
				if (smode[0] >= 0)
					(void)ioctl(smode[0], TIOCSCTTY, 0);
				for (int i = 0; i < 3; i++) {
					if (smode[i] == -2) {
						int child_end = (i == 0) ? pipes[i][0] : pipes[i][1];
						dup2(child_end, i);
					} else if (smode[i] == -3) {
						dup2(devnull, i);
					} else if (smode[i] >= 0) {
						dup2(smode[i], i);
					}
				}
				/* Close any extra descriptors > 2 */
				for (int fd = 3; fd < 1024; fd++)
					close(fd);
				sigset_t empty_mask;
				sigemptyset(&empty_mask);
				sigprocmask(SIG_SETMASK, &empty_mask, NULL);
				signal(SIGHUP, SIG_DFL);
				signal(SIGINT, SIG_DFL);
				signal(SIGQUIT, SIG_DFL);
				signal(SIGPIPE, SIG_DFL);
				signal(SIGTERM, SIG_DFL);
				signal(SIGCHLD, SIG_DFL);
				signal(SIGTSTP, SIG_DFL);
				signal(SIGTTIN, SIG_DFL);
				signal(SIGTTOU, SIG_DFL);
				signal(SIGWINCH, SIG_DFL);
				if (fl & 1) {
					environ = use_env;
					execvp(exe, cargv);
				} else {
					execve(exe, cargv, use_env);
				}
				_exit(127);
			} else {
				e = 0;
			}
		} else {
			e = (fl & 1) ? posix_spawnp(&pid, exe, &fa, NULL, cargv, use_env)
				     : posix_spawn(&pid, exe, &fa, NULL, cargv, use_env);
			posix_spawn_file_actions_destroy(&fa);
		}
#endif
		if (chd)
			(void)chdir(saved_cwd);

		if (!e) {
			int ret_fd[3] = { -1, -1, -1 };

			for (int i = 0; i < 3; i++) {
				if (smode[i] == -2) {
					int child_end = (i == 0) ? pipes[i][0] : pipes[i][1];
					int parent_end = (i == 0) ? pipes[i][1] : pipes[i][0];
					close(child_end);
					if (fl & 4)
						fcntl(parent_end, F_SETFL, fcntl(parent_end, F_GETFL) | O_NONBLOCK);
					forget_kind(parent_end);
					ret_fd[i] = parent_end;
					pipes[i][0] = pipes[i][1] = -1;
				}
			}
			bu32(out, (uint32_t)pid);
			bi32(out, ret_fd[0]);
			bi32(out, ret_fd[1]);
			bi32(out, ret_fd[2]);
		}

	spawn_done:
		for (int i = 0; i < 3; i++) {
			if (pipes[i][0] >= 0) close(pipes[i][0]);
			if (pipes[i][1] >= 0) close(pipes[i][1]);
		}
		if (devnull >= 0) close(devnull);
		free(exe);
		free(cwd);
		if (cargv) { for (uint32_t i = 0; i < argc; i++) free(cargv[i]); free(cargv); }
		if (cenvp) { for (uint32_t i = 0; i < envc; i++) free(cenvp[i]); free(cenvp); }
		break;
	}
	case R_PROC_WAITPID: {
		pid_t pid = (pid_t)(int32_t)ru32(r);
		int fl = (ru32(r) & 1) ? WNOHANG : 0;
		int st = 0;
		pid_t got;

#ifdef RK_BROWSER_WASM64
		got = rk_browser_waitpid(pid, &st, fl);
#else
		do
			got = waitpid(pid, &st, fl);
		while (got < 0 && errno == EINTR);
#endif
		if (got < 0) {
			e = errno;
		} else {
			bi32(out, (int32_t)got);
			bi32(out, (int32_t)st);
		}
		break;
	}
	case R_PROC_KILL: {
		pid_t pid = (pid_t)(int32_t)ru32(r);
		int sig = (int32_t)ru32(r);

#ifdef RK_BROWSER_WASM64
		if (rk_browser_kill(pid, sig) < 0) e = errno;
#else
		SYS(kill(pid, sig));
#endif
		break;
	}

	/* ---- Process / OS / TTY / PTY ---- */
	case R_GETCWD: {
		char tmp[PATH_MAX];

		if (!getcwd(tmp, sizeof(tmp))) e = errno;
		else bput(out, tmp, strlen(tmp));
		break;
	}
	case R_CHDIR: {
		char *path = rrest_alloc(r);

		if (r->bad || !path) { free(path); return EINVAL; }
		SYS(chdir(path));
		free(path);
		break;
	}
	case R_GETIDS: {
		bu32(out, (uint32_t)getpid());
		bu32(out, (uint32_t)getppid());
		bu32(out, (uint32_t)getuid());
		bu32(out, (uint32_t)getgid());
		bu32(out, (uint32_t)geteuid());
		bu32(out, (uint32_t)getegid());
		break;
	}
	case R_UMASK: {
		int32_t m = (int32_t)ru32(r);
		mode_t old;

		if (m < 0) {
			old = umask(0);
			umask(old);
		} else {
			old = umask((mode_t)m);
		}
		bu32(out, (uint32_t)old);
		break;
	}
	case R_TTY_WINSIZE: {
		int fd = (int)ru32(r);
		struct winsize ws = { 0 };

		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		if (ioctl(fd, TIOCGWINSZ, &ws) < 0) e = errno;
		else { bu16(out, ws.ws_row); bu16(out, ws.ws_col); }
		break;
	}
	case R_TTY_SETWINSZ: {
		int fd = (int)ru32(r);
		uint16_t rows = ru16(r), cols = ru16(r);
		struct winsize ws = { .ws_row = rows, .ws_col = cols };

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		SYS(ioctl(fd, TIOCSWINSZ, &ws));
		break;
	}
	case R_TTY_RAW: {
		int fd = (int)ru32(r);
		uint32_t raw = ru32(r);
		struct termios t;

		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		if (tcgetattr(fd, &t) < 0) {
			e = errno;
		} else if (raw) {
			if (fd < 3 && !has_saved_termios[fd]) {
				saved_termios[fd] = t;
				has_saved_termios[fd] = 1;
			}
			cfmakeraw(&t);
			SYS(tcsetattr(fd, TCSANOW, &t));
		} else if (fd < 3 && has_saved_termios[fd]) {
			SYS(tcsetattr(fd, TCSANOW, &saved_termios[fd]));
		}
		break;
	}
	case R_ISATTY: {
		int fd = (int)ru32(r);

		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		bu32(out, isatty(fd) ? 1u : 0u);
		break;
	}
	case R_OPENPTY: {
		uint16_t rows = ru16(r), cols = ru16(r);
		char sname[128];
		int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);

		if (master < 0) { e = errno; break; }
		if (grantpt(master) < 0 || unlockpt(master) < 0 || ptsname_r(master, sname, sizeof(sname)) != 0) {
			e = errno;
			close(master);
			break;
		}
		int slave = open(sname, O_RDWR | O_NOCTTY | O_CLOEXEC);
		if (slave < 0) {
			e = errno;
			close(master);
			break;
		}
		if (rows > 0 && cols > 0) {
			struct winsize ws = { .ws_row = rows, .ws_col = cols };
			ioctl(master, TIOCSWINSZ, &ws);
		}
		forget_kind(master);
		forget_kind(slave);
		bu32(out, (uint32_t)master);
		bu32(out, (uint32_t)slave);
		bstr(out, sname);
		break;
	}
	case R_UNAME: {
		struct utsname u;

		if (uname(&u) < 0) {
			e = errno;
		} else {
			bstr(out, u.sysname);
			bstr(out, u.nodename);
			bstr(out, u.release);
			bstr(out, u.version);
			bstr(out, u.machine);
		}
		break;
	}
	case R_SYSINFO: {
		struct sysinfo si;

		if (sysinfo(&si) < 0) {
			e = errno;
		} else {
			uint64_t unit = si.mem_unit ? si.mem_unit : 1;
			long nproc = sysconf(_SC_NPROCESSORS_ONLN);

			bu64(out, (uint64_t)si.totalram * unit);
			bu64(out, (uint64_t)si.freeram * unit);
			bu64(out, (uint64_t)si.uptime);
			bu32(out, nproc > 0 ? (uint32_t)nproc : 1u);
		}
		break;
	}

	/* ---- Async epoll watcher + signal hooks ---- */
	case R_WATCH_CTL: {
		uint32_t wop = ru32(r); /* 1=ADD, 2=DEL, 3=MOD */
		int fd = (int)ru32(r);
		uint32_t events = ru32(r);

		if (r->bad) return EINVAL;
		if (fd < 0 || fd >= INTERNAL_FD_MIN) return EBADF;
		e = ensure_watcher();
		if (e) break;
		struct epoll_event ev = { .events = events, .data.fd = fd };
		int kop = wop == 1 ? EPOLL_CTL_ADD : wop == 2 ? EPOLL_CTL_DEL : EPOLL_CTL_MOD;
		if (epoll_ctl(epfd, kop, fd, wop == 2 ? NULL : &ev) < 0) {
			/* Allow ADD->MOD fallback and DEL on already-closed fd cleanly */
			if (wop == 1 && errno == EEXIST) {
				SYS(epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &ev));
			} else if (wop == 3 && errno == ENOENT) {
				SYS(epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev));
			} else if (wop == 2 && (errno == ENOENT || errno == EBADF)) {
				e = 0;
			} else {
				e = errno;
			}
		}
		break;
	}
	case R_SIG_SET: {
		int sig = (int)ru32(r);
		uint32_t catch_it = ru32(r);

		if (r->bad) return EINVAL;
		if (catch_it) {
			e = ensure_watcher();
			if (e) break;
			if (sig == SIGCHLD) sigchld_installed = 1;
		}
		install_signal_hook(sig, catch_it != 0);
		break;
	}

	default:
		e = ENOSYS;
	}
#undef SYS
	return r->bad ? EINVAL : e;
}

static _Noreturn void serve_loop(void)
{
	struct buf out = { 0 };

	for (;;) {
		uint32_t h[2];
		uint8_t *payload = recv_frame(h);
		struct req r;
		int e;

		if (h[0] == OP_EXIT)
			host_exit(payload, h[1]);
		if (h[0] == OP_READY) {
			if (h[1] >= TOKEN_BYTES) {
				memcpy(session_token, payload, TOKEN_BYTES);
				has_token = 1;
			}
			continue;
		}
		r = (struct req){ payload, payload + h[1], 0 };
		bframe(&out);
		bi32(&out, 0);
		e = serve(h[0], &r, &out);
		memcpy(out.p + HDR, &e, 4);
		if (!host_spoke)
			send_frame(OP_REPLY, &out);
		host_spoke = 0;
		btrim(&out);
	}
}

#ifdef RK_BROWSER_WASM64
int kwjs_main(int argc, char **argv)
#else
int main(int argc, char **argv)
#endif
{
	struct buf start = { 0 };
	extern char **environ;
	char cwd[PATH_MAX], exec_path[PATH_MAX];
	struct winsize ws = { 0 };
	uint32_t tty_mask = 0;
	int envc = 0;

	signal(SIGPIPE, SIG_IGN);

	sock = connect_host(INTERNAL_FD_MIN);
	if (sock < 0)
		die("connect to host (vsock port 1023)");

	for (int i = 0; i < 3; i++)
		if (isatty(i))
			tty_mask |= (1u << i);
	if (ioctl(1, TIOCGWINSZ, &ws) && ioctl(2, TIOCGWINSZ, &ws) && ioctl(0, TIOCGWINSZ, &ws))
		memset(&ws, 0, sizeof(ws));
	if (!getcwd(cwd, sizeof(cwd)))
		strcpy(cwd, "/");
	{
		ssize_t rl = readlink("/proc/self/exe", exec_path, sizeof(exec_path) - 1);
		if (rl > 0) {
			exec_path[rl] = 0;
			size_t elen = (size_t)rl;
			if (elen >= 6 && !strcmp(exec_path + elen - 6, "/kwbox"))
				snprintf(exec_path, sizeof(exec_path), "/usr/lib/kw/kwjs");
		} else {
			snprintf(exec_path, sizeof(exec_path), "%s",
				 (argc > 0 && argv[0][0] == '/') ? argv[0] : "/usr/lib/kw/kwjs");
		}
	}

	while (environ && environ[envc])
		envc++;

	struct timespec rt, mt;
	clock_gettime(CLOCK_REALTIME, &rt);
	clock_gettime(CLOCK_MONOTONIC, &mt);
	uint64_t real_ns = (uint64_t)rt.tv_sec * 1000000000ull + (uint64_t)rt.tv_nsec;
	uint64_t mono_ns = (uint64_t)mt.tv_sec * 1000000000ull + (uint64_t)mt.tv_nsec;

	bframe(&start);
	bu32(&start, KWJS_VERSION);
	bu32(&start, 0); /* flags */
	bu32(&start, (uint32_t)getpid());
	bu32(&start, (uint32_t)getppid());
	bu32(&start, (uint32_t)getuid());
	bu32(&start, (uint32_t)getgid());
	bu32(&start, (uint32_t)geteuid());
	bu32(&start, (uint32_t)getegid());
	bu32(&start, tty_mask);
	bu16(&start, ws.ws_row);
	bu16(&start, ws.ws_col);
	bu64(&start, real_ns);
	bu64(&start, mono_ns);
	bstr(&start, cwd);
	bstr(&start, exec_path);
	bu32(&start, (uint32_t)argc);
	for (int i = 0; i < argc; i++)
		bstr(&start, argv[i]);
	bu32(&start, (uint32_t)envc);
	for (int i = 0; i < envc; i++)
		bstr(&start, environ[i]);

	send_frame(OP_START, &start);
	free(start.p);

	serve_loop();
}
