// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
/*
 * kwwasi: run a WebAssembly WASI program (wasm32-wasi, preview 1 or 0) on the
 * host's wasm engine (static aarch64 musl), /usr/lib/kw/kwwasi in the
 * base's kw layer (a link to kwbox, kwbox.c). /usr/lib/kw/rc registers it
 * with binfmt_misc for the magic "\0asm\1\0\0\0" with flag P, so the
 * kernel runs it as
 *
 *   kwwasi PATH ARGV0 [ARG...]
 *
 * for an executable .wasm file. PATH is the file name exec was given (for
 * a program found through $PATH, the shell's full path; a symlink's own
 * name, not its target). The program's argv[0] is ARGV0, except that an
 * ARGV0 without a slash (found through $PATH) becomes PATH, so a program
 * that finds its files from argv[0] (CPython's stdlib) works from $PATH,
 * and a multicall program still sees the name it was called by. The host
 * side is js/core/wasi-exec.ts. This process stays the program as far as
 * the guest can tell: it connects to the host (AF_VSOCK, CID 2, port
 * 1021), sends the module (unless the host has it already), its arguments,
 * its environment and its preopened directory, and then does every file
 * operation the program asks for itself, with its own descriptors, cwd and
 * credentials, until the host says the program exited. It exits with that
 * code. A signal that kills it (Ctrl-C, SIGKILL, SIGPIPE) closes the
 * connection, and the host terminates the program's worker at once, even
 * in the middle of a computation.
 *
 * WASI descriptors are this process's: 0, 1 and 2 are inherited, and the
 * one preopened directory, "/", is descriptor 3 (an inherited descriptor 3
 * is replaced; 4 and up stay). The connections and kwwasi's own
 * descriptors sit at 512 or above.
 *
 * Sockets are this process's too: one the program inherited (a listening
 * one, or a connection, as `nc -l -e` gives its program on 0 and 1) works
 * with preview 1's sock_accept, sock_recv, sock_send and sock_shutdown and
 * with fd_read, fd_write, fd_close, fd_fdstat_get (socket_stream or
 * socket_dgram), fd_fdstat_set_flags (O_NONBLOCK) and poll_oneoff. Preview 1
 * has no socket(), bind(), listen() or connect(), so for a program to have a
 * listening socket of its own, KWWASI_TCPLISTEN=ADDR:PORT[,ADDR:PORT...]
 * (as wasmtime's --tcplisten) opens each as a listening TCP socket at
 * descriptors 4, 5, ... in order (exit 126 when one of those is already
 * open, inherited); ADDR is a numeric IPv4 address, [IPv6] or empty (any IPv4 address). A
 * write to a socket whose peer has gone fails with EPIPE instead of raising
 * SIGPIPE (send() with MSG_NOSIGNAL): a WASI program cannot ignore a signal.
 * Writes to pipes still raise it, as for any process.
 *
 * Paths and the cwd: a WASI program has no cwd. wasi-libc (and so Rust's
 * std and CPython) keeps its own, which starts as "/", makes a relative
 * path absolute against it, strips the leading "/" and hands the rest to
 * the preopen with the longest matching name: "/etc/hostname" and
 * "etc/hostname" both reach path_open as (3, "etc/hostname"). Only where
 * chdir() is not linked does a "./x" arrive as "./x". So what the program
 * meant cannot be told, and in a cwd other than "/" (KWWASI_CWD unset or
 * "auto"), resolve() picks for each path on descriptor 3 by what exists
 * now: "/x" is absolute, ".", "./x", "../x" are the cwd's; otherwise the
 * first component goes where it exists (the cwd for a new name); where both
 * the cwd and "/" have it, where the whole path (else its parent) exists in
 * only one; still undecided, the cwd. Such a collision prints one warning
 * per run on stderr. Descriptor 3 itself (fd_readdir, fstat) is the cwd.
 * KWWASI_CWD: "auto" (as unset, no warning), "root" (undecided collisions
 * go to "/", no warning), "cwd" (no guessing: "/x" is absolute and every
 * other path is the cwd's, for a program that keeps the leading "/", as
 * Zig's std does; wasi-libc's absolute paths then miss), "off" (no cwd: descriptor 3 is "/" and every path
 * is from "/", as for a WASI runtime with only "/" preopened). A cwd this
 * process may not search gives EACCES for paths in it, as on Linux.
 *
 * Threads (wasi-threads: a module that imports wasi.thread-spawn and a
 * shared env.memory): each wasm thread has a connection of its own, served
 * by a pthread of this process, so that a thread blocked in a read of its
 * stdin holds up no other thread's calls, and they all share this process's
 * descriptors, cwd and credentials. A thread-spawn is a request on the
 * spawning thread's connection (R_SPAWN): kwwasi starts the pthread, which
 * connects anew and sends THREAD (the program's token, which MODULE gave,
 * its tid and the start argument) before R_SPAWN is answered with the tid;
 * the tid is that pthread's Linux tid (positive, unique among the program's
 * live threads, and what ps shows). EXIT comes on the program's connection
 * and ends the process, every thread with it; the host closes a thread's
 * connection when the wasm thread returned, which ends only its pthread
 * (lost()). The state of a connection (sock, rx, host_spoke) is
 * thread-local, so a program without threads pays nothing for them: no
 * locks and no other system calls.
 *
 * Protocol (version 3): frames both ways, u32 op, u32 payload length, then
 * the payload; integers little-endian. Strings are a u32 length and bytes.
 * Requests go one at a time on each connection.
 *
 *   guest -> host  1 START    u32 version (3), u32 argc, u32 envc, u32
 *                             preopens, the module's identity, u64
 *                             CLOCK_REALTIME, u64 CLOCK_MONOTONIC (ns, read
 *                             just before START is sent), then argc
 *                             strings, envc strings, preopens x (u32 fd,
 *                             string name)
 *                  7 THREAD   the first frame of a wasm thread's
 *                             connection: u32 version, the program's
 *                             token (TOKEN bytes), u32 tid, u32 start
 *                             argument
 *                  2 REPLY    i32 errno (Linux, 0 for success), then the
 *                             request's result
 *                  5 DATA     the next piece of the module (at most
 *                             CHUNK bytes), after MODULE asked for it
 *                  6 END      the module's identity once it was read (the
 *                             host remembers the identity only when it is
 *                             the one START gave)
 *   host -> guest  4 MODULE   u32 1: send the module (DATA until its size,
 *                             then END), 0: the host has it; then the
 *                             program's token (TOKEN bytes)
 *                  3 EXIT     u32 status, then a message for stderr
 *                             (may be empty); the guest exits with status
 *                  16.. requests, one at a time, each answered by REPLY;
 *                             the ops and their layouts are the R_ values
 *                             below (wasi-program.ts has the same table)
 *
 * The module's identity is u64 size, dev, ino, mtime (ns), ctime (ns) of
 * the opened file and u64 flags: 1 (UNSETTLED) when its ctime is less than
 * SETTLE_NS before kwwasi opened it. The host keeps compiled modules by the
 * SHA-256 of their bytes and maps the settled identities it was sent to
 * those, for this machine only; so a program run again is not sent again,
 * and the module is read in CHUNK pieces, never held whole here. A
 * replacement changes the inode, an in-place rewrite the ctime, but only
 * by the file system's timestamp granularity (the initramfs's is a clock
 * tick, and a rewrite within one keeps it): so, as git does for racily
 * clean files, an identity counts only once its ctime is older than any
 * granularity (FAT's 2 s; a 9p mount's host file system's too), which also
 * covers a rewrite while kwwasi reads it. A host-side change of a file on a
 * 9p mount shows once the mount's attribute cache expires (1 s), as for
 * reading it.
 *
 * The program's realtime and monotonic clocks are this machine's: the host
 * keeps START's readings as offsets from its own monotonic clock and
 * answers clock calls itself (no request each), so they lag this side's by
 * at most START's delivery (wasi-exec.ts, programClock()), and a later
 * change of the guest's time (date -s) is not seen by a running program.
 * Its threads use the same offsets.
 *
 * stat results are u64 dev, ino, nlink, size, atime, mtime, ctime (ns),
 * then u32 mode. READDIR answers WASI dirents (u64 d_next, u64 d_ino, u32
 * d_namlen, u8 d_type, 3 bytes padding, name), cut at the asked length as
 * fd_readdir expects. Exit 0, the program's status, or 126 with
 * "kwwasi: what: error" on stderr when there is no host to run it or the
 * connection to it is lost (lost()). The host sends nothing on a
 * connection while a request is in flight there except EXIT, so a read,
 * write, accept, recv or send that may block waits for the connection too
 * (wait_ready()): a lost host ends this process even while it waits for
 * its stdin. One that cannot block (a
 * directory, a regular file on a disk, tmpfs or 9p file system, /dev/null
 * and the like: may_block()) skips that wait, as pread and pwrite always
 * did.
 *
 * Each request costs as few system calls as it can, because each is slow
 * under emulation: a frame is sent with one send() (its header is kept in
 * front of the payload) and received with one recv() when it has arrived
 * whole, into buffers kept from one request to the next (rx, out), and the
 * program's data is read and written in place there, never copied.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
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
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/sysmacros.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <linux/vm_sockets.h>

#define KWWASI_PORT 1021
#define KWWASI_VERSION 3
#define MAX_FRAME (64u << 20)
#define CHUNK (256u << 10)
#define SETTLE_NS 2000000000ull
#define UNSETTLED 1
/* A frame's header: u32 op, u32 payload length. */
#define HDR 8
/* The program's token (MODULE), which THREAD frames carry. */
#define TOKEN 16
/* rx's size to start with (it grows to the largest frame), and the most rx and out keep between requests. */
#define RX_MIN (4u << 10)
#define KEEP (4u << 20)

enum {
	OP_START = 1,
	OP_REPLY = 2,
	OP_EXIT = 3,
	OP_MODULE = 4,
	OP_DATA = 5,
	OP_END = 6,
	OP_THREAD = 7,
	R_READ = 16,      /* u32 fd, u32 len -> bytes */
	R_PREAD = 17,     /* u32 fd, u32 len, u64 off -> bytes */
	R_WRITE = 18,     /* u32 fd, bytes -> u32 n */
	R_PWRITE = 19,    /* u32 fd, u64 off, bytes -> u32 n */
	R_SEEK = 20,      /* u32 fd, u32 whence, i64 off -> u64 pos */
	R_CLOSE = 21,     /* u32 fd */
	R_FSTAT = 22,     /* u32 fd -> stat */
	R_FDSTAT = 23,    /* u32 fd -> u32 mode, u32 open flags, u32 isatty, u32 SO_TYPE (0: not a socket) */
	R_SETFL = 24,     /* u32 fd, u32 flags (O_APPEND, O_NONBLOCK; O_DSYNC, O_SYNC only as they are) */
	R_OPENAT = 25,    /* u32 dirfd, u32 flags, path -> u32 fd */
	R_STATAT = 26,    /* u32 dirfd, u32 at flags, path -> stat */
	R_READDIR = 27,   /* u32 fd, u32 len, u64 cookie -> WASI dirents */
	R_MKDIRAT = 28,   /* u32 dirfd, path */
	R_UNLINKAT = 29,  /* u32 dirfd, u32 at flags, path */
	R_RENAMEAT = 30,  /* u32 olddirfd, u32 newdirfd, string old, string new */
	R_READLINKAT = 31, /* u32 dirfd, path -> bytes */
	R_SYMLINKAT = 32, /* u32 dirfd, string target, string path */
	R_FTRUNCATE = 33, /* u32 fd, u64 size */
	R_FSYNC = 34,     /* u32 fd, u32 datasync */
	R_UTIMENS = 35,   /* u32 dirfd, u32 at flags, i64 atime, i64 mtime (ns; -1 now, -2 omit), path ("": the fd) */
	R_LINKAT = 36,    /* u32 olddirfd, u32 newdirfd, u32 at flags, string old, string new */
	R_POLL = 37,      /* i32 timeout ms, u32 n, n x (u32 fd, u32 events) -> n x u32 revents */
	R_RENUMBER = 38,  /* u32 from, u32 to */
	R_ACCEPT = 39,    /* u32 fd, u32 flags (O_NONBLOCK) -> u32 fd */
	R_RECV = 40,      /* u32 fd, u32 len, u32 WASI riflags (1 peek, 2 waitall) -> u32 WASI roflags (1 truncated), bytes */
	R_SEND = 41,      /* u32 fd, u32 WASI siflags (none), bytes -> u32 n */
	R_SHUTDOWN = 42,  /* u32 fd, u32 WASI sdflags (1 read, 2 write) */
	R_SPAWN = 43,     /* u32 start argument -> u32 tid (its THREAD came on a connection of its own) */
	R_ALLOCATE = 44,  /* u32 fd, u64 offset, u64 len (posix_fallocate: fallocate mode 0) */
	/* Extended Linux/POSIX ops for kw_posix imports (universal binaries / kwnode). */
	R_GETCWD = 48,           /* -> bytes */
	R_CHDIR = 49,            /* path -> () */
	R_GETIDS = 50,           /* -> u32 pid, ppid, uid, gid, euid, egid */
	R_READFILE = 51,         /* u32 max_len, path -> u32 total_size, bytes */
	R_WRITEFILE = 52,        /* u32 flags, u32 mode, string path, bytes data -> u32 written */
	R_STATPATH = 53,         /* u32 follow, path -> stat */
	R_REALPATH = 54,         /* path -> bytes */
	R_READDIR_PATH = 55,     /* path -> entries: (u8 d_type, u16 name_len, name)... */
	R_OPEN_PATH = 56,        /* u32 flags, u32 mode, path -> u32 fd */
	R_MKDIR_PATH = 57,       /* u32 mode, u32 recursive, path -> () */
	R_RM_PATH = 58,          /* u32 flags (1 rmdir, 2 recursive), path -> () */
	R_RENAME_PATH = 59,      /* string old, string new -> () */
	R_SYMLINK_PATH = 60,     /* string target, string linkpath -> () */
	R_READLINK_PATH = 61,    /* path -> bytes */
	R_CHMOD = 62,            /* u32 mode, path -> () */
	R_ACCESS = 63,           /* u32 mode, path -> () */
	R_MKDTEMP = 64,          /* path -> bytes */
	R_PIPE2 = 65,            /* u32 flags -> u32 rfd, u32 wfd */
	R_DUP2 = 66,             /* u32 oldfd, u32 newfd -> u32 fd */
	R_SOCK_OPEN = 67,        /* u32 domain, u32 type, u32 proto -> u32 fd */
	R_SOCK_CONNECT = 68,     /* u32 fd, u32 family, u16 port, string addr -> () */
	R_SOCK_BIND = 69,        /* u32 fd, u32 family, u16 port, string addr -> () */
	R_SOCK_LISTEN = 70,      /* u32 fd, u32 backlog -> () */
	R_SOCK_ACCEPT_PEER = 71, /* u32 fd, u32 flags -> u32 nfd, u16 family, u16 port, string addr */
	R_SOCK_GETSOCKNAME = 72, /* u32 fd, u32 peer -> u16 family, u16 port, string addr */
	R_DNS_LOOKUP = 73,       /* u32 family, string host -> u32 count, count x (u16 family, string ip) */
	R_PROC_SPAWN = 74,       /* u32 flags, u32 argc, u32 envc, string exe, string cwd, args..., env... -> u32 pid, i32 in, out, err */
	R_PROC_WAITPID = 75,     /* i32 pid, u32 flags -> i32 pid, i32 status */
	R_PROC_KILL = 76,        /* i32 pid, i32 sig -> () */
	R_TTY_WINSIZE = 77,      /* u32 fd -> u16 rows, u16 cols */
	R_UNAME = 78,            /* -> 5 strings: sysname, nodename, release, version, machine */
	/* WALI Linux syscall proxy ops (wasm32-wali-linux-musl). */
	R_WALI_STAT = 80,          /* i32 dirfd, u32 flags (0xffffffff=fstat), path -> 144B x86-64 kstat */
	R_WALI_STATFS = 81,        /* i32 fd (>=0: fstatfs, <0: statfs), path -> 120B Linux statfs */
	R_WALI_OPENAT = 82,        /* i32 dirfd, u32 flags (x86-64), u32 mode, path -> u32 fd */
	R_WALI_GETDENTS64 = 83,    /* u32 fd, u32 count -> raw linux_dirent64 bytes */
	R_WALI_EPOLL_CREATE1 = 84, /* u32 flags -> u32 fd */
	R_WALI_EPOLL_CTL = 85,     /* u32 epfd, u32 op, u32 fd, u32 has_ev, u32 events, u64 data -> () */
	R_WALI_EPOLL_PWAIT = 86,   /* u32 epfd, u32 maxevents, i32 timeout -> n x (u32 events, u64 data) */
	R_WALI_EVENTFD2 = 87,      /* u32 initval, u32 flags -> u32 fd */
	R_WALI_TIMERFD = 88,       /* u32 subop (0 create, 1 settime, 2 gettime), ... */
	R_WALI_FCNTL = 89,         /* u32 fd, u32 cmd, i64 arg -> i64 res */
	R_WALI_IOCTL = 90,         /* u32 fd, u32 req, bytes in -> i32 res, bytes out */
	R_WALI_DUP = 91,           /* u32 mode (0 dup, 1 dup2, 2 dup3), u32 oldfd, u32 newfd, u32 flags -> u32 fd */
	R_WALI_SOCKPAIR = 92,      /* u32 dom, u32 typ, u32 proto -> u32 fd0, u32 fd1 */
	R_WALI_SOCK_RAW = 93,      /* u32 subop, u32 fd, ... -> raw Linux sockaddr / sockopt / sendto / recvfrom */
	R_WALI_FSAT = 94,          /* u32 subop, ... -> direct Linux *at / fs syscalls */
	R_WALI_SYS = 95,           /* u32 subop, ... -> prlimit64, sysinfo, rusage, affinity, wait4, inotify, ids, memfd_create */
	R_WALI_POSIX_SPAWN = 96,   /* u32 flags, string path, argv[], envp[], fdops[] -> u32 pid */
};

/*
 * The connection this thread serves, one request at a time: the program's
 * (main()), or one wasm thread's (wasm_thread(), thread_conn). Per thread,
 * as is what came on it (rx) and host_spoke, so a single-threaded program
 * pays nothing for threads.
 */
static __thread int sock = -1, thread_conn;
/* The program's token, from MODULE. */
static uint8_t token[TOKEN];
/* The program's "/" while its paths are resolved (resolve()), else -1; and "/" for those that go there. */
static int virt_fd = -1, root_fd = -1;
/* KWWASI_CWD: undecided collisions go to "/" ("root"); warn about the first one (unset); no guessing ("cwd"). */
static int prefer_root, warn_collision, strict_cwd;

static _Noreturn void die(const char *what)
{
	fprintf(stderr, "kwwasi: %s: %s\n", what, strerror(errno));
	exit(126);
}

/* Growable output buffer. */
struct buf {
	uint8_t *p;
	size_t len, cap;
};

/* Room for `size` bytes in all. */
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

/* Drop a buffer that grew beyond KEEP (an unusually large request), so it does not stay with this process. */
static void btrim(struct buf *b)
{
	if (b->cap > KEEP) {
		free(b->p);
		*b = (struct buf){ 0 };
	}
}

static void bput(struct buf *b, const void *p, size_t n)
{
	memcpy(bspace(b, n), p, n);
}

static void bu32(struct buf *b, uint32_t v)
{
	bput(b, &v, 4); /* the guest is little-endian */
}

static void bu64(struct buf *b, uint64_t v)
{
	bput(b, &v, 8);
}

static void bstr(struct buf *b, const char *s)
{
	bu32(b, strlen(s));
	bput(b, s, strlen(s));
}

/* What came from the host: rx.p[rx_at, rx.len) is not used yet (it came with the frame before it). */
static __thread struct buf rx;
static __thread size_t rx_at;

/*
 * The connection to the host is gone (err: why, 0 for an orderly close):
 * the host ended the program (its machine stopped, or it was killed
 * there), or this machine was restored from a snapshot, which keeps no
 * running WASI program (the kernel resets every vsock connection the host
 * does not keep).
 */
static void lost(int err)
{
	/* A wasm thread's connection ends this thread only: the host closes it when that thread returned, and the program's decides the rest. */
	if (thread_conn) {
		close(sock);
		free(rx.p);
		rx = (struct buf){ 0 };
		pthread_exit(NULL);
	}
	if (err)
		fprintf(stderr, "kwwasi: lost the connection to the host (%s): the host ended the program, "
			"or the machine was restored from a snapshot, which does not keep running WASI programs\n", strerror(err));
	else
		fprintf(stderr, "kwwasi: the host closed the connection\n");
	exit(126);
}

/* Has the host sent more than the frames taken so far? */
static int rx_pending(void)
{
	return rx_at < rx.len;
}

/* Read from the host until rx holds `want` bytes, taking whatever else has come too; -1 at the connection's end (errno, 0 for an orderly close). */
static int rx_fill(size_t want)
{
	breserve(&rx, want > RX_MIN ? want : RX_MIN);
	while (rx.len < want) {
		ssize_t r = recv(sock, rx.p + rx.len, rx.cap - rx.len, 0);

		if (r < 0 && errno == EINTR)
			continue;
		if (r == 0)
			errno = 0; /* an orderly close */
		if (r <= 0)
			return -1;
		rx.len += r;
	}
	return 0;
}

/* The program ended on the host (an EXIT frame's payload): its message to stderr, its status. */
static void host_exit(const uint8_t *payload, uint32_t len)
{
	uint32_t code = 1;

	if (len >= 4)
		memcpy(&code, payload, 4);
	if (len > 4)
		fprintf(stderr, "%.*s\n", (int)(len - 4), payload + 4);
	exit(code & 0xff);
}

/* The next frame from the host: op and payload length in h, and its payload (valid until the next call). */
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
		fprintf(stderr, "kwwasi: oversized frame from the host\n");
		exit(126);
	}
	if (rx_fill(HDR + h[1]))
		lost(errno);
	rx_at = HDR + h[1];
	return rx.p + HDR;
}

/*
 * A send to the host failed (err). When the host ended the program while
 * a request was in flight (its worker failed), it sent EXIT and then shut
 * the connection: exit as it said. Else the connection is lost.
 */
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
		rx.len += r;
	}
	lost(err);
}

/* Set when the host sent a frame while a request was in flight (wait_ready()): that request gets no reply. */
static __thread int host_spoke;

/*
 * Before an operation that may block for long (a read or write of a
 * blocking pipe, tty or socket), wait for fd and the connection together,
 * so that a program whose host went away does not keep this process
 * waiting on its stdin. The host sends nothing while a request is in
 * flight, except EXIT for a program that ended there. Returns 0 to go on
 * with the operation, -1 to drop the request (host_spoke).
 */
static int wait_ready(int fd, short events)
{
	struct pollfd p[2] = { { .fd = fd, .events = events }, { .fd = sock, .events = POLLIN } };
	int fl = fcntl(fd, F_GETFL);

	if (fl < 0 || (fl & O_NONBLOCK))
		return 0;
	/* It came with the request (recv_frame() takes what has arrived). */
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

/*
 * What a read or write of a program's descriptor can do, for may_block():
 * not known yet, it cannot block, it may, or it may and the descriptor is
 * a socket (written with send(), below). A descriptor's file never changes,
 * so this is kept until the program closes or replaces it.
 */
enum { KIND_UNKNOWN, KIND_NEVER, KIND_MAY, KIND_SOCK };
#define KINDS 512 /* kwwasi's own descriptors are at 512 and above */
static uint8_t kind[KINDS];

static void forget_kind(int fd)
{
	if (fd >= 0 && fd < KINDS)
		kind[fd] = KIND_UNKNOWN;
}

/*
 * Can a read or write of fd block for long, so that wait_ready() must
 * watch the connection meanwhile? Not for a directory, /dev/null, zero,
 * full or urandom, or a regular file on a file system whose files are
 * always ready (poll() reports them so at once, which is all wait_ready()
 * would see); a regular file elsewhere (procfs's kmsg, tracefs's
 * trace_pipe, FUSE) may, as may pipes, ttys, sockets and other devices.
 */
static int fd_kind(int fd)
{
	struct stat st;
	struct statfs fs;
	int k = KIND_MAY;

	if (fd >= 0 && fd < KINDS && kind[fd])
		return kind[fd];
	if (fstat(fd, &st) < 0)
		return KIND_MAY; /* wait_ready() and the operation report it */
	if (S_ISSOCK(st.st_mode)) {
		k = KIND_SOCK;
	} else if (S_ISDIR(st.st_mode)) {
		k = KIND_NEVER;
	} else if (S_ISCHR(st.st_mode)) {
		/* drivers/char/mem.c: 3 null, 5 zero, 7 full, 9 urandom (not 8 random, 11 kmsg) */
		unsigned int mi = minor(st.st_rdev);

		if (major(st.st_rdev) == 1 && (mi == 3 || mi == 5 || mi == 7 || mi == 9))
			k = KIND_NEVER;
	} else if (S_ISREG(st.st_mode) && fstatfs(fd, &fs) == 0) {
		switch ((unsigned long)fs.f_type) {
		case 0x01021994: /* tmpfs */
		case 0x858458f6: /* ramfs (the initramfs) */
		case 0x0000ef53: /* ext2, ext3, ext4 */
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
	if (fd >= 0 && fd < KINDS)
		kind[fd] = k;
	return k;
}

static int may_block(int fd)
{
	return fd_kind(fd) != KIND_NEVER;
}

static void send_all(const void *p, size_t n)
{
	const uint8_t *c = p;

	while (n) {
		ssize_t w = send(sock, c, n, MSG_NOSIGNAL);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			send_failed(w < 0 ? errno : 0);
		c += w;
		n -= w;
	}
}

/* Start a frame in b: room for its header, which send_frame() fills in. */
static void bframe(struct buf *b)
{
	b->len = 0;
	bspace(b, HDR);
}

/* Send the frame begun in b with bframe(), header and payload with one send(). */
static void send_frame(uint32_t op, struct buf *b)
{
	uint32_t h[2] = { op, b->len - HDR };

	memcpy(b->p, h, HDR);
	send_all(b->p, b->len);
}

/* A request's payload, read front to back. */
struct req {
	const uint8_t *p, *end;
	int bad;
};

static uint32_t ru32(struct req *r)
{
	uint32_t v = 0;

	if (r->end - r->p < 4) {
		r->bad = 1;
		return 0;
	}
	memcpy(&v, r->p, 4);
	r->p += 4;
	return v;
}

static uint64_t ru64(struct req *r)
{
	uint64_t v = 0;

	if (r->end - r->p < 8) {
		r->bad = 1;
		return 0;
	}
	memcpy(&v, r->p, 8);
	r->p += 8;
	return v;
}

/* A string as a NUL-terminated copy (freed with the request). */
static char *rstr(struct req *r, char **owned)
{
	uint32_t n = ru32(r);
	char *s;

	if (r->bad || (size_t)(r->end - r->p) < n) {
		r->bad = 1;
		return "";
	}
	s = malloc(n + 1);
	memcpy(s, r->p, n);
	s[n] = 0;
	r->p += n;
	for (int i = 0; i < 2; i++)
		if (!owned[i]) {
			owned[i] = s;
			break;
		}
	return s;
}

/* The rest of the payload as a NUL-terminated path. */
static char *rrest(struct req *r, char **owned)
{
	size_t n = r->end - r->p;
	char *s = malloc(n + 1);

	memcpy(s, r->p, n);
	s[n] = 0;
	r->p = r->end;
	for (int i = 0; i < 2; i++)
		if (!owned[i]) {
			owned[i] = s;
			break;
		}
	return s;
}

static void put_stat(struct buf *b, const struct stat *st)
{
	bu64(b, st->st_dev);
	bu64(b, st->st_ino);
	bu64(b, st->st_nlink);
	bu64(b, st->st_size);
	bu64(b, (uint64_t)st->st_atim.tv_sec * 1000000000u + st->st_atim.tv_nsec);
	bu64(b, (uint64_t)st->st_mtim.tv_sec * 1000000000u + st->st_mtim.tv_nsec);
	bu64(b, (uint64_t)st->st_ctim.tv_sec * 1000000000u + st->st_ctim.tv_nsec);
	bu32(b, st->st_mode);
}

/*
 * Open flags cross the connection with their asm-generic values, whatever
 * the guest's architecture uses (arm64 has its own O_DIRECTORY and
 * O_NOFOLLOW). The access mode is the low two bits everywhere.
 */
static const struct { int wire, flag; } open_flags[] = {
	{ 0x40, O_CREAT }, { 0x80, O_EXCL }, { 0x200, O_TRUNC }, { 0x400, O_APPEND },
	{ 0x800, O_NONBLOCK }, { 0x1000, O_DSYNC }, { 0x101000, O_SYNC },
	{ 0x10000, O_DIRECTORY }, { 0x20000, O_NOFOLLOW },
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

static const struct { int wire, flag; } wali_open_flags[] = {
	{ 0x40, O_CREAT }, { 0x80, O_EXCL }, { 0x100, O_NOCTTY }, { 0x200, O_TRUNC },
	{ 0x400, O_APPEND }, { 0x800, O_NONBLOCK }, { 0x1000, O_DSYNC }, { 0x2000, O_ASYNC },
	{ 0x4000, O_DIRECT }, { 0x8000, O_LARGEFILE }, { 0x10000, O_DIRECTORY }, { 0x20000, O_NOFOLLOW },
	{ 0x40000, O_NOATIME }, { 0x80000, O_CLOEXEC }, { 0x101000, O_SYNC }, { 0x200000, O_PATH },
};

static int wali_flags_from_wire(int wire)
{
	int fl = wire & O_ACCMODE;

	for (size_t i = 0; i < sizeof(wali_open_flags) / sizeof(*wali_open_flags); i++)
		if ((wire & wali_open_flags[i].wire) == wali_open_flags[i].wire)
			fl |= wali_open_flags[i].flag;
	return fl;
}

static int wali_flags_to_wire(int fl)
{
	int wire = fl & O_ACCMODE;

	for (size_t i = 0; i < sizeof(wali_open_flags) / sizeof(*wali_open_flags); i++)
		if ((fl & wali_open_flags[i].flag) == wali_open_flags[i].flag)
			wire |= wali_open_flags[i].wire;
	return wire;
}

/* Pack Linux stat into WALI's 144-byte x86-64 struct kstat layout. */
static void put_wali_kstat(struct buf *b, const struct stat *st)
{
	bu64(b, (uint64_t)st->st_dev);
	bu64(b, (uint64_t)st->st_ino);
	bu64(b, (uint64_t)st->st_nlink);
	bu32(b, (uint32_t)st->st_mode);
	bu32(b, (uint32_t)st->st_uid);
	bu32(b, (uint32_t)st->st_gid);
	bu32(b, 0);
	bu64(b, (uint64_t)st->st_rdev);
	bu64(b, (uint64_t)st->st_size);
	bu64(b, (uint64_t)st->st_blksize);
	bu64(b, (uint64_t)st->st_blocks);
	bu64(b, (uint64_t)st->st_atim.tv_sec);
	bu64(b, (uint64_t)st->st_atim.tv_nsec);
	bu64(b, (uint64_t)st->st_mtim.tv_sec);
	bu64(b, (uint64_t)st->st_mtim.tv_nsec);
	bu64(b, (uint64_t)st->st_ctim.tv_sec);
	bu64(b, (uint64_t)st->st_ctim.tv_nsec);
	bu64(b, 0);
	bu64(b, 0);
	bu64(b, 0);
}

/* Pack Linux statfs into WALI's 120-byte 64-bit struct statfs layout. */
static void put_wali_statfs(struct buf *b, const struct statfs *sf)
{
	bu64(b, (uint64_t)sf->f_type);
	bu64(b, (uint64_t)sf->f_bsize);
	bu64(b, (uint64_t)sf->f_blocks);
	bu64(b, (uint64_t)sf->f_bfree);
	bu64(b, (uint64_t)sf->f_bavail);
	bu64(b, (uint64_t)sf->f_files);
	bu64(b, (uint64_t)sf->f_ffree);
	bput(b, &sf->f_fsid, 8);
	bu64(b, (uint64_t)sf->f_namelen);
	bu64(b, (uint64_t)sf->f_frsize);
	bu64(b, (uint64_t)sf->f_flags);
	bu64(b, 0);
	bu64(b, 0);
	bu64(b, 0);
	bu64(b, 0);
}

static uint8_t wasi_type(unsigned char d_type)
{
	switch (d_type) {
	case DT_BLK: return 1;
	case DT_CHR: return 2;
	case DT_DIR: return 3;
	case DT_REG: return 4;
	case DT_SOCK: return 6;
	case DT_LNK: return 7;
	default: return 0;
	}
}

struct linux_dirent64 {
	uint64_t d_ino;
	int64_t d_off;
	unsigned short d_reclen;
	unsigned char d_type;
	char d_name[];
};

/* fd_readdir: entries from `cookie` on, as WASI dirents, cut at `len`. */
#define RAW 32768
static int do_readdir(int fd, uint32_t len, uint64_t cookie, struct buf *out)
{
	static __thread char *raw;
	size_t start = out->len;

	if (!raw && !(raw = malloc(RAW)))
		return ENOMEM;

	if (lseek(fd, cookie, SEEK_SET) < 0)
		return errno;
	while (out->len - start < len) {
		long n = syscall(SYS_getdents64, fd, raw, RAW);

		if (n < 0)
			return errno;
		if (n == 0)
			break;
		for (long at = 0; at < n && out->len - start < len;) {
			struct linux_dirent64 *d = (void *)(raw + at);
			size_t nl = strlen(d->d_name), room = len - (out->len - start);
			uint8_t ent[24] = { 0 };
			uint64_t next = d->d_off;
			uint32_t nl32 = nl;

			memcpy(ent, &next, 8);
			memcpy(ent + 8, &d->d_ino, 8);
			memcpy(ent + 16, &nl32, 4);
			ent[20] = wasi_type(d->d_type);
			bput(out, ent, room < 24 ? room : 24);
			room = len - (out->len - start);
			bput(out, d->d_name, room < nl ? room : nl);
			at += d->d_reclen;
		}
	}
	return 0;
}

static struct timespec ts_of(int64_t ns)
{
	if (ns == -1)
		return (struct timespec){ .tv_nsec = UTIME_NOW };
	if (ns == -2)
		return (struct timespec){ .tv_nsec = UTIME_OMIT };
	return (struct timespec){ .tv_sec = ns / 1000000000, .tv_nsec = ns % 1000000000 };
}

/* The module, kept open (above the program's descriptors) until the host has it; its path and size. */
static int mod_fd = -1;
static const char *mod_path;
static uint64_t mod_size;

/* The module's identity (see the top). */
static void put_identity(struct buf *b, const struct stat *st, uint64_t flags)
{
	bu64(b, (uint64_t)st->st_size);
	bu64(b, st->st_dev);
	bu64(b, st->st_ino);
	bu64(b, (uint64_t)st->st_mtim.tv_sec * 1000000000u + st->st_mtim.tv_nsec);
	bu64(b, (uint64_t)st->st_ctim.tv_sec * 1000000000u + st->st_ctim.tv_nsec);
	bu64(b, flags);
}

/* MODULE asked for the module (fd, `size` bytes as START said): DATA pieces, then END. */
static void send_module(int fd, const char *path, uint64_t size)
{
	static uint8_t piece[HDR + CHUNK];
	struct buf end = { 0 };
	struct stat st;

	for (uint64_t at = 0; at < size;) {
		size_t want = size - at < CHUNK ? size - at : CHUNK;
		ssize_t n = pread(fd, piece + HDR, want, (off_t)at);
		uint32_t h[2] = { OP_DATA, n };

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			if (!n)
				errno = ESTALE; /* shorter than when it was opened */
			die(path);
		}
		memcpy(piece, h, HDR);
		send_all(piece, HDR + n);
		at += n;
	}
	if (fstat(fd, &st) < 0)
		die(path);
	bframe(&end);
	put_identity(&end, &st, 0);
	send_frame(OP_END, &end);
	free(end.p);
}

/* Does the first n bytes of path name something under dirfd (not following a last symlink)? */
static int exists(int dirfd, const char *path, size_t n)
{
	char p[4096];
	struct stat st;

	if (n >= sizeof(p))
		return 0;
	memcpy(p, path, n);
	p[n] = 0;
	return fstatat(dirfd, n ? p : ".", &st, AT_SYMLINK_NOFOLLOW) == 0;
}

/*
 * The directory a path on dirfd is resolved from (see the top): dirfd
 * itself, or for the program's "/" (virt_fd), AT_FDCWD or root_fd.
 * `creating`: the path names a new entry (O_CREAT, mkdir, a link's or
 * rename's new name).
 */
static int resolve(int dirfd, const char *path, int creating)
{
	size_t x, n, d;
	int c, r, use;

	if (dirfd != virt_fd || virt_fd < 0)
		return dirfd;
	if (path[0] == '/')
		return root_fd;
	if (strict_cwd || !path[0] || !strcmp(path, ".") || !strcmp(path, "..") || !strncmp(path, "./", 2) || !strncmp(path, "../", 3))
		return AT_FDCWD;
	x = strcspn(path, "/");
	c = exists(AT_FDCWD, path, x);
	r = exists(root_fd, path, x);
	if (!c && !r)
		return AT_FDCWD;
	n = strlen(path);
	while (n > x && path[n - 1] == '/')
		n--;
	if (c != r) {
		use = c ? AT_FDCWD : root_fd;
		/* Only a new entry named like one in "/" ("mkdir lib") may have meant the cwd. */
		if (!creating || c || n > x)
			return use;
	} else {
		/* Both have it: where the whole path, else its parent, exists in only one. */
		int fc = exists(AT_FDCWD, path, n), fr = exists(root_fd, path, n);

		if (fc == fr && !fc) {
			for (d = n; d > x && path[d - 1] != '/'; d--)
				;
			while (d > x && path[d - 1] == '/')
				d--;
			fc = exists(AT_FDCWD, path, d);
			fr = exists(root_fd, path, d);
		}
		use = fc != fr ? (fc ? AT_FDCWD : root_fd) : prefer_root ? root_fd : AT_FDCWD;
	}
	if (warn_collision) {
		warn_collision = 0;
		fprintf(stderr, "kwwasi: warning: \"%s\" may mean ./%s or /%s (a WASI program cannot say which); used %s%s. "
			"KWWASI_CWD=auto, root, cwd or off chooses and silences this\n", path, path, path, use == AT_FDCWD ? "./" : "/", path);
	}
	return use;
}

/* Helpers for kw_posix extended requests. */
static int mkdir_p(const char *path, mode_t mode)
{
	char tmp[PATH_MAX];
	size_t n = strlen(path);

	if (!n || n >= sizeof(tmp))
		return ENAMETOOLONG;
	memcpy(tmp, path, n + 1);
	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = 0;
			if (mkdir(tmp, mode) < 0 && errno != EEXIST)
				return errno;
			*p = '/';
		}
	}
	if (mkdir(tmp, mode) < 0 && errno != EEXIST)
		return errno;
	return 0;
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
	int err = 0;

	while (!err && (de = readdir(d))) {
		char child[PATH_MAX];

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >= (int)sizeof(child)) {
			err = ENAMETOOLONG;
			break;
		}
		err = rm_recursive(child);
	}
	closedir(d);
	if (err)
		return err;
	return rmdir(path) < 0 ? errno : 0;
}

static int parse_sockaddr(uint32_t family, uint16_t port, const char *addr,
			  struct sockaddr_storage *ss, socklen_t *slen)
{
	memset(ss, 0, sizeof(*ss));
	if (family == 2) { /* AF_INET */
		struct sockaddr_in *in = (struct sockaddr_in *)ss;

		in->sin_family = AF_INET;
		in->sin_port = htons(port);
		if (!*addr || !strcmp(addr, "0.0.0.0")) {
			in->sin_addr.s_addr = htonl(INADDR_ANY);
		} else if (inet_pton(AF_INET, addr, &in->sin_addr) != 1) {
			return EINVAL;
		}
		*slen = sizeof(*in);
		return 0;
	}
	if (family == 10) { /* AF_INET6 */
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ss;

		in6->sin6_family = AF_INET6;
		in6->sin6_port = htons(port);
		if (!*addr || !strcmp(addr, "::")) {
			in6->sin6_addr = in6addr_any;
		} else if (inet_pton(AF_INET6, addr, &in6->sin6_addr) != 1) {
			return EINVAL;
		}
		*slen = sizeof(*in6);
		return 0;
	}
	if (family == 1) { /* AF_UNIX */
		struct sockaddr_un *un = (struct sockaddr_un *)ss;
		size_t n = strlen(addr);

		if (n >= sizeof(un->sun_path))
			return ENAMETOOLONG;
		un->sun_family = AF_UNIX;
		memcpy(un->sun_path, addr, n + 1);
		*slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + 1);
		return 0;
	}
	return EAFNOSUPPORT;
}

static void put_sockaddr(struct buf *out, const struct sockaddr_storage *ss)
{
	char ip[INET6_ADDRSTRLEN] = "";
	uint16_t fam = 0, port = 0;

	if (ss->ss_family == AF_INET) {
		const struct sockaddr_in *in = (const struct sockaddr_in *)ss;

		fam = 2;
		port = ntohs(in->sin_port);
		inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip));
	} else if (ss->ss_family == AF_INET6) {
		const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)ss;

		fam = 10;
		port = ntohs(in6->sin6_port);
		inet_ntop(AF_INET6, &in6->sin6_addr, ip, sizeof(ip));
	} else if (ss->ss_family == AF_UNIX) {
		const struct sockaddr_un *un = (const struct sockaddr_un *)ss;

		fam = 1;
		bu32(out, ((uint32_t)port << 16) | fam);
		bstr(out, un->sun_path);
		return;
	}
	bu32(out, ((uint32_t)port << 16) | fam);
	bstr(out, ip);
}

static char *rstr_alloc(struct req *r)
{
	uint32_t n = ru32(r);
	char *s;

	if (r->bad || (size_t)(r->end - r->p) < n) {
		r->bad = 1;
		return NULL;
	}
	s = malloc(n + 1);
	if (!s) {
		r->bad = 1;
		return NULL;
	}
	memcpy(s, r->p, n);
	s[n] = 0;
	r->p += n;
	return s;
}

static int spawn_thread(uint32_t arg, int *tid);

/* One request; the result goes to `out` (after the errno word). */
static int serve(uint32_t op, struct req *r, struct buf *out)
{
	char *owned[2] = { 0 };
	int e = 0;

#define SYS(x) do { if ((x) < 0) e = errno; } while (0)
	switch (op) {
	case R_READ:
	case R_PREAD: {
		int fd = ru32(r);
		uint32_t len = ru32(r);
		uint64_t off = op == R_PREAD ? ru64(r) : 0;
		ssize_t n;

		if (r->bad)
			return EINVAL;
		if (len > MAX_FRAME / 2)
			len = MAX_FRAME / 2;
		if (op == R_READ && may_block(fd) && wait_ready(fd, POLLIN))
			return 0;
		void *p = bspace(out, len);
		do
			n = op == R_PREAD ? pread(fd, p, len, off) : read(fd, p, len);
		while (n < 0 && errno == EINTR);
		out->len -= len - (n > 0 ? n : 0);
		if (n < 0)
			e = errno;
		break;
	}
	case R_WRITE:
	case R_PWRITE: {
		int fd = ru32(r);
		uint64_t off = op == R_PWRITE ? ru64(r) : 0;
		int k = op == R_WRITE && !r->bad ? fd_kind(fd) : KIND_NEVER;
		ssize_t n;

		if (r->bad)
			return EINVAL;
		if (k != KIND_NEVER && wait_ready(fd, POLLOUT))
			return 0;
		/* A socket whose peer went away: EPIPE, not SIGPIPE (see the top). */
		do
			n = op == R_PWRITE ? pwrite(fd, r->p, r->end - r->p, off) :
				k == KIND_SOCK ? send(fd, r->p, r->end - r->p, MSG_NOSIGNAL) : write(fd, r->p, r->end - r->p);
		while (n < 0 && errno == EINTR);
		if (n < 0)
			e = errno;
		else
			bu32(out, n);
		break;
	}
	case R_SEEK: {
		int fd = ru32(r), whence = ru32(r);
		off_t pos = lseek(fd, (int64_t)ru64(r), whence);

		if (pos < 0)
			e = errno;
		else
			bu64(out, pos);
		break;
	}
	case R_CLOSE: {
		int fd = ru32(r);

		SYS(close(fd));
		forget_kind(fd);
		if (!e && fd == virt_fd)
			virt_fd = -1;
		break;
	}
	case R_FSTAT:
	case R_FDSTAT: {
		int fd = ru32(r), fl;
		struct stat st;

		if (fstat(fd, &st) < 0 || (fl = fcntl(fd, F_GETFL)) < 0) {
			e = errno;
			break;
		}
		if (op == R_FSTAT) {
			put_stat(out, &st);
		} else {
			int type = 0;
			socklen_t tl = sizeof(type);

			if (S_ISSOCK(st.st_mode) && getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) < 0)
				type = 0;
			bu32(out, st.st_mode);
			bu32(out, flags_to_wire(fl));
			bu32(out, isatty(fd));
			bu32(out, type);
		}
		break;
	}
	case R_SETFL: {
		int fd = ru32(r), fl = flags_from_wire(ru32(r)), cur = fcntl(fd, F_GETFL);

		if (cur < 0)
			e = errno;
		/* Linux cannot change O_DSYNC or O_SYNC after open (F_SETFL ignores them): another state than the descriptor's fails rather than pretend. */
		else if ((fl & (O_DSYNC | O_SYNC)) != (cur & (O_DSYNC | O_SYNC)))
			e = EOPNOTSUPP;
		else
			SYS(fcntl(fd, F_SETFL, (cur & ~(O_APPEND | O_NONBLOCK)) | (fl & (O_APPEND | O_NONBLOCK))));
		break;
	}
	case R_OPENAT: {
		int dirfd = ru32(r), fl = flags_from_wire(ru32(r)), fd;
		char *path = rrest(r, owned);

		fd = openat(resolve(dirfd, path, fl & O_CREAT), path, fl, 0666);
		if (fd < 0) {
			e = errno;
		} else {
			forget_kind(fd);
			bu32(out, fd);
		}
		break;
	}
	case R_STATAT: {
		int dirfd = ru32(r), fl = ru32(r);
		char *path = rrest(r, owned);
		struct stat st;

		if (fstatat(resolve(dirfd, path, 0), path, &st, fl & AT_SYMLINK_NOFOLLOW) < 0)
			e = errno;
		else
			put_stat(out, &st);
		break;
	}
	case R_READDIR: {
		int fd = ru32(r);
		uint32_t len = ru32(r);
		uint64_t cookie = ru64(r);

		if (len > MAX_FRAME / 2)
			len = MAX_FRAME / 2;
		e = r->bad ? EINVAL : do_readdir(fd, len, cookie, out);
		break;
	}
	case R_MKDIRAT: {
		int dirfd = ru32(r);

		char *path = rrest(r, owned);

		SYS(mkdirat(resolve(dirfd, path, 1), path, 0777));
		break;
	}
	case R_UNLINKAT: {
		int dirfd = ru32(r), fl = ru32(r);

		char *path = rrest(r, owned);

		SYS(unlinkat(resolve(dirfd, path, 0), path, fl & AT_REMOVEDIR));
		break;
	}
	case R_RENAMEAT: {
		int a = ru32(r), b = ru32(r);
		char *from = rstr(r, owned), *to = rstr(r, owned);

		SYS(renameat(resolve(a, from, 0), from, resolve(b, to, 1), to));
		break;
	}
	case R_READLINKAT: {
		int dirfd = ru32(r);
		char *path = rrest(r, owned), tmp[4096];
		ssize_t n = readlinkat(resolve(dirfd, path, 0), path, tmp, sizeof(tmp));

		if (n < 0)
			e = errno;
		else
			bput(out, tmp, n);
		break;
	}
	case R_SYMLINKAT: {
		int dirfd = ru32(r);
		char *target = rstr(r, owned), *path = rstr(r, owned);

		SYS(symlinkat(target, resolve(dirfd, path, 1), path));
		break;
	}
	case R_FTRUNCATE: {
		int fd = ru32(r);

		SYS(ftruncate(fd, ru64(r)));
		break;
	}
	case R_FSYNC: {
		int fd = ru32(r);

		SYS(ru32(r) ? fdatasync(fd) : fsync(fd));
		break;
	}
	case R_UTIMENS: {
		int dirfd = ru32(r), fl = ru32(r);
		struct timespec ts[2];

		ts[0] = ts_of(ru64(r));
		ts[1] = ts_of(ru64(r));
		char *path = rrest(r, owned);

		if (*path)
			SYS(utimensat(resolve(dirfd, path, 0), path, ts, fl & AT_SYMLINK_NOFOLLOW));
		else
			SYS(futimens(dirfd, ts));
		break;
	}
	case R_LINKAT: {
		int a = ru32(r), b = ru32(r), fl = ru32(r);
		char *from = rstr(r, owned), *to = rstr(r, owned);

		SYS(linkat(resolve(a, from, 0), from, resolve(b, to, 1), to, fl & AT_SYMLINK_FOLLOW));
		break;
	}
	case R_POLL: {
		int timeout = ru32(r);
		uint32_t n = ru32(r);
		struct pollfd *p;

		if (r->bad || n > 4096)
			return EINVAL;
		/* The connection last: see wait_ready(). */
		p = calloc(n + 1, sizeof(*p));
		for (uint32_t i = 0; i < n; i++) {
			p[i].fd = ru32(r);
			p[i].events = ru32(r);
		}
		p[n].fd = sock;
		p[n].events = POLLIN;
		/* It came with the request (recv_frame() takes what has arrived). */
		if (rx_pending())
			host_spoke = 1;
		while (!host_spoke) {
			int k = poll(p, n + 1, timeout);

			if (k < 0) {
				e = errno;
				break;
			}
			if (p[n].revents) {
				char c;
				ssize_t got = recv(sock, &c, 1, MSG_PEEK | MSG_DONTWAIT);

				if (got > 0) {
					host_spoke = 1;
					break;
				}
				if (got < 0 && (errno == EAGAIN || errno == EINTR)) {
					p[n].revents = 0;
					if (k == 1)
						continue;
				} else {
					lost(got < 0 ? errno : 0);
				}
			}
			for (uint32_t i = 0; i < n; i++)
				bu32(out, p[i].revents);
			break;
		}
		free(p);
		break;
	}
	case R_RENUMBER: {
		int from = ru32(r), to = ru32(r);

		if (dup2(from, to) < 0) {
			e = errno;
		} else if (from != to) {
			forget_kind(from);
			forget_kind(to);
			close(from);
			virt_fd = from == virt_fd ? to : to == virt_fd ? -1 : virt_fd;
		}
		break;
	}
	case R_ACCEPT: {
		int fd = ru32(r), fl = flags_from_wire(ru32(r)), nfd;

		if (r->bad)
			return EINVAL;
		if (may_block(fd) && wait_ready(fd, POLLIN))
			return 0;
		do
			nfd = accept4(fd, NULL, NULL, fl & O_NONBLOCK ? SOCK_NONBLOCK : 0);
		while (nfd < 0 && errno == EINTR);
		if (nfd < 0) {
			e = errno;
		} else {
			forget_kind(nfd);
			bu32(out, nfd);
		}
		break;
	}
	case R_RECV: {
		int fd = ru32(r);
		uint32_t len = ru32(r), fl = ru32(r), ro = 0;
		size_t at = out->len, got = 0;

		if (r->bad)
			return EINVAL;
		if (len > MAX_FRAME / 2)
			len = MAX_FRAME / 2;
		bspace(out, 4 + len);
		/* WAITALL without PEEK goes on until len, the peer's end or an error, waiting as a read does each time. */
		for (;;) {
			struct iovec iov = { out->p + at + 4 + got, len - got };
			struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1 };
			ssize_t n;

			if (may_block(fd) && wait_ready(fd, POLLIN))
				return 0;
			n = recvmsg(fd, &m, fl & 1 ? MSG_PEEK | (fl & 2 ? MSG_WAITALL : 0) : 0);
			if (n < 0 && errno == EINTR)
				continue;
			if (n < 0) {
				if (!got)
					e = errno;
				break;
			}
			got += n;
			if (m.msg_flags & MSG_TRUNC)
				ro |= 1;
			if (!n || !(fl & 2) || (fl & 1) || got >= len)
				break;
		}
		out->len = at + 4 + got;
		memcpy(out->p + at, &ro, 4);
		break;
	}
	case R_SEND: {
		int fd = ru32(r);
		ssize_t n;

		ru32(r); /* siflags: none defined */
		if (r->bad)
			return EINVAL;
		if (may_block(fd) && wait_ready(fd, POLLOUT))
			return 0;
		do
			n = send(fd, r->p, r->end - r->p, MSG_NOSIGNAL);
		while (n < 0 && errno == EINTR);
		if (n < 0)
			e = errno;
		else
			bu32(out, n);
		break;
	}
	case R_SHUTDOWN: {
		int fd = ru32(r);
		uint32_t how = ru32(r);

		if (r->bad || !how || how > 3)
			return EINVAL;
		SYS(shutdown(fd, how == 1 ? SHUT_RD : how == 2 ? SHUT_WR : SHUT_RDWR));
		break;
	}
	case R_ALLOCATE: {
		int fd = ru32(r);
		int64_t off = ru64(r), len = ru64(r);

		if (r->bad)
			return EINVAL;
		/* posix_fallocate() is fallocate() mode 0 (musl's falls back to nothing; zig 0.16's returns -1, not the error). */
		SYS(fallocate(fd, 0, off, len));
		break;
	}
	case R_SPAWN: {
		uint32_t arg = ru32(r);
		int tid = 0;

		if (r->bad)
			return EINVAL;
		e = spawn_thread(arg, &tid);
		if (!e)
			bu32(out, tid);
		break;
	}
	case R_GETCWD: {
		char tmp[PATH_MAX];

		if (!getcwd(tmp, sizeof(tmp)))
			e = errno;
		else
			bput(out, tmp, strlen(tmp));
		break;
	}
	case R_CHDIR: {
		char *path = rrest(r, owned);

		SYS(chdir(path));
		break;
	}
	case R_GETIDS: {
		bu32(out, getpid());
		bu32(out, getppid());
		bu32(out, getuid());
		bu32(out, getgid());
		bu32(out, geteuid());
		bu32(out, getegid());
		break;
	}
	case R_READFILE: {
		uint32_t max_len = ru32(r);
		char *path = rrest(r, owned);
		int fd = open(path, O_RDONLY | O_CLOEXEC);

		if (fd < 0) {
			e = errno;
			break;
		}
		struct stat st;
		size_t cap = max_len ? max_len : (MAX_FRAME / 2);

		if (cap > MAX_FRAME / 2)
			cap = MAX_FRAME / 2;
		size_t guess = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 && (uint64_t)st.st_size <= cap)
			? (size_t)st.st_size : 4096;
		if (guess > cap)
			guess = cap;
		size_t at = out->len;

		bu32(out, 0);
		size_t got = 0;

		for (;;) {
			size_t chunk = guess > got ? guess - got : 4096;

			if (got + chunk > cap)
				chunk = cap - got;
			if (!chunk)
				break;
			void *dst = bspace(out, chunk);
			ssize_t n;

			do
				n = read(fd, dst, chunk);
			while (n < 0 && errno == EINTR);
			if (n < 0) {
				e = errno;
				out->len = at;
				break;
			}
			out->len -= chunk - (size_t)n;
			got += (size_t)n;
			if (n == 0)
				break;
		}
		close(fd);
		if (!e) {
			uint32_t tot = (uint32_t)got;

			memcpy(out->p + at, &tot, 4);
		}
		break;
	}
	case R_WRITEFILE: {
		int fl = flags_from_wire(ru32(r));
		mode_t mode = ru32(r);
		char *path = rstr(r, owned);

		if (r->bad)
			return EINVAL;
		int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC | fl, mode ? mode : 0666);

		if (fd < 0) {
			e = errno;
			break;
		}
		size_t total = (size_t)(r->end - r->p), sent = 0;

		while (sent < total) {
			ssize_t n = write(fd, r->p + sent, total - sent);

			if (n < 0 && errno == EINTR)
				continue;
			if (n < 0) {
				e = errno;
				break;
			}
			sent += (size_t)n;
		}
		close(fd);
		if (!e)
			bu32(out, (uint32_t)sent);
		break;
	}
	case R_STATPATH: {
		uint32_t follow = ru32(r);
		char *path = rrest(r, owned);
		struct stat st;

		if ((follow ? stat(path, &st) : lstat(path, &st)) < 0)
			e = errno;
		else
			put_stat(out, &st);
		break;
	}
	case R_REALPATH: {
		char *path = rrest(r, owned), tmp[PATH_MAX];

		if (!realpath(path, tmp))
			e = errno;
		else
			bput(out, tmp, strlen(tmp));
		break;
	}
	case R_READDIR_PATH: {
		char *path = rrest(r, owned);
		DIR *d = opendir(path);

		if (!d) {
			e = errno;
			break;
		}
		struct dirent *de;

		while ((de = readdir(d))) {
			size_t nl;

			if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
				continue;
			nl = strlen(de->d_name);
			if (nl > 65535)
				nl = 65535;
			uint8_t dt = wasi_type(de->d_type);
			uint16_t nl16 = (uint16_t)nl;

			bput(out, &dt, 1);
			bput(out, &nl16, 2);
			bput(out, de->d_name, nl);
		}
		closedir(d);
		break;
	}
	case R_OPEN_PATH: {
		int fl = flags_from_wire(ru32(r));
		mode_t mode = ru32(r);
		char *path = rrest(r, owned);
		int fd = open(path, fl, mode ? mode : 0666);

		if (fd < 0) {
			e = errno;
		} else {
			forget_kind(fd);
			bu32(out, fd);
		}
		break;
	}
	case R_MKDIR_PATH: {
		mode_t mode = ru32(r);
		uint32_t rec = ru32(r);
		char *path = rrest(r, owned);

		if (rec)
			e = mkdir_p(path, mode ? mode : 0777);
		else
			SYS(mkdir(path, mode ? mode : 0777));
		break;
	}
	case R_RM_PATH: {
		uint32_t fl = ru32(r);
		char *path = rrest(r, owned);

		if (fl & 2)
			e = rm_recursive(path);
		else if (fl & 1)
			SYS(rmdir(path));
		else
			SYS(unlink(path));
		break;
	}
	case R_RENAME_PATH: {
		char *from = rstr(r, owned), *to = rstr(r, owned);

		if (!r->bad)
			SYS(rename(from, to));
		break;
	}
	case R_SYMLINK_PATH: {
		char *target = rstr(r, owned), *linkpath = rstr(r, owned);

		if (!r->bad)
			SYS(symlink(target, linkpath));
		break;
	}
	case R_READLINK_PATH: {
		char *path = rrest(r, owned), tmp[PATH_MAX];
		ssize_t n = readlink(path, tmp, sizeof(tmp));

		if (n < 0)
			e = errno;
		else
			bput(out, tmp, n);
		break;
	}
	case R_CHMOD: {
		mode_t mode = ru32(r);
		char *path = rrest(r, owned);

		SYS(chmod(path, mode));
		break;
	}
	case R_ACCESS: {
		int mode = ru32(r);
		char *path = rrest(r, owned);

		SYS(access(path, mode));
		break;
	}
	case R_MKDTEMP: {
		char *path = rrest(r, owned);

		if (!mkdtemp(path))
			e = errno;
		else
			bput(out, path, strlen(path));
		break;
	}
	case R_PIPE2: {
		int fl = flags_from_wire(ru32(r)), fds[2];

		if (pipe2(fds, fl & O_NONBLOCK) < 0) {
			e = errno;
		} else {
			forget_kind(fds[0]);
			forget_kind(fds[1]);
			bu32(out, fds[0]);
			bu32(out, fds[1]);
		}
		break;
	}
	case R_DUP2: {
		int a = ru32(r), b = ru32(r);
		int res = dup2(a, b);

		if (res < 0) {
			e = errno;
		} else {
			forget_kind(res);
			bu32(out, res);
		}
		break;
	}
	case R_SOCK_OPEN: {
		uint32_t dom = ru32(r), typ = ru32(r), proto = ru32(r);
		int af = dom == 1 ? AF_UNIX : dom == 10 ? AF_INET6 : AF_INET;
		int st = ((typ & 0xff) == 2 ? SOCK_DGRAM : SOCK_STREAM) | (typ & O_NONBLOCK ? SOCK_NONBLOCK : 0);
		int s = socket(af, st, proto);

		if (s < 0) {
			e = errno;
		} else {
			forget_kind(s);
			bu32(out, s);
		}
		break;
	}
	case R_SOCK_CONNECT: {
		int fd = ru32(r);
		uint32_t fp = ru32(r);
		char *addr = rrest(r, owned);
		struct sockaddr_storage ss;
		socklen_t slen = 0;

		if (r->bad)
			return EINVAL;
		e = parse_sockaddr(fp & 0xffff, fp >> 16, addr, &ss, &slen);
		if (!e) {
			int rc;

			do
				rc = connect(fd, (struct sockaddr *)&ss, slen);
			while (rc < 0 && errno == EINTR);
			if (rc < 0)
				e = errno;
		}
		break;
	}
	case R_SOCK_BIND: {
		int fd = ru32(r);
		uint32_t fp = ru32(r);
		char *addr = rrest(r, owned);
		struct sockaddr_storage ss;
		socklen_t slen = 0;
		int one = 1;

		if (r->bad)
			return EINVAL;
		e = parse_sockaddr(fp & 0xffff, fp >> 16, addr, &ss, &slen);
		if (!e) {
			setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
			SYS(bind(fd, (struct sockaddr *)&ss, slen));
		}
		break;
	}
	case R_SOCK_LISTEN: {
		int fd = ru32(r), backlog = ru32(r);

		SYS(listen(fd, backlog > 0 ? backlog : 128));
		break;
	}
	case R_SOCK_ACCEPT_PEER: {
		int fd = ru32(r), fl = flags_from_wire(ru32(r)), nfd;
		struct sockaddr_storage ss;
		socklen_t slen = sizeof(ss);

		if (r->bad)
			return EINVAL;
		if (may_block(fd) && wait_ready(fd, POLLIN))
			return 0;
		do
			nfd = accept4(fd, (struct sockaddr *)&ss, &slen, fl & O_NONBLOCK ? SOCK_NONBLOCK : 0);
		while (nfd < 0 && errno == EINTR);
		if (nfd < 0) {
			e = errno;
		} else {
			forget_kind(nfd);
			bu32(out, nfd);
			put_sockaddr(out, &ss);
		}
		break;
	}
	case R_SOCK_GETSOCKNAME: {
		int fd = ru32(r), peer = ru32(r);
		struct sockaddr_storage ss;
		socklen_t slen = sizeof(ss);

		if ((peer ? getpeername(fd, (struct sockaddr *)&ss, &slen) : getsockname(fd, (struct sockaddr *)&ss, &slen)) < 0)
			e = errno;
		else
			put_sockaddr(out, &ss);
		break;
	}
	case R_DNS_LOOKUP: {
		uint32_t fam = ru32(r);
		char *host = rrest(r, owned);
		struct addrinfo hints = { 0 }, *res = NULL;

		hints.ai_family = fam == 4 ? AF_INET : fam == 6 ? AF_INET6 : AF_UNSPEC;
		hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) {
			e = ENOENT;
		} else {
			size_t at = out->len;
			uint32_t count = 0;

			bu32(out, 0);
			for (struct addrinfo *ai = res; ai && count < 16; ai = ai->ai_next) {
				char ip[INET6_ADDRSTRLEN];

				if (ai->ai_family == AF_INET) {
					inet_ntop(AF_INET, &((struct sockaddr_in *)ai->ai_addr)->sin_addr, ip, sizeof(ip));
					bu32(out, 4);
					bstr(out, ip);
					count++;
				} else if (ai->ai_family == AF_INET6) {
					inet_ntop(AF_INET6, &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr, ip, sizeof(ip));
					bu32(out, 6);
					bstr(out, ip);
					count++;
				}
			}
			memcpy(out->p + at, &count, 4);
			freeaddrinfo(res);
		}
		break;
	}
	case R_PROC_SPAWN: {
		uint32_t fl = ru32(r), argc = ru32(r), envc = ru32(r);
		char *exe = rstr_alloc(r), *cwd = rstr_alloc(r);
		char **cargv = NULL, **cenvp = NULL;
		extern char **environ;
		int pin[2] = { -1, -1 }, pout[2] = { -1, -1 }, perr[2] = { -1, -1 };
		int devnull = -1;
		pid_t pid = -1;
		char saved_cwd[PATH_MAX];
		int chd = 0;

		if (r->bad || argc == 0 || argc > 1024 || envc > 1024) {
			free(exe);
			free(cwd);
			return EINVAL;
		}
		cargv = calloc(argc + 1, sizeof(*cargv));
		for (uint32_t i = 0; i < argc; i++)
			cargv[i] = rstr_alloc(r);
		if (envc > 0) {
			cenvp = calloc(envc + 1, sizeof(*cenvp));
			for (uint32_t i = 0; i < envc; i++)
				cenvp[i] = rstr_alloc(r);
		}
		if (r->bad) {
			e = EINVAL;
			goto spawn_cleanup;
		}
		if ((fl & 1) && pipe2(pin, O_CLOEXEC) < 0) { e = errno; goto spawn_cleanup; }
		if ((fl & 2) && pipe2(pout, O_CLOEXEC) < 0) { e = errno; goto spawn_cleanup; }
		if ((fl & 4) && pipe2(perr, O_CLOEXEC) < 0) { e = errno; goto spawn_cleanup; }
		if (fl & (32 | 64 | 128)) {
			devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
			if (devnull < 0) { e = errno; goto spawn_cleanup; }
		}
		posix_spawn_file_actions_t fa;

		posix_spawn_file_actions_init(&fa);
		if (fl & 1) {
			posix_spawn_file_actions_adddup2(&fa, pin[0], 0);
			posix_spawn_file_actions_addclose(&fa, pin[0]);
			posix_spawn_file_actions_addclose(&fa, pin[1]);
		} else if (fl & 32) {
			posix_spawn_file_actions_adddup2(&fa, devnull, 0);
		}
		if (fl & 2) {
			posix_spawn_file_actions_adddup2(&fa, pout[1], 1);
			posix_spawn_file_actions_addclose(&fa, pout[0]);
			posix_spawn_file_actions_addclose(&fa, pout[1]);
		} else if (fl & 64) {
			posix_spawn_file_actions_adddup2(&fa, devnull, 1);
		}
		if (fl & 4) {
			posix_spawn_file_actions_adddup2(&fa, perr[1], 2);
			posix_spawn_file_actions_addclose(&fa, perr[0]);
			posix_spawn_file_actions_addclose(&fa, perr[1]);
		} else if (fl & 128) {
			posix_spawn_file_actions_adddup2(&fa, devnull, 2);
		}
		if (cwd && *cwd) {
			if (getcwd(saved_cwd, sizeof(saved_cwd)) && chdir(cwd) == 0)
				chd = 1;
			else {
				e = errno;
				posix_spawn_file_actions_destroy(&fa);
				goto spawn_cleanup;
			}
		}
		char **use_env = (envc > 0 || !(fl & 8)) ? (cenvp ? cenvp : (char *[]){ NULL }) : environ;

		e = (fl & 16) ? posix_spawnp(&pid, exe, &fa, NULL, cargv, use_env)
			      : posix_spawn(&pid, exe, &fa, NULL, cargv, use_env);
		posix_spawn_file_actions_destroy(&fa);
		if (chd)
			(void)chdir(saved_cwd);
		if (!e) {
			int r_in = -1, r_out = -1, r_err = -1;

			if (pin[0] >= 0) { close(pin[0]); pin[0] = -1; r_in = pin[1]; pin[1] = -1; forget_kind(r_in); }
			if (pout[1] >= 0) { close(pout[1]); pout[1] = -1; r_out = pout[0]; pout[0] = -1; forget_kind(r_out); }
			if (perr[1] >= 0) { close(perr[1]); perr[1] = -1; r_err = perr[0]; perr[0] = -1; forget_kind(r_err); }
			bu32(out, (uint32_t)pid);
			bu32(out, (uint32_t)r_in);
			bu32(out, (uint32_t)r_out);
			bu32(out, (uint32_t)r_err);
		}
	spawn_cleanup:
		if (pin[0] >= 0) close(pin[0]);
		if (pin[1] >= 0) close(pin[1]);
		if (pout[0] >= 0) close(pout[0]);
		if (pout[1] >= 0) close(pout[1]);
		if (perr[0] >= 0) close(perr[0]);
		if (perr[1] >= 0) close(perr[1]);
		if (devnull >= 0) close(devnull);
		free(exe);
		free(cwd);
		if (cargv) { for (uint32_t i = 0; i < argc; i++) free(cargv[i]); free(cargv); }
		if (cenvp) { for (uint32_t i = 0; i < envc; i++) free(cenvp[i]); free(cenvp); }
		break;
	}
	case R_PROC_WAITPID: {
		pid_t pid = (int32_t)ru32(r);
		int fl = (ru32(r) & 1) ? WNOHANG : 0, st = 0;
		pid_t got;

		do
			got = waitpid(pid, &st, fl);
		while (got < 0 && errno == EINTR);
		if (got < 0) {
			e = errno;
		} else {
			bu32(out, (uint32_t)got);
			bu32(out, (uint32_t)st);
		}
		break;
	}
	case R_PROC_KILL: {
		pid_t pid = (int32_t)ru32(r);
		int sig = (int32_t)ru32(r);

		SYS(kill(pid, sig));
		break;
	}
	case R_TTY_WINSIZE: {
		int fd = ru32(r);
		struct winsize ws = { 0 };

		if (ioctl(fd, TIOCGWINSZ, &ws) < 0)
			e = errno;
		else
			bu32(out, ((uint32_t)ws.ws_col << 16) | ws.ws_row);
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
	case R_WALI_STAT: {
		int dirfd = (int32_t)ru32(r);
		uint32_t fl = ru32(r);
		char *path = rrest(r, owned);
		struct stat st;

		if (fl == 0xffffffffu) {
			if (fstat(dirfd, &st) < 0)
				e = errno;
			else
				put_wali_kstat(out, &st);
		} else {
			int kfl = 0;

			if (fl & 0x100) kfl |= AT_SYMLINK_NOFOLLOW;
			if (fl & 0x1000) kfl |= AT_EMPTY_PATH;
			if (fstatat(dirfd, path, &st, kfl) < 0)
				e = errno;
			else
				put_wali_kstat(out, &st);
		}
		break;
	}
	case R_WALI_STATFS: {
		int fd = (int32_t)ru32(r);
		char *path = rrest(r, owned);
		struct statfs sf;

		if ((fd >= 0 ? fstatfs(fd, &sf) : statfs(path, &sf)) < 0)
			e = errno;
		else
			put_wali_statfs(out, &sf);
		break;
	}
	case R_WALI_OPENAT: {
		int dirfd = (int32_t)ru32(r);
		int fl = wali_flags_from_wire((int)ru32(r));
		mode_t mode = ru32(r);
		char *path = rrest(r, owned);
		int fd = openat(dirfd, path, fl, mode);

		if (fd < 0) {
			e = errno;
		} else {
			forget_kind(fd);
			bu32(out, fd);
		}
		break;
	}
	case R_WALI_GETDENTS64: {
		int fd = (int32_t)ru32(r);
		uint32_t count = ru32(r);

		if (r->bad)
			return EINVAL;
		if (count > MAX_FRAME / 2)
			count = MAX_FRAME / 2;
		void *p = bspace(out, count);
		long n = syscall(SYS_getdents64, fd, p, count);

		out->len -= count - (n > 0 ? (size_t)n : 0);
		if (n < 0)
			e = errno;
		break;
	}
	case R_WALI_EPOLL_CREATE1: {
		int fl = (ru32(r) & 0x80000) ? EPOLL_CLOEXEC : 0;
		int fd = epoll_create1(fl);

		if (fd < 0) {
			e = errno;
		} else {
			forget_kind(fd);
			bu32(out, fd);
		}
		break;
	}
	case R_WALI_EPOLL_CTL: {
		int epfd = (int32_t)ru32(r), ctl_op = (int32_t)ru32(r), fd = (int32_t)ru32(r);
		uint32_t has_ev = ru32(r), ev_mask = ru32(r);
		uint64_t ev_data = ru64(r);
		struct epoll_event ev = { .events = ev_mask, .data.u64 = ev_data };

		SYS(epoll_ctl(epfd, ctl_op, fd, has_ev ? &ev : NULL));
		break;
	}
	case R_WALI_EPOLL_PWAIT: {
		int epfd = (int32_t)ru32(r);
		uint32_t maxev = ru32(r);
		int timeout = (int32_t)ru32(r);

		if (r->bad || maxev == 0 || maxev > 4096)
			return EINVAL;
		/* If blocking, poll both epfd and the vsock connection so host disconnect wakes immediately. */
		if (timeout != 0) {
			struct pollfd p[2] = {
				{ .fd = epfd, .events = POLLIN },
				{ .fd = sock, .events = POLLIN },
			};
			if (rx_pending())
				host_spoke = 1;
			while (!host_spoke) {
				int k = poll(p, 2, timeout);

				if (k < 0) {
					if (errno == EINTR)
						continue;
					e = errno;
					break;
				}
				if (k == 0)
					goto epoll_done;
				if (p[1].revents) {
					char c;
					ssize_t got = recv(sock, &c, 1, MSG_PEEK | MSG_DONTWAIT);

					if (got > 0) {
						host_spoke = 1;
						break;
					}
					if (got < 0 && (errno == EAGAIN || errno == EINTR)) {
						p[1].revents = 0;
						if (k == 1)
							continue;
					} else {
						lost(got < 0 ? errno : 0);
					}
				}
				break;
			}
		}
		if (!e && !host_spoke) {
			struct epoll_event *evs = calloc(maxev, sizeof(*evs));

			if (!evs) {
				e = ENOMEM;
			} else {
				int n = epoll_wait(epfd, evs, (int)maxev, 0);

				if (n < 0) {
					e = errno;
				} else {
					for (int i = 0; i < n; i++) {
						bu32(out, evs[i].events);
						bu64(out, evs[i].data.u64);
					}
				}
				free(evs);
			}
		}
	epoll_done:
		break;
	}
	case R_WALI_EVENTFD2: {
		unsigned int initval = ru32(r);
		uint32_t wfl = ru32(r);
		int fl = 0;

		if (wfl & 0x800) fl |= EFD_NONBLOCK;
		if (wfl & 0x80000) fl |= EFD_CLOEXEC;
		if (wfl & 1) fl |= EFD_SEMAPHORE;
		int fd = eventfd(initval, fl);

		if (fd < 0) {
			e = errno;
		} else {
			forget_kind(fd);
			bu32(out, fd);
		}
		break;
	}
	case R_WALI_TIMERFD: {
		uint32_t sub = ru32(r);

		if (sub == 0) {
			int clk = (int32_t)ru32(r);
			uint32_t wfl = ru32(r);
			int fl = ((wfl & 0x800) ? TFD_NONBLOCK : 0) | ((wfl & 0x80000) ? TFD_CLOEXEC : 0);
			int fd = timerfd_create(clk, fl);

			if (fd < 0) {
				e = errno;
			} else {
				forget_kind(fd);
				bu32(out, fd);
			}
		} else if (sub == 1) {
			int fd = (int32_t)ru32(r), fl = (int32_t)ru32(r);
			struct itimerspec nv, ov = { 0 };

			nv.it_interval.tv_sec = (time_t)ru64(r);
			nv.it_interval.tv_nsec = (long)ru64(r);
			nv.it_value.tv_sec = (time_t)ru64(r);
			nv.it_value.tv_nsec = (long)ru64(r);
			if (timerfd_settime(fd, fl, &nv, &ov) < 0) {
				e = errno;
			} else {
				bu64(out, (uint64_t)ov.it_interval.tv_sec);
				bu64(out, (uint64_t)ov.it_interval.tv_nsec);
				bu64(out, (uint64_t)ov.it_value.tv_sec);
				bu64(out, (uint64_t)ov.it_value.tv_nsec);
			}
		} else if (sub == 2) {
			int fd = (int32_t)ru32(r);
			struct itimerspec ov = { 0 };

			if (timerfd_gettime(fd, &ov) < 0) {
				e = errno;
			} else {
				bu64(out, (uint64_t)ov.it_interval.tv_sec);
				bu64(out, (uint64_t)ov.it_interval.tv_nsec);
				bu64(out, (uint64_t)ov.it_value.tv_sec);
				bu64(out, (uint64_t)ov.it_value.tv_nsec);
			}
		} else {
			e = EINVAL;
		}
		break;
	}
	case R_WALI_FCNTL: {
		int fd = (int32_t)ru32(r), cmd = (int32_t)ru32(r);
		int64_t arg = (int64_t)ru64(r);
		int res;

		if (cmd == F_SETFL) {
			res = fcntl(fd, F_SETFL, wali_flags_from_wire((int)arg));
		} else if (cmd == F_GETFL) {
			res = fcntl(fd, F_GETFL);
			if (res >= 0)
				res = wali_flags_to_wire(res);
		} else if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC || cmd == F_GETFD || cmd == F_SETFD ||
			   cmd == F_GETPIPE_SZ || cmd == F_SETPIPE_SZ) {
			res = fcntl(fd, cmd, (int)arg);
			if (res >= 0 && (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC))
				forget_kind(res);
		} else if (cmd == F_GETLK || cmd == F_SETLK || cmd == F_SETLKW ||
			   cmd == 36 /* F_OFD_GETLK */ || cmd == 37 /* F_OFD_SETLK */ || cmd == 38 /* F_OFD_SETLKW */) {
			struct flock fl;
			if ((size_t)(r->end - r->p) < sizeof(fl)) {
				errno = EFAULT;
				res = -1;
			} else {
				memcpy(&fl, r->p, sizeof(fl));
				r->p += sizeof(fl);
				res = fcntl(fd, cmd, &fl);
				if (res >= 0) {
					bu64(out, (uint64_t)(int64_t)res);
					if (cmd == F_GETLK || cmd == 36)
						bput(out, &fl, sizeof(fl));
					break;
				}
			}
		} else {
			errno = ENOSYS;
			res = -1;
		}
		if (res < 0)
			e = errno;
		else
			bu64(out, (uint64_t)(int64_t)res);
		break;
	}
	case R_WALI_IOCTL: {
		int fd = (int32_t)ru32(r);
		uint32_t req_id = ru32(r);
		size_t inlen = (size_t)(r->end - r->p);
		int res = 0;

		if (req_id == TIOCGWINSZ) {
			struct winsize ws = { 0 };

			res = ioctl(fd, TIOCGWINSZ, &ws);
			if (res < 0) e = errno;
			else { bu32(out, (uint32_t)res); bput(out, &ws, sizeof(ws)); }
		} else if (req_id == TIOCSWINSZ && inlen >= sizeof(struct winsize)) {
			struct winsize ws;

			memcpy(&ws, r->p, sizeof(ws));
			res = ioctl(fd, TIOCSWINSZ, &ws);
			if (res < 0) e = errno; else bu32(out, (uint32_t)res);
		} else if (req_id == TCGETS) {
			struct termios tio;

			memset(&tio, 0, sizeof(tio));
			res = ioctl(fd, TCGETS, &tio);
			if (res < 0) e = errno;
			else { bu32(out, (uint32_t)res); bput(out, &tio, sizeof(tio)); }
		} else if ((req_id == TCSETS || req_id == TCSETSW || req_id == TCSETSF) && inlen >= sizeof(struct termios)) {
			struct termios tio;

			memcpy(&tio, r->p, sizeof(tio));
			res = ioctl(fd, req_id, &tio);
			if (res < 0) e = errno; else bu32(out, (uint32_t)res);
		} else if (req_id == FIONBIO && inlen >= 4) {
			int v = 0;

			memcpy(&v, r->p, 4);
			res = ioctl(fd, FIONBIO, &v);
			if (res < 0) e = errno; else bu32(out, (uint32_t)res);
		} else if (req_id == FIONREAD) {
			int v = 0;

			res = ioctl(fd, FIONREAD, &v);
			if (res < 0) e = errno;
			else { bu32(out, (uint32_t)res); bu32(out, (uint32_t)v); }
		} else if (req_id == FIOCLEX || req_id == FIONCLEX) {
			res = ioctl(fd, req_id);
			if (res < 0) e = errno; else bu32(out, (uint32_t)res);
		} else if (req_id == TIOCGPGRP) {
			pid_t pg = 0;

			res = ioctl(fd, TIOCGPGRP, &pg);
			if (res < 0) e = errno;
			else { bu32(out, (uint32_t)res); bu32(out, (uint32_t)pg); }
		} else {
			e = ENOTTY;
		}
		break;
	}
	case R_WALI_DUP: {
		uint32_t mode = ru32(r);
		int oldfd = (int32_t)ru32(r), newfd = (int32_t)ru32(r), fl = (int32_t)ru32(r);
		int res = mode == 0 ? dup(oldfd) : mode == 1 ? dup2(oldfd, newfd) : dup3(oldfd, newfd, (fl & 0x80000) ? O_CLOEXEC : 0);

		if (res < 0) {
			e = errno;
		} else {
			forget_kind(res);
			bu32(out, (uint32_t)res);
		}
		break;
	}
	case R_WALI_SOCKPAIR: {
		int dom = (int32_t)ru32(r), typ = (int32_t)ru32(r), proto = (int32_t)ru32(r), sv[2];
		int ktyp = (typ & 0xff) | ((typ & 0x800) ? SOCK_NONBLOCK : 0) | ((typ & 0x80000) ? SOCK_CLOEXEC : 0);

		if (socketpair(dom, ktyp, proto, sv) < 0) {
			e = errno;
		} else {
			forget_kind(sv[0]);
			forget_kind(sv[1]);
			bu32(out, (uint32_t)sv[0]);
			bu32(out, (uint32_t)sv[1]);
		}
		break;
	}
	case R_WALI_SOCK_RAW: {
		uint32_t sub = ru32(r);
		int fd = (int32_t)ru32(r);

		if (sub == 0 || sub == 1) { /* connect / bind */
			size_t salen = (size_t)(r->end - r->p);
			int rc;

			do
				rc = sub == 0 ? connect(fd, (const struct sockaddr *)r->p, (socklen_t)salen)
					      : bind(fd, (const struct sockaddr *)r->p, (socklen_t)salen);
			while (rc < 0 && errno == EINTR);
			if (rc < 0) e = errno;
		} else if (sub == 2) { /* accept4 */
			uint32_t wfl = ru32(r);
			int fl = ((wfl & 0x800) ? SOCK_NONBLOCK : 0) | ((wfl & 0x80000) ? SOCK_CLOEXEC : 0);
			struct sockaddr_storage ss;
			socklen_t slen = sizeof(ss);
			int nfd;

			if (may_block(fd) && wait_ready(fd, POLLIN))
				return 0;
			do
				nfd = accept4(fd, (struct sockaddr *)&ss, &slen, fl);
			while (nfd < 0 && errno == EINTR);
			if (nfd < 0) {
				e = errno;
			} else {
				forget_kind(nfd);
				bu32(out, (uint32_t)nfd);
				bput(out, &ss, slen);
			}
		} else if (sub == 3 || sub == 4) { /* getsockname / getpeername */
			struct sockaddr_storage ss;
			socklen_t slen = sizeof(ss);

			if ((sub == 3 ? getsockname(fd, (struct sockaddr *)&ss, &slen)
				      : getpeername(fd, (struct sockaddr *)&ss, &slen)) < 0)
				e = errno;
			else
				bput(out, &ss, slen);
		} else if (sub == 5) { /* setsockopt */
			int lvl = (int32_t)ru32(r), opt = (int32_t)ru32(r);

			SYS(setsockopt(fd, lvl, opt, r->p, (socklen_t)(r->end - r->p)));
		} else if (sub == 6) { /* getsockopt */
			int lvl = (int32_t)ru32(r), opt = (int32_t)ru32(r);
			socklen_t cap = ru32(r);

			if (cap > 4096) cap = 4096;
			uint8_t tmp[4096];

			if (getsockopt(fd, lvl, opt, tmp, &cap) < 0)
				e = errno;
			else
				bput(out, tmp, cap);
		} else if (sub == 7) { /* sendto */
			int flags = (int32_t)ru32(r);
			uint32_t salen = ru32(r);

			if (r->bad || (size_t)(r->end - r->p) < salen) return EINVAL;
			const struct sockaddr *sa = salen ? (const struct sockaddr *)r->p : NULL;
			const uint8_t *data = r->p + salen;
			size_t dlen = (size_t)(r->end - data);
			ssize_t n;

			if (may_block(fd) && wait_ready(fd, POLLOUT))
				return 0;
			do
				n = sendto(fd, data, dlen, flags | MSG_NOSIGNAL, sa, (socklen_t)salen);
			while (n < 0 && errno == EINTR);
			if (n < 0) e = errno;
			else bu32(out, (uint32_t)n);
		} else if (sub == 8) { /* recvfrom */
			uint32_t len = ru32(r);
			int flags = (int32_t)ru32(r);
			struct sockaddr_storage ss;
			socklen_t slen = sizeof(ss);

			if (r->bad) return EINVAL;
			if (len > MAX_FRAME / 2) len = MAX_FRAME / 2;
			if (!(flags & MSG_DONTWAIT) && may_block(fd) && wait_ready(fd, POLLIN))
				return 0;
			uint8_t *buf = malloc(len ? len : 1);

			if (!buf) {
				e = ENOMEM;
			} else {
				ssize_t n;

				do
					n = recvfrom(fd, buf, len, flags, (struct sockaddr *)&ss, &slen);
				while (n < 0 && errno == EINTR);
				if (n < 0) {
					e = errno;
				} else {
					bu32(out, (uint32_t)slen);
					bput(out, &ss, slen);
					bput(out, buf, (size_t)n);
				}
				free(buf);
			}
		} else if (sub == 9) { /* socket(dom, typ, proto) with full flags */
			int dom = fd, typ = (int32_t)ru32(r), proto = (int32_t)ru32(r);
			int ktyp = (typ & 0xff) | ((typ & 0x800) ? SOCK_NONBLOCK : 0) | ((typ & 0x80000) ? SOCK_CLOEXEC : 0);
			int s = socket(dom, ktyp, proto);

			if (s < 0) { e = errno; }
			else { forget_kind(s); bu32(out, (uint32_t)s); }
		} else if (sub == 10) { /* sendmsg with optional sockaddr + SCM_RIGHTS fds */
			int flags = (int32_t)ru32(r);
			uint32_t salen = ru32(r);
			uint32_t nfds = ru32(r);

			if (r->bad || nfds > 64 || (size_t)(r->end - r->p) < (size_t)nfds * 4 + salen)
				return EINVAL;
			int fds[64];
			for (uint32_t i = 0; i < nfds; i++)
				fds[i] = (int32_t)ru32(r);
			const void *sa = salen ? (const void *)r->p : NULL;
			r->p += salen;
			const uint8_t *data = r->p;
			size_t dlen = (size_t)(r->end - data);

			struct iovec iov = { .iov_base = (void *)data, .iov_len = dlen };
			struct msghdr msg;
			union {
				char buf[CMSG_SPACE(sizeof(int) * 64)];
				struct cmsghdr align;
			} cbuf;

			memset(&msg, 0, sizeof(msg));
			msg.msg_name = (void *)sa;
			msg.msg_namelen = salen;
			msg.msg_iov = &iov;
			msg.msg_iovlen = 1;
			if (nfds > 0) {
				memset(&cbuf, 0, sizeof(cbuf));
				msg.msg_control = cbuf.buf;
				msg.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
				struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
				cm->cmsg_level = SOL_SOCKET;
				cm->cmsg_type = SCM_RIGHTS;
				cm->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
				memcpy(CMSG_DATA(cm), fds, sizeof(int) * nfds);
			}
			if (!(flags & MSG_DONTWAIT) && may_block(fd) && wait_ready(fd, POLLOUT))
				return 0;
			ssize_t n;
			do
				n = sendmsg(fd, &msg, flags | MSG_NOSIGNAL);
			while (n < 0 && errno == EINTR);
			if (n < 0) e = errno;
			else bu32(out, (uint32_t)n);
		} else if (sub == 11) { /* recvmsg with optional sockaddr + SCM_RIGHTS fds */
			uint32_t max_data = ru32(r);
			uint32_t max_fds = ru32(r);
			int flags = (int32_t)ru32(r);

			if (r->bad) return EINVAL;
			if (max_data > MAX_FRAME / 2) max_data = MAX_FRAME / 2;
			if (max_fds > 64) max_fds = 64;
			if (!(flags & MSG_DONTWAIT) && may_block(fd) && wait_ready(fd, POLLIN))
				return 0;
			uint8_t *buf = malloc(max_data ? max_data : 1);
			if (!buf) {
				e = ENOMEM;
			} else {
				struct sockaddr_storage ss;
				struct iovec iov = { .iov_base = buf, .iov_len = max_data };
				union {
					char buf[CMSG_SPACE(sizeof(int) * 64)];
					struct cmsghdr align;
				} cbuf;
				struct msghdr msg;

				memset(&msg, 0, sizeof(msg));
				msg.msg_name = &ss;
				msg.msg_namelen = sizeof(ss);
				msg.msg_iov = &iov;
				msg.msg_iovlen = 1;
				if (max_fds > 0) {
					msg.msg_control = cbuf.buf;
					msg.msg_controllen = CMSG_SPACE(sizeof(int) * max_fds);
				}
				ssize_t n;
				do
					n = recvmsg(fd, &msg, flags);
				while (n < 0 && errno == EINTR);
				if (n < 0) {
					e = errno;
				} else {
					int rfds[64];
					uint32_t nfds = 0;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
					for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
#pragma GCC diagnostic pop
						if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS && cm->cmsg_len >= CMSG_LEN(0)) {
							size_t bytes = cm->cmsg_len - CMSG_LEN(0);
							size_t cnt = bytes / sizeof(int);
							const uint8_t *p = CMSG_DATA(cm);
							for (size_t i = 0; i < cnt && nfds < 64; i++) {
								int rfd;
								memcpy(&rfd, p + i * sizeof(int), sizeof(int));
								forget_kind(rfd);
								rfds[nfds++] = rfd;
							}
						}
					}
					bu32(out, (uint32_t)msg.msg_flags);
					bu32(out, (uint32_t)msg.msg_namelen);
					bu32(out, nfds);
					for (uint32_t i = 0; i < nfds; i++)
						bu32(out, (uint32_t)rfds[i]);
					if (msg.msg_namelen > 0)
						bput(out, &ss, msg.msg_namelen);
					if (n > 0)
						bput(out, buf, (size_t)n);
				}
				free(buf);
			}
		} else {
			e = EINVAL;
		}
		break;
	}
	case R_WALI_FSAT: {
		uint32_t sub = ru32(r);

		if (sub == 0) { /* mkdirat */
			int dirfd = (int32_t)ru32(r);
			mode_t mode = ru32(r);
			char *path = rrest(r, owned);

			SYS(mkdirat(dirfd, path, mode));
		} else if (sub == 1) { /* unlinkat */
			int dirfd = (int32_t)ru32(r), fl = (int32_t)ru32(r);
			char *path = rrest(r, owned);

			SYS(unlinkat(dirfd, path, fl));
		} else if (sub == 2) { /* renameat2 */
			int a = (int32_t)ru32(r), b = (int32_t)ru32(r), fl = (int32_t)ru32(r);
			char *from = rstr(r, owned), *to = rstr(r, owned);

			if (!r->bad)
				SYS(fl ? (int)syscall(SYS_renameat2, a, from, b, to, fl) : renameat(a, from, b, to));
		} else if (sub == 3) { /* linkat */
			int a = (int32_t)ru32(r), b = (int32_t)ru32(r), fl = (int32_t)ru32(r);
			char *from = rstr(r, owned), *to = rstr(r, owned);

			if (!r->bad) SYS(linkat(a, from, b, to, fl));
		} else if (sub == 4) { /* symlinkat */
			int dirfd = (int32_t)ru32(r);
			char *target = rstr(r, owned), *linkpath = rstr(r, owned);

			if (!r->bad) SYS(symlinkat(target, dirfd, linkpath));
		} else if (sub == 5) { /* readlinkat */
			int dirfd = (int32_t)ru32(r);
			char *path = rrest(r, owned), tmp[4096];
			ssize_t n = readlinkat(dirfd, path, tmp, sizeof(tmp));

			if (n < 0) e = errno; else bput(out, tmp, (size_t)n);
		} else if (sub == 6) { /* fchmod / fchmodat */
			int dirfd = (int32_t)ru32(r);
			mode_t mode = ru32(r);
			int fl = (int32_t)ru32(r);
			char *path = rrest(r, owned);

			SYS(*path ? fchmodat(dirfd, path, mode, fl) : fchmod(dirfd, mode));
		} else if (sub == 7) { /* fchown / fchownat */
			int dirfd = (int32_t)ru32(r);
			uid_t uid = ru32(r);
			gid_t gid = ru32(r);
			int fl = (int32_t)ru32(r);
			char *path = rrest(r, owned);

			SYS(*path ? fchownat(dirfd, path, uid, gid, fl) : fchown(dirfd, uid, gid));
		} else if (sub == 8) { /* faccessat */
			int dirfd = (int32_t)ru32(r), mode = (int32_t)ru32(r), fl = (int32_t)ru32(r);
			char *path = rrest(r, owned);

			SYS(faccessat(dirfd, path, mode, fl));
		} else if (sub == 9) { /* utimensat */
			int dirfd = (int32_t)ru32(r), fl = (int32_t)ru32(r);
			struct timespec ts[2];

			ts[0].tv_sec = (time_t)ru64(r);
			ts[0].tv_nsec = (long)ru64(r);
			ts[1].tv_sec = (time_t)ru64(r);
			ts[1].tv_nsec = (long)ru64(r);
			char *path = rrest(r, owned);

			SYS(*path ? utimensat(dirfd, path, ts, fl) : futimens(dirfd, ts));
		} else if (sub == 10) { /* fchdir */
			SYS(fchdir((int32_t)ru32(r)));
		} else if (sub == 11) { /* umask */
			bu32(out, (uint32_t)umask(ru32(r)));
		} else if (sub == 12) { /* truncate */
			off_t len = (off_t)ru64(r);
			char *path = rrest(r, owned);

			SYS(truncate(path, len));
		} else if (sub == 13) { /* flock */
			int fd = (int32_t)ru32(r), lop = (int32_t)ru32(r);

			SYS(flock(fd, lop));
		} else if (sub == 14) { /* copy_file_range */
			int fd_in = (int32_t)ru32(r);
			uint32_t has_in = ru32(r);
			off_t off_in = (off_t)ru64(r);
			int fd_out = (int32_t)ru32(r);
			uint32_t has_out = ru32(r);
			off_t off_out = (off_t)ru64(r);
			size_t len = (size_t)ru64(r);
			unsigned int fl = ru32(r);
			ssize_t n = copy_file_range(fd_in, has_in ? &off_in : NULL, fd_out, has_out ? &off_out : NULL, len, fl);

			if (n < 0) {
				e = errno;
			} else {
				bu64(out, (uint64_t)n);
				bu64(out, (uint64_t)off_in);
				bu64(out, (uint64_t)off_out);
			}
		} else if (sub == 15) { /* sendfile */
			int out_fd = (int32_t)ru32(r), in_fd = (int32_t)ru32(r);
			uint32_t has_off = ru32(r);
			off_t off = (off_t)ru64(r);
			size_t cnt = (size_t)ru64(r);
			ssize_t n = sendfile(out_fd, in_fd, has_off ? &off : NULL, cnt);

			if (n < 0) {
				e = errno;
			} else {
				bu64(out, (uint64_t)n);
				bu64(out, (uint64_t)off);
			}
		} else if (sub == 16) { /* pipe2 with full flags */
			uint32_t wfl = ru32(r);
			int fl = ((wfl & 0x800) ? O_NONBLOCK : 0) | ((wfl & 0x80000) ? O_CLOEXEC : 0), fds[2];

			if (pipe2(fds, fl) < 0) {
				e = errno;
			} else {
				forget_kind(fds[0]);
				forget_kind(fds[1]);
				bu32(out, (uint32_t)fds[0]);
				bu32(out, (uint32_t)fds[1]);
			}
		} else {
			e = EINVAL;
		}
		break;
	}
	case R_WALI_SYS: {
		uint32_t sub = ru32(r);

		if (sub == 0) { /* prlimit64 */
			pid_t pid = (int32_t)ru32(r);
			int res = (int32_t)ru32(r);
			uint32_t has_new = ru32(r);
			struct rlimit nl, ol = { 0 };

			nl.rlim_cur = ru64(r);
			nl.rlim_max = ru64(r);
			if (prlimit(pid, res, has_new ? &nl : NULL, &ol) < 0) {
				e = errno;
			} else {
				bu64(out, (uint64_t)ol.rlim_cur);
				bu64(out, (uint64_t)ol.rlim_max);
			}
		} else if (sub == 1) { /* sysinfo */
			struct sysinfo si;

			memset(&si, 0, sizeof(si));
			if (sysinfo(&si) < 0) e = errno;
			else bput(out, &si, sizeof(si));
		} else if (sub == 2) { /* getrusage */
			int who = (int32_t)ru32(r);
			struct rusage ru;

			memset(&ru, 0, sizeof(ru));
			if (getrusage(who, &ru) < 0) e = errno;
			else bput(out, &ru, sizeof(ru));
		} else if (sub == 3) { /* sched_getaffinity */
			pid_t pid = (int32_t)ru32(r);
			uint32_t sz = ru32(r);

			if (sz > 1024) sz = 1024;
			uint8_t mask[1024];
			long n = syscall(SYS_sched_getaffinity, pid, sz, mask);

			if (n < 0) e = errno; else bput(out, mask, (size_t)n);
		} else if (sub == 4) { /* getgroups */
			int sz = (int32_t)ru32(r);
			gid_t gids[128];

			if (sz > 128) sz = 128;
			int n = getgroups(sz, sz > 0 ? gids : NULL);

			if (n < 0) {
				e = errno;
			} else {
				bu32(out, (uint32_t)n);
				if (sz > 0 && n > 0) bput(out, gids, (size_t)n * sizeof(gid_t));
			}
		} else if (sub == 5) { /* pgid/sid ops */
			uint32_t which = ru32(r);
			pid_t a = (int32_t)ru32(r), b = (int32_t)ru32(r);
			pid_t res = which == 0 ? getpgid(a) : which == 1 ? getsid(a) : which == 2 ? setsid() : setpgid(a, b);

			if (res < 0) e = errno; else bu32(out, (uint32_t)res);
		} else if (sub == 6) { /* gettid */
			bu32(out, (uint32_t)gettid());
		} else if (sub == 7) { /* wait4 */
			pid_t pid = (int32_t)ru32(r);
			int opts = (int32_t)ru32(r), st = 0;
			struct rusage ru;
			pid_t got;

			memset(&ru, 0, sizeof(ru));
			do
				got = wait4(pid, &st, opts, &ru);
			while (got < 0 && errno == EINTR);
			if (got < 0) {
				e = errno;
			} else {
				bu32(out, (uint32_t)got);
				bu32(out, (uint32_t)st);
				bput(out, &ru, sizeof(ru));
			}
		} else if (sub == 8) { /* inotify_init1 */
			uint32_t wfl = ru32(r);
			int fl = ((wfl & 0x800) ? IN_NONBLOCK : 0) | ((wfl & 0x80000) ? IN_CLOEXEC : 0);
			int fd = inotify_init1(fl);

			if (fd < 0) { e = errno; }
			else { forget_kind(fd); bu32(out, (uint32_t)fd); }
		} else if (sub == 9) { /* inotify_add_watch */
			int fd = (int32_t)ru32(r);
			uint32_t mask = ru32(r);
			char *path = rrest(r, owned);
			int wd = inotify_add_watch(fd, path, mask);

			if (wd < 0) e = errno; else bu32(out, (uint32_t)wd);
		} else if (sub == 10) { /* inotify_rm_watch */
			int fd = (int32_t)ru32(r), wd = (int32_t)ru32(r);

			SYS(inotify_rm_watch(fd, wd));
		} else if (sub == 11) { /* setuid/setgid/setreuid/setregid/setresuid/setresgid */
			uint32_t which = ru32(r), a = ru32(r), b = ru32(r), c = ru32(r);
			int rc = which == 0 ? setuid(a) : which == 1 ? setgid(a) : which == 2 ? setreuid(a, b) :
				 which == 3 ? setregid(a, b) : which == 4 ? setresuid(a, b, c) : setresgid(a, b, c);

			if (rc < 0) e = errno;
		} else if (sub == 12) { /* memfd_create */
			unsigned int fl = ru32(r);
			char *name = rrest(r, owned);
			int mfd = (int)syscall(SYS_memfd_create, name ? name : "wali-memfd", fl);

			if (mfd < 0) { e = errno; }
			else { forget_kind(mfd); bu32(out, (uint32_t)mfd); }
		} else {
			e = EINVAL;
		}
		break;
	}
	case R_WALI_POSIX_SPAWN: {
		/* u32 search_path, u32 attr_flags, u32 argc, u32 envc, u32 nops, string exe, args..., env..., fdops... */
		uint32_t search_path = ru32(r);
		uint32_t attr_flags = ru32(r);
		uint32_t argc = ru32(r), envc = ru32(r), nops = ru32(r);
		char *exe = rstr(r, owned);

		if (r->bad || argc > 1024 || envc > 1024 || nops > 256)
			return EINVAL;
		char **sargv = calloc(argc + 1, sizeof(char *));
		char **senvp = calloc(envc + 1, sizeof(char *));
		char **oppaths = nops ? calloc(nops, sizeof(char *)) : NULL;
		if (!sargv || !senvp || (nops && !oppaths)) {
			free(sargv);
			free(senvp);
			free(oppaths);
			e = ENOMEM;
			break;
		}
		for (uint32_t i = 0; i < argc && !r->bad; i++) {
			uint32_t n = ru32(r);
			if (r->bad || (size_t)(r->end - r->p) < n) { r->bad = 1; break; }
			sargv[i] = malloc(n + 1);
			if (!sargv[i]) { r->bad = 1; break; }
			memcpy(sargv[i], r->p, n);
			sargv[i][n] = 0;
			r->p += n;
		}
		for (uint32_t i = 0; i < envc && !r->bad; i++) {
			uint32_t n = ru32(r);
			if (r->bad || (size_t)(r->end - r->p) < n) { r->bad = 1; break; }
			senvp[i] = malloc(n + 1);
			if (!senvp[i]) { r->bad = 1; break; }
			memcpy(senvp[i], r->p, n);
			senvp[i][n] = 0;
			r->p += n;
		}
		posix_spawn_file_actions_t fa;
		posix_spawnattr_t attr;
		posix_spawn_file_actions_init(&fa);
		posix_spawnattr_init(&attr);
		if (attr_flags)
			posix_spawnattr_setflags(&attr, (short)(attr_flags & (POSIX_SPAWN_RESETIDS | POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSID)));
		for (uint32_t i = 0; i < nops && !r->bad; i++) {
			uint32_t cmd = ru32(r);
			int opfd = (int32_t)ru32(r);
			int srcfd = (int32_t)ru32(r);
			int oflag = (int32_t)ru32(r);
			mode_t omode = ru32(r);
			uint32_t plen = ru32(r);
			if (r->bad || (size_t)(r->end - r->p) < plen) { r->bad = 1; break; }
			if (plen > 0) {
				oppaths[i] = malloc(plen + 1);
				if (!oppaths[i]) { r->bad = 1; break; }
				memcpy(oppaths[i], r->p, plen);
				oppaths[i][plen] = 0;
				r->p += plen;
			}
			if (cmd == 1) /* FDOP_CLOSE */
				posix_spawn_file_actions_addclose(&fa, opfd);
			else if (cmd == 2) /* FDOP_DUP2 */
				posix_spawn_file_actions_adddup2(&fa, srcfd, opfd);
			else if (cmd == 3 && oppaths[i]) /* FDOP_OPEN */
				posix_spawn_file_actions_addopen(&fa, opfd, oppaths[i], wali_flags_from_wire(oflag), omode);
			else if (cmd == 4 && oppaths[i]) /* FDOP_CHDIR */
				posix_spawn_file_actions_addchdir_np(&fa, oppaths[i]);
			else if (cmd == 5) /* FDOP_FCHDIR */
				posix_spawn_file_actions_addfchdir_np(&fa, opfd);
		}
		if (!r->bad) {
			extern char **environ;
			pid_t pid = -1;
			char **use_env = envc > 0 ? senvp : environ;
			int rc = search_path
				? posix_spawnp(&pid, exe, &fa, &attr, sargv, use_env)
				: posix_spawn(&pid, exe, &fa, &attr, sargv, use_env);
			if (rc != 0) e = rc;
			else bu32(out, (uint32_t)pid);
		}
		posix_spawn_file_actions_destroy(&fa);
		posix_spawnattr_destroy(&attr);
		for (uint32_t i = 0; i < argc; i++) free(sargv[i]);
		for (uint32_t i = 0; i < envc; i++) free(senvp[i]);
		for (uint32_t i = 0; i < nops; i++) free(oppaths[i]);
		free(sargv);
		free(senvp);
		free(oppaths);
		break;
	}
	default:
		e = ENOSYS;
	}
#undef SYS
	free(owned[0]);
	free(owned[1]);
	return r->bad ? EINVAL : e;
}

static int open_dir(const char *path)
{
	int fd = open(path, O_RDONLY | O_DIRECTORY);

	if (fd < 0)
		fd = open(path, O_PATH | O_DIRECTORY);
	return fd;
}

/* Move fd to `at` or above (close-on-exec); dies on failure. */
static int high(int fd, int at)
{
	int hi = fd < 0 ? -1 : fcntl(fd, F_DUPFD_CLOEXEC, at);

	if (hi < 0)
		die("fcntl");
	close(fd);
	return hi;
}

/* Descriptor 3, the program's "/", and how its paths are resolved (the top, resolve()). */
static void preopen(void)
{
	const char *mode = getenv("KWWASI_CWD");
	struct stat c, r;
	char cwd[4096];
	int fd;

	root_fd = high(open_dir("/"), 520);
	if (mode && !strcmp(mode, "root"))
		prefer_root = 1;
	if (mode && !strcmp(mode, "cwd"))
		strict_cwd = 1;
	warn_collision = !mode || !*mode;
	if ((mode && !strcmp(mode, "off")) || (stat(".", &c) == 0 && stat("/", &r) == 0 && c.st_dev == r.st_dev && c.st_ino == r.st_ino)) {
		fd = dup(root_fd);
	} else {
		/* The cwd; one this process may not search can still be had by its path, else a stand-in. */
		fd = open_dir(".");
		if (fd < 0 && getcwd(cwd, sizeof(cwd)))
			fd = open(cwd, O_PATH | O_DIRECTORY);
		if (fd < 0)
			fd = open("/dev/null", O_RDONLY);
		virt_fd = 3;
	}
	fd = high(fd, 600);
	if (dup2(fd, 3) < 0)
		die("dup2");
	close(fd);
}

/* A listening TCP socket for "ADDR:PORT" (KWWASI_TCPLISTEN, the top); -1 with errno (EINVAL: not ADDR:PORT). */
static int listen_on(char *spec)
{
	union {
		struct sockaddr sa;
		struct sockaddr_in in;
		struct sockaddr_in6 in6;
	} a = { 0 };
	char *port = strrchr(spec, ':'), *host = spec, *end;
	socklen_t alen = sizeof(a.in);
	long pn;
	int s, one = 1;

	if (!port || !port[1])
		goto bad;
	*port++ = 0;
	pn = strtol(port, &end, 10);
	if (*end || pn < 0 || pn > 65535)
		goto bad;
	if (host[0] == '[') {
		size_t n = strlen(host);

		if (n < 2 || host[n - 1] != ']')
			goto bad;
		host[n - 1] = 0;
		a.in6.sin6_family = AF_INET6;
		a.in6.sin6_port = htons(pn);
		if (inet_pton(AF_INET6, host + 1, &a.in6.sin6_addr) != 1)
			goto bad;
		alen = sizeof(a.in6);
	} else {
		a.in.sin_family = AF_INET;
		a.in.sin_port = htons(pn);
		if (*host && inet_pton(AF_INET, host, &a.in.sin_addr) != 1)
			goto bad;
	}
	s = socket(a.sa.sa_family, SOCK_STREAM, 0);
	if (s < 0)
		return -1;
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(s, &a.sa, alen) < 0 || listen(s, 128) < 0) {
		int e = errno;

		close(s);
		errno = e;
		return -1;
	}
	return s;
bad:
	errno = EINVAL;
	return -1;
}

/* KWWASI_TCPLISTEN's sockets, at descriptors 4, 5, ... (the top). */
static void tcp_listen(void)
{
	const char *spec = getenv("KWWASI_TCPLISTEN");
	int next = 4;

	for (const char *p = spec ? spec : ""; *p;) {
		size_t n = strcspn(p, ",");
		char item[128], what[128];
		int s;

		snprintf(item, sizeof(item), "%.*s", (int)n, p);
		memcpy(what, item, sizeof(what)); /* listen_on() cuts item up */
		p += n + (p[n] == ',');
		if (!n)
			continue;
		/* kwwasi's own descriptors are at 512 and above: an open one here is inherited. */
		if (fcntl(next, F_GETFD) >= 0) {
			fprintf(stderr, "kwwasi: KWWASI_TCPLISTEN %s: descriptor %d is already open (inherited)\n", what, next);
			exit(126);
		}
		s = n < sizeof(item) ? listen_on(item) : (errno = EINVAL, -1);
		if (s < 0) {
			fprintf(stderr, "kwwasi: KWWASI_TCPLISTEN %s: %s\n", what,
				errno == EINVAL ? "not ADDR:PORT (a numeric IPv4 address, [IPv6] or none, and a port)" : strerror(errno));
			exit(126);
		}
		s = high(s, 600);
		if (dup2(s, next++) < 0)
			die("dup2");
		close(s);
	}
}

/* A connection to the host (vsock port KWWASI_PORT), at 512 or above (close-on-exec); -1 with errno. */
static int connect_host(void)
{
	struct sockaddr_vm addr = { .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST, .svm_port = KWWASI_PORT };
	int s = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0), hi;

	if (s < 0)
		return -1;
	if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		int e = errno;

		close(s);
		errno = e;
		return -1;
	}
	hi = fcntl(s, F_DUPFD_CLOEXEC, 512);
	if (hi < 0)
		return s;
	close(s);
	return hi;
}

/* MODULE (the program's connection): send the module if asked, and keep the program's token. */
static void module_asked(const uint8_t *payload, uint32_t len)
{
	uint32_t want = 1;

	if (len >= 4)
		memcpy(&want, payload, 4);
	if (len >= 4 + TOKEN)
		memcpy(token, payload + 4, TOKEN);
	if (mod_fd < 0)
		return;
	if (want)
		send_module(mod_fd, mod_path, mod_size);
	close(mod_fd);
	mod_fd = -1;
}

/* Serve this thread's connection: requests until EXIT, or for a wasm thread's, until it ends (lost()). */
static _Noreturn void serve_requests(void)
{
	struct buf out = { 0 }; /* kept from one reply to the next, as rx (btrim()) */

	for (;;) {
		uint32_t h[2];
		uint8_t *payload = recv_frame(h);
		struct req r;
		int e;

		if (h[0] == OP_EXIT)
			host_exit(payload, h[1]);
		if (h[0] == OP_MODULE && !thread_conn) {
			module_asked(payload, h[1]);
			continue;
		}
		r = (struct req){ payload, payload + h[1], 0 };
		bframe(&out);
		bu32(&out, 0);
		e = serve(h[0], &r, &out);
		memcpy(out.p + HDR, &e, 4);
		if (!host_spoke)
			send_frame(OP_REPLY, &out);
		host_spoke = 0;
		btrim(&out);
	}
}

/* R_SPAWN's handover to the new thread: its start argument, then its tid or why it failed. */
struct spawn {
	uint32_t arg;
	int tid, err;
	sem_t done;
};

/* A wasm thread's pthread: its own connection (THREAD), then that thread's requests. */
static void *wasm_thread(void *p)
{
	struct spawn *sp = p;
	struct buf f = { 0 };
	int s = connect_host();

	thread_conn = 1;
	if (s < 0) {
		sp->err = errno;
		sem_post(&sp->done);
		return NULL;
	}
	sock = s;
	sp->tid = gettid();
	bframe(&f);
	bu32(&f, KWWASI_VERSION);
	bput(&f, token, TOKEN);
	bu32(&f, sp->tid);
	bu32(&f, sp->arg);
	memcpy(f.p, (uint32_t[2]){ OP_THREAD, f.len - HDR }, HDR);
	/* Not send_all(): a failure goes to the spawner as an error. */
	for (size_t at = 0; at < f.len;) {
		ssize_t w = send(sock, f.p + at, f.len - at, MSG_NOSIGNAL);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0) {
			sp->err = w < 0 ? errno : EPIPE;
			close(sock);
			free(f.p);
			sem_post(&sp->done);
			return NULL;
		}
		at += w;
	}
	free(f.p);
	sem_post(&sp->done); /* sp is the spawner's, gone after this */
	serve_requests();
}

/* thread-spawn (R_SPAWN): a pthread for the new wasm thread, once it has connected; its Linux tid is the wasm thread's id. */
static int spawn_thread(uint32_t arg, int *tid)
{
	struct spawn sp = { .arg = arg };
	pthread_attr_t a;
	pthread_t t;
	int e;

	if (sem_init(&sp.done, 0, 0))
		return errno;
	pthread_attr_init(&a);
	pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
	pthread_attr_setstacksize(&a, 256 << 10);
	e = pthread_create(&t, &a, wasm_thread, &sp);
	pthread_attr_destroy(&a);
	if (!e) {
		while (sem_wait(&sp.done) && errno == EINTR)
			;
		e = sp.err;
		*tid = sp.tid;
	}
	sem_destroy(&sp.done);
	return e;
}

int main(int argc, char **argv)
{
	int fd;
	struct buf start = { 0 };
	extern char **environ;
	struct stat st;
	int envc = 0;
	size_t clocks;

	if (argc < 3) {
		fprintf(stderr, "usage: kwwasi PATH ARGV0 [ARG...] (run by binfmt_misc with flag P)\n");
		return 2;
	}
	fd = open(argv[1], O_RDONLY | O_CLOEXEC);
	if (fd < 0 || fstat(fd, &st) < 0)
		die(argv[1]);
	mod_path = argv[1];
	mod_size = (uint64_t)st.st_size;
	mod_fd = high(fd, 530);

	tcp_listen();
	sock = connect_host();
	if (sock < 0)
		die("connect to the host (vsock port 1021)");

	preopen();

	while (environ && environ[envc])
		envc++;
	bframe(&start);
	bu32(&start, KWWASI_VERSION);
	bu32(&start, argc - 2);
	bu32(&start, envc);
	bu32(&start, 1); /* preopens */
	put_identity(&start, &st, 0);
	clocks = start.len;
	bspace(&start, 16); /* the clocks, read last (below) */
	bstr(&start, strchr(argv[2], '/') ? argv[2] : argv[1]);
	for (int i = 3; i < argc; i++)
		bstr(&start, argv[i]);
	for (int i = 0; i < envc; i++)
		bstr(&start, environ[i]);
	bu32(&start, 3);
	bstr(&start, "/");
	{
		/* As late as can be, so the host's offsets lag the guest's clocks only by the frame's delivery. */
		struct timespec rt, mt;
		uint64_t real, mono, ctime = (uint64_t)st.st_ctim.tv_sec * 1000000000u + st.st_ctim.tv_nsec, fl;

		clock_gettime(CLOCK_REALTIME, &rt);
		clock_gettime(CLOCK_MONOTONIC, &mt);
		real = (uint64_t)rt.tv_sec * 1000000000u + rt.tv_nsec;
		mono = (uint64_t)mt.tv_sec * 1000000000u + mt.tv_nsec;
		fl = ctime + SETTLE_NS <= real ? 0 : UNSETTLED;
		memcpy(start.p + clocks - 8, &fl, 8); /* the identity's flags */
		memcpy(start.p + clocks, &real, 8);
		memcpy(start.p + clocks + 8, &mono, 8);
	}
	send_frame(OP_START, &start);
	free(start.p);

	serve_requests();
}
