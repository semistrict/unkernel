// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 rekernel contributors
// Guest-side shadow runner for standalone pure-wasm64 Linux executables
// (AF_VSOCK port 1025 <-> js/core/wasm64-exec.ts <-> js/core/wasm64-runtime.ts).
//
// Runs inside the pure-wasm64 Linux 7.3 unikernel (zero CONFIG_KW_EMU):
// streams a .wasm executable once to the host (cached by path+size+mtime),
// then serves generic Linux syscalls concurrently across threads on the real
// guest process's fd table, cwd, credentials, pipes, PTYs, ext4, and TCP stack.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/vm_sockets.h>

#define WASM64_EXEC_PORT 1025U
#define W64_OP_START      1U
#define W64_OP_NEED_BYTES 2U
#define W64_OP_BYTES      3U
#define W64_OP_SYSCALL    4U
#define W64_OP_REPLY      5U
#define W64_OP_EXIT       6U
#define W64_OP_READY      7U

#define W64_ARG_INT   0U
#define W64_ARG_IN    1U
#define W64_ARG_OUT   2U
#define W64_ARG_INOUT 3U
#define W64_FLAG_RET_LEN 1U

extern long kw_uk_syscall(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
#ifdef RK_BROWSER_WASM64
extern long rk_browser_handle_w64_spawn(const uint8_t *pkt, uint32_t len);
extern pid_t rk_browser_waitpid(pid_t pid, int *status, int options);
extern int rk_browser_kill(pid_t pid, int sig);
#endif

static int write_all(int fd, const void *buf, size_t len) {
	const uint8_t *p = (const uint8_t *)buf;
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int read_all(int fd, void *buf, size_t len) {
	uint8_t *p = (uint8_t *)buf;
	while (len > 0) {
		ssize_t n = read(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (n == 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static uint32_t get_u32(const uint8_t *p) {
	uint32_t v;
	memcpy(&v, p, 4);
	return v;
}

static int64_t get_i64(const uint8_t *p) {
	int64_t v;
	memcpy(&v, p, 8);
	return v;
}

static void put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static void put_i64(uint8_t *p, int64_t v)  { memcpy(p, &v, 8); }

static int send_frame(int fd, uint32_t op, const void *payload, uint32_t len) {
	uint8_t hdr[8];
	put_u32(hdr, len);
	put_u32(hdr + 4, op);
	if (write_all(fd, hdr, 8) != 0) return -1;
	if (len > 0 && payload) {
		if (write_all(fd, payload, len) != 0) return -1;
	}
	return 0;
}

static int recv_frame(int fd, uint32_t *op_out, uint8_t **buf_out, uint32_t *len_out) {
	uint8_t hdr[8];
	if (read_all(fd, hdr, 8) != 0) return -1;
	uint32_t len = get_u32(hdr);
	uint32_t op = get_u32(hdr + 4);
	if (len > (64U << 20)) return -1;
	uint8_t *buf = NULL;
	if (len > 0) {
		buf = (uint8_t *)malloc(len);
		if (!buf) return -1;
		if (read_all(fd, buf, len) != 0) {
			free(buf);
			return -1;
		}
	}
	*op_out = op;
	*buf_out = buf;
	*len_out = len;
	return 0;
}

struct w64_session {
	int vsock_fd;
	pthread_mutex_t write_mu;
};

struct w64_call_job {
	struct w64_session *sess;
	uint8_t *payload;
	uint32_t len;
};

static void *run_syscall_job(void *arg) {
	struct w64_call_job *job = (struct w64_call_job *)arg;
	const uint8_t *p = job->payload;
	uint32_t plen = job->len;
	if (plen < 72) {
		free(job->payload);
		free(job);
		return NULL;
	}

	uint32_t seq = get_u32(p);
	/* uint32_t tid = get_u32(p + 4); */
	int64_t nr = get_i64(p + 8);
	int64_t args[6];
	for (int i = 0; i < 6; i++) args[i] = get_i64(p + 16 + i * 8);
	uint8_t kind[6];
	memcpy(kind, p + 64, 6);
	uint8_t flags = p[70];

	uint8_t *bufs[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
	uint32_t blens[6] = { 0, 0, 0, 0, 0, 0 };
	uint32_t off = 72;

	for (int i = 0; i < 6; i++) {
		if (kind[i] == W64_ARG_IN || kind[i] == W64_ARG_INOUT) {
			if (off + 4 > plen) goto fail;
			uint32_t n = get_u32(p + off);
			off += 4;
			if (off + n > plen) goto fail;
			bufs[i] = (uint8_t *)malloc(n > 0 ? n : 1);
			if (!bufs[i]) goto fail;
			if (n > 0) memcpy(bufs[i], p + off, n);
			blens[i] = n;
			off += n;
			args[i] = (int64_t)(uintptr_t)bufs[i];
		} else if (kind[i] == W64_ARG_OUT) {
			if (off + 4 > plen) goto fail;
			uint32_t cap = get_u32(p + off);
			off += 4;
			if (cap > (16U << 20)) cap = (16U << 20);
			bufs[i] = (uint8_t *)calloc(cap > 0 ? cap : 1, 1);
			if (!bufs[i]) goto fail;
			blens[i] = cap;
			args[i] = (int64_t)(uintptr_t)bufs[i];
		}
	}

	long ret;
#ifdef RK_BROWSER_WASM64
	if (nr == 9001 && bufs[0]) {
		ret = rk_browser_handle_w64_spawn(bufs[0], blens[0]);
	} else if (nr == 260) {
		int wst = 0;
		pid_t got = rk_browser_waitpid((pid_t)args[0], &wst, (int)args[2]);
		if (got < 0) ret = -errno;
		else {
			if (bufs[1] && blens[1] >= 4) memcpy(bufs[1], &wst, 4);
			ret = (long)got;
		}
	} else if (nr == 129) {
		int kr = rk_browser_kill((pid_t)args[0], (int)args[1]);
		ret = (kr < 0) ? -errno : 0;
	} else
#endif
	ret = kw_uk_syscall((long)nr, (long)args[0], (long)args[1], (long)args[2],
	                    (long)args[3], (long)args[4], (long)args[5]);

	/* Build reply: u32 seq + i64 ret + for each OUT/INOUT: u32 len + bytes */
	uint32_t rep_len = 12;
	uint32_t out_send[6] = { 0, 0, 0, 0, 0, 0 };
	for (int i = 0; i < 6; i++) {
		if (kind[i] == W64_ARG_OUT || kind[i] == W64_ARG_INOUT) {
			uint32_t send_n = blens[i];
			if ((flags & W64_FLAG_RET_LEN) && kind[i] == W64_ARG_OUT) {
				if (ret <= 0) send_n = 0;
				else if ((uint64_t)ret < send_n) send_n = (uint32_t)ret;
			}
			out_send[i] = send_n;
			rep_len += 4 + send_n;
		}
	}

	uint8_t *rep = (uint8_t *)malloc(rep_len);
	if (rep) {
		put_u32(rep, seq);
		put_i64(rep + 4, (int64_t)ret);
		uint32_t roff = 12;
		for (int i = 0; i < 6; i++) {
			if (kind[i] == W64_ARG_OUT || kind[i] == W64_ARG_INOUT) {
				put_u32(rep + roff, out_send[i]);
				roff += 4;
				if (out_send[i] > 0) memcpy(rep + roff, bufs[i], out_send[i]);
				roff += out_send[i];
			}
		}
		pthread_mutex_lock(&job->sess->write_mu);
		send_frame(job->sess->vsock_fd, W64_OP_REPLY, rep, rep_len);
		pthread_mutex_unlock(&job->sess->write_mu);
		free(rep);
	}

fail:
	for (int i = 0; i < 6; i++) free(bufs[i]);
	free(job->payload);
	free(job);
	return NULL;
}

int kwwasm64_exec_path_ex(const char *path, int argc, char *const argv[], char *const envp[], volatile int *vfd_out) {
	int bin_fd = open(path, O_RDONLY);
	if (bin_fd < 0) {
		fprintf(stderr, "kwwasm64: open(%s): %s\n", path, strerror(errno));
		return 127;
	}
	struct stat st;
	if (fstat(bin_fd, &st) != 0) {
		close(bin_fd);
		return 126;
	}

	int vfd = socket(AF_VSOCK, SOCK_STREAM, 0);
	if (vfd < 0) {
		fprintf(stderr, "kwwasm64: socket(AF_VSOCK): %s\n", strerror(errno));
		close(bin_fd);
		return 126;
	}
	struct sockaddr_vm addr;
	memset(&addr, 0, sizeof(addr));
	addr.svm_family = AF_VSOCK;
	addr.svm_cid = VMADDR_CID_HOST;
	addr.svm_port = WASM64_EXEC_PORT;
	if (connect(vfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		fprintf(stderr, "kwwasm64: connect(vsock:%u): %s\n", WASM64_EXEC_PORT, strerror(errno));
		close(vfd);
		close(bin_fd);
		return 126;
	}
	if (vfd_out) __atomic_store_n(vfd_out, vfd, __ATOMIC_RELEASE);

	/* Count envp */
	int envc = 0;
	if (envp) while (envp[envc]) envc++;

	/* Serialize W64_OP_START */
	uint32_t path_len = (uint32_t)strlen(path);
	size_t start_sz = 4 + 4 + path_len + 8 + 8 + 4 + 4;
	for (int i = 0; i < argc; i++) start_sz += 4 + strlen(argv[i]);
	for (int i = 0; i < envc; i++) start_sz += 4 + strlen(envp[i]);

	uint8_t *start_buf = (uint8_t *)malloc(start_sz);
	if (!start_buf) { close(vfd); close(bin_fd); return 126; }
	size_t off = 0;
	put_u32(start_buf + off, (uint32_t)getpid()); off += 4;
	put_u32(start_buf + off, path_len); off += 4;
	memcpy(start_buf + off, path, path_len); off += path_len;
	put_u64(start_buf + off, (uint64_t)st.st_size); off += 8;
	uint64_t mtime_ns = (uint64_t)st.st_mtim.tv_sec * 1000000000ULL + (uint64_t)st.st_mtim.tv_nsec;
	put_u64(start_buf + off, mtime_ns); off += 8;
	put_u32(start_buf + off, (uint32_t)argc); off += 4;
	for (int i = 0; i < argc; i++) {
		uint32_t l = (uint32_t)strlen(argv[i]);
		put_u32(start_buf + off, l); off += 4;
		memcpy(start_buf + off, argv[i], l); off += l;
	}
	put_u32(start_buf + off, (uint32_t)envc); off += 4;
	for (int i = 0; i < envc; i++) {
		uint32_t l = (uint32_t)strlen(envp[i]);
		put_u32(start_buf + off, l); off += 4;
		memcpy(start_buf + off, envp[i], l); off += l;
	}

	int ok = send_frame(vfd, W64_OP_START, start_buf, (uint32_t)off);
	free(start_buf);
	if (ok != 0) { close(vfd); close(bin_fd); return 126; }

	uint32_t op = 0, flen = 0;
	uint8_t *fbuf = NULL;
	if (recv_frame(vfd, &op, &fbuf, &flen) != 0 || op != W64_OP_NEED_BYTES || flen < 4) {
		free(fbuf); close(vfd); close(bin_fd); return 126;
	}
	uint32_t need_bytes = get_u32(fbuf);
	free(fbuf);

	if (need_bytes) {
		uint8_t *chunk = (uint8_t *)malloc(1U << 20);
		if (!chunk) { close(vfd); close(bin_fd); return 126; }
		for (;;) {
			ssize_t n = read(bin_fd, chunk, 1U << 20);
			if (n < 0) {
				if (errno == EINTR) continue;
				free(chunk); close(vfd); close(bin_fd); return 126;
			}
			if (n == 0) break;
			if (send_frame(vfd, W64_OP_BYTES, chunk, (uint32_t)n) != 0) {
				free(chunk); close(vfd); close(bin_fd); return 126;
			}
		}
		free(chunk);
		if (send_frame(vfd, W64_OP_BYTES, NULL, 0) != 0) {
			close(vfd); close(bin_fd); return 126;
		}
	}
	close(bin_fd);

	/* Wait for W64_OP_READY */
	if (recv_frame(vfd, &op, &fbuf, &flen) != 0 || op != W64_OP_READY) {
		free(fbuf); close(vfd); return 126;
	}
	free(fbuf);

	struct w64_session sess;
	sess.vsock_fd = vfd;
	pthread_mutex_init(&sess.write_mu, NULL);

	int exit_code = 0;
	for (;;) {
		op = 0; flen = 0; fbuf = NULL;
		if (recv_frame(vfd, &op, &fbuf, &flen) != 0) break;
		if (op == W64_OP_EXIT) {
			if (flen >= 4) exit_code = (int)get_u32(fbuf);
			free(fbuf);
			break;
		}
		if (op == W64_OP_SYSCALL) {
			struct w64_call_job *job = (struct w64_call_job *)malloc(sizeof(*job));
			if (!job) { free(fbuf); break; }
			job->sess = &sess;
			job->payload = fbuf;
			job->len = flen;
			/* Dispatch on a detached pthread so blocking syscalls (epoll_pwait, read)
			 * from one worker thread never stall syscalls from sibling threads! */
			pthread_t th;
			pthread_attr_t attr;
			pthread_attr_init(&attr);
			pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
			if (pthread_create(&th, &attr, run_syscall_job, job) != 0) {
				/* Fallback: run inline */
				run_syscall_job(job);
			}
			pthread_attr_destroy(&attr);
			continue;
		}
		free(fbuf);
	}

	if (vfd_out) __atomic_store_n(vfd_out, -1, __ATOMIC_RELEASE);
	close(vfd);
	return exit_code;
}

int kwwasm64_exec_path(const char *path, int argc, char *const argv[], char *const envp[]) {
	return kwwasm64_exec_path_ex(path, argc, argv, envp, NULL);
}

#ifndef KWWASM64_LIBRARY
extern char **environ;
int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: kwwasm64 <path.wasm> [args...]\n");
		return 1;
	}
	return kwwasm64_exec_path(argv[1], argc - 1, argv + 1, environ);
}
#endif
