/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 rekernel contributors */
/*
 * Direct WASI preview 1 -> named `kw_sys_<name>` kernel syscall bridge.
 *
 * Every WASI entrypoint calls the exact-arity per-syscall `kw_sys_<name>`
 * symbol directly (zero `kw_uk_syscall` / `pt_regs` / `sys_call_table`
 * indirection). When fused into a rekernel unikernel (both native `wasm2c`
 * and `--target web`), LLVM LTO, Binaryen `wasm-opt`, and PGO inline WASI
 * calls directly into the Linux 7.3 kernel handlers and dead-code-eliminate
 * unused WASI imports and syscalls.
 */

#define _GNU_SOURCE
#include "wasi_kw_sys.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

/* Direct per-syscall exact-arity wasm64 kernel entrypoints. */
extern long kw_sys_openat(long dirfd, long path, long flags, long mode);
extern long kw_sys_close(long fd);
extern long kw_sys_read(long fd, long buf, long count);
extern long kw_sys_write(long fd, long buf, long count);
extern long kw_sys_pread64(long fd, long buf, long count, long pos);
extern long kw_sys_pwrite64(long fd, long buf, long count, long pos);
extern long kw_sys_lseek(long fd, long offset, long whence);
extern long kw_sys_fstat(long fd, long statbuf);
extern long kw_sys_newfstatat(long dirfd, long path, long statbuf, long flags);
extern long kw_sys_ftruncate(long fd, long length);
extern long kw_sys_fallocate(long fd, long mode, long offset, long len);
extern long kw_sys_fsync(long fd);
extern long kw_sys_fdatasync(long fd);
extern long kw_sys_fcntl(long fd, long cmd, long arg);
extern long kw_sys_dup3(long oldfd, long newfd, long flags);
extern long kw_sys_getdents64(long fd, long dirp, long count);
extern long kw_sys_mkdirat(long dirfd, long path, long mode);
extern long kw_sys_unlinkat(long dirfd, long path, long flags);
extern long kw_sys_renameat(long olddirfd, long oldpath, long newdirfd, long newpath);
extern long kw_sys_symlinkat(long target, long newdirfd, long linkpath);
extern long kw_sys_readlinkat(long dirfd, long path, long buf, long bufsiz);
extern long kw_sys_linkat(long olddirfd, long oldpath, long newdirfd, long newpath, long flags);
extern long kw_sys_utimensat(long dirfd, long path, long times, long flags);
extern long kw_sys_clock_gettime(long clk_id, long tp);
extern long kw_sys_clock_getres(long clk_id, long tp);
extern long kw_sys_getrandom(long buf, long buflen, long flags);
extern long kw_sys_sched_yield(void);
extern long kw_sys_exit_group(long status);

/* WASI preview 1 errno codes */
enum {
	WASI_ESUCCESS = 0,
	WASI_E2BIG = 1,
	WASI_EACCES = 2,
	WASI_EAGAIN = 6,
	WASI_EBADF = 8,
	WASI_EBUSY = 10,
	WASI_EEXIST = 20,
	WASI_EFAULT = 21,
	WASI_EFBIG = 22,
	WASI_EINTR = 27,
	WASI_EINVAL = 28,
	WASI_EIO = 29,
	WASI_EISDIR = 31,
	WASI_ELOOP = 32,
	WASI_EMFILE = 33,
	WASI_ENAMETOOLONG = 37,
	WASI_ENFILE = 41,
	WASI_ENODEV = 43,
	WASI_ENOENT = 44,
	WASI_ENOMEM = 48,
	WASI_ENOSPC = 51,
	WASI_ENOSYS = 52,
	WASI_ENOTDIR = 54,
	WASI_ENOTEMPTY = 55,
	WASI_ENOTSUP = 58,
	WASI_EPERM = 63,
	WASI_EPIPE = 64,
	WASI_ERANGE = 68,
	WASI_EROFS = 69,
	WASI_ESPIPE = 70,
	WASI_EXDEV = 75,
};

static inline kw_wasi_errno_t linux_ret_to_wasi(long r) {
	if (r >= 0) return WASI_ESUCCESS;
	switch (-r) {
	case EPERM:        return WASI_EPERM;
	case ENOENT:       return WASI_ENOENT;
	case EINTR:        return WASI_EINTR;
	case EIO:          return WASI_EIO;
	case E2BIG:        return WASI_E2BIG;
	case EBADF:        return WASI_EBADF;
	case EAGAIN:       return WASI_EAGAIN;
	case ENOMEM:       return WASI_ENOMEM;
	case EACCES:       return WASI_EACCES;
	case EFAULT:       return WASI_EFAULT;
	case EBUSY:        return WASI_EBUSY;
	case EEXIST:       return WASI_EEXIST;
	case EXDEV:        return WASI_EXDEV;
	case ENODEV:       return WASI_ENODEV;
	case ENOTDIR:      return WASI_ENOTDIR;
	case EISDIR:       return WASI_EISDIR;
	case EINVAL:       return WASI_EINVAL;
	case ENFILE:       return WASI_ENFILE;
	case EMFILE:       return WASI_EMFILE;
	case EFBIG:        return WASI_EFBIG;
	case ENOSPC:       return WASI_ENOSPC;
	case ESPIPE:       return WASI_ESPIPE;
	case EROFS:        return WASI_EROFS;
	case EPIPE:        return WASI_EPIPE;
	case ERANGE:       return WASI_ERANGE;
	case ENAMETOOLONG: return WASI_ENAMETOOLONG;
	case ENOSYS:       return WASI_ENOSYS;
	case ENOTEMPTY:    return WASI_ENOTEMPTY;
	case ELOOP:        return WASI_ELOOP;
	case ENOTSUP:      return WASI_ENOTSUP;
	default:           return WASI_EIO;
	}
}

static inline uint8_t mode_to_wasi_filetype(mode_t m) {
	switch (m & S_IFMT) {
	case S_IFBLK:  return 1;
	case S_IFCHR:  return 2;
	case S_IFDIR:  return 3;
	case S_IFREG:  return 4;
	case S_IFSOCK: return 6;
	case S_IFLNK:  return 7;
	default:       return 0;
	}
}

static inline void stat_to_wasi_filestat(const struct stat *st, struct kw_wasi_filestat *out) {
	memset(out, 0, sizeof(*out));
	out->dev = (uint64_t)st->st_dev;
	out->ino = (uint64_t)st->st_ino;
	out->filetype = mode_to_wasi_filetype(st->st_mode);
	out->nlink = (uint64_t)st->st_nlink;
	out->size = (uint64_t)st->st_size;
	out->atim = (uint64_t)st->st_atim.tv_sec * 1000000000ULL + (uint64_t)st->st_atim.tv_nsec;
	out->mtim = (uint64_t)st->st_mtim.tv_sec * 1000000000ULL + (uint64_t)st->st_mtim.tv_nsec;
	out->ctim = (uint64_t)st->st_ctim.tv_sec * 1000000000ULL + (uint64_t)st->st_ctim.tv_nsec;
}

static inline int copy_cpath(const char *path, kw_wasi_size_t path_len, char out[PATH_MAX]) {
	if (path_len >= PATH_MAX) return -ENAMETOOLONG;
	memcpy(out, path, path_len);
	out[path_len] = '\0';
	return 0;
}

static int g_wasi_argc = 0;
static char *const *g_wasi_argv = NULL;
static char *const *g_wasi_envp = NULL;
static int g_wasi_preopen_fd = 3;

void kw_wasi_init_process(int argc, char *const argv[], char *const envp[]) {
	g_wasi_argc = argc;
	g_wasi_argv = argv;
	g_wasi_envp = envp;
	long root = kw_sys_openat(AT_FDCWD, (long)"/", O_RDONLY | O_DIRECTORY, 0);
	if (root >= 0) {
		if (root != 3) {
			kw_sys_dup3(root, 3, 0);
			kw_sys_close(root);
		}
		g_wasi_preopen_fd = 3;
	}
}

kw_wasi_errno_t kw_wasi_args_sizes_get(kw_wasi_size_t *argc_out, kw_wasi_size_t *argv_buf_size_out) {
	kw_wasi_size_t total = 0;
	for (int i = 0; i < g_wasi_argc; i++) total += (kw_wasi_size_t)strlen(g_wasi_argv[i]) + 1;
	*argc_out = (kw_wasi_size_t)g_wasi_argc;
	*argv_buf_size_out = total;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_args_get(char **argv_out, char *argv_buf) {
	char *p = argv_buf;
	for (int i = 0; i < g_wasi_argc; i++) {
		size_t n = strlen(g_wasi_argv[i]) + 1;
		argv_out[i] = p;
		memcpy(p, g_wasi_argv[i], n);
		p += n;
	}
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_environ_sizes_get(kw_wasi_size_t *envc_out, kw_wasi_size_t *env_buf_size_out) {
	kw_wasi_size_t count = 0, total = 0;
	if (g_wasi_envp) {
		for (; g_wasi_envp[count]; count++) total += (kw_wasi_size_t)strlen(g_wasi_envp[count]) + 1;
	}
	*envc_out = count;
	*env_buf_size_out = total;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_environ_get(char **env_out, char *env_buf) {
	char *p = env_buf;
	if (g_wasi_envp) {
		for (kw_wasi_size_t i = 0; g_wasi_envp[i]; i++) {
			size_t n = strlen(g_wasi_envp[i]) + 1;
			env_out[i] = p;
			memcpy(p, g_wasi_envp[i], n);
			p += n;
		}
	}
	return WASI_ESUCCESS;
}

static inline long wasi_clock_to_linux(uint32_t clk) {
	switch (clk) {
	case 0: return CLOCK_REALTIME;
	case 1: return CLOCK_MONOTONIC;
	case 2: return CLOCK_PROCESS_CPUTIME_ID;
	case 3: return CLOCK_THREAD_CPUTIME_ID;
	default: return -1;
	}
}

kw_wasi_errno_t kw_wasi_clock_res_get(uint32_t clock_id, kw_wasi_timestamp_t *res_out) {
	long clk = wasi_clock_to_linux(clock_id);
	if (clk < 0) return WASI_EINVAL;
	struct timespec ts;
	long r = kw_sys_clock_getres(clk, (long)&ts);
	if (r < 0) return linux_ret_to_wasi(r);
	*res_out = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_clock_time_get(uint32_t clock_id, kw_wasi_timestamp_t precision, kw_wasi_timestamp_t *time_out) {
	(void)precision;
	long clk = wasi_clock_to_linux(clock_id);
	if (clk < 0) return WASI_EINVAL;
	struct timespec ts;
	long r = kw_sys_clock_gettime(clk, (long)&ts);
	if (r < 0) return linux_ret_to_wasi(r);
	*time_out = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_random_get(void *buf, kw_wasi_size_t buf_len) {
	uint8_t *p = (uint8_t *)buf;
	kw_wasi_size_t rem = buf_len;
	while (rem > 0) {
		long r = kw_sys_getrandom((long)p, (long)rem, 0);
		if (r < 0) {
			if (r == -EINTR) continue;
			return linux_ret_to_wasi(r);
		}
		p += r;
		rem -= (kw_wasi_size_t)r;
	}
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_sched_yield(void) {
	return linux_ret_to_wasi(kw_sys_sched_yield());
}

void kw_wasi_proc_exit(uint32_t code) {
	kw_sys_exit_group((long)(code & 0xff));
	for (;;) kw_sys_exit_group((long)(code & 0xff));
}

kw_wasi_errno_t kw_wasi_fd_prestat_get(kw_wasi_fd_t fd, struct kw_wasi_prestat *out) {
	if ((int)fd != g_wasi_preopen_fd) return WASI_EBADF;
	out->tag = 0; /* PREOPENTYPE_DIR */
	out->_pad[0] = out->_pad[1] = out->_pad[2] = 0;
	out->pr_name_len = 1; /* "/" */
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_prestat_dir_name(kw_wasi_fd_t fd, uint8_t *path, kw_wasi_size_t path_len) {
	if ((int)fd != g_wasi_preopen_fd) return WASI_EBADF;
	if (path_len < 1) return WASI_ENAMETOOLONG;
	path[0] = '/';
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_fdstat_get(kw_wasi_fd_t fd, struct kw_wasi_fdstat *out) {
	struct stat st;
	long r = kw_sys_fstat((long)fd, (long)&st);
	if (r < 0) return linux_ret_to_wasi(r);
	long fl = kw_sys_fcntl((long)fd, F_GETFL, 0);
	memset(out, 0, sizeof(*out));
	out->fs_filetype = mode_to_wasi_filetype(st.st_mode);
	if (fl >= 0) {
		if (fl & O_APPEND) out->fs_flags |= 1;
		if (fl & O_NONBLOCK) out->fs_flags |= 8;
	}
	out->fs_rights_base = 0x1fffffffULL;
	out->fs_rights_inheriting = 0x1fffffffULL;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_fdstat_set_flags(kw_wasi_fd_t fd, uint16_t flags) {
	long cur = kw_sys_fcntl((long)fd, F_GETFL, 0);
	if (cur < 0) return linux_ret_to_wasi(cur);
	cur &= ~(O_APPEND | O_NONBLOCK);
	if (flags & 1) cur |= O_APPEND;
	if (flags & 8) cur |= O_NONBLOCK;
	return linux_ret_to_wasi(kw_sys_fcntl((long)fd, F_SETFL, cur));
}

kw_wasi_errno_t kw_wasi_fd_filestat_get(kw_wasi_fd_t fd, struct kw_wasi_filestat *out) {
	struct stat st;
	long r = kw_sys_fstat((long)fd, (long)&st);
	if (r < 0) return linux_ret_to_wasi(r);
	stat_to_wasi_filestat(&st, out);
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_filestat_set_size(kw_wasi_fd_t fd, kw_wasi_filesize_t size) {
	return linux_ret_to_wasi(kw_sys_ftruncate((long)fd, (long)size));
}

static inline void fill_timespecs(kw_wasi_timestamp_t atim, kw_wasi_timestamp_t mtim, uint16_t fst_flags, struct timespec ts[2]) {
	if (fst_flags & 2) { ts[0].tv_sec = 0; ts[0].tv_nsec = UTIME_NOW; }
	else if (fst_flags & 1) { ts[0].tv_sec = (time_t)(atim / 1000000000ULL); ts[0].tv_nsec = (long)(atim % 1000000000ULL); }
	else { ts[0].tv_sec = 0; ts[0].tv_nsec = UTIME_OMIT; }

	if (fst_flags & 8) { ts[1].tv_sec = 0; ts[1].tv_nsec = UTIME_NOW; }
	else if (fst_flags & 4) { ts[1].tv_sec = (time_t)(mtim / 1000000000ULL); ts[1].tv_nsec = (long)(mtim % 1000000000ULL); }
	else { ts[1].tv_sec = 0; ts[1].tv_nsec = UTIME_OMIT; }
}

kw_wasi_errno_t kw_wasi_fd_filestat_set_times(kw_wasi_fd_t fd, kw_wasi_timestamp_t atim, kw_wasi_timestamp_t mtim, uint16_t fst_flags) {
	struct timespec ts[2];
	fill_timespecs(atim, mtim, fst_flags, ts);
	return linux_ret_to_wasi(kw_sys_utimensat((long)fd, 0, (long)ts, 0));
}

kw_wasi_errno_t kw_wasi_fd_read(kw_wasi_fd_t fd, const struct kw_wasi_iovec *iovs, kw_wasi_size_t iovs_len, kw_wasi_size_t *nread) {
	kw_wasi_size_t total = 0;
	for (kw_wasi_size_t i = 0; i < iovs_len; i++) {
		if (iovs[i].buf_len == 0) continue;
		long r = kw_sys_read((long)fd, (long)iovs[i].buf, (long)iovs[i].buf_len);
		if (r < 0) {
			if (total > 0) break;
			return linux_ret_to_wasi(r);
		}
		total += (kw_wasi_size_t)r;
		if ((kw_wasi_size_t)r < iovs[i].buf_len) break;
	}
	*nread = total;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_pread(kw_wasi_fd_t fd, const struct kw_wasi_iovec *iovs, kw_wasi_size_t iovs_len, kw_wasi_filesize_t offset, kw_wasi_size_t *nread) {
	kw_wasi_size_t total = 0;
	uint64_t off = offset;
	for (kw_wasi_size_t i = 0; i < iovs_len; i++) {
		if (iovs[i].buf_len == 0) continue;
		long r = kw_sys_pread64((long)fd, (long)iovs[i].buf, (long)iovs[i].buf_len, (long)off);
		if (r < 0) {
			if (total > 0) break;
			return linux_ret_to_wasi(r);
		}
		total += (kw_wasi_size_t)r;
		off += (uint64_t)r;
		if ((kw_wasi_size_t)r < iovs[i].buf_len) break;
	}
	*nread = total;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_write(kw_wasi_fd_t fd, const struct kw_wasi_ciovec *iovs, kw_wasi_size_t iovs_len, kw_wasi_size_t *nwritten) {
	kw_wasi_size_t total = 0;
	for (kw_wasi_size_t i = 0; i < iovs_len; i++) {
		if (iovs[i].buf_len == 0) continue;
		long r = kw_sys_write((long)fd, (long)iovs[i].buf, (long)iovs[i].buf_len);
		if (r < 0) {
			if (total > 0) break;
			return linux_ret_to_wasi(r);
		}
		total += (kw_wasi_size_t)r;
		if ((kw_wasi_size_t)r < iovs[i].buf_len) break;
	}
	*nwritten = total;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_pwrite(kw_wasi_fd_t fd, const struct kw_wasi_ciovec *iovs, kw_wasi_size_t iovs_len, kw_wasi_filesize_t offset, kw_wasi_size_t *nwritten) {
	kw_wasi_size_t total = 0;
	uint64_t off = offset;
	for (kw_wasi_size_t i = 0; i < iovs_len; i++) {
		if (iovs[i].buf_len == 0) continue;
		long r = kw_sys_pwrite64((long)fd, (long)iovs[i].buf, (long)iovs[i].buf_len, (long)off);
		if (r < 0) {
			if (total > 0) break;
			return linux_ret_to_wasi(r);
		}
		total += (kw_wasi_size_t)r;
		off += (uint64_t)r;
		if ((kw_wasi_size_t)r < iovs[i].buf_len) break;
	}
	*nwritten = total;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_seek(kw_wasi_fd_t fd, kw_wasi_filedelta_t offset, uint8_t whence, kw_wasi_filesize_t *newoffset) {
	long r = kw_sys_lseek((long)fd, (long)offset, (long)whence);
	if (r < 0) return linux_ret_to_wasi(r);
	*newoffset = (kw_wasi_filesize_t)r;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_tell(kw_wasi_fd_t fd, kw_wasi_filesize_t *offset) {
	long r = kw_sys_lseek((long)fd, 0, SEEK_CUR);
	if (r < 0) return linux_ret_to_wasi(r);
	*offset = (kw_wasi_filesize_t)r;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_close(kw_wasi_fd_t fd) {
	return linux_ret_to_wasi(kw_sys_close((long)fd));
}

kw_wasi_errno_t kw_wasi_fd_sync(kw_wasi_fd_t fd) {
	return linux_ret_to_wasi(kw_sys_fsync((long)fd));
}

kw_wasi_errno_t kw_wasi_fd_datasync(kw_wasi_fd_t fd) {
	return linux_ret_to_wasi(kw_sys_fdatasync((long)fd));
}

kw_wasi_errno_t kw_wasi_fd_allocate(kw_wasi_fd_t fd, kw_wasi_filesize_t offset, kw_wasi_filesize_t len) {
	return linux_ret_to_wasi(kw_sys_fallocate((long)fd, 0, (long)offset, (long)len));
}

struct linux_dirent64 {
	uint64_t d_ino;
	int64_t  d_off;
	uint16_t d_reclen;
	uint8_t  d_type;
	char     d_name[];
};

static inline uint8_t dt_to_wasi(uint8_t dt) {
	switch (dt) {
	case DT_BLK:  return 1;
	case DT_CHR:  return 2;
	case DT_DIR:  return 3;
	case DT_REG:  return 4;
	case DT_SOCK: return 6;
	case DT_LNK:  return 7;
	default:      return 0;
	}
}

kw_wasi_errno_t kw_wasi_fd_readdir(kw_wasi_fd_t fd, uint8_t *buf, kw_wasi_size_t buf_len, kw_wasi_dircookie_t cookie, kw_wasi_size_t *bufused) {
	long s = kw_sys_lseek((long)fd, (long)cookie, SEEK_SET);
	if (s < 0) return linux_ret_to_wasi(s);
	uint8_t raw[4096];
	kw_wasi_size_t used = 0;
	while (used < buf_len) {
		long n = kw_sys_getdents64((long)fd, (long)raw, (long)sizeof(raw));
		if (n < 0) return linux_ret_to_wasi(n);
		if (n == 0) break;
		long pos = 0;
		while (pos < n) {
			const struct linux_dirent64 *de = (const struct linux_dirent64 *)(raw + pos);
			pos += de->d_reclen;
			uint32_t nlen = (uint32_t)strlen(de->d_name);
			if (used + 24 > buf_len) { used = buf_len; break; }
			uint64_t d_next = (uint64_t)de->d_off;
			uint64_t d_ino = de->d_ino;
			uint8_t d_type = dt_to_wasi(de->d_type);
			memcpy(buf + used + 0, &d_next, 8);
			memcpy(buf + used + 8, &d_ino, 8);
			memcpy(buf + used + 16, &nlen, 4);
			buf[used + 20] = d_type;
			buf[used + 21] = buf[used + 22] = buf[used + 23] = 0;
			used += 24;
			kw_wasi_size_t avail = buf_len - used;
			kw_wasi_size_t copy = nlen < avail ? nlen : avail;
			memcpy(buf + used, de->d_name, copy);
			used += copy;
			if (copy < nlen) { used = buf_len; break; }
		}
	}
	*bufused = used;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_fd_renumber(kw_wasi_fd_t from, kw_wasi_fd_t to) {
	if (from == to) return WASI_ESUCCESS;
	long r = kw_sys_dup3((long)from, (long)to, 0);
	if (r < 0) return linux_ret_to_wasi(r);
	kw_sys_close((long)from);
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_path_open(kw_wasi_fd_t dirfd, uint32_t dirflags, const char *path, kw_wasi_size_t path_len,
                                  uint16_t oflags, kw_wasi_rights_t fs_rights_base, kw_wasi_rights_t fs_rights_inheriting,
                                  uint16_t fdflags, kw_wasi_fd_t *opened_fd) {
	(void)fs_rights_inheriting;
	char pbuf[PATH_MAX];
	int cp = copy_cpath(path, path_len, pbuf);
	if (cp < 0) return linux_ret_to_wasi(cp);

	int fl = 0;
	int want_read = (fs_rights_base & ((1ULL << 1) | (1ULL << 14))) != 0;
	int want_write = (fs_rights_base & ((1ULL << 6) | (1ULL << 22) | (1ULL << 8))) != 0;
	if (oflags & 2) fl |= O_RDONLY | O_DIRECTORY;
	else if (want_read && want_write) fl |= O_RDWR;
	else if (want_write) fl |= O_WRONLY;
	else fl |= O_RDONLY;

	if (oflags & 1) fl |= O_CREAT;
	if (oflags & 4) fl |= O_EXCL;
	if (oflags & 8) fl |= O_TRUNC;
	if (fdflags & 1) fl |= O_APPEND;
	if (fdflags & 8) fl |= O_NONBLOCK;
	if (!(dirflags & 1)) fl |= O_NOFOLLOW;

	long r = kw_sys_openat((long)dirfd, (long)pbuf, fl, 0666);
	if (r < 0) return linux_ret_to_wasi(r);
	*opened_fd = (kw_wasi_fd_t)r;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_path_filestat_get(kw_wasi_fd_t dirfd, uint32_t flags, const char *path, kw_wasi_size_t path_len, struct kw_wasi_filestat *out) {
	char pbuf[PATH_MAX];
	int cp = copy_cpath(path, path_len, pbuf);
	if (cp < 0) return linux_ret_to_wasi(cp);
	struct stat st;
	long r = kw_sys_newfstatat((long)dirfd, (long)pbuf, (long)&st, (flags & 1) ? 0 : AT_SYMLINK_NOFOLLOW);
	if (r < 0) return linux_ret_to_wasi(r);
	stat_to_wasi_filestat(&st, out);
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_path_filestat_set_times(kw_wasi_fd_t dirfd, uint32_t flags, const char *path, kw_wasi_size_t path_len,
                                                kw_wasi_timestamp_t atim, kw_wasi_timestamp_t mtim, uint16_t fst_flags) {
	char pbuf[PATH_MAX];
	int cp = copy_cpath(path, path_len, pbuf);
	if (cp < 0) return linux_ret_to_wasi(cp);
	struct timespec ts[2];
	fill_timespecs(atim, mtim, fst_flags, ts);
	return linux_ret_to_wasi(kw_sys_utimensat((long)dirfd, (long)pbuf, (long)ts, (flags & 1) ? 0 : AT_SYMLINK_NOFOLLOW));
}

kw_wasi_errno_t kw_wasi_path_create_directory(kw_wasi_fd_t dirfd, const char *path, kw_wasi_size_t path_len) {
	char pbuf[PATH_MAX];
	int cp = copy_cpath(path, path_len, pbuf);
	if (cp < 0) return linux_ret_to_wasi(cp);
	return linux_ret_to_wasi(kw_sys_mkdirat((long)dirfd, (long)pbuf, 0777));
}

kw_wasi_errno_t kw_wasi_path_remove_directory(kw_wasi_fd_t dirfd, const char *path, kw_wasi_size_t path_len) {
	char pbuf[PATH_MAX];
	int cp = copy_cpath(path, path_len, pbuf);
	if (cp < 0) return linux_ret_to_wasi(cp);
	return linux_ret_to_wasi(kw_sys_unlinkat((long)dirfd, (long)pbuf, AT_REMOVEDIR));
}

kw_wasi_errno_t kw_wasi_path_unlink_file(kw_wasi_fd_t dirfd, const char *path, kw_wasi_size_t path_len) {
	char pbuf[PATH_MAX];
	int cp = copy_cpath(path, path_len, pbuf);
	if (cp < 0) return linux_ret_to_wasi(cp);
	return linux_ret_to_wasi(kw_sys_unlinkat((long)dirfd, (long)pbuf, 0));
}

kw_wasi_errno_t kw_wasi_path_rename(kw_wasi_fd_t old_fd, const char *old_path, kw_wasi_size_t old_path_len,
                                    kw_wasi_fd_t new_fd, const char *new_path, kw_wasi_size_t new_path_len) {
	char p1[PATH_MAX], p2[PATH_MAX];
	int c1 = copy_cpath(old_path, old_path_len, p1);
	if (c1 < 0) return linux_ret_to_wasi(c1);
	int c2 = copy_cpath(new_path, new_path_len, p2);
	if (c2 < 0) return linux_ret_to_wasi(c2);
	return linux_ret_to_wasi(kw_sys_renameat((long)old_fd, (long)p1, (long)new_fd, (long)p2));
}

kw_wasi_errno_t kw_wasi_path_symlink(const char *old_path, kw_wasi_size_t old_path_len,
                                     kw_wasi_fd_t fd, const char *new_path, kw_wasi_size_t new_path_len) {
	char p1[PATH_MAX], p2[PATH_MAX];
	int c1 = copy_cpath(old_path, old_path_len, p1);
	if (c1 < 0) return linux_ret_to_wasi(c1);
	int c2 = copy_cpath(new_path, new_path_len, p2);
	if (c2 < 0) return linux_ret_to_wasi(c2);
	return linux_ret_to_wasi(kw_sys_symlinkat((long)p1, (long)fd, (long)p2));
}

kw_wasi_errno_t kw_wasi_path_readlink(kw_wasi_fd_t fd, const char *path, kw_wasi_size_t path_len,
                                      uint8_t *buf, kw_wasi_size_t buf_len, kw_wasi_size_t *bufused) {
	char pbuf[PATH_MAX];
	int cp = copy_cpath(path, path_len, pbuf);
	if (cp < 0) return linux_ret_to_wasi(cp);
	long r = kw_sys_readlinkat((long)fd, (long)pbuf, (long)buf, (long)buf_len);
	if (r < 0) return linux_ret_to_wasi(r);
	*bufused = (kw_wasi_size_t)r;
	return WASI_ESUCCESS;
}

kw_wasi_errno_t kw_wasi_path_link(kw_wasi_fd_t old_fd, uint32_t old_flags, const char *old_path, kw_wasi_size_t old_path_len,
                                  kw_wasi_fd_t new_fd, const char *new_path, kw_wasi_size_t new_path_len) {
	char p1[PATH_MAX], p2[PATH_MAX];
	int c1 = copy_cpath(old_path, old_path_len, p1);
	if (c1 < 0) return linux_ret_to_wasi(c1);
	int c2 = copy_cpath(new_path, new_path_len, p2);
	if (c2 < 0) return linux_ret_to_wasi(c2);
	return linux_ret_to_wasi(kw_sys_linkat((long)old_fd, (long)p1, (long)new_fd, (long)p2, (old_flags & 1) ? AT_SYMLINK_FOLLOW : 0));
}
