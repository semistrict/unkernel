/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 rekernel contributors */
/* Direct WASI preview 1 -> named `kw_sys_<name>` bridge for LTO + PGO inlining. */

#ifndef _REKERNEL_WASI_KW_SYS_H
#define _REKERNEL_WASI_KW_SYS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint16_t kw_wasi_errno_t;
typedef uint32_t kw_wasi_fd_t;
typedef uint32_t kw_wasi_size_t;
typedef uint64_t kw_wasi_filesize_t;
typedef uint64_t kw_wasi_timestamp_t;
typedef uint64_t kw_wasi_rights_t;
typedef uint64_t kw_wasi_dircookie_t;
typedef int64_t  kw_wasi_filedelta_t;

struct kw_wasi_iovec {
	uint8_t *buf;
	kw_wasi_size_t buf_len;
};

struct kw_wasi_ciovec {
	const uint8_t *buf;
	kw_wasi_size_t buf_len;
};

struct kw_wasi_fdstat {
	uint8_t fs_filetype;
	uint8_t _pad0;
	uint16_t fs_flags;
	uint32_t _pad1;
	kw_wasi_rights_t fs_rights_base;
	kw_wasi_rights_t fs_rights_inheriting;
};

struct kw_wasi_filestat {
	uint64_t dev;
	uint64_t ino;
	uint8_t filetype;
	uint8_t _pad[7];
	uint64_t nlink;
	kw_wasi_filesize_t size;
	kw_wasi_timestamp_t atim;
	kw_wasi_timestamp_t mtim;
	kw_wasi_timestamp_t ctim;
};

struct kw_wasi_prestat {
	uint8_t tag;
	uint8_t _pad[3];
	kw_wasi_size_t pr_name_len;
};

/* Initialize process argv/envp and default "/" preopen for direct WASI execution. */
void kw_wasi_init_process(int argc, char *const argv[], char *const envp[]);

kw_wasi_errno_t kw_wasi_args_sizes_get(kw_wasi_size_t *argc_out, kw_wasi_size_t *argv_buf_size_out);
kw_wasi_errno_t kw_wasi_args_get(char **argv_out, char *argv_buf);
kw_wasi_errno_t kw_wasi_environ_sizes_get(kw_wasi_size_t *envc_out, kw_wasi_size_t *env_buf_size_out);
kw_wasi_errno_t kw_wasi_environ_get(char **env_out, char *env_buf);

kw_wasi_errno_t kw_wasi_clock_res_get(uint32_t clock_id, kw_wasi_timestamp_t *res_out);
kw_wasi_errno_t kw_wasi_clock_time_get(uint32_t clock_id, kw_wasi_timestamp_t precision, kw_wasi_timestamp_t *time_out);
kw_wasi_errno_t kw_wasi_random_get(void *buf, kw_wasi_size_t buf_len);
kw_wasi_errno_t kw_wasi_sched_yield(void);
void kw_wasi_proc_exit(uint32_t code);

kw_wasi_errno_t kw_wasi_fd_prestat_get(kw_wasi_fd_t fd, struct kw_wasi_prestat *out);
kw_wasi_errno_t kw_wasi_fd_prestat_dir_name(kw_wasi_fd_t fd, uint8_t *path, kw_wasi_size_t path_len);
kw_wasi_errno_t kw_wasi_fd_fdstat_get(kw_wasi_fd_t fd, struct kw_wasi_fdstat *out);
kw_wasi_errno_t kw_wasi_fd_fdstat_set_flags(kw_wasi_fd_t fd, uint16_t flags);
kw_wasi_errno_t kw_wasi_fd_filestat_get(kw_wasi_fd_t fd, struct kw_wasi_filestat *out);
kw_wasi_errno_t kw_wasi_fd_filestat_set_size(kw_wasi_fd_t fd, kw_wasi_filesize_t size);
kw_wasi_errno_t kw_wasi_fd_filestat_set_times(kw_wasi_fd_t fd, kw_wasi_timestamp_t atim, kw_wasi_timestamp_t mtim, uint16_t fst_flags);
kw_wasi_errno_t kw_wasi_fd_read(kw_wasi_fd_t fd, const struct kw_wasi_iovec *iovs, kw_wasi_size_t iovs_len, kw_wasi_size_t *nread);
kw_wasi_errno_t kw_wasi_fd_pread(kw_wasi_fd_t fd, const struct kw_wasi_iovec *iovs, kw_wasi_size_t iovs_len, kw_wasi_filesize_t offset, kw_wasi_size_t *nread);
kw_wasi_errno_t kw_wasi_fd_write(kw_wasi_fd_t fd, const struct kw_wasi_ciovec *iovs, kw_wasi_size_t iovs_len, kw_wasi_size_t *nwritten);
kw_wasi_errno_t kw_wasi_fd_pwrite(kw_wasi_fd_t fd, const struct kw_wasi_ciovec *iovs, kw_wasi_size_t iovs_len, kw_wasi_filesize_t offset, kw_wasi_size_t *nwritten);
kw_wasi_errno_t kw_wasi_fd_seek(kw_wasi_fd_t fd, kw_wasi_filedelta_t offset, uint8_t whence, kw_wasi_filesize_t *newoffset);
kw_wasi_errno_t kw_wasi_fd_tell(kw_wasi_fd_t fd, kw_wasi_filesize_t *offset);
kw_wasi_errno_t kw_wasi_fd_close(kw_wasi_fd_t fd);
kw_wasi_errno_t kw_wasi_fd_sync(kw_wasi_fd_t fd);
kw_wasi_errno_t kw_wasi_fd_datasync(kw_wasi_fd_t fd);
kw_wasi_errno_t kw_wasi_fd_allocate(kw_wasi_fd_t fd, kw_wasi_filesize_t offset, kw_wasi_filesize_t len);
kw_wasi_errno_t kw_wasi_fd_readdir(kw_wasi_fd_t fd, uint8_t *buf, kw_wasi_size_t buf_len, kw_wasi_dircookie_t cookie, kw_wasi_size_t *bufused);
kw_wasi_errno_t kw_wasi_fd_renumber(kw_wasi_fd_t from, kw_wasi_fd_t to);

kw_wasi_errno_t kw_wasi_path_open(kw_wasi_fd_t dirfd, uint32_t dirflags, const char *path, kw_wasi_size_t path_len,
                                  uint16_t oflags, kw_wasi_rights_t fs_rights_base, kw_wasi_rights_t fs_rights_inheriting,
                                  uint16_t fdflags, kw_wasi_fd_t *opened_fd);
kw_wasi_errno_t kw_wasi_path_filestat_get(kw_wasi_fd_t dirfd, uint32_t flags, const char *path, kw_wasi_size_t path_len, struct kw_wasi_filestat *out);
kw_wasi_errno_t kw_wasi_path_filestat_set_times(kw_wasi_fd_t dirfd, uint32_t flags, const char *path, kw_wasi_size_t path_len,
                                                kw_wasi_timestamp_t atim, kw_wasi_timestamp_t mtim, uint16_t fst_flags);
kw_wasi_errno_t kw_wasi_path_create_directory(kw_wasi_fd_t dirfd, const char *path, kw_wasi_size_t path_len);
kw_wasi_errno_t kw_wasi_path_remove_directory(kw_wasi_fd_t dirfd, const char *path, kw_wasi_size_t path_len);
kw_wasi_errno_t kw_wasi_path_unlink_file(kw_wasi_fd_t dirfd, const char *path, kw_wasi_size_t path_len);
kw_wasi_errno_t kw_wasi_path_rename(kw_wasi_fd_t old_fd, const char *old_path, kw_wasi_size_t old_path_len,
                                    kw_wasi_fd_t new_fd, const char *new_path, kw_wasi_size_t new_path_len);
kw_wasi_errno_t kw_wasi_path_symlink(const char *old_path, kw_wasi_size_t old_path_len,
                                     kw_wasi_fd_t fd, const char *new_path, kw_wasi_size_t new_path_len);
kw_wasi_errno_t kw_wasi_path_readlink(kw_wasi_fd_t fd, const char *path, kw_wasi_size_t path_len,
                                      uint8_t *buf, kw_wasi_size_t buf_len, kw_wasi_size_t *bufused);
kw_wasi_errno_t kw_wasi_path_link(kw_wasi_fd_t old_fd, uint32_t old_flags, const char *old_path, kw_wasi_size_t old_path_len,
                                  kw_wasi_fd_t new_fd, const char *new_path, kw_wasi_size_t new_path_len);

#ifdef __cplusplus
}
#endif

#endif
