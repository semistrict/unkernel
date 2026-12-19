// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// Standalone --disk and --blk-fd callbacks shared by the wasm2c hosts.

#ifndef UNKERNEL_FD_DISK_H
#define UNKERNEL_FD_DISK_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "unkernel_w2c.h"

struct fd_disk {
	int fd;
	int close_on_exit;
	int ro;
	/* Only the guest thread runs these synchronous block callbacks. */
	int flush_failed;
};

static int fd_disk_read(void *ctx, uint64_t offset, uint8_t *buf, size_t len) {
	struct fd_disk *d = (struct fd_disk *)ctx;
	size_t off = 0;
	while (off < len) {
		ssize_t n = pread(d->fd, buf + off, len - off, (off_t)(offset + off));
		if (n < 0) {
			if (errno == EINTR) continue;
			return -KW_EIO;
		}
		if (n == 0) {
			memset(buf + off, 0, len - off);
			break;
		}
		off += (size_t)n;
	}
	return 0;
}

static int fd_disk_write(void *ctx, uint64_t offset, const uint8_t *buf, size_t len) {
	struct fd_disk *d = (struct fd_disk *)ctx;
	if (d->ro)
		return -KW_EROFS;
	if (d->flush_failed)
		return -KW_EIO;
	size_t off = 0;
	while (off < len) {
		ssize_t n = pwrite(d->fd, buf + off, len - off, (off_t)(offset + off));
		if (n < 0) {
			if (errno == EINTR) continue;
			return -KW_EIO;
		}
		off += (size_t)n;
	}
	return 0;
}

static int fd_disk_flush(void *ctx) {
	struct fd_disk *d = (struct fd_disk *)ctx;
	if (d->ro)
		return 0;
	if (d->flush_failed)
		return -KW_EIO;
	/* Darwin fsync alone does not drain the drive's volatile cache. */
	int rc;
	do {
#if defined(__APPLE__)
		rc = fcntl(d->fd, F_FULLFSYNC);
#else
		rc = fsync(d->fd);
#endif
	} while (rc < 0 && errno == EINTR);
	if (rc == 0)
		return 0;
	/* Writeback may have discarded dirty pages. A successful retry
	 * cannot prove the missing writes ever reached the disk. */
	d->flush_failed = 1;
	return -KW_EIO;
}

static int add_fd_disk(struct fd_disk *fd_disks, kw_w2c_blk_ops_t *blk_ops,
                       size_t *num_disks, int fd, int ro, int close_on_exit) {
	if (*num_disks >= KW_W2C_MAX_DISKS) {
		fprintf(stderr, "wasm2c-host: too many disks (max %u)\n", KW_W2C_MAX_DISKS);
		return -1;
	}
	struct stat st;
	if (fstat(fd, &st) != 0) {
		perror("wasm2c-host: fstat disk");
		return -1;
	}
	uint64_t size = (uint64_t)st.st_size & ~511ULL;
	size_t idx = (*num_disks)++;
	fd_disks[idx].fd = fd;
	fd_disks[idx].ro = ro;
	fd_disks[idx].close_on_exit = close_on_exit;
	fd_disks[idx].flush_failed = 0;

	memset(&blk_ops[idx], 0, sizeof(blk_ops[idx]));
	blk_ops[idx].ctx = &fd_disks[idx];
	blk_ops[idx].info.size = size;
	blk_ops[idx].info.flags = ro ? KW_W2C_BLK_F_RO : KW_W2C_BLK_F_FLUSH;
	blk_ops[idx].info.block_size = 512;
	blk_ops[idx].read = fd_disk_read;
	blk_ops[idx].write = fd_disk_write;
	blk_ops[idx].flush = fd_disk_flush;
	return 0;
}

#endif
