// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Guest test program for XFS + FS_DAX on kwdax (/dev/kwdax0).
// Built with: zig cc -target aarch64-linux-musl -mcpu=generic -static -O2 -s -o daxtest test/dax/daxtest.c

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef STATX_ATTR_DAX
#define STATX_ATTR_DAX 0x00200000ULL
#endif

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif

#ifndef FALLOC_FL_KEEP_SIZE
#define FALLOC_FL_KEEP_SIZE 0x01
#endif

#ifndef FALLOC_FL_PUNCH_HOLE
#define FALLOC_FL_PUNCH_HOLE 0x02
#endif

struct kstatx_ts {
	int64_t tv_sec;
	uint32_t tv_nsec;
	int32_t __reserved;
};

struct kstatx {
	uint32_t stx_mask;
	uint32_t stx_blksize;
	uint64_t stx_attributes;
	uint32_t stx_nlink;
	uint32_t stx_uid;
	uint32_t stx_gid;
	uint16_t stx_mode;
	uint16_t __spare0[1];
	uint64_t stx_ino;
	uint64_t stx_size;
	uint64_t stx_blocks;
	uint64_t stx_attributes_mask;
	struct kstatx_ts stx_atime;
	struct kstatx_ts stx_btime;
	struct kstatx_ts stx_ctime;
	struct kstatx_ts stx_mtime;
	uint32_t stx_rdev_major;
	uint32_t stx_rdev_minor;
	uint32_t stx_dev_major;
	uint32_t stx_dev_minor;
	uint64_t stx_mnt_id;
	uint32_t stx_dio_mem_align;
	uint32_t stx_dio_offset_align;
	uint64_t stx_subvol;
	uint32_t stx_atomic_write_unit_min;
	uint32_t stx_atomic_write_unit_max;
	uint32_t stx_atomic_write_segments_max;
	uint32_t stx_dio_read_offset_align;
	uint32_t stx_atomic_write_unit_max_opt;
	uint32_t __spare2[1];
	uint64_t __spare3[8];
};

/* XFS growfs ioctl (fs/xfs/libxfs/xfs_fs.h). */
struct xfs_growfs_data {
	uint64_t newblocks;
	uint32_t imaxpct;
};
#define XFS_IOC_FSGROWFSDATA _IOW('X', 110, struct xfs_growfs_data)

/* FITRIM ioctl (include/uapi/linux/fs.h). */
struct kfstrim_range {
	uint64_t start;
	uint64_t len;
	uint64_t minlen;
};
#define KFITRIM _IOWR('X', 121, struct kfstrim_range)

#define MIB (1024UL * 1024UL)

static void die(const char *msg)
{
	fprintf(stderr, "FAIL: %s: %s\n", msg, strerror(errno));
	exit(1);
}

static void fsync_parent(const char *path)
{
	const char *slash = strrchr(path, '/');
	char dir[PATH_MAX];
	if (!slash) {
		strcpy(dir, ".");
	} else if (slash == path) {
		strcpy(dir, "/");
	} else {
		size_t n = (size_t)(slash - path);
		if (n >= sizeof(dir))
			die("parent path too long");
		memcpy(dir, path, n);
		dir[n] = '\0';
	}
	int dfd = open(dir, O_RDONLY | O_DIRECTORY);
	if (dfd < 0)
		die("open parent dir");
	if (fsync(dfd) != 0)
		die("fsync parent dir");
	close(dfd);
}

static void write_all(int fd, const uint8_t *buf, size_t len)
{
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);
		if (n <= 0) {
			if (n < 0 && errno == EINTR)
				continue;
			die("write");
		}
		off += (size_t)n;
	}
}

static void read_exact(int fd, uint8_t *buf, size_t len)
{
	size_t off = 0;
	while (off < len) {
		ssize_t n = read(fd, buf + off, len - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			die("read");
		}
		if (n == 0) {
			fprintf(stderr, "FAIL: unexpected EOF at %zu/%zu\n", off, len);
			exit(1);
		}
		off += (size_t)n;
	}
}

static int check_statx_dax(const char *path)
{
	struct kstatx stx;
	memset(&stx, 0, sizeof(stx));
	if (syscall(SYS_statx, AT_FDCWD, path, 0, 0x000007ffU, &stx) != 0)
		die("statx");
	printf("statx: attributes=0x%llx mask=0x%llx dax=%d\n",
	       (unsigned long long)stx.stx_attributes,
	       (unsigned long long)stx.stx_attributes_mask,
	       !!(stx.stx_attributes & STATX_ATTR_DAX));
	fflush(stdout);
	return (stx.stx_attributes & STATX_ATTR_DAX) ? 1 : 0;
}

static void init_mod251(uint8_t *tbl, size_t len)
{
	unsigned int r = 0;
	for (size_t i = 0; i < len; i++) {
		tbl[i] = (uint8_t)r;
		if (++r == 251)
			r = 0;
	}
}

static void fill_chunk_pattern(uint8_t *dst, const uint8_t *mod251, size_t len, uint8_t seed, size_t chunk_idx)
{
	uint8_t base = (uint8_t)(seed + (chunk_idx % 251));
	for (size_t i = 0; i < len; i++)
		dst[i] = (uint8_t)(base ^ mod251[i]);
}

static int cmd_rw_mmap(const char *path, int interactive_host)
{
	const size_t sz = 16 * 4096; /* 64 KiB = 16 pages */
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		die("open");

	if (!check_statx_dax(path)) {
		fprintf(stderr, "FAIL: STATX_ATTR_DAX is not set on %s (not using FS_DAX!)\n", path);
		return 1;
	}

	uint8_t *buf = malloc(sz);
	uint8_t *rbuf = malloc(sz);
	if (!buf || !rbuf)
		die("malloc");
	for (size_t i = 0; i < sz; i++)
		buf[i] = (uint8_t)((i * 131 + 17) & 0xff);

	if (write(fd, buf, sz) != (ssize_t)sz)
		die("write");
	if (pread(fd, rbuf, sz, 0) != (ssize_t)sz)
		die("pread");
	if (memcmp(buf, rbuf, sz) != 0) {
		fprintf(stderr, "FAIL: read/write mismatch\n");
		return 1;
	}
	printf("rw: ok (%zu bytes)\n", sz);

	volatile uint64_t *map = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED)
		die("mmap");

	/* Verify mmap sees the written bytes. */
	if (memcmp((const void *)map, buf, sz) != 0) {
		fprintf(stderr, "FAIL: mmap initial read mismatch\n");
		return 1;
	}

	/*
	 * Hot loop over all 16 pages through mmap(MAP_SHARED) so kwemu's JIT
	 * compiles it and executes 64-bit loads/stores through Sv48 PTEs
	 * targeting 64-bit DAX PFNs at >= 4 GiB.
	 */
	const size_t nwords = sz / sizeof(uint64_t);
	uint64_t acc = 0;
	for (int iter = 0; iter < 64; iter++) {
		for (size_t i = 0; i < nwords; i++) {
			uint64_t v = ((uint64_t)iter << 32) ^ (i * 0x9e3779b97f4a7c15ULL) ^ 0xdeadbeefcafebabeULL;
			map[i] = v;
		}
		for (size_t i = 0; i < nwords; i++) {
			uint64_t expect = ((uint64_t)iter << 32) ^ (i * 0x9e3779b97f4a7c15ULL) ^ 0xdeadbeefcafebabeULL;
			uint64_t got = map[i];
			if (got != expect) {
				fprintf(stderr, "FAIL: mmap hot-loop mismatch iter=%d i=%zu got=0x%llx expect=0x%llx\n",
					iter, i, (unsigned long long)got, (unsigned long long)expect);
				return 1;
			}
			acc ^= got;
		}
	}
	printf("mmap-jit: ok (64 passes x %zu words, acc=0x%llx)\n", nwords, (unsigned long long)acc);

	/* Write a unique marker via mmap WITHOUT msync/fsync so host can verify direct DAX visibility. */
	const char marker[] = "KWDAX_MMAP_DIRECT_MARKER_0123456789ABCDEF";
	memcpy((void *)map, marker, sizeof(marker));

	if (interactive_host) {
		printf("MMAP_READY %s\n", marker);
		fflush(stdout);
		char line[128];
		if (!fgets(line, sizeof(line), stdin))
			die("fgets host ack");
		/* Verify host's direct write into the DAX window is immediately visible via mmap! */
		const char host_reply[] = "KWDAX_HOST_DIRECT_REPLY_FEDCBA9876543210";
		if (memcmp((const void *)((const uint8_t *)map + 64), host_reply, sizeof(host_reply)) != 0) {
			fprintf(stderr, "FAIL: host direct DAX write not visible via mmap\n");
			return 1;
		}
		printf("mmap-host-direct: ok\n");
	}

	/* Verify pread() sees the mmap-written marker too. */
	char check[sizeof(marker)];
	if (pread(fd, check, sizeof(check), 0) != (ssize_t)sizeof(check))
		die("pread marker");
	if (memcmp(check, marker, sizeof(marker)) != 0) {
		fprintf(stderr, "FAIL: pread did not match mmap write\n");
		return 1;
	}

	if (munmap((void *)map, sz) != 0)
		die("munmap");
	if (fsync(fd) != 0)
		die("fsync");
	close(fd);
	free(buf);
	free(rbuf);
	printf("ALL_OK\n");
	fflush(stdout);
	return 0;
}

static int cmd_growfs(const char *mnt, uint64_t new_blocks)
{
	struct statvfs before, after;
	int fd = open(mnt, O_RDONLY | O_DIRECTORY);
	if (fd < 0)
		die("open mountpoint");
	if (fstatvfs(fd, &before) != 0)
		die("fstatvfs before");

	struct xfs_growfs_data gd = {
		.newblocks = new_blocks,
		.imaxpct = 25,
	};
	if (ioctl(fd, XFS_IOC_FSGROWFSDATA, &gd) != 0)
		die("XFS_IOC_FSGROWFSDATA");

	if (fstatvfs(fd, &after) != 0)
		die("fstatvfs after");
	close(fd);

	printf("growfs: blocks %llu -> %llu (bsize=%lu) bytes=%llu\n",
	       (unsigned long long)before.f_blocks,
	       (unsigned long long)after.f_blocks,
	       (unsigned long)after.f_frsize,
	       (unsigned long long)after.f_blocks * (unsigned long long)after.f_frsize);
	if (after.f_blocks <= before.f_blocks) {
		fprintf(stderr, "FAIL: filesystem did not grow\n");
		return 1;
	}
	fflush(stdout);
	return 0;
}

static int cmd_write_pattern(const char *path, size_t mib, uint8_t seed, const char *mode)
{
	int do_sync = strcmp(mode, "sync") == 0;
	int do_mmap = strcmp(mode, "mmap-nosync") == 0;
	if (!do_sync && !do_mmap && strcmp(mode, "nosync") != 0) {
		fprintf(stderr, "FAIL: invalid mode %s (expected sync|nosync|mmap-nosync)\n", mode);
		return 2;
	}

	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		die("open write-pattern");

	if (!check_statx_dax(path)) {
		fprintf(stderr, "FAIL: STATX_ATTR_DAX not set on %s\n", path);
		close(fd);
		return 1;
	}

	uint8_t *mod251 = malloc(MIB);
	uint8_t *chunk = malloc(MIB);
	if (!mod251 || !chunk)
		die("malloc");
	init_mod251(mod251, MIB);

	if (do_mmap) {
		/* Write initial data, then overwrite every page via MAP_SHARED without msync/fsync. */
		memset(chunk, 0xee, MIB);
		for (size_t c = 0; c < mib; c++)
			write_all(fd, chunk, MIB);
		size_t total = mib * MIB;
		uint8_t *map = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (map == MAP_FAILED)
			die("mmap write-pattern");
		for (size_t c = 0; c < mib; c++) {
			fill_chunk_pattern(chunk, mod251, MIB, seed, c);
			memcpy(map + c * MIB, chunk, MIB);
		}
		if (munmap(map, total) != 0)
			die("munmap write-pattern");
	} else {
		for (size_t c = 0; c < mib; c++) {
			fill_chunk_pattern(chunk, mod251, MIB, seed, c);
			write_all(fd, chunk, MIB);
		}
		if (do_sync) {
			if (fsync(fd) != 0)
				die("fsync");
			fsync_parent(path);
		}
	}

	close(fd);
	free(chunk);
	free(mod251);
	printf("write-pattern: ok %s %zu MiB seed=0x%02x mode=%s\n", path, mib, seed, mode);
	fflush(stdout);
	return 0;
}

static int cmd_verify_pattern(const char *path, size_t mib, uint8_t seed)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		die("open verify-pattern");

	if (!check_statx_dax(path)) {
		fprintf(stderr, "FAIL: STATX_ATTR_DAX not set on %s\n", path);
		close(fd);
		return 1;
	}

	struct stat st;
	if (fstat(fd, &st) != 0)
		die("fstat");
	uint64_t expected_len = (uint64_t)mib * (uint64_t)MIB;
	if ((uint64_t)st.st_size != expected_len) {
		fprintf(stderr, "FAIL: %s size=%llu expected=%llu\n",
			path, (unsigned long long)st.st_size, (unsigned long long)expected_len);
		close(fd);
		return 1;
	}

	uint8_t *mod251 = malloc(MIB);
	uint8_t *expect = malloc(MIB);
	uint8_t *actual = malloc(MIB);
	if (!mod251 || !expect || !actual)
		die("malloc");
	init_mod251(mod251, MIB);

	for (size_t c = 0; c < mib; c++) {
		fill_chunk_pattern(expect, mod251, MIB, seed, c);
		read_exact(fd, actual, MIB);
		if (memcmp(actual, expect, MIB) != 0) {
			for (size_t i = 0; i < MIB; i++) {
				if (actual[i] != expect[i]) {
					fprintf(stderr, "FAIL: %s mismatch at MiB %zu + %zu: got=0x%02x expect=0x%02x\n",
						path, c, i, actual[i], expect[i]);
					break;
				}
			}
			free(actual);
			free(expect);
			free(mod251);
			close(fd);
			return 1;
		}
	}

	uint8_t extra = 0;
	ssize_t tail = read(fd, &extra, 1);
	if (tail != 0) {
		fprintf(stderr, "FAIL: %s longer than %llu bytes (tail=%zd)\n",
			path, (unsigned long long)expected_len, tail);
		free(actual);
		free(expect);
		free(mod251);
		close(fd);
		return 1;
	}

	free(actual);
	free(expect);
	free(mod251);
	close(fd);
	printf("verify-pattern: ok %s %zu MiB seed=0x%02x\n", path, mib, seed);
	fflush(stdout);
	return 0;
}

/* Non-power-of-2 large xattr sizes to exercise xfs_buf_alloc_vmalloc() + _XBF_KMEM under CONFIG_VMALLOC_FLAT. */
struct xattr_spec {
	const char *name;
	size_t size;
	uint8_t seed;
};

static const struct xattr_spec XATTR_SPECS[] = {
	{ "user.dax_12k", 12 * 1024, 0x12 },
	{ "user.dax_24k", 24 * 1024, 0x24 },
	{ "user.dax_48k", 48 * 1024, 0x48 },
	{ "user.dax_60k", 60 * 1024, 0x60 },
};

static void fill_xattr_val(uint8_t *buf, size_t len, uint8_t seed)
{
	unsigned int r = 0;
	for (size_t i = 0; i < len; i++) {
		buf[i] = (uint8_t)((seed + (i >> 8)) ^ r);
		if (++r == 251)
			r = 0;
	}
}

static int verify_xattrs_fd(int fd)
{
	const size_t n = sizeof(XATTR_SPECS) / sizeof(XATTR_SPECS[0]);
	for (size_t k = 0; k < n; k++) {
		const struct xattr_spec *s = &XATTR_SPECS[k];
		uint8_t *expect = malloc(s->size);
		uint8_t *got = malloc(s->size + 16);
		if (!expect || !got)
			die("malloc xattr");
		fill_xattr_val(expect, s->size, s->seed);
		ssize_t r = fgetxattr(fd, s->name, got, s->size + 16);
		if (r != (ssize_t)s->size) {
			fprintf(stderr, "FAIL: fgetxattr %s returned %zd (expected %zu, errno=%d %s)\n",
				s->name, r, s->size, errno, strerror(errno));
			free(got);
			free(expect);
			return 1;
		}
		if (memcmp(got, expect, s->size) != 0) {
			fprintf(stderr, "FAIL: xattr %s data mismatch\n", s->name);
			free(got);
			free(expect);
			return 1;
		}
		free(got);
		free(expect);
	}
	return 0;
}

static int cmd_xattr_set(const char *path)
{
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		die("open xattr-set");
	if (!check_statx_dax(path)) {
		fprintf(stderr, "FAIL: STATX_ATTR_DAX not set on %s\n", path);
		close(fd);
		return 1;
	}
	const char hdr[] = "xattr-host-file\n";
	write_all(fd, (const uint8_t *)hdr, sizeof(hdr) - 1);

	const size_t n = sizeof(XATTR_SPECS) / sizeof(XATTR_SPECS[0]);
	for (size_t k = 0; k < n; k++) {
		const struct xattr_spec *s = &XATTR_SPECS[k];
		uint8_t *val = malloc(s->size);
		if (!val)
			die("malloc xattr");
		fill_xattr_val(val, s->size, s->seed);
		if (fsetxattr(fd, s->name, val, s->size, 0) != 0)
			die(s->name);
		free(val);
	}

	if (verify_xattrs_fd(fd) != 0) {
		close(fd);
		return 1;
	}
	if (fsync(fd) != 0)
		die("fsync xattr");
	fsync_parent(path);
	close(fd);
	printf("xattr-set: ok (12K, 24K, 48K, 60K)\n");
	fflush(stdout);
	return 0;
}

static int cmd_xattr_verify(const char *path)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		die("open xattr-verify");
	if (!check_statx_dax(path)) {
		fprintf(stderr, "FAIL: STATX_ATTR_DAX not set on %s\n", path);
		close(fd);
		return 1;
	}
	int rc = verify_xattrs_fd(fd);
	close(fd);
	if (rc == 0) {
		printf("xattr-verify: ok (12K, 24K, 48K, 60K)\n");
		fflush(stdout);
	}
	return rc;
}

static const size_t PUNCH_FILE_MIB = 4;
static const uint8_t PUNCH_SEED = 0xa5;
static const size_t PUNCH1_OFF = 1 * MIB;
static const size_t PUNCH1_LEN = 1 * MIB;
static const size_t PUNCH2_OFF = 3 * MIB;
static const size_t PUNCH2_LEN = 512 * 1024;

static int is_punched(size_t off)
{
	return (off >= PUNCH1_OFF && off < PUNCH1_OFF + PUNCH1_LEN) ||
	       (off >= PUNCH2_OFF && off < PUNCH2_OFF + PUNCH2_LEN);
}

static int verify_punched_buf(const uint8_t *buf, const uint8_t *mod251, size_t total, const char *how)
{
	uint8_t *chunk = malloc(MIB);
	if (!chunk)
		die("malloc verify_punched");
	for (size_t c = 0; c < total / MIB; c++) {
		fill_chunk_pattern(chunk, mod251, MIB, PUNCH_SEED, c);
		for (size_t i = 0; i < MIB; i++) {
			size_t abs_off = c * MIB + i;
			uint8_t exp = is_punched(abs_off) ? 0 : chunk[i];
			if (buf[abs_off] != exp) {
				fprintf(stderr, "FAIL: punch verify (%s) mismatch at offset %zu: got=0x%02x expect=0x%02x\n",
					how, abs_off, buf[abs_off], exp);
				free(chunk);
				return 1;
			}
		}
	}
	free(chunk);
	return 0;
}

static int cmd_punch_verify(const char *path)
{
	const size_t total = PUNCH_FILE_MIB * MIB;
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		die("open punch-verify");
	if (!check_statx_dax(path)) {
		fprintf(stderr, "FAIL: STATX_ATTR_DAX not set on %s\n", path);
		close(fd);
		return 1;
	}
	struct stat st;
	if (fstat(fd, &st) != 0)
		die("fstat punch");
	if ((size_t)st.st_size != total) {
		fprintf(stderr, "FAIL: punch file size=%llu expected=%zu\n",
			(unsigned long long)st.st_size, total);
		close(fd);
		return 1;
	}

	uint8_t *mod251 = malloc(MIB);
	uint8_t *rbuf = malloc(total);
	if (!mod251 || !rbuf)
		die("malloc");
	init_mod251(mod251, MIB);

	read_exact(fd, rbuf, total);
	int rc = verify_punched_buf(rbuf, mod251, total, "read");
	if (rc == 0) {
		uint8_t *map = mmap(NULL, total, PROT_READ, MAP_SHARED, fd, 0);
		if (map == MAP_FAILED)
			die("mmap punch-verify");
		rc = verify_punched_buf(map, mod251, total, "mmap");
		if (munmap(map, total) != 0)
			die("munmap punch-verify");
	}

	free(rbuf);
	free(mod251);
	close(fd);
	if (rc == 0) {
		printf("punch-verify: ok\n");
		fflush(stdout);
	}
	return rc;
}

static int cmd_punch_trim(const char *mnt, const char *path)
{
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		die("open punch-trim");
	if (!check_statx_dax(path)) {
		fprintf(stderr, "FAIL: STATX_ATTR_DAX not set on %s\n", path);
		close(fd);
		return 1;
	}

	uint8_t *mod251 = malloc(MIB);
	uint8_t *chunk = malloc(MIB);
	if (!mod251 || !chunk)
		die("malloc");
	init_mod251(mod251, MIB);

	for (size_t c = 0; c < PUNCH_FILE_MIB; c++) {
		fill_chunk_pattern(chunk, mod251, MIB, PUNCH_SEED, c);
		write_all(fd, chunk, MIB);
	}
	if (fsync(fd) != 0)
		die("fsync before punch");

	if (fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)PUNCH1_OFF, (off_t)PUNCH1_LEN) != 0)
		die("fallocate punch 1");
	if (fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)PUNCH2_OFF, (off_t)PUNCH2_LEN) != 0)
		die("fallocate punch 2");
	if (fsync(fd) != 0)
		die("fsync after punch");
	fsync_parent(path);
	close(fd);
	free(chunk);
	free(mod251);

	if (cmd_punch_verify(path) != 0)
		return 1;

	int mfd = open(mnt, O_RDONLY | O_DIRECTORY);
	if (mfd < 0)
		die("open mnt for FITRIM");
	struct kfstrim_range range = {
		.start = 0,
		.len = UINT64_MAX,
		.minlen = 0,
	};
	if (ioctl(mfd, KFITRIM, &range) != 0)
		die("FITRIM");
	close(mfd);

	printf("punch-trim: ok (punched=1536K, fitrim=%llu bytes)\n", (unsigned long long)range.len);
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr,
			"usage: %s rw-mmap FILE [host] | growfs MNT NEW_BLOCKS |\n"
			"       write-pattern FILE MIB SEED [sync|nosync|mmap-nosync] |\n"
			"       verify-pattern FILE MIB SEED |\n"
			"       xattr-set FILE | xattr-verify FILE |\n"
			"       punch-trim MNT FILE | punch-verify FILE\n",
			argv[0]);
		return 2;
	}
	if (strcmp(argv[1], "rw-mmap") == 0)
		return cmd_rw_mmap(argv[2], argc >= 4 && strcmp(argv[3], "host") == 0);
	if (strcmp(argv[1], "growfs") == 0 && argc >= 4)
		return cmd_growfs(argv[2], strtoull(argv[3], NULL, 0));
	if (strcmp(argv[1], "write-pattern") == 0 && argc >= 5)
		return cmd_write_pattern(argv[2], strtoul(argv[3], NULL, 0),
					 (uint8_t)strtoul(argv[4], NULL, 0),
					 argc >= 6 ? argv[5] : "sync");
	if (strcmp(argv[1], "verify-pattern") == 0 && argc >= 5)
		return cmd_verify_pattern(argv[2], strtoul(argv[3], NULL, 0),
					  (uint8_t)strtoul(argv[4], NULL, 0));
	if (strcmp(argv[1], "xattr-set") == 0)
		return cmd_xattr_set(argv[2]);
	if (strcmp(argv[1], "xattr-verify") == 0)
		return cmd_xattr_verify(argv[2]);
	if (strcmp(argv[1], "punch-trim") == 0 && argc >= 4)
		return cmd_punch_trim(argv[2], argv[3]);
	if (strcmp(argv[1], "punch-verify") == 0)
		return cmd_punch_verify(argv[2]);
	fprintf(stderr, "unknown command %s\n", argv[1]);
	return 2;
}
