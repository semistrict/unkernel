// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// Files of a disk as memory of programs. Those of a DAX disk are the disk itself, page for page, and others are in the
// page cache: what programs see is the same.
//
//   files suite DIRECTORY

#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/falloc.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include "suite.h"

/* What the page tables of a CPU can map as one, if it is aligned in the file, on the disk and in memory. */
#define LARGE ((size_t)2 << 20)

static const char *directory;
static size_t page_size;

static int new_file(void)
{
	char path[256];
	int fd;

	snprintf(path, sizeof(path), "%s/files-XXXXXX", directory);
	fd = mkstemp(path);
	if (fd >= 0)
		unlink(path);
	return fd;
}

/* A mapping of @fd at a multiple of LARGE. */
static unsigned char *map_aligned(int fd, size_t len, int flags)
{
	char *got = mmap(NULL, len + LARGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	char *at = (char *)(((uintptr_t)got + LARGE - 1) & -LARGE);

	if (got == MAP_FAILED)
		return MAP_FAILED;
	munmap(got, at - got);
	munmap(at + len, got + LARGE - at);
	return mmap(at, len, PROT_READ | PROT_WRITE, flags | MAP_FIXED, fd, 0);
}

static int test_shared_and_private(void)
{
	size_t len = 16 * page_size;
	unsigned char *shared, *private, *want = malloc(len), *got = malloc(len);
	int fd = new_file();

	CHECK(fd >= 0 && want && got);
	for (size_t i = 0; i < len; i++)
		want[i] = (unsigned char)(i * 7 + i / page_size);
	CHECK(pwrite(fd, want, len, 0) == (ssize_t)len);
	shared = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	private = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	CHECK(shared != MAP_FAILED && private != MAP_FAILED);
	CHECK(!memcmp(shared, want, len) && !memcmp(private, want, len));

	/* A child's writes, and those by write(), are in the file; to a private mapping, they are not. */
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		memset(shared + page_size, 1, page_size);
		memset(private + 2 * page_size, 2, page_size);
		_exit(0);
	}
	CHECK(!failed(pid));
	memset(want + page_size, 1, page_size);
	memset(private + 5 * page_size, 3, page_size);
	memset(want + 4 * page_size, 4, page_size);
	CHECK(pwrite(fd, want + 4 * page_size, page_size, 4 * page_size) == (ssize_t)page_size);
	CHECK(!memcmp(shared, want, len));
	CHECK(pread(fd, got, len, 0) == (ssize_t)len && !memcmp(got, want, len));
	CHECK(!msync(shared, len, MS_SYNC));
	CHECK(!munmap(shared, len) && !munmap(private, len));
	close(fd);
	free(want);
	free(got);
	return 0;
}

/* Where a file has nothing on the disk, a program reads zeros, until someone writes there. */
static int test_holes(void)
{
	size_t len = 16 * page_size;
	unsigned char *shared, *private, *want = calloc(1, len), *got = malloc(len);
	int fd = new_file();

	CHECK(fd >= 0 && want && got && !ftruncate(fd, len));
	shared = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	private = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	CHECK(shared != MAP_FAILED && private != MAP_FAILED);
	CHECK(!memcmp(shared, want, len) && !memcmp(private, want, len));

	private[3 * page_size] = 1;
	CHECK(shared[3 * page_size] == 0);
	shared[5 * page_size] = want[5 * page_size] = 2;
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		CHILD_CHECK(private[3 * page_size] == 1 && shared[5 * page_size] == 2);
		shared[7 * page_size] = 3;
		private[9 * page_size] = 4;
		_exit(0);
	}
	CHECK(!failed(pid));
	want[7 * page_size] = 3;
	CHECK(!memcmp(shared, want, len));
	CHECK(pread(fd, got, len, 0) == (ssize_t)len && !memcmp(got, want, len));
	want[3 * page_size] = 1;
	CHECK(!memcmp(private, want, len));
	CHECK(!munmap(shared, len) && !munmap(private, len));
	close(fd);
	free(want);
	free(got);
	return 0;
}

/* Where the file begins on the disk, or -1 if that is not known or its first @len bytes are not together. */
static long long place(int fd, size_t len)
{
	_Alignas(struct fiemap) char room[sizeof(struct fiemap) + sizeof(struct fiemap_extent)] = { 0 };
	struct fiemap *map = (struct fiemap *)room;

	map->fm_length = len;
	map->fm_flags = FIEMAP_FLAG_SYNC;
	map->fm_extent_count = 1;
	if (ioctl(fd, FS_IOC_FIEMAP, map) || !map->fm_mapped_extents || map->fm_extents[0].fe_length < len)
		return -1;
	return (long long)map->fm_extents[0].fe_physical;
}

/* That each page of @at has @marks, at both ends. */
static int marked(const unsigned char *at, const unsigned char *marks, size_t pages, const char *what)
{
	for (size_t i = 0; i < pages; i++) {
		unsigned char first = at[i * page_size], last = at[(i + 1) * page_size - 1];

		if (first != marks[i] || last != marks[i])
			return fail("%s: page %zu of %zu has %d and %d, not %d", what, i, pages, first, last, marks[i]);
	}
	return 0;
}

static void mark(unsigned char *at, size_t page, unsigned char value)
{
	at[page * page_size] = at[(page + 1) * page_size - 1] = value;
}

/* A file on whole large pages of the disk is still one of pages to a program. */
static int test_large(void)
{
	size_t len = 4 * LARGE, pages = len / page_size, page = pages / 2 + 3;
	unsigned char *marks = malloc(pages), *own = malloc(pages), *read_back = malloc(len);
	unsigned char *shared, *private;
	int fd = new_file();
	long long at;

	CHECK(fd >= 0 && marks && own && read_back);
	/* The file system puts it anywhere. What is before the first large page of the disk is cut out of the file. */
	CHECK(!fallocate(fd, 0, 0, len + LARGE));
	at = place(fd, len + LARGE);
	if (at > 0 && at % LARGE)
		CHECK(!fallocate(fd, FALLOC_FL_COLLAPSE_RANGE, 0, LARGE - at % LARGE));
	CHECK(!ftruncate(fd, len));
	if (at >= 0 && place(fd, len) % LARGE)
		return fail("the file begins at %lld on the disk", place(fd, len));

	for (size_t i = 0; i < pages; i++)
		marks[i] = (unsigned char)(i % 255 + 1);
	shared = map_aligned(fd, len, MAP_SHARED);
	CHECK(shared != MAP_FAILED);
	/* The first write to each, where the disk has nothing yet. */
	for (size_t i = 0; i < pages; i++)
		mark(shared, i, marks[i]);
	CHECK(!marked(shared, marks, pages, "written"));
	CHECK(pread(fd, read_back, len, 0) == (ssize_t)len);
	CHECK(!marked(read_back, marks, pages, "read()"));
	CHECK(!munmap(shared, len));

	/* The first access to each is a read now. */
	shared = map_aligned(fd, len, MAP_SHARED);
	private = map_aligned(fd, len, MAP_PRIVATE);
	CHECK(shared != MAP_FAILED && private != MAP_FAILED);
	CHECK(!marked(shared, marks, pages, "mapped again"));
	CHECK(!marked(private, marks, pages, "private"));
	memcpy(own, marks, pages);
	for (size_t i = 0; i < pages; i += 5)
		mark(private, i, own[i] = 251);
	CHECK(!marked(private, own, pages, "private, written"));

	/* One page taken out of the file, one protected, and one of another mapping in between. */
	CHECK(!fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, page * page_size, page_size));
	marks[page] = 0;
	CHECK(!marked(shared, marks, pages, "with a hole"));
	CHECK(!mprotect(shared + (page + 2) * page_size, page_size, PROT_READ));
	CHECK(!munmap(shared + (page + 4) * page_size, page_size));
	CHECK(mmap(shared + (page + 4) * page_size, page_size, PROT_READ, MAP_SHARED | MAP_FIXED, fd,
		   (page + 4) * page_size) != MAP_FAILED);
	CHECK(!marked(shared, marks, pages, "in pieces"));

	/* What a child writes is there for the parent, but nothing private. */
	pid_t pid = fork();
	CHECK(pid >= 0);
	for (size_t i = 0; i < page; i += 3)
		marks[i] = 252;
	if (!pid) {
		for (size_t i = 0; i < page; i += 3)
			mark(shared, i, 252);
		for (size_t i = 0; i < pages; i += 2)
			mark(private, i, 253);
		for (size_t i = 0; i < pages; i += 2)
			CHILD_CHECK(private[i * page_size] == 253);
		CHILD_CHECK(!marked(shared, marks, pages, "child"));
		_exit(0);
	}
	CHECK(!failed(pid));
	CHECK(!marked(shared, marks, pages, "after the child"));
	for (size_t i = 0; i < pages; i += 5)
		CHECK(private[i * page_size] == 251);
	CHECK(pread(fd, read_back, len, 0) == (ssize_t)len);
	CHECK(!marked(read_back, marks, pages, "read() at the end"));
	CHECK(!munmap(shared, len) && !munmap(private, len));
	close(fd);
	free(marks);
	free(own);
	free(read_back);
	return 0;
}

static const struct test tests[] = {
	{ "shared_and_private", test_shared_and_private },
	{ "holes", test_holes },
	{ "large", test_large },
};

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "files suite DIRECTORY [TEST]\n");
		return 2;
	}
	page_size = (size_t)sysconf(_SC_PAGESIZE);
	directory = argv[2];
	return RUN_TESTS(tests, "files ", argc > 3 ? argv[3] : NULL);
}
