// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
// End-to-end verification of multi-process WALI64 IPC primitives required by
// WebKit2 (WPE WebKit) and Wayland clients:
//   - posix_spawn() with posix_spawn_file_actions_adddup2() fd inheritance
//   - socketpair(AF_UNIX, SOCK_SEQPACKET)
//   - sendmsg() / recvmsg() with SCM_RIGHTS fd passing
//   - memfd_create() + MAP_SHARED cross-process memory coherence
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createKernel, nodeFs, serveWasiPrograms } from "../js/node.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distro = path.join(root, "vendor/build/distro/alpine.erofs");
const kwwasiBin = path.join(root, "vendor/build/kwwasi");
const wali64Cc = path.join(root, "bun-wasm/toolchains/wali64-cc");
const outDir = path.join(root, "vendor/build/wali-ipc-test");

mkdirSync(outDir, { recursive: true });

const parentSrc = `#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv) {
	if (argc < 2) { fprintf(stderr, "usage: parent <child.wasm>\\n"); return 2; }
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) {
		perror("socketpair"); return 1;
	}
	int mfd = (int)syscall(__NR_memfd_create, "WebKitSharedMemory", MFD_CLOEXEC);
	if (mfd < 0) { perror("memfd_create"); return 1; }
	if (ftruncate(mfd, 4096) < 0) { perror("ftruncate"); return 1; }
	char *mem = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
	if (mem == MAP_FAILED) { perror("mmap"); return 1; }
	strcpy(mem, "HELLO_FROM_PARENT_SHM_12345");

	posix_spawn_file_actions_t fa;
	posix_spawn_file_actions_init(&fa);
	// Same pattern as GLib g_subprocess_launcher_take_fd: dup2(fd, fd) clears FD_CLOEXEC!
	posix_spawn_file_actions_adddup2(&fa, sv[1], sv[1]);

	char fdstr[16];
	snprintf(fdstr, sizeof(fdstr), "%d", sv[1]);
	char *cargv[] = { argv[1], fdstr, NULL };
	pid_t pid = -1;
	int rc = posix_spawn(&pid, argv[1], &fa, NULL, cargv, environ);
	posix_spawn_file_actions_destroy(&fa);
	if (rc != 0) { fprintf(stderr, "posix_spawn failed: %d (%s)\\n", rc, strerror(rc)); return 1; }
	close(sv[1]);

	// Send IPC message + memfd via SCM_RIGHTS (WALI flushes MAP_SHARED automatically!)
	char tag[] = "PING_SHM";
	struct iovec iov = { .iov_base = tag, .iov_len = sizeof(tag) };
	union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } cbuf;
	memset(&cbuf, 0, sizeof(cbuf));
	struct msghdr msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf.buf;
	msg.msg_controllen = sizeof(cbuf.buf);
	struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &mfd, sizeof(int));

	if (sendmsg(sv[0], &msg, 0) < 0) { perror("sendmsg"); return 1; }

	// Receive reply from child.wasm
	char rbuf[64] = {0};
	struct iovec riov = { .iov_base = rbuf, .iov_len = sizeof(rbuf) - 1 };
	struct msghdr rmsg;
	memset(&rmsg, 0, sizeof(rmsg));
	rmsg.msg_iov = &riov;
	rmsg.msg_iovlen = 1;
	ssize_t n = recvmsg(sv[0], &rmsg, 0);
	if (n <= 0) { perror("recvmsg"); return 1; }

	int status = 0;
	if (waitpid(pid, &status, 0) != pid) { perror("waitpid"); return 1; }

	// Re-read shm from mfd to verify child's write persisted!
	char check[64] = {0};
	pread(mfd, check, sizeof(check) - 1, 64);
	printf("PARENT_OK reply=%s child_exit=%d shm_reply=%s\\n", rbuf, WEXITSTATUS(status), check);
	munmap(mem, 4096);
	close(mfd);
	close(sv[0]);
	return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
}
`;

const childSrc = `#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc < 2) { fprintf(stderr, "child: missing fd\\n"); return 2; }
	int sock = atoi(argv[1]);
	char buf[64] = {0};
	struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) - 1 };
	union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } cbuf;
	memset(&cbuf, 0, sizeof(cbuf));
	struct msghdr msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf.buf;
	msg.msg_controllen = sizeof(cbuf.buf);
	ssize_t n = recvmsg(sock, &msg, 0);
	if (n <= 0) { perror("child recvmsg"); return 1; }

	int mfd = -1;
	for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
		if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
			memcpy(&mfd, CMSG_DATA(cm), sizeof(int));
		}
	}
	if (mfd < 0) { fprintf(stderr, "child: no SCM_RIGHTS fd received\\n"); return 1; }

	char *mem = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
	if (mem == MAP_FAILED) { perror("child mmap"); return 1; }
	if (strcmp(mem, "HELLO_FROM_PARENT_SHM_12345") != 0) {
		fprintf(stderr, "child: shm mismatch: got '%s'\\n", mem);
		return 1;
	}
	strcpy(mem + 64, "CHILD_WROTE_SHM_67890");
	msync(mem, 4096, MS_SYNC);

	char reply[] = "PONG_OK";
	struct iovec wiov = { .iov_base = reply, .iov_len = sizeof(reply) };
	struct msghdr wmsg;
	memset(&wmsg, 0, sizeof(wmsg));
	wmsg.msg_iov = &wiov;
	wmsg.msg_iovlen = 1;
	if (sendmsg(sock, &wmsg, 0) < 0) { perror("child sendmsg"); return 1; }

	munmap(mem, 4096);
	close(mfd);
	close(sock);
	return 0;
}
`;

writeFileSync(path.join(outDir, "parent.c"), parentSrc);
writeFileSync(path.join(outDir, "child.c"), childSrc);

execFileSync(wali64Cc, ["-O2", path.join(outDir, "parent.c"), "-o", path.join(outDir, "parent.wasm")], { stdio: "inherit" });
execFileSync(wali64Cc, ["-O2", path.join(outDir, "child.c"), "-o", path.join(outDir, "child.wasm")], { stdio: "inherit" });
execFileSync("chmod", ["755", path.join(outDir, "parent.wasm"), path.join(outDir, "child.wasm")]);

if (!existsSync(distro)) throw new Error(`missing ${distro}`);
if (!existsSync(kwwasiBin)) throw new Error(`missing ${kwwasiBin}`);

const vm = await createKernel({
	distro,
	log: () => {},
	mounts: {
		"/mnt/ipc": { fs: nodeFs(outDir), readOnly: true },
		"/mnt/kw": { fs: nodeFs(path.dirname(kwwasiBin)), readOnly: true },
	},
});
const wasi = serveWasiPrograms(vm.vsock!, {
	log: (m) => process.stderr.write(`[wasi] ${m}\n`),
});

try {
	const r = await vm.exec("sh", ["-c", `
		set -e
		mkdir -p /usr/lib/kw
		cp /mnt/kw/kwwasi /usr/lib/kw/kwwasi
		chmod 755 /usr/lib/kw/kwwasi
		mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
		[ -e /proc/sys/fs/binfmt_misc/wasi ] || echo -n ':wasi:M::\\x00asm\\x01\\x00\\x00\\x00::/usr/lib/kw/kwwasi:P' > /proc/sys/fs/binfmt_misc/register
		/mnt/ipc/parent.wasm /mnt/ipc/child.wasm
	`], { user: "root" });
	console.log(`exit=${r.exitCode} stdout=${JSON.stringify(r.stdout.trim())} stderr=${JSON.stringify(r.stderr.trim())}`);
	assert.equal(r.exitCode, 0, `IPC test failed: ${r.stderr}`);
	assert.equal(r.stdout.trim(), "PARENT_OK reply=PONG_OK child_exit=0 shm_reply=CHILD_WROTE_SHM_67890");
	console.log("WALI64 MULTI-PROCESS IPC TEST PASSED!");
} finally {
	wasi.close();
	await vm.stop();
}
