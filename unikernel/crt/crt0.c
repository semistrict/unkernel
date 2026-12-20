/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Unikernel C runtime entry (linked with musl libc into app.o).
 *
 * The Linux arch/wasm kernel (CONFIG_KW_UNIKERNEL) calls kw_unikernel_entry()
 * in PID 1 on a dedicated user stack with TIF_UNIKERNEL set. We initialize
 * musl's libc (envp + auxv + TLS + stdio), invoke the user's main(), and
 * finish through exit() so stdio flushes and atexit() handlers run.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <elf.h>
#include <sys/syscall.h>
#include "kw_unikernel.h"

extern void __init_libc(char **envp, char *pn);

/*
 * Clang's WebAssembly backend compiles `int main(int, char **)` to
 * `__main_argc_argv`. Programs defining `int main(void)` pull the adapter
 * from libc.a (unikernel/crt/main_void.c) automatically at link time.
 */
extern int __main_argc_argv(int argc, char **argv);
extern char **environ;
extern void __uk_run_user_ctors(void);

/* Saved by crt0 for 3-arg `int main(int argc, char **argv, char **envp)` (main_envp.c). */
int __uk_argc;
char **__uk_argv;
char **__uk_envp;

#define MAX_ENV 256

extern long kw_sys_getrandom(long buf, long buflen, long flags);

__attribute__((visibility("default")))
int kw_unikernel_entry(int argc, char **argv, char **envp)
{
	/*
	 * musl's __init_libc() reads auxv immediately following envp's NULL
	 * terminator. Pack envp + NULL + auxv into one contiguous array.
	 */
	size_t block[MAX_ENV + 1 + 16];
	unsigned char rand_bytes[16];
	size_t i = 0;

	if (kw_sys_getrandom((long)rand_bytes, sizeof(rand_bytes), 0) != (long)sizeof(rand_bytes)) {
		for (size_t k = 0; k < sizeof(rand_bytes); k++)
			rand_bytes[k] = (unsigned char)(0xa5 ^ (k * 37));
	}

	if (envp) {
		while (envp[i] && i < MAX_ENV) {
			block[i] = (size_t)envp[i];
			i++;
		}
	}
	block[i++] = 0; /* end of envp */

	/* ELF auxiliary vector for musl */
	block[i++] = AT_PAGESZ;
	block[i++] = 4096;
	block[i++] = AT_UID;
	block[i++] = 0;
	block[i++] = AT_EUID;
	block[i++] = 0;
	block[i++] = AT_GID;
	block[i++] = 0;
	block[i++] = AT_EGID;
	block[i++] = 0;
	block[i++] = AT_RANDOM;
	block[i++] = (size_t)rand_bytes;
	block[i++] = AT_NULL;
	block[i++] = 0;

	char *prog = (argc > 0 && argv && argv[0]) ? argv[0] : "unikernel";
	__init_libc((char **)block, prog);

	__uk_argc = argc;
	__uk_argv = argv;
	__uk_envp = environ;

	/* Run deferred user/library __attribute__((constructor)) functions now that Linux + libc are ready. */
	__uk_run_user_ctors();

	int rc = __main_argc_argv(argc, argv);
	exit(rc);
}
