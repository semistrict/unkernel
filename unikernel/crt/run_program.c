/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * What a position-independent program does that the kernel runs from a file
 * (arch/wasm/kernel/uk_exec.c). Its crt0.o calls this on its own stack, with
 * argc, argv, envp and auxv at @sp as an ELF program finds them. The host has
 * set up its memory (__wasm_apply_data_relocs, which wasm-ld exports).
 */

#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#define GAP_ABOVE_TP 16 /* musl/arch/wasm64/pthread_arch.h */

extern void __init_libc(char **envp, char *pn);
extern int __main_argc_argv(int argc, char **argv);
extern long kw_sys_mmap(long addr, long len, long prot, long flags, long fd, long off);
extern void kw_uk_tls_set(unsigned long tp);
extern long kw_uk_preempt(void);

/* Made by wasm-ld. */
extern void __wasm_call_ctors(void);
extern void __wasm_init_tls(void *block);

/* For int main(int argc, char **argv, char **envp) (main_envp.c). */
int __uk_argc;
char **__uk_argv;
char **__uk_envp;

/*
 * musl makes each thread's TLS block as a copy of the program's TLS segment,
 * which it finds in the program headers (__init_tls()). There are none here,
 * so make that one, with a copy of the segment that wasm-ld's function fills
 * in. The kernel left room for it in auxv. It is aligned as the segment has
 * to be, which may be to more than a page: musl puts the main thread's block
 * where the copy is relative to that alignment, and the pass assumes it to be
 * at its start.
 */
static void describe_tls(size_t *auxv)
{
	static Elf64_Phdr phdr;
	const size_t size = __builtin_wasm_tls_size();
	const size_t align = __builtin_wasm_tls_align();
	long image;

	if (!size)
		return;
	image = kw_sys_mmap(0, size + align - 1, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (image < 0 && image > -4096)
		__builtin_trap();
	image = (image + align - 1) & -align;
	/* __tls_base is at this offset from the thread pointer (rekernel's wasm_pic pass). */
	kw_uk_tls_set(image - ((GAP_ABOVE_TP + align - 1) & -align));
	__wasm_init_tls((void *)image);

	phdr.p_type = PT_TLS;
	phdr.p_vaddr = image;
	phdr.p_filesz = phdr.p_memsz = size;
	phdr.p_align = align;
	for (; auxv[0] != AT_NULL; auxv += 2) {
		if (auxv[0] == AT_PHDR)
			auxv[1] = (size_t)&phdr;
		else if (auxv[0] == AT_PHNUM)
			auxv[1] = 1;
	}
}

void __uk_run_program(long *sp)
{
	int argc = (int)sp[0];
	char **argv = (char **)(sp + 1);
	char **envp = argv + argc + 1;
	char **auxv = envp;

	/* Its loops call it (wasm_pic), which wasm-ld does not know: keep the import. */
	kw_uk_preempt();

	while (*auxv++)
		;
	describe_tls((size_t *)auxv);
	__init_libc(envp, argv[0]);
	__uk_argc = argc;
	__uk_argv = argv;
	__uk_envp = envp;
	__wasm_call_ctors();
	exit(__main_argc_argv(argc, argv));
}
