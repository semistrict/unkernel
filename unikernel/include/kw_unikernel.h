/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Contract between the Linux arch/wasm kernel (CONFIG_KW_UNIKERNEL) and a
 * native wasm64 application linked directly into vmlinux.
 *
 * The application runs in the kernel's single linear memory address space
 * (no kwemu, no Sv48 page-table walk for TIF_UNIKERNEL tasks). Syscall
 * numbers and uapi struct layouts follow Linux's arm64 ABI (same as arch/wasm).
 */

#ifndef _KW_UNIKERNEL_H
#define _KW_UNIKERNEL_H

#ifdef __cplusplus
extern "C" {
#endif

/* Direct Linux syscall dispatch into arch/wasm's sys_call_table (arm64 ABI). */
long kw_uk_syscall(long nr, long a0, long a1, long a2,
		   long a3, long a4, long a5);

/*
 * Spawn a Linux thread sharing the unikernel's fd table, fs/cwd, and address
 * space, running fn(arg) on its own JSPI Wasm stack and C shadow stack.
 * Returns the child's TID (> 0) or a negative -errno.
 */
long kw_uk_clone(int (*fn)(void *), void *stack, int flags, void *arg,
		 int *ptid, void *tls, int *ctid);

/*
 * The time of a clock (CLOCK_MONOTONIC, ...) in ns, or a negative errno: then
 * SYS_clock_gettime knows more. It has no number for kw_uk_syscall().
 */
long kw_sys_clock_ns(long clock);

/* Per-task TLS pointer (equivalent to TPIDR_EL0 on arm64). */
unsigned long kw_uk_tls_get(void);
void kw_uk_tls_set(unsigned long tp);

/* Cooperatively poll host IRQs/timers and yield if a slice has elapsed. */
void kw_uk_poll(void);

/*
 * The host can ask the first program to end (its power button), which then gets
 * SIGTERM. PID 1 gets no signal that it has no handler for, so this says that
 * it has one. A request that came before waits for this.
 */
void kw_uk_power_ready(void);

/* Unmap a detached thread's stack safely after leaving it, then exit the thread. */
void kw_uk_unmap_exit(void *base, unsigned long size);

/*
 * Entry point provided by the linked unikernel runtime (crt0) or directly by
 * a freestanding application. Returning rc syncs filesystems and halts the
 * VM with exit code (rc & 0xff).
 */
int kw_unikernel_entry(int argc, char **argv, char **envp);

#ifdef __cplusplus
}
#endif

#endif /* _KW_UNIKERNEL_H */
