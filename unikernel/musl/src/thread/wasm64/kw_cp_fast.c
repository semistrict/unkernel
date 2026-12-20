/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * Zero-dependency cancellation-point fast-path hooks.
 * Kept in its own translation unit (separate from syscall_cp.c and
 * pthread_cancel.c) so programs that do not link pthread_cancel() never pull
 * pthread_cancel.o, __syscall_cp_asm, or kw_uk_syscall/sys_call_table.
 */

long (*__kw_cp_pre_fn)(long nr) = 0;
long (*__kw_cp_post_fn)(long nr, long r) = 0;
