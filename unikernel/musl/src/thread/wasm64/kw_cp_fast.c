/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * What cancellation points call around their system call (__KW_CP_CALL in
 * arch/wasm64/syscall_arch.h), once pthread_cancel.c has set them. Apart from
 * it, so that a program which cancels no thread does not link it.
 */

long (*__kw_cp_pre_fn)(long nr) = 0;
long (*__kw_cp_post_fn)(long nr, long r) = 0;
