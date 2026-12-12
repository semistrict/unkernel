/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#include <stddef.h>

extern void kw_uk_unmap_exit(void *base, unsigned long size);

void __unmapself(void *base, size_t size)
{
	kw_uk_unmap_exit(base, (unsigned long)size);
	for (;;)
		__builtin_trap();
}
