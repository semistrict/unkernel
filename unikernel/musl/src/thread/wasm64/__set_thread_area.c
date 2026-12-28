/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

extern void kw_uk_tls_set(unsigned long tp);

int __set_thread_area(void *p)
{
	kw_uk_tls_set((unsigned long)p);
	return 0;
}
