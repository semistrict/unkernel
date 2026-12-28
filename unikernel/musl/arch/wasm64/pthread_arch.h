/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

/* The kernel's kw_uk_tls: a global of the running CPU's instance (arch/wasm/kernel/entry.S). */
__asm__(".globaltype kw_uk_tls, i64\n\t");

static inline uintptr_t __get_tp(void)
{
	uintptr_t tp;

	__asm__ volatile("global.get kw_uk_tls\n\t"
			 "local.set %0" : "=r"(tp));
	return tp;
}

#define TLS_ABOVE_TP
#define GAP_ABOVE_TP 16

#define MC_PC pc
