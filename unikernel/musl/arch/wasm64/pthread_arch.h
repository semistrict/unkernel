/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

extern unsigned long kw_uk_current_tls;

static inline uintptr_t __get_tp(void)
{
	return (uintptr_t)kw_uk_current_tls;
}

#define TLS_ABOVE_TP
#define GAP_ABOVE_TP 16

#define MC_PC pc
