/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */

#define LDSO_ARCH "wasm64"

#define NO_LEGACY_INITFINI

#define TPOFF_K 0

#define CRTJMP(pc, sp) __builtin_trap()
