# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Wasm64 bulk-memory memmove (Wasm memory.copy is overlap-safe by spec).

	.text
	.globl	memmove
	.type	memmove,@function
memmove:
	.functype	memmove (i64, i64, i64) -> (i64)
	local.get	0
	local.get	1
	local.get	2
	memory.copy	0, 0
	local.get	0
	end_function
