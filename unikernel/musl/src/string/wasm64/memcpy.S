# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Wasm64 bulk-memory memcpy using memory.copy (single bounds check + native ERMS/AVX).

	.text
	.globl	memcpy
	.type	memcpy,@function
memcpy:
	.functype	memcpy (i64, i64, i64) -> (i64)
	local.get	0
	local.get	1
	local.get	2
	memory.copy	0, 0
	local.get	0
	end_function
