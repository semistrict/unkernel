# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Wasm64 bulk-memory memset using memory.fill (single bounds check + native AVX/ERMS).

	.text
	.globl	memset
	.type	memset,@function
memset:
	.functype	memset (i64, i32, i64) -> (i64)
	local.get	0
	local.get	1
	local.get	2
	memory.fill	0
	local.get	0
	end_function
