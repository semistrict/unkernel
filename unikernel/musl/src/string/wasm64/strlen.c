/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Page-safe 16-byte aligned Wasm64 SIMD128 strlen. */

#include <string.h>
#include <stdint.h>
#include <wasm_simd128.h>

size_t strlen(const char *s)
{
	const char *p = s;

	/* Align up to 16-byte boundary so aligned v128 loads never cross a page. */
	for (; (uintptr_t)p & 15; p++) {
		if (!*p) return (size_t)(p - s);
	}

	const v128_t zero = wasm_i8x16_splat(0);
	for (;; p += 16) {
		v128_t v = wasm_v128_load(p);
		int mask = wasm_i8x16_bitmask(wasm_i8x16_eq(v, zero));
		if (mask) {
			return (size_t)(p - s) + (size_t)__builtin_ctz((unsigned)mask);
		}
	}
}
