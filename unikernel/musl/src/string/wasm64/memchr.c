/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Wasm64 SIMD128 memchr (16 bytes/iter). */

#include <string.h>
#include <stdint.h>
#include <wasm_simd128.h>

void *memchr(const void *src, int c, size_t n)
{
	const unsigned char *s = src;
	unsigned char uc = (unsigned char)c;
	const v128_t needle = wasm_i8x16_splat((int8_t)uc);

	while (n >= 16) {
		int mask = wasm_i8x16_bitmask(wasm_i8x16_eq(wasm_v128_load(s), needle));
		if (mask) {
			return (void *)(s + __builtin_ctz((unsigned)mask));
		}
		s += 16;
		n -= 16;
	}
	for (; n && *s != uc; s++, n--)
		;
	return n ? (void *)s : 0;
}
