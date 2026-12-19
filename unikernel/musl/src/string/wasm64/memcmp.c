/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Wasm64 SIMD128 memcmp (16 bytes/iter). */

#include <string.h>
#include <stdint.h>
#include <wasm_simd128.h>

int memcmp(const void *vl, const void *vr, size_t n)
{
	const unsigned char *l = vl, *r = vr;

	while (n >= 16) {
		v128_t a = wasm_v128_load(l);
		v128_t b = wasm_v128_load(r);
		int mask = wasm_i8x16_bitmask(wasm_i8x16_eq(a, b));
		if (mask != 0xffff) {
			int idx = __builtin_ctz((unsigned)(~mask & 0xffff));
			return l[idx] - r[idx];
		}
		l += 16;
		r += 16;
		n -= 16;
	}
	for (; n && *l == *r; n--, l++, r++)
		;
	return n ? *l - *r : 0;
}
