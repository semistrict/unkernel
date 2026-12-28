/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Page-safe Wasm64 SIMD128 strcmp (16 bytes/iter). */

#include <string.h>
#include <stdint.h>
#include <wasm_simd128.h>

int strcmp(const char *l, const char *r)
{
	const unsigned char *ul = (const unsigned char *)l;
	const unsigned char *ur = (const unsigned char *)r;
	const v128_t zero = wasm_i8x16_splat(0);

	for (;;) {
		if (((uintptr_t)ul & 4095) <= 4080 && ((uintptr_t)ur & 4095) <= 4080) {
			v128_t a = wasm_v128_load(ul);
			v128_t b = wasm_v128_load(ur);
			v128_t stop = wasm_v128_or(wasm_i8x16_ne(a, b), wasm_i8x16_eq(a, zero));
			int mask = wasm_i8x16_bitmask(stop);
			if (mask) {
				int idx = __builtin_ctz((unsigned)mask);
				return (int)ul[idx] - (int)ur[idx];
			}
			ul += 16;
			ur += 16;
		} else {
			if (*ul != *ur || !*ul) {
				return (int)*ul - (int)*ur;
			}
			ul++;
			ur++;
		}
	}
}
