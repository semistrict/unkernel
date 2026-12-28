/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/*
 * A computation that calls step() in all kinds of places: in loops and the arms of a switch, between the operands of
 * an expression, with values of all types alive, through pointers, behind setjmp(). Any of the calls can be the one
 * that forks (forks.c). Then the call stack is unwound and wound up again there, and what comes out must not differ.
 */
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>

#define KEPT __attribute__((noinline))

/* Returns a number that depends on @v and how many calls there were before. */
static long step(long v);

typedef long (*visit_fn)(long, double);
typedef int32_t int32x4 __attribute__((vector_size(16)));
struct pair {
	long a;
	double b;
	int c[5];
};

static KEPT long all_types(int32_t a, int64_t b, float c, double d)
{
	int32x4 v = { a, a + 1, a + 2, a + 3 };
	long sum = 0;

	for (int i = 0; i < 3; i++) {
		a += (int32_t)step(b) & 0xff;
		c = c * 0.5f + (float)(step(a) & 15);
		v = v * 3 + (int32x4){ i, 1, (int32_t)step(i), 2 };
		d = d * 0.25 + (double)c + (double)(step((long)d) & 31);
		b ^= (long)a << i;
		sum += v[i] + v[3];
	}
	return sum + a + b + (long)(c * 16) + (long)(d * 16);
}

/* The operands on the left are there while the call on the right runs. */
static KEPT long operands(long a, long b, long c)
{
	long x = (a * 3 + b) ^ (step(c) + (b - c) * step(a));
	double y = (double)(a & 7) * 1.5 + (double)(step(x) & 7) * ((double)(b & 3) + (double)(step(b) & 3));

	return x + (a & 1 ? step(x) + c : b - step(c)) * (step(1) & 1 ? 5 : step(2) | 1) + (long)(y * 4);
}

static KEPT long arms(int which, long v)
{
	switch (which) {
	case 0:
		v = step(v);
		/* fall through */
	case 1:
		v += step(v) >> 3;
		break;
	case 2:
		for (int turns = 0; turns < 5 && (step(v) & 3) != 1; turns++)
			v += 7;
		break;
	case 3:
		return step(v) - v;
	case 4:
		for (int turns = 0; turns < 5; turns++) {
			if ((v += 5) & 8)
				continue;
			if (step(v) & 16)
				break;
			if (!(step(v) & 7))
				v++;
		}
		v ^= 1;
		/* fall through */
	case 5:
		if (v & 1)
			v = step(v) * 3;
		else if (step(v) & 1)
			v = -v;
		else
			v = step(v) + step(-v);
		break;
	default:
		v = ~step(which);
	}
	return v * 2 + which;
}

static KEPT long visit_step(long v, double d)
{
	return step(v) + (long)d;
}

static KEPT long visit_other(long v, double d)
{
	return v - (long)(d * 2);
}

static KEPT long through_pointers(long v)
{
	static visit_fn volatile visitors[] = { visit_step, visit_other, visit_step };
	double d = 0.5;

	for (int i = 0; i < 5; i++) {
		v += visitors[i % 3](v & 0xffff, d) * (i + 1);
		d += 1.25;
	}
	return v + (long)(d * 8);
}

static KEPT struct pair in_memory(int n, ...)
{
	int on_stack[n];
	struct pair p = { .a = step(n) };
	va_list list;

	va_start(list, n);
	for (int i = 0; i < n; i++) {
		on_stack[i] = va_arg(list, int) + (int)(step(i) & 0xff);
		p.c[i % 5] += on_stack[i];
	}
	va_end(list);
	for (int i = n - 1; i >= 0; i--)
		p.a = p.a * 7 + on_stack[i];
	p.b = (double)step(p.a & 0xffff);
	return p;
}

static KEPT long recursive(int depth, long v)
{
	if (!depth)
		return step(v);
	long left = recursive(depth - 1, v + 1);
	return left ^ (recursive(depth - 1, left & 0xfff) + step(depth));
}

static KEPT void jump_later(jmp_buf env, int depth, long v)
{
	if (depth)
		jump_later(env, depth - 1, step(v));
	longjmp(env, (int)(step(v) & 0xff) + 1);
}

/* The frame that is jumped to may be from before a fork(), and those that are left from after it. */
static KEPT long jumps(long v)
{
	jmp_buf outer, inner;
	volatile long kept = step(v);
	volatile int times = 0;
	int got = setjmp(outer);

	kept += got;
	if (times++ < 2) {
		if (!setjmp(inner)) {
			kept += step(kept & 0xffff);
			jump_later(times == 1 ? inner : outer, 2, kept & 0xff);
		}
		kept = kept * 3 + step(times);
		jump_later(outer, 1, kept & 0xff);
	}
	return kept + times;
}

static KEPT uint64_t compute(void)
{
	struct pair p;
	uint64_t sum = (uint64_t)all_types(3, 1L << 40, 2.5f, 1e6);

	sum = sum * 31 + (uint64_t)operands(12345, 678, -9);
	for (int i = 0; i < 28; i++)
		sum = sum * 31 + (uint64_t)arms(i % 7, (long)(sum & 0xffff));
	sum = sum * 31 + (uint64_t)through_pointers(17);
	p = in_memory(7, 1, 2, 3, 4, 5, 6, 7);
	sum = sum * 31 + (uint64_t)(p.a + (long)p.b + p.c[0] + p.c[1] + p.c[4]);
	sum = sum * 31 + (uint64_t)recursive(4, 99);
	return sum * 31 + (uint64_t)jumps(5);
}
