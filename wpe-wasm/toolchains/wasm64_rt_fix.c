/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com> */
/* Exact wasm64 (i64 size_t / i32 cmp return) overrides for Zig compiler_rt mismatches. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static volatile int g_atomic_locks[64];

static inline volatile int* lock_for(const void* ptr)
{
    uintptr_t h = (uintptr_t)ptr >> 4;
    return &g_atomic_locks[h & 63];
}

static inline void spin_lock(volatile int* l)
{
    while (__atomic_exchange_n(l, 1, __ATOMIC_ACQUIRE) != 0) {
        while (__atomic_load_n(l, __ATOMIC_RELAXED) != 0) {}
    }
}

static inline void spin_unlock(volatile int* l)
{
    __atomic_store_n(l, 0, __ATOMIC_RELEASE);
}

void rt_atomic_load(size_t size, const void* ptr, void* ret, int model) __asm__("__atomic_load");
void rt_atomic_load(size_t size, const void* ptr, void* ret, int model)
{
    (void)model;
    volatile int* l = lock_for(ptr);
    spin_lock(l);
    memcpy(ret, ptr, size);
    spin_unlock(l);
}

void rt_atomic_store(size_t size, void* ptr, const void* val, int model) __asm__("__atomic_store");
void rt_atomic_store(size_t size, void* ptr, const void* val, int model)
{
    (void)model;
    volatile int* l = lock_for(ptr);
    spin_lock(l);
    memcpy(ptr, val, size);
    spin_unlock(l);
}

void rt_atomic_exchange(size_t size, void* ptr, const void* val, void* ret, int model) __asm__("__atomic_exchange");
void rt_atomic_exchange(size_t size, void* ptr, const void* val, void* ret, int model)
{
    (void)model;
    volatile int* l = lock_for(ptr);
    spin_lock(l);
    memcpy(ret, ptr, size);
    memcpy(ptr, val, size);
    spin_unlock(l);
}

_Bool rt_atomic_compare_exchange(size_t size, void* ptr, void* expected, const void* desired, int success, int failure) __asm__("__atomic_compare_exchange");
_Bool rt_atomic_compare_exchange(size_t size, void* ptr, void* expected, const void* desired, int success, int failure)
{
    (void)success;
    (void)failure;
    volatile int* l = lock_for(ptr);
    spin_lock(l);
    if (memcmp(ptr, expected, size) == 0) {
        memcpy(ptr, desired, size);
        spin_unlock(l);
        return 1;
    }
    memcpy(expected, ptr, size);
    spin_unlock(l);
    return 0;
}

/* IEEE-754 binary128 (long double) comparisons returning exact int (i32). */
static int cmp_tf2_impl(uint64_t a_lo, uint64_t a_hi, uint64_t b_lo, uint64_t b_hi, int nan_ret)
{
    uint64_t a_abs_hi = a_hi & 0x7fffffffffffffffULL;
    uint64_t b_abs_hi = b_hi & 0x7fffffffffffffffULL;
    int a_nan = (a_abs_hi > 0x7fff000000000000ULL) || (a_abs_hi == 0x7fff000000000000ULL && a_lo != 0);
    int b_nan = (b_abs_hi > 0x7fff000000000000ULL) || (b_abs_hi == 0x7fff000000000000ULL && b_lo != 0);
    if (a_nan || b_nan)
        return nan_ret;
    if ((a_abs_hi | a_lo | b_abs_hi | b_lo) == 0)
        return 0;
    int a_neg = (a_hi >> 63) != 0;
    int b_neg = (b_hi >> 63) != 0;
    if (a_neg != b_neg)
        return a_neg ? -1 : 1;
    int mag_cmp;
    if (a_abs_hi != b_abs_hi)
        mag_cmp = (a_abs_hi < b_abs_hi) ? -1 : 1;
    else if (a_lo != b_lo)
        mag_cmp = (a_lo < b_lo) ? -1 : 1;
    else
        return 0;
    return a_neg ? -mag_cmp : mag_cmp;
}

typedef struct { uint64_t lo, hi; } tf_bits;
static inline tf_bits to_bits(long double x) { tf_bits b; memcpy(&b, &x, sizeof(b)); return b; }

int __eqtf2(long double a, long double b) { tf_bits x = to_bits(a), y = to_bits(b); return cmp_tf2_impl(x.lo, x.hi, y.lo, y.hi, 1); }
int __netf2(long double a, long double b) { tf_bits x = to_bits(a), y = to_bits(b); return cmp_tf2_impl(x.lo, x.hi, y.lo, y.hi, 1); }
int __lttf2(long double a, long double b) { tf_bits x = to_bits(a), y = to_bits(b); return cmp_tf2_impl(x.lo, x.hi, y.lo, y.hi, 1); }
int __letf2(long double a, long double b) { tf_bits x = to_bits(a), y = to_bits(b); return cmp_tf2_impl(x.lo, x.hi, y.lo, y.hi, 1); }
int __gttf2(long double a, long double b) { tf_bits x = to_bits(a), y = to_bits(b); return cmp_tf2_impl(x.lo, x.hi, y.lo, y.hi, -1); }
int __getf2(long double a, long double b) { tf_bits x = to_bits(a), y = to_bits(b); return cmp_tf2_impl(x.lo, x.hi, y.lo, y.hi, -1); }
int __unordtf2(long double a, long double b)
{
    tf_bits x = to_bits(a), y = to_bits(b);
    uint64_t xa = x.hi & 0x7fffffffffffffffULL, ya = y.hi & 0x7fffffffffffffffULL;
    return (xa > 0x7fff000000000000ULL) || (xa == 0x7fff000000000000ULL && x.lo != 0) ||
           (ya > 0x7fff000000000000ULL) || (ya == 0x7fff000000000000ULL && y.lo != 0);
}

#ifdef WALI_DYNAMIC
/* Placeholders for musl's pthread_cancel.c (wasm has no async signal cancellation). */
const char __cp_begin[1] = {0};
const char __cp_end[1] = {0};
const char __cp_cancel[1] = {0};
#else
/* Run C/C++ constructors once on main thread startup (after __wali_startup),
 * preventing wasm-ld from wrapping __wasm_thread_start_libc in .command_export
 * (which would re-run every constructor on every pthread_create!). */
extern int __real___wali_startup(void);
extern void __wasm_call_ctors(void);
int __wrap___wali_startup(void)
{
    int r = __real___wali_startup();
    if (r == 0)
        __wasm_call_ctors();
    return r;
}
#endif
