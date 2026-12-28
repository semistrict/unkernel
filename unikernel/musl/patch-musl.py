# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
"""Patch an extracted musl source tree for wasm64 (build-sysroot.sh). Safe to run again."""

import pathlib
import sys

src = pathlib.Path(sys.argv[1])


def patch(path, marker, *replacements):
    f = src / path
    s = f.read_text()
    if marker in s:
        return
    for old, new in replacements:
        if old not in s:
            sys.exit(f"{path}: could not find {old!r}")
        s = s.replace(old, new, 1)
    f.write_text(s)


# configure recognises wasm64* targets.
aarch64 = "aarch64*) ARCH=aarch64 ;;"
patch("configure", "wasm64*)", (aarch64, aarch64 + "\nwasm64*) ARCH=wasm64 ;;"))

# Cancellation points call kw_sys_<name> directly, as other system calls do, instead of
# kw_uk_syscall() by number (arch/wasm64/syscall_arch.h, __KW_CP_CALL).
old = ["#define __syscall_cp0(n) (__syscall_cp)(n,0,0,0,0,0,0)"]
new = ["#ifdef __KW_DIRECT_SYSCALL_CP", "#define __syscall_cp0(n) __KW_CP_CALL((n), __syscall0((n)))"]
for n in range(1, 7):
    names = "abcdef"[:n]
    params = ",".join(names)
    scc = ",".join([f"__scc({a})" for a in names] + ["0"] * (6 - n))
    old.append(f"#define __syscall_cp{n}(n,{params}) (__syscall_cp)(n,{scc})")
    args = ", ".join(f"({a})" for a in names)
    new.append(f"#define __syscall_cp{n}(n,{params}) __KW_CP_CALL((n), __syscall{n}((n), {args}))")
patch(
    "src/internal/syscall.h",
    "__KW_DIRECT_SYSCALL_CP",
    ("\n".join(old), "\n".join(new + ["#else"] + old + ["#endif"])),
)

# sigsetjmp() is a macro, so that LLVM lowers the setjmp() in it into a Wasm EH try_table in
# the caller's frame.
decl = "int sigsetjmp (sigjmp_buf, int) __setjmp_attr;"
patch(
    "include/setjmp.h",
    "__sigsetjmp_save",
    (
        decl,
        decl
        + "\nvoid __sigsetjmp_save(sigjmp_buf, int);\n"
        + "#define sigsetjmp(buf, save) (__sigsetjmp_save((buf), (save)), setjmp((buf)))",
    ),
)

# Variadic arguments have the size of their type on wasm64, not of a register, so what the caller
# passes as an int cannot be read as a long. Where the command tells which it is, read that.
# A call with zero variadic arguments (e.g. fcntl(fd, F_GETFL)) passes a NULL va_list on wasm64,
# so guard the read with `if (ap)` to avoid dereferencing address 0 under memory protection.
ints = {
    "fcntl": ["F_DUPFD", "F_DUPFD_CLOEXEC", "F_SETFD", "F_SETFL", "F_SETOWN", "F_SETSIG", "F_SETLEASE",
              "F_NOTIFY", "F_SETPIPE_SZ", "F_ADD_SEALS"],
    "ioctl": ["TCSBRK", "TCSBRKP", "TCXONC", "TCFLSH", "TIOCSCTTY", "TIOCGPTPEER", "TIOCMIWAIT"],
}
for path, command, type_ in ("src/fcntl/fcntl.c", "cmd", "unsigned long"), ("src/misc/ioctl.c", "req", "void *"):
    read = f"\targ = va_arg(ap, {type_});\n"
    cases = "".join(f"\t\tcase {name}:\n" for name in ints[pathlib.Path(path).stem])
    patch(path, "va_arg(ap, int)", (
        read,
        f"\targ = 0;\n\tif (ap) {{\n\t\tswitch ({command}) {{\n{cases}\t\t\targ = ({type_})(long)va_arg(ap, int);\n\t\t\tbreak;\n"
        f"\t\tdefault:\n\t\t{read}\t\t}}\n\t}}\n",
    ))

# syscall() and prctl() can only be told by their caller: the headers convert each argument and call
# functions that take longs. (The Rust libc crate's patch in rekernel calls these too.)
patch("src/misc/syscall.c", "__syscall_longs", (
    "long syscall(long n, ...)",
    "long __syscall_longs(long n, long a, long b, long c, long d, long e, long f)\n"
    "{\n\treturn __syscall_ret(__syscall(n,a,b,c,d,e,f));\n}\n\n"
    "long syscall(long n, ...)",
))
patch("src/linux/prctl.c", "__prctl_longs", (
    "int prctl(int op, ...)",
    "int __prctl_longs(int op, long a, long b, long c, long d)\n"
    "{\n\treturn syscall(SYS_prctl, op, a, b, c, d);\n}\n\n"
    "int (prctl)(int op, ...)",
))


def takes_longs(path, name, result, first, count, space=""):
    """Have `name` in the header `path` call __`name`_longs, which takes `count` longs after `first`."""
    decl = f"{result} {name}{space}({first}, ...);\n"
    longs = ", ".join(["long"] * count)
    params = [f"a{i}" for i in range(count)]
    zeros = ", ".join(["0"] * (count + 1))
    patch(path, f"__{name}_longs", (
        decl,
        decl + f"""{result} __{name}_longs({first}, {longs});
#ifdef __cplusplus
extern "C++" {{
template <class... A> inline {result} {name}({first} n, A... a) {{
	const long v[{count + 1}] = {{ (long)a... }};
	return __{name}_longs(n, {", ".join(f"v[{i}]" for i in range(count))});
}}
}}
#elif !defined({name})
#define {name}(...) __{name}_args(__VA_ARGS__, {zeros})
#define __{name}_args(n, {", ".join(params)}, ...) __{name}_longs((n), {", ".join(f"(long)({p})" for p in params)})
#endif
""",
    ))


takes_longs("include/unistd.h", "syscall", "long", "long", 6)
takes_longs("include/sys/prctl.h", "prctl", "int", "int", 4, space=" ")
# musl's own, which converts them too.
patch("src/internal/syscall.h", "#undef syscall", (
    "#define syscall(...)", "#undef syscall\n#define syscall(...)"))

# What free() gives back to the kernel, malloc() mostly asks for again soon: compilers go through blocks of some
# 100 KiB all the time. For a program with an address space of its own, that is a fault for each piece of it, and an
# interrupt of every CPU for each block that goes. So blocks of up to 1 MiB stay in the heap (glibc's do up to 32 MiB).
# free() gives a piece of the heap back when that grows beyond the next power of two. With the same block again and again
# that can be each time, so it is for pieces that are much larger than any block.
patch("src/malloc/oldmalloc/malloc_impl.h", "0x100000", (
    "#define MMAP_THRESHOLD (0x1c00*SIZE_ALIGN)", "#define MMAP_THRESHOLD 0x100000"), (
    "#define RECLAIM 163840", "#define RECLAIM 0x800000"))
# Those above 0x1c00*SIZE_ALIGN are all in the last bin, whatever their size, so malloc() has to look for one that is
# large enough.
patch("src/malloc/oldmalloc/malloc.c", "CHUNK_SIZE(c) < n", (
    "\treturn bin_tab[x/128-4] + 17;", "\tif (x >= 0x1c00) return 63;\n\treturn bin_tab[x/128-4] + 17;"), (
    "\t\tc = mal.bins[j].head;\n",
    "\t\tc = mal.bins[j].head;\n\t\twhile (c != BIN_TO_CHUNK(j) && CHUNK_SIZE(c) < n) c = c->next;\n"))

# fork() is a function of the program's, where it is one that unwinds the call stack for it (crt/crt0_fork.c).
patch("src/process/_Fork.c", "__uk_fork", (
    "pid_t _Fork(void)", "long __uk_fork(void);\n\npid_t _Fork(void)"), (
    "ret = __syscall(SYS_clone, SIGCHLD, 0);", "ret = __uk_fork();"))
patch("src/process/vfork.c", "_Fork", (
    "return syscall(SYS_clone, SIGCHLD, 0);", "return _Fork();"))
