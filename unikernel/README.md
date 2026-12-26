<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->
# unikernel/

Build native **wasm64** Linux unikernels linked directly into `arch/wasm`
(`CONFIG_KW_UNIKERNEL=y`, no `kwemu` AArch64 emulation). The user application
and its C/POSIX libc (musl) are compiled to `wasm64-unknown-unknown` with
Node 26+ WebAssembly features (`memory64`, `simd128`, `relaxed-simd`,
`tail-call`, `extended-const`, and Wasm 3.0 `exception-handling` `try_table`
for real `setjmp`/`longjmp`/`sigsetjmp`), isolated so zero symbols collide
with Linux, and linked with a prebuilt Linux 7.3 `vmlinux.o` into a single
`wasm64` module for Node 26+.

## One-time base kit build

```sh
kernel/build.sh unikernel-base
```

This builds:
- `vendor/build/unikernel/kernel/` — the lean `kw_unikernel_defconfig` Linux 7.3
  link kit (`vmlinux.o`, `vmlinux.lds`, `link-kit.json`; no `kwemu`, no 9 MiB
  CPU buffer, no GPU/audio/USB/BT drivers; mounts `/dev`, `/proc`, `/sys`,
  `/tmp`, `/dev/shm` and configures `lo` + `eth0` at boot).
- `vendor/build/unikernel/sysroot/` — musl 1.2.5 + Linux UAPI headers compiled
  for `wasm64-unkernel` (`libc.a`, `libcompiler_rt.a`, `crt0.o`, headers)
  calling `kw_uk_syscall()` directly, with Wasm 3.0 EH `setjmp`/`longjmp` and
  deferred user `__attribute__((constructor))` execution after Linux boots.

## Building a unikernel

Linking a new app against the prebuilt kit takes ~200 ms:

```sh
# C application -> single .wasm unikernel
node js/cli.ts build unikernel/examples/hello/hello.c -o /tmp/hello.wasm
node js/cli.ts /tmp/hello.wasm -- --exit 0 hello

# With an embedded rootfs (packed as initramfs) and a standalone Node 26+ runner
node js/cli.ts build unikernel/examples/fs/fs.c \
  --rootfs unikernel/examples/fs/rootfs \
  -o /tmp/fs.wasm --standalone
node /tmp/fs.mjs

# Multi-threaded (pthreads + mutex + condvar + futex)
node js/cli.ts build unikernel/examples/threads/threads.c -o /tmp/threads.wasm --standalone
node /tmp/threads.mjs

# Wasm 3.0 EH setjmp/longjmp/sigsetjmp (nested frames + pthreads)
node js/cli.ts build unikernel/examples/sjlj/sjlj.c -o /tmp/sjlj.wasm --standalone
node /tmp/sjlj.mjs

# Linux TCP/IP + epoll HTTP server/client
node js/cli.ts build unikernel/examples/http/http.c -o /tmp/http.wasm --net --standalone
node /tmp/http.mjs

# Native Zig (freestanding wasm64, no libc)
node js/cli.ts build unikernel/examples/zig-hello/main.zig -o /tmp/zig-hello.wasm --standalone
node /tmp/zig-hello.mjs

# Standalone HTML wrapper or single-file embedded runner
node js/cli.ts build unikernel/examples/hello/hello.c -o /tmp/hello.wasm --wrapper both --single-file
```

### Drop-in `wasm64-unkernel` cross-toolchain (`configure` / `make` / CMake / Meson)

`unikernel/toolchain/bin/` provides standard cross-compiler wrappers
(`wasm64-unkernel-{cc,c++,ld,ar,ranlib,nm,strip,objdump,readelf,pkg-config}`
and `wasm64-unknown-linux-musl-*` symlinks):

```sh
export PATH="$PWD/unikernel/toolchain/bin:$PATH"
./configure --host=wasm64-unknown-linux-musl --disable-shared --enable-static
make -j"$(nproc)"
node js/cli.ts ./my-program -- --help
```

- Static libraries produce standard wasm64 `.a` archives.
- Final executables localize all app/library symbols, defer C constructors to
  post-boot `crt0`, reject unresolved non-kernel symbols (so `AC_CHECK_FUNCS`
  probes work accurately), and link directly with Linux `vmlinux.o`.

### Nixpkgs `crossSystem` tree (`wasm64-unknown-linux-musl`)

`unikernel/nix/flake.nix` + `pkgs.nix` + `overlay.nix` provide a full Nixpkgs
`crossSystem` package set (`wasm64-unknown-linux-musl`, `isStatic = true`)
using `config.replaceCrossStdenv` with our `wasm64-unkernel` toolchain:

```nix
let
  pkgsUk = flake.lib.x86_64-linux.mkUnikernelPkgs {
    kitDir = /path/to/vendor/build/unikernel;
    wasmLd = /path/to/vendor/toolchain/bin/wasm-ld;
  };
in [
  pkgsUk.zlib
  pkgsUk.lua5_4
  pkgsUk.sqlite
  pkgsUk.jq
  pkgsUk.bash
  pkgsUk.openssl
  pkgsUk.curlUnikernel     # curl 8.23.0 + OpenSSL 3.5.9 + zlib + embedded CA certs
  pkgsUk.python3Unikernel  # Python 3.14 + embedded stdlib initramfs
]
```

Use `pkgsUk.wrapUnikernel` (or `node unikernel/tools/wrap.ts`) to attach a
`--rootfs`, CA certificates (`caCerts = true`), default env/args/cmdline, and
generate standalone Node 26+ (`.mjs`) or browser (`.html`) runners around any
cross-built binary.

### Programs from files

The kernel also runs `wasm64` programs from its file systems, if they are
position-independent (`wasm-ld -pie`, so they start with a `dylink.0` section;
rekernel's toolchain links them with `REKERNEL_LINK_MODE=pic`). `exec`
(`arch/wasm/kernel/uk_exec.c`) gives such a program zeroed memory for its data
and its stack, and the host (`js/core/programs.ts`) instantiates it there, on the
kernel's memory, function table and `kw_sys_*` exports. A system call is a Wasm
call. `musl/build-sysroot.sh` with `PIC=1` builds their sysroot, and
`crt/crt0_program.c` is where they start.

- They are processes, with threads, signals, `posix_spawn()` and `execve()`.
  `fork()` and `vfork()` fail with `ENOSYS`, as a Wasm stack cannot be copied,
  nor returned to twice, but for programs that are linked for it (see below).
  `vfork_call()` (`<vfork_call.h>`) runs a function as the child of a `vfork()`
  instead, for what `posix_spawn()` cannot express.
- All of a program's threads run on the CPU that loaded it.
- They share the kernel's memory, so there is **no protection** between them,
  or of the kernel from them. `memoryMiB` has to hold all of them.
- One that traps gets the signal of the trap (`SIGSEGV`, `SIGILL`, ...) and ends
  alone, and one that loops without a system call is preempted: the
  toolchain puts calls of `kw_uk_preempt()` in its loops.
- `syscall()`, `prctl()`, `fcntl()` and `ioctl()` are variadic, and on Wasm an
  `int` argument takes 4 bytes there, where musl reads a `long`. The sysroot's
  headers and functions handle that. Code that declares them itself (Rust's
  `libc`) has to pass longs.

A program that uses `fork()` starts in `crt/crt0_fork.c` and goes through
Binaryen's Asyncify (`REKERNEL_LINK_MODE=pic-fork`). `fork()` unwinds its call
stack into memory, has the kernel clone the process, and winds the stack up
again in both. Parent and child have the same addresses, so they take turns:
the kernel (`arch/wasm/kernel/uk_fork.c`) copies all private memory at `fork()`
and exchanges it when it switches between the two, which run on one CPU, until
the child calls `execve()` or exits.

- `fork()` takes 0.15 ms for a small program, and longer the more memory it has.
- It fails with `ENOSYS` in a signal handler, in a thread other than the first,
  and in the child of a `vfork_call()`: the call stack has kernel frames there.
- A child has the thread that called `fork()` only, as always, and shares
  `MAP_SHARED` memory with its parent. A mapping is shared or private as a
  whole: a `MAP_FIXED` mapping in a part of one is treated as that one is.

`test/programs.test.ts` tests all of this.

### Declarative manifest (`unikernel.json`)

```json
{
  "name": "my-app",
  "sources": ["src/main.c"],
  "rootfs": "./assets",
  "cmdline": "console=hvc0 quiet",
  "env": { "GREETING": "hi" },
  "memoryMiB": 64,
  "net": true,
  "wrapper": "node"
}
```

```sh
node js/cli.ts build unikernel.json
```

> **Note on Docker `wasi/wasm`:** Docker's `wasi/wasm` platform targets final
> linked `wasm32-wasip1` modules (32-bit pointers, WASI preview 1 imports, no
> Linux `socket`/`epoll`/`clone` syscalls), so a `wasi/wasm` binary cannot be
> linked directly into a `wasm64` Linux kernel. Use source/object inputs, the
> `wasm64-unkernel-cc` cross-toolchain, or the Nixpkgs `crossSystem` tree for
> native `wasm64` unikernels, and use `--rootfs` for embedded static assets.
