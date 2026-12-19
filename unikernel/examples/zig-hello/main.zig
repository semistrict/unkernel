// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
// Native Zig wasm64 unikernel calling Linux syscalls directly (no libc needed).

const SYS_write: i64 = 64; // arm64 / arch/wasm Linux syscall number

extern fn kw_uk_syscall(nr: i64, a0: i64, a1: i64, a2: i64, a3: i64, a4: i64, a5: i64) i64;

fn writeAll(fd: i64, msg: []const u8) void {
    var off: usize = 0;
    while (off < msg.len) {
        const ptr = @intFromPtr(msg.ptr + off);
        const n = kw_uk_syscall(SYS_write, fd, @bitCast(ptr), @intCast(msg.len - off), 0, 0, 0);
        if (n <= 0) break;
        off += @intCast(n);
    }
}

export fn kw_unikernel_entry(argc: c_int, argv: [*c][*c]u8, envp: [*c][*c]u8) c_int {
    _ = envp;
    writeAll(1, "hello from native Zig wasm64 unikernel!\n");
    var i: usize = 0;
    const count: usize = if (argc > 0) @intCast(argc) else 0;
    while (i < count) : (i += 1) {
        const arg = argv[i];
        if (arg != null) {
            var len: usize = 0;
            while (arg[len] != 0) : (len += 1) {}
            writeAll(1, "  arg: ");
            writeAll(1, arg[0..len]);
            writeAll(1, "\n");
        }
    }
    return 0;
}
