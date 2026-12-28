// SPDX-License-Identifier: GPL-2.0-or-later
// Host functions of a kernel with CONFIG_KW_UNIKERNEL that only a native host has (rekernel's runtime/). Here they do
// nothing, or fail with ENOSYS, and the kernel does without: it has Linux's own TCP, over kwnet, and programs poll for
// interrupts. The same on every CPU.

const ENOSYS = 38;
const nothing = (): void => {};
const none = (): number => -ENOSYS;
const none64 = (): bigint => BigInt(-ENOSYS);

export const NATIVE_ONLY = {
	wasm_cpu_kick: nothing,

	wasm_program_yield: nothing,
	wasm_program_resume: nothing,

	wasm_tcp_init: none,
	wasm_tcp_connect: none,
	wasm_tcp_accept: none,
	wasm_tcp_send: none64,
	wasm_tcp_receive: none64,
	wasm_tcp_unread: none64,
	wasm_tcp_end: nothing,
	wasm_tcp_close: nothing,
	wasm_tcp_keepalive: nothing,
	wasm_tcp_error: (): number => 0,
	wasm_tcp_wait: none,
};
