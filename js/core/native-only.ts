// SPDX-License-Identifier: GPL-2.0-or-later
// Host functions of a kernel with CONFIG_KW_UNIKERNEL that only a native host has (rekernel's runtime/). Here they do
// nothing, or fail with ENOSYS, and the kernel does without: it has Linux's own TCP, over kwnet, and programs poll for
// interrupts. The same on every CPU.

const ENOSYS = 38;
const nothing = (): void => {};
const none = (): number => -ENOSYS;
const none64 = (): bigint => BigInt(-ENOSYS);

export const NATIVE_ONLY = {
	wasm_uk_cow_init: (): number => 0,
	wasm_uk_fork: none,
	wasm_uk_cpu_dead: nothing,
	wasm_uk_cpu_is_dead: (): number => 0,
	wasm_cpu_kick: nothing,

	wasm_program_yield: nothing,
	wasm_program_resume: nothing,
	wasm_program_rethrow: nothing,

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

	wasm_hnet_claim_port: (): number => -1,
	wasm_hnet_accept: none,
	wasm_hnet_recv: none64,
	wasm_hnet_send: none64,
	wasm_hnet_poll: none,
	wasm_hnet_wake: nothing,
	wasm_hnet_connect: none,
	wasm_hnet_so_error: none,
	wasm_hnet_shutdown: none,
	wasm_hnet_close: none,

	wasm_exec_caps: (): number => 0,
	wasm_exec_spawn: none,
	wasm_exec_wait_state: (): number => 0,
	wasm_exec_wake_state: nothing,
};
