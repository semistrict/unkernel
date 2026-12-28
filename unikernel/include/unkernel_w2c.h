// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Public C ABI for embedding a wasm2c-compiled unkernel Linux kernel as a
// sandboxed static library (libunkernel_w2c.a) with kwblk, kwvsock, clean
// trap recovery, and optional OS-level sandboxing (macOS Seatbelt / Linux seccomp).

#ifndef UNKERNEL_W2C_H
#define UNKERNEL_W2C_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KW_W2C_ABI_VERSION  2u
#define KW_W2C_MAX_DISKS    16u
#define KW_W2C_MAX_DAX_DEVS 16u

/* kwblk_info.flags (matches drivers/block/kwblk.c) */
#define KW_W2C_BLK_F_RO           (1u << 0)
#define KW_W2C_BLK_F_FLUSH        (1u << 1)
#define KW_W2C_BLK_F_DISCARD      (1u << 2)
#define KW_W2C_BLK_F_WRITE_ZEROES (1u << 3)

/* kwdax_info.flags (matches drivers/block/kwdax.c) */
#define KW_W2C_DAX_F_RO            (1u << 0)
#define KW_W2C_DAX_F_ATOMIC_COMMIT (1u << 1)

/* Host IRQ bit numbers (matches arch/wasm/include/asm/irq.h) */
#define KW_W2C_IRQ_CONSOLE     1u
#define KW_W2C_IRQ_NET         2u
#define KW_W2C_IRQ_BLOCK       3u
#define KW_W2C_IRQ_SYNC        4u
#define KW_W2C_IRQ_VSOCK       6u
#define KW_W2C_IRQ_DROP_CACHES 11u
#define KW_W2C_IRQ_DAX         15u

/* kw_w2c_run() special negative return values (>= 0 is guest exit code) */
#define KW_W2C_ERR_INVALID (-1)
#define KW_W2C_ERR_TRAP    (-2)
#define KW_W2C_ERR_STOPPED (-3)

typedef struct kw_w2c_vm kw_w2c_vm_t;

typedef struct kw_w2c_blk_info {
	uint64_t size;       /* Total capacity in bytes (multiple of 512) */
	uint32_t flags;      /* KW_W2C_BLK_F_* */
	uint32_t block_size; /* Logical block size in bytes (0 defaults to 512) */
} kw_w2c_blk_info_t;

typedef struct kw_w2c_blk_ops {
	void *ctx;
	kw_w2c_blk_info_t info;
	/* Synchronous block callbacks. Return 0 on success or negative Linux -errno
	 * (e.g. -5 = -EIO, -30 = -EROFS, -95 = -EOPNOTSUPP). */
	int (*read)(void *ctx, uint64_t offset, uint8_t *buf, size_t len);
	int (*write)(void *ctx, uint64_t offset, const uint8_t *buf, size_t len);
	int (*flush)(void *ctx);
	int (*discard)(void *ctx, uint64_t offset, size_t len);
	int (*write_zeroes)(void *ctx, uint64_t offset, size_t len);
} kw_w2c_blk_ops_t;

typedef struct kw_w2c_vsock_ops {
	void *ctx;
	/* Optional: called when guest probes kwvsock (typically guest_cid=3). */
	void (*on_init)(void *ctx, uint32_t guest_cid, uint32_t rx_max);
	/* Guest -> Host packet: 44-byte virtio_vsock_hdr + len payload bytes.
	 * Return 0 if accepted, or -11 (-EAGAIN) to backpressure until the host
	 * calls kw_w2c_vsock_notify(). */
	int (*on_send)(void *ctx, const uint8_t *hdr44, const uint8_t *data, uint32_t len);
} kw_w2c_vsock_ops_t;

typedef void (*kw_w2c_dax_fault_cb_t)(void *ctx,
                                      uint64_t dax_offset,
                                      uint32_t access_size,
                                      bool is_write);

typedef struct kw_w2c_dax_info {
	uint64_t phys_base;  /* linear (= physical) base >= 4 GiB, 128 MiB aligned */
	uint64_t window_len; /* window ceiling in bytes, 128 MiB aligned */
	uint64_t disk_size;  /* current logical disk size in bytes, page aligned */
	uint32_t page_size;  /* host page size / discard alignment */
	uint32_t flags;      /* KW_W2C_DAX_F_* */
} kw_w2c_dax_info_t;

typedef struct kw_w2c_dax_ops {
	void *ctx;
	kw_w2c_dax_info_t info;
	/* Synchronous commit / unmap callbacks. Return 0 on success or negative -errno. */
	int (*commit)(void *ctx, uint32_t idx);
	int (*unmap)(void *ctx, uint32_t idx, uint64_t off, uint64_t len);
	/* Optional: called between idle guest turns to reclaim clean private DAX pages. */
	void (*maybe_reclaim)(void *ctx, uint32_t idx);
} kw_w2c_dax_ops_t;

typedef struct kw_w2c_dax_mem_cfg {
	uint64_t ram_limit;
	uint64_t dax_total_size;
	uint8_t *state_table;
	size_t state_table_len;
	uint32_t *dirty_list;
	uint32_t *dirty_count;
	uint32_t dirty_cap;
	kw_w2c_dax_fault_cb_t fault_cb;
	void *fault_ctx;
	bool fast_wp_dirty_list;
	bool read_only;
} kw_w2c_dax_mem_cfg_t;

typedef struct kw_w2c_config {
	/* Linear memory size in MiB (0 uses the embedded default, typically 128). */
	size_t mem_mib;
	/* Kernel command line (NULL uses the embedded default). */
	const char *cmdline;
	/* Optional runtime initrd override (NULL uses the embedded initrd, if any). */
	const uint8_t *initrd;
	size_t initrd_len;
	/* Up to KW_W2C_MAX_DISKS host-backed block devices (/dev/wda .. /dev/wdp). */
	const kw_w2c_blk_ops_t *disks;
	size_t num_disks;
	/* Optional AF_VSOCK (kwvsock) packet transport (NULL disables kwvsock). */
	const kw_w2c_vsock_ops_t *vsock;
	/* Optional console output callback (NULL writes to stdout). */
	void (*console_write)(void *ctx, const uint8_t *data, size_t len);
	void *console_ctx;
	/* Optional stdin FD for hvc0 console input (-1 disables stdin polling). */
	int stdin_fd;
	/* Optional kwdax devices (/dev/kwdax0 .. /dev/kwdax15) and total sparse
	 * linear-memory reservation in bytes (0 disables DAX reservation). */
	const kw_w2c_dax_ops_t *dax_devs;
	size_t num_dax_devs;
	uint64_t dax_total_bytes;
} kw_w2c_config_t;

/* Create and instantiate a sandboxed wasm2c Linux VM. Returns NULL on error. */
kw_w2c_vm_t *kw_w2c_create(const kw_w2c_config_t *cfg);

/* Returns the base pointer of linear memory, plus RAM bytes and total reserved
 * bytes (including any DAX window above RAM). Returns NULL if vm is invalid. */
uint8_t *kw_w2c_memory_data(kw_w2c_vm_t *vm, uint64_t *ram_bytes_out, uint64_t *total_bytes_out);

/* Attach zero-copy DAX state table and demand-fault callback to a VM compiled
 * with WASM_RT_DAX. Call after kw_w2c_create() and before kw_w2c_run().
 * Returns 0 on success, -1 if DAX support is not compiled in or arguments invalid. */
int kw_w2c_dax_attach(kw_w2c_vm_t *vm, const kw_w2c_dax_mem_cfg_t *cfg);

/* Detach DAX instrumentation (clears state_table and fault_cb). Call after
 * kw_w2c_run() returns and before freeing the state_table / dirty_list. */
void kw_w2c_dax_detach(kw_w2c_vm_t *vm);

/* Thread-safe: update kwdax device logical disk_size and raise KW_W2C_IRQ_DAX. */
int kw_w2c_dax_set_disk_size(kw_w2c_vm_t *vm, uint32_t idx, uint64_t disk_size);

/* Destroy a VM and release its linear memory and fiber stacks. */
void kw_w2c_destroy(kw_w2c_vm_t *vm);

/* How many CPUs the VM has, before kw_w2c_run() (default: 1). Each is a thread
 * of the process. */
void kw_w2c_set_cpus(kw_w2c_vm_t *vm, uint32_t cpus);

/* Run the VM until guest poweroff/exit, Wasm trap, or kw_w2c_request_stop().
 * The caller waits; its thread runs nothing of the guest. Returns >= 0 guest
 * exit code, or KW_W2C_ERR_*, once every CPU has come out of the guest, which
 * they do at their next call to the host: a program that loops without any
 * delays it. */
int kw_w2c_run(kw_w2c_vm_t *vm);

/* Thread-safe Host -> Guest vsock packet delivery (44-byte virtio_vsock_hdr +
 * payload). Copies pkt into the VM's RX queue, sets WASM_IRQ_VSOCK, and wakes
 * the VM if it is idle. Returns 0 on success, -1 on error/overflow. */
int kw_w2c_vsock_deliver(kw_w2c_vm_t *vm, const uint8_t *pkt, uint32_t len);

/* Thread-safe: raise WASM_IRQ_VSOCK to resume TX after returning -EAGAIN. */
void kw_w2c_vsock_notify(kw_w2c_vm_t *vm);

/* Thread-safe: raise an arbitrary host IRQ bit (0..23) and wake the VM. */
void kw_w2c_raise_irq(kw_w2c_vm_t *vm, uint32_t irq_bit);

/* Thread-safe: request kw_w2c_run() to exit with KW_W2C_ERR_STOPPED.
 * Stopping is cooperative: each CPU checks the stop flag when it next calls
 * the host or wakes from idle. A hostile guest CPU spinning inside Wasm without
 * calling the host cannot be interrupted safely in-process; embedders running
 * untrusted guests must isolate each VM in its own process and terminate it. */
void kw_w2c_request_stop(kw_w2c_vm_t *vm);

/* Returns the last Wasm trap code (wasm_rt_trap_t) if kw_w2c_run() returned
 * KW_W2C_ERR_TRAP, or 0 otherwise. */
int kw_w2c_last_trap(const kw_w2c_vm_t *vm);

/* Apply an OS-level default-deny sandbox to the CURRENT process:
 *  - macOS: Seatbelt default-deny profile (blocks file opens, sockets, fork,
 *    exec, Mach IPC; allows already-open FDs, anonymous mmap, poll, clock).
 *  - Linux: PR_SET_NO_NEW_PRIVS + strict seccomp-bpf syscall allowlist (blocks
 *    open/openat, socket/connect, execve, fork, ptrace, ioctl, bpf, io_uring).
 * Call AFTER opening any disk/vsock FDs and BEFORE kw_w2c_run().
 * Returns 0 on success, -1 on failure (with errno set). */
int kw_w2c_apply_sandbox(void);

#ifdef __cplusplus
}
#endif

#endif /* UNKERNEL_W2C_H */
