// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Host side of native wasm64 programs (CONFIG_KW_UNIKERNEL; kernel
// arch/wasm/kernel/uk_exec.c, contract in asm/wasm.h).
//
// The kernel runs a position-independent module (`wasm-ld -pie`) as a
// process in its own linear memory: exec reads the file, gives it zeroed
// memory for its data and a stack, and asks this host only for what Wasm
// cannot do itself, compiling and instantiating. From then on the kernel
// calls the program through its function table, and the program calls the
// kernel's exported system calls (kw_sys_*): Wasm to Wasm, no JavaScript in
// between, so a program can be suspended in a system call as any kernel
// stack is (JSPI).
//
// An instance's functions and table slots exist only in the thread that made
// it, so each CPU has a ProgramHost of its own, and the kernel keeps the
// tasks of a program on the CPU that loaded it.
//
// Universal: no node: imports, no DOM.

import { STACK_DROPPED } from "./wasi.ts";
import { hasMmuSection, isAllowedMmuEnvFunc, verifyMmuModule } from "./mmu-verify.ts";

// The kernel's, not WASI's.
const ENOENT = -2;
const ENOEXEC = -8;
const EAGAIN = -11;
const ENOMEM = -12;
const EINVAL = -22;
const ENOSYS = -38;

const SIGILL = 4;
const SIGABRT = 6;
const SIGFPE = 8;
const SIGSEGV = 11;

/** How long a compile holds the CPU before the kernel runs its other tasks meanwhile (-EAGAIN), in ms. */
const COMPILE_WAIT_MS = 8;
/** Compiled modules kept for the next exec of the same file: at most this many, of this many bytes together. */
const CACHE_MODULES = 64;
const CACHE_BYTES = 256 << 20;
/** Table slots added at once: growing copies the engine's table. */
const TABLE_CHUNK = 4096;

const WASM_DYLINK_MEM_INFO = 1;
const WASM_DYLINK_IMPORT_INFO = 4;
const WASM_SYMBOL_BINDING_WEAK = 1;

/** What a program exports: its start code, which is called with a pointer to argc (musl's crt0_program.c). */
const ENTRY = "_rk_start";
/** Relocates its data; only a module that has any has it. */
const RELOCATE = "__wasm_apply_data_relocs";
/** Software-MMU program marker and deferred init / private-table trampolines (rekernel's wasm_mmu.zig). */
const MMU_SECTION = "rekernel.mmu";
const MMU_ABI_VERSION = 2;
const MMU_INIT_DATA = "__rk_init_data";
const MMU_CALL_CLONE = "_rk_call_clone";
const MMU_CALL_SIGHANDLER = "_rk_call_sighandler";
const MMU_CALL_SIGACTION = "_rk_call_sigaction";
const WASM_PROG_MMU = 1;
const MMU_PT_PAGES = 128; // 8 MiB: 4 MiB pt_read + 4 MiB pt_write
const MMU_VPN_COUNT = 0x100000; // 4 GiB / 4 KiB
const MMU_CHUNK_SHIFT = 14; // 16384 entries = 64 KiB per chunk (64 chunks)

/** A compiled program, or one being read or compiled. */
interface Program {
	readonly key: string;
	readonly size: number;
	/** The file's bytes, until compiled. */
	bytes?: Uint8Array<ArrayBuffer>;
	/** Settles (never rejects) once compiled. */
	compiling?: Promise<void>;
	/** 0 when compiled, an error once that failed. */
	status?: number;
	module?: WebAssembly.Module;
	layout?: DylinkInfo;
	/** Software-MMU isolated program (custom section "rekernel.mmu"). */
	mmu?: boolean;
	/** Imports for the weak symbols that the kernel does not have. */
	missing?: WebAssembly.Imports;
}

/** One process's use of a program (a handle of the kernel). */
interface Running {
	program: Program;
	slots?: { start: number; count: number };
}

/** Per-mm 8 MiB flat 4 KiB page table (memory 1: pt_read + pt_write). */
interface PtTable {
	memory: WebAssembly.Memory;
	i32: Int32Array;
	u32: Uint32Array;
	/** 64-bit bitmasks of touched 64 KiB chunks so full flushes stay lazy. */
	rMaskLo: number;
	rMaskHi: number;
	wMaskLo: number;
	wMaskHi: number;
}

/** What a module asks of its loader (its "dylink.0" section). */
export interface DylinkInfo {
	memSize: number;
	/** In bytes. */
	memAlign: number;
	tableSize: number;
	tableAlign: number;
	/** Where its functions are in its table, if that is private (the software MMU): the last ones, after what is no function. */
	privateTableBase?: number;
	/** Symbols that may be missing: their address is null then (`extern ... __attribute__((weak))`). */
	weak: Set<string>;
}

/** Read a "dylink.0" section (tool-conventions, DynamicLinking.md). Undefined if it is malformed. */
export function parseDylink(section: Uint8Array): DylinkInfo | undefined {
	let pos = 0;
	const uleb = (): number => {
		let value = 0;
		for (let scale = 1; ; scale *= 128) {
			const byte = section[pos++];
			if (byte === undefined || scale > 2 ** 49) throw new RangeError("dylink.0");
			value += (byte & 127) * scale;
			if (byte < 128) return value;
		}
	};
	const align = (log2: number): number => {
		if (log2 > 31) throw new RangeError("dylink.0");
		return 2 ** log2;
	};
	const name = (): string => {
		const size = uleb();
		return new TextDecoder().decode(section.subarray(pos, pos += size));
	};
	// Where it says nothing, the module needs nothing.
	const info: DylinkInfo = { memSize: 0, memAlign: 1, tableSize: 0, tableAlign: 1, weak: new Set() };
	try {
		while (pos < section.length) {
			const type = uleb(), size = uleb(), end = pos + size;
			if (type === WASM_DYLINK_MEM_INFO) {
				info.memSize = uleb();
				info.memAlign = align(uleb());
				info.tableSize = uleb();
				info.tableAlign = align(uleb());
			} else if (type === WASM_DYLINK_IMPORT_INFO) {
				for (let n = uleb(); n > 0; n--) {
					name(); // the module, always "env"
					const field = name();
					if (uleb() & WASM_SYMBOL_BINDING_WEAK) info.weak.add(field);
				}
			}
			pos = end;
		}
		return info;
	} catch {
		return undefined;
	}
}

/**
 * Imports for the symbols of `module` that the kernel does not have: the
 * address of each is null. Throws if one of them must not be missing.
 */
function missingSymbols(module: WebAssembly.Module, layout: DylinkInfo, has: (name: string) => boolean): WebAssembly.Imports {
	const missing: Record<string, WebAssembly.ModuleImports> = { env: {}, "GOT.func": {}, "GOT.mem": {} };
	const unknown: string[] = [];
	for (const { module: from, name, kind } of WebAssembly.Module.imports(module)) {
		if (from === "env" && has(name)) continue;
		if (!layout.weak.has(name)) unknown.push(`${from}.${name}`);
		else if (from === "env" && kind === "function") missing.env![name] = () => { throw new WebAssembly.RuntimeError(`null function: ${name}`); };
		else if (from === "GOT.func" || from === "GOT.mem") missing[from]![name] = new WebAssembly.Global({ value: "i64", mutable: true }, 0n);
		else unknown.push(`${from}.${name}`);
	}
	if (unknown.length) throw new Error(`this kernel has no ${unknown.join(", ")}`);
	return missing;
}

/** The signal for what ended a Wasm stack, as Linux has it for the same fault; undefined if it was no trap. */
export function trapSignal(e: unknown): number | undefined {
	const message = String((e as Error)?.message ?? "");
	if (e instanceof WebAssembly.RuntimeError) {
		if (/unreachable/i.test(message)) return SIGILL;
		if (/divi|remainder|overflow|unrepresentable|out of range integer|integer conversion/i.test(message)) return SIGFPE;
		return SIGSEGV;
	}
	// The engine's own stack ran out: V8 and JavaScriptCore, and SpiderMonkey.
	if (e instanceof RangeError && /call stack/i.test(message)) return SIGSEGV;
	if ((e as Error)?.name === "InternalError" && /recursion/i.test(message)) return SIGSEGV;
	// Nobody caught it: a longjmp() to a function that has returned.
	if (e instanceof WebAssembly.Exception) return SIGABRT;
	return undefined;
}

/**
 * Ranges of the kernel's function table, above the slots it was linked with.
 * Slots are cleared as they are freed: a function in one keeps its whole
 * instance alive.
 */
class TableSlots {
	#table: WebAssembly.Table;
	#clear: (start: bigint, count: bigint) => void;
	/** Free ranges by start, never adjacent. */
	#free: { start: number; count: number }[] = [];

	constructor(table: WebAssembly.Table) {
		this.#table = table;
		const { exports } = new WebAssembly.Instance(new WebAssembly.Module(CLEAR_SLOTS), { k: { t: table } });
		this.#clear = exports.c as (start: bigint, count: bigint) => void;
	}

	/** The start of `count` free slots; undefined if the table cannot grow by as much. */
	alloc(count: number, align: number): number | undefined {
		for (let grown = false; ; grown = true) {
			for (const [i, range] of this.#free.entries()) {
				const start = Math.ceil(range.start / align) * align;
				const before = start - range.start, after = range.count - before - count;
				if (after < 0) continue;
				const rest = [{ start: range.start, count: before }, { start: start + count, count: after }];
				this.#free.splice(i, 1, ...rest.filter((r) => r.count));
				return start;
			}
			if (grown) return undefined;
			const more = Math.ceil((count + align) / TABLE_CHUNK) * TABLE_CHUNK;
			try {
				// A 64-bit table counts in BigInts, which the DOM types do not know.
				this.#insert(Number((this.#table as unknown as { grow(n: bigint): bigint }).grow(BigInt(more))), more);
			} catch {
				return undefined;
			}
		}
	}

	free(start: number, count: number): void {
		this.#clear(BigInt(start), BigInt(count));
		this.#insert(start, count);
	}

	#insert(start: number, count: number): void {
		const free = this.#free;
		let i = free.findIndex((r) => r.start > start);
		if (i < 0) i = free.length;
		const prev = free[i - 1], next = free[i];
		if (prev && prev.start + prev.count === start) {
			prev.count += count;
			if (next && prev.start + prev.count === next.start) {
				prev.count += next.count;
				free.splice(i, 1);
			}
		} else if (next && start + count === next.start) {
			next.start = start;
			next.count += count;
		} else {
			free.splice(i, 0, { start, count });
		}
	}
}

/** (import "k" "t" (table i64 0 funcref)) (func (export "c") (param i64 i64) local.get 0 ref.null func local.get 1 table.fill 0) */
const CLEAR_SLOTS = new Uint8Array([
	0, 97, 115, 109, 1, 0, 0, 0,
	1, 6, 1, 0x60, 2, 0x7e, 0x7e, 0,
	2, 9, 1, 1, 107, 1, 116, 1, 0x70, 4, 0,
	3, 2, 1, 0,
	7, 5, 1, 1, 99, 0, 0,
	10, 13, 1, 11, 0, 0x20, 0, 0xd0, 0x70, 0x20, 1, 0xfc, 17, 0, 11,
]);

type Trap = (sig: number) => Promise<unknown>;

export interface ProgramHostOptions {
	/** The kernel's memory, read at call time (boot may switch memory types). */
	memory: () => WebAssembly.Memory;
	log?: (msg: string) => void;
	/** Reject non-MMU guest binaries at execve() time (enforces untrusted guest isolation). */
	requireMmu?: boolean;
}

/** Cross-CPU program module sharing message (sent over Worker MessagePort, never BroadcastChannel). */
export type SharedProgMsg =
	| { t: "mod"; id: bigint; key: string; size: number; module: WebAssembly.Module; layout: DylinkInfo; mmu: boolean }
	| { t: "drop"; id: bigint };

/** Bidirectional peer handle (CPU 0 <-> secondary CPU worker). */
export interface ProgPeer {
	post(msg: SharedProgMsg): void;
}

export class ProgramHost {
	#opts: ProgramHostOptions;
	/** By key, least recently used first. */
	#cache = new Map<string, Program>();
	#running = new Map<number, Running>();
	#nextHandle = 1;
	#pts = new Map<number, PtTable>();
	#nextPt = 1;
	/** Connected CPU worker peers for zero-copy WebAssembly.Module sharing on SMP fork(). */
	#peers = new Set<ProgPeer>();
	#shared = new Map<bigint, Program>();
	#waiters = new Map<bigint, Array<(p: Program | undefined) => void>>();
	/** What every non-MMU program may import, from this CPU's kernel instance. Undefined: this kernel runs none. */
	#env: Record<string, unknown> | undefined;
	/** Strict allowlisted imports for MMU-isolated guests (never exposes kernel internals or __indirect_function_table). */
	#mmuEnv: Record<string, unknown> | undefined;
	/** Kernel user-stack-pointer global, bound exclusively to `env.__stack_pointer` for MMU guests. */
	#usp: WebAssembly.Global | undefined;
	#slots: TableSlots | undefined;
	#trap: Trap | undefined;

	constructor(opts: ProgramHostOptions) {
		this.#opts = opts;
	}

	#postPeer(peer: ProgPeer, msg: SharedProgMsg): void {
		try {
			peer.post(msg);
		} catch {
			this.#peers.delete(peer);
		}
	}

	/** Register a connected CPU worker peer and replay live shared modules to it. */
	addPeer(peer: ProgPeer): void {
		this.#peers.add(peer);
		for (const [id, p] of this.#shared) {
			if (!p.module || !p.layout) continue;
			this.#postPeer(peer, {
				t: "mod",
				id,
				key: p.key,
				size: p.size,
				module: p.module,
				layout: p.layout,
				mmu: !!p.mmu,
			});
		}
	}

	/** Remove a disconnected CPU worker peer. */
	removePeer(peer: ProgPeer): void {
		this.#peers.delete(peer);
	}

	/** Handle an incoming module-sharing message from a peer and relay to other peers (star hub on CPU 0). */
	onPeerMessage(msg: SharedProgMsg, from: ProgPeer): void {
		if (!msg || typeof msg !== "object") return;
		if (msg.t === "mod") {
			if (!(msg.module instanceof WebAssembly.Module)) return;
			if (!msg.mmu && this.#opts.requireMmu) return;
			const program: Program = {
				key: msg.key,
				size: msg.size,
				status: 0,
				module: msg.module,
				layout: msg.layout,
				mmu: msg.mmu,
			};
			this.#shared.set(msg.id, program);
			const ws = this.#waiters.get(msg.id);
			if (ws) {
				this.#waiters.delete(msg.id);
				for (const resolve of ws) resolve(program);
			}
		} else if (msg.t === "drop") {
			this.#shared.delete(msg.id);
			const ws = this.#waiters.get(msg.id);
			if (ws) {
				this.#waiters.delete(msg.id);
				for (const resolve of ws) resolve(undefined);
			}
		} else {
			return;
		}
		for (const peer of Array.from(this.#peers)) {
			if (peer !== from) this.#postPeer(peer, msg);
		}
	}

	/** Release peers and wake any pending waiters when the VM or CPU stops. */
	close(): void {
		this.#peers.clear();
		for (const ws of this.#waiters.values()) {
			for (const resolve of ws) resolve(undefined);
		}
		this.#waiters.clear();
		this.#shared.clear();
	}

	/** The kernel's instance, before it runs. */
	attach(kernel: WebAssembly.Exports): void {
		const table = kernel.__indirect_function_table;
		if (typeof kernel.kw_uk_trap !== "function" || !(table instanceof WebAssembly.Table)) return;
		this.#slots = new TableSlots(table);
		const env: Record<string, unknown> = { ...kernel, memory: this.#opts.memory() };
		// MMU ABI v2 requires the PFN-returning fault export (`kw_uk_mmu_fault_pfn`);
		// never bind an older v1 byte-address `kw_uk_mmu_fault` to a v2 program.
		delete env.kw_uk_mmu_fault;
		if (typeof kernel.kw_uk_mmu_fault_pfn === "function") {
			env.kw_uk_mmu_fault = kernel.kw_uk_mmu_fault_pfn;
		}
		this.#env = env;

		// Build strict allowlisted import object for MMU-isolated guests:
		// never expose __indirect_function_table, _start, kw_resume, kw_uk_trap, kw_uk_usp, or internal helpers.
		const mmuEnv: Record<string, unknown> = { memory: this.#opts.memory() };
		if (typeof kernel.kw_uk_mmu_fault_pfn === "function") {
			mmuEnv.kw_uk_mmu_fault = kernel.kw_uk_mmu_fault_pfn;
		}
		if (kernel.kw_uk_tls instanceof WebAssembly.Global) {
			mmuEnv.kw_uk_tls = kernel.kw_uk_tls;
		}
		for (const [name, val] of Object.entries(kernel)) {
			if (name === "kw_uk_mmu_fault") continue;
			if (typeof val === "function" && isAllowedMmuEnvFunc(name)) {
				mmuEnv[name] = val;
			}
		}
		this.#mmuEnv = mmuEnv;
		this.#usp = kernel.kw_uk_usp instanceof WebAssembly.Global ? kernel.kw_uk_usp : undefined;
		this.#trap = WebAssembly.promising(kernel.kw_uk_trap as (sig: number) => unknown) as Trap;
	}

	/**
	 * A stack of the kernel ended with `error`. If that was a program's
	 * doing, the kernel ends its process with a signal and schedules on;
	 * otherwise `fatal` ends the session.
	 */
	stackEnded(error: unknown, fatal: (error: unknown) => void): void {
		if (error === STACK_DROPPED) return; // a dropped stack unwound (wasi.ts, stackDropped)
		const sig = trapSignal(error);
		if (sig === undefined || !this.#trap) return fatal(error);
		// It returns only when the kernel itself trapped.
		this.#trap(sig).then(() => fatal(error), (e) => this.stackEnded(e, fatal));
	}

	imports(): Record<string, unknown> {
		const u8 = () => new Uint8Array(this.#opts.memory().buffer);
		const writeInfo = (ptr: bigint, p: Program): void => {
			const v = new DataView(this.#opts.memory().buffer, Number(ptr), 24);
			v.setBigUint64(0, BigInt(p.layout?.memSize ?? 0), true);
			v.setBigUint64(8, BigInt(p.layout?.memAlign ?? 1), true);
			v.setUint32(16, p.bytes && !p.compiling ? 0 : 1, true);
			v.setUint32(20, p.mmu ? WASM_PROG_MMU : 0, true);
		};
		return {
			wasm_program_open: (key: bigint, keyLen: bigint, size: bigint, info: bigint): number => {
				if (!this.#env) return ENOSYS;
				const id = u8().slice(Number(key), Number(key) + Number(keyLen)).join();
				let program = this.#cache.get(id);
				if (!program) {
					try {
						program = { key: id, size: Number(size), bytes: new Uint8Array(Number(size)) };
					} catch {
						return ENOMEM;
					}
				}
				const handle = this.#nextHandle++;
				this.#running.set(handle, { program });
				writeInfo(info, program);
				return handle;
			},
			wasm_program_write: (handle: number, offset: bigint, buf: bigint, len: bigint): number => {
				const bytes = this.#running.get(handle)?.program.bytes;
				if (!bytes || Number(offset) + Number(len) > bytes.length) return EINVAL;
				bytes.set(u8().subarray(Number(buf), Number(buf) + Number(len)), Number(offset));
				return 0;
			},
			wasm_program_compile: new WebAssembly.Suspending((handle: number, info: bigint): number | Promise<number> => {
				const program = this.#running.get(handle)!.program;
				const done = (): number => {
					if (program.status === undefined) return EAGAIN;
					if (!program.status) writeInfo(info, program);
					return program.status;
				};
				if (program.status !== undefined) return done();
				program.compiling ??= this.#compile(program);
				return Promise.race([program.compiling, new Promise((r) => setTimeout(r, COMPILE_WAIT_MS))]).then(done);
			}),
			wasm_program_start: new WebAssembly.Suspending((handle: number, memBase: bigint): Promise<bigint> =>
				this.#start(this.#running.get(handle)!, memBase).catch((e: unknown) => {
					this.#opts.log?.(`[host] cannot start a program: ${(e as Error)?.message ?? e}`);
					return BigInt(e instanceof RangeError ? ENOMEM : ENOEXEC);
				})),
			wasm_program_close: (handle: number): void => {
				const slots = this.#running.get(handle)?.slots;
				this.#running.delete(handle);
				if (slots) this.#slots!.free(slots.start, slots.count);
			},
			wasm_program_clone: (parentHandle: number): number => {
				const parent = this.#running.get(parentHandle);
				if (!parent?.program.module) return EINVAL;
				const handle = this.#nextHandle++;
				this.#running.set(handle, { program: parent.program });
				return handle;
			},
			wasm_program_publish: (handle: number, shareId: bigint): number => {
				if (!this.#peers.size) return ENOSYS;
				const p = this.#running.get(handle)?.program;
				if (!p?.module || !p.layout) return EINVAL;
				this.#shared.set(shareId, p);
				const msg: SharedProgMsg = {
					t: "mod",
					id: shareId,
					key: p.key,
					size: p.size,
					module: p.module,
					layout: p.layout,
					mmu: !!p.mmu,
				};
				for (const peer of Array.from(this.#peers)) this.#postPeer(peer, msg);
				return 0;
			},
			wasm_program_import: new WebAssembly.Suspending((shareId: bigint): number | Promise<number> => {
				if (!this.#env) return ENOSYS;
				const bind = (p: Program | undefined): number => {
					if (!p?.module || !p.layout) return ENOENT;
					if (!p.missing) {
						try {
							const allowedEnv = p.mmu ? this.#mmuEnv! : this.#env!;
							p.missing = missingSymbols(
								p.module,
								p.layout,
								(name) => name in allowedEnv || name === "__memory_base" || name === "__table_base" || (!!p.mmu && (name === "pt" || name === "__stack_pointer")),
							);
						} catch {
							return ENOEXEC;
						}
					}
					const handle = this.#nextHandle++;
					this.#running.set(handle, { program: p });
					return handle;
				};
				const existing = this.#shared.get(shareId);
				if (existing) return bind(existing);
				if (!this.#peers.size) return ENOSYS;
				return new Promise<number>((resolve) => {
					const timer = setTimeout(() => {
						const ws = this.#waiters.get(shareId);
						if (ws) {
							const i = ws.indexOf(onReady);
							if (i >= 0) ws.splice(i, 1);
							if (!ws.length) this.#waiters.delete(shareId);
						}
						resolve(ENOENT);
					}, 5000);
					const onReady = (p: Program | undefined) => {
						clearTimeout(timer);
						resolve(bind(p));
					};
					let ws = this.#waiters.get(shareId);
					if (!ws) {
						ws = [];
						this.#waiters.set(shareId, ws);
					}
					ws.push(onReady);
				});
			}),
			wasm_program_unpublish: (shareId: bigint): void => {
				this.#shared.delete(shareId);
				const msg: SharedProgMsg = { t: "drop", id: shareId };
				for (const peer of Array.from(this.#peers)) this.#postPeer(peer, msg);
			},
			wasm_program_start_mmu: (handle: number, ptHandle: number, memBase: bigint, exportsOut: bigint): number => {
				try {
					return this.#startMmu(this.#running.get(handle)!, ptHandle, memBase, exportsOut);
				} catch (e: unknown) {
					this.#opts.log?.(`[host] cannot start an MMU program: ${(e as Error)?.message ?? e}`);
					return e instanceof RangeError ? ENOMEM : ENOEXEC;
				}
			},
			wasm_mmu_create: (): number => {
				try {
					const memory = new WebAssembly.Memory({ initial: MMU_PT_PAGES, maximum: MMU_PT_PAGES, shared: true });
					const id = this.#nextPt++;
					this.#pts.set(id, {
						memory,
						i32: new Int32Array(memory.buffer),
						u32: new Uint32Array(memory.buffer),
						rMaskLo: 0,
						rMaskHi: 0,
						wMaskLo: 0,
						wMaskHi: 0,
					});
					return id;
				} catch {
					return ENOMEM;
				}
			},
			wasm_mmu_destroy: (ptHandle: number): void => {
				this.#pts.delete(ptHandle);
			},
			wasm_mmu_map_range: (ptHandle: number, vpn: number, count: number, pfn: number, write: number): void => {
				const pt = this.#pts.get(ptHandle);
				const start = vpn >>> 0;
				const end = Math.min(start + (count >>> 0), MMU_VPN_COUNT);
				if (!pt || start >= end) return;
				for (let i = start; i < end; i++) {
					const entry = ((pfn >>> 0) + i - start) | 0;
					Atomics.store(pt.i32, i, entry);
					Atomics.store(pt.i32, MMU_VPN_COUNT + i, write ? entry : 0);
				}
				for (let c = start >>> MMU_CHUNK_SHIFT; c <= (end - 1) >>> MMU_CHUNK_SHIFT; c++) {
					const bit = 1 << (c & 31);
					if (c < 32) pt.rMaskLo |= bit;
					else pt.rMaskHi |= bit;
					if (!write) continue;
					if (c < 32) pt.wMaskLo |= bit;
					else pt.wMaskHi |= bit;
				}
			},
			wasm_mmu_clear_range: (ptHandle: number, vpn: number, count: number, writeOnly: number): void => {
				const pt = this.#pts.get(ptHandle);
				if (!pt) return;
				const start = Math.min(vpn >>> 0, MMU_VPN_COUNT);
				const end = count === 0 ? MMU_VPN_COUNT : Math.min(start + (count >>> 0), MMU_VPN_COUNT);
				if (start >= end) return;
				const c0 = start >>> MMU_CHUNK_SHIFT;
				const c1 = (end - 1) >>> MMU_CHUNK_SHIFT;
				for (let c = c0; c <= c1; c++) {
					const bit = 1 << (c & 31);
					const cStart = c << MMU_CHUNK_SHIFT;
					const cEnd = cStart + (1 << MMU_CHUNK_SHIFT);
					const lo = Math.max(start, cStart);
					const hi = Math.min(end, cEnd);
					const full = lo === cStart && hi === cEnd;
					if (!writeOnly) {
						const hasR = c < 32 ? (pt.rMaskLo & bit) !== 0 : (pt.rMaskHi & bit) !== 0;
						if (hasR) {
							pt.u32.fill(0, lo, hi);
							if (full) {
								if (c < 32) pt.rMaskLo &= ~bit;
								else pt.rMaskHi &= ~bit;
							}
						}
					}
					const hasW = c < 32 ? (pt.wMaskLo & bit) !== 0 : (pt.wMaskHi & bit) !== 0;
					if (hasW) {
						pt.u32.fill(0, MMU_VPN_COUNT + lo, MMU_VPN_COUNT + hi);
						if (full) {
							if (c < 32) pt.wMaskLo &= ~bit;
							else pt.wMaskHi &= ~bit;
						}
					}
				}
			},
		};
	}

	async #compile(program: Program): Promise<void> {
		this.#remember(program);
		try {
			const bytes = program.bytes!;
			const mmu = hasMmuSection(bytes);
			let privateTableSize = 0;
			if (!mmu && this.#opts.requireMmu) {
				throw new Error("MMU isolation is required (missing rekernel.mmu section)");
			}
			if (mmu) {
				if (typeof this.#mmuEnv?.kw_uk_mmu_fault !== "function") {
					throw new Error("kernel does not support MMU ABI v2 (missing kw_uk_mmu_fault_pfn)");
				}
				// Verify untrusted MMU guest binary BEFORE passing bytes to WebAssembly.compile().
				privateTableSize = verifyMmuModule(bytes).tableSize;
			}
			const module = await WebAssembly.compile(bytes);
			const section = WebAssembly.Module.customSections(module, "dylink.0")[0];
			const layout = section && parseDylink(new Uint8Array(section));
			if (!layout) throw new Error("it is not position-independent");
			if (mmu) layout.privateTableBase = privateTableSize - layout.tableSize;
			const mmuSecs = WebAssembly.Module.customSections(module, MMU_SECTION);
			if ((mmuSecs.length > 0) !== mmu) {
				throw new Error("inconsistent rekernel.mmu custom section");
			}
			if (mmu) {
				const ver = new Uint8Array(mmuSecs[0]!)[0] ?? 0;
				if (ver !== MMU_ABI_VERSION) {
					throw new Error(`unsupported MMU ABI version ${ver} (expected ${MMU_ABI_VERSION})`);
				}
			}
			const allowedEnv = mmu ? this.#mmuEnv! : this.#env!;
			const missing = missingSymbols(
				module,
				layout,
				(name) => name in allowedEnv || name === "__memory_base" || name === "__table_base" || (mmu && (name === "pt" || name === "__stack_pointer")),
			);
			const exports = WebAssembly.Module.exports(module);
			if (!exports.some((x) => x.name === ENTRY)) throw new Error(`it has no ${ENTRY}`);
			if (mmu) {
				for (const req of [MMU_INIT_DATA, MMU_CALL_CLONE, MMU_CALL_SIGHANDLER, MMU_CALL_SIGACTION]) {
					if (!exports.some((x) => x.name === req)) throw new Error(`MMU program has no ${req}`);
				}
			}
			program.module = module;
			program.layout = layout;
			program.mmu = mmu;
			program.missing = missing;
			program.status = 0;
		} catch (e) {
			this.#opts.log?.(`[host] cannot run a program: ${(e as Error)?.message ?? e}`);
			program.status = ENOEXEC;
			this.#cache.delete(program.key);
		}
		program.bytes = undefined;
	}

	/** Keep `program` for later execs, and forget the longest unused. */
	#remember(program: Program): void {
		const cache = this.#cache;
		cache.set(program.key, program);
		let bytes = 0;
		for (const p of cache.values()) bytes += p.size;
		for (const p of cache.values()) {
			if (p === program || (cache.size <= CACHE_MODULES && bytes <= CACHE_BYTES)) break;
			cache.delete(p.key);
			bytes -= p.size;
		}
	}

	async #start(running: Running, memBase: bigint): Promise<bigint> {
		const { program } = running;
		if (this.#cache.delete(program.key)) this.#cache.set(program.key, program); // the most recently used
		const { tableSize, tableAlign } = program.layout!;
		// Its own functions, then the entry point.
		const count = tableSize + 1;
		const start = this.#slots!.alloc(count, tableAlign);
		if (start === undefined) throw new RangeError("the function table is full");
		running.slots = { start, count }; // the kernel closes the handle if this fails
		const instance = await WebAssembly.instantiate(program.module!, {
			...program.missing,
			env: {
				...program.missing!.env,
				...this.#env,
				__memory_base: new WebAssembly.Global({ value: "i64" }, memBase),
				__table_base: new WebAssembly.Global({ value: "i64" }, BigInt(start)),
			} as WebAssembly.ModuleImports,
		});
		(instance.exports[RELOCATE] as (() => void) | undefined)?.();
		const entry = BigInt(start + tableSize);
		(this.#env!.__indirect_function_table as { set(index: bigint, f: unknown): void }).set(entry, instance.exports[ENTRY]);
		return entry;
	}

	#startMmu(running: Running, ptHandle: number, memBase: bigint, exportsOut: bigint): number {
		const { program } = running;
		const pt = this.#pts.get(ptHandle);
		if (!pt || !program.mmu) return EINVAL;
		if (!this.#usp) throw new Error("kernel has no kw_uk_usp");
		if (typeof this.#mmuEnv?.kw_uk_mmu_fault !== "function") {
			throw new Error("kernel does not support MMU ABI v2 (missing kw_uk_mmu_fault_pfn)");
		}
		// Enforce the static fast-path precondition: __memory_base is page-aligned and <= 256 MiB.
		if (memBase < 0n || (memBase & 0xfffn) !== 0n || memBase > 0x1000_0000n) {
			throw new Error(`invalid MMU memBase 0x${memBase.toString(16)}`);
		}
		if (this.#cache.delete(program.key)) this.#cache.set(program.key, program);
		// Private table 0 holds the program's own functions; we only need 5 slots in the kernel table.
		const start = this.#slots!.alloc(5, 1);
		if (start === undefined) throw new RangeError("the function table is full");
		running.slots = { start, count: 5 };
		const tableBase = BigInt(program.layout!.privateTableBase!);
		const instance = new WebAssembly.Instance(program.module!, {
			...program.missing,
			env: {
				...program.missing!.env,
				...this.#mmuEnv,
				pt: pt.memory,
				__stack_pointer: this.#usp,
				__memory_base: new WebAssembly.Global({ value: "i64" }, memBase),
				__table_base: new WebAssembly.Global({ value: "i64" }, tableBase),
			} as WebAssembly.ModuleImports,
		});
		const ktable = this.#env!.__indirect_function_table as { set(index: bigint, f: unknown): void };
		const names = [ENTRY, MMU_INIT_DATA, MMU_CALL_CLONE, MMU_CALL_SIGHANDLER, MMU_CALL_SIGACTION] as const;
		const dv = new DataView(this.#opts.memory().buffer, Number(exportsOut), 40);
		for (let i = 0; i < names.length; i++) {
			const slot = BigInt(start + i);
			ktable.set(slot, instance.exports[names[i]!]);
			dv.setBigUint64(i * 8, slot, true);
		}
		return 0;
	}
}
