// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Host side of programs with address spaces of their own (CONFIG_KW_UNIKERNEL;
// kernel arch/wasm/kernel/uk_exec.c and uk_mmu.c, contract in asm/wasm.h).
//
// A program is a module that rekernel linked for a browser ("rekernel.mmu"):
// it has the kernel's memory, but looks each of its addresses up in the page
// table of its process first, which is a memory of its own, `pt`. That it does
// so without fail is checked before it is compiled (mmu-verify.ts).
//
// The kernel asks this host only for what Wasm cannot do itself: compiling,
// instantiating and changing page tables. From then on the kernel calls the
// program through its function table, and the program calls the kernel's
// exported system calls (kw_sys_*): Wasm to Wasm, no JavaScript in between, so
// a program can be suspended in a system call as any kernel stack is (JSPI).
//
// An instance's functions and table slots exist only in the thread that made
// it, so each CPU has a ProgramHost of its own, and the kernel keeps the
// tasks of a program on the CPU that loaded it.
//
// Universal: no node: imports, no DOM.

import { STACK_DROPPED } from "./wasi.ts";
import { PROGRAM_EXPORTS, PT_PAGES, isAllowedMmuEnvFunc, verifyMmuModule } from "./mmu-verify.ts";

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
/** Instances that the function table gets room for at once: growing copies the engine's table. */
const INSTANCES_ADDED = 800;

const PT_VPN_COUNT = 0x100000; // 4 GiB / 4 KiB
const PT_CHUNK_SHIFT = 14; // 16384 entries = 64 KiB per chunk (64 chunks)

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
	/** Bytes of its data and bss. */
	memSize: number;
}

/** One process's use of a program (a handle of the kernel). */
interface Running {
	program: Program;
	/** Where the function table has its PROGRAM_EXPORTS, once it has an instance. */
	slots?: number;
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

/** The kernel's function table, a 64-bit one: it counts in BigInts, which the DOM types do not know. */
interface FunctionTable {
	grow(slots: bigint): bigint;
	set(slot: bigint, f: unknown): void;
}

/** Room in the kernel's function table, above the slots it was linked with, for the PROGRAM_EXPORTS of instances. */
class InstanceSlots {
	#table: FunctionTable;
	#free: number[] = [];

	constructor(table: WebAssembly.Table) {
		this.#table = table as unknown as FunctionTable;
	}

	/** Throws a RangeError if the table cannot grow any more. */
	add(instance: WebAssembly.Instance): number {
		if (!this.#free.length) {
			const start = Number(this.#table.grow(BigInt(INSTANCES_ADDED * PROGRAM_EXPORTS.length)));
			for (let i = INSTANCES_ADDED; i-- > 0;) this.#free.push(start + i * PROGRAM_EXPORTS.length);
		}
		const slots = this.#free.pop()!;
		for (const [i, name] of PROGRAM_EXPORTS.entries()) this.#table.set(BigInt(slots + i), instance.exports[name]);
		return slots;
	}

	/** A function in a slot would keep its whole instance alive. */
	remove(slots: number): void {
		for (let i = 0; i < PROGRAM_EXPORTS.length; i++) this.#table.set(BigInt(slots + i), null);
		this.#free.push(slots);
	}
}

type Trap = (sig: number) => Promise<unknown>;

export interface ProgramHostOptions {
	/** The kernel's memory, read at call time (boot may switch memory types). */
	memory: () => WebAssembly.Memory;
	log?: (msg: string) => void;
}

/** Cross-CPU program module sharing message (sent over Worker MessagePort, never BroadcastChannel). */
export type SharedProgMsg =
	| { t: "mod"; id: bigint; key: string; size: number; module: WebAssembly.Module; memSize: number }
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
	/** What programs may import of this CPU's kernel instance. Undefined: this kernel runs none. */
	#env: WebAssembly.ModuleImports | undefined;
	#slots: InstanceSlots | undefined;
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

	/** Share a compiled program with `peers`. */
	#share(id: bigint, { key, size, module, memSize }: Program, peers: ProgPeer[]): void {
		for (const peer of peers) this.#postPeer(peer, { t: "mod", id, key, size, module: module!, memSize });
	}

	/** Register a connected CPU worker peer and replay live shared modules to it. */
	addPeer(peer: ProgPeer): void {
		this.#peers.add(peer);
		for (const [id, program] of this.#shared) this.#share(id, program, [peer]);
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
			const { key, size, module, memSize } = msg;
			const program: Program = { key, size, module, memSize, status: 0 };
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
		const { __indirect_function_table: table, kw_uk_trap, kw_uk_mmu_fault_pfn, kw_uk_tls, kw_uk_usp } = kernel;
		if (!(table instanceof WebAssembly.Table) || typeof kw_uk_trap !== "function" || typeof kw_uk_mmu_fault_pfn !== "function") return;
		// Nothing of the kernel but this: not its table, nor what only the host may call.
		const env: WebAssembly.ModuleImports = Object.create(null);
		env.memory = this.#opts.memory();
		env.kw_uk_mmu_fault = kw_uk_mmu_fault_pfn;
		env.kw_uk_tls = kw_uk_tls as WebAssembly.Global;
		env.__stack_pointer = kw_uk_usp as WebAssembly.Global;
		for (const [name, value] of Object.entries(kernel)) {
			if (typeof value === "function" && !Object.hasOwn(env, name) && isAllowedMmuEnvFunc(name)) env[name] = value;
		}
		this.#env = env;
		this.#slots = new InstanceSlots(table);
		this.#trap = WebAssembly.promising(kw_uk_trap as (sig: number) => unknown) as Trap;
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
			const v = new DataView(this.#opts.memory().buffer, Number(ptr), 16);
			v.setBigUint64(0, BigInt(p.memSize), true);
			v.setUint32(8, p.bytes && !p.compiling ? 0 : 1, true);
			v.setUint32(12, 0, true); // no flags
		};
		return {
			wasm_program_open: (key: bigint, keyLen: bigint, size: bigint, info: bigint): number => {
				if (!this.#env) return ENOSYS;
				const id = u8().slice(Number(key), Number(key) + Number(keyLen)).join();
				let program = this.#cache.get(id);
				if (!program) {
					try {
						program = { key: id, size: Number(size), bytes: new Uint8Array(Number(size)), memSize: 0 };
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
			wasm_program_start: new WebAssembly.Suspending((handle: number, ptHandle: number, exportsOut: bigint): number | Promise<number> => {
				const running = this.#running.get(handle);
				const pt = this.#pts.get(ptHandle);
				if (!running?.program.module || running.slots !== undefined || !pt) return EINVAL;
				const { module } = running.program;
				this.#used(running.program);
				const started = (instance: WebAssembly.Instance): number => {
					const slots = running.slots = this.#slots!.add(instance);
					const out = new DataView(this.#opts.memory().buffer, Number(exportsOut), 8 * PROGRAM_EXPORTS.length);
					for (let i = 0; i < PROGRAM_EXPORTS.length; i++) out.setBigUint64(8 * i, BigInt(slots + i), true);
					return 0;
				};
				const failed = (e: unknown): number => {
					this.#opts.log?.(`[host] cannot start a program: ${(e as Error)?.message ?? e}`);
					return e instanceof RangeError ? ENOMEM : ENOEXEC;
				};
				const env: WebAssembly.ModuleImports = Object.assign(Object.create(null), this.#env);
				env.pt = pt.memory;
				const imports: WebAssembly.Imports = Object.create(null);
				imports.env = env;
				for (const imp of WebAssembly.Module.imports(module)) {
					if (imp.module !== "env" || !Object.hasOwn(env, imp.name)) {
						return failed(new Error(`disallowed program import ${imp.module}.${imp.name}`));
					}
					const val = env[imp.name];
					const ok = (imp.kind === "function" && typeof val === "function")
						|| (imp.kind === "memory" && val instanceof WebAssembly.Memory)
						|| (imp.kind === "table" && val instanceof WebAssembly.Table)
						|| (imp.kind === "global" && val instanceof WebAssembly.Global);
					if (!ok) return failed(new Error(`disallowed program import kind ${imp.kind} for ${imp.module}.${imp.name}`));
				}
				try {
					return started(new WebAssembly.Instance(module, imports));
				} catch {
					// The main thread of a page may not make instances of large modules at once.
					return WebAssembly.instantiate(module, imports).then(started).catch(failed);
				}
			}),
			wasm_program_close: (handle: number): void => {
				const slots = this.#running.get(handle)?.slots;
				this.#running.delete(handle);
				if (slots !== undefined) this.#slots!.remove(slots);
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
				if (!p?.module) return EINVAL;
				this.#shared.set(shareId, p);
				this.#share(shareId, p, Array.from(this.#peers));
				return 0;
			},
			wasm_program_import: new WebAssembly.Suspending((shareId: bigint): number | Promise<number> => {
				if (!this.#env) return ENOSYS;
				const bind = (p: Program | undefined): number => {
					if (!p) return ENOENT;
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
			wasm_mmu_create: (): number => {
				try {
					const memory = new WebAssembly.Memory({ initial: PT_PAGES, maximum: PT_PAGES, shared: true });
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
				const end = Math.min(start + (count >>> 0), PT_VPN_COUNT);
				if (!pt || start >= end) return;
				for (let i = start; i < end; i++) {
					const entry = ((pfn >>> 0) + i - start) | 0;
					Atomics.store(pt.i32, i, entry);
					Atomics.store(pt.i32, PT_VPN_COUNT + i, write ? entry : 0);
				}
				for (let c = start >>> PT_CHUNK_SHIFT; c <= (end - 1) >>> PT_CHUNK_SHIFT; c++) {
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
				const start = Math.min(vpn >>> 0, PT_VPN_COUNT);
				const end = count === 0 ? PT_VPN_COUNT : Math.min(start + (count >>> 0), PT_VPN_COUNT);
				if (start >= end) return;
				const c0 = start >>> PT_CHUNK_SHIFT;
				const c1 = (end - 1) >>> PT_CHUNK_SHIFT;
				for (let c = c0; c <= c1; c++) {
					const bit = 1 << (c & 31);
					const cStart = c << PT_CHUNK_SHIFT;
					const cEnd = cStart + (1 << PT_CHUNK_SHIFT);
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
						pt.u32.fill(0, PT_VPN_COUNT + lo, PT_VPN_COUNT + hi);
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
			// Before the engine sees it: this is what keeps a program in its address space.
			const { memSize } = verifyMmuModule(bytes);
			const module = await WebAssembly.compile(bytes);
			const missing = WebAssembly.Module.imports(module).filter(({ name }) => name !== "pt" && !(name in this.#env!));
			if (missing.length) throw new Error(`this kernel has no ${missing.map(({ name }) => name).join(", ")}`);
			program.module = module;
			program.memSize = memSize;
			program.status = 0;
		} catch (e) {
			this.#opts.log?.(`[host] cannot run a program: ${(e as Error)?.message ?? e}`);
			program.status = ENOEXEC;
			this.#cache.delete(program.key);
		}
		program.bytes = undefined;
	}

	/** `program` is the most recently used one, if it is kept. */
	#used(program: Program): void {
		if (this.#cache.delete(program.key)) this.#cache.set(program.key, program);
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
}
