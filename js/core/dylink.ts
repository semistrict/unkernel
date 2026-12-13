// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Ramon Nogueira <ramon@echophase.com>
// WebAssembly 64-bit dynamic linker (dylink.0) for WALI64 programs:
// loads --pie executables and --shared .so modules, resolves GOT.mem / GOT.func
// and cross-DSO imports, bridges Binaryen --fpcast-emu indirect calls across
// DSOs, initializes per-thread TLS on worker threads, and backs dlopen/dlsym.
// Universal: no node: imports, no DOM.

const utf8d = new TextDecoder();

/** Wasm value type bytes. */
export const VAL_I32 = 0x7f;
export const VAL_I64 = 0x7e;
export const VAL_F32 = 0x7d;
export const VAL_F64 = 0x7c;
export const VAL_V128 = 0x7b;

/** dylink.0 symbol flags (WebAssembly Tool Conventions). */
export const WASM_SYM_BINDING_WEAK = 0x01;
export const WASM_SYM_UNDEFINED = 0x10;
export const WASM_SYM_TLS = 0x8000;

export interface WasmFuncSig {
	params: number[];
	results: number[];
}

export interface DylinkMeta {
	memorySize: number;
	memoryAlign: number;
	tableSize: number;
	tableAlign: number;
	needed: string[];
	exportFlags: Record<string, number>;
	importFlags: Record<string, number>;
	exportSigs: Record<string, WasmFuncSig>;
	importSigs: Record<string, WasmFuncSig>;
	/** Non-zero when the module contains a Binaryen --fpcast-emu (i64 x N)->i64 type. */
	fpcastParams: number;
	memory64: boolean;
	sharedMemory: boolean;
}

class Reader {
	readonly b: Uint8Array;
	at = 0;
	readonly end: number;
	constructor(b: Uint8Array, start = 0, end = b.length) {
		this.b = b;
		this.at = start;
		this.end = end;
	}
	u8(): number {
		if (this.at >= this.end) throw new RangeError("truncated wasm");
		return this.b[this.at++]!;
	}
	uleb(): number {
		let v = 0, shift = 0;
		for (;;) {
			const c = this.u8();
			v += (c & 0x7f) * 2 ** shift;
			if (!(c & 0x80)) return v;
			shift += 7;
		}
	}
	str(): string {
		const n = this.uleb();
		const s = utf8d.decode(this.b.subarray(this.at, this.at + n));
		this.at += n;
		return s;
	}
	valtype(): number {
		const t = this.u8();
		if (t === 0x63 || t === 0x64) this.uleb();
		return t;
	}
}

/**
 * Parse a wasm module's `dylink.0` custom section and function signatures.
 * Returns null if the module has no `dylink.0` section (i.e. static binary).
 */
export function parseDylink(bytes: Uint8Array): DylinkMeta | null {
	if (bytes.length < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
		return null;
	}
	const r = new Reader(bytes, 8);
	let hasDylink = false;
	let memorySize = 0, memoryAlign = 0, tableSize = 0, tableAlign = 0;
	const needed: string[] = [];
	const exportFlags: Record<string, number> = {};
	const importFlags: Record<string, number> = {};
	const types: WasmFuncSig[] = [];
	const funcTypeIndices: number[] = [];
	const importSigs: Record<string, WasmFuncSig> = {};
	const exportSigs: Record<string, WasmFuncSig> = {};
	let fpcastParams = 0;
	let memory64 = false;
	let sharedMemory = false;

	while (r.at < r.end) {
		const id = r.u8();
		const size = r.uleb();
		const secEnd = r.at + size;

		if (id === 0) {
			const cname = r.str();
			if (cname === "dylink.0") {
				hasDylink = true;
				while (r.at < secEnd) {
					const subId = r.u8();
					const subSize = r.uleb();
					const subEnd = r.at + subSize;
					if (subId === 1) {
						// WASM_DYLINK_MEM_INFO
						memorySize = r.uleb();
						memoryAlign = r.uleb();
						tableSize = r.uleb();
						tableAlign = r.uleb();
					} else if (subId === 2) {
						// WASM_DYLINK_NEEDED
						const count = r.uleb();
						for (let i = 0; i < count; i++) needed.push(r.str());
					} else if (subId === 3) {
						// WASM_DYLINK_EXPORT_INFO
						const count = r.uleb();
						for (let i = 0; i < count; i++) {
							const name = r.str();
							const flags = r.uleb();
							exportFlags[name] = flags;
						}
					} else if (subId === 4) {
						// WASM_DYLINK_IMPORT_INFO
						const count = r.uleb();
						for (let i = 0; i < count; i++) {
							const mod = r.str();
							const field = r.str();
							const flags = r.uleb();
							importFlags[`${mod}.${field}`] = flags;
						}
					}
					r.at = subEnd;
				}
			}
		} else if (id === 1 && hasDylink) {
			// Type section
			const count = r.uleb();
			for (let i = 0; i < count; i++) {
				const form = r.u8();
				if (form !== 0x60) {
					// Unsupported GC/sub type; stop scanning this section safely
					break;
				}
				const np = r.uleb();
				const params: number[] = [];
				for (let j = 0; j < np; j++) params.push(r.valtype());
				const nr = r.uleb();
				const results: number[] = [];
				for (let j = 0; j < nr; j++) results.push(r.valtype());
				types.push({ params, results });
				if (np >= 16 && nr === 1 && results[0] === VAL_I64 && params.every((p) => p === VAL_I64)) {
					if (np > fpcastParams) fpcastParams = np;
				}
			}
		} else if (id === 2 && hasDylink) {
			// Import section
			const count = r.uleb();
			for (let i = 0; i < count; i++) {
				const mod = r.str();
				const field = r.str();
				const kind = r.u8();
				if (kind === 0) {
					const ti = r.uleb();
					funcTypeIndices.push(ti);
					const sig = types[ti];
					if (sig && mod === "env") importSigs[field] = sig;
				} else if (kind === 1) {
					r.valtype();
					const fl = r.u8();
					r.uleb();
					if (fl & 1) r.uleb();
				} else if (kind === 2) {
					const fl = r.u8();
					r.uleb();
					if (fl & 1) r.uleb();
					if (mod === "env" && field === "memory") {
						sharedMemory = (fl & 2) !== 0;
						memory64 = (fl & 4) !== 0;
					}
				} else if (kind === 3) {
					r.valtype();
					r.u8();
				} else if (kind === 4) {
					r.u8();
					r.uleb();
				}
			}
		} else if (id === 3 && hasDylink) {
			// Function section
			const count = r.uleb();
			for (let i = 0; i < count; i++) funcTypeIndices.push(r.uleb());
		} else if (id === 7 && hasDylink) {
			// Export section
			const count = r.uleb();
			for (let i = 0; i < count; i++) {
				const name = r.str();
				const kind = r.u8();
				const idx = r.uleb();
				if (kind === 0) {
					const ti = funcTypeIndices[idx];
					if (ti !== undefined && types[ti]) exportSigs[name] = types[ti]!;
				}
			}
		}

		r.at = secEnd;
		if (id >= 7) break;
	}

	if (!hasDylink) return null;
	return {
		memorySize,
		memoryAlign,
		tableSize,
		tableAlign,
		needed,
		exportFlags,
		importFlags,
		exportSigs,
		importSigs,
		fpcastParams,
		memory64,
		sharedMemory,
	};
}

function ulebBytes(v: number): number[] {
	const out: number[] = [];
	do {
		let b = v & 0x7f;
		v >>>= 7;
		if (v !== 0) b |= 0x80;
		out.push(b);
	} while (v !== 0);
	return out;
}

function section(id: number, body: number[]): number[] {
	return [id, ...ulebBytes(body.length), ...body];
}

/**
 * Build a tiny Wasm thunk `(i64 x maxParams) -> i64` calling `fn` with its
 * exact native Wasm signature (`sig`), matching Binaryen's `--fpcast-emu` ABI.
 * Allows GOT.func / dlsym function pointers to be invoked via `--fpcast-emu`
 * `call_indirect` across DSO boundaries (including mismatched-signature casts).
 */
const fpcastModuleCache = new Map<string, WebAssembly.Module>();

export function makeFpcastThunk(fn: Function, sig: WasmFuncSig, maxParams: number): Function {
	if (
		sig.params.length === maxParams &&
		sig.results.length === 1 &&
		sig.results[0] === VAL_I64 &&
		sig.params.every((p) => p === VAL_I64)
	) {
		return fn;
	}
	if (sig.params.length > maxParams || sig.results.length > 1) return fn;
	for (const t of [...sig.params, ...sig.results]) {
		if (t !== VAL_I32 && t !== VAL_I64 && t !== VAL_F32 && t !== VAL_F64) return fn;
	}

	const key = `${maxParams}:${sig.params.join(",")}:${sig.results.join(",")}`;
	let mod = fpcastModuleCache.get(key);
	if (!mod) {
		// Type 0: target sig; Type 1: (i64 x maxParams) -> (i64)
		const type0 = [0x60, ...ulebBytes(sig.params.length), ...sig.params, ...ulebBytes(sig.results.length), ...sig.results];
		const type1 = [0x60, ...ulebBytes(maxParams), ...new Array<number>(maxParams).fill(VAL_I64), 1, VAL_I64];
		const typeSec = section(1, [2, ...type0, ...type1]);
		// Import 0: env.f : type 0
		const impSec = section(2, [1, 1, 0x65, 1, 0x66, 0x00, 0]);
		// Func 1: type 1
		const funcSec = section(3, [1, 1]);
		// Export "t": func 1
		const expSec = section(7, [1, 1, 0x74, 0x00, 1]);

		// Body of thunk: unbox each param from i64 -> target type, call 0, box result -> i64
		const ops: number[] = [];
		for (let i = 0; i < sig.params.length; i++) {
			ops.push(0x20, ...ulebBytes(i)); // local.get i
			const pt = sig.params[i];
			if (pt === VAL_I32) {
				ops.push(0xa7); // i32.wrap_i64
			} else if (pt === VAL_F32) {
				ops.push(0xa7, 0xbe); // i32.wrap_i64; f32.reinterpret_i32
			} else if (pt === VAL_F64) {
				ops.push(0xbf); // f64.reinterpret_i64
			}
			// VAL_I64: passthrough
		}
		ops.push(0x10, 0); // call 0
		if (sig.results.length === 0) {
			ops.push(0x42, 0); // i64.const 0
		} else {
			const rt = sig.results[0];
			if (rt === VAL_I32) {
				ops.push(0xad); // i64.extend_i32_u
			} else if (rt === VAL_F32) {
				ops.push(0xbc, 0xad); // i32.reinterpret_f32; i64.extend_i32_u
			} else if (rt === VAL_F64) {
				ops.push(0xbd); // i64.reinterpret_f64
			}
		}
		ops.push(0x0b); // end
		const body = [0, ...ops]; // 0 locals
		const codeSec = section(10, [1, ...ulebBytes(body.length), ...body]);
		const wasm = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...impSec, ...funcSec, ...expSec, ...codeSec]);
		mod = new WebAssembly.Module(wasm);
		fpcastModuleCache.set(key, mod);
	}
	const inst = new WebAssembly.Instance(mod, { e: { f: fn } });
	return inst.exports.t as Function;
}

export interface LoadedDso {
	name: string;
	path: string;
	handle: bigint;
	module: WebAssembly.Module;
	meta: DylinkMeta;
	instance?: WebAssembly.Instance;
	memoryBase: bigint;
	tableBase: bigint;
	tlsSize: number;
	tlsAlign: number;
	ctorsCalled: boolean;
}

export interface SymEntry {
	kind: "func" | "data" | "tls";
	dso: LoadedDso;
	fn?: Function;
	sig?: WasmFuncSig;
	/** Absolute address for data, or module-local offset for TLS. */
	addr?: bigint;
	weak: boolean;
}

/** Structured-cloneable snapshot passed to worker threads of a dynamic process. */
export interface ThreadDylinkState {
	modules: Array<{
		name: string;
		module: WebAssembly.Module;
		meta: DylinkMeta;
		memoryBase: bigint;
		tableBase: bigint;
		tlsSize: number;
		tlsAlign: number;
	}>;
	/** Exact dependency instantiation order (indices into `modules`, leaves first, main last). */
	instOrder: number[];
	tableLength: bigint;
	fpcastParams: number;
	gotMem: Array<[string, bigint]>;
	gotFunc: Array<[string, bigint]>;
	/** Explicit table slots populated by GOT.func / dlsym (slot -> owning dso index + export name). */
	tableEntries: Array<{ slot: bigint; dsoIndex: number; exportName: string }>;
}

export interface CompiledDso {
	path: string;
	module: WebAssembly.Module;
	meta: DylinkMeta;
}
export type BaseImportsFactory = (mod: WebAssembly.Module) => Record<string, Record<string, WebAssembly.ImportValue>>;
export type Maybe<T> = T | Promise<T>;
export type LoadDsoFn = (spec: string, searchDirs: string[]) => Maybe<CompiledDso | null>;
export type AllocDataFn = (size: number, align: number) => bigint;

function then<T, U>(x: Maybe<T>, f: (v: T) => Maybe<U>): Maybe<U> {
	return x instanceof Promise ? x.then(f) : f(x);
}

function baseName(p: string): string {
	const i = p.lastIndexOf("/");
	return i >= 0 ? p.slice(i + 1) : p;
}

function dirName(p: string): string {
	const i = p.lastIndexOf("/");
	return i > 0 ? p.slice(0, i) : ".";
}

function makeTable64(initial: bigint): WebAssembly.Table {
	return new WebAssembly.Table({
		element: "anyfunc",
		initial,
		address: "i64",
	} as unknown as WebAssembly.TableDescriptor);
}

function growTable64(table: WebAssembly.Table, delta: bigint): bigint {
	const grow = table.grow as unknown as (this: WebAssembly.Table, d: bigint) => bigint;
	const res = grow.call(table, delta);
	return typeof res === "bigint" ? res : BigInt(res);
}

function setTable64(table: WebAssembly.Table, idx: bigint, fn: Function | null): void {
	const set = table.set as unknown as (this: WebAssembly.Table, i: bigint, v: Function | null) => void;
	set.call(table, idx, fn);
}

function tableLen64(table: WebAssembly.Table): bigint {
	const l = table.length as number | bigint;
	return typeof l === "bigint" ? l : BigInt(l);
}

export class DylinkLinker {
	readonly memory: WebAssembly.Memory;
	readonly table: WebAssembly.Table;
	readonly stackPointer: WebAssembly.Global;
	readonly #allocData: AllocDataFn;
	readonly #searchPaths: string[];
	readonly #loaded: LoadedDso[] = [];
	readonly #ctorOrder: LoadedDso[] = [];
	readonly #byName = new Map<string, LoadedDso>();
	readonly #byHandle = new Map<bigint, LoadedDso>();
	readonly #symbols = new Map<string, SymEntry>();
	readonly #gotMem = new Map<string, WebAssembly.Global>();
	readonly #gotFunc = new Map<string, WebAssembly.Global>();
	readonly #funcTableSlots = new Map<Function, { slot: bigint; dsoIndex: number; exportName: string }>();
	readonly #lazyBinders: Array<{ name: string; set: (fn: Function) => void }> = [];
	#nextHandle = 2n; // 0 = RTLD_DEFAULT, 1 = global namespace (dlopen(NULL))
	#fpcastParams = 0;
	#lastError = "";

	constructor(memory: WebAssembly.Memory, stackTop: bigint, allocData: AllocDataFn, searchPaths: string[]) {
		this.memory = memory;
		this.table = makeTable64(1n); // slot 0 reserved for NULL
		this.stackPointer = new WebAssembly.Global({ value: "i64", mutable: true }, stackTop);
		this.#allocData = allocData;
		this.#searchPaths = searchPaths;
		// Pre-populate main stack bounds for runtime stack walkers (e.g. WebKit WTF::StackBounds).
		this.#gotMem.set("__stack_low", new WebAssembly.Global({ value: "i64", mutable: true }, 0x10000n));
		this.#gotMem.set("__stack_high", new WebAssembly.Global({ value: "i64", mutable: true }, stackTop));
	}

	get fpcastParams(): number {
		return this.#fpcastParams;
	}

	get mainInstance(): WebAssembly.Instance | undefined {
		return this.#loaded[0]?.instance;
	}

	/** Ordered deduplicated search directories for a library spec. */
	#searchDirs(originDir: string): string[] {
		const dirs: string[] = [];
		const seen = new Set<string>();
		for (const d of [originDir, ...this.#searchPaths]) {
			if (!d || seen.has(d)) continue;
			seen.add(d);
			dirs.push(d);
		}
		return dirs;
	}

	#getOrCreateGotMem(name: string): WebAssembly.Global {
		let g = this.#gotMem.get(name);
		if (!g) {
			g = new WebAssembly.Global({ value: "i64", mutable: true }, 0n);
			this.#gotMem.set(name, g);
		}
		return g;
	}

	#getOrCreateGotFunc(name: string): WebAssembly.Global {
		let g = this.#gotFunc.get(name);
		if (!g) {
			g = new WebAssembly.Global({ value: "i64", mutable: true }, 0n);
			this.#gotFunc.set(name, g);
		}
		return g;
	}

	#ensureFuncTableSlot(sym: SymEntry, exportName: string): bigint {
		const fn = sym.fn!;
		const existing = this.#funcTableSlots.get(fn);
		if (existing) return existing.slot;
		const callable = this.#fpcastParams > 0 && sym.sig
			? makeFpcastThunk(fn, sym.sig, this.#fpcastParams)
			: fn;
		const slot = growTable64(this.table, 1n);
		setTable64(this.table, slot, callable);
		const dsoIndex = this.#loaded.indexOf(sym.dso);
		this.#funcTableSlots.set(fn, { slot, dsoIndex, exportName });
		return slot;
	}

	#buildImportsFor(dso: LoadedDso, baseImports: Record<string, Record<string, WebAssembly.ImportValue>>): WebAssembly.Imports {
		const env: Record<string, WebAssembly.ImportValue> = {
			...(baseImports.env ?? {}),
			memory: this.memory,
			__indirect_function_table: this.table,
			__stack_pointer: this.stackPointer,
			__memory_base: new WebAssembly.Global({ value: "i64", mutable: false }, dso.memoryBase),
			__table_base: new WebAssembly.Global({ value: "i64", mutable: false }, dso.tableBase),
		};
		const gotMem: Record<string, WebAssembly.ImportValue> = {};
		const gotFunc: Record<string, WebAssembly.ImportValue> = {};

		for (const imp of WebAssembly.Module.imports(dso.module)) {
			if (imp.module === "GOT.mem") {
				gotMem[imp.name] = this.#getOrCreateGotMem(imp.name);
			} else if (imp.module === "GOT.func") {
				gotFunc[imp.name] = this.#getOrCreateGotFunc(imp.name);
			} else if (imp.module === "env" && !(imp.name in env)) {
				if (imp.kind === "function") {
					const sym = this.#symbols.get(imp.name);
					if (sym && sym.kind === "func" && sym.fn) {
						env[imp.name] = sym.fn;
					} else {
						// Lazy trampoline for circular / deferred cross-DSO calls
						let target: Function | undefined;
						const symName = imp.name;
						this.#lazyBinders.push({
							name: symName,
							set: (fn: Function) => { target = fn; },
						});
						env[symName] = (...args: unknown[]) => {
							if (!target) {
								const late = this.#symbols.get(symName);
								if (late?.fn) target = late.fn;
								else throw new Error(`dylink: unresolved symbol "${symName}" called from ${dso.name}`);
							}
							return target(...args);
						};
					}
				} else if (imp.kind === "global") {
					env[imp.name] = new WebAssembly.Global({ value: "i64", mutable: false }, 0n);
				}
			}
		}

		return {
			...baseImports,
			env,
			"GOT.mem": gotMem,
			"GOT.func": gotFunc,
		};
	}

	#registerExports(dso: LoadedDso): void {
		const inst = dso.instance!;
		const exp = inst.exports;
		if (exp.__tls_size instanceof WebAssembly.Global) {
			dso.tlsSize = Number(exp.__tls_size.value);
		}
		if (exp.__tls_align instanceof WebAssembly.Global) {
			dso.tlsAlign = Number(exp.__tls_align.value);
		}
		for (const [name, val] of Object.entries(exp)) {
			if (name === "__wasm_call_ctors" || name === "__wasm_apply_data_relocs" || name === "__wasm_init_tls" || name === "__tls_size" || name === "__tls_align" || name === "_start") {
				continue;
			}
			const flags = dso.meta.exportFlags[name] ?? 0;
			const weak = (flags & WASM_SYM_BINDING_WEAK) !== 0;
			const existing = this.#symbols.get(name);
			if (existing && (!existing.weak || weak)) continue;

			if (typeof val === "function") {
				this.#symbols.set(name, {
					kind: "func",
					dso,
					fn: val,
					sig: dso.meta.exportSigs[name],
					weak,
				});
			} else if (val instanceof WebAssembly.Global) {
				const raw = typeof val.value === "bigint" ? val.value : BigInt(val.value as number);
				if (flags & WASM_SYM_TLS) {
					this.#symbols.set(name, { kind: "tls", dso, addr: raw, weak });
				} else {
					this.#symbols.set(name, { kind: "data", dso, addr: dso.memoryBase + raw, weak });
				}
			}
		}
	}

	#resolveAllGots(): void {
		for (const [name, g] of this.#gotMem) {
			const sym = this.#symbols.get(name);
			if (sym && (sym.kind === "data" || sym.kind === "tls") && sym.addr !== undefined) {
				g.value = sym.addr;
			}
		}
		// Batch-grow table64 once for all newly referenced GOT.func entries to avoid O(N^2) table reallocations.
		const pendingFuncs: Array<{ g: WebAssembly.Global; name: string; sym: SymEntry }> = [];
		const uniqueNew = new Set<Function>();
		for (const [name, g] of this.#gotFunc) {
			const sym = this.#symbols.get(name);
			if (!sym || sym.kind !== "func" || !sym.fn) continue;
			const existing = this.#funcTableSlots.get(sym.fn);
			if (existing) {
				g.value = existing.slot;
			} else {
				pendingFuncs.push({ g, name, sym });
				uniqueNew.add(sym.fn);
			}
		}
		if (uniqueNew.size > 0) {
			let nextSlot = growTable64(this.table, BigInt(uniqueNew.size));
			for (const { g, name, sym } of pendingFuncs) {
				const fn = sym.fn!;
				let info = this.#funcTableSlots.get(fn);
				if (!info) {
					const callable = this.#fpcastParams > 0 && sym.sig
						? makeFpcastThunk(fn, sym.sig, this.#fpcastParams)
						: fn;
					const slot = nextSlot++;
					setTable64(this.table, slot, callable);
					info = { slot, dsoIndex: this.#loaded.indexOf(sym.dso), exportName: name };
					this.#funcTableSlots.set(fn, info);
				}
				g.value = info.slot;
			}
		}
		for (let i = this.#lazyBinders.length - 1; i >= 0; i--) {
			const b = this.#lazyBinders[i]!;
			const sym = this.#symbols.get(b.name);
			if (sym && sym.kind === "func" && sym.fn) {
				b.set(sym.fn);
				this.#lazyBinders.splice(i, 1);
			}
		}
	}

	#allocateAndInstantiateGroup(group: LoadedDso[], makeBaseImports: BaseImportsFactory, deferCtorsIfMusl = false): void {
		// Detect max fpcastParams across all modules before filling any GOT.func table slots.
		for (const dso of group) {
			if (dso.meta.fpcastParams > this.#fpcastParams) {
				this.#fpcastParams = dso.meta.fpcastParams;
			}
		}

		// Allocate linear memory (.data/.bss) and table slots for every new DSO.
		for (const dso of group) {
			const align = 1 << Math.max(4, dso.meta.memoryAlign);
			dso.memoryBase = dso.meta.memorySize > 0 ? this.#allocData(dso.meta.memorySize, align) : 0n;
			dso.tableBase = dso.meta.tableSize > 0 ? growTable64(this.table, BigInt(dso.meta.tableSize)) : tableLen64(this.table);
		}

		// Instantiate in dependency order (leaves first, main/root last).
		for (const dso of group) {
			const baseImports = makeBaseImports(dso.module);
			const imports = this.#buildImportsFor(dso, baseImports);
			dso.instance = new WebAssembly.Instance(dso.module, imports);
			this.#registerExports(dso);
		}

		// Populate all GOT.mem / GOT.func globals and lazy circular binders.
		this.#resolveAllGots();

		// Apply data relocations (patches pointers inside .data using GOT globals).
		for (const dso of group) {
			const reloc = dso.instance!.exports.__wasm_apply_data_relocs;
			if (typeof reloc === "function") (reloc as () => void)();
			this.#ctorOrder.push(dso);
		}

		// When a real musl libc (__wali_startup) is linked, defer __wasm_call_ctors
		// until __wali_startup finishes initializing environ/libc/pthread_self and calls
		// wali.__wali_run_ctors(). For -nostdlib binaries and runtime dlopen, run now.
		const hasWaliStartup = deferCtorsIfMusl && group.some(
			(d) => typeof d.instance!.exports.__wali_startup === "function",
		);
		if (!hasWaliStartup) {
			this.runPendingCtors();
		}
	}

	/** Run __wasm_call_ctors for any loaded DSOs whose constructors have not yet run (leaves first, main last). */
	runPendingCtors(): void {
		for (const dso of this.#ctorOrder) {
			if (!dso.ctorsCalled) {
				dso.ctorsCalled = true;
				const ctors = dso.instance?.exports.__wasm_call_ctors;
				if (typeof ctors === "function") (ctors as () => void)();
			}
		}
	}

	#visitDeps(
		dso: LoadedDso,
		loadDso: LoadDsoFn,
		ordered: LoadedDso[],
		visiting: Set<string>,
	): Maybe<void> {
		const dirs = this.#searchDirs(dirName(dso.path));
		const needed = dso.meta.needed;
		const step = (i: number): Maybe<void> => {
			if (i >= needed.length) return undefined;
			const need = needed[i]!;
			const key = baseName(need);
			if (this.#byName.has(key) || visiting.has(key)) return step(i + 1);
			visiting.add(key);
			return then(loadDso(need, dirs), (found) => {
				if (!found) {
					throw new Error(`dylink: cannot open shared object "${need}" (needed by ${dso.name})`);
				}
				const child: LoadedDso = {
					name: key,
					path: found.path,
					handle: this.#nextHandle++,
					module: found.module,
					meta: found.meta,
					memoryBase: 0n,
					tableBase: 0n,
					tlsSize: 0,
					tlsAlign: 16,
					ctorsCalled: false,
				};
				this.#loaded.push(child);
				this.#byName.set(key, child);
				this.#byHandle.set(child.handle, child);
				return then(this.#visitDeps(child, loadDso, ordered, visiting), () => {
					ordered.push(child);
					return step(i + 1);
				});
			});
		};
		return step(0);
	}

	/**
	 * Load the main `--pie` executable and all transitive `dylink.0` `needed` DSOs.
	 */
	loadExecutable(
		mainMod: WebAssembly.Module,
		mainMeta: DylinkMeta,
		mainPath: string,
		loadDso: LoadDsoFn,
		makeBaseImports: BaseImportsFactory,
	): Maybe<WebAssembly.Instance> {
		const mainDso: LoadedDso = {
			name: baseName(mainPath),
			path: mainPath,
			handle: 1n,
			module: mainMod,
			meta: mainMeta,
			memoryBase: 0n,
			tableBase: 0n,
			tlsSize: 0,
			tlsAlign: 16,
			ctorsCalled: false,
		};
		this.#loaded.push(mainDso);
		this.#byName.set(mainDso.name, mainDso);
		this.#byHandle.set(mainDso.handle, mainDso);

		// Post-order DFS so leaves are instantiated before dependents, main last.
		const ordered: LoadedDso[] = [];
		const visiting = new Set<string>([mainDso.name]);
		return then(this.#visitDeps(mainDso, loadDso, ordered, visiting), () => {
			ordered.push(mainDso);
			this.#allocateAndInstantiateGroup(ordered, makeBaseImports, true);
			return mainDso.instance!;
		});
	}

	/** Runtime dlopen(path, flags). Returns handle (> 0n) or 0n on failure. */
	dlopen(
		spec: string | null,
		_flags: number,
		loadDso: LoadDsoFn,
		makeBaseImports: BaseImportsFactory,
	): Maybe<bigint> {
		this.#lastError = "";
		if (!spec) return 1n; // dlopen(NULL) -> global symbol namespace
		const key = baseName(spec);
		const already = this.#byName.get(key);
		if (already) return already.handle;

		const dirs = this.#searchDirs(this.#loaded[0] ? dirName(this.#loaded[0].path) : ".");
		const onErr = (e: unknown): bigint => {
			this.#lastError = `dlopen: ${(e as Error)?.message ?? e}`;
			return 0n;
		};
		const finish = (found: CompiledDso | null): Maybe<bigint> => {
			if (!found) {
				this.#lastError = `dlopen: cannot open "${spec}": No such file or directory`;
				return 0n;
			}
			const rootDso: LoadedDso = {
				name: key,
				path: found.path,
				handle: this.#nextHandle++,
				module: found.module,
				meta: found.meta,
				memoryBase: 0n,
				tableBase: 0n,
				tlsSize: 0,
				tlsAlign: 16,
				ctorsCalled: false,
			};
			this.#loaded.push(rootDso);
			this.#byName.set(key, rootDso);
			this.#byHandle.set(rootDso.handle, rootDso);

			const ordered: LoadedDso[] = [];
			const visiting = new Set<string>([key]);
			try {
				const res = then(this.#visitDeps(rootDso, loadDso, ordered, visiting), () => {
					ordered.push(rootDso);
					this.#allocateAndInstantiateGroup(ordered, makeBaseImports);
					return rootDso.handle;
				});
				return res instanceof Promise ? res.catch(onErr) : res;
			} catch (e) {
				return onErr(e);
			}
		};
		try {
			const res = then(loadDso(spec, dirs), finish);
			return res instanceof Promise ? res.catch(onErr) : res;
		} catch (e) {
			return onErr(e);
		}
	}

	/** Runtime dlsym(handle, name). Returns data address or table slot index, or 0n if not found. */
	dlsym(handle: bigint, name: string): bigint {
		this.#lastError = "";
		if (handle === 0n || handle === 1n || handle === -1n || handle === 0xffffffffffffffffn) {
			const sym = this.#symbols.get(name);
			if (!sym) {
				this.#lastError = `dlsym: undefined symbol "${name}"`;
				return 0n;
			}
			if (sym.kind === "func") return this.#ensureFuncTableSlot(sym, name);
			return sym.addr ?? 0n;
		}
		const dso = this.#byHandle.get(handle);
		if (!dso || !dso.instance) {
			this.#lastError = `dlsym: invalid handle ${handle}`;
			return 0n;
		}
		const val = dso.instance.exports[name];
		if (typeof val === "function") {
			const sym: SymEntry = {
				kind: "func",
				dso,
				fn: val,
				sig: dso.meta.exportSigs[name],
				weak: false,
			};
			return this.#ensureFuncTableSlot(sym, name);
		}
		if (val instanceof WebAssembly.Global) {
			const raw = typeof val.value === "bigint" ? val.value : BigInt(val.value as number);
			const flags = dso.meta.exportFlags[name] ?? 0;
			return (flags & WASM_SYM_TLS) ? raw : dso.memoryBase + raw;
		}
		// Fallback to transitive dependency symbol in global namespace
		const fallback = this.#symbols.get(name);
		if (fallback) {
			if (fallback.kind === "func") return this.#ensureFuncTableSlot(fallback, name);
			return fallback.addr ?? 0n;
		}
		this.#lastError = `dlsym: symbol "${name}" not found in ${dso.name}`;
		return 0n;
	}

	dlclose(_handle: bigint): number {
		// Modules remain resident in the shared Wasm table (standard safe behavior for Wasm DSOs).
		return 0;
	}

	dlerror(): string {
		const msg = this.#lastError;
		this.#lastError = "";
		return msg;
	}

	/** Snapshot loaded DSO layout for spawning a worker thread on the same shared memory. */
	exportThreadState(): ThreadDylinkState {
		const tableEntries: ThreadDylinkState["tableEntries"] = [];
		for (const info of this.#funcTableSlots.values()) {
			tableEntries.push({ ...info });
		}
		return {
			modules: this.#loaded.map((d) => ({
				name: d.name,
				module: d.module,
				meta: d.meta,
				memoryBase: d.memoryBase,
				tableBase: d.tableBase,
				tlsSize: d.tlsSize,
				tlsAlign: d.tlsAlign,
			})),
			instOrder: this.#ctorOrder.map((d) => this.#loaded.indexOf(d)).filter((i) => i >= 0),
			tableLength: tableLen64(this.table),
			fpcastParams: this.#fpcastParams,
			gotMem: Array.from(this.#gotMem, ([k, g]) => [k, g.value as bigint]),
			gotFunc: Array.from(this.#gotFunc, ([k, g]) => [k, g.value as bigint]),
			tableEntries,
		};
	}

	/**
	 * Recreate all DSO instances on a worker thread sharing `memory`, with
	 * identical table slots, GOT values, and freshly initialized per-thread TLS.
	 */
	static instantiateForThread(
		state: ThreadDylinkState,
		memory: WebAssembly.Memory,
		stackPtr: bigint,
		makeBaseImports: BaseImportsFactory,
		allocTls: AllocDataFn,
	): {
		mainInstance: WebAssembly.Instance;
		table: WebAssembly.Table;
		stackPointer: WebAssembly.Global;
		threadStart?: (tid: number, arg: number | bigint) => void;
		isLibcThreadStart: boolean;
	} {
		const table = makeTable64(state.tableLength);
		const stackPointer = new WebAssembly.Global({ value: "i64", mutable: true }, stackPtr);
		const gotMemMap = new Map<string, WebAssembly.Global>(
			state.gotMem.map(([k, v]) => [k, new WebAssembly.Global({ value: "i64", mutable: true }, v)]),
		);
		const gotFuncMap = new Map<string, WebAssembly.Global>(
			state.gotFunc.map(([k, v]) => [k, new WebAssembly.Global({ value: "i64", mutable: true }, v)]),
		);
		const instances: Array<WebAssembly.Instance | undefined> = new Array(state.modules.length);
		const funcExports = new Map<string, { fn: Function; weak: boolean }>();
		const lazyBinders: Array<{ name: string; set: (fn: Function) => void }> = [];

		const instOrder = state.instOrder.length === state.modules.length
			? state.instOrder
			: Array.from({ length: state.modules.length }, (_, k) => state.modules.length - 1 - k);

		for (const idx of instOrder) {
			const m = state.modules[idx]!;
			const baseImports = makeBaseImports(m.module);
			const env: Record<string, WebAssembly.ImportValue> = {
				...(baseImports.env ?? {}),
				memory,
				__indirect_function_table: table,
				__stack_pointer: stackPointer,
				__memory_base: new WebAssembly.Global({ value: "i64", mutable: false }, m.memoryBase),
				__table_base: new WebAssembly.Global({ value: "i64", mutable: false }, m.tableBase),
			};
			const gotMem: Record<string, WebAssembly.ImportValue> = {};
			const gotFunc: Record<string, WebAssembly.ImportValue> = {};
			for (const imp of WebAssembly.Module.imports(m.module)) {
				if (imp.module === "GOT.mem") {
					let g = gotMemMap.get(imp.name);
					if (!g) { g = new WebAssembly.Global({ value: "i64", mutable: true }, 0n); gotMemMap.set(imp.name, g); }
					gotMem[imp.name] = g;
				} else if (imp.module === "GOT.func") {
					let g = gotFuncMap.get(imp.name);
					if (!g) { g = new WebAssembly.Global({ value: "i64", mutable: true }, 0n); gotFuncMap.set(imp.name, g); }
					gotFunc[imp.name] = g;
				} else if (imp.module === "env" && !(imp.name in env)) {
					if (imp.kind === "function") {
						const entry = funcExports.get(imp.name);
						if (entry) {
							env[imp.name] = entry.fn;
						} else {
							let target: Function | undefined;
							const symName = imp.name;
							lazyBinders.push({ name: symName, set: (f: Function) => { target = f; } });
							env[symName] = (...args: unknown[]) => {
								if (!target) target = funcExports.get(symName)?.fn;
								if (!target) throw new Error(`dylink(thread): unresolved symbol "${symName}"`);
								return target(...args);
							};
						}
					} else if (imp.kind === "global") {
						env[imp.name] = new WebAssembly.Global({ value: "i64", mutable: false }, 0n);
					}
				}
			}
			const inst = new WebAssembly.Instance(m.module, { ...baseImports, env, "GOT.mem": gotMem, "GOT.func": gotFunc });
			instances[idx] = inst;
			for (const [k, v] of Object.entries(inst.exports)) {
				if (typeof v !== "function") continue;
				const weak = ((m.meta.exportFlags[k] ?? 0) & WASM_SYM_BINDING_WEAK) !== 0;
				const prev = funcExports.get(k);
				if (!prev || (prev.weak && !weak)) funcExports.set(k, { fn: v, weak });
			}
		}

		for (const b of lazyBinders) {
			const entry = funcExports.get(b.name);
			if (entry) b.set(entry.fn);
		}

		// Populate the exact same GOT.func / dlsym table slots on this thread's table.
		for (const te of state.tableEntries) {
			const inst = instances[te.dsoIndex];
			const m = state.modules[te.dsoIndex];
			if (!inst || !m) continue;
			const fn = inst.exports[te.exportName];
			if (typeof fn !== "function") continue;
			const sig = m.meta.exportSigs[te.exportName];
			const callable = state.fpcastParams > 0 && sig ? makeFpcastThunk(fn, sig, state.fpcastParams) : fn;
			setTable64(table, te.slot, callable);
		}

		// Locate thread entry across all loaded DSOs (__wasm_thread_start_libc may live in libc.so or main).
		let libcThreadIdx = -1;
		let threadStart: ((tid: number, arg: number | bigint) => void) | undefined;
		for (let i = 0; i < instances.length; i++) {
			const fn = instances[i]?.exports.__wasm_thread_start_libc;
			if (typeof fn === "function") {
				libcThreadIdx = i;
				threadStart = fn as (tid: number, arg: number | bigint) => void;
				break;
			}
		}
		if (!threadStart) {
			for (let i = 0; i < instances.length; i++) {
				const fn = instances[i]?.exports.wasi_thread_start;
				if (typeof fn === "function") {
					threadStart = fn as (tid: number, arg: number | bigint) => void;
					break;
				}
			}
		}

		// Initialize per-thread TLS for every DSO except the one owning __wasm_thread_start_libc
		// (musl's thread entry sets that module's __tls_base from start_arg->tls_base).
		for (let i = 0; i < state.modules.length; i++) {
			if (i === libcThreadIdx) continue;
			const m = state.modules[i]!;
			const inst = instances[i]!;
			const initTls = inst.exports.__wasm_init_tls;
			if (typeof initTls === "function" && m.tlsSize > 0) {
				const tlsPtr = allocTls(m.tlsSize, Math.max(16, m.tlsAlign));
				(initTls as (p: bigint) => void)(tlsPtr);
			}
		}

		return {
			mainInstance: instances[0]!,
			table,
			stackPointer,
			threadStart,
			isLibcThreadStart: libcThreadIdx >= 0,
		};
	}
}
