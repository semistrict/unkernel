// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
//
// Load-time SFI verifier for untrusted software-MMU Wasm64 guest binaries
// (`rekernel.mmu` ABI v2, emitted by `rekernel/src/wasm_mmu.zig`).
//
// Enforces before `WebAssembly.compile()` that NO execution path can:
//   1. Read or write linear memory 0 outside a valid translated 4 KiB page
//      from `env.pt` (memory 1) with matching read/write permissions and
//      single-page bounds (no cross-page OOB, no >= 4 GiB, no 64-bit wrap,
//      no CoW write-to-RO bypass, no stale cached PB across kernel/fault/call).
//   2. Tamper with `env.pt` (memory 1), `env.kw_uk_tls`, or `$g_mmu_epoch`, or
//      grow linear memory / define extra memories / run active data or `start`.
//   3. Escape indirect call isolation (`call_indirect`): table 0 is private,
//      bounded, never imported/exported, and can ONLY ever hold defined
//      (verified) module functions — never imported kernel/host functions.
//   4. Import unauthorized kernel/host functions, tables, globals, or memories.
//
// Universal: no node: imports, no DOM.

import { parseDylink, type DylinkInfo } from "./programs.ts";

export const MMU_VERIFY_ABI_VERSION = 2;
const MMU_SECTION_NAME = "rekernel.mmu";
const PT_MEM_PAGES = 128; // 8 MiB: 4 MiB pt_read + 4 MiB pt_write
const PT_WRITE_OFFSET = 4 * 1024 * 1024;
const PAGE_SIZE = 4096;
const PAGE_MASK = 0xfff;
const MAX_STATIC_FAST_OFFSET = 0xe000_0000n; // 3.5 GiB (leaves 512 MiB headroom for __memory_base <= 256 MiB)
const MAX_TABLE_SIZE = 1 << 20; // 1M slots max

const VAL_I32 = 0x7f;
const VAL_I64 = 0x7e;
const VAL_F32 = 0x7d;
const VAL_F64 = 0x7c;
const VAL_V128 = 0x7b;
const VAL_FUNCREF = 0x70;
const VAL_EXTERNREF = 0x6f;
const VAL_EXNREF = 0x69;

/** Exact allowlist of non-syscall runtime functions an MMU guest may import from `env`. */
export const MMU_ALLOWED_ENV_FUNCS = new Set<string>([
	"kw_uk_mmu_fault",
	"kw_uk_preempt",
	"kw_uk_syscall",
	"kw_uk_clone",
	"kw_uk_fork_stack",
	"kw_uk_poll",
	"kw_uk_tls_set",
	"kw_uk_tls_get",
	"kw_uk_unmap_exit",
	"kw_uk_sigreturn",
]);

/** Exact allowlist of globals an MMU guest may import from `env`. */
export const MMU_ALLOWED_ENV_GLOBALS = new Set<string>([
	"__memory_base",
	"__table_base",
	"__stack_pointer",
	"kw_uk_tls",
]);

export function isAllowedMmuEnvFunc(name: string): boolean {
	return name.startsWith("kw_sys_") || MMU_ALLOWED_ENV_FUNCS.has(name);
}

/** Fast O(sections) scan for the `"rekernel.mmu"` custom section before `WebAssembly.compile()`. */
export function hasMmuSection(bytes: Uint8Array): boolean {
	if (bytes.length < 8 ||
		bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d ||
		bytes[4] !== 0x01 || bytes[5] !== 0x00 || bytes[6] !== 0x00 || bytes[7] !== 0x00) {
		return false;
	}
	try {
		const r = new Reader(bytes, 8, bytes.length);
		while (!r.atEnd()) {
			const id = r.byte();
			const len = r.uleb32();
			const end = r.pos + len;
			if (end > r.end) return false;
			if (id === 0) {
				const nlen = r.uleb32();
				if (nlen === MMU_SECTION_NAME.length && r.pos + nlen <= end) {
					let match = true;
					for (let i = 0; i < nlen; i++) {
						if (bytes[r.pos + i] !== MMU_SECTION_NAME.charCodeAt(i)) { match = false; break; }
					}
					if (match) return true;
				}
			}
			r.pos = end;
		}
	} catch {
		return false;
	}
	return false;
}

export class MmuVerifyError extends Error {
	constructor(message: string) {
		super(`MMU verify failed: ${message}`);
		this.name = "MmuVerifyError";
	}
}

export interface MmuVerifyResult {
	dylink: DylinkInfo;
	mmuVersion: number;
	functionCount: number;
	/** Of its private table; 0 without one. */
	tableSize: number;
}

interface FuncType {
	params: Uint8Array;
	results: Uint8Array;
}

class Reader {
	readonly buf: Uint8Array;
	pos: number;
	readonly end: number;

	constructor(buf: Uint8Array, pos = 0, end = buf.length) {
		this.buf = buf;
		this.pos = pos;
		this.end = end;
	}

	atEnd(): boolean {
		return this.pos >= this.end;
	}

	byte(): number {
		if (this.pos >= this.end) throw new MmuVerifyError("unexpected EOF");
		return this.buf[this.pos++]!;
	}

	take(n: number): Uint8Array {
		if (n < 0 || this.pos + n > this.end) throw new MmuVerifyError("truncated section/payload");
		const out = this.buf.subarray(this.pos, this.pos + n);
		this.pos += n;
		return out;
	}

	uleb32(): number {
		let v = 0;
		let shift = 0;
		for (;;) {
			const b = this.byte();
			if (shift >= 35) throw new MmuVerifyError("uleb32 overflow");
			if (shift === 28 && (b & 0xf0) !== 0) throw new MmuVerifyError("uleb32 overflow");
			v |= (b & 0x7f) << shift;
			if ((b & 0x80) === 0) return v >>> 0;
			shift += 7;
		}
	}

	uleb64(): bigint {
		let v = 0n;
		let shift = 0n;
		for (;;) {
			const b = this.byte();
			if (shift >= 70n) throw new MmuVerifyError("uleb64 overflow");
			if (shift === 63n && (b & 0xfe) !== 0) throw new MmuVerifyError("uleb64 overflow");
			v |= BigInt(b & 0x7f) << shift;
			if ((b & 0x80) === 0) return v;
			shift += 7n;
		}
	}

	sleb32(): number {
		let v = 0;
		let shift = 0;
		for (;;) {
			const b = this.byte();
			if (shift >= 35) throw new MmuVerifyError("sleb32 overflow");
			v |= (b & 0x7f) << shift;
			shift += 7;
			if ((b & 0x80) === 0) {
				if (shift < 32 && (b & 0x40) !== 0) v |= (~0) << shift;
				return v | 0;
			}
		}
	}

	sleb64(): bigint {
		let v = 0n;
		let shift = 0n;
		for (;;) {
			const b = this.byte();
			if (shift >= 70n) throw new MmuVerifyError("sleb64 overflow");
			v |= BigInt(b & 0x7f) << shift;
			shift += 7n;
			if ((b & 0x80) === 0) {
				if (shift < 64n && (b & 0x40) !== 0) v |= (~0n) << shift;
				return v;
			}
		}
	}

	name(): string {
		const len = this.uleb32();
		const bytes = this.take(len);
		return TEXT_DECODER.decode(bytes);
	}
}

const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

function isNumericValType(t: number): boolean {
	return t === VAL_I32 || t === VAL_I64 || t === VAL_F32 || t === VAL_F64 || t === VAL_V128;
}

function isValidValType(t: number): boolean {
	return isNumericValType(t) || t === VAL_FUNCREF || t === VAL_EXTERNREF || t === VAL_EXNREF;
}

function sigMatches(ft: FuncType, params: readonly number[], results: readonly number[]): boolean {
	if (ft.params.length !== params.length || ft.results.length !== results.length) return false;
	for (let i = 0; i < params.length; i++) if (ft.params[i] !== params[i]) return false;
	for (let i = 0; i < results.length; i++) if (ft.results[i] !== results[i]) return false;
	return true;
}

function scalarMemInfo(op: number): { isWrite: boolean; size: number; valType: number } | undefined {
	switch (op) {
		case 0x28: return { isWrite: false, size: 4, valType: VAL_I32 }; // i32.load
		case 0x29: return { isWrite: false, size: 8, valType: VAL_I64 }; // i64.load
		case 0x2a: return { isWrite: false, size: 4, valType: VAL_F32 }; // f32.load
		case 0x2b: return { isWrite: false, size: 8, valType: VAL_F64 }; // f64.load
		case 0x2c: case 0x2d: return { isWrite: false, size: 1, valType: VAL_I32 }; // i32.load8_s/u
		case 0x2e: case 0x2f: return { isWrite: false, size: 2, valType: VAL_I32 }; // i32.load16_s/u
		case 0x30: case 0x31: return { isWrite: false, size: 1, valType: VAL_I64 }; // i64.load8_s/u
		case 0x32: case 0x33: return { isWrite: false, size: 2, valType: VAL_I64 }; // i64.load16_s/u
		case 0x34: case 0x35: return { isWrite: false, size: 4, valType: VAL_I64 }; // i64.load32_s/u
		case 0x36: return { isWrite: true, size: 4, valType: VAL_I32 }; // i32.store
		case 0x37: return { isWrite: true, size: 8, valType: VAL_I64 }; // i64.store
		case 0x38: return { isWrite: true, size: 4, valType: VAL_F32 }; // f32.store
		case 0x39: return { isWrite: true, size: 8, valType: VAL_F64 }; // f64.store
		case 0x3a: return { isWrite: true, size: 1, valType: VAL_I32 }; // i32.store8
		case 0x3b: return { isWrite: true, size: 2, valType: VAL_I32 }; // i32.store16
		case 0x3c: return { isWrite: true, size: 1, valType: VAL_I64 }; // i64.store8
		case 0x3d: return { isWrite: true, size: 2, valType: VAL_I64 }; // i64.store16
		case 0x3e: return { isWrite: true, size: 4, valType: VAL_I64 }; // i64.store32
		default: return undefined;
	}
}

function simdMemInfo(sub: number): { isWrite: boolean; size: number; isLane: boolean } | undefined {
	if (sub === 0) return { isWrite: false, size: 16, isLane: false };
	if (sub >= 1 && sub <= 6) return { isWrite: false, size: 8, isLane: false };
	if (sub === 7) return { isWrite: false, size: 1, isLane: false };
	if (sub === 8) return { isWrite: false, size: 2, isLane: false };
	if (sub === 9) return { isWrite: false, size: 4, isLane: false };
	if (sub === 10) return { isWrite: false, size: 8, isLane: false };
	if (sub === 11) return { isWrite: true, size: 16, isLane: false };
	if (sub === 84) return { isWrite: false, size: 1, isLane: true };
	if (sub === 85) return { isWrite: false, size: 2, isLane: true };
	if (sub === 86) return { isWrite: false, size: 4, isLane: true };
	if (sub === 87) return { isWrite: false, size: 8, isLane: true };
	if (sub === 88) return { isWrite: true, size: 1, isLane: true };
	if (sub === 89) return { isWrite: true, size: 2, isLane: true };
	if (sub === 90) return { isWrite: true, size: 4, isLane: true };
	if (sub === 91) return { isWrite: true, size: 8, isLane: true };
	if (sub === 92) return { isWrite: false, size: 4, isLane: false };
	if (sub === 93) return { isWrite: false, size: 8, isLane: false };
	return undefined;
}

function atomicOpInfo(sub: number): { isWrite: boolean; pops: number; pushes: number } | undefined {
	if (sub === 0x00) return { isWrite: false, pops: 2, pushes: 1 }; // notify
	if (sub === 0x01 || sub === 0x02) return { isWrite: false, pops: 3, pushes: 1 }; // wait32/64
	if (sub === 0x03) return { isWrite: false, pops: 0, pushes: 0 }; // fence
	if (sub >= 0x10 && sub <= 0x16) return { isWrite: false, pops: 1, pushes: 1 }; // loads
	if (sub >= 0x17 && sub <= 0x1d) return { isWrite: true, pops: 2, pushes: 0 }; // stores
	if (sub >= 0x1e && sub <= 0x47) return { isWrite: true, pops: 2, pushes: 1 }; // rmw
	if (sub >= 0x48 && sub <= 0x4e) return { isWrite: true, pops: 3, pushes: 1 }; // cmpxchg
	return undefined;
}

// ---------------------------------------------------------------------------
// Symbolic abstract domain for MMU safety verification
// ---------------------------------------------------------------------------

/** Symbolic value on the operand stack or in a local variable. */
type SymVal =
	| { k: "unk" }
	| { k: "const"; v: bigint; vaId?: number }
	| { k: "mem_base_plus"; off: bigint; vaId?: number }
	| { k: "va_sum"; vaId: number; baseId: number }
	| { k: "va_or_base"; vaId: number; baseId: number }
	| { k: "va32"; vaId: number }
	| { k: "va_off"; vaId: number }
	| { k: "va_hi"; vaId: number }
	| { k: "va_hi_sum"; vaId: number; baseId: number }
	| { k: "vpn_shift"; vaId: number }
	| { k: "vpn_off"; vaId: number }
	| { k: "pt_pfn"; vaId: number; write: boolean; nonZero: boolean; faultEpoch: number }
	| { k: "pfn_shl"; vaId: number; write: boolean; nonZero: boolean; faultEpoch: number }
	| { k: "pa"; vaId: number; write: boolean; nonZero: boolean; faultEpoch: number }
	| { k: "pa_const_off"; vaId: number; write: boolean; nonZero: boolean; off: number; faultEpoch: number }
	| { k: "off_plus"; vaId: number; addend: number } // (off + (size - 1))
	| { k: "va_minus1"; vaId: number }
	| { k: "va_minus1_off"; vaId: number }
	| { k: "chunk_bound"; vaIds: number[]; backVaIds: number[] }
	| { k: "pb"; write: boolean; span: number; srcLoc: number; srcVer: number; state: "valid" | "epoch_pending"; savedEpochLoc: number; pbEpochTag: number }
	| { k: "epoch" }
	| { k: "epoch_plus1" }
	| { k: "saved_epoch"; loc: number; locVer: number; tag: number }
	| { k: "cond"; factsOnZero: Fact[]; factsOnNonZero: Fact[] };

type Fact =
	| { f: "pfn_nz"; vaId: number; write: boolean }
	| { f: "va_lt4g"; vaId: number }
	| { f: "max_size"; vaId: number; maxSize: number }
	| { f: "pb_nz"; loc: number; ver: number }
	| { f: "pb_zero"; loc: number; ver: number }
	| { f: "epoch_eq"; savedLoc: number; savedVer: number; savedTag: number }
	| { f: "chunk_min"; lhsLoc: number; lhsVer: number; rhsLoc: number; rhsVer: number };

const UNK: SymVal = { k: "unk" };
const CONST_SMALL: SymVal[] = Array.from({ length: 65 }, (_, i) => ({ k: "const", v: BigInt(i) }));
const CONST_PAGE_SIZE: SymVal = { k: "const", v: BigInt(PAGE_SIZE) };
const CONST_PAGE_MASK: SymVal = { k: "const", v: BigInt(PAGE_MASK) };

function makeConst(v: number): SymVal {
	if (v >= 0 && v <= 64) return CONST_SMALL[v]!;
	if (v === PAGE_SIZE) return CONST_PAGE_SIZE;
	if (v === PAGE_MASK) return CONST_PAGE_MASK;
	return { k: "const", v: BigInt(v) };
}

function makeConst64(v: bigint): SymVal {
	if (v >= 0n && v <= 64n) return CONST_SMALL[Number(v)]!;
	if (v === BigInt(PAGE_SIZE)) return CONST_PAGE_SIZE;
	if (v === BigInt(PAGE_MASK)) return CONST_PAGE_MASK;
	return { k: "const", v };
}

/** Tracked per-local state in a basic block / control-flow frame. */
interface LocalSlot {
	val: SymVal;
	vaId: number; // identity id assigned when local was last written (for linking va -> va32 -> pfn -> off)
	ver: number;
}

interface ProvenState {
	pfnNzR: number[];
	pfnNzW: number[];
	vaLt4G: number[];
	maxSizeK: number[];
	maxSizeV: number[];
	staticOffK: number[];
	staticOffV: number[];
	pbNz: number[];
}

function addUniq(arr: number[], v: number): void {
	for (let i = 0; i < arr.length; i++) if (arr[i] === v) return;
	arr.push(v);
}

function hasArr(arr: number[], v: number): boolean {
	for (let i = 0; i < arr.length; i++) if (arr[i] === v) return true;
	return false;
}

function delArr(arr: number[], v: number): void {
	for (let i = 0; i < arr.length; i++) {
		if (arr[i] === v) {
			arr[i] = arr[arr.length - 1]!;
			arr.pop();
			return;
		}
	}
}

function getMap(keys: number[], vals: number[], k: number): number | undefined {
	for (let i = 0; i < keys.length; i++) if (keys[i] === k) return vals[i];
	return undefined;
}

function setMap(keys: number[], vals: number[], k: number, v: number): void {
	for (let i = 0; i < keys.length; i++) {
		if (keys[i] === k) { vals[i] = v; return; }
	}
	keys.push(k);
	vals.push(v);
}

function cloneProven(p: ProvenState): ProvenState {
	return {
		pfnNzR: p.pfnNzR.length ? p.pfnNzR.slice() : [],
		pfnNzW: p.pfnNzW.length ? p.pfnNzW.slice() : [],
		vaLt4G: p.vaLt4G.length ? p.vaLt4G.slice() : [],
		maxSizeK: p.maxSizeK.length ? p.maxSizeK.slice() : [],
		maxSizeV: p.maxSizeV.length ? p.maxSizeV.slice() : [],
		staticOffK: p.staticOffK.length ? p.staticOffK.slice() : [],
		staticOffV: p.staticOffV.length ? p.staticOffV.slice() : [],
		pbNz: p.pbNz.length ? p.pbNz.slice() : [],
	};
}

function emptyProven(): ProvenState {
	return {
		pfnNzR: [],
		pfnNzW: [],
		vaLt4G: [],
		maxSizeK: [],
		maxSizeV: [],
		staticOffK: [],
		staticOffV: [],
		pbNz: [],
	};
}

function applyFact(p: ProvenState, fact: Fact, locals: LocalSlot[]): void {
	switch (fact.f) {
		case "pfn_nz":
			if (fact.write) addUniq(p.pfnNzW, fact.vaId);
			addUniq(p.pfnNzR, fact.vaId);
			break;
		case "va_lt4g":
			addUniq(p.vaLt4G, fact.vaId);
			break;
		case "max_size": {
			const prev = getMap(p.maxSizeK, p.maxSizeV, fact.vaId) ?? 1;
			if (fact.maxSize > prev) setMap(p.maxSizeK, p.maxSizeV, fact.vaId, fact.maxSize);
			break;
		}
		case "pb_nz": {
			const ls = locals[fact.loc];
			if (ls && ls.ver === fact.ver && ls.val.k === "pb") addUniq(p.pbNz, fact.loc);
			break;
		}
		case "pb_zero": {
			const ls = locals[fact.loc];
			if (ls && ls.ver === fact.ver) {
				delArr(p.pbNz, fact.loc);
				locals[fact.loc] = { val: { k: "const", v: 0n, vaId: ls.vaId }, vaId: ls.vaId, ver: ls.ver + 1 };
			}
			break;
		}
		case "epoch_eq": {
			const sl = locals[fact.savedLoc];
			if (sl && sl.ver === fact.savedVer && sl.val.k === "saved_epoch" && sl.val.tag === fact.savedTag) {
				for (let i = 0; i < locals.length; i++) {
					const ls = locals[i]!;
					if (ls.val.k === "pb" && ls.val.state === "epoch_pending" && ls.val.savedEpochLoc === fact.savedLoc && sl.val.tag <= ls.val.pbEpochTag) {
						locals[i] = {
							...ls,
							val: { ...ls.val, state: "valid" },
						};
					}
				}
			}
			break;
		}
		case "chunk_min":
			break;
	}
}

function cloneLocals(locals: LocalSlot[]): LocalSlot[] {
	return locals.slice();
}

function mergeLocalVal(a: SymVal, b: SymVal, aVaId: number, bVaId: number): SymVal {
	if (a === b) return a;
	// PB + const 0 => PB (0 is always guarded by if (PB == 0) before dereference!)
	if (a.k === "pb" && b.k === "const" && b.v === 0n) return a;
	if (b.k === "pb" && a.k === "const" && a.v === 0n) return b;
	if (a.k === "pb" && b.k === "pb" && a.srcLoc === b.srcLoc && a.write === b.write && a.span === b.span) {
		if (a.state === "valid" && b.state === "valid") {
			const sameSe = a.savedEpochLoc >= 0 && a.savedEpochLoc === b.savedEpochLoc;
			return {
				...a,
				savedEpochLoc: sameSe ? a.savedEpochLoc : -1,
				pbEpochTag: sameSe ? Math.max(a.pbEpochTag, b.pbEpochTag) : 0,
			};
		}
		if (a.savedEpochLoc >= 0 && a.savedEpochLoc === b.savedEpochLoc) {
			return {
				...a,
				state: "epoch_pending",
				pbEpochTag: Math.min(a.pbEpochTag, b.pbEpochTag),
			};
		}
		return UNK;
	}
	// chunk_bound merge: keep intersection of proven vaIds/backVaIds (e.g. after `if (len < chunk) chunk = len`!)
	if (a.k === "chunk_bound" && b.k === "chunk_bound") {
		const vaIds = a.vaIds.filter((x) => b.vaIds.includes(x));
		const backVaIds = a.backVaIds.filter((x) => b.backVaIds.includes(x));
		if (vaIds.length || backVaIds.length) return { k: "chunk_bound", vaIds, backVaIds };
	}
	// saved_epoch merge: conservatively take the LATEST (max) save tag so a re-save after a call
	// on one branch can never revalidate an older pending PB via `S.tag <= P.pbEpochTag`!
	if (a.k === "saved_epoch" && b.k === "saved_epoch" && a.loc === b.loc) {
		return { k: "saved_epoch", loc: a.loc, locVer: -1, tag: Math.max(a.tag, b.tag) };
	}
	// pt_pfn merge (e.g. after `if (p == 0 || va >= 4G) { p = f_fault_wrap(va, w) }`!)
	if (a.k === "pt_pfn" && b.k === "pt_pfn" && a.vaId === b.vaId && a.write === b.write) {
		return {
			k: "pt_pfn",
			vaId: a.vaId,
			write: a.write,
			nonZero: a.nonZero && b.nonZero,
			faultEpoch: Math.min(a.faultEpoch, b.faultEpoch),
		};
	}
	// Same vaId preserved if both sides identical const
	if (a.k === "const" && b.k === "const" && a.v === b.v) return a;
	if (a.k === "mem_base_plus" && b.k === "mem_base_plus" && a.off === b.off) return a;
	void aVaId;
	void bVaId;
	return UNK;
}

function mergeProven(a: ProvenState, b: ProvenState): ProvenState {
	const out = emptyProven();
	if (a.pfnNzR.length && b.pfnNzR.length) {
		for (let i = 0; i < a.pfnNzR.length; i++) if (hasArr(b.pfnNzR, a.pfnNzR[i]!)) out.pfnNzR.push(a.pfnNzR[i]!);
	}
	if (a.pfnNzW.length && b.pfnNzW.length) {
		for (let i = 0; i < a.pfnNzW.length; i++) if (hasArr(b.pfnNzW, a.pfnNzW[i]!)) out.pfnNzW.push(a.pfnNzW[i]!);
	}
	if (a.vaLt4G.length && b.vaLt4G.length) {
		for (let i = 0; i < a.vaLt4G.length; i++) if (hasArr(b.vaLt4G, a.vaLt4G[i]!)) out.vaLt4G.push(a.vaLt4G[i]!);
	}
	if (a.pbNz.length && b.pbNz.length) {
		for (let i = 0; i < a.pbNz.length; i++) if (hasArr(b.pbNz, a.pbNz[i]!)) out.pbNz.push(a.pbNz[i]!);
	}
	if (a.maxSizeK.length && b.maxSizeK.length) {
		for (let i = 0; i < a.maxSizeK.length; i++) {
			const k = a.maxSizeK[i]!;
			const bv = getMap(b.maxSizeK, b.maxSizeV, k);
			if (bv !== undefined) { out.maxSizeK.push(k); out.maxSizeV.push(Math.min(a.maxSizeV[i]!, bv)); }
		}
	}
	if (a.staticOffK.length && b.staticOffK.length) {
		for (let i = 0; i < a.staticOffK.length; i++) {
			const k = a.staticOffK[i]!;
			const bv = getMap(b.staticOffK, b.staticOffV, k);
			if (bv === a.staticOffV[i]!) { out.staticOffK.push(k); out.staticOffV.push(bv); }
		}
	}
	return out;
}

function mergeLocalsInPlace(target: LocalSlot[], incoming: LocalSlot[], allocVaId: () => number): void {
	for (let i = 0; i < target.length; i++) {
		const t = target[i]!;
		const inc = incoming[i]!;
		if (t === inc) continue;
		const merged = mergeLocalVal(t.val, inc.val, t.vaId, inc.vaId);
		const sameVa = t.vaId === inc.vaId ? t.vaId : allocVaId();
		if (merged === t.val && sameVa === t.vaId && t.ver === inc.ver) continue;
		target[i] = { val: merged, vaId: sameVa, ver: Math.max(t.ver, inc.ver) + (t.ver === inc.ver ? 0 : 1) };
	}
	// Any PB that is `valid` on EVERY merged branch (`valid + valid` or `valid + const 0n`, never
	// `epoch_pending`) is guaranteed 0-or-valid at this merge point, while every surviving `saved_epoch`
	// local S satisfies `runtime_S <= current_epoch`. Sync `pbEpochTag` to `>= S.tag` so legitimate
	// `if (epoch != S) { PB = 0; S = epoch }` patterns keep `S.tag <= PB.pbEpochTag`.
	for (let i = 0; i < target.length; i++) {
		const ls = target[i]!;
		if (ls.val.k === "pb" && ls.val.state === "valid" && ls.val.savedEpochLoc >= 0) {
			const sl = target[ls.val.savedEpochLoc]?.val;
			if (sl?.k === "saved_epoch" && ls.val.pbEpochTag < sl.tag) {
				target[i] = { ...ls, val: { ...ls.val, pbEpochTag: sl.tag } };
			}
		}
	}
}

interface CtrlFrame {
	kind: "func" | "block" | "loop" | "if" | "try" | "try_table";
	stackHeight: number;
	paramCount: number;
	resultCount: number;
	/** For `if`: state saved before `then` branch (to enter `else`), plus condition facts. */
	elseLocals?: LocalSlot[];
	elseProven?: ProvenState;
	elseFaultEpoch?: number;
	elseUnreachable?: boolean;
	hasElse?: boolean;
	thenUnreachable?: boolean;
	thenEndLocals?: LocalSlot[];
	thenEndProven?: ProvenState;
	thenEndFaultEpoch?: number;
	/** For `if (other < chunk) chunk = other` (min clamp preserves chunk_bound!). */
	ifClampLocal?: number;
	ifClampRhsLocal?: number;
	ifClampRhsVaId?: number;
	ifClampRhsVer?: number;
	ifClampLhsVer?: number;
	ifClampValid?: boolean;
	ifClampExtra?: { vaIds: number[]; backVaIds: number[] };
	/** Accumulated branch-to-end states for `block`/`if`/`try`/`try_table`. */
	endLocals?: LocalSlot[];
	endProven?: ProvenState;
	endFaultEpoch?: number;
	endReachable: boolean;
	/** For `loop`: entry bytecode pos and snapshot for 2-pass fixpoint if backedge degrades a PB local. */
	loopStartPos?: number;
	loopEntryLocals?: LocalSlot[];
	loopBackedgeDegraded?: boolean;
	/** True if a `try_table` targets this frame as a catch destination. */
	isCatchTarget?: boolean;
	/** Snapshot of locals that were ALREADY `saved_epoch` upon entering this frame (preserved across catch if untainted). */
	entrySavedEpochs?: LocalSlot[];
	/** Saved-epoch locals overwritten with a non-epoch value inside this frame (NEVER restored at catch). */
	taintedEpochLocals?: Set<number>;
	/** Number of live `LocalSlot[]` snapshots owned by this frame (released from `liveSnapshotSlots` on pop). */
	snapshotCount: number;
}

interface ModuleCtx {
	types: FuncType[];
	impFuncTypes: number[];
	defFuncTypes: number[];
	nImpFuncs: number;
	nTotalFuncs: number;
	fFault: number;
	fPreempt: number;
	gMemoryBase: number;
	gTlsSet: Set<number>;
	gMmuEpoch: number;
	nTotalGlobals: number;
	nTables: number;
	nDataSegs: number;
	nElemSegs: number;
	nTags: number;
	globalTypes: Uint8Array;
	globalMut: Uint8Array;
	leafNoKernel: Uint8Array;
	faultWrappers: Set<number>;
	xlateHelpers: Map<number, boolean>; // funcIdx -> isWrite (returns verified single-page PA for param 0!)
	/** Module-wide work-unit budget proportional to module size to prevent multi-function CPU DoS. */
	moduleWorkBudget: number;
	moduleWorkUsed: number;
}

function blockArity(bt: number, types: FuncType[]): { params: number; results: number } {
	if (bt === 0x40) return { params: 0, results: 0 };
	if (bt === VAL_I32 || bt === VAL_I64 || bt === VAL_F32 || bt === VAL_F64 || bt === VAL_V128 || bt === VAL_FUNCREF || bt === VAL_EXTERNREF || bt === VAL_EXNREF) {
		return { params: 0, results: 1 };
	}
	if (bt < 0 || bt >= types.length) throw new MmuVerifyError(`invalid blocktype ${bt}`);
	const ft = types[bt]!;
	return { params: ft.params.length, results: ft.results.length };
}

function readBlockType(r: Reader): number {
	const b = r.buf[r.pos];
	if (b === undefined) throw new MmuVerifyError("truncated blocktype");
	if (b === 0x40 || b === VAL_I32 || b === VAL_I64 || b === VAL_F32 || b === VAL_F64 || b === VAL_V128 || b === VAL_FUNCREF || b === VAL_EXTERNREF || b === VAL_EXNREF) {
		r.pos++;
		return b;
	}
	return r.sleb32();
}

function readMemArg(r: Reader): { align: number; memIdx: number; offset: bigint } {
	const rawAlign = r.uleb32();
	let align = rawAlign;
	let memIdx = 0;
	if ((rawAlign & 0x40) !== 0) {
		align = rawAlign & 0x3f;
		memIdx = r.uleb32();
	}
	const offset = r.uleb64();
	if (memIdx > 1) throw new MmuVerifyError(`invalid memory index ${memIdx}`);
	return { align, memIdx, offset };
}

/** Skip a constant expression while checking `ref.func` only targets defined functions. */
function verifyConstExpr(r: Reader, nImpFuncs: number, nTotalFuncs: number): { isZeroI64: boolean } {
	let ops = 0;
	let isZeroI64 = false;
	for (;;) {
		const c = r.byte();
		if (c === 0x0b) return { isZeroI64: ops === 1 && isZeroI64 };
		ops++;
		switch (c) {
			case 0x41: r.sleb32(); break;
			case 0x42: {
				const v = r.sleb64();
				if (ops === 1 && v === 0n) isZeroI64 = true;
				break;
			}
			case 0x43: r.take(4); break;
			case 0x44: r.take(8); break;
			case 0x23: r.uleb32(); break; // global.get
			case 0xd0: r.byte(); break; // ref.null
			case 0xd2: { // ref.func
				const fidx = r.uleb32();
				if (fidx < nImpFuncs || fidx >= nTotalFuncs) {
					throw new MmuVerifyError(`const expr ref.func ${fidx} references imported or invalid function`);
				}
				break;
			}
			case 0x6a: case 0x6b: case 0x6c: case 0x7c: case 0x7d: case 0x7e: break; // extended const
			case 0xfd: {
				const sub = r.uleb32();
				if (sub !== 12) throw new MmuVerifyError(`unsupported SIMD const expr 0xfd ${sub}`);
				r.take(16);
				break;
			}
			default:
				throw new MmuVerifyError(`unsupported const expr opcode 0x${c.toString(16)}`);
		}
	}
}

/**
 * Check if a defined function body is a pure fault wrapper:
 *   (param i64 i32) (result i32)
 *   local.get 0; local.get 1; call fFault;
 *   global.get gMmuEpoch; i64.const 1; i64.add; global.set gMmuEpoch;
 *   [i32.const 0; if void; nop*; end]
 *   end
 */
function isFaultWrapperBody(body: Uint8Array, ft: FuncType, fFault: number, gMmuEpoch: number): boolean {
	if (!sigMatches(ft, [VAL_I64, VAL_I32], [VAL_I32])) return false;
	try {
		const r = new Reader(body);
		const ng = r.uleb32();
		if (ng !== 0) return false;
		if (r.byte() !== 0x20 || r.uleb32() !== 0) return false;
		if (r.byte() !== 0x20 || r.uleb32() !== 1) return false;
		if (r.byte() !== 0x10 || r.uleb32() !== fFault) return false;
		if (r.byte() !== 0x23 || r.uleb32() !== gMmuEpoch) return false;
		if (r.byte() !== 0x42 || r.sleb64() !== 1n) return false;
		if (r.byte() !== 0x7c) return false;
		if (r.byte() !== 0x24 || r.uleb32() !== gMmuEpoch) return false;
		// Optional dead no-inline pad: i32.const 0; if void; nop*; end
		if (!r.atEnd() && r.buf[r.pos] === 0x41) {
			r.pos++;
			if (r.sleb32() !== 0) return false;
			if (r.byte() !== 0x04 || r.byte() !== 0x40) return false;
			while (!r.atEnd() && r.buf[r.pos] === 0x01) r.pos++;
			if (r.byte() !== 0x0b) return false;
		}
		return r.byte() === 0x0b && r.atEnd();
	} catch {
		return false;
	}
}

/**
 * Check if a defined function body is a pure single-page translation helper (`f_xlate_r` / `f_xlate_w`):
 *   (param i64) (result i64)
 *   locals: 1 x i32 (loc 1)
 *   local.get 0; i32.wrap_i64; i32.const 12; i32.shr_u; i32.const 2; i32.shl;
 *   i32.load mem=1 offset=(0 | 0x400000); local.tee 1; i32.eqz;
 *   local.get 0; i64.const 32; i64.shr_u; i32.wrap_i64; i32.or;
 *   if void; local.get 0; i32.const (0|1); call <faultWrapper|fFault>; local.set 1; end;
 *   local.get 1; i64.extend_i32_u; i64.const 12; i64.shl;
 *   local.get 0; i32.wrap_i64; i32.const 0xfff; i32.and; i64.extend_i32_u; i64.or;
 *   [i32.const 0; if void; nop*; end]
 *   end
 * Returns `true` (write), `false` (read), or `undefined` (not an xlate helper).
 */
function detectXlateHelperBody(body: Uint8Array, ft: FuncType, faultWrappers: Set<number>): boolean | undefined {
	if (!sigMatches(ft, [VAL_I64], [VAL_I64])) return undefined;
	try {
		const r = new Reader(body);
		if (r.uleb32() !== 1) return undefined; // 1 local group
		if (r.uleb32() !== 1 || r.byte() !== VAL_I32) return undefined; // 1 x i32 (loc 1)
		if (r.byte() !== 0x20 || r.uleb32() !== 0) return undefined; // local.get 0
		if (r.byte() !== 0xa7) return undefined; // i32.wrap_i64
		if (r.byte() !== 0x41 || r.sleb32() !== 12) return undefined; // i32.const 12
		if (r.byte() !== 0x76) return undefined; // i32.shr_u
		if (r.byte() !== 0x41 || r.sleb32() !== 2) return undefined; // i32.const 2
		if (r.byte() !== 0x74) return undefined; // i32.shl
		if (r.byte() !== 0x28) return undefined; // i32.load
		const ma = readMemArg(r);
		if (ma.memIdx !== 1 || (ma.offset !== 0n && ma.offset !== BigInt(PT_WRITE_OFFSET))) return undefined;
		const isWrite = ma.offset === BigInt(PT_WRITE_OFFSET);
		if (r.byte() !== 0x22 || r.uleb32() !== 1) return undefined; // local.tee 1
		if (r.byte() !== 0x45) return undefined; // i32.eqz
		if (r.byte() !== 0x20 || r.uleb32() !== 0) return undefined; // local.get 0
		if (r.byte() !== 0x42 || r.sleb64() !== 32n) return undefined; // i64.const 32
		if (r.byte() !== 0x88) return undefined; // i64.shr_u
		if (r.byte() !== 0xa7) return undefined; // i32.wrap_i64
		if (r.byte() !== 0x72) return undefined; // i32.or
		if (r.byte() !== 0x04 || r.byte() !== 0x40) return undefined; // if void
		if (r.byte() !== 0x20 || r.uleb32() !== 0) return undefined; // local.get 0
		if (r.byte() !== 0x41 || r.sleb32() !== (isWrite ? 1 : 0)) return undefined; // i32.const write
		if (r.byte() !== 0x10) return undefined; // call
		const callee = r.uleb32();
		if (!faultWrappers.has(callee)) return undefined;
		if (r.byte() !== 0x21 || r.uleb32() !== 1) return undefined; // local.set 1
		if (r.byte() !== 0x0b) return undefined; // end
		if (r.byte() !== 0x20 || r.uleb32() !== 1) return undefined; // local.get 1
		if (r.byte() !== 0xad) return undefined; // i64.extend_i32_u
		if (r.byte() !== 0x42 || r.sleb64() !== 12n) return undefined; // i64.const 12
		if (r.byte() !== 0x86) return undefined; // i64.shl
		if (r.byte() !== 0x20 || r.uleb32() !== 0) return undefined; // local.get 0
		if (r.byte() !== 0xa7) return undefined; // i32.wrap_i64
		if (r.byte() !== 0x41 || r.sleb32() !== PAGE_MASK) return undefined; // i32.const 0xfff
		if (r.byte() !== 0x71) return undefined; // i32.and
		if (r.byte() !== 0xad) return undefined; // i64.extend_i32_u
		if (r.byte() !== 0x84) return undefined; // i64.or
		if (!r.atEnd() && r.buf[r.pos] === 0x41) {
			r.pos++;
			if (r.sleb32() !== 0) return undefined;
			if (r.byte() !== 0x04 || r.byte() !== 0x40) return undefined;
			while (!r.atEnd() && r.buf[r.pos] === 0x01) r.pos++;
			if (r.byte() !== 0x0b) return undefined;
		}
		return (r.byte() === 0x0b && r.atEnd()) ? isWrite : undefined;
	} catch {
		return undefined;
	}
}

/** Fast scan of a defined function body to build the call-graph for `leafNoKernel`. */
function scanCallGraph(body: Uint8Array, nImpFuncs: number, callees: number[]): boolean {
	const r = new Reader(body);
	const ng = r.uleb32();
	for (let i = 0; i < ng; i++) {
		r.uleb32();
		r.byte();
	}
	let mayTouchKernel = false;
	while (!r.atEnd()) {
		const c = r.byte();
		if ((c >= 0x28 && c <= 0x3e) || c === 0x3f || c === 0x40) {
			if (c <= 0x3e) {
				const ma = readMemArg(r);
				if (ma.memIdx === 0) mayTouchKernel = true;
			} else {
				r.uleb32();
			}
			continue;
		}
		switch (c) {
			case 0x00: case 0x01: case 0x05: case 0x0a: case 0x0b: case 0x0f: case 0x1a: case 0x1b:
			case 0x07: case 0x19: case 0xd1:
				break;
			case 0x02: case 0x03: case 0x04: case 0x06:
				readBlockType(r);
				break;
			case 0x1f: { // try_table
				readBlockType(r);
				const nc = r.uleb32();
				for (let i = 0; i < nc; i++) {
					const k = r.byte();
					if (k < 2) r.uleb32();
					r.uleb32();
				}
				break;
			}
			case 0x08: case 0x09: case 0x0c: case 0x0d: case 0x18:
			case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: case 0x26:
			case 0xd0: case 0xd2:
				r.uleb32();
				break;
			case 0x0e: { // br_table
				const n = r.uleb32();
				for (let i = 0; i <= n; i++) r.uleb32();
				break;
			}
			case 0x10: case 0x12: { // call / return_call
				const f = r.uleb32();
				if (f < nImpFuncs) mayTouchKernel = true;
				else callees.push(f - nImpFuncs);
				break;
			}
			case 0x11: case 0x13: // call_indirect / return_call_indirect
				r.uleb32();
				r.uleb32();
				mayTouchKernel = true;
				break;
			case 0x1c: { // select t*
				const n = r.uleb32();
				r.take(n);
				break;
			}
			case 0x41: r.sleb32(); break;
			case 0x42: r.sleb64(); break;
			case 0x43: r.take(4); break;
			case 0x44: r.take(8); break;
			case 0xfc: {
				const sub = r.uleb32();
				if (sub <= 7) {
					// trunc_sat
				} else if (sub === 8) { // memory.init
					r.uleb32();
					r.byte();
					mayTouchKernel = true;
				} else if (sub === 9 || sub === 13 || sub === 15 || sub === 16 || sub === 17) {
					r.uleb32();
				} else if (sub === 10) { // memory.copy
					r.byte();
					r.byte();
					mayTouchKernel = true;
				} else if (sub === 11) { // memory.fill
					r.byte();
					mayTouchKernel = true;
				} else if (sub === 12 || sub === 14) { // table.init / table.copy
					r.uleb32();
					r.uleb32();
				} else {
					throw new MmuVerifyError(`unknown 0xfc subop ${sub}`);
				}
				break;
			}
			case 0xfd: {
				const sub = r.uleb32();
				if (simdMemInfo(sub)) {
					const ma = readMemArg(r);
					if (ma.memIdx === 0) mayTouchKernel = true;
					if (sub >= 84 && sub <= 91) r.byte();
				} else if (sub === 12 || sub === 13) {
					r.take(16);
				} else if (sub >= 21 && sub <= 34) {
					r.byte();
				}
				break;
			}
			case 0xfe: {
				const sub = r.uleb32();
				if (sub === 0x03) {
					r.byte();
				} else if (atomicOpInfo(sub)) {
					const ma = readMemArg(r);
					if (ma.memIdx === 0) mayTouchKernel = true;
				} else {
					throw new MmuVerifyError(`unknown 0xfe subop ${sub}`);
				}
				break;
			}
			default:
				// All single-byte numeric/conversion/sign-ext ops 0x45..0xc4 have no immediates.
				if (c < 0x45 || c > 0xc4) {
					throw new MmuVerifyError(`unsupported opcode 0x${c.toString(16)}`);
				}
				break;
		}
	}
	return !mayTouchKernel;
}

/**
 * Verify a single defined function body with full symbolic MMU SFI enforcement.
 */
function verifyFunction(fi: number, body: Uint8Array, ctx: ModuleCtx): void {
	const funcIdx = ctx.nImpFuncs + fi;
	const ft = ctx.types[ctx.defFuncTypes[fi]!]!;
	const r = new Reader(body);

	// Parse local declarations
	const nGroups = r.uleb32();
	let nDeclared = 0;
	const localTypes: number[] = Array.from(ft.params);
	for (let g = 0; g < nGroups; g++) {
		const cnt = r.uleb32();
		const vt = r.byte();
		if (!isValidValType(vt)) throw new MmuVerifyError(`fn ${funcIdx}: invalid local type 0x${vt.toString(16)}`);
		nDeclared += cnt;
		if (nDeclared > 65536) throw new MmuVerifyError(`fn ${funcIdx}: too many locals`);
		for (let i = 0; i < cnt; i++) localTypes.push(vt);
	}
	const nLocals = localTypes.length;
	const codeStart = r.pos;

	let nextVaId = 1;
	let faultEpoch = 0;
	let epochTag = 1;

	let locals: LocalSlot[] = new Array(nLocals);
	for (let i = 0; i < nLocals; i++) {
		locals[i] = {
			val: i < ft.params.length ? UNK : CONST_SMALL[0]!,
			vaId: nextVaId++,
			ver: 0,
		};
	}

	const stack: SymVal[] = [];
	let proven: ProvenState = emptyProven();
	/** `vaId` is the address `offset` in a program that is linked for the address it has, or `__memory_base + offset`,
	 *  which is as far from a page boundary: so it is below 4 GiB, and its place in its page is known. */
	const proveStaticAddress = (vaId: number, offset: bigint): void => {
		const pageOff = Number(offset & BigInt(PAGE_MASK));
		addUniq(proven.vaLt4G, vaId);
		setMap(proven.staticOffK, proven.staticOffV, vaId, pageOff);
		setMap(proven.maxSizeK, proven.maxSizeV, vaId, PAGE_SIZE - pageOff);
	};
	let unreachable = false;
	let hasSavedEpoch = false;
	let lastSavedEpochLoc = -1;
	/** Memoized widened entry states per loop bytecode offset so nested loops never re-degrade exponentially. */
	const loopWidenedEntry = new Map<number, LocalSlot[]>();
	/** Hard per-function work-unit budget (charging O(nLocals)/O(frames)/O(stack) walks) and live snapshot memory budget. */
	const maxWork = Math.min(500_000_000, Math.max(500_000, body.length * 1024));
	const MAX_LIVE_SNAPSHOT_SLOTS = 2_000_000;
	let work = 0;
	let liveSnapshotSlots = 0;
	/** Non-zero right after an imported `call`: MUST see epoch bump before any other effect! */
	let mustBumpEpochStep = 0; // 0=idle, 1=expect global.get gMmuEpoch, 2=expect i64.const 1, 3=expect i64.add, 4=expect global.set gMmuEpoch
	/** True right after a verified `global.set gMmuEpoch (gMmuEpoch + 1)` (satisfies `return_call` to import). */
	let justBumpedEpoch = false;

	const frames: CtrlFrame[] = [{
		kind: "func",
		stackHeight: 0,
		paramCount: ft.params.length,
		resultCount: ft.results.length,
		endReachable: false,
		snapshotCount: 0,
	}];

	const chargeWork = (units: number): void => {
		work += units;
		ctx.moduleWorkUsed += units;
		if (work > maxWork || ctx.moduleWorkUsed > ctx.moduleWorkBudget) {
			throw new MmuVerifyError(`fn ${funcIdx}: exceeded verification work budget`);
		}
	};

	const allocSnapshot = (src: LocalSlot[]): LocalSlot[] => {
		chargeWork(nLocals);
		liveSnapshotSlots += nLocals;
		if (liveSnapshotSlots > MAX_LIVE_SNAPSHOT_SLOTS) {
			throw new MmuVerifyError(`fn ${funcIdx}: exceeded live snapshot memory budget (${MAX_LIVE_SNAPSHOT_SLOTS} slots)`);
		}
		return cloneLocals(src);
	};

	const mergeInto = (target: LocalSlot[], incoming: LocalSlot[]): void => {
		chargeWork(nLocals * 2);
		mergeLocalsInPlace(target, incoming, allocVaId);
	};

	const pop = (): SymVal => {
		const top = frames[frames.length - 1]!;
		if (stack.length <= top.stackHeight) {
			if (unreachable) return UNK;
			throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: stack underflow`);
		}
		return stack.pop()!;
	};

	const popN = (n: number): void => {
		for (let i = 0; i < n; i++) pop();
	};

	const push = (v: SymVal): void => {
		stack.push(v);
	};

	const allocVaId = (): number => nextVaId++;

	/** Scrub any epoch/translation/condition SymVals held on the operand stack across calls or catch landings. */
	const scrubStackOnCall = (): void => {
		chargeWork(stack.length);
		for (let i = 0; i < stack.length; i++) {
			const k = stack[i]!.k;
			if (
				k === "epoch" ||
				k === "epoch_plus1" ||
				k === "pb" ||
				k === "pt_pfn" ||
				k === "pfn_shl" ||
				k === "pa" ||
				k === "pa_const_off" ||
				k === "cond"
			) {
				stack[i] = UNK;
			}
		}
	};

	/** Invalidate all live PBs & in-flight PT lookups (on kernel entry / imported call / catch).
	 *  Preserves pure integer facts (`vaLt4G`, `maxSize`, `staticOff`) which depend only on immutable vaIds. */
	const invalidateAllHard = (): void => {
		chargeWork(nLocals);
		faultEpoch++;
		proven.pfnNzR.length = 0;
		proven.pfnNzW.length = 0;
		proven.pbNz.length = 0;
		scrubStackOnCall();
		for (let i = 0; i < nLocals; i++) {
			const ls = locals[i]!;
			if (ls.val.k === "pb" || ls.val.k === "pt_pfn" || ls.val.k === "pfn_shl" || ls.val.k === "pa" || ls.val.k === "pa_const_off") {
				locals[i] = { val: UNK, vaId: ls.vaId, ver: ls.ver + 1 };
			}
		}
	};

	/** Full conservative state reset at exception catch entry: clears all PBs/PAs/proven facts,
	 *  optionally preserving `saved_epoch` locals that were ALREADY initialized before entering the catch-target frame
	 *  AND never overwritten with a non-epoch value inside that frame. */
	const resetAllConservative = (preserveSavedEpochs?: LocalSlot[], taintedEpochLocals?: Set<number>): void => {
		chargeWork(nLocals);
		faultEpoch++;
		proven = emptyProven();
		scrubStackOnCall();
		for (let i = 0; i < nLocals; i++) {
			const prev = preserveSavedEpochs?.[i];
			const nextVer = locals[i]!.ver + 1;
			if (prev && prev.val.k === "saved_epoch" && !taintedEpochLocals?.has(i)) {
				locals[i] = { val: { k: "saved_epoch", loc: i, locVer: nextVer, tag: prev.val.tag }, vaId: nextVaId++, ver: nextVer };
			} else {
				locals[i] = { val: UNK, vaId: nextVaId++, ver: nextVer };
			}
		}
	};

	/** Transition valid PBs to epoch_pending across a non-leaf defined/indirect call. */
	const markEpochPending = (): void => {
		chargeWork(nLocals);
		faultEpoch++;
		proven.pfnNzR.length = 0;
		proven.pfnNzW.length = 0;
		proven.pbNz.length = 0;
		scrubStackOnCall();
		// Find the newest saved_epoch local currently holding a valid snapshot (if any).
		for (let i = 0; i < nLocals; i++) {
			const ls = locals[i]!;
			if (ls.val.k === "pb") {
				if (ls.val.state === "valid" && ls.val.savedEpochLoc >= 0) {
					locals[i] = {
						...ls,
						ver: ls.ver + 1,
						val: { ...ls.val, state: "epoch_pending" },
					};
				} else if (ls.val.state === "valid") {
					locals[i] = { val: UNK, vaId: ls.vaId, ver: ls.ver + 1 };
				}
			} else if (ls.val.k === "pt_pfn" || ls.val.k === "pfn_shl" || ls.val.k === "pa" || ls.val.k === "pa_const_off") {
				locals[i] = { val: UNK, vaId: ls.vaId, ver: ls.ver + 1 };
			}
		}
	};

	/** Find a local currently holding `saved_epoch` (O(1) fast path via `lastSavedEpochLoc`). */
	const findSavedEpochLocal = (): { loc: number; tag: number } => {
		if (!hasSavedEpoch) return { loc: -1, tag: 0 };
		if (lastSavedEpochLoc >= 0) {
			const lv = locals[lastSavedEpochLoc]?.val;
			if (lv?.k === "saved_epoch") return { loc: lastSavedEpochLoc, tag: lv.tag };
		}
		chargeWork(nLocals);
		for (let i = nLocals - 1; i >= 0; i--) {
			const v = locals[i]!.val;
			if (v.k === "saved_epoch") {
				lastSavedEpochLoc = i;
				return { loc: i, tag: v.tag };
			}
		}
		return { loc: -1, tag: 0 };
	};

	const recordBranchToFrame = (depth: number): void => {
		if (unreachable) return;
		const idx = frames.length - 1 - depth;
		if (idx < 0) throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: invalid branch depth ${depth}`);
		const target = frames[idx]!;
		if (target.kind === "loop") {
			chargeWork(nLocals);
			// Check if any PB or saved_epoch local that entered the loop has degraded at this backedge!
			const entry = target.loopEntryLocals!;
			for (let i = 0; i < nLocals; i++) {
				const ev = entry[i]!.val;
				if (ev.k === "pb") {
					const cv = locals[i]!.val;
					if (cv.k === "const" && cv.v === 0n) continue;
					const seVal = ev.savedEpochLoc >= 0 ? locals[ev.savedEpochLoc]!.val : undefined;
					const seOk = ev.savedEpochLoc < 0 || (seVal?.k === "saved_epoch" && seVal.tag <= (cv.k === "pb" ? cv.pbEpochTag : -1));
					if (
						cv.k !== "pb" ||
						cv.state !== "valid" ||
						cv.write !== ev.write ||
						cv.span !== ev.span ||
						cv.savedEpochLoc !== ev.savedEpochLoc ||
						!seOk
					) {
						entry[i] = { val: UNK, vaId: nextVaId++, ver: entry[i]!.ver + 1 };
						target.loopBackedgeDegraded = true;
					}
				} else if (ev.k === "saved_epoch") {
					const cv = locals[i]!.val;
					if (cv.k !== "saved_epoch") {
						entry[i] = { val: UNK, vaId: nextVaId++, ver: entry[i]!.ver + 1 };
						target.loopBackedgeDegraded = true;
					}
				} else if (ev.k === "const" && ev.v === 0n) {
					const cv = locals[i]!.val;
					if (cv.k === "const" && cv.v === 0n) continue;
					const cvSeOk =
						cv.k === "pb" &&
						cv.state === "valid" &&
						(cv.savedEpochLoc < 0 ||
							(locals[cv.savedEpochLoc]!.val.k === "saved_epoch" &&
								(locals[cv.savedEpochLoc]!.val as { k: "saved_epoch"; tag: number }).tag <= cv.pbEpochTag));
					if (cv.k === "pb" && cvSeOk) {
						// Lattice widening: `const 0n <= PB(valid)`. Re-verify loop body with `PB(valid)`.
						entry[i] = { val: cv, vaId: nextVaId++, ver: entry[i]!.ver + 1 };
						target.loopBackedgeDegraded = true;
					} else {
						entry[i] = { val: UNK, vaId: nextVaId++, ver: entry[i]!.ver + 1 };
						target.loopBackedgeDegraded = true;
					}
				}
			}
			return;
		}
		// Forward branch to block/if/try/try_table/func end
		if (!target.endReachable) {
			target.endLocals = allocSnapshot(locals);
			target.snapshotCount++;
			target.endProven = cloneProven(proven);
			target.endFaultEpoch = faultEpoch;
			target.endReachable = true;
		} else {
			mergeInto(target.endLocals!, locals);
			target.endProven = mergeProven(target.endProven!, proven);
			if (target.endFaultEpoch !== faultEpoch) {
				target.endFaultEpoch = -1;
			}
		}
	};

	const verifyMem0ScalarOrSimd = (addr: SymVal, isWrite: boolean, size: number, offset: bigint, label: string): void => {
		if (unreachable) return;
		// Case 1: Direct translated PA_CANDIDATE (`(pfn << 12) | (va & 0xfff)`)
		if (addr.k === "pa") {
			if (addr.faultEpoch !== faultEpoch) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: stale PA on ${label}`);
			}
			if (isWrite && !addr.write) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: write using read-only pt_read on ${label}`);
			}
			const pfnOk = addr.nonZero || (isWrite ? hasArr(proven.pfnNzW, addr.vaId) : hasArr(proven.pfnNzR, addr.vaId));
			if (!pfnOk) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unchecked pfn == 0 on ${label}`);
			}
			if (!hasArr(proven.vaLt4G, addr.vaId)) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unchecked va < 4 GiB on ${label}`);
			}
			if (offset !== 0n) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: non-zero memarg offset ${offset} on single PA ${label}`);
			}
			if (size > 1) {
				const maxSz = getMap(proven.maxSizeK, proven.maxSizeV, addr.vaId) ?? 1;
				if (maxSz < size) {
					throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unguarded cross-page access (size=${size}, proven=${maxSz}) on ${label}`);
				}
			}
			return;
		}
		// Case 1b: Static page-base PA with known baked constant in-page offset (`(pfn << 12) | off`)
		if (addr.k === "pa_const_off") {
			if (addr.faultEpoch !== faultEpoch) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: stale static PA on ${label}`);
			}
			if (isWrite && !addr.write) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: write using read-only pt_read on ${label}`);
			}
			const pfnOk = addr.nonZero || (isWrite ? hasArr(proven.pfnNzW, addr.vaId) : hasArr(proven.pfnNzR, addr.vaId));
			if (!pfnOk) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unchecked pfn == 0 on ${label}`);
			}
			if (!hasArr(proven.vaLt4G, addr.vaId)) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unchecked va < 4 GiB on ${label}`);
			}
			if (offset < 0n || BigInt(addr.off) + offset + BigInt(size) > BigInt(PAGE_SIZE)) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: static PA offset ${addr.off}+${offset}+${size} exceeds page on ${label}`);
			}
			return;
		}
		// Case 2: Grouped PB local
		if (addr.k === "pb") {
			const curSlot = addr.srcLoc >= 0 ? locals[addr.srcLoc] : undefined;
			if (
				!curSlot ||
				curSlot.ver !== addr.srcVer ||
				curSlot.val.k !== "pb" ||
				curSlot.val.state !== "valid" ||
				addr.state !== "valid"
			) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: stale/epoch-pending PB local ${addr.srcLoc} on ${label}`);
			}
			if (!hasArr(proven.pbNz, addr.srcLoc)) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unchecked PB == 0 on local ${addr.srcLoc} for ${label}`);
			}
			if (isWrite && !addr.write) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: write through read-only PB local ${addr.srcLoc} on ${label}`);
			}
			if (offset < 0n || offset + BigInt(size) > BigInt(addr.span)) {
				throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: PB offset ${offset}+${size} exceeds span ${addr.span} on ${label}`);
			}
			return;
		}
		throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unverified memory 0 ${label} (addr kind=${addr.k})`);
	};

	const verifyMem0Atomic = (addr: SymVal, isWrite: boolean, offset: bigint, sub: number): void => {
		if (unreachable) return;
		if (offset !== 0n) throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: atomic 0xfe ${sub} has non-zero offset ${offset}`);
		if (addr.k !== "pa") {
			throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unverified memory 0 atomic 0xfe ${sub} (addr kind=${addr.k})`);
		}
		if (addr.faultEpoch !== faultEpoch) {
			throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: stale PA on atomic 0xfe ${sub}`);
		}
		if (isWrite && !addr.write) {
			throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: atomic write using pt_read`);
		}
		const pfnOk = addr.nonZero || (isWrite ? hasArr(proven.pfnNzW, addr.vaId) : hasArr(proven.pfnNzR, addr.vaId));
		if (!pfnOk) throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unchecked pfn == 0 on atomic 0xfe ${sub}`);
		if (!hasArr(proven.vaLt4G, addr.vaId)) throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unchecked va < 4 GiB on atomic 0xfe ${sub}`);
	};

	const verifyChunkPa = (pa: SymVal, isWrite: boolean, chunk: SymVal, label: string): void => {
		if (unreachable) return;
		if (pa.k !== "pa") {
			throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unverified PA on ${label}`);
		}
		if (pa.faultEpoch !== faultEpoch) {
			throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: stale PA on ${label}`);
		}
		if (isWrite && !pa.write) {
			throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: write bulk op using pt_read on ${label}`);
		}
		const pfnOk = pa.nonZero || (isWrite ? hasArr(proven.pfnNzW, pa.vaId) : hasArr(proven.pfnNzR, pa.vaId));
		if (!pfnOk) throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unchecked pfn == 0 on ${label}`);
		if (!hasArr(proven.vaLt4G, pa.vaId)) throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unchecked va < 4 GiB on ${label}`);
		if (chunk.k !== "chunk_bound" || !chunk.vaIds.includes(pa.vaId)) {
			throw new MmuVerifyError(`fn ${funcIdx} @${r.pos}: unverified single-page chunk bound on ${label}`);
		}
	};

	// Main instruction loop
	while (frames.length > 0) {
		chargeWork(1);
		if (r.atEnd()) throw new MmuVerifyError(`fn ${funcIdx}: unexpected EOF inside function body`);
		const opPos = r.pos;
		const c = r.byte();

		// Enforce immediate `$g_mmu_epoch += 1` right after any imported `call`!
		if (mustBumpEpochStep > 0) {
			if (mustBumpEpochStep === 1 && c === 0x23) {
				const g = r.uleb32();
				if (g !== ctx.gMmuEpoch) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: missing g_mmu_epoch bump after imported call`);
				push({ k: "epoch" });
				mustBumpEpochStep = 2;
				continue;
			} else if (mustBumpEpochStep === 2 && c === 0x42) {
				const v = r.sleb64();
				if (v !== 1n) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: missing g_mmu_epoch +1 after imported call`);
				push({ k: "const", v: 1n });
				mustBumpEpochStep = 3;
				continue;
			} else if (mustBumpEpochStep === 3 && c === 0x7c) {
				pop();
				pop();
				push({ k: "epoch_plus1" });
				mustBumpEpochStep = 4;
				continue;
			} else if (mustBumpEpochStep === 4 && c === 0x24) {
				const g = r.uleb32();
				if (g !== ctx.gMmuEpoch) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: missing global.set g_mmu_epoch after imported call`);
				pop();
				mustBumpEpochStep = 0;
				justBumpedEpoch = true;
				continue;
			} else {
				throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: imported call not immediately followed by g_mmu_epoch += 1`);
			}
		}

		const prevJustBumped: boolean = justBumpedEpoch;
		justBumpedEpoch = false;

		switch (c) {
			case 0x00: // unreachable
				unreachable = true;
				break;
			case 0x01: // nop
				justBumpedEpoch = prevJustBumped;
				break;
			case 0x02: { // block
				const ar = blockArity(readBlockType(r), ctx.types);
				popN(ar.params);
				const sh = stack.length;
				for (let i = 0; i < ar.params; i++) push(UNK);
				const entrySavedEpochs = hasSavedEpoch ? allocSnapshot(locals) : undefined;
				frames.push({
					kind: "block",
					stackHeight: sh,
					paramCount: ar.params,
					resultCount: ar.results,
					endReachable: false,
					entrySavedEpochs,
					snapshotCount: entrySavedEpochs ? 1 : 0,
				});
				break;
			}
			case 0x03: { // loop
				const ar = blockArity(readBlockType(r), ctx.types);
				popN(ar.params);
				// Scrub any pre-loop version-stamped cond/PB/PA/epoch carried on the operand stack across the loop.
				scrubStackOnCall();
				chargeWork(nLocals);
				const sh = stack.length;
				for (let i = 0; i < ar.params; i++) push(UNK);
				const loopStartPos = r.pos;
				const widened = loopWidenedEntry.get(loopStartPos);
				// Conservative loop entry: clear local path-dependent `proven` facts, bump `ver` on EVERY local
				// (so no pre-loop version-stamped cond can apply after a loop backedge mutates/zeroes a local!),
				// and join with any previously-widened state for this loop header so nested loops never re-degrade exponentially.
				proven = emptyProven();
				for (let i = 0; i < nLocals; i++) {
					const cur = locals[i]!;
					let lv = cur.val;
					let vaId = cur.vaId;
					const nextVer = cur.ver + 1;
					if (lv.k !== "pb" && lv.k !== "saved_epoch" && !(lv.k === "const" && lv.v === 0n)) {
						lv = UNK;
						vaId = nextVaId++;
					}
					if (widened) {
						lv = mergeLocalVal(lv, widened[i]!.val, vaId, widened[i]!.vaId);
						if (lv.k !== "pb" && lv.k !== "saved_epoch" && !(lv.k === "const" && lv.v === 0n)) {
							lv = UNK;
						}
						vaId = nextVaId++;
					}
					locals[i] = { val: lv, vaId, ver: nextVer };
				}
				frames.push({
					kind: "loop",
					stackHeight: sh,
					paramCount: ar.params,
					resultCount: ar.results,
					endReachable: false,
					loopStartPos,
					loopEntryLocals: allocSnapshot(locals),
					loopBackedgeDegraded: false,
					snapshotCount: 1,
				});
				break;
			}
			case 0x04: { // if
				const cond = pop();
				const ar = blockArity(readBlockType(r), ctx.types);
				popN(ar.params);
				const sh = stack.length;
				for (let i = 0; i < ar.params; i++) push(UNK);
				const elseLocals = allocSnapshot(locals);
				const elseProven = cloneProven(proven);
				const entrySavedEpochs = hasSavedEpoch ? allocSnapshot(locals) : undefined;
				const frame: CtrlFrame = {
					kind: "if",
					stackHeight: sh,
					paramCount: ar.params,
					resultCount: ar.results,
					elseLocals,
					elseProven,
					elseFaultEpoch: faultEpoch,
					elseUnreachable: unreachable,
					hasElse: false,
					endReachable: false,
					entrySavedEpochs,
					snapshotCount: entrySavedEpochs ? 2 : 1,
				};
				if (!unreachable) {
					if (cond.k === "const") {
						if (cond.v === 0n) unreachable = true;
						else frame.elseUnreachable = true;
					} else if (cond.k === "cond") {
						for (const f of cond.factsOnNonZero) {
							if (f.f === "epoch_eq") chargeWork(nLocals);
							applyFact(proven, f, locals);
							if (
								f.f === "chunk_min" &&
								f.lhsLoc >= 0 &&
								f.rhsLoc >= 0 &&
								locals[f.lhsLoc]?.ver === f.lhsVer &&
								locals[f.rhsLoc]?.ver === f.rhsVer
							) {
								const lhs = locals[f.lhsLoc]?.val;
								const rhs = locals[f.rhsLoc]?.val;
								if (lhs?.k === "chunk_bound") {
									frame.ifClampLocal = f.lhsLoc;
									frame.ifClampRhsLocal = f.rhsLoc;
									frame.ifClampRhsVaId = locals[f.rhsLoc]!.vaId;
									frame.ifClampRhsVer = locals[f.rhsLoc]!.ver;
									frame.ifClampLhsVer = locals[f.lhsLoc]!.ver;
									frame.ifClampValid = false;
									const extraVa = rhs?.k === "chunk_bound" ? rhs.vaIds : [];
									const extraBack = rhs?.k === "chunk_bound" ? rhs.backVaIds : [];
									frame.ifClampExtra = { vaIds: extraVa, backVaIds: extraBack };
								}
							}
						}
						for (const f of cond.factsOnZero) {
							if (f.f === "epoch_eq") chargeWork(nLocals);
							applyFact(elseProven, f, elseLocals);
						}
					}
				}
				frames.push(frame);
				break;
			}
			case 0x05: { // else
				const top = frames[frames.length - 1]!;
				if (top.kind !== "if" || top.hasElse) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: unexpected else`);
				top.hasElse = true;
				top.thenUnreachable = unreachable;
				if (!unreachable) {
					top.thenEndLocals = locals;
					top.thenEndProven = proven;
					top.thenEndFaultEpoch = faultEpoch;
				}
				// Restore else-branch state (zero-copy swap!)
				stack.length = top.stackHeight;
				for (let i = 0; i < top.paramCount; i++) push(UNK);
				locals = top.elseLocals!;
				proven = top.elseProven!;
				faultEpoch = top.elseFaultEpoch!;
				unreachable = !!top.elseUnreachable;
				break;
			}
			case 0x06: { // try (legacy EH)
				const ar = blockArity(readBlockType(r), ctx.types);
				popN(ar.params);
				const sh = stack.length;
				for (let i = 0; i < ar.params; i++) push(UNK);
				const entrySavedEpochs = hasSavedEpoch ? allocSnapshot(locals) : undefined;
				frames.push({
					kind: "try",
					stackHeight: sh,
					paramCount: ar.params,
					resultCount: ar.results,
					endReachable: false,
					entrySavedEpochs,
					snapshotCount: entrySavedEpochs ? 1 : 0,
				});
				break;
			}
			case 0x1f: { // try_table (standard EH)
				const ar = blockArity(readBlockType(r), ctx.types);
				const nc = r.uleb32();
				for (let i = 0; i < nc; i++) {
					const ck = r.byte();
					if (ck < 2) {
						const tag = r.uleb32();
						if (tag >= ctx.nTags) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid tag ${tag}`);
					} else if (ck > 3) {
						throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid catch kind ${ck}`);
					}
					const depth = r.uleb32();
					const tidx = frames.length - 1 - depth;
					if (tidx < 0) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid try_table catch depth ${depth}`);
					const tfr = frames[tidx]!;
					tfr.isCatchTarget = true;
					if (tfr.kind === "loop") {
						chargeWork(nLocals);
						// Exception branching back to a loop header invalidates all loop entry state
						// (preserving only untainted `saved_epoch` locals never overwritten with a non-epoch value).
						for (let j = 0; j < nLocals; j++) {
							const lv = tfr.loopEntryLocals![j]!.val;
							if (lv.k !== "unk" && (lv.k !== "saved_epoch" || tfr.taintedEpochLocals?.has(j))) {
								tfr.loopEntryLocals![j] = { val: UNK, vaId: nextVaId++, ver: tfr.loopEntryLocals![j]!.ver + 1 };
								tfr.loopBackedgeDegraded = true;
							}
						}
					}
				}
				popN(ar.params);
				const sh = stack.length;
				for (let i = 0; i < ar.params; i++) push(UNK);
				const entrySavedEpochs = hasSavedEpoch ? allocSnapshot(locals) : undefined;
				frames.push({
					kind: "try_table",
					stackHeight: sh,
					paramCount: ar.params,
					resultCount: ar.results,
					endReachable: false,
					entrySavedEpochs,
					snapshotCount: entrySavedEpochs ? 1 : 0,
				});
				break;
			}
			case 0x07: { // catch
				const tag = r.uleb32();
				if (tag >= ctx.nTags) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid catch tag ${tag}`);
				const top = frames[frames.length - 1]!;
				if (top.kind !== "try") throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: catch outside try`);
				if (!unreachable) recordBranchToFrame(0);
				stack.length = top.stackHeight;
				resetAllConservative(top.entrySavedEpochs, top.taintedEpochLocals);
				unreachable = false;
				break;
			}
			case 0x19: { // catch_all
				const top = frames[frames.length - 1]!;
				if (top.kind !== "try") throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: catch_all outside try`);
				if (!unreachable) recordBranchToFrame(0);
				stack.length = top.stackHeight;
				resetAllConservative(top.entrySavedEpochs, top.taintedEpochLocals);
				unreachable = false;
				break;
			}
			case 0x08: // throw
				r.uleb32();
				unreachable = true;
				break;
			case 0x09: // rethrow
				r.uleb32();
				unreachable = true;
				break;
			case 0x0a: // throw_ref
				pop();
				unreachable = true;
				break;
			case 0x0b:
			case 0x18: { // end / delegate
				if (c === 0x18) r.uleb32();
				const top = frames.pop()!;
				if (frames.length === 0) {
					// End of function!
					if (!r.atEnd()) throw new MmuVerifyError(`fn ${funcIdx}: trailing bytes after function end`);
					break;
				}
				// Handle loop fixpoint if any PB/saved_epoch/const-0 degraded on a backedge (or loop catch)!
				if (top.kind === "loop" && top.loopBackedgeDegraded) {
					// Memoize widened loop header state so enclosing loop restarts never re-degrade inner loops.
					if (loopWidenedEntry.has(top.loopStartPos!)) {
						chargeWork(nLocals);
						loopWidenedEntry.set(top.loopStartPos!, cloneLocals(top.loopEntryLocals!));
					} else {
						loopWidenedEntry.set(top.loopStartPos!, allocSnapshot(top.loopEntryLocals!));
					}
					chargeWork(nLocals * 2);
					r.pos = top.loopStartPos!;
					stack.length = top.stackHeight;
					for (let i = 0; i < top.paramCount; i++) push(UNK);
					for (let i = 0; i < nLocals; i++) {
						const le = top.loopEntryLocals![i]!;
						locals[i] = { val: le.val, vaId: le.vaId, ver: Math.max(locals[i]!.ver, le.ver) + 1 };
					}
					proven = emptyProven();
					faultEpoch++;
					unreachable = false;
					// Release any endLocals snapshot before restarting loop; loopEntryLocals replaces itself (net 1).
					liveSnapshotSlots -= (top.snapshotCount - 1) * nLocals;
					frames.push({
						...top,
						loopEntryLocals: cloneLocals(locals),
						loopBackedgeDegraded: false,
						endReachable: false,
						endLocals: undefined,
						endProven: undefined,
						snapshotCount: 1,
					});
					break;
				}
				liveSnapshotSlots -= top.snapshotCount * nLocals;

				// Merge control-flow paths reaching `end`
				let outReachable = !unreachable;
				if (outReachable) chargeWork(nLocals);
				let outLocals: LocalSlot[] | undefined = outReachable ? cloneLocals(locals) : undefined;
				let outProven: ProvenState | undefined = outReachable ? cloneProven(proven) : undefined;
				let outFaultEpoch = faultEpoch;

				if (top.kind === "if") {
					if (!top.hasElse && !top.elseUnreachable) {
						// Implicit else branch (elseLocals / elseProven)
						// Special-case `if (other < chunk) chunk = other` / `if (chunk > other) chunk = other`:
						// On BOTH branches, the resulting `chunk` is <= min(orig_chunk, other), so it preserves
						// BOTH `orig_chunk`'s bounds AND `other`'s bounds!
						if (
							outLocals &&
							top.ifClampLocal !== undefined &&
							top.ifClampValid === true &&
							top.ifClampLhsVer !== undefined &&
							outLocals[top.ifClampLocal]!.ver === top.ifClampLhsVer + 1
						) {
							const origL = top.elseLocals![top.ifClampLocal]!;
							const curL = outLocals[top.ifClampLocal]!;
							if (origL.val.k === "chunk_bound") {
								const vaIds = [...origL.val.vaIds];
								const backVaIds = [...origL.val.backVaIds];
								if (top.ifClampExtra) {
									for (const v of top.ifClampExtra.vaIds) if (!vaIds.includes(v)) vaIds.push(v);
									for (const v of top.ifClampExtra.backVaIds) if (!backVaIds.includes(v)) backVaIds.push(v);
								}
								const combined: SymVal = { k: "chunk_bound", vaIds, backVaIds };
								outLocals[top.ifClampLocal] = { ...curL, val: combined };
								top.elseLocals![top.ifClampLocal] = { ...origL, val: combined };
							}
						}
						if (!outReachable) {
							outLocals = top.elseLocals!;
							outProven = top.elseProven!;
							outFaultEpoch = top.elseFaultEpoch!;
							outReachable = true;
						} else {
							mergeInto(outLocals!, top.elseLocals!);
							outProven = mergeProven(outProven!, top.elseProven!);
							if (outFaultEpoch !== top.elseFaultEpoch!) {
								// Note: if only the `then` branch faulted (e.g. `if (p==0||va>=4G) { p = f_fault_wrap }`!),
								// `p` was updated with `nonZero: true` in `then` and `p` was ALREADY proven non-zero in `else`!
								// Bump faultEpoch only if `then` faulted and left other PAs potentially stale;
								// for `p` itself, mergeLocalVal above preserves `pt_pfn` if vaId & write match, and
								// we refresh `pt_pfn.faultEpoch` to the current `outFaultEpoch` if `then` produced a fresh `nonZero` PFN
								// and `else` had `pfnNz` proven with `elseFaultEpoch`!
								chargeWork(nLocals);
								const newEpoch = Math.max(outFaultEpoch, top.elseFaultEpoch!) + 1;
								for (let i = 0; i < nLocals; i++) {
									const lv = outLocals![i]!;
									const tl = locals[i]!.val;
									const el = top.elseLocals![i]!.val;
									if (tl.k === "pt_pfn" && el.k === "pt_pfn" && tl.vaId === el.vaId && tl.write === el.write) {
										const tOk = tl.nonZero || (tl.write ? hasArr(proven.pfnNzW, tl.vaId) : hasArr(proven.pfnNzR, tl.vaId));
										const eOk = el.nonZero || (el.write ? hasArr(top.elseProven!.pfnNzW, el.vaId) : hasArr(top.elseProven!.pfnNzR, el.vaId));
										const tLt = hasArr(proven.vaLt4G, tl.vaId);
										const eLt = hasArr(top.elseProven!.vaLt4G, el.vaId);
										if (tOk && eOk && tl.faultEpoch === faultEpoch && el.faultEpoch === top.elseFaultEpoch!) {
											outLocals![i] = {
												...lv,
												val: { k: "pt_pfn", vaId: tl.vaId, write: tl.write, nonZero: true, faultEpoch: newEpoch },
											};
											if (tLt && eLt) addUniq(outProven!.vaLt4G, tl.vaId);
										}
									}
								}
								outFaultEpoch = newEpoch;
							}
						}
					} else if (!top.thenUnreachable) {
						// Explicit `else`: merge `thenEnd` with current (`else` end)
						if (!outReachable) {
							outLocals = top.thenEndLocals!;
							outProven = top.thenEndProven!;
							outFaultEpoch = top.thenEndFaultEpoch!;
							outReachable = true;
						} else {
							mergeInto(outLocals!, top.thenEndLocals!);
							outProven = mergeProven(outProven!, top.thenEndProven!);
							if (outFaultEpoch !== top.thenEndFaultEpoch!) outFaultEpoch = Math.max(outFaultEpoch, top.thenEndFaultEpoch!) + 1;
						}
					}
				}

				if (top.endReachable) {
					if (!outReachable) {
						outLocals = top.endLocals!;
						outProven = top.endProven!;
						outFaultEpoch = top.endFaultEpoch!;
						outReachable = true;
					} else {
						mergeInto(outLocals!, top.endLocals!);
						outProven = mergeProven(outProven!, top.endProven!);
						if (outFaultEpoch !== top.endFaultEpoch) outFaultEpoch = Math.max(outFaultEpoch, top.endFaultEpoch ?? 0) + 1;
					}
				}

				// Always push UNK for block/if/loop/try/try_table results so branch-carried values can never forge `const`/`pa`.
				stack.length = top.stackHeight;
				for (let i = 0; i < top.resultCount; i++) push(UNK);

				if (top.isCatchTarget) {
					// Exception can land directly at this block's `end` even if normal fallthrough is unreachable!
					resetAllConservative(top.entrySavedEpochs, top.taintedEpochLocals);
					unreachable = false;
				} else if (outReachable && outLocals) {
					chargeWork(nLocals);
					for (let i = 0; i < nLocals; i++) locals[i] = outLocals[i]!;
					proven = outProven!;
					faultEpoch = outFaultEpoch;
					unreachable = false;
				} else {
					unreachable = true;
				}
				break;
			}
			case 0x0c: { // br
				const depth = r.uleb32();
				recordBranchToFrame(depth);
				unreachable = true;
				break;
			}
			case 0x0d: { // br_if
				const depth = r.uleb32();
				const cond = pop();
				if (!unreachable) {
					// On branch-taken (cond != 0), record branch; on fallthrough (cond == 0), apply factsOnZero!
					recordBranchToFrame(depth);
					if (cond.k === "cond") {
						for (const f of cond.factsOnZero) {
							if (f.f === "epoch_eq") chargeWork(nLocals);
							applyFact(proven, f, locals);
						}
					}
				}
				break;
			}
			case 0x0e: { // br_table
				const n = r.uleb32();
				pop();
				for (let i = 0; i <= n; i++) {
					const depth = r.uleb32();
					recordBranchToFrame(depth);
				}
				unreachable = true;
				break;
			}
			case 0x0f: // return
				unreachable = true;
				break;
			case 0x10: { // call
				const fidx = r.uleb32();
				if (fidx >= ctx.nTotalFuncs) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid call target ${fidx}`);
				const tidx = fidx < ctx.nImpFuncs ? ctx.impFuncTypes[fidx]! : ctx.defFuncTypes[fidx - ctx.nImpFuncs]!;
				const cft = ctx.types[tidx]!;
				const args: SymVal[] = new Array(cft.params.length);
				for (let i = cft.params.length - 1; i >= 0; i--) args[i] = pop();

				if (fidx < ctx.nImpFuncs) {
					// Imported kernel/host function!
					invalidateAllHard();
					mustBumpEpochStep = 1;
					if (fidx === ctx.fFault && args.length === 2) {
						const vaArg = args[0]!;
						const wArg = args[1]!;
						const vaId = extractVaId(vaArg) ?? nextVaId++;
						const write = wArg.k === "const" && wArg.v !== 0n;
						addUniq(proven.vaLt4G, vaId);
						push({ k: "pt_pfn", vaId, write, nonZero: true, faultEpoch });
					} else {
						for (let i = 0; i < cft.results.length; i++) push(UNK);
					}
				} else if (ctx.faultWrappers.has(fidx)) {
					// Verified fault wrapper: calls env.kw_uk_mmu_fault(va, write), bumps gMmuEpoch, returns non-zero PFN!
					const vaArg = args[0]!;
					const wArg = args[1]!;
					const vaId = extractVaId(vaArg) ?? nextVaId++;
					const write = wArg.k === "const" && wArg.v !== 0n;
					invalidateAllHard();
					addUniq(proven.vaLt4G, vaId);
					push({ k: "pt_pfn", vaId, write, nonZero: true, faultEpoch });
				} else if (ctx.xlateHelpers.has(fidx)) {
					// Verified single-page translation helper (`f_xlate_r` / `f_xlate_w`):
					// may fault into kernel (so markEpochPending!), returns a fresh verified 1-byte PA!
					const isWrite = ctx.xlateHelpers.get(fidx)!;
					markEpochPending();
					const vaId = nextVaId++;
					addUniq(proven.vaLt4G, vaId);
					push({ k: "pa", vaId, write: isWrite, nonZero: true, faultEpoch });
				} else if (ctx.leafNoKernel[fidx - ctx.nImpFuncs]) {
					// Pure leaf (no imports, no indirect calls, no mem0): keeps all PBs & proven state intact!
					for (let i = 0; i < cft.results.length; i++) push(UNK);
				} else {
					// Non-leaf defined function: transition valid PBs to epoch_pending!
					markEpochPending();
					for (let i = 0; i < cft.results.length; i++) push(UNK);
				}
				break;
			}
			case 0x11: { // call_indirect
				const tidx = r.uleb32();
				const tableIdx = r.uleb32();
				if (tidx >= ctx.types.length) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid call_indirect type ${tidx}`);
				if (tableIdx >= ctx.nTables) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid table index ${tableIdx}`);
				const cft = ctx.types[tidx]!;
				pop(); // index
				popN(cft.params.length);
				markEpochPending();
				for (let i = 0; i < cft.results.length; i++) push(UNK);
				break;
			}
			case 0x12: { // return_call
				const fidx = r.uleb32();
				if (fidx >= ctx.nTotalFuncs) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid return_call target ${fidx}`);
				if (fidx < ctx.nImpFuncs && !prevJustBumped) {
					throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: return_call to import ${fidx} not preceded by g_mmu_epoch += 1`);
				}
				unreachable = true;
				break;
			}
			case 0x13: { // return_call_indirect
				const tidx = r.uleb32();
				const tableIdx = r.uleb32();
				if (tidx >= ctx.types.length || tableIdx >= ctx.nTables) {
					throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid return_call_indirect`);
				}
				unreachable = true;
				break;
			}
			case 0x1a: // drop
				pop();
				break;
			case 0x1b:
			case 0x1c: { // select / select t*
				if (c === 0x1c) {
					const nt = r.uleb32();
					r.take(nt);
				}
				const cond = pop();
				const v2 = pop(); // chosen when cond == 0
				const v1 = pop(); // chosen when cond != 0
				// Recognize emitGroupInit: select(0i64, pa | pa_const_off | pfn_shl, bad_cond)
				const candInfo: { vaId: number; write: boolean; nonZero: boolean; fixedOff: number | null } | undefined =
					(v2.k === "pa" && v2.faultEpoch === faultEpoch)
						? { vaId: v2.vaId, write: v2.write, nonZero: v2.nonZero, fixedOff: null }
						: (v2.k === "pa_const_off" && v2.faultEpoch === faultEpoch)
							? { vaId: v2.vaId, write: v2.write, nonZero: v2.nonZero, fixedOff: v2.off }
							: (v2.k === "pfn_shl" && v2.faultEpoch === faultEpoch && getMap(proven.staticOffK, proven.staticOffV, v2.vaId) === 0)
								? { vaId: v2.vaId, write: v2.write, nonZero: v2.nonZero, fixedOff: 0 }
								: undefined;
				if (v1.k === "const" && v1.v === 0n && candInfo && cond.k === "cond") {
					// Check what `cond == 0` proves about `candInfo.vaId`!
					let pfnOk = candInfo.nonZero;
					let lt4g = hasArr(proven.vaLt4G, candInfo.vaId);
					let maxSz = candInfo.fixedOff !== null
						? (PAGE_SIZE - candInfo.fixedOff)
						: (getMap(proven.maxSizeK, proven.maxSizeV, candInfo.vaId) ?? 1);
					for (const f of cond.factsOnZero) {
						if (f.f === "pfn_nz" && f.vaId === candInfo.vaId && (!candInfo.write || f.write)) pfnOk = true;
						if (f.f === "va_lt4g" && f.vaId === candInfo.vaId) lt4g = true;
						if (f.f === "max_size" && f.vaId === candInfo.vaId && candInfo.fixedOff === null && f.maxSize > maxSz) maxSz = f.maxSize;
					}
					if (pfnOk && lt4g && maxSz >= 1) {
						const span = Math.min(maxSz, PAGE_SIZE);
						const se = findSavedEpochLocal();
						push({
							k: "pb",
							write: candInfo.write,
							span,
							srcLoc: -1,
							srcVer: -1,
							state: "valid",
							savedEpochLoc: se.loc,
							pbEpochTag: se.tag,
						});
						break;
					}
				}
				push(UNK);
				break;
			}
			case 0x20: { // local.get
				const idx = r.uleb32();
				if (idx >= nLocals) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid local.get ${idx}`);
				const ls = locals[idx]!;
				if (ls.val.k === "pb") {
					push({ ...ls.val, srcLoc: idx, srcVer: ls.ver });
				} else if (ls.val.k === "saved_epoch") {
					push({ ...ls.val, loc: idx, locVer: ls.ver });
				} else if (ls.val.k === "unk") {
					push({ k: "va_sum", vaId: ls.vaId, baseId: ls.vaId });
				} else if (ls.val.k === "const") {
					push({ k: "const", v: ls.val.v, vaId: ls.vaId });
				} else if (ls.val.k === "mem_base_plus") {
					push({ k: "mem_base_plus", off: ls.val.off, vaId: ls.vaId });
				} else {
					push(ls.val);
				}
				break;
			}
			case 0x21:
			case 0x22: { // local.set / local.tee
				const idx = r.uleb32();
				if (idx >= nLocals) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid local.set/tee ${idx}`);
				const v = pop();
				// If a non-epoch value is written to a local that held `saved_epoch` at any enclosing frame entry
				// (block/if/try/try_table OR loop), mark that local tainted so catch-target recovery (including
				// try_table catches targeting a loop header) can never restore `saved_epoch` for it!
				if (hasSavedEpoch && v.k !== "epoch") {
					chargeWork(frames.length);
					for (let fi = 0; fi < frames.length; fi++) {
						const fr = frames[fi]!;
						if (fr.entrySavedEpochs && fr.entrySavedEpochs[idx]?.val.k === "saved_epoch") {
							if (!fr.taintedEpochLocals) fr.taintedEpochLocals = new Set();
							fr.taintedEpochLocals.add(idx);
						}
						if (fr.kind === "loop" && fr.loopEntryLocals![idx]!.val.k === "saved_epoch") {
							if (!fr.taintedEpochLocals) fr.taintedEpochLocals = new Set();
							fr.taintedEpochLocals.add(idx);
							if (fr.isCatchTarget) {
								fr.loopEntryLocals![idx] = { val: UNK, vaId: nextVaId++, ver: fr.loopEntryLocals![idx]!.ver + 1 };
								fr.loopBackedgeDegraded = true;
							}
						}
					}
				}
				const topFrame = frames[frames.length - 1]!;
				if (topFrame.kind === "if" && !topFrame.hasElse && topFrame.ifClampLocal !== undefined) {
					if (idx === topFrame.ifClampLocal) {
						const rhsLoc = topFrame.ifClampRhsLocal!;
						const matchesRhs =
							rhsLoc >= 0 &&
							locals[rhsLoc]!.ver === topFrame.ifClampRhsVer &&
							locals[idx]!.ver === topFrame.ifClampLhsVer &&
							(extractVaId(v) === topFrame.ifClampRhsVaId || v === locals[rhsLoc]!.val);
						topFrame.ifClampValid = matchesRhs;
					} else if (idx === topFrame.ifClampRhsLocal) {
						topFrame.ifClampValid = false;
					}
				}
				const newVaId = extractVaId(v) ?? nextVaId++;
				const nextVer = locals[idx]!.ver + 1;
				delArr(proven.pbNz, idx);
				let stored: SymVal = v;
				if (v.k === "epoch") {
					hasSavedEpoch = true;
					lastSavedEpochLoc = idx;
					chargeWork(nLocals);
					const newTag = epochTag++;
					stored = { k: "saved_epoch", loc: idx, locVer: nextVer, tag: newTag };
					// Any PB already `valid` right now (never `epoch_pending`!) was validated with
					// zero intervening faults, so its epoch equals `newTag`.
					for (let j = 0; j < nLocals; j++) {
						const ls = locals[j]!;
						if (ls.val.k === "pb" && ls.val.state === "valid" && ls.val.savedEpochLoc === idx) {
							locals[j] = { ...ls, val: { ...ls.val, pbEpochTag: newTag } };
						}
					}
				} else if (v.k === "pb") {
					stored = { ...v, srcLoc: idx, srcVer: nextVer };
				} else if (v.k === "mem_base_plus") {
					proveStaticAddress(newVaId, v.off);
					stored = { k: "mem_base_plus", off: v.off, vaId: newVaId };
				} else if (v.k === "const") {
					if (localTypes[idx] === VAL_I64 && isStaticAddress(v.v)) proveStaticAddress(newVaId, v.v);
					stored = { k: "const", v: v.v, vaId: newVaId };
				} else if (v.k === "saved_epoch") {
					stored = { k: "saved_epoch", loc: idx, locVer: nextVer, tag: v.tag };
				} else if (
					v.k !== "va_sum" &&
					v.k !== "va32" &&
					!(v.k === "va_off" && localTypes[idx] === VAL_I32) &&
					v.k !== "pt_pfn" &&
					v.k !== "chunk_bound"
				) {
					// Normalize stack-only intermediates (va_or_base, va_minus1, i64 va_off, etc.) to UNK
					// so subsequent `local.get` yields a clean `va_sum` with `vaId = newVaId`.
					stored = UNK;
				}
				locals[idx] = { val: stored, vaId: newVaId, ver: nextVer };
				if (c === 0x22) {
					if (stored.k === "pb") push({ ...stored, srcLoc: idx, srcVer: nextVer });
					else if (stored.k === "saved_epoch") push({ ...stored, loc: idx, locVer: nextVer });
					else if (stored.k === "unk") push({ k: "va_sum", vaId: newVaId, baseId: newVaId });
					else push(stored);
				}
				break;
			}
			case 0x23: { // global.get
				const gidx = r.uleb32();
				if (gidx >= ctx.nTotalGlobals) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid global.get ${gidx}`);
				if (gidx === ctx.gMmuEpoch) {
					push({ k: "epoch" });
				} else if (gidx === ctx.gMemoryBase) {
					push({ k: "mem_base_plus", off: 0n });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x24: { // global.set
				const gidx = r.uleb32();
				if (gidx >= ctx.nTotalGlobals) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid global.set ${gidx}`);
				const v = pop();
				if (ctx.gTlsSet.has(gidx)) {
					throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: forbidden global.set on env.kw_uk_tls`);
				}
				if (gidx === ctx.gMmuEpoch) {
					if (!unreachable && v.k !== "epoch_plus1") {
						throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: forbidden non-increment global.set on g_mmu_epoch`);
					}
					justBumpedEpoch = true;
				}
				break;
			}
			case 0x25: { // table.get
				const t = r.uleb32();
				if (t >= ctx.nTables) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid table.get ${t}`);
				pop();
				push(UNK);
				break;
			}
			case 0x26: { // table.set
				const t = r.uleb32();
				if (t >= ctx.nTables) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid table.set ${t}`);
				pop();
				pop();
				break;
			}
			case 0x3f: { // memory.size
				const m = r.uleb32();
				if (m > 1) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid memory.size ${m}`);
				push(UNK);
				break;
			}
			case 0x40: // memory.grow
				throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: forbidden memory.grow in MMU guest`);
			case 0x41: // i32.const
				push(makeConst(r.sleb32()));
				break;
			case 0x42: // i64.const
				push(makeConst64(r.sleb64()));
				break;
			case 0x43: r.take(4); push(UNK); break;
			case 0x44: r.take(8); push(UNK); break;
			case 0xd0: r.byte(); push(UNK); break; // ref.null
			case 0xd1: pop(); push(UNK); break; // ref.is_null
			case 0xd2: { // ref.func
				const f = r.uleb32();
				if (f < ctx.nImpFuncs || f >= ctx.nTotalFuncs) {
					throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: ref.func ${f} targets imported/invalid function`);
				}
				push(UNK);
				break;
			}
			// ---- Comparisons & condition combinators ----
			case 0x45: { // i32.eqz
				const a = pop();
				if (a.k === "const") {
					push({ k: "const", v: a.v === 0n ? 1n : 0n });
				} else if (a.k === "pt_pfn") {
					push({ k: "cond", factsOnZero: [{ f: "pfn_nz", vaId: a.vaId, write: a.write }], factsOnNonZero: [] });
				} else if (a.k === "cond") {
					push({ k: "cond", factsOnZero: a.factsOnNonZero, factsOnNonZero: a.factsOnZero });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x50: { // i64.eqz
				const a = pop();
				if (a.k === "const") {
					push({ k: "const", v: a.v === 0n ? 1n : 0n });
				} else if (a.k === "pb" && a.srcLoc >= 0 && locals[a.srcLoc]?.ver === a.srcVer) {
					push({
						k: "cond",
						factsOnZero: [{ f: "pb_nz", loc: a.srcLoc, ver: a.srcVer }],
						factsOnNonZero: [{ f: "pb_zero", loc: a.srcLoc, ver: a.srcVer }],
					});
				} else if (a.k === "va_hi") {
					push({ k: "cond", factsOnZero: [], factsOnNonZero: [{ f: "va_lt4g", vaId: a.vaId }] });
				} else if (a.k === "va_hi_sum") {
					push({ k: "cond", factsOnZero: [], factsOnNonZero: [{ f: "va_lt4g", vaId: a.vaId }] });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x52: { // i64.ne
				const b = pop();
				const a = pop();
				if (a.k === "epoch" && b.k === "saved_epoch" && b.loc >= 0 && locals[b.loc]?.ver === b.locVer) {
					push({ k: "cond", factsOnZero: [{ f: "epoch_eq", savedLoc: b.loc, savedVer: b.locVer, savedTag: b.tag }], factsOnNonZero: [] });
					break;
				}
				push(UNK);
				break;
			}
			case 0x4b: { // i32.gt_u: a > b
				const b = pop();
				const a = pop();
				if (a.k === "va_off" && b.k === "const" && b.v >= 0n && b.v < BigInt(PAGE_SIZE)) {
					// !(off > K) => off <= K => maxSize = 4096 - K
					const maxSize = PAGE_SIZE - Number(b.v);
					push({ k: "cond", factsOnZero: [{ f: "max_size", vaId: a.vaId, maxSize }], factsOnNonZero: [] });
				} else if (a.k === "chunk_bound") {
					// chunk > len -> clamp chunk to len inside `if`!
					const lhsLoc = findLocalWithVal(locals, a);
					const rhsLoc = findLocalWithVal(locals, b);
					if (lhsLoc >= 0 && rhsLoc >= 0) {
						push({
							k: "cond",
							factsOnZero: [],
							factsOnNonZero: [{ f: "chunk_min", lhsLoc, lhsVer: locals[lhsLoc]!.ver, rhsLoc, rhsVer: locals[rhsLoc]!.ver }],
						});
						break;
					}
					push(UNK);
				} else {
					push(UNK);
				}
				break;
			}
			case 0x4d: { // i32.le_u: a <= b
				const b = pop();
				const a = pop();
				if (a.k === "va_off" && b.k === "const" && b.v >= 0n && b.v < BigInt(PAGE_SIZE)) {
					const maxSize = PAGE_SIZE - Number(b.v);
					push({ k: "cond", factsOnZero: [], factsOnNonZero: [{ f: "max_size", vaId: a.vaId, maxSize }] });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x54: { // i64.lt_u: a < b
				const b = pop();
				const a = pop();
				if (b.k === "chunk_bound") {
					// other < chunk -> clamp chunk to other inside `if`!
					const lhsLoc = findLocalWithVal(locals, b);
					const rhsLoc = findLocalWithVal(locals, a);
					if (lhsLoc >= 0 && rhsLoc >= 0) {
						push({
							k: "cond",
							factsOnZero: [],
							factsOnNonZero: [{ f: "chunk_min", lhsLoc, lhsVer: locals[lhsLoc]!.ver, rhsLoc, rhsVer: locals[rhsLoc]!.ver }],
						});
						break;
					}
				}
				push(UNK);
				break;
			}
			case 0x56: { // i64.gt_u: a > b
				const b = pop();
				const a = pop();
				if (a.k === "chunk_bound") {
					const lhsLoc = findLocalWithVal(locals, a);
					const rhsLoc = findLocalWithVal(locals, b);
					if (lhsLoc >= 0 && rhsLoc >= 0) {
						push({
							k: "cond",
							factsOnZero: [],
							factsOnNonZero: [{ f: "chunk_min", lhsLoc, lhsVer: locals[lhsLoc]!.ver, rhsLoc, rhsVer: locals[rhsLoc]!.ver }],
						});
						break;
					}
				}
				push(UNK);
				break;
			}
			// ---- Integer ALU tracked for MMU address arithmetic ----
			case 0x6a: { // i32.add
				const b = pop();
				const a = pop();
				if (a.k === "va_off" && b.k === "const" && b.v > 0n && b.v < BigInt(PAGE_SIZE)) {
					push({ k: "off_plus", vaId: a.vaId, addend: Number(b.v) });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x6b: { // i32.sub
				const b = pop();
				const a = pop();
				if (a.k === "const" && a.v === BigInt(PAGE_SIZE) && b.k === "va_off") {
					push({ k: "chunk_bound", vaIds: [b.vaId], backVaIds: [] });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x71: { // i32.and
				const b = pop();
				const a = pop();
				if (a.k === "va32" && b.k === "const" && (b.v & 0xffff_ffffn) === BigInt(PAGE_MASK)) {
					push({ k: "va_off", vaId: a.vaId });
				} else if (a.k === "cond" && b.k === "cond") {
					push({
						k: "cond",
						factsOnZero: [],
						factsOnNonZero: [...a.factsOnNonZero, ...b.factsOnNonZero],
					});
				} else {
					push(UNK);
				}
				break;
			}
			case 0x72: { // i32.or
				const b = pop();
				const a = pop();
				const zA = factsWhenZero(a);
				const zB = factsWhenZero(b);
				if (zA.length || zB.length) {
					push({ k: "cond", factsOnZero: [...zA, ...zB], factsOnNonZero: [] });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x74: { // i32.shl
				const b = pop();
				const a = pop();
				if (a.k === "vpn_shift" && b.k === "const" && b.v === 2n) {
					push({ k: "vpn_off", vaId: a.vaId });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x76: { // i32.shr_u
				const b = pop();
				const a = pop();
				if (a.k === "va32" && b.k === "const" && b.v === 12n) {
					push({ k: "vpn_shift", vaId: a.vaId });
				} else if (a.k === "off_plus" && b.k === "const" && b.v === 12n) {
					// ((off + addend) >> 12) == 0  <=>  off + addend < 4096  <=>  off + (addend + 1) <= 4096!
					push({ k: "cond", factsOnZero: [{ f: "max_size", vaId: a.vaId, maxSize: a.addend + 1 }], factsOnNonZero: [] });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x7c: { // i64.add
				const b = pop();
				const a = pop();
				if (a.k === "epoch" && b.k === "const" && b.v === 1n) {
					push({ k: "epoch_plus1" });
				} else if (a.k === "const" && a.vaId === undefined && b.k === "const") {
					push({ k: "const", v: BigInt.asIntN(64, a.v + b.v) });
				} else if (a.k === "mem_base_plus" && b.k === "const" && b.v >= 0n && a.off + b.v < MAX_STATIC_FAST_OFFSET) {
					push({ k: "mem_base_plus", off: a.off + b.v });
				} else if (a.k === "va_minus1_off" && b.k === "const" && b.v === 1n) {
					// ((va - 1) & 0xfff) + 1 => back-chunk bound for va!
					push({ k: "chunk_bound", vaIds: [], backVaIds: [a.vaId] });
				} else if (b.k === "const" && b.v > 0n && b.v < 0x1_0000_0000n) {
					const aId = extractVaId(a);
					if (aId !== undefined) push({ k: "va_sum", vaId: nextVaId++, baseId: aId });
					else push(UNK);
				} else {
					push(UNK);
				}
				break;
			}
			case 0x7d: { // i64.sub
				const b = pop();
				const a = pop();
				const aId = extractVaId(a);
				if (a.k === "const" && a.v === BigInt(PAGE_SIZE) && b.k === "va_off") {
					push({ k: "chunk_bound", vaIds: [b.vaId], backVaIds: [] });
				} else if (aId !== undefined && b.k === "const" && b.v === 1n) {
					push({ k: "va_minus1", vaId: aId });
				} else if (aId !== undefined && b.k === "chunk_bound" && b.backVaIds.includes(aId)) {
					// tmp_va = va_end - chunk where chunk <= ((va_end - 1) & 0xfff) + 1!
					const newId = nextVaId++;
					b.vaIds.push(newId);
					push({ k: "va_sum", vaId: newId, baseId: newId });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x83: { // i64.and
				const b = pop();
				const a = pop();
				const aId = extractVaId(a);
				if (aId !== undefined && b.k === "const" && b.v === BigInt(PAGE_MASK)) {
					push({ k: "va_off", vaId: aId });
				} else if (a.k === "va_minus1" && b.k === "const" && b.v === BigInt(PAGE_MASK)) {
					push({ k: "va_minus1_off", vaId: a.vaId });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x84: { // i64.or
				const b = pop();
				const a = pop();
				if (a.k === "pfn_shl" && b.k === "va_off" && a.vaId === b.vaId) {
					push({ k: "pa", vaId: a.vaId, write: a.write, nonZero: a.nonZero, faultEpoch: a.faultEpoch });
				} else if (a.k === "pfn_shl" && b.k === "const" && b.v >= 0n && b.v < BigInt(PAGE_SIZE)) {
					// Static same-page PB init: (u64(pfn) << 12) | page_off
					push({ k: "pa_const_off", vaId: a.vaId, write: a.write, nonZero: a.nonZero, off: Number(b.v), faultEpoch: a.faultEpoch });
				} else {
					const aBase = a.k === "va_sum" ? a.baseId : undefined;
					const bBase = b.k === "va_sum" ? b.baseId : undefined;
					const aId = extractVaId(a);
					const bId = extractVaId(b);
					if (a.k === "va_sum" && aBase !== undefined && bId !== undefined && aBase === bId) {
						push({ k: "va_or_base", vaId: a.vaId, baseId: aBase });
					} else if (b.k === "va_sum" && bBase !== undefined && aId !== undefined && bBase === aId) {
						push({ k: "va_or_base", vaId: b.vaId, baseId: bBase });
					} else {
						push(UNK);
					}
				}
				break;
			}
			case 0x86: { // i64.shl
				const b = pop();
				const a = pop();
				if (a.k === "pt_pfn" && b.k === "const" && b.v === 12n) {
					push({ k: "pfn_shl", vaId: a.vaId, write: a.write, nonZero: a.nonZero, faultEpoch: a.faultEpoch });
				} else {
					push(UNK);
				}
				break;
			}
			case 0x88: { // i64.shr_u
				const b = pop();
				const a = pop();
				if (b.k === "const" && b.v === 32n) {
					if (a.k === "va_or_base") push({ k: "va_hi_sum", vaId: a.vaId, baseId: a.baseId });
					else {
						const aId = extractVaId(a);
						if (aId !== undefined) push({ k: "va_hi", vaId: aId });
						else push(UNK);
					}
				} else {
					push(UNK);
				}
				break;
			}
			case 0xa7: { // i32.wrap_i64
				const a = pop();
				if (a.k === "mem_base_plus") {
					const id = a.vaId ?? nextVaId++;
					proveStaticAddress(id, a.off);
					push({ k: "va32", vaId: id });
				} else if (a.k === "const" && a.vaId === undefined && isStaticAddress(a.v)) {
					// (That a local is constant may be known in this branch only: `local.set` proved what is always so.)
					const id = nextVaId++;
					proveStaticAddress(id, a.v);
					push({ k: "va32", vaId: id });
				} else if (a.k === "va_hi") {
					push({ k: "cond", factsOnZero: [{ f: "va_lt4g", vaId: a.vaId }], factsOnNonZero: [] });
				} else if (a.k === "va_hi_sum") {
					push({ k: "cond", factsOnZero: [{ f: "va_lt4g", vaId: a.vaId }], factsOnNonZero: [] });
				} else {
					const aId = extractVaId(a);
					if (aId !== undefined) push({ k: "va32", vaId: aId });
					else push(UNK);
				}
				break;
			}
			case 0xad: { // i64.extend_i32_u
				const a = pop();
				if (a.k === "pt_pfn" || a.k === "va_off" || a.k === "chunk_bound") {
					push(a);
				} else {
					push(UNK);
				}
				break;
			}
			case 0xfc: {
				const sub = r.uleb32();
				if (sub <= 7) { // saturating trunc
					pop();
					push(UNK);
				} else if (sub === 8) { // memory.init
					const segIdx = r.uleb32();
					const memIdx = r.byte();
					if (segIdx >= ctx.nDataSegs) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid data seg ${segIdx}`);
					if (memIdx !== 0) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: forbidden memory.init into memory ${memIdx}`);
					const len = pop();
					pop(); // src_off
					const dstPa = pop();
					verifyChunkPa(dstPa, true, len, "memory.init");
				} else if (sub === 9) { // data.drop
					const segIdx = r.uleb32();
					if (segIdx >= ctx.nDataSegs) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid data.drop ${segIdx}`);
				} else if (sub === 10) { // memory.copy
					const dstMem = r.byte();
					const srcMem = r.byte();
					if (dstMem !== 0 || srcMem !== 0) {
						throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: forbidden memory.copy dst=${dstMem} src=${srcMem}`);
					}
					const len = pop();
					const srcPa = pop();
					const dstPa = pop();
					verifyChunkPa(dstPa, true, len, "memory.copy dst");
					verifyChunkPa(srcPa, false, len, "memory.copy src");
				} else if (sub === 11) { // memory.fill
					const memIdx = r.byte();
					if (memIdx !== 0) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: forbidden memory.fill into memory ${memIdx}`);
					const len = pop();
					pop(); // val
					const dstPa = pop();
					verifyChunkPa(dstPa, true, len, "memory.fill");
				} else if (sub === 12) { // table.init
					const elemIdx = r.uleb32();
					const tabIdx = r.uleb32();
					if (elemIdx >= ctx.nElemSegs || tabIdx >= ctx.nTables) {
						throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid table.init`);
					}
					popN(3);
				} else if (sub === 13) { // elem.drop
					const elemIdx = r.uleb32();
					if (elemIdx >= ctx.nElemSegs) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid elem.drop`);
				} else if (sub === 14) { // table.copy
					const d = r.uleb32();
					const s = r.uleb32();
					if (d >= ctx.nTables || s >= ctx.nTables) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid table.copy`);
					popN(3);
				} else if (sub === 15) { // table.grow
					throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: forbidden table.grow in MMU guest`);
				} else if (sub === 16) { // table.size
					const t = r.uleb32();
					if (t >= ctx.nTables) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid table.size`);
					push(UNK);
				} else if (sub === 17) { // table.fill
					const t = r.uleb32();
					if (t >= ctx.nTables) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid table.fill`);
					popN(3);
				} else {
					throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: unknown 0xfc subop ${sub}`);
				}
				break;
			}
			case 0xfd: {
				const sub = r.uleb32();
				const smi = simdMemInfo(sub);
				if (smi) {
					const ma = readMemArg(r);
					if (smi.isLane) r.byte();
					if (ma.memIdx !== 0) {
						throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: forbidden SIMD access to memory ${ma.memIdx}`);
					}
					if (smi.isWrite || smi.isLane) pop(); // v128 val/vec
					const addr = pop();
					verifyMem0ScalarOrSimd(addr, smi.isWrite, smi.size, ma.offset, `simd(0xfd ${sub})`);
					if (!smi.isWrite) push(UNK);
				} else if (sub === 12) { // v128.const
					r.take(16);
					push(UNK);
				} else if (sub === 13) { // i8x16.shuffle
					r.take(16);
					popN(2);
					push(UNK);
				} else if (sub >= 21 && sub <= 34) { // extract/replace lane
					r.byte();
					// Exact Wasm SIMD128 replace_lane opcodes: 23 (i8x16), 26 (i16x8), 28 (i32x4), 30 (i64x2), 32 (f32x4), 34 (f64x2).
					if (sub === 23 || sub === 26 || sub === 28 || sub === 30 || sub === 32 || sub === 34) {
						popN(2); // replace_lane
					} else {
						pop(); // extract_lane
					}
					push(UNK);
				} else {
					applySimdNonMemStack(sub, pop, push, funcIdx, opPos);
				}
				break;
			}
			case 0xfe: {
				const sub = r.uleb32();
				const aoi = atomicOpInfo(sub);
				if (!aoi) throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: unknown atomic subop 0xfe ${sub}`);
				if (sub === 0x03) {
					r.byte(); // atomic.fence
				} else {
					const ma = readMemArg(r);
					if (ma.memIdx !== 0) {
						throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: forbidden atomic on memory ${ma.memIdx}`);
					}
					// Pop value args before address (addr is deepest!)
					for (let i = 0; i < aoi.pops - 1; i++) pop();
					const addr = pop();
					verifyMem0Atomic(addr, aoi.isWrite, ma.offset, sub);
					for (let i = 0; i < aoi.pushes; i++) push(UNK);
				}
				break;
			}
			default: {
				const smi = scalarMemInfo(c);
				if (smi) {
					const ma = readMemArg(r);
					if (ma.memIdx === 1) {
						// Only i32.load at offset 0 (pt_read) or 0x400000 (pt_write) allowed on memory 1!
						if (c !== 0x28) {
							throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: forbidden opcode 0x${c.toString(16)} on memory 1 (pt)`);
						}
						if (ma.offset !== 0n && ma.offset !== BigInt(PT_WRITE_OFFSET)) {
							throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: invalid pt load offset ${ma.offset}`);
						}
						const idxVal = pop();
						if (idxVal.k === "vpn_off") {
							push({
								k: "pt_pfn",
								vaId: idxVal.vaId,
								write: ma.offset === BigInt(PT_WRITE_OFFSET),
								nonZero: false,
								faultEpoch,
							});
						} else {
							// Reading pt at an arbitrary address does not leak memory 0, just produces UNK (cannot be used as PA!)
							push(UNK);
						}
						break;
					}
					// Memory 0 load or store!
					if (smi.isWrite) pop(); // value
					let addr = pop();
					// Support static fast path: `pfn_shl` directly with `memarg.offset = staticOff` (baked off is 0)!
					if (addr.k === "pfn_shl") {
						const expectedOff = getMap(proven.staticOffK, proven.staticOffV, addr.vaId);
						if (expectedOff !== undefined && ma.offset === BigInt(expectedOff)) {
							addr = { k: "pa_const_off", vaId: addr.vaId, write: addr.write, nonZero: addr.nonZero, off: 0, faultEpoch: addr.faultEpoch };
						}
					}
					verifyMem0ScalarOrSimd(addr, smi.isWrite, smi.size, ma.offset, `op(0x${c.toString(16)})`);
					if (!smi.isWrite) push(UNK);
					break;
				}
				// Remaining numeric unary/binary ops (0x46..0xc4)
				if (isBinaryNumeric(c)) {
					popN(2);
					push(UNK);
				} else if (isUnaryNumeric(c)) {
					pop();
					push(UNK);
				} else {
					throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: unsupported opcode 0x${c.toString(16)}`);
				}
				break;
			}
		}
	}
	void codeStart;
}

/** Whether a constant is an address below 4 GiB. */
function isStaticAddress(v: bigint): boolean {
	return v >= 0n && v < 0x1_0000_0000n;
}

function extractVaId(v: SymVal): number | undefined {
	if (v.k === "va_sum") return v.vaId;
	if (v.k === "const") return v.vaId;
	if (v.k === "mem_base_plus") return v.vaId;
	return undefined;
}

function findLocalWithVal(locals: LocalSlot[], target: SymVal): number {
	const tVaId = (target.k === "va_sum" && target.vaId === target.baseId)
		? target.vaId
		: (target.k === "const" && target.vaId !== undefined ? target.vaId : undefined);
	for (let i = 0; i < locals.length; i++) {
		const ls = locals[i]!;
		if (ls.val === target) return i;
		if (tVaId !== undefined && ls.vaId === tVaId) return i;
	}
	return -1;
}

function factsWhenZero(v: SymVal): Fact[] {
	if (v.k === "cond") return v.factsOnZero;
	return [];
}

function isBinaryNumeric(c: number): boolean {
	return (c >= 0x46 && c <= 0x4f) || (c >= 0x51 && c <= 0x66) ||
		(c >= 0x6a && c <= 0x78) || (c >= 0x7c && c <= 0x8a) ||
		(c >= 0x92 && c <= 0x98) || (c >= 0xa0 && c <= 0xa6);
}

function isUnaryNumeric(c: number): boolean {
	return c === 0x45 || c === 0x50 || (c >= 0x67 && c <= 0x69) ||
		(c >= 0x79 && c <= 0x7b) || (c >= 0x8b && c <= 0x91) ||
		(c >= 0x99 && c <= 0x9f) || (c >= 0xa7 && c <= 0xc4);
}

/**
 * Exact V8/spec operand pop-count table for all non-memory, non-immediate 0xfd SIMD128 + Relaxed SIMD opcodes (0..275).
 * Value 0 means the opcode is handled separately (mem/const/shuffle/lane) or reserved/unknown (rejected).
 */
const SIMD_NON_MEM_ARITY = new Uint8Array([
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
	1, 1, 1, 1, 1, 2, 2, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 2, 2, 2, 2, 1, 2, 1, 1, 1, 1,
	1, 1, 2, 1, 1, 2, 2, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 0, 2, 2, 2, 2, 2,
	1, 1, 0, 1, 1, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 0, 0, 2, 0, 0, 0, 2, 2, 2, 2, 2, 2, 0, 2, 2, 2, 2,
	1, 1, 0, 1, 1, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 0, 0, 2, 0, 0, 0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	1, 1, 0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1,
	2, 1, 1, 1, 1, 3, 3, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, 3,
]);

/** Stack effect for non-memory SIMD 0xfd instructions (standard Wasm SIMD128 + relaxed SIMD). */
function applySimdNonMemStack(
	sub: number,
	pop: () => SymVal,
	push: (v: SymVal) => void,
	funcIdx: number,
	opPos: number,
): void {
	const arity = sub < SIMD_NON_MEM_ARITY.length ? SIMD_NON_MEM_ARITY[sub]! : 0;
	if (arity === 0) {
		throw new MmuVerifyError(`fn ${funcIdx} @${opPos}: unknown SIMD subop 0xfd ${sub}`);
	}
	for (let i = 0; i < arity; i++) pop();
	push(UNK);
}

/**
 * Strictly verify an untrusted Wasm64 MMU guest module binary BEFORE `WebAssembly.compile()`.
 * Throws `MmuVerifyError` on any violation.
 */
export function verifyMmuModule(bytes: Uint8Array): MmuVerifyResult {
	if (bytes.length < 8 ||
		bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d ||
		bytes[4] !== 0x01 || bytes[5] !== 0x00 || bytes[6] !== 0x00 || bytes[7] !== 0x00) {
		throw new MmuVerifyError("invalid wasm magic/version");
	}

	const r = new Reader(bytes, 8, bytes.length);

	// Section order in standard Wasm (with EH Tag=13 between Memory=5 and Global=6, DataCount=12 between Element=9 and Code=10):
	const secRank = (id: number): number => {
		switch (id) {
			case 1: return 1; // type
			case 2: return 2; // import
			case 3: return 3; // function
			case 4: return 4; // table
			case 5: return 5; // memory
			case 13: return 6; // tag
			case 6: return 7; // global
			case 7: return 8; // export
			case 8: return 9; // start
			case 9: return 10; // element
			case 12: return 11; // datacount
			case 10: return 12; // code
			case 11: return 13; // data
			default: return -1;
		}
	};

	let lastRank = 0;
	let dylink: DylinkInfo | undefined;
	let mmuVersion = -1;

	const types: FuncType[] = [];
	const impFuncTypes: number[] = [];
	const defFuncTypes: number[] = [];
	const globalTypes: number[] = [];
	const globalMut: number[] = [];

	let fFault = -1;
	let fPreempt = -1;
	let gMemoryBase = -1;
	const gTlsSet = new Set<number>();
	const seenImports = new Set<string>();
	let nImpMemories = 0;
	let nImpGlobals = 0;
	let nDefGlobals = 0;
	let lastDefGlobalIsZeroMutI64 = false;
	let nTables = 0;
	let tableSize = 0;
	let nTags = 0;
	let nElemSegs = 0;
	let nDataSegs = 0;
	let declaredDataCount = -1;

	let codePayload: Uint8Array | undefined;
	let elemPayload: Uint8Array | undefined;
	let exportPayload: Uint8Array | undefined;

	// Pass 1: parse & validate all top-level sections
	while (!r.atEnd()) {
		const id = r.byte();
		const len = r.uleb32();
		const payload = r.take(len);

		if (id === 0) {
			const cr = new Reader(payload);
			const name = cr.name();
			const body = payload.subarray(cr.pos);
			if (name === "dylink.0") {
				dylink = parseDylink(body);
				if (!dylink) throw new MmuVerifyError("malformed dylink.0 section");
			} else if (name === MMU_SECTION_NAME) {
				if (body.length < 1) throw new MmuVerifyError("empty rekernel.mmu section");
				mmuVersion = body[0]!;
				if (mmuVersion !== MMU_VERIFY_ABI_VERSION) {
					throw new MmuVerifyError(`unsupported MMU ABI version ${mmuVersion} (expected ${MMU_VERIFY_ABI_VERSION})`);
				}
			}
			continue;
		}

		const rank = secRank(id);
		if (rank <= 0) throw new MmuVerifyError(`unknown section id ${id}`);
		if (rank <= lastRank) throw new MmuVerifyError(`out-of-order or duplicate section id ${id}`);
		lastRank = rank;

		const sr = new Reader(payload);
		switch (id) {
			case 1: { // type
				const n = sr.uleb32();
				for (let i = 0; i < n; i++) {
					if (sr.byte() !== 0x60) throw new MmuVerifyError("unsupported non-func type");
					const np = sr.uleb32();
					const params = sr.take(np);
					for (let j = 0; j < np; j++) if (!isValidValType(params[j]!)) throw new MmuVerifyError("invalid param valtype");
					const nr = sr.uleb32();
					const results = sr.take(nr);
					for (let j = 0; j < nr; j++) if (!isValidValType(results[j]!)) throw new MmuVerifyError("invalid result valtype");
					types.push({ params, results });
				}
				if (!sr.atEnd()) throw new MmuVerifyError("trailing bytes in type section");
				break;
			}
			case 2: { // import
				if (!dylink) throw new MmuVerifyError("missing dylink.0 before import section");
				const n = sr.uleb32();
				for (let i = 0; i < n; i++) {
					const mod = sr.name();
					const field = sr.name();
					const kind = sr.byte();
					const impKey = `${mod}\0${field}`;
					if (seenImports.has(impKey)) {
						throw new MmuVerifyError(`duplicate import ${mod}.${field}`);
					}
					seenImports.add(impKey);
					if (kind === 0) { // func
						const tidx = sr.uleb32();
						if (tidx >= types.length) throw new MmuVerifyError(`import func ${mod}.${field} invalid type ${tidx}`);
						const ft = types[tidx]!;
						// Never allow funcref/externref across host boundary
						for (const t of ft.params) if (!isNumericValType(t)) throw new MmuVerifyError(`import func ${mod}.${field} non-numeric param`);
						for (const t of ft.results) if (!isNumericValType(t)) throw new MmuVerifyError(`import func ${mod}.${field} non-numeric result`);

						if (mod !== "env") throw new MmuVerifyError(`forbidden function import module "${mod}.${field}"`);
						const fidx = impFuncTypes.length;
						if (field === "kw_uk_mmu_fault") {
							if (!sigMatches(ft, [VAL_I64, VAL_I32], [VAL_I32])) {
								throw new MmuVerifyError("env.kw_uk_mmu_fault has wrong signature");
							}
							fFault = fidx;
						} else if (field === "kw_uk_preempt") {
							if (!sigMatches(ft, [], []) && !sigMatches(ft, [], [VAL_I64]) && !sigMatches(ft, [], [VAL_I32])) {
								throw new MmuVerifyError("env.kw_uk_preempt has wrong signature");
							}
							fPreempt = fidx;
						} else if (
							field === "_start" ||
							field === "kw_resume" ||
							field === "kw_uk_trap" ||
							field === "kw_uk_yield" ||
							field === "kw_uk_program_ended" ||
							field === "kw_uk_usp" ||
							field === "kw_uk_mmu_fault_pfn" ||
							field === "__indirect_function_table"
						) {
							throw new MmuVerifyError(`forbidden kernel internal import env.${field}`);
						} else if (!isAllowedMmuEnvFunc(field) && !dylink.weak.has(field)) {
							throw new MmuVerifyError(`unauthorized function import env.${field}`);
						}
						impFuncTypes.push(tidx);
					} else if (kind === 1) { // table
						throw new MmuVerifyError(`forbidden table import ${mod}.${field} (MMU guests must use private internal table 0)`);
					} else if (kind === 2) { // memory
						const lflags = sr.byte();
						const min = sr.uleb64();
						const max = (lflags & 1) !== 0 ? sr.uleb64() : -1n;
						if (mod !== "env") throw new MmuVerifyError(`forbidden memory import ${mod}.${field}`);
						if (nImpMemories === 0) {
							if (field !== "memory" || lflags !== 0x07 || min < 1n) {
								throw new MmuVerifyError(`memory 0 must be env.memory (shared mem64), got ${field} flags=0x${lflags.toString(16)}`);
							}
						} else if (nImpMemories === 1) {
							if (field !== "pt" || lflags !== 0x03 || min !== BigInt(PT_MEM_PAGES) || max !== BigInt(PT_MEM_PAGES)) {
								throw new MmuVerifyError(`memory 1 must be env.pt (shared 128-page mem32), got ${field} flags=0x${lflags.toString(16)} ${min}..${max}`);
							}
						} else {
							throw new MmuVerifyError(`too many memory imports (${mod}.${field})`);
						}
						nImpMemories++;
					} else if (kind === 3) { // global
						const vt = sr.byte();
						const mut = sr.byte();
						if (mut !== 0 && mut !== 1) throw new MmuVerifyError("invalid global mutability");
						const gidx = nImpGlobals++;
						if (mod === "env") {
							if (!MMU_ALLOWED_ENV_GLOBALS.has(field)) {
								throw new MmuVerifyError(`unauthorized global import env.${field}`);
							}
							if (vt !== VAL_I64) throw new MmuVerifyError(`env.${field} must be i64`);
							if (field === "__memory_base") {
								if (mut !== 0) throw new MmuVerifyError("env.__memory_base must be immutable");
								gMemoryBase = gidx;
							} else if (field === "__table_base") {
								if (mut !== 0) throw new MmuVerifyError("env.__table_base must be immutable");
							} else if (field === "kw_uk_tls") {
								gTlsSet.add(gidx);
							}
						} else if (mod === "GOT.func" || mod === "GOT.mem") {
							if (!dylink.weak.has(field) || vt !== VAL_I64 || mut !== 1) {
								throw new MmuVerifyError(`unauthorized GOT import ${mod}.${field}`);
							}
						} else {
							throw new MmuVerifyError(`unauthorized global import ${mod}.${field}`);
						}
						globalTypes.push(vt);
						globalMut.push(mut);
					} else if (kind === 4) { // tag
						throw new MmuVerifyError(`forbidden tag import ${mod}.${field}`);
					} else {
						throw new MmuVerifyError(`unknown import kind ${kind}`);
					}
				}
				if (!sr.atEnd()) throw new MmuVerifyError("trailing bytes in import section");
				break;
			}
			case 3: { // function
				const n = sr.uleb32();
				for (let i = 0; i < n; i++) {
					const tidx = sr.uleb32();
					if (tidx >= types.length) throw new MmuVerifyError(`function ${i} invalid type ${tidx}`);
					defFuncTypes.push(tidx);
				}
				if (!sr.atEnd()) throw new MmuVerifyError("trailing bytes in function section");
				break;
			}
			case 4: { // table
				const n = sr.uleb32();
				if (n > 1) throw new MmuVerifyError(`at most 1 private table allowed, got ${n}`);
				for (let i = 0; i < n; i++) {
					const rt = sr.byte();
					if (rt !== VAL_FUNCREF) throw new MmuVerifyError(`table 0 must be funcref, got 0x${rt.toString(16)}`);
					const lflags = sr.byte();
					if ((lflags & 1) === 0) throw new MmuVerifyError("table 0 must have a maximum bound");
					const min = sr.uleb64();
					const max = sr.uleb64();
					if (min !== max || max > BigInt(MAX_TABLE_SIZE)) {
						throw new MmuVerifyError(`table 0 limits must be fixed and <= ${MAX_TABLE_SIZE}, got ${min}..${max}`);
					}
					nTables++;
					tableSize = Number(max);
				}
				if (!sr.atEnd()) throw new MmuVerifyError("trailing bytes in table section");
				break;
			}
			case 5: // memory (defined)
				throw new MmuVerifyError("MMU guests may not define extra linear memories");
			case 13: { // tag
				const n = sr.uleb32();
				for (let i = 0; i < n; i++) {
					if (sr.byte() !== 0) throw new MmuVerifyError("invalid tag attribute");
					const tidx = sr.uleb32();
					if (tidx >= types.length || types[tidx]!.results.length !== 0) {
						throw new MmuVerifyError("invalid tag type");
					}
					nTags++;
				}
				if (!sr.atEnd()) throw new MmuVerifyError("trailing bytes in tag section");
				break;
			}
			case 6: { // global
				const n = sr.uleb32();
				const nTotalFuncs = impFuncTypes.length + defFuncTypes.length;
				for (let i = 0; i < n; i++) {
					const vt = sr.byte();
					const mut = sr.byte();
					if (!isValidValType(vt) || (mut !== 0 && mut !== 1)) {
						throw new MmuVerifyError("invalid defined global");
					}
					const { isZeroI64 } = verifyConstExpr(sr, impFuncTypes.length, nTotalFuncs);
					globalTypes.push(vt);
					globalMut.push(mut);
					nDefGlobals++;
					lastDefGlobalIsZeroMutI64 = (vt === VAL_I64 && mut === 1 && isZeroI64);
				}
				if (!sr.atEnd()) throw new MmuVerifyError("trailing bytes in global section");
				break;
			}
			case 7: // export (validate after we know total func/global counts)
				exportPayload = payload;
				break;
			case 8: // start
				throw new MmuVerifyError("forbidden start section in MMU guest (must defer to __rk_init_data)");
			case 9: // element
				elemPayload = payload;
				break;
			case 12: { // datacount
				declaredDataCount = sr.uleb32();
				if (!sr.atEnd()) throw new MmuVerifyError("trailing bytes in datacount section");
				break;
			}
			case 10: // code
				codePayload = payload;
				break;
			case 11: { // data
				const n = sr.uleb32();
				nDataSegs = n;
				for (let i = 0; i < n; i++) {
					const mode = sr.uleb32();
					if (mode !== 1) {
						throw new MmuVerifyError(`forbidden active data segment #${i} (mode=${mode}); only passive mode 1 allowed`);
					}
					const dlen = sr.uleb32();
					sr.take(dlen);
				}
				if (!sr.atEnd()) throw new MmuVerifyError("trailing bytes in data section");
				break;
			}
		}
	}

	if (!dylink) throw new MmuVerifyError("missing dylink.0 custom section");
	if (mmuVersion !== MMU_VERIFY_ABI_VERSION) throw new MmuVerifyError("missing rekernel.mmu v2 custom section");
	if (nImpMemories !== 2) throw new MmuVerifyError(`expected exactly 2 imported memories (env.memory, env.pt), got ${nImpMemories}`);
	if (fFault < 0) throw new MmuVerifyError("missing required env.kw_uk_mmu_fault import");
	if (nDefGlobals < 1 || !lastDefGlobalIsZeroMutI64) {
		throw new MmuVerifyError("missing required internal mutable i64 $g_mmu_epoch global initialized to 0");
	}
	if (declaredDataCount >= 0 && declaredDataCount !== nDataSegs) {
		throw new MmuVerifyError(`datacount mismatch (${declaredDataCount} != ${nDataSegs})`);
	}

	const nImpFuncs = impFuncTypes.length;
	const nDefFuncs = defFuncTypes.length;
	const nTotalFuncs = nImpFuncs + nDefFuncs;
	const gMmuEpoch = nImpGlobals + nDefGlobals - 1;

	// Validate Section 7 (exports): required defined-function exports + no exported memory/table/gMmuEpoch/imported func!
	if (!exportPayload) throw new MmuVerifyError("missing export section");
	{
		const er = new Reader(exportPayload);
		const n = er.uleb32();
		const seen = new Set<string>();
		for (let i = 0; i < n; i++) {
			const nm = er.name();
			const kind = er.byte();
			const idx = er.uleb32();
			if (kind === 1) throw new MmuVerifyError(`forbidden table export "${nm}"`);
			if (kind === 2) throw new MmuVerifyError(`forbidden memory export "${nm}"`);
			if (kind === 4) throw new MmuVerifyError(`forbidden tag export "${nm}"`);
			if (kind === 3) {
				if (idx === gMmuEpoch) throw new MmuVerifyError(`forbidden export of internal $g_mmu_epoch "${nm}"`);
				continue;
			}
			if (kind !== 0) throw new MmuVerifyError(`unknown export kind ${kind}`);
			if (idx < nImpFuncs || idx >= nTotalFuncs) {
				throw new MmuVerifyError(`export "${nm}" targets imported or invalid function ${idx}`);
			}
			seen.add(nm);
			const ft = types[defFuncTypes[idx - nImpFuncs]!]!;
			if (nm === "_rk_start") {
				if (!sigMatches(ft, [VAL_I64], [VAL_I64]) && !sigMatches(ft, [VAL_I64], []) && !sigMatches(ft, [VAL_I64], [VAL_I32])) {
					throw new MmuVerifyError("_rk_start has invalid signature");
				}
			} else if (nm === "__rk_init_data") {
				if (!sigMatches(ft, [], [])) throw new MmuVerifyError("__rk_init_data must be () -> ()");
			} else if (nm === "_rk_call_clone") {
				if (!sigMatches(ft, [VAL_I64, VAL_I64], [VAL_I32])) throw new MmuVerifyError("_rk_call_clone has invalid signature");
			} else if (nm === "_rk_call_sighandler") {
				if (!sigMatches(ft, [VAL_I64, VAL_I32], [])) throw new MmuVerifyError("_rk_call_sighandler has invalid signature");
			} else if (nm === "_rk_call_sigaction") {
				if (!sigMatches(ft, [VAL_I64, VAL_I32, VAL_I64, VAL_I64], [])) throw new MmuVerifyError("_rk_call_sigaction has invalid signature");
			}
		}
		if (!er.atEnd()) throw new MmuVerifyError("trailing bytes in export section");
		for (const req of ["_rk_start", "__rk_init_data", "_rk_call_clone", "_rk_call_sighandler", "_rk_call_sigaction"]) {
			if (!seen.has(req)) throw new MmuVerifyError(`missing required export ${req}`);
		}
	}

	// Validate Section 9 (element): indirect call isolation — ONLY defined module functions allowed in table!
	if (elemPayload) {
		const elr = new Reader(elemPayload);
		const cnt = elr.uleb32();
		nElemSegs = cnt;
		for (let i = 0; i < cnt; i++) {
			const flags = elr.uleb32();
			if (flags > 7) throw new MmuVerifyError(`invalid element segment flags ${flags}`);
			if ((flags & 1) === 0) {
				// Active segment
				const tidx = (flags & 2) !== 0 ? elr.uleb32() : 0;
				if (tidx >= nTables) throw new MmuVerifyError(`element segment ${i} targets invalid table ${tidx}`);
				verifyConstExpr(elr, nImpFuncs, nTotalFuncs);
			}
			if ((flags & 3) !== 0) {
				const ek = elr.byte();
				if ((flags & 4) === 0) {
					if (ek !== 0x00) throw new MmuVerifyError(`invalid elemkind 0x${ek.toString(16)}`);
				} else {
					if (ek !== VAL_FUNCREF) throw new MmuVerifyError(`element segment ${i} non-funcref reftype 0x${ek.toString(16)}`);
				}
			}
			const n = elr.uleb32();
			if ((flags & 4) === 0) {
				for (let j = 0; j < n; j++) {
					const fidx = elr.uleb32();
					if (fidx < nImpFuncs || fidx >= nTotalFuncs) {
						throw new MmuVerifyError(`element segment ${i} contains imported/invalid func ${fidx} (indirect call escape!)`);
					}
				}
			} else {
				for (let j = 0; j < n; j++) {
					verifyConstExpr(elr, nImpFuncs, nTotalFuncs);
				}
			}
		}
		if (!elr.atEnd()) throw new MmuVerifyError("trailing bytes in element section");
	}

	// Parse Section 10 (code)
	if (!codePayload) throw new MmuVerifyError("missing code section");
	const cr = new Reader(codePayload);
	const nBodies = cr.uleb32();
	if (nBodies !== nDefFuncs) throw new MmuVerifyError(`code body count ${nBodies} != function count ${nDefFuncs}`);
	const bodies: Uint8Array[] = new Array(nDefFuncs);
	for (let fi = 0; fi < nDefFuncs; fi++) {
		const blen = cr.uleb32();
		bodies[fi] = cr.take(blen);
	}
	if (!cr.atEnd()) throw new MmuVerifyError("trailing bytes in code section");

	// Pass 2: call-graph fixed point for `leafNoKernel` and `faultWrappers` detection
	const leafNoKernel = new Uint8Array(nDefFuncs);
	const callees: number[][] = new Array(nDefFuncs);
	const faultWrappers = new Set<number>();
	const xlateHelpers = new Map<number, boolean>();
	for (let fi = 0; fi < nDefFuncs; fi++) {
		const ft = types[defFuncTypes[fi]!]!;
		if (isFaultWrapperBody(bodies[fi]!, ft, fFault, gMmuEpoch)) {
			faultWrappers.add(nImpFuncs + fi);
		}
		const list: number[] = [];
		callees[fi] = list;
		leafNoKernel[fi] = scanCallGraph(bodies[fi]!, nImpFuncs, list) ? 1 : 0;
	}
	for (let fi = 0; fi < nDefFuncs; fi++) {
		const ft = types[defFuncTypes[fi]!]!;
		const xw = detectXlateHelperBody(bodies[fi]!, ft, faultWrappers);
		if (xw !== undefined) xlateHelpers.set(nImpFuncs + fi, xw);
	}
	let changed = true;
	while (changed) {
		changed = false;
		for (let fi = 0; fi < nDefFuncs; fi++) {
			if (!leafNoKernel[fi]) continue;
			for (const cdef of callees[fi]!) {
				if (cdef >= nDefFuncs || !leafNoKernel[cdef]) {
					leafNoKernel[fi] = 0;
					changed = true;
					break;
				}
			}
		}
	}

	// Pass 3: full symbolic MMU SFI verification of every defined function!
	const ctx: ModuleCtx = {
		types,
		impFuncTypes,
		defFuncTypes,
		nImpFuncs,
		nTotalFuncs,
		fFault,
		fPreempt,
		gMemoryBase,
		gTlsSet,
		gMmuEpoch,
		nTotalGlobals: globalTypes.length,
		nTables,
		nDataSegs,
		nElemSegs,
		nTags,
		globalTypes: new Uint8Array(globalTypes),
		globalMut: new Uint8Array(globalMut),
		leafNoKernel,
		faultWrappers,
		xlateHelpers,
		moduleWorkBudget: Math.max(20_000_000, bytes.length * 1024),
		moduleWorkUsed: 0,
	};

	for (let fi = 0; fi < nDefFuncs; fi++) {
		verifyFunction(fi, bodies[fi]!, ctx);
	}

	return {
		dylink,
		mmuVersion,
		functionCount: nDefFuncs,
		tableSize,
	};
}
