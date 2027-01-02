// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
// Programmatic Wasm64 MMU module builder for adversarial verifier & execve() tests.

export const VAL_I32 = 0x7f;
export const VAL_I64 = 0x7e;
export const VAL_F32 = 0x7d;
export const VAL_F64 = 0x7c;
export const VAL_V128 = 0x7b;
export const VAL_FUNCREF = 0x70;
export const PT_WRITE_OFFSET = 4;

export function uleb(v: number | bigint): number[] {
	let x = typeof v === "bigint" ? v : BigInt(v >>> 0);
	const out: number[] = [];
	do {
		let b = Number(x & 0x7fn);
		x >>= 7n;
		if (x !== 0n) b |= 0x80;
		out.push(b);
	} while (x !== 0n);
	return out;
}

export function sleb(v: number | bigint): number[] {
	let x = typeof v === "bigint" ? v : BigInt(v);
	const out: number[] = [];
	for (;;) {
		const b = Number(x & 0x7fn);
		x >>= 7n;
		const done = (x === 0n && (b & 0x40) === 0) || (x === -1n && (b & 0x40) !== 0);
		out.push(done ? b : (b | 0x80));
		if (done) return out;
	}
}

export function str(s: string): number[] {
	const bytes = Array.from(new TextEncoder().encode(s));
	return [...uleb(bytes.length), ...bytes];
}

export function section(id: number, body: number[]): number[] {
	return [id, ...uleb(body.length), ...body];
}

export function customSection(name: string, payload: number[]): number[] {
	return section(0, [...str(name), ...payload]);
}

/** `memSize` bytes of data and bss, aligned to 1; no table. */
export function dylinkSection(memSize: number): number[] {
	const memInfo = [...uleb(memSize), 0, 0, 0];
	return customSection("dylink.0", [1, ...uleb(memInfo.length), ...memInfo]);
}

export function mmuSection(version = 3): number[] {
	return customSection("rekernel.mmu", [version]);
}

export function memarg(align: number, memIdx: number, offset: number | bigint): number[] {
	if (memIdx === 0) return [...uleb(align), ...uleb(BigInt(offset))];
	return [...uleb(align | 0x40), ...uleb(memIdx), ...uleb(BigInt(offset))];
}

export function funcBody(locals: Array<[number, number]>, code: number[]): number[] {
	const body: number[] = [...uleb(locals.length)];
	for (const [cnt, vt] of locals) body.push(...uleb(cnt), vt);
	body.push(...code, 0x0b);
	return [...uleb(body.length), ...body];
}

/** Globals of a test module (see below). */
export const G_TLS = 1;
export const G_EPOCH = 2;

/**
 * Standard MMU test module layout:
 *
 * Types:
 *   0: (i64, i32) -> (i32)           [kw_uk_mmu_fault, f_fault_wrap]
 *   1: () -> (i64)                   [kw_uk_preempt]
 *   2: (i64) -> (i64)                [_rk_start, f_target]
 *   3: () -> ()                      [__rk_init_data, f_leaf, f_nonleaf]
 *   4: (i64, i64) -> (i32)           [_rk_call_clone]
 *   5: (i64, i32) -> ()              [_rk_call_sighandler]
 *   6: (i64, i32, i64, i64) -> ()    [_rk_call_sigaction]
 *   7: (i64, i32, i64) -> ()         [helper: memset/memcpy-like]
 *   8: (i64, i64, i64) -> ()         [helper: memcpy]
 *
 * Imports (funcs 0..1, memories 0..1, globals 0..1):
 *   func 0: env.kw_uk_mmu_fault : type 0
 *   func 1: env.kw_uk_preempt   : type 1
 *   mem  0: env.memory (shared mem64 min=16 max=65536)
 *   mem  1: env.pt     (shared mem32 min=1 max=128)
 *   glob 0: env.__stack_pointer (i64 mut)
 *   glob 1: env.kw_uk_tls       (i64 mut)
 *   glob 2 (defined): $g_mmu_epoch (i64 mut = 0)
 *
 * Defined functions (shifted by nImpFuncs = 2 + extraFuncImports.length):
 *   +0: _rk_start (type 2)        -> calls testTarget or executes custom startCode
 *   +1: __rk_init_data (type 3)
 *   +2: _rk_call_clone (type 4)
 *   +3: _rk_call_sighandler (type 5)
 *   +4: _rk_call_sigaction (type 6)
 *   +5: f_fault_wrap (type 0)     -> calls func 0 + bumps $g_mmu_epoch
 *   +6: f_nonleaf (type 3)        -> calls func 1 (kw_uk_preempt) + bumps $g_mmu_epoch
 *   +7: f_target (type 2)         -> customizable body!
 */
export interface MmuModuleOpts {
	mmuVersion?: number;
	omitMmuSection?: boolean;
	omitDylink?: boolean;
	memSize?: number;
	extraTypes?: Array<{ params: number[]; results: number[] }>;
	extraImports?: number[][];
	extraImpFuncCount?: number;
	extraImpGlobalCount?: number;
	omitFaultImport?: boolean;
	tableLimits?: { min: number; max?: number; exportTable?: boolean };
	defineExtraMemory?: boolean;
	ptMin?: number;
	tags?: number[]; // type indices
	extraDefinedGlobals?: number[][];
	omitEpochGlobal?: boolean;
	exportEpoch?: boolean;
	exportMemory?: number;
	exportImportedStart?: boolean;
	omitInitDataExport?: boolean;
	badCloneSig?: boolean;
	startSectionFunc?: number;
	elemSection?: number[];
	dataSegments?: Array<{ mode: number; bytes: number[]; offsetExpr?: number[] }>;
	targetLocals?: Array<[number, number]>;
	targetCode?: number[];
	targetType?: number;
	extraDefFuncs?: Array<{ typeIdx: number; locals: Array<[number, number]>; code: number[] }>;
}

export function buildMmuModule(opts: MmuModuleOpts = {}): Uint8Array<ArrayBuffer> {
	const baseTypes: Array<{ params: number[]; results: number[] }> = [
		{ params: [VAL_I64, VAL_I32], results: [VAL_I32] }, // 0
		{ params: [], results: [VAL_I64] }, // 1
		{ params: [VAL_I64], results: [VAL_I64] }, // 2
		{ params: [], results: [] }, // 3
		{ params: [VAL_I64, VAL_I64], results: [VAL_I32] }, // 4
		{ params: [VAL_I64, VAL_I32], results: [] }, // 5
		{ params: [VAL_I64, VAL_I32, VAL_I64, VAL_I64], results: [] }, // 6
		{ params: [VAL_I64, VAL_I32, VAL_I64], results: [] }, // 7
		{ params: [VAL_I64, VAL_I64, VAL_I64], results: [] }, // 8
		...(opts.extraTypes ?? []),
	];

	const typeSecBody: number[] = [...uleb(baseTypes.length)];
	for (const t of baseTypes) {
		typeSecBody.push(0x60, ...uleb(t.params.length), ...t.params, ...uleb(t.results.length), ...t.results);
	}

	const imports: number[][] = [];
	if (!opts.omitFaultImport) {
		imports.push([...str("env"), ...str("kw_uk_mmu_fault"), 0x00, 0]);
	}
	imports.push([...str("env"), ...str("kw_uk_preempt"), 0x00, 1]);
	if (opts.extraImports) imports.push(...opts.extraImports);
	// Memories: env.memory (shared mem64: flags=0x07), env.pt (shared mem32: flags=0x03 min=1 max=128)
	imports.push([...str("env"), ...str("memory"), 0x02, 0x07, ...uleb(16), ...uleb(65536)]);
	imports.push([...str("env"), ...str("pt"), 0x02, 0x03, ...uleb(opts.ptMin ?? 1), ...uleb(128)]);
	// Globals: __stack_pointer (0), kw_uk_tls (1)
	imports.push([...str("env"), ...str("__stack_pointer"), 0x03, VAL_I64, 1]);
	imports.push([...str("env"), ...str("kw_uk_tls"), 0x03, VAL_I64, 1]);

	const impSecBody: number[] = [...uleb(imports.length), ...imports.flat()];

	const nImpFuncs = (opts.omitFaultImport ? 0 : 1) + 1 + (opts.extraImpFuncCount ?? 0);
	const fFault = 0;
	const fPreempt = opts.omitFaultImport ? 0 : 1;
	const nImpGlobals = 2 + (opts.extraImpGlobalCount ?? 0);
	const extraDefGlobals = opts.extraDefinedGlobals ?? [];
	const gMmuEpoch = nImpGlobals + extraDefGlobals.length;

	const fStart = nImpFuncs + 0;
	const fInitData = nImpFuncs + 1;
	const fClone = nImpFuncs + 2;
	const fSighandler = nImpFuncs + 3;
	const fSigaction = nImpFuncs + 4;
	const fTarget = nImpFuncs + 7;

	const defFuncTypeIdxs: number[] = [
		2, // _rk_start
		3, // __rk_init_data
		opts.badCloneSig ? 3 : 4, // _rk_call_clone
		5, // _rk_call_sighandler
		6, // _rk_call_sigaction
		0, // f_fault_wrap
		3, // f_nonleaf
		opts.targetType ?? 2, // f_target
		...(opts.extraDefFuncs ?? []).map((f) => f.typeIdx),
	];
	const funcSecBody: number[] = [...uleb(defFuncTypeIdxs.length), ...defFuncTypeIdxs.flatMap((t) => uleb(t))];

	// Table section (Section 4)
	const tl = opts.tableLimits ?? { min: 4, max: 4 };
	const tableEntry: number[] = tl.max !== undefined
		? [VAL_FUNCREF, 0x01, ...uleb(tl.min), ...uleb(tl.max)]
		: [VAL_FUNCREF, 0x00, ...uleb(tl.min)];
	const tableSecBody = [1, ...tableEntry];

	// Global section (Section 6)
	const defGlobals: number[][] = [...extraDefGlobals];
	if (!opts.omitEpochGlobal) {
		defGlobals.push([VAL_I64, 1, 0x42, 0x00, 0x0b]); // (global (mut i64) (i64.const 0))
	}
	const globSecBody = [...uleb(defGlobals.length), ...defGlobals.flat()];

	// Export section (Section 7)
	const exportsList: number[][] = [
		[...str("_rk_start"), 0x00, ...uleb(opts.exportImportedStart ? fPreempt : fStart)],
	];
	if (!opts.omitInitDataExport) {
		exportsList.push([...str("__rk_init_data"), 0x00, ...uleb(fInitData)]);
	}
	exportsList.push(
		[...str("_rk_call_clone"), 0x00, ...uleb(fClone)],
		[...str("_rk_call_sighandler"), 0x00, ...uleb(fSighandler)],
		[...str("_rk_call_sigaction"), 0x00, ...uleb(fSigaction)],
	);
	if (tl.exportTable) exportsList.push([...str("tbl"), 0x01, 0]);
	if (opts.exportMemory !== undefined) exportsList.push([...str("mem"), 0x02, opts.exportMemory]);
	if (opts.exportEpoch) exportsList.push([...str("epoch"), 0x03, ...uleb(gMmuEpoch)]);
	const expSecBody = [...uleb(exportsList.length), ...exportsList.flat()];

	// Element section (Section 9): default puts fTarget into table[1]
	const defaultElem = [
		1, // 1 segment
		0, // active, table 0, funcidx vector
		0x41, 1, 0x0b, // offset = i32.const 1
		1, ...uleb(fTarget),
	];
	const elemSecBody = opts.elemSection ?? defaultElem;

	// Code section (Section 10)
	const bodies: number[][] = [
		// _rk_start: return f_target(param 0)
		funcBody([], opts.targetType === undefined || opts.targetType === 2
			? [0x20, 0, 0x10, ...uleb(fTarget)]
			: [0x42, 0]),
		// __rk_init_data
		funcBody([], []),
		// _rk_call_clone
		funcBody([], opts.badCloneSig ? [] : [0x41, 0]),
		// _rk_call_sighandler
		funcBody([], []),
		// _rk_call_sigaction
		funcBody([], []),
		// f_fault_wrap: call fFault; gMmuEpoch += 1
		funcBody([], [
			0x20, 0, 0x20, 1, 0x10, ...uleb(fFault),
			0x23, ...uleb(gMmuEpoch), 0x42, 1, 0x7c, 0x24, ...uleb(gMmuEpoch),
		]),
		// f_nonleaf: call fPreempt; gMmuEpoch += 1; drop
		funcBody([], [
			0x10, ...uleb(fPreempt),
			0x23, ...uleb(gMmuEpoch), 0x42, 1, 0x7c, 0x24, ...uleb(gMmuEpoch),
			0x1a,
		]),
		// f_target
		funcBody(opts.targetLocals ?? [], opts.targetCode ?? [0x42, 0]),
		...(opts.extraDefFuncs ?? []).map((f) => funcBody(f.locals, f.code)),
	];
	const codeSecBody = [...uleb(bodies.length), ...bodies.flat()];

	// Data section (Section 11) + DataCount (Section 12)
	const dataSegs = opts.dataSegments ?? [];
	const dataSecBody: number[] = [...uleb(dataSegs.length)];
	for (const seg of dataSegs) {
		dataSecBody.push(...uleb(seg.mode));
		if (seg.mode === 0) {
			dataSecBody.push(...(seg.offsetExpr ?? [0x42, 0, 0x0b]));
		}
		dataSecBody.push(...uleb(seg.bytes.length), ...seg.bytes);
	}

	const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
	if (!opts.omitDylink) out.push(...dylinkSection(opts.memSize ?? 0));
	if (!opts.omitMmuSection) out.push(...mmuSection(opts.mmuVersion));
	out.push(...section(1, typeSecBody));
	out.push(...section(2, impSecBody));
	out.push(...section(3, funcSecBody));
	out.push(...section(4, tableSecBody));
	if (opts.defineExtraMemory) {
		out.push(...section(5, [1, 0x00, 1])); // defined memory min=1
	}
	if (opts.tags && opts.tags.length > 0) {
		const tagBody: number[] = [...uleb(opts.tags.length)];
		for (const ti of opts.tags) tagBody.push(0x00, ...uleb(ti));
		out.push(...section(13, tagBody));
	}
	if (defGlobals.length > 0) {
		out.push(...section(6, globSecBody));
	}
	out.push(...section(7, expSecBody));
	if (opts.startSectionFunc !== undefined) {
		out.push(...section(8, uleb(opts.startSectionFunc)));
	}
	out.push(...section(9, elemSecBody));
	if (dataSegs.length > 0) {
		out.push(...section(12, uleb(dataSegs.length)));
	}
	out.push(...section(10, codeSecBody));
	if (dataSegs.length > 0) {
		out.push(...section(11, dataSecBody));
	}
	return new Uint8Array(out);
}

/** Helper to emit a valid single-page 32-bit load on `locVa` (using `locP` i32, `locVa32` i32, `locOff` i32). */
export function emitValidLoad32(locVa: number, locP: number, locVa32: number, locOff: number, fFaultWrap = 7): number[] {
	return [
		// va32 = i32.wrap_i64(va); p = pt_read[va32 >> 12]
		0x20, ...uleb(locVa), 0xa7, 0x22, ...uleb(locVa32),
		0x41, 12, 0x76, 0x41, 3, 0x74, 0x28, ...memarg(2, 1, 0), 0x22, ...uleb(locP), 0x45,
		// | i32.wrap_i64(va >> 32)
		0x20, ...uleb(locVa), 0x42, 32, 0x88, 0xa7, 0x72,
		// | (((va32 & 0xfff) + 3) >> 12)
		0x20, ...uleb(locVa32), 0x41, ...sleb(0xfff), 0x71, 0x22, ...uleb(locOff),
		0x41, 3, 0x6a, 0x41, 12, 0x76, 0x72,
		// if (bad) { call fFaultWrap; drop; 0i32 } else { i32.load mem=0 ((p << 12) | off) }
		0x04, VAL_I32,
		0x20, ...uleb(locVa), 0x41, 0, 0x10, ...uleb(fFaultWrap), 0x1a, 0x41, 0,
		0x05,
		0x20, ...uleb(locP), 0xad, 0x42, 12, 0x86, 0x20, ...uleb(locOff), 0xad, 0x84,
		0x28, ...memarg(2, 0, 0),
		0x0b,
	];
}

/**
 * Helper to emit a valid grouped PB init into `locPb` from `locVa` (span = `span`, write = `isWrite`). `pt` may end
 * before the entry of `locVa`, and then it takes that at `behind`.
 */
export function emitValidPbInit(
	locVa: number,
	locP: number,
	locVa32: number,
	locOff: number,
	locPb: number,
	isWrite: boolean,
	span: number,
	behind = 0,
): number[] {
	return [
		// va32 = i32.wrap_i64(va); p = pt[select((va32 >> 12) << 3, behind, (va32 >> 25) < memory.size)]
		0x20, ...uleb(locVa), 0xa7, 0x22, ...uleb(locVa32),
		0x41, 12, 0x76, 0x41, 3, 0x74,
		0x41, ...sleb(behind), 0x20, ...uleb(locVa32), 0x41, 25, 0x76, 0x3f, 1, 0x49, 0x1b,
		0x28, ...memarg(2, 1, isWrite ? PT_WRITE_OFFSET : 0), 0x21, ...uleb(locP),
		// select(0i64, (p << 12) | off, (p == 0) | (va >> 32) | ((off + (span - 1)) >> 12))
		0x42, 0,
		0x20, ...uleb(locP), 0xad, 0x42, 12, 0x86,
		0x20, ...uleb(locVa32), 0x41, ...sleb(0xfff), 0x71, 0x22, ...uleb(locOff), 0xad, 0x84,
		0x20, ...uleb(locP), 0x45,
		0x20, ...uleb(locVa), 0x42, 32, 0x88, 0xa7, 0x72,
		0x20, ...uleb(locOff), 0x41, ...sleb(span - 1), 0x6a, 0x41, 12, 0x76, 0x72,
		0x1b, // select
		0x21, ...uleb(locPb),
	];
}

/** Build 4 malicious-but-Wasm-valid binaries for live Linux `execve()` rejection tests. */
export function buildExecveAdversarialBinaries(): Array<{ name: string; bytes: Uint8Array }> {
	return [
		{
			name: "raw_kernel_store",
			bytes: buildMmuModule({
				targetCode: [0x20, 0, 0x41, 42, 0x36, ...memarg(2, 0, 0), 0x42, 0],
			}),
		},
		{
			name: "write_via_pt_read",
			bytes: buildMmuModule({
				targetLocals: [[3, VAL_I32]], // 1: p, 2: va32, 3: off
				targetCode: [
					0x20, 0, 0xa7, 0x22, 2, 0x41, 12, 0x76, 0x41, 3, 0x74,
					0x28, ...memarg(2, 1, 0), 0x22, 1, 0x45, // pt_read!
					0x20, 0, 0x42, 32, 0x88, 0xa7, 0x72,
					0x20, 2, 0x41, ...sleb(0xfff), 0x71, 0x22, 3, 0x41, 3, 0x6a, 0x41, 12, 0x76, 0x72,
					0x04, 0x40,
					0x05,
					0x20, 1, 0xad, 0x42, 12, 0x86, 0x20, 3, 0xad, 0x84,
					0x41, 99, 0x36, ...memarg(2, 0, 0), // i32.store using pt_read!
					0x0b,
					0x42, 0,
				],
			}),
		},
		{
			name: "forged_call_indirect_import",
			bytes: buildMmuModule({
				elemSection: [1, 0, 0x41, 1, 0x0b, 1, 0], // func 0 = imported env.kw_uk_mmu_fault!
			}),
		},
		{
			name: "unauthorized_trap_import",
			bytes: buildMmuModule({
				extraImports: [[...str("env"), ...str("kw_uk_trap"), 0x00, 3]],
				extraImpFuncCount: 1,
			}),
		},
	];
}
